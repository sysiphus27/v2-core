#![forbid(unsafe_code)]
//! String & domain matcher engines (`Full`, `Domain`, `Substr`, `Regex`, CHD `MphMatcherGroup`, `AcAutomatonMatcherGroup`).

use crate::error::{V2Error, V2Result};
use ahash::RandomState;
use regex::Regex;
use std::borrow::Cow;
use std::collections::{HashMap, VecDeque};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MatchType {
    Full,
    Substr,
    Domain,
    Regex,
}

/// Converts and validates a domain pattern per Go `strmatcher.ToDomain` (`matchers.go:157-191`):
/// converts non-ASCII IDN labels to Punycode and enforces lowercase Letter-Digit-Hyphen + Period (`a-z0-9-.`).
pub fn to_domain(pattern: &str) -> V2Result<String> {
    let mut current: Cow<'_, str> = if pattern.is_ascii() {
        Cow::Borrowed(pattern)
    } else {
        // Convert per dot-separated label so leading/trailing dots in partial patterns stay intact.
        let mut parts = Vec::new();
        for label in pattern.split('.') {
            if label.is_empty() || label.is_ascii() {
                parts.push(label.to_owned());
            } else {
                let ascii = idna::domain_to_ascii(label).map_err(|e| {
                    V2Error::config(format!("failed to convert IDN `{pattern}` to punycode: {e}"))
                })?;
                parts.push(ascii);
            }
        }
        Cow::Owned(parts.join("."))
    };

    let mut has_upper = false;
    for b in current.bytes() {
        match b {
            b'A'..=b'Z' => has_upper = true,
            b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' => {}
            _ => {
                return Err(V2Error::config(format!(
                    "pattern `{pattern}` does not conform to Letter-Digit-Hyphen (LDH) subset"
                )));
            }
        }
    }

    if has_upper {
        current = Cow::Owned(current.to_ascii_lowercase());
    }
    Ok(current.into_owned())
}

/// Basic single-pattern matcher (`Full`, `Substr`, `Domain`, `Regex`).
#[derive(Debug, Clone)]
pub enum Matcher {
    Full(String),
    Substr(String),
    Domain(String),
    Regex(Regex),
}

impl Matcher {
    pub fn new(match_type: MatchType, pattern: &str) -> V2Result<Self> {
        match match_type {
            MatchType::Full => Ok(Self::Full(pattern.to_owned())),
            MatchType::Substr => Ok(Self::Substr(pattern.to_owned())),
            MatchType::Domain => Ok(Self::Domain(to_domain(pattern)?)),
            MatchType::Regex => {
                let re = Regex::new(pattern).map_err(|e| {
                    V2Error::config(format!("invalid regex pattern `{pattern}`: {e}"))
                })?;
                Ok(Self::Regex(re))
            }
        }
    }

    /// Mirrors Go `Type.NewDomainPattern`: validates LDH + Punycode for `Full`, `Substr`, and `Domain`.
    pub fn new_domain_pattern(match_type: MatchType, pattern: &str) -> V2Result<Self> {
        match match_type {
            MatchType::Full => Ok(Self::Full(to_domain(pattern)?)),
            MatchType::Substr => Ok(Self::Substr(to_domain(pattern)?)),
            MatchType::Domain => Ok(Self::Domain(to_domain(pattern)?)),
            MatchType::Regex => Self::new(MatchType::Regex, pattern),
        }
    }

    #[inline]
    pub fn full(pattern: impl Into<String>) -> Self {
        Self::Full(pattern.into())
    }

    #[inline]
    pub fn substr(pattern: impl Into<String>) -> Self {
        Self::Substr(pattern.into())
    }

    #[inline]
    pub fn domain(pattern: &str) -> V2Result<Self> {
        Self::new(MatchType::Domain, pattern)
    }

    #[inline]
    pub fn regex(pattern: &str) -> V2Result<Self> {
        Self::new(MatchType::Regex, pattern)
    }

    #[inline]
    pub fn match_type(&self) -> MatchType {
        match self {
            Self::Full(_) => MatchType::Full,
            Self::Substr(_) => MatchType::Substr,
            Self::Domain(_) => MatchType::Domain,
            Self::Regex(_) => MatchType::Regex,
        }
    }

    #[inline]
    pub fn pattern(&self) -> &str {
        match self {
            Self::Full(p) | Self::Substr(p) | Self::Domain(p) => p.as_str(),
            Self::Regex(re) => re.as_str(),
        }
    }

    pub fn matches(&self, input: &str) -> bool {
        match self {
            Self::Full(p) => input == p,
            Self::Substr(p) => input.contains(p.as_str()),
            Self::Domain(p) => {
                if input.len() < p.len() {
                    return false;
                }
                let offset = input.len() - p.len();
                if !input.as_bytes()[offset..].eq_ignore_ascii_case(p.as_bytes()) {
                    return false;
                }
                offset == 0 || input.as_bytes()[offset - 1] == b'.'
            }
            Self::Regex(re) => re.is_match(input),
        }
    }
}

impl fmt::Display for Matcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Full(p) => write!(f, "full:{p}"),
            Self::Domain(p) => write!(f, "domain:{p}"),
            Self::Substr(p) => write!(f, "keyword:{p}"),
            Self::Regex(re) => write!(f, "regexp:{}", re.as_str()),
        }
    }
}

// ============================================================================
// 1. Reverse Aho-Corasick Automaton (`AcAutomatonMatcherGroup`)
// ============================================================================

const AC_VALID_CHAR_COUNT: usize = 39; // 0=invalid, 1..=26=a-z, 27='-', 28='.', 29..=38='0'-'9'

const fn build_ac_charset() -> [u8; 256] {
    let mut table = [0u8; 256];
    let mut c = b'a';
    while c <= b'z' {
        let code = (c - b'a') + 1;
        table[c as usize] = code;
        table[(c - 32) as usize] = code;
        c += 1;
    }
    table[b'-' as usize] = 27;
    table[b'.' as usize] = 28;
    let mut d = b'0';
    while d <= b'9' {
        table[d as usize] = 29 + (d - b'0');
        d += 1;
    }
    table
}

static AC_CHARSET: [u8; 256] = build_ac_charset();

#[derive(Clone)]
struct AcNode {
    next: [u32; AC_VALID_CHAR_COUNT],
    /// Bit `e` is `1` iff `next[e]` is a real Trie edge (compresses Go's `[39]acEdge` into 8 bytes).
    trie_edge_mask: u64,
    /// Path-compressed fail link pointing directly to the next `Substr`-matching fail node (or `0`).
    fail: u32,
    /// Index into `values` (`0` = no match).
    match_idx: u32,
}

impl Default for AcNode {
    fn default() -> Self {
        Self {
            next: [0u32; AC_VALID_CHAR_COUNT],
            trie_edge_mask: 0,
            fail: 0,
            match_idx: 0,
        }
    }
}

#[derive(Clone, Default)]
struct AcValue {
    full: Vec<u32>,
    domain: Vec<u32>,
    substr: Vec<u32>,
}

/// Bitmask-compressed reverse Aho-Corasick automaton for `Full`, `Domain`, and `Substr` domain matching,
/// mirroring Go `common/strmatcher/matchergroup_ac_automation.go`.
#[derive(Clone)]
pub struct AcAutomatonMatcherGroup {
    nodes: Vec<AcNode>,
    values: Vec<AcValue>,
    fallback_substrs: Vec<(String, u32)>,
}

impl Default for AcAutomatonMatcherGroup {
    fn default() -> Self {
        Self::new()
    }
}

impl AcAutomatonMatcherGroup {
    pub fn new() -> Self {
        Self {
            nodes: vec![AcNode::default()],  // Root node at index 0
            values: vec![AcValue::default()], // Sentinel match entry at index 0
            fallback_substrs: Vec::new(),
        }
    }

    pub fn add_full(&mut self, pattern: &str, value: u32) {
        self.add_pattern(0, pattern, MatchType::Full, value);
    }

    pub fn add_domain(&mut self, pattern: &str, value: u32) {
        let node = self.add_pattern(0, pattern, MatchType::Domain, value);
        self.add_pattern(node, ".", MatchType::Domain, value);
    }

    pub fn add_substr(&mut self, pattern: &str, value: u32) {
        if pattern
            .bytes()
            .all(|b| b == b'.' || b == b'-' || b.is_ascii_alphanumeric())
        {
            self.add_pattern(0, pattern, MatchType::Substr, value);
        } else {
            self.fallback_substrs.push((pattern.to_ascii_lowercase(), value));
        }
    }

    pub fn add_matcher(&mut self, matcher: &Matcher, value: u32) -> V2Result<()> {
        match matcher {
            Matcher::Full(p) => self.add_full(p, value),
            Matcher::Domain(p) => self.add_domain(p, value),
            Matcher::Substr(p) => self.add_substr(p, value),
            Matcher::Regex(_) => {
                return Err(V2Error::config(
                    "AcAutomatonMatcherGroup does not accept Regex matchers",
                ))
            }
        }
        Ok(())
    }

    fn add_pattern(
        &mut self,
        mut node_idx: u32,
        pattern: &str,
        match_type: MatchType,
        value: u32,
    ) -> u32 {
        for &b in pattern.as_bytes().iter().rev() {
            let edge = AC_CHARSET[b as usize] as usize;
            let has_trie_edge = (self.nodes[node_idx as usize].trie_edge_mask & (1u64 << edge)) != 0;
            let next_idx = if has_trie_edge {
                self.nodes[node_idx as usize].next[edge]
            } else {
                let created = self.nodes.len() as u32;
                self.nodes.push(AcNode::default());
                self.nodes[node_idx as usize].next[edge] = created;
                self.nodes[node_idx as usize].trie_edge_mask |= 1u64 << edge;
                created
            };
            node_idx = next_idx;
        }

        let mut m_idx = self.nodes[node_idx as usize].match_idx;
        if m_idx == 0 {
            m_idx = self.values.len() as u32;
            self.values.push(AcValue::default());
            self.nodes[node_idx as usize].match_idx = m_idx;
        }
        let entry = &mut self.values[m_idx as usize];
        match match_type {
            MatchType::Full => entry.full.push(value),
            MatchType::Domain => entry.domain.push(value),
            MatchType::Substr => entry.substr.push(value),
            MatchType::Regex => unreachable!(),
        }
        node_idx
    }

    /// Flattens failure transitions into `next[edge]` and compresses `fail` links to `Substr`-only match nodes.
    /// Idempotent: resets previously synthesized fail edges before rebuilding.
    pub fn build(&mut self) {
        for node in &mut self.nodes {
            node.fail = 0;
            for edge in 0..AC_VALID_CHAR_COUNT {
                if (node.trie_edge_mask & (1u64 << edge)) == 0 {
                    node.next[edge] = 0;
                }
            }
        }

        let mut fail = vec![0u32; self.nodes.len()];
        let mut queue = VecDeque::new();
        for edge in 0..AC_VALID_CHAR_COUNT {
            let next_idx = self.nodes[0].next[edge];
            if next_idx != 0 {
                queue.push_back(next_idx);
            }
        }

        while let Some(u) = queue.pop_front() {
            let fail_u = fail[u as usize];
            for edge in 0..AC_VALID_CHAR_COUNT {
                let has_trie = (self.nodes[u as usize].trie_edge_mask & (1u64 << edge)) != 0;
                let v = self.nodes[u as usize].next[edge];
                let fail_target = self.nodes[fail_u as usize].next[edge];

                if has_trie && v != 0 {
                    queue.push_back(v);
                    fail[v as usize] = fail_target;
                    let fail_match = self.nodes[fail_target as usize].match_idx;
                    if fail_match != 0 && !self.values[fail_match as usize].substr.is_empty() {
                        self.nodes[v as usize].fail = fail_target;
                    } else {
                        self.nodes[v as usize].fail = self.nodes[fail_target as usize].fail;
                    }
                } else {
                    self.nodes[u as usize].next[edge] = fail_target;
                }
            }
        }
    }

    pub fn match_str(&self, input: &str) -> Vec<u32> {
        let mut out = Vec::new();
        self.match_into(input, &mut out);
        out
    }

    pub fn match_into(&self, input: &str, out: &mut Vec<u32>) {
        let mut suffix_matches: Vec<&[u32]> = Vec::new();
        let mut substr_matches: Vec<&[u32]> = Vec::new();
        let mut full_match = true;
        let mut node_idx = 0usize;
        let bytes = input.as_bytes();

        for i in (0..bytes.len()).rev() {
            let edge = AC_CHARSET[bytes[i] as usize] as usize;
            let node = &self.nodes[node_idx];
            full_match = full_match && ((node.trie_edge_mask & (1u64 << edge)) != 0);
            node_idx = node.next[edge] as usize;
            let cur = &self.nodes[node_idx];

            if cur.fail != 0 {
                let mut f_idx = cur.fail as usize;
                while f_idx != 0 {
                    let f_node = &self.nodes[f_idx];
                    substr_matches.push(&self.values[f_node.match_idx as usize].substr);
                    f_idx = f_node.fail as usize;
                }
            }

            if cur.match_idx != 0 {
                let vals = &self.values[cur.match_idx as usize];
                if !vals.substr.is_empty() {
                    substr_matches.push(&vals.substr);
                }
                if i > 0 && full_match && bytes[i] == b'.' && !vals.domain.is_empty() {
                    suffix_matches.push(&vals.domain);
                }
            }
        }

        let end_node = &self.nodes[node_idx];
        if full_match && end_node.match_idx != 0 {
            let vals = &self.values[end_node.match_idx as usize];
            if !vals.domain.is_empty() {
                suffix_matches.push(&vals.domain);
            }
            if !vals.full.is_empty() {
                suffix_matches.push(&vals.full);
            }
        }

        // CompositeMatchesReverse(append(substrMatches, suffixMatches...)):
        // suffix_matches reversed first (`Full > exact Domain > deeper .Domain > shallower .Domain`),
        // followed by substr_matches reversed (`further-left Substr > earlier-right Substr`).
        for slice in suffix_matches.into_iter().rev() {
            out.extend_from_slice(slice);
        }
        for slice in substr_matches.into_iter().rev() {
            out.extend_from_slice(slice);
        }
        if !self.fallback_substrs.is_empty() {
            let lower = input.to_ascii_lowercase();
            for (pat, val) in &self.fallback_substrs {
                if lower.contains(pat.as_str()) {
                    out.push(*val);
                }
            }
        }
    }

    pub fn match_any(&self, input: &str) -> bool {
        let mut full_match = true;
        let mut node_idx = 0usize;
        let bytes = input.as_bytes();

        for i in (0..bytes.len()).rev() {
            let edge = AC_CHARSET[bytes[i] as usize] as usize;
            let node = &self.nodes[node_idx];
            full_match = full_match && ((node.trie_edge_mask & (1u64 << edge)) != 0);
            node_idx = node.next[edge] as usize;
            let cur = &self.nodes[node_idx];

            if cur.fail != 0 {
                return true;
            }
            if cur.match_idx != 0 {
                let vals = &self.values[cur.match_idx as usize];
                if !vals.substr.is_empty() {
                    return true;
                }
                if i > 0 && full_match && bytes[i] == b'.' && !vals.domain.is_empty() {
                    return true;
                }
            }
        }

        let end_node = &self.nodes[node_idx];
        if full_match && end_node.match_idx != 0 {
            let vals = &self.values[end_node.match_idx as usize];
            if !vals.full.is_empty() || !vals.domain.is_empty() || !vals.substr.is_empty() {
                return true;
            }
        }
        if !self.fallback_substrs.is_empty() {
            let lower = input.to_ascii_lowercase();
            if self
                .fallback_substrs
                .iter()
                .any(|(pat, _)| lower.contains(pat.as_str()))
            {
                return true;
            }
        }
        false
    }
}

// ============================================================================
// 2. Two-Level CHD Minimal Perfect Hash (`MphMatcherGroup`) via `ahash`
// ============================================================================

const PRIME_RK: u32 = 16_777_619;
const SEED_K1: u64 = 0x9e37_79b9_7f4a_7c15;
const SEED_K2: u64 = 0xf39c_c060_5ced_c834;
const SEED_K3: u64 = 0x1082_276b_f3a2_7251;

#[inline]
pub fn rolling_hash(mut hash: u32, input: &str) -> u32 {
    for &b in input.as_bytes().iter().rev() {
        hash = hash.wrapping_mul(PRIME_RK).wrapping_add(b as u32);
    }
    hash
}

#[inline]
fn seeded_mem_hash(seed: u32, s: &str) -> u32 {
    RandomState::with_seeds(seed as u64, SEED_K1, SEED_K2, SEED_K3).hash_one(s.as_bytes()) as u32
}

/// Strictly-greater power of two (`v <= 1 -> 1`, `2 -> 4`, `4 -> 8`, etc.), matching Go `nextPow2`
/// so `level1` load factor is always `<= 0.5`.
#[inline]
fn strictly_greater_pow2(v: usize) -> usize {
    if v <= 1 {
        1
    } else {
        (v + 1).next_power_of_two()
    }
}

#[derive(Clone, Default)]
struct MphRuleInfo {
    rolling_hash: u32,
    full_vals: Vec<u32>,
    domain_vals: Vec<u32>,
}

/// Pure-Rust two-level CHD minimal perfect hash matcher for `Full` and `Domain` rules
/// (`common/strmatcher/matchergroup_mph.go`), replacing Go's `unsafe` `//go:linkname runtime.strhash`
/// with hardware-accelerated safe `ahash::RandomState::with_seeds`.
#[derive(Clone)]
pub struct MphMatcherGroup {
    /// Index 0 is reserved for sentinel `""` (failed lookup).
    rules: Vec<Box<str>>,
    values: Vec<Box<[u32]>>,
    level0: Vec<u32>,
    level0_mask: u32,
    level1: Vec<u32>,
    level1_mask: u32,
    pending_build: Option<HashMap<String, (u32, MphRuleInfo)>>,
}

impl Default for MphMatcherGroup {
    fn default() -> Self {
        Self::new()
    }
}

impl MphMatcherGroup {
    pub fn new() -> Self {
        Self {
            rules: vec!["".into()],
            values: vec![Box::new([])],
            level0: Vec::new(),
            level0_mask: 0,
            level1: Vec::new(),
            level1_mask: 0,
            pending_build: Some(HashMap::new()),
        }
    }

    pub fn add_full(&mut self, pattern: &str, value: u32) {
        let lower = pattern.to_ascii_lowercase();
        self.add_pattern(0, "", &lower, MatchType::Full, value);
    }

    pub fn add_domain(&mut self, pattern: &str, value: u32) {
        let lower = pattern.to_ascii_lowercase();
        let h = self.add_pattern(0, "", &lower, MatchType::Domain, value);
        self.add_pattern(h, &lower, ".", MatchType::Domain, value);
    }

    pub fn add_matcher(&mut self, matcher: &Matcher, value: u32) -> V2Result<()> {
        match matcher {
            Matcher::Full(p) => self.add_full(p, value),
            Matcher::Domain(p) => self.add_domain(p, value),
            _ => {
                return Err(V2Error::config(
                    "MphMatcherGroup only accepts Full and Domain matchers",
                ))
            }
        }
        Ok(())
    }

    fn add_pattern(
        &mut self,
        suffix_hash: u32,
        suffix_pattern: &str,
        pattern: &str,
        match_type: MatchType,
        value: u32,
    ) -> u32 {
        let map = self
            .pending_build
            .get_or_insert_with(HashMap::new);
        let full_key = format!("{pattern}{suffix_pattern}");
        if let Some((_, info)) = map.get_mut(&full_key) {
            match match_type {
                MatchType::Full => info.full_vals.push(value),
                MatchType::Domain => info.domain_vals.push(value),
                _ => unreachable!(),
            }
            return info.rolling_hash;
        }

        let rh = rolling_hash(suffix_hash, pattern);
        let rule_idx = self.rules.len() as u32;
        self.rules.push(full_key.clone().into_boxed_str());
        self.values.push(Box::new([]));

        let mut info = MphRuleInfo {
            rolling_hash: rh,
            full_vals: Vec::new(),
            domain_vals: Vec::new(),
        };
        match match_type {
            MatchType::Full => info.full_vals.push(value),
            MatchType::Domain => info.domain_vals.push(value),
            _ => unreachable!(),
        }
        map.insert(full_key, (rule_idx, info));
        rh
    }

    /// Executes the Hash-Displace-Compress (CHD) algorithm to construct the two-level MPH table
    /// and releases temporary build metadata.
    pub fn build(&mut self) {
        let Some(mut map) = self.pending_build.take() else {
            return;
        };
        let rule_count = self.rules.len().saturating_sub(1);
        if rule_count == 0 {
            self.level0.clear();
            self.level1.clear();
            return;
        }

        let l0_len = strictly_greater_pow2(rule_count / 4);
        let mut l1_len = strictly_greater_pow2(rule_count).max(2);

        let mut rule_hashes = vec![0u32; self.rules.len()];
        for idx in 1..self.rules.len() {
            let key = &*self.rules[idx];
            if let Some((_, mut info)) = map.remove(key) {
                rule_hashes[idx] = info.rolling_hash;
                info.full_vals.extend(info.domain_vals);
                self.values[idx] = info.full_vals.into_boxed_slice();
            } else {
                // Recompute hash for rules already committed by an earlier `build()` call.
                let mut rh = 0u32;
                for &b in key.as_bytes().iter().rev() {
                    rh = rh.wrapping_mul(PRIME_RK).wrapping_add(u32::from(b));
                }
                rule_hashes[idx] = rh;
            }
        }
        drop(map);

        self.level0 = vec![0u32; l0_len];
        self.level0_mask = (l0_len - 1) as u32;

        let mut buckets: Vec<Vec<u32>> = vec![Vec::new(); l0_len];
        for (rule_idx, &rh) in rule_hashes.iter().enumerate().skip(1) {
            let b_idx = (rh & self.level0_mask) as usize;
            buckets[b_idx].push(rule_idx as u32);
        }

        let mut bucket_order: Vec<usize> = (0..l0_len).collect();
        bucket_order.sort_by(|&a, &b| buckets[b].len().cmp(&buckets[a].len()));

        'resize: loop {
            self.level1 = vec![0u32; l1_len];
            self.level1_mask = (l1_len - 1) as u32;
            let mut occupied = vec![false; l1_len];
            let mut placed_slots: Vec<usize> = Vec::with_capacity(8);

            for &bucket_idx in &bucket_order {
                let bucket = &buckets[bucket_idx];
                if bucket.is_empty() {
                    continue;
                }
                let mut seed: u32 = 0;
                loop {
                    placed_slots.clear();
                    let mut collision = false;
                    for &rule_idx in bucket {
                        let slot = (seeded_mem_hash(seed, &self.rules[rule_idx as usize])
                            & self.level1_mask) as usize;
                        if occupied[slot] {
                            collision = true;
                            break;
                        }
                        occupied[slot] = true;
                        self.level1[slot] = rule_idx;
                        placed_slots.push(slot);
                    }

                    if !collision {
                        self.level0[bucket_idx] = seed;
                        break;
                    }

                    for &slot in &placed_slots {
                        occupied[slot] = false;
                        self.level1[slot] = 0;
                    }
                    seed = seed.wrapping_add(1);
                    if seed > 65_536 {
                        l1_len *= 2;
                        continue 'resize;
                    }
                }
            }
            break;
        }
    }

    #[inline]
    pub fn lookup(&self, rolling_hash_val: u32, sub: &str) -> u32 {
        if self.level0.is_empty() || self.level1.is_empty() {
            return 0;
        }
        let seed = self.level0[(rolling_hash_val & self.level0_mask) as usize];
        let idx = self.level1[(seeded_mem_hash(seed, sub) & self.level1_mask) as usize];
        if &*self.rules[idx as usize] == sub {
            idx
        } else {
            0
        }
    }

    /// Zero-allocation single-pass right-to-left domain lookup (`Full > deeper Domain > shallower Domain`).
    pub fn match_domain(&self, input: &str, out: &mut Vec<u32>) {
        if self.level0.is_empty() {
            return;
        }
        let normalized: Cow<'_, str> = if input.bytes().any(|b| b.is_ascii_uppercase()) {
            Cow::Owned(input.to_ascii_lowercase())
        } else {
            Cow::Borrowed(input)
        };
        let s = normalized.as_ref();
        let bytes = s.as_bytes();

        let mut matched_slices: Vec<&[u32]> = Vec::new();
        let mut h: u32 = 0;
        for i in (0..bytes.len()).rev() {
            h = h.wrapping_mul(PRIME_RK).wrapping_add(bytes[i] as u32);
            if bytes[i] == b'.' {
                let idx = self.lookup(h, &s[i..]);
                if idx != 0 {
                    matched_slices.push(&self.values[idx as usize]);
                }
            }
        }
        let idx = self.lookup(h, s);
        if idx != 0 {
            matched_slices.push(&self.values[idx as usize]);
        }

        for slice in matched_slices.into_iter().rev() {
            out.extend_from_slice(slice);
        }
    }

    pub fn match_str(&self, input: &str) -> Vec<u32> {
        let mut out = Vec::new();
        self.match_domain(input, &mut out);
        out
    }

    pub fn match_any(&self, input: &str) -> bool {
        if self.level0.is_empty() {
            return false;
        }
        let normalized: Cow<'_, str> = if input.bytes().any(|b| b.is_ascii_uppercase()) {
            Cow::Owned(input.to_ascii_lowercase())
        } else {
            Cow::Borrowed(input)
        };
        let s = normalized.as_ref();
        let bytes = s.as_bytes();
        let mut h: u32 = 0;
        for i in (0..bytes.len()).rev() {
            h = h.wrapping_mul(PRIME_RK).wrapping_add(bytes[i] as u32);
            if bytes[i] == b'.' && self.lookup(h, &s[i..]) != 0 {
                return true;
            }
        }
        self.lookup(h, s) != 0
    }
}

// ============================================================================
// 3. Composite `MphIndexMatcher` (`Full > Domain > Substr > Regex`)
// ============================================================================

/// High-throughput composite index matcher combining `MphMatcherGroup` (`Full` + `Domain`),
/// `AcAutomatonMatcherGroup` (`Substr`), and `Regex` evaluation (`common/strmatcher/indexmatcher_mph.go`).
#[derive(Clone, Default)]
pub struct MphIndexMatcher {
    count: u32,
    mph: Option<MphMatcherGroup>,
    ac: Option<AcAutomatonMatcherGroup>,
    regexes: Vec<(Regex, u32)>,
}

impl MphIndexMatcher {
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub fn size(&self) -> u32 {
        self.count
    }

    /// Registers a `Matcher` and returns its non-zero 1-based rule index.
    pub fn add(&mut self, matcher: Matcher) -> u32 {
        self.count += 1;
        let idx = self.count;
        match matcher {
            Matcher::Full(p) => {
                self.mph
                    .get_or_insert_with(MphMatcherGroup::new)
                    .add_full(&p, idx);
            }
            Matcher::Domain(p) => {
                self.mph
                    .get_or_insert_with(MphMatcherGroup::new)
                    .add_domain(&p, idx);
            }
            Matcher::Substr(p) => {
                self.ac
                    .get_or_insert_with(AcAutomatonMatcherGroup::new)
                    .add_substr(&p, idx);
            }
            Matcher::Regex(re) => {
                self.regexes.push((re, idx));
            }
        }
        idx
    }

    pub fn build(&mut self) {
        if let Some(mph) = &mut self.mph {
            mph.build();
        }
        if let Some(ac) = &mut self.ac {
            ac.build();
        }
    }

    pub fn match_str(&self, input: &str) -> Vec<u32> {
        let mut out = Vec::new();
        if let Some(mph) = &self.mph {
            mph.match_domain(input, &mut out);
        }
        if let Some(ac) = &self.ac {
            ac.match_into(input, &mut out);
        }
        for (re, idx) in &self.regexes {
            if re.is_match(input) {
                out.push(*idx);
            }
        }
        out
    }

    pub fn match_any(&self, input: &str) -> bool {
        if self.mph.as_ref().is_some_and(|m| m.match_any(input)) {
            return true;
        }
        if self.ac.as_ref().is_some_and(|a| a.match_any(input)) {
            return true;
        }
        self.regexes.iter().any(|(re, _)| re.is_match(input))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basic_matchers_and_idn_punycode() {
        let full = Matcher::new(MatchType::Full, "v2fly.org").unwrap();
        assert!(full.matches("v2fly.org"));
        assert!(!full.matches("www.v2fly.org"));
        assert_eq!(full.to_string(), "full:v2fly.org");

        let dom = Matcher::new(MatchType::Domain, "V2Fly.ORG").unwrap();
        assert_eq!(dom.pattern(), "v2fly.org");
        assert!(dom.matches("v2fly.org"));
        assert!(dom.matches("api.v2fly.org"));
        assert!(dom.matches("API.V2FLY.ORG"));
        assert!(!dom.matches("notv2fly.org"));

        let idn = Matcher::new(MatchType::Domain, "例子.测试").unwrap();
        assert_eq!(idn.pattern(), "xn--fsqu00a.xn--0zwm56d");
        assert!(idn.matches("sub.xn--fsqu00a.xn--0zwm56d"));

        let sub = Matcher::new(MatchType::Substr, "google").unwrap();
        assert!(sub.matches("mail.google.com"));
        assert!(!sub.matches("gstatic.com"));

        let re = Matcher::new(MatchType::Regex, r"^cdn-\d+\.example\.com$").unwrap();
        assert!(re.matches("cdn-42.example.com"));
        assert!(!re.matches("cdn-abc.example.com"));
    }

    #[test]
    fn ac_automaton_priority_and_fail_path_compression() {
        let mut ac = AcAutomatonMatcherGroup::new();
        ac.add_domain("com", 10);
        ac.add_domain("example.com", 20);
        ac.add_full("www.example.com", 30);
        ac.add_substr("example", 40);
        ac.add_substr("www", 50);
        ac.build();

        // Priority contract: Full (30) > deeper Domain (20) > shallower Domain (10) > further-left Substr (50) > earlier Substr (40)
        assert_eq!(ac.match_str("www.example.com"), vec![30, 20, 10, 50, 40]);
        assert!(ac.match_any("www.example.com"));

        // Non-full match that traverses fail edges still finds Substr but NOT Full or Domain!
        assert_eq!(ac.match_str("www.example.org"), vec![50, 40]);
        assert_eq!(ac.match_str("notexample.com"), vec![10, 40]);
        assert!(!ac.match_any("unrelated.net"));
    }

    #[test]
    fn mph_matcher_group_large_geosite_scale_zero_false_positives() {
        let mut mph = MphMatcherGroup::new();
        mph.add_domain("com", 1);
        mph.add_domain("google.com", 2);
        mph.add_domain("mail.google.com", 3);
        mph.add_full("mail.google.com", 4);

        // Add 2,000 synthetic domain rules to stress two-level CHD bucket displacement
        for i in 0..2000u32 {
            mph.add_domain(&format!("node-{i}.cluster.internal"), 100 + i);
        }
        mph.build();

        // Full (4) > exact Domain (3) > parent Domain (2) > TLD Domain (1)
        assert_eq!(mph.match_str("mail.google.com"), vec![4, 3, 2, 1]);
        assert_eq!(mph.match_str("DOCS.GOOGLE.COM"), vec![2, 1]);
        assert_eq!(mph.match_str("badgoogle.com"), vec![1]);
        assert!(!mph.match_any("unknown.org"));

        for i in [0u32, 17, 512, 1024, 1999] {
            assert_eq!(
                mph.match_str(&format!("pod.node-{i}.cluster.internal")),
                vec![100 + i]
            );
        }
    }

    #[test]
    fn mph_index_matcher_end_to_end_priority() {
        let mut idx = MphIndexMatcher::new();
        let id_re = idx.add(Matcher::regex(r".*\.example\.com$").unwrap());
        let id_sub = idx.add(Matcher::substr("example"));
        let id_dom = idx.add(Matcher::domain("example.com").unwrap());
        let id_full = idx.add(Matcher::full("api.example.com"));
        idx.build();

        assert_eq!(idx.size(), 4);
        assert_eq!(
            idx.match_str("api.example.com"),
            vec![id_full, id_dom, id_sub, id_re]
        );
    }
}
