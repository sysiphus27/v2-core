use ahash::AHashMap;
use parking_lot::Mutex;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use v2ray_common::{V2Error, V2Result};
use v2ray_core::{FakeDnsEngine, Feature};
use v2ray_proto::v2ray::core::app::dns::fakedns::{
    FakeDnsPool as ProtoFakeDnsPool, FakeDnsPoolMulti as ProtoFakeDnsPoolMulti,
};

pub const DEFAULT_IPV4_FAKE_POOL: &str = "198.18.0.0/15";
pub const DEFAULT_IPV6_FAKE_POOL: &str = "fc00::/18";
pub const DEFAULT_FAKE_LRU_SIZE: i64 = 65_535;

const NIL: u32 = u32::MAX;

struct Slot {
    domain: Arc<str>,
    ip_bits: u128,
    prev: u32,
    next: u32,
}

/// Zero-`unsafe`, slab-backed $O(1)$ bidirectional LRU mapping `domain <-> u128 IP bits`.
///
/// Fixes Go `common/cache/lru.go` where updating an existing domain with a new IP left a stale
/// reverse entry in `valueToElement`!
pub struct SlabBiLru {
    cap: usize,
    slots: Vec<Slot>,
    head: u32,
    tail: u32,
    by_domain: AHashMap<Arc<str>, u32>,
    by_ip: AHashMap<u128, u32>,
}

impl SlabBiLru {
    pub fn new(cap: usize) -> Self {
        assert!(cap >= 1, "SlabBiLru capacity must be >= 1");
        Self {
            cap,
            slots: Vec::with_capacity(cap.min(4096)),
            head: NIL,
            tail: NIL,
            by_domain: AHashMap::with_capacity(cap.min(4096)),
            by_ip: AHashMap::with_capacity(cap.min(4096)),
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.slots.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    #[inline]
    pub fn capacity(&self) -> usize {
        self.cap
    }

    /// Forward lookup (`domain -> ip_bits`): refreshes recency by promoting slot to `head`.
    pub fn get_ip(&mut self, domain: &str) -> Option<u128> {
        let &idx = self.by_domain.get(domain)?;
        self.promote(idx);
        Some(self.slots[idx as usize].ip_bits)
    }

    /// Reverse lookup (`ip_bits -> domain`): ALSO refreshes recency so active connections
    /// sniffing FakeDNS virtual IPs are never prematurely evicted!
    pub fn get_domain(&mut self, ip_bits: u128) -> Option<Arc<str>> {
        let &idx = self.by_ip.get(&ip_bits)?;
        self.promote(idx);
        Some(Arc::clone(&self.slots[idx as usize].domain))
    }

    #[inline]
    pub fn is_ip_occupied(&self, ip_bits: u128) -> bool {
        self.by_ip.contains_key(&ip_bits)
    }

    pub fn put(&mut self, domain: Arc<str>, ip_bits: u128) {
        // Case 1: `domain` already exists -> update IP and purge old reverse index!
        if let Some(&idx) = self.by_domain.get(domain.as_ref()) {
            let old_ip = std::mem::replace(&mut self.slots[idx as usize].ip_bits, ip_bits);
            if old_ip != ip_bits {
                self.by_ip.remove(&old_ip);
                // If `ip_bits` belonged to another slot, evict/rebind cleanly.
                if let Some(&other_idx) = self.by_ip.get(&ip_bits) {
                    if other_idx != idx {
                        let other_dom = Arc::clone(&self.slots[other_idx as usize].domain);
                        self.by_domain.remove(&other_dom);
                    }
                }
                self.by_ip.insert(ip_bits, idx);
            }
            self.promote(idx);
            return;
        }

        // Case 1b: `ip_bits` already mapped to an older domain -> overwrite that slot directly.
        if let Some(&existing_idx) = self.by_ip.get(&ip_bits) {
            let old_dom =
                std::mem::replace(&mut self.slots[existing_idx as usize].domain, Arc::clone(&domain));
            self.by_domain.remove(&old_dom);
            self.by_domain.insert(domain, existing_idx);
            self.promote(existing_idx);
            return;
        }

        // Case 2: Allocate new slot or recycle LRU `tail` victim.
        let idx = if self.slots.len() < self.cap {
            let id = self.slots.len() as u32;
            self.slots.push(Slot {
                domain: Arc::clone(&domain),
                ip_bits,
                prev: NIL,
                next: NIL,
            });
            id
        } else {
            let victim = self.tail;
            debug_assert_ne!(victim, NIL);
            self.detach(victim);
            let slot = &mut self.slots[victim as usize];
            self.by_domain.remove(&slot.domain);
            self.by_ip.remove(&slot.ip_bits);
            slot.domain = Arc::clone(&domain);
            slot.ip_bits = ip_bits;
            victim
        };

        self.by_domain.insert(domain, idx);
        self.by_ip.insert(ip_bits, idx);
        self.attach_front(idx);
    }

    #[inline]
    fn promote(&mut self, idx: u32) {
        if self.head != idx {
            self.detach(idx);
            self.attach_front(idx);
        }
    }

    fn detach(&mut self, idx: u32) {
        let prev = self.slots[idx as usize].prev;
        let next = self.slots[idx as usize].next;

        if prev != NIL {
            self.slots[prev as usize].next = next;
        } else {
            self.head = next;
        }

        if next != NIL {
            self.slots[next as usize].prev = prev;
        } else {
            self.tail = prev;
        }

        self.slots[idx as usize].prev = NIL;
        self.slots[idx as usize].next = NIL;
    }

    fn attach_front(&mut self, idx: u32) {
        self.slots[idx as usize].prev = NIL;
        self.slots[idx as usize].next = self.head;

        if self.head != NIL {
            self.slots[self.head as usize].prev = idx;
        } else {
            self.tail = idx;
        }
        self.head = idx;
    }
}

// ============================================================================
// Fixed-Width `u128` Single-Subnet `FakeDnsHolder`
// ============================================================================

/// Single CIDR virtual IP pool backed by native fixed-width `u128` arithmetic and `SlabBiLru`.
///
/// Eliminates Go's `math/big.Int.Bytes()` leading-`0x00` byte stripping bug on subnets starting
/// with zero octets (such as `0.18.0.0/16` or `00fd::/18`).
pub struct FakeDnsHolder {
    cidr_text: String,
    is_v6: bool,
    start_ip: u128,
    end_ip: u128,
    inner: Mutex<(u128, SlabBiLru)>,
}

impl FakeDnsHolder {
    pub fn default_v4() -> V2Result<Self> {
        Self::new(DEFAULT_IPV4_FAKE_POOL, DEFAULT_FAKE_LRU_SIZE as usize)
    }

    pub fn from_proto(cfg: &ProtoFakeDnsPool) -> V2Result<Self> {
        let cidr = if cfg.ip_pool.trim().is_empty() {
            DEFAULT_IPV4_FAKE_POOL
        } else {
            cfg.ip_pool.trim()
        };
        let lru_size = if cfg.lru_size <= 0 {
            return Err(V2Error::config(format!(
                "invalid FakeDNS lruSize `{}` (must be > 0)",
                cfg.lru_size
            )));
        } else {
            usize::try_from(cfg.lru_size)
                .map_err(|_| V2Error::config("FakeDNS lruSize overflows usize"))?
        };
        Self::new(cidr, lru_size)
    }

    pub fn new(cidr: &str, lru_size: usize) -> V2Result<Self> {
        if lru_size == 0 {
            return Err(V2Error::config("FakeDNS lruSize must be >= 1"));
        }
        let (ip_str, prefix_str) = cidr.trim().split_once('/').ok_or_else(|| {
            V2Error::config(format!("invalid FakeDNS CIDR `{cidr}`: missing `/prefix`"))
        })?;
        let ip: IpAddr = ip_str
            .trim()
            .parse()
            .map_err(|_| V2Error::config(format!("invalid IP in FakeDNS CIDR `{cidr}`")))?;
        let prefix: u32 = prefix_str
            .trim()
            .parse()
            .map_err(|_| V2Error::config(format!("invalid prefix in FakeDNS CIDR `{cidr}`")))?;

        let (is_v6, initial_cursor, start_ip, end_ip, host_bits) = match ip {
            IpAddr::V4(v4) => {
                if prefix > 32 {
                    return Err(V2Error::config(format!(
                        "IPv4 FakeDNS prefix `{prefix}` > 32"
                    )));
                }
                let raw = u128::from(v4.to_bits());
                let host_bits = 32 - prefix;
                let (lo, hi) = if prefix == 0 {
                    (0u128, u128::from(u32::MAX))
                } else if prefix == 32 {
                    (raw, raw)
                } else {
                    let mask32 = !0u32 << host_bits;
                    let lo32 = (v4.to_bits()) & mask32;
                    let hi32 = lo32 | !mask32;
                    (u128::from(lo32), u128::from(hi32))
                };
                (false, raw, lo, hi, host_bits)
            }
            IpAddr::V6(v6) => {
                if prefix > 128 {
                    return Err(V2Error::config(format!(
                        "IPv6 FakeDNS prefix `{prefix}` > 128"
                    )));
                }
                let raw = v6.to_bits();
                let host_bits = 128 - prefix;
                let (lo, hi) = if prefix == 0 {
                    (0u128, u128::MAX)
                } else if prefix == 128 {
                    (raw, raw)
                } else {
                    let mask = !0u128 << host_bits;
                    let lo = raw & mask;
                    let hi = lo | !mask;
                    (lo, hi)
                };
                (true, raw, lo, hi, host_bits)
            }
        };

        // Capacity termination invariant (Go `math.Log2(float64(lruSize)) >= float64(rooms)`):
        // total addresses in subnet (`2^host_bits`) MUST strictly exceed `lru_size`!
        let lru_u128 = lru_size as u128;
        let capacity_ok = if host_bits == 128 {
            true
        } else {
            lru_u128 < (1u128 << host_bits)
        };
        if !capacity_ok {
            return Err(V2Error::config(format!(
                "FakeDNS lruSize ({lru_size}) must be strictly smaller than subnet `{cidr}` size (2^{host_bits})"
            )));
        }

        let canonical_cidr = if is_v6 {
            format!("{}/{}", Ipv6Addr::from_bits(start_ip), prefix)
        } else {
            format!("{}/{}", Ipv4Addr::from_bits(start_ip as u32), prefix)
        };

        // Ensure cursor begins inside `[start_ip, end_ip]` (matching Go `currentIP` starting at `ipaddr`).
        let cursor = initial_cursor.clamp(start_ip, end_ip);

        Ok(Self {
            cidr_text: canonical_cidr,
            is_v6,
            start_ip,
            end_ip,
            inner: Mutex::new((cursor, SlabBiLru::new(lru_size))),
        })
    }

    #[inline]
    pub fn is_ipv6(&self) -> bool {
        self.is_v6
    }

    #[inline]
    pub fn canonical_cidr(&self) -> &str {
        &self.cidr_text
    }

    #[inline]
    pub fn range_bounds(&self) -> (bool, u128, u128) {
        (self.is_v6, self.start_ip, self.end_ip)
    }

    pub fn overlaps(&self, other: &Self) -> bool {
        self.is_v6 == other.is_v6
            && self.start_ip <= other.end_ip
            && other.start_ip <= self.end_ip
    }

    pub fn allocate(&self, domain: &str) -> IpAddr {
        let norm = domain.trim_end_matches('.');
        let mut guard = self.inner.lock();
        if let Some(existing_bits) = guard.1.get_ip(norm) {
            return self.bits_to_ip(existing_bits);
        }

        // Guaranteed to terminate in at most `lru_size + 1` steps because `lru_size < subnet_size`!
        let chosen_bits = loop {
            let cur = guard.0;
            guard.0 = if cur >= self.end_ip {
                self.start_ip
            } else {
                cur + 1
            };
            if !guard.1.is_ip_occupied(cur) {
                break cur;
            }
        };

        guard.1.put(Arc::from(norm), chosen_bits);
        self.bits_to_ip(chosen_bits)
    }

    #[inline]
    fn bits_to_ip(&self, bits: u128) -> IpAddr {
        if self.is_v6 {
            IpAddr::V6(Ipv6Addr::from_bits(bits))
        } else {
            IpAddr::V4(Ipv4Addr::from_bits(bits as u32))
        }
    }

    #[inline]
    fn ip_to_matching_bits(&self, ip: IpAddr) -> Option<u128> {
        match (self.is_v6, ip) {
            (false, IpAddr::V4(v4)) => Some(u128::from(v4.to_bits())),
            (false, IpAddr::V6(v6)) => v6.to_ipv4_mapped().map(|v4| u128::from(v4.to_bits())),
            (true, IpAddr::V6(v6)) if v6.to_ipv4_mapped().is_none() => Some(v6.to_bits()),
            _ => None,
        }
    }
}

impl Feature for FakeDnsHolder {
    fn name(&self) -> &'static str {
        "fakedns-holder"
    }
}

impl FakeDnsEngine for FakeDnsHolder {
    fn get_fake_ip_for_domain(&self, domain: &str) -> Vec<IpAddr> {
        vec![self.allocate(domain)]
    }

    fn get_fake_ip_for_domain3(&self, domain: &str, ipv4: bool, ipv6: bool) -> Vec<IpAddr> {
        if (self.is_v6 && ipv6) || (!self.is_v6 && ipv4) {
            vec![self.allocate(domain)]
        } else {
            Vec::new()
        }
    }

    fn get_domain_from_fake_dns(&self, ip: IpAddr) -> Option<Arc<str>> {
        let bits = self.ip_to_matching_bits(ip)?;
        if bits < self.start_ip || bits > self.end_ip {
            return None;
        }
        self.inner.lock().1.get_domain(bits)
    }

    fn is_ip_in_ip_pool(&self, ip: IpAddr) -> bool {
        let Some(bits) = self.ip_to_matching_bits(ip) else {
            return false;
        };
        bits >= self.start_ip && bits <= self.end_ip
    }
}

// ============================================================================
// Multi-Pool Non-Overlapping Aggregator (`MultiFakeDnsPool`)
// ============================================================================

#[derive(Default, Clone)]
pub struct MultiFakeDnsPool {
    pools: Vec<Arc<FakeDnsHolder>>,
}

impl MultiFakeDnsPool {
    pub fn new() -> Self {
        Self { pools: Vec::new() }
    }

    pub fn default_dual_stack() -> V2Result<Self> {
        let mut multi = Self::new();
        multi.add_pool(&ProtoFakeDnsPool {
            ip_pool: DEFAULT_IPV4_FAKE_POOL.to_owned(),
            lru_size: DEFAULT_FAKE_LRU_SIZE,
        })?;
        multi.add_pool(&ProtoFakeDnsPool {
            ip_pool: DEFAULT_IPV6_FAKE_POOL.to_owned(),
            lru_size: DEFAULT_FAKE_LRU_SIZE,
        })?;
        Ok(multi)
    }

    pub fn from_proto(cfg: &ProtoFakeDnsPoolMulti) -> V2Result<Self> {
        let mut multi = Self::new();
        for p in &cfg.pools {
            multi.add_pool(p)?;
        }
        Ok(multi)
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.pools.is_empty()
    }

    #[inline]
    pub fn pools(&self) -> &[Arc<FakeDnsHolder>] {
        &self.pools
    }

    /// Add a pool to this aggregator: deduplicates identical CIDRs and rejects overlapping subnets!
    pub fn add_pool(&mut self, cfg: &ProtoFakeDnsPool) -> V2Result<Arc<FakeDnsHolder>> {
        let candidate = FakeDnsHolder::from_proto(cfg)?;
        for existing in &self.pools {
            if existing.canonical_cidr() == candidate.canonical_cidr() {
                return Ok(Arc::clone(existing));
            }
            if existing.overlaps(&candidate) {
                return Err(V2Error::config(format!(
                    "FakeDNS pool `{}` overlaps with existing pool `{}`",
                    candidate.canonical_cidr(),
                    existing.canonical_cidr()
                )));
            }
        }
        let arc = Arc::new(candidate);
        self.pools.push(Arc::clone(&arc));
        Ok(arc)
    }

    /// Register all pools from `cfg` into `self` (deduplicating shared pools across NameServers)
    /// and return a sub-view `MultiFakeDnsPool` containing just `cfg`'s pools.
    pub fn add_pool_multi(&mut self, cfg: &ProtoFakeDnsPoolMulti) -> V2Result<Self> {
        let mut sub = Self::new();
        for p in &cfg.pools {
            let shared = self.add_pool(p)?;
            sub.pools.push(shared);
        }
        Ok(sub)
    }
}

impl Feature for MultiFakeDnsPool {
    fn name(&self) -> &'static str {
        "fakedns-holder-multi"
    }
}

impl FakeDnsEngine for MultiFakeDnsPool {
    fn get_fake_ip_for_domain(&self, domain: &str) -> Vec<IpAddr> {
        let mut out = Vec::with_capacity(self.pools.len());
        for p in &self.pools {
            out.extend(p.get_fake_ip_for_domain(domain));
        }
        out
    }

    fn get_fake_ip_for_domain3(&self, domain: &str, ipv4: bool, ipv6: bool) -> Vec<IpAddr> {
        let mut out = Vec::with_capacity(self.pools.len());
        for p in &self.pools {
            out.extend(p.get_fake_ip_for_domain3(domain, ipv4, ipv6));
        }
        out
    }

    fn get_domain_from_fake_dns(&self, ip: IpAddr) -> Option<Arc<str>> {
        for p in &self.pools {
            if let Some(d) = p.get_domain_from_fake_dns(ip) {
                return Some(d);
            }
        }
        None
    }

    fn is_ip_in_ip_pool(&self, ip: IpAddr) -> bool {
        self.pools.iter().any(|p| p.is_ip_in_ip_pool(ip))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn u128_fakedns_preserves_leading_zero_octets_and_wraps_around_cleanly() {
        // Subnets starting with `0x00` bytes (`0.18.0.0/29` and `00fd::/125`) crashed/returned nil
        // in Go `fakedns/fake.go:121` because `big.Int.Bytes()` strips leading `0x00` bytes!
        let v4_zero = FakeDnsHolder::new("0.18.0.0/29", 4).expect("8 IPs > lru 4");
        let ip4 = v4_zero.allocate("leading-zero-v4.test");
        assert_eq!(ip4, "0.18.0.0".parse::<IpAddr>().unwrap());
        assert_eq!(
            v4_zero.get_domain_from_fake_dns(ip4).as_deref(),
            Some("leading-zero-v4.test")
        );

        let v6_zero = FakeDnsHolder::new("00fd::/125", 4).expect("8 IPs > lru 4");
        let ip6 = v6_zero.allocate("leading-zero-v6.test");
        assert_eq!(ip6, "00fd::".parse::<IpAddr>().unwrap());
        assert_eq!(
            v6_zero.get_domain_from_fake_dns(ip6).as_deref(),
            Some("leading-zero-v6.test")
        );

        // Enforce `lru_size < subnet_size` invariant (8 IPs with lru_size = 8 MUST be rejected).
        assert!(FakeDnsHolder::new("198.18.0.0/29", 8).is_err());
    }

    #[test]
    fn slab_bi_lru_eviction_reverse_promotion_and_stale_ip_cleanup() {
        // 1. Direct `SlabBiLru` test for Go's stale reverse-index bug:
        let mut lru = SlabBiLru::new(2);
        lru.put(Arc::from("a.test"), 100);
        // Updating `a.test` to IP `200` MUST purge old IP `100` from reverse index `by_ip`!
        lru.put(Arc::from("a.test"), 200);
        assert_eq!(lru.get_ip("a.test"), Some(200));
        assert_eq!(lru.get_domain(100), None);
        assert_eq!(lru.get_domain(200).as_deref(), Some("a.test"));

        // 2. Reverse-lookup recency promotion & wraparound allocation on a 4-IP `/30` subnet (`lru_size = 2`):
        let pool = FakeDnsHolder::new("198.18.0.0/30", 2).unwrap(); // 198.18.0.0 ..= 198.18.0.3
        let ip_a = pool.allocate("a.example"); // 198.18.0.0
        let ip_b = pool.allocate("b.example"); // 198.18.0.1
        assert_eq!(ip_a, "198.18.0.0".parse::<IpAddr>().unwrap());
        assert_eq!(ip_b, "198.18.0.1".parse::<IpAddr>().unwrap());

        // Reverse-sniffing `ip_a` promotes `a.example` to MRU head, making `b.example` the LRU tail victim!
        assert_eq!(
            pool.get_domain_from_fake_dns(ip_a).as_deref(),
            Some("a.example")
        );

        // Allocate `c.example` -> evicts `b.example`!
        let ip_c = pool.allocate("c.example"); // 198.18.0.2
        assert_eq!(ip_c, "198.18.0.2".parse::<IpAddr>().unwrap());
        assert!(pool.get_domain_from_fake_dns(ip_b).is_none());
        assert_eq!(
            pool.get_domain_from_fake_dns(ip_a).as_deref(),
            Some("a.example")
        );

        // Allocate `d.example` (`198.18.0.3`, evicts `c.example`) then `e.example` (wraps cursor around,
        // skips occupied `198.18.0.0` (`a.example` if promoted) and picks `198.18.0.1`!).
        let _ip_d = pool.allocate("d.example"); // 198.18.0.3 (evicts c.example; LRU is now a.example)
        // Promote `ip_a` again so `ip_a` (`198.18.0.0`) stays occupied when cursor wraps to `198.18.0.0`!
        assert_eq!(
            pool.get_domain_from_fake_dns(ip_a).as_deref(),
            Some("a.example")
        );
        let ip_e = pool.allocate("e.example"); // cursor wraps to .0 (occupied by a.example!) -> skips to .1!
        assert_eq!(ip_e, "198.18.0.1".parse::<IpAddr>().unwrap());

        // 3. MultiFakeDnsPool overlap detection:
        let mut multi = MultiFakeDnsPool::default_dual_stack().unwrap();
        assert_eq!(multi.get_fake_ip_for_domain("dual.test").len(), 2);
        // Overlapping `198.18.1.0/24` inside `198.18.0.0/15` MUST error!
        assert!(multi
            .add_pool(&ProtoFakeDnsPool {
                ip_pool: "198.18.1.0/24".to_owned(),
                lru_size: 100,
            })
            .is_err());
    }
}
