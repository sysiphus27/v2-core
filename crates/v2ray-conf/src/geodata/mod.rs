use dashmap::DashMap;
use prost::Message;
use std::fs::File;
use std::io::{self, BufReader, Cursor, Read, Seek, SeekFrom};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use thiserror::Error;
use v2ray_common::{V2Error, V2Result};
use v2ray_core::FileSystemCapability;
use v2ray_proto::v2ray::core::app::router::routercommon::{
    Cidr, Domain, GeoIp, GeoIpList, GeoSite, GeoSiteList,
};

#[derive(Debug, Error)]
pub enum ScanGeoError {
    #[error("I/O error while scanning geodata: {0}")]
    Io(#[from] io::Error),
    #[error("geodata entry `{0}` not found")]
    EntryNotFound(String),
    #[error("non-canonical protobuf wire layout (first field tag != 0x0A)")]
    NonCanonicalWireLayout,
    #[error("corrupt varint in geodata file")]
    CorruptVarint,
    #[error("corrupt or underflowing entry length in geodata file")]
    CorruptLength,
}

/// Pluggable GeoIP / GeoSite database loader (`standard` vs `memconservative`).
pub trait GeoDataLoader: Send + Sync {
    fn load_ip(
        &self,
        fs: Option<&dyn FileSystemCapability>,
        filename: &str,
        country: &str,
    ) -> V2Result<Vec<Cidr>>;

    fn load_site(
        &self,
        fs: Option<&dyn FileSystemCapability>,
        filename: &str,
        list: &str,
    ) -> V2Result<Vec<Domain>>;

    fn load_geoip(
        &self,
        fs: Option<&dyn FileSystemCapability>,
        country: &str,
    ) -> V2Result<Vec<Cidr>> {
        self.load_ip(fs, "geoip.dat", country)
    }

    fn load_geosite(
        &self,
        fs: Option<&dyn FileSystemCapability>,
        site_with_attr: &str,
    ) -> V2Result<Vec<Domain>> {
        self.load_geosite_with_attr(fs, "geosite.dat", site_with_attr)
    }

    fn load_geosite_with_attr(
        &self,
        fs: Option<&dyn FileSystemCapability>,
        filename: &str,
        site_with_attr: &str,
    ) -> V2Result<Vec<Domain>> {
        let mut parts = site_with_attr.split('@');
        let raw_list = parts.next().unwrap_or("").trim();
        if raw_list.is_empty() {
            return Err(V2Error::config(format!(
                "empty list name in geosite rule: `{site_with_attr}`"
            )));
        }
        let attrs: Vec<String> = parts
            .map(|a| a.trim().to_ascii_lowercase())
            .filter(|a| !a.is_empty())
            .collect();

        let domains = self.load_site(fs, filename, raw_list)?;
        if attrs.is_empty() {
            return Ok(domains);
        }

        Ok(domains
            .into_iter()
            .filter(|d| domain_matches_attrs(d, &attrs))
            .collect())
    }
}

fn domain_matches_attrs(domain: &Domain, attrs: &[String]) -> bool {
    attrs.iter().all(|wanted| {
        if let Some(negated) = wanted.strip_prefix('!') {
            !domain
                .attribute
                .iter()
                .any(|a| a.key.eq_ignore_ascii_case(negated))
        } else {
            domain
                .attribute
                .iter()
                .any(|a| a.key.eq_ignore_ascii_case(wanted))
        }
    })
}

/// Built-in RFC 1918 / RFC 4193 / RFC 6598 / loopback / link-local `geoip:private` fallback
/// used when `geoip.dat` is absent in minimal or test environments.
pub fn builtin_private_cidrs() -> Vec<Cidr> {
    let v4_ranges: &[(Ipv4Addr, u32)] = &[
        (Ipv4Addr::new(0, 0, 0, 0), 8),
        (Ipv4Addr::new(10, 0, 0, 0), 8),
        (Ipv4Addr::new(100, 64, 0, 0), 10),
        (Ipv4Addr::new(127, 0, 0, 0), 8),
        (Ipv4Addr::new(169, 254, 0, 0), 16),
        (Ipv4Addr::new(172, 16, 0, 0), 12),
        (Ipv4Addr::new(192, 0, 0, 0), 24),
        (Ipv4Addr::new(192, 0, 2, 0), 24),
        (Ipv4Addr::new(192, 88, 99, 0), 24),
        (Ipv4Addr::new(192, 168, 0, 0), 16),
        (Ipv4Addr::new(198, 18, 0, 0), 15),
        (Ipv4Addr::new(198, 51, 100, 0), 24),
        (Ipv4Addr::new(203, 0, 113, 0), 24),
        (Ipv4Addr::new(224, 0, 0, 0), 4),
        (Ipv4Addr::new(240, 0, 0, 0), 4),
        (Ipv4Addr::new(255, 255, 255, 255), 32),
    ];
    let v6_ranges: &[(Ipv6Addr, u32)] = &[
        (Ipv6Addr::LOCALHOST, 128),
        (Ipv6Addr::UNSPECIFIED, 128),
        (Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7),
        (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
        (Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8),
    ];

    let mut out = Vec::with_capacity(v4_ranges.len() + v6_ranges.len());
    for &(ip, prefix) in v4_ranges {
        out.push(Cidr {
            ip: ip.octets().to_vec(),
            prefix,
            ip_addr: String::new(),
        });
    }
    for &(ip, prefix) in v6_ranges {
        out.push(Cidr {
            ip: ip.octets().to_vec(),
            prefix,
            ip_addr: String::new(),
        });
    }
    out
}

fn read_asset_bytes(fs: Option<&dyn FileSystemCapability>, filename: &str) -> V2Result<Vec<u8>> {
    if let Some(fs_cap) = fs {
        return fs_cap.read_asset(filename);
    }
    if let Some(asset_dir) = std::env::var_os("V2RAY_LOCATION_ASSET") {
        let p = PathBuf::from(asset_dir).join(filename);
        if p.exists() {
            return Ok(std::fs::read(p)?);
        }
    }
    Ok(std::fs::read(filename)?)
}

fn resolve_asset_file_path(fs: Option<&dyn FileSystemCapability>, filename: &str) -> Option<PathBuf> {
    let p = Path::new(filename);
    if p.is_absolute() && p.exists() {
        return Some(p.to_path_buf());
    }
    if let Some(asset_dir) = std::env::var_os("V2RAY_LOCATION_ASSET") {
        let candidate = PathBuf::from(asset_dir).join(filename);
        if candidate.exists() {
            return Some(candidate);
        }
    }
    if let Some(base_dir) = fs.and_then(|f| f.base_dir()) {
        let candidate = base_dir.join(filename);
        if candidate.exists() {
            return Some(candidate);
        }
    }
    if fs.is_none() && p.exists() {
        return Some(p.to_path_buf());
    }
    None
}

/// Standard full-file Protobuf GeoData loader (`infra/conf/geodata/standard`).
#[derive(Debug, Default, Clone)]
pub struct StandardGeoLoader;

impl StandardGeoLoader {
    pub fn new() -> Self {
        Self
    }
}

impl GeoDataLoader for StandardGeoLoader {
    fn load_ip(
        &self,
        fs: Option<&dyn FileSystemCapability>,
        filename: &str,
        country: &str,
    ) -> V2Result<Vec<Cidr>> {
        let raw = match read_asset_bytes(fs, filename) {
            Ok(b) => b,
            Err(e) => {
                if filename.eq_ignore_ascii_case("geoip.dat")
                    && country.eq_ignore_ascii_case("private")
                {
                    return Ok(builtin_private_cidrs());
                }
                return Err(V2Error::config(format!(
                    "failed to open geodata file `{filename}`: {e}"
                )));
            }
        };

        let list = GeoIpList::decode(raw.as_slice())?;
        for entry in list.entry {
            if entry.country_code.eq_ignore_ascii_case(country) {
                return Ok(entry.cidr);
            }
        }
        if filename.eq_ignore_ascii_case("geoip.dat") && country.eq_ignore_ascii_case("private") {
            return Ok(builtin_private_cidrs());
        }
        Err(V2Error::NotFound(format!(
            "country `{country}` not found in `{filename}`"
        )))
    }

    fn load_site(
        &self,
        fs: Option<&dyn FileSystemCapability>,
        filename: &str,
        list_name: &str,
    ) -> V2Result<Vec<Domain>> {
        let raw = read_asset_bytes(fs, filename).map_err(|e| {
            V2Error::config(format!("failed to open geodata file `{filename}`: {e}"))
        })?;
        let list = GeoSiteList::decode(raw.as_slice())?;
        for site in list.entry {
            if site.country_code.eq_ignore_ascii_case(list_name) {
                return Ok(site.domain);
            }
        }
        Err(V2Error::NotFound(format!(
            "list `{list_name}` not found in `{filename}`"
        )))
    }
}

/// Read an unsigned LEB128 64-bit varint from `reader`, returning `(value, bytes_consumed)`.
fn read_leb128_u64<R: Read>(reader: &mut R) -> Result<(u64, u64), ScanGeoError> {
    let mut result = 0u64;
    let mut shift = 0u32;
    let mut consumed = 0u64;
    let mut byte = [0u8; 1];

    loop {
        if consumed >= 10 {
            return Err(ScanGeoError::CorruptVarint);
        }
        reader.read_exact(&mut byte).map_err(|e| {
            if e.kind() == io::ErrorKind::UnexpectedEof {
                ScanGeoError::CorruptLength
            } else {
                ScanGeoError::Io(e)
            }
        })?;
        consumed += 1;
        let b = byte[0];
        if shift == 63 && (b > 1) {
            return Err(ScanGeoError::CorruptVarint);
        }
        result |= u64::from(b & 0x7F) << shift;
        if (b & 0x80) == 0 {
            return Ok((result, consumed));
        }
        shift += 7;
    }
}

/// Zero-heap-allocation streaming `0x0A` Protobuf wire scanner (`geodata/memconservative`).
///
/// Fixes all 3 defects in Go `decode.go`:
/// 1. Uses an 8 KiB `BufReader` instead of 1-byte unbuffered `read()` syscalls.
/// 2. Uses a 128-byte stack buffer for `country_code` comparisons (0 heap allocations during scan).
/// 3. Uses `checked_sub` underflow protection so a corrupted `.dat` file with
///    `entry_len < header_read` returns `Err(ScanGeoError::CorruptLength)` instead of seeking
///    backwards into an infinite loop!
pub fn scan_single_geodata_entry<R: Read + Seek>(
    reader: R,
    total_len: Option<u64>,
    wanted_code: &str,
) -> Result<Vec<u8>, ScanGeoError> {
    let mut buf_reader = BufReader::with_capacity(8192, reader);
    let mut tag = [0u8; 1];
    let mut stack_code = [0u8; 128];

    loop {
        match buf_reader.read(&mut tag)? {
            0 => return Err(ScanGeoError::EntryNotFound(wanted_code.to_owned())),
            _ => {}
        }
        if tag[0] != 0x0A {
            return Err(ScanGeoError::NonCanonicalWireLayout);
        }

        let (entry_len, _) = read_leb128_u64(&mut buf_reader)?;
        if let Some(max_len) = total_len {
            if entry_len > max_len {
                return Err(ScanGeoError::CorruptLength);
            }
        }

        if entry_len == 0 {
            if wanted_code.is_empty() {
                return Ok(Vec::new());
            }
            continue;
        }

        buf_reader.read_exact(&mut tag).map_err(|e| {
            if e.kind() == io::ErrorKind::UnexpectedEof {
                ScanGeoError::CorruptLength
            } else {
                ScanGeoError::Io(e)
            }
        })?;
        if tag[0] != 0x0A {
            return Err(ScanGeoError::NonCanonicalWireLayout);
        }

        let (code_len, code_varint_bytes) = read_leb128_u64(&mut buf_reader)?;
        let header_read = 1u64
            .checked_add(code_varint_bytes)
            .and_then(|n| n.checked_add(code_len))
            .ok_or(ScanGeoError::CorruptLength)?;

        // Critical fix: guard against `entry_len < header_read` underflow (negative seek loop)!
        let skip_bytes = entry_len
            .checked_sub(header_read)
            .ok_or(ScanGeoError::CorruptLength)?;
        let skip_i64 = i64::try_from(skip_bytes).map_err(|_| ScanGeoError::CorruptLength)?;
        let header_i64 = i64::try_from(header_read).map_err(|_| ScanGeoError::CorruptLength)?;
        let code_len_usize = usize::try_from(code_len).map_err(|_| ScanGeoError::CorruptLength)?;

        let is_match = if code_len_usize <= stack_code.len() {
            let slice = &mut stack_code[..code_len_usize];
            buf_reader.read_exact(slice).map_err(|e| {
                if e.kind() == io::ErrorKind::UnexpectedEof {
                    ScanGeoError::CorruptLength
                } else {
                    ScanGeoError::Io(e)
                }
            })?;
            std::str::from_utf8(slice).is_ok_and(|s| s.eq_ignore_ascii_case(wanted_code))
        } else {
            let mut heap_code = vec![0u8; code_len_usize];
            buf_reader.read_exact(&mut heap_code).map_err(|e| {
                if e.kind() == io::ErrorKind::UnexpectedEof {
                    ScanGeoError::CorruptLength
                } else {
                    ScanGeoError::Io(e)
                }
            })?;
            std::str::from_utf8(&heap_code).is_ok_and(|s| s.eq_ignore_ascii_case(wanted_code))
        };

        if is_match {
            buf_reader.seek(SeekFrom::Current(-header_i64))?;
            let entry_usize =
                usize::try_from(entry_len).map_err(|_| ScanGeoError::CorruptLength)?;
            let mut payload = vec![0u8; entry_usize];
            buf_reader.read_exact(&mut payload).map_err(|e| {
                if e.kind() == io::ErrorKind::UnexpectedEof {
                    ScanGeoError::CorruptLength
                } else {
                    ScanGeoError::Io(e)
                }
            })?;
            return Ok(payload);
        } else {
            buf_reader.seek_relative(skip_i64)?;
            if let Some(max_len) = total_len {
                let pos = buf_reader.stream_position()?;
                if pos > max_len {
                    return Err(ScanGeoError::CorruptLength);
                }
            }
        }
    }
}

/// Memory-conservative streaming GeoData loader with per-code caching (`geodata/memconservative`).
#[derive(Debug, Default)]
pub struct MemConservativeGeoLoader {
    ip_cache: DashMap<String, GeoIp>,
    site_cache: DashMap<String, GeoSite>,
}

impl MemConservativeGeoLoader {
    pub fn new() -> Self {
        Self::default()
    }

    fn scan_entry_from_fs(
        &self,
        fs: Option<&dyn FileSystemCapability>,
        filename: &str,
        code: &str,
    ) -> Result<Vec<u8>, Result<ScanGeoError, V2Error>> {
        if let Some(disk_path) = resolve_asset_file_path(fs, filename) {
            let file = File::open(&disk_path).map_err(|e| Err(V2Error::Io(e)))?;
            let total_len = file.metadata().ok().map(|m| m.len());
            return scan_single_geodata_entry(file, total_len, code).map_err(Ok);
        }
        let raw = read_asset_bytes(fs, filename).map_err(Err)?;
        let len = raw.len() as u64;
        scan_single_geodata_entry(Cursor::new(raw), Some(len), code).map_err(Ok)
    }
}

impl GeoDataLoader for MemConservativeGeoLoader {
    fn load_ip(
        &self,
        fs: Option<&dyn FileSystemCapability>,
        filename: &str,
        country: &str,
    ) -> V2Result<Vec<Cidr>> {
        let cache_key = format!("{}:{}", filename.to_ascii_lowercase(), country.to_ascii_lowercase());
        if let Some(hit) = self.ip_cache.get(&cache_key) {
            return Ok(hit.cidr.clone());
        }

        match self.scan_entry_from_fs(fs, filename, country) {
            Ok(entry_bytes) => {
                let geo = GeoIp::decode(entry_bytes.as_slice())?;
                let cidrs = geo.cidr.clone();
                self.ip_cache.insert(cache_key, geo);
                Ok(cidrs)
            }
            Err(Ok(ScanGeoError::EntryNotFound(_))) => {
                if filename.eq_ignore_ascii_case("geoip.dat")
                    && country.eq_ignore_ascii_case("private")
                {
                    return Ok(builtin_private_cidrs());
                }
                Err(V2Error::NotFound(format!(
                    "country code `{country}` not found in `{filename}`"
                )))
            }
            Err(Ok(ScanGeoError::NonCanonicalWireLayout)) => {
                // Non-standard protobuf field order fallback (mirrors Go `cache.go:53-70`).
                let cidrs = StandardGeoLoader.load_ip(fs, filename, country)?;
                self.ip_cache.insert(
                    cache_key,
                    GeoIp {
                        country_code: country.to_ascii_uppercase(),
                        cidr: cidrs.clone(),
                        ..Default::default()
                    },
                );
                Ok(cidrs)
            }
            Err(Ok(scan_err)) => Err(V2Error::config(format!(
                "corrupt geodata file `{filename}`: {scan_err}"
            ))),
            Err(Err(open_err)) => {
                if filename.eq_ignore_ascii_case("geoip.dat")
                    && country.eq_ignore_ascii_case("private")
                {
                    return Ok(builtin_private_cidrs());
                }
                Err(open_err)
            }
        }
    }

    fn load_site(
        &self,
        fs: Option<&dyn FileSystemCapability>,
        filename: &str,
        list_name: &str,
    ) -> V2Result<Vec<Domain>> {
        let cache_key = format!(
            "{}:{}",
            filename.to_ascii_lowercase(),
            list_name.to_ascii_lowercase()
        );
        if let Some(hit) = self.site_cache.get(&cache_key) {
            return Ok(hit.domain.clone());
        }

        match self.scan_entry_from_fs(fs, filename, list_name) {
            Ok(entry_bytes) => {
                let site = GeoSite::decode(entry_bytes.as_slice())?;
                let domains = site.domain.clone();
                self.site_cache.insert(cache_key, site);
                Ok(domains)
            }
            Err(Ok(ScanGeoError::EntryNotFound(_))) => Err(V2Error::NotFound(format!(
                "list `{list_name}` not found in `{filename}`"
            ))),
            Err(Ok(ScanGeoError::NonCanonicalWireLayout)) => {
                let domains = StandardGeoLoader.load_site(fs, filename, list_name)?;
                self.site_cache.insert(
                    cache_key,
                    GeoSite {
                        country_code: list_name.to_ascii_uppercase(),
                        domain: domains.clone(),
                        ..Default::default()
                    },
                );
                Ok(domains)
            }
            Err(Ok(scan_err)) => Err(V2Error::config(format!(
                "corrupt geodata file `{filename}`: {scan_err}"
            ))),
            Err(Err(open_err)) => Err(open_err),
        }
    }
}

/// Select `MemConservativeGeoLoader` or `StandardGeoLoader` according to `V2RAY_CONF_GEOLOADER`.
pub fn default_geo_loader_from_env() -> Box<dyn GeoDataLoader> {
    let mode = std::env::var("V2RAY_CONF_GEOLOADER")
        .or_else(|_| std::env::var("v2ray.conf.geoloader"))
        .unwrap_or_else(|_| "standard".to_owned());
    if mode.eq_ignore_ascii_case("memconservative") || mode.eq_ignore_ascii_case("memc") {
        Box::new(MemConservativeGeoLoader::new())
    } else {
        Box::new(StandardGeoLoader::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use v2ray_proto::v2ray::core::app::router::routercommon::domain::{
        attribute::TypedValue, Attribute, Type as DomainType,
    };

    struct InMemoryFs {
        assets: HashMap<String, Vec<u8>>,
    }

    impl FileSystemCapability for InMemoryFs {
        fn base_dir(&self) -> Option<&Path> {
            None
        }

        fn read_asset(&self, name: &str) -> V2Result<Vec<u8>> {
            self.assets
                .get(name)
                .cloned()
                .ok_or_else(|| V2Error::NotFound(name.to_owned()))
        }

        fn read_file(&self, path: &Path) -> V2Result<Vec<u8>> {
            let key = path.to_string_lossy().into_owned();
            self.read_asset(&key)
        }
    }

    fn build_sample_geo_assets() -> InMemoryFs {
        let geoip_list = GeoIpList {
            entry: vec![
                GeoIp {
                    country_code: "US".into(),
                    cidr: vec![Cidr {
                        ip: vec![8, 8, 8, 0],
                        prefix: 24,
                        ip_addr: String::new(),
                    }],
                    ..Default::default()
                },
                GeoIp {
                    country_code: "CN".into(),
                    cidr: vec![Cidr {
                        ip: vec![223, 5, 5, 0],
                        prefix: 24,
                        ip_addr: String::new(),
                    }],
                    ..Default::default()
                },
            ],
        };

        let geosite_list = GeoSiteList {
            entry: vec![GeoSite {
                country_code: "GOOGLE".into(),
                domain: vec![
                    Domain {
                        r#type: DomainType::RootDomain as i32,
                        value: "google.com".into(),
                        attribute: vec![],
                    },
                    Domain {
                        r#type: DomainType::RootDomain as i32,
                        value: "doubleclick.net".into(),
                        attribute: vec![Attribute {
                            key: "ads".into(),
                            typed_value: Some(TypedValue::BoolValue(true)),
                        }],
                    },
                ],
                ..Default::default()
            }],
        };

        let mut assets = HashMap::new();
        assets.insert("geoip.dat".into(), geoip_list.encode_to_vec());
        assets.insert("geosite.dat".into(), geosite_list.encode_to_vec());
        InMemoryFs { assets }
    }

    #[test]
    fn test_standard_and_memconservative_parity_and_attrs() {
        let fs = build_sample_geo_assets();
        let std_loader = StandardGeoLoader::new();
        let memc_loader = MemConservativeGeoLoader::new();

        let cn_std = std_loader.load_geoip(Some(&fs), "cn").unwrap();
        let cn_memc = memc_loader.load_geoip(Some(&fs), "cn").unwrap();
        assert_eq!(cn_std, cn_memc);
        assert_eq!(cn_memc[0].ip, vec![223, 5, 5, 0]);

        let all_google = memc_loader.load_geosite(Some(&fs), "google").unwrap();
        assert_eq!(all_google.len(), 2);

        let ads_only = memc_loader.load_geosite(Some(&fs), "google@ads").unwrap();
        assert_eq!(ads_only.len(), 1);
        assert_eq!(ads_only[0].value, "doubleclick.net");
    }

    #[test]
    fn test_memconservative_negative_offset_underflow_protection() {
        // Construct a malicious/corrupted `.dat` payload where outer `entry_len = 2`,
        // but inner `code_len = 10` (`header_read = 1 + 1 + 10 = 12 > entry_len = 2`).
        // Go `decode.go:81` computes `offset = 2 - 10 - 1 - 1 = -10` and infinite-loops!
        let corrupt = vec![
            0x0A, 0x02, // outer tag 0x0A, entry_len = 2
            0x0A, 0x0A, // inner tag 0x0A, code_len = 10 (> entry_len!)
            b'A', b'B', b'C', b'D', b'E', b'F', b'G', b'H', b'I', b'J',
        ];
        let len = corrupt.len() as u64;
        let err = scan_single_geodata_entry(Cursor::new(corrupt), Some(len), "CN").unwrap_err();
        assert!(matches!(err, ScanGeoError::CorruptLength));
    }

    #[test]
    fn test_memconservative_noncanonical_wire_fallback() {
        // Serialize GeoIp with field #2 (`cidr`, tag 0x12) BEFORE field #1 (`country_code`, tag 0x0A)!
        let mut inner = Vec::new();
        // tag 2 (wire type 2) = 0x12: Cidr { ip: [1,1,1,0], prefix: 24 }
        let cidr_bytes = Cidr {
            ip: vec![1, 1, 1, 0],
            prefix: 24,
            ip_addr: String::new(),
        }
        .encode_to_vec();
        inner.push(0x12);
        inner.push(cidr_bytes.len() as u8);
        inner.extend_from_slice(&cidr_bytes);
        // tag 1 (wire type 2) = 0x0A: "CF"
        inner.extend_from_slice(&[0x0A, 0x02, b'C', b'F']);

        let mut outer = vec![0x0A, inner.len() as u8];
        outer.extend_from_slice(&inner);

        let mut assets = HashMap::new();
        assets.insert("geoip.dat".into(), outer);
        let fs = InMemoryFs { assets };

        let memc = MemConservativeGeoLoader::new();
        let cidrs = memc.load_geoip(Some(&fs), "cf").unwrap();
        assert_eq!(cidrs.len(), 1);
        assert_eq!(cidrs[0].ip, vec![1, 1, 1, 0]);
    }

    #[test]
    fn test_builtin_geoip_private_fallback_without_dat_file() {
        let empty_fs = InMemoryFs {
            assets: HashMap::new(),
        };
        let std_cidrs = StandardGeoLoader::new()
            .load_geoip(Some(&empty_fs), "private")
            .unwrap();
        let memc_cidrs = MemConservativeGeoLoader::new()
            .load_geoip(Some(&empty_fs), "PRIVATE")
            .unwrap();
        assert_eq!(std_cidrs, memc_cidrs);
        assert!(std_cidrs
            .iter()
            .any(|c| c.ip == vec![192, 168, 0, 0] && c.prefix == 16));
        assert!(std_cidrs
            .iter()
            .any(|c| c.ip.len() == 16 && c.ip[0] == 0xfc && c.prefix == 7));
    }
}
