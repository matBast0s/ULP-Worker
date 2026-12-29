//! Многопоточный движок поиска по URL / доменам и ключевым словам (модуль «Поиск по URL»).
//! Вдохновлён `domain_search.rs`: точный суффиксный матчинг доменов + поддоменов и поиск ключевых слов в URL,
//! потоковая lock-free обработка гигантских файлов, дедупликация, мгновенная Пауза/Стоп и опциональная выгрузка `mail-pass` / `log-pass`.

use crate::formats::{
    classify_login, parse_line_outcome, wildcard_match_ascii_ci, CustomFormat, FilterRules,
    LoginType, ParseOutcome, RecordKind,
};
use crate::splitter::{exe_dir, local_timestamp_str};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::hash::{BuildHasher, Hasher};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::time::Instant;

#[derive(Clone)]
pub struct SearchConfig {
    pub input_paths: Vec<PathBuf>,
    pub output_dir: Option<PathBuf>,
    pub use_colon: bool,
    pub use_pipe: bool,
    pub custom_formats: Vec<CustomFormat>,
    pub remove_duplicates: bool,
    pub export_creds_pairs: bool,
    pub sort_by_length: bool,
    pub remove_space_logins: bool,
    pub normalize_phones: bool,
    pub filter_rules: FilterRules,
    pub flush_every: u64,
    pub threads: usize,
}

#[derive(Clone)]
pub struct QueryEntry {
    pub label: String,
    pub group_name: String,
    #[allow(dead_code)]
    pub is_domain: bool,
}

#[derive(Clone)]
pub enum HostSegPattern {
    Any,
    Exact(Vec<u8>),
    Wildcard(String),
}

#[derive(Clone)]
pub struct HostPattern {
    /// Опциональный фильтр схемы (`https://` или `http://`), если указан в запросе.
    pub scheme: Option<&'static [u8]>,
    /// Сегменты хоста в нижнем регистре (точное количество сегментов).
    pub segments: Vec<HostSegPattern>,
    pub query_idx: usize,
}

impl HostPattern {
    #[inline]
    pub fn matches_host(&self, host_lower: &[u8]) -> bool {
        let mut segs = host_lower.split(|&b| b == b'.');
        for pat in &self.segments {
            let Some(seg) = segs.next() else {
                return false;
            };
            if seg.is_empty() {
                return false;
            }
            match pat {
                HostSegPattern::Any => {}
                HostSegPattern::Exact(exp) => {
                    if seg != exp.as_slice() {
                        return false;
                    }
                }
                HostSegPattern::Wildcard(wc) => {
                    let Ok(s) = std::str::from_utf8(seg) else {
                        return false;
                    };
                    if !wildcard_match_ascii_ci(wc, s) {
                        return false;
                    }
                }
            }
        }
        segs.next().is_none()
    }
}

#[derive(Clone)]
pub struct CompiledQueries {
    pub entries: Vec<QueryEntry>,
    /// Полные домены (`example.com`, `console.example.com`) — суффиксный матчинг по хосту.
    pub domain_map: HashMap<Vec<u8>, usize>,
    /// Шаблоны доменов по сегментам (`https://console.*.*`, `console.*.*.*`, `api.*.com`).
    pub host_patterns: Vec<HostPattern>,
    /// Одиночные имена без точки (`brand`, `example`) — строгое совпадение с целым сегментом домена (не триггерит `mybrand.com`).
    pub label_map: HashMap<Vec<u8>, usize>,
    /// Порты для `ip:port:log:pass` (`port:22`, `port:3389`).
    pub port_map: HashMap<u16, usize>,
    /// Доменные зоны (`domain:net`, `domain:com.br`, `tld:de`).
    pub tld_map: HashMap<Vec<u8>, usize>,
    /// Подстроки пути URL (`path:wp-login`, `/wp-admin`, `inurl:phpmyadmin`).
    pub path_queries: Vec<(Vec<u8>, usize)>,
    /// Почтовые домены (`@example.com`, `@gmail.com`) — строгое совпадение домена после `@` в логине.
    pub mail_domain_map: HashMap<Vec<u8>, usize>,
    /// Точный поиск по паролю (`pass:123456789`) — O(1).
    pub pass_map: HashMap<Vec<u8>, usize>,
    /// Поиск по паролю с маской (`pass:admin*`).
    pub pass_wildcards: Vec<(String, usize)>,
    /// Точный поиск по логину (`log:admin123`, `login:admin123`) — O(1), без учёта регистра.
    pub login_map: HashMap<Vec<u8>, usize>,
    /// Поиск по логину с маской (`log:admin*`).
    pub login_wildcards: Vec<(String, usize)>,
    /// Произвольное слово/подстрока по всей строке целиком (`word:name@example.com`, `word:antipublic.com`).
    pub word_queries: Vec<(Vec<u8>, usize)>,
    /// Произвольные подстроки URL (`url:...` или `site.com/path`).
    pub keywords: Vec<(Vec<u8>, usize)>,
}

fn valid_host_pattern(host: &[u8]) -> bool {
    if host.is_empty() || host.len() > 253 || !host.contains(&b'.') || !host.contains(&b'*') {
        return false;
    }
    let mut seg_count = 0usize;
    for label in host.split(|&b| b == b'.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if !label
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'-' || b == b'*')
        {
            return false;
        }
        seg_count += 1;
    }
    seg_count >= 2
}

fn valid_dns_name(host: &[u8]) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host.split(|&b| b == b'.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label[0].is_ascii_alphanumeric()
                && label[label.len() - 1].is_ascii_alphanumeric()
                && label
                    .iter()
                    .all(|&b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

pub fn sanitize_file_component(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_') {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches(|c| c == '.' || c == ' ');
    let base = if trimmed.is_empty() { "query" } else { trimmed };
    let stem = base.split('.').next().unwrap_or(base).to_ascii_lowercase();
    let reserved = matches!(stem.as_str(), "con" | "prn" | "aux" | "nul")
        || (stem.len() == 4
            && (stem.starts_with("com") || stem.starts_with("lpt"))
            && matches!(stem.as_bytes()[3], b'1'..=b'9'));
    let mut res = if reserved {
        format!("_{base}")
    } else {
        base.to_string()
    };
    if res.len() > 120 {
        res.truncate(120);
    }
    res
}

fn strip_prefix_ascii_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() >= prefix.len() && s.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
    {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

/// Разбирает текст запросов (по одному на строку, также поддерживает запятую/точку с запятой).
/// Поддерживает:
/// - домены и поддомены (`example.com`, `console.example.com`)
/// - имена доменов (`example`, `brand`)
/// - зоны (`domain:net`, `.org`, `domain:com.br`)
/// - порты для `ip:port:log:pass` (`port:22`, `port:3389`)
/// - пути в URL (`path:wp-admin`, `path:wp-login`, `path:wp-`, `/wp-admin`, `/wp-login`, `/wp-`)
/// - произвольные подстроки URL (`url:...`, `myshop.com/wp-login`)
pub fn parse_queries(text: &str) -> CompiledQueries {
    let mut entries = Vec::new();
    let mut domain_map: HashMap<Vec<u8>, usize> = HashMap::new();
    let mut host_patterns: Vec<HostPattern> = Vec::new();
    let mut label_map: HashMap<Vec<u8>, usize> = HashMap::new();
    let mut port_map: HashMap<u16, usize> = HashMap::new();
    let mut tld_map: HashMap<Vec<u8>, usize> = HashMap::new();
    let mut path_queries: Vec<(Vec<u8>, usize)> = Vec::new();
    let mut mail_domain_map: HashMap<Vec<u8>, usize> = HashMap::new();
    let mut pass_map: HashMap<Vec<u8>, usize> = HashMap::new();
    let mut pass_wildcards: Vec<(String, usize)> = Vec::new();
    let mut login_map: HashMap<Vec<u8>, usize> = HashMap::new();
    let mut login_wildcards: Vec<(String, usize)> = Vec::new();
    let mut word_queries: Vec<(Vec<u8>, usize)> = Vec::new();
    let mut keywords: Vec<(Vec<u8>, usize)> = Vec::new();
    let mut seen_host_pat: HashSet<(u8, Vec<u8>)> = HashSet::new();
    let mut seen_path: HashSet<Vec<u8>> = HashSet::new();
    let mut seen_word: HashSet<Vec<u8>> = HashSet::new();
    let mut seen_kw: HashSet<Vec<u8>> = HashSet::new();
    let mut seen_pass_wc: HashSet<String> = HashSet::new();
    let mut seen_login_wc: HashSet<String> = HashSet::new();

    for raw_line in text.lines() {
        for piece in raw_line.split(|c| c == ',' || c == ';') {
            let trimmed = piece.trim().trim_start_matches('\u{feff}');
            if trimmed.is_empty() {
                continue;
            }

            // 0. `word:...` — поиск подстроки по всей строке целиком (URL + логин + пароль, Unicode-ci)
            if let Some(rest) = strip_prefix_ascii_ci(trimmed, "word:") {
                let val = rest.trim();
                if !val.is_empty() {
                    let lower = val.to_lowercase().into_bytes();
                    if seen_word.insert(lower.clone()) {
                        let idx = entries.len();
                        let label = format!("word:{val}");
                        let group_name =
                            format!("word_{}", sanitize_file_component(&val.to_ascii_lowercase()));
                        word_queries.push((lower, idx));
                        entries.push(QueryEntry {
                            label,
                            group_name,
                            is_domain: false,
                        });
                    }
                }
                continue;
            }

            // 0a. `@example.com` — поиск по почтовому домену в логине
            if let Some(rest) = trimmed.strip_prefix('@') {
                let dom = rest.trim().trim_matches('.');
                let dom_bytes = dom.to_ascii_lowercase().into_bytes();
                if !dom_bytes.is_empty() && dom_bytes.contains(&b'.') && valid_dns_name(&dom_bytes) {
                    if !mail_domain_map.contains_key(&dom_bytes) {
                        let idx = entries.len();
                        let dom_str = String::from_utf8_lossy(&dom_bytes).into_owned();
                        let label = format!("@{dom_str}");
                        let group_name = format!("mail_{}", sanitize_file_component(&dom_str));
                        mail_domain_map.insert(dom_bytes, idx);
                        entries.push(QueryEntry {
                            label,
                            group_name,
                            is_domain: false,
                        });
                    }
                }
                continue;
            }

            // 0b. `pass:123456789` — поиск по паролю (точный или с `*`)
            if let Some(rest) = strip_prefix_ascii_ci(trimmed, "pass:") {
                let val = rest.trim();
                if !val.is_empty() {
                    if val.contains('*') {
                        let key = val.to_ascii_lowercase();
                        if seen_pass_wc.insert(key) {
                            let idx = entries.len();
                            let label = format!("pass:{val}");
                            let group_name = format!("pass_{}", sanitize_file_component(val));
                            pass_wildcards.push((val.to_string(), idx));
                            entries.push(QueryEntry {
                                label,
                                group_name,
                                is_domain: false,
                            });
                        }
                    } else {
                        let key = val.to_ascii_lowercase().into_bytes();
                        if !pass_map.contains_key(&key) {
                            let idx = entries.len();
                            let label = format!("pass:{val}");
                            let group_name = format!("pass_{}", sanitize_file_component(val));
                            pass_map.insert(key, idx);
                            entries.push(QueryEntry {
                                label,
                                group_name,
                                is_domain: false,
                            });
                        }
                    }
                }
                continue;
            }

            // 0c. `log:admin123` / `login:admin123` — поиск по логину (точный или с `*`)
            if let Some(rest) = strip_prefix_ascii_ci(trimmed, "log:")
                .or_else(|| strip_prefix_ascii_ci(trimmed, "login:"))
            {
                let val = rest.trim();
                if !val.is_empty() {
                    if val.contains('*') {
                        let key = val.to_ascii_lowercase();
                        if seen_login_wc.insert(key) {
                            let idx = entries.len();
                            let label = format!("log:{val}");
                            let group_name = format!("log_{}", sanitize_file_component(val));
                            login_wildcards.push((val.to_string(), idx));
                            entries.push(QueryEntry {
                                label,
                                group_name,
                                is_domain: false,
                            });
                        }
                    } else {
                        let key = val.to_ascii_lowercase().into_bytes();
                        if !login_map.contains_key(&key) {
                            let idx = entries.len();
                            let label = format!("log:{val}");
                            let group_name = format!("log_{}", sanitize_file_component(val));
                            login_map.insert(key, idx);
                            entries.push(QueryEntry {
                                label,
                                group_name,
                                is_domain: false,
                            });
                        }
                    }
                }
                continue;
            }

            // 1. `port:22` — только записи `ip:port:log:pass` с этим портом
            if let Some(rest) = strip_prefix_ascii_ci(trimmed, "port:") {
                let port_str = rest.trim();
                if let Ok(port) = port_str.parse::<u16>() {
                    if port > 0 && !port_map.contains_key(&port) {
                        let idx = entries.len();
                        let label = format!("port:{port}");
                        let group_name = format!("port_{port}");
                        port_map.insert(port, idx);
                        entries.push(QueryEntry {
                            label,
                            group_name,
                            is_domain: false,
                        });
                    }
                }
                continue;
            }

            // 2. `domain:ru` / `domain:.net` / `tld:org` / `.ru` / `.de` / `.org` — зона домена
            let zone_opt = strip_prefix_ascii_ci(trimmed, "domain:")
                .or_else(|| strip_prefix_ascii_ci(trimmed, "tld:"))
                .or_else(|| trimmed.strip_prefix('.'));
            if let Some(rest) = zone_opt {
                let zone = rest.trim().trim_matches('.');
                let zone_bytes = zone.to_ascii_lowercase().into_bytes();
                if !zone_bytes.is_empty() && valid_dns_name(&zone_bytes) {
                    if !tld_map.contains_key(&zone_bytes) {
                        let idx = entries.len();
                        let zone_str = String::from_utf8_lossy(&zone_bytes).into_owned();
                        let label = format!("domain:{zone_str}");
                        let group_name = format!("domain_{}", sanitize_file_component(&zone_str));
                        tld_map.insert(zone_bytes, idx);
                        entries.push(QueryEntry {
                            label,
                            group_name,
                            is_domain: true,
                        });
                    }
                }
                continue;
            }

            // 3. `path:wp-login` / `inurl:wp-admin` / `/wp-login` / `/wp-` — поиск по пути URL
            if let Some(rest) = strip_prefix_ascii_ci(trimmed, "path:")
                .or_else(|| strip_prefix_ascii_ci(trimmed, "inurl:"))
            {
                let sub = rest.trim();
                if !sub.is_empty() {
                    let lower = sub.to_ascii_lowercase().into_bytes();
                    if seen_path.insert(lower.clone()) {
                        let idx = entries.len();
                        let label = format!("path:{sub}");
                        let group_name = format!(
                            "path_{}",
                            sanitize_file_component(sub.trim_start_matches('/')).to_ascii_lowercase()
                        );
                        path_queries.push((lower, idx));
                        entries.push(QueryEntry {
                            label,
                            group_name,
                            is_domain: false,
                        });
                    }
                }
                continue;
            }
            if trimmed.starts_with('/') && trimmed.len() > 1 {
                let lower = trimmed.to_ascii_lowercase().into_bytes();
                if seen_path.insert(lower.clone()) {
                    let idx = entries.len();
                    let label = trimmed.to_string();
                    let group_name = format!(
                        "path_{}",
                        sanitize_file_component(trimmed.trim_start_matches('/')).to_ascii_lowercase()
                    );
                    path_queries.push((lower, idx));
                    entries.push(QueryEntry {
                        label,
                        group_name,
                        is_domain: false,
                    });
                }
                continue;
            }

            // 4. `url:подстрока` — явный поиск подстроки по всему URL
            if let Some(rest) = strip_prefix_ascii_ci(trimmed, "url:") {
                let sub = rest.trim();
                if !sub.is_empty() {
                    let lower = sub.to_ascii_lowercase().into_bytes();
                    if seen_kw.insert(lower.clone()) {
                        let idx = entries.len();
                        let label = format!("url:{sub}");
                        let group_name =
                            format!("url_{}", sanitize_file_component(&sub.to_ascii_lowercase()));
                        keywords.push((lower, idx));
                        entries.push(QueryEntry {
                            label,
                            group_name,
                            is_domain: false,
                        });
                    }
                }
                continue;
            }

            // 5. Обычные домены (`example.com`, `console.example.com`), шаблоны доменов (`https://console.*.*`, `console.*.*.*`),
            //    имена (`steam`) и подстроки (`myshop.com/wp-login`, `wp-`)
            let mut cleaned = trimmed;
            let mut explicit_scheme: Option<&'static [u8]> = None;
            if let Some(rest) = strip_prefix_ascii_ci(cleaned, "https://") {
                explicit_scheme = Some(b"https://");
                cleaned = rest.split(['/', '?', '#', ':']).next().unwrap_or(rest);
            } else if let Some(rest) = strip_prefix_ascii_ci(cleaned, "http://") {
                explicit_scheme = Some(b"http://");
                cleaned = rest.split(['/', '?', '#', ':']).next().unwrap_or(rest);
            }
            let cleaned = cleaned.trim_end_matches('.');
            if cleaned.is_empty() {
                continue;
            }
            let lower_bytes = cleaned.to_ascii_lowercase().into_bytes();
            let is_host_pattern = valid_host_pattern(&lower_bytes);
            let is_domain = lower_bytes.contains(&b'.') && valid_dns_name(&lower_bytes);
            let is_single_label = !lower_bytes.contains(&b'.') && valid_dns_name(&lower_bytes);

            if is_host_pattern {
                let sc_tag = match explicit_scheme {
                    Some(b"https://") => 2u8,
                    Some(b"http://") => 1u8,
                    _ => 0u8,
                };
                if !seen_host_pat.insert((sc_tag, lower_bytes.clone())) {
                    continue;
                }
                let segments: Vec<HostSegPattern> = lower_bytes
                    .split(|&b| b == b'.')
                    .map(|seg| {
                        if seg == b"*" {
                            HostSegPattern::Any
                        } else if seg.contains(&b'*') {
                            HostSegPattern::Wildcard(
                                String::from_utf8_lossy(seg).into_owned(),
                            )
                        } else {
                            HostSegPattern::Exact(seg.to_vec())
                        }
                    })
                    .collect();
                let idx = entries.len();
                let host_str = String::from_utf8_lossy(&lower_bytes).into_owned();
                let label = match explicit_scheme {
                    Some(b"https://") => format!("https://{host_str}"),
                    Some(b"http://") => format!("http://{host_str}"),
                    _ => host_str.clone(),
                };
                let group_name = sanitize_file_component(&host_str.replace('*', "x"));
                host_patterns.push(HostPattern {
                    scheme: explicit_scheme,
                    segments,
                    query_idx: idx,
                });
                entries.push(QueryEntry {
                    label,
                    group_name,
                    is_domain: true,
                });
            } else if is_domain {
                if domain_map.contains_key(&lower_bytes) {
                    continue;
                }
                let idx = entries.len();
                let label = String::from_utf8_lossy(&lower_bytes).into_owned();
                let group_name = sanitize_file_component(&label);
                domain_map.insert(lower_bytes, idx);
                entries.push(QueryEntry {
                    label,
                    group_name,
                    is_domain: true,
                });
            } else if is_single_label {
                if label_map.contains_key(&lower_bytes) {
                    continue;
                }
                let idx = entries.len();
                let label = String::from_utf8_lossy(&lower_bytes).into_owned();
                let group_name = sanitize_file_component(&label);
                label_map.insert(lower_bytes, idx);
                entries.push(QueryEntry {
                    label,
                    group_name,
                    is_domain: false,
                });
            } else {
                if !seen_kw.insert(lower_bytes.clone()) {
                    continue;
                }
                let idx = entries.len();
                let label = trimmed.to_string();
                let group_name =
                    format!("kw_{}", sanitize_file_component(&label.to_ascii_lowercase()));
                keywords.push((lower_bytes, idx));
                entries.push(QueryEntry {
                    label,
                    group_name,
                    is_domain: false,
                });
            }
        }
    }

    // Гарантируем уникальность `group_name`, чтобы запросы вроде `word:a/b` и `word:a_b` не писали в одну папку
    let mut used_groups: HashSet<String> = HashSet::with_capacity(entries.len());
    for entry in &mut entries {
        let base_ci = entry.group_name.to_ascii_lowercase();
        if used_groups.insert(base_ci) {
            continue;
        }
        let orig = entry.group_name.clone();
        let mut suffix = 2usize;
        loop {
            let cand = format!("{orig}_{suffix}");
            if used_groups.insert(cand.to_ascii_lowercase()) {
                entry.group_name = cand;
                break;
            }
            suffix += 1;
        }
    }

    CompiledQueries {
        entries,
        domain_map,
        host_patterns,
        label_map,
        port_map,
        tld_map,
        path_queries,
        mail_domain_map,
        pass_map,
        pass_wildcards,
        login_map,
        login_wildcards,
        word_queries,
        keywords,
    }
}

#[inline]
fn contains_ascii_ci_bytes(haystack: &[u8], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() || needle_lower.len() > haystack.len() {
        return false;
    }
    let first = needle_lower[0];
    let first_up = first.to_ascii_uppercase();
    let end = haystack.len() - needle_lower.len();
    for i in 0..=end {
        let b = haystack[i];
        if (b == first || b == first_up)
            && haystack[i..i + needle_lower.len()].eq_ignore_ascii_case(needle_lower)
        {
            return true;
        }
    }
    false
}

/// Извлекает порт из `ip:port` (например `14.97.241.91:22` -> `Some(22)`).
#[inline]
fn extract_ip_port(url: &[u8]) -> Option<u16> {
    let colon = url.iter().rposition(|&b| b == b':')?;
    let port_bytes = &url[colon + 1..];
    if port_bytes.is_empty() || port_bytes.len() > 5 {
        return None;
    }
    std::str::from_utf8(port_bytes).ok()?.parse::<u16>().ok()
}

/// Извлекает путь/query из URL (всё начиная с первого `/` или `?` после хоста).
#[inline]
fn extract_path_slice_bytes(url: &[u8]) -> &[u8] {
    let rest = if url.len() >= 8 && url[..8].eq_ignore_ascii_case(b"https://") {
        &url[8..]
    } else if url.len() >= 7 && url[..7].eq_ignore_ascii_case(b"http://") {
        &url[7..]
    } else {
        url
    };
    let rest = rest.strip_prefix(b"//").unwrap_or(rest);
    if let Some(pos) = rest.iter().position(|&b| b == b'/' || b == b'?') {
        &rest[pos..]
    } else {
        b""
    }
}

impl CompiledQueries {
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[inline]
    pub fn has_cred_queries(&self) -> bool {
        !self.mail_domain_map.is_empty()
            || !self.pass_map.is_empty()
            || !self.pass_wildcards.is_empty()
            || !self.login_map.is_empty()
            || !self.login_wildcards.is_empty()
            || !self.word_queries.is_empty()
    }

    /// Вызывает `visit(query_idx)` для каждого совпавшего запроса по всей строке, URL, хосту, логину и паролю.
    fn for_each_match(
        &self,
        full_line: &[u8],
        url: &[u8],
        host_lower: &[u8],
        is_ip_port: bool,
        login: &str,
        pass: &str,
        mut visit: impl FnMut(usize),
    ) {
        // 0. `word:...` — подстрока по всей строке целиком (быстрый ASCII-путь + Unicode fallback)
        for (wq, idx) in &self.word_queries {
            let matched = if wq.is_ascii() {
                contains_ascii_ci_bytes(full_line, wq)
            } else if let (Ok(hay), Ok(needle)) =
                (std::str::from_utf8(full_line), std::str::from_utf8(wq))
            {
                hay.to_lowercase().contains(needle)
            } else {
                contains_ascii_ci_bytes(full_line, wq)
            };
            if matched {
                visit(*idx);
            }
        }
        // 0a. `@example.com` — почтовый домен после `@` в логине
        if !self.mail_domain_map.is_empty() {
            if let Some(at) = login.rfind('@') {
                let dom = &login.as_bytes()[at + 1..];
                if !dom.is_empty() && dom.len() <= 253 {
                    let mut buf = [0u8; 256];
                    let n = dom.len();
                    buf[..n].copy_from_slice(dom);
                    buf[..n].make_ascii_lowercase();
                    if let Some(&idx) = self.mail_domain_map.get(&buf[..n]) {
                        visit(idx);
                    }
                }
            }
        }

        // 0b. `pass:...` — поиск по паролю (O(1) без учёта ASCII-регистра + wildcard)
        if !self.pass_map.is_empty() && !pass.is_empty() {
            if pass.len() <= 256 {
                let mut buf = [0u8; 256];
                let n = pass.len();
                buf[..n].copy_from_slice(pass.as_bytes());
                buf[..n].make_ascii_lowercase();
                if let Some(&idx) = self.pass_map.get(&buf[..n]) {
                    visit(idx);
                }
            } else {
                let lower = pass.to_ascii_lowercase();
                if let Some(&idx) = self.pass_map.get(lower.as_bytes()) {
                    visit(idx);
                }
            }
        }
        for (pat, idx) in &self.pass_wildcards {
            if wildcard_match_ascii_ci(pat, pass) {
                visit(*idx);
            }
        }

        // 0c. `log:...` / `login:...` — поиск по логину (O(1) без учёта регистра + wildcard)
        if !self.login_map.is_empty() && !login.is_empty() && login.len() <= 256 {
            let mut buf = [0u8; 256];
            let n = login.len();
            buf[..n].copy_from_slice(login.as_bytes());
            buf[..n].make_ascii_lowercase();
            if let Some(&idx) = self.login_map.get(&buf[..n]) {
                visit(idx);
            }
        }
        for (pat, idx) in &self.login_wildcards {
            if wildcard_match_ascii_ci(pat, login) {
                visit(*idx);
            }
        }

        if url.is_empty() {
            return;
        }

        // 1. `port:22` — только для `ip:port:log:pass`
        if !self.port_map.is_empty() && is_ip_port {
            if let Some(port) = extract_ip_port(url) {
                if let Some(&idx) = self.port_map.get(&port) {
                    visit(idx);
                }
            }
        }

        // 2. Полные домены (`example.com`, `console.example.com`)
        if !self.domain_map.is_empty() && !host_lower.is_empty() {
            if let Some(&idx) = self.domain_map.get(host_lower) {
                visit(idx);
            }
            for (i, &b) in host_lower.iter().enumerate() {
                if b == b'.' {
                    let suffix = &host_lower[i + 1..];
                    if let Some(&idx) = self.domain_map.get(suffix) {
                        visit(idx);
                    }
                }
            }
        }

        // 2б. Шаблоны доменов по сегментам (`https://console.*.*`, `console.*.*.*`, `api.*.com`)
        if !self.host_patterns.is_empty() && !is_ip_port && !host_lower.is_empty() {
            for hp in &self.host_patterns {
                if let Some(sc) = hp.scheme {
                    if url.len() < sc.len() || !url[..sc.len()].eq_ignore_ascii_case(sc) {
                        continue;
                    }
                }
                if hp.matches_host(host_lower) {
                    visit(hp.query_idx);
                }
            }
        }

        // 3. Зоны доменов (`domain:ru`, `domain:net`, `.org`, `domain:com.br`)
        if !self.tld_map.is_empty() && !is_ip_port && !host_lower.is_empty() {
            for (i, &b) in host_lower.iter().enumerate() {
                if b == b'.' {
                    let suffix = &host_lower[i + 1..];
                    if let Some(&idx) = self.tld_map.get(suffix) {
                        visit(idx);
                    }
                }
            }
        }

        // 4. Одиночные имена (`vk`) — только целый сегмент домена
        if !self.label_map.is_empty() && !host_lower.is_empty() {
            for seg in host_lower.split(|&b| b == b'.') {
                if let Some(&idx) = self.label_map.get(seg) {
                    visit(idx);
                }
            }
        }

        // 5. Пути URL (`path:wp-admin`, `path:wp-login`, `path:wp-`, `/wp-login`)
        if !self.path_queries.is_empty() && !is_ip_port {
            let path = extract_path_slice_bytes(url);
            if !path.is_empty() {
                for (pq, idx) in &self.path_queries {
                    if contains_ascii_ci_bytes(path, pq) {
                        visit(*idx);
                    }
                }
            }
        }

        // 6. Произвольные подстроки URL (`url:...`, `myshop.com/wp-login`, `wp-`)
        for (kw, idx) in &self.keywords {
            if contains_ascii_ci_bytes(url, kw) {
                visit(*idx);
            }
        }
    }
}

/// Извлекает хост из URL (без схемы, порта и пути).
fn extract_host_slice(url: &str) -> &str {
    let rest = if url.len() >= 8 && url.as_bytes()[..8].eq_ignore_ascii_case(b"https://") {
        &url[8..]
    } else if url.len() >= 7 && url.as_bytes()[..7].eq_ignore_ascii_case(b"http://") {
        &url[7..]
    } else {
        url
    };
    let rest = rest.strip_prefix("//").unwrap_or(rest);
    let end = rest
        .find(['/', '?', '#', ':'])
        .unwrap_or(rest.len());
    rest[..end].trim_end_matches('.')
}

#[derive(Default)]
struct IdentityHasher(u64);
impl Hasher for IdentityHasher {
    #[inline]
    fn write(&mut self, _bytes: &[u8]) {}
    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.0 = i;
    }
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }
}
#[derive(Default, Clone, Copy)]
struct IdentityBuildHasher;
impl BuildHasher for IdentityBuildHasher {
    type Hasher = IdentityHasher;
    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        IdentityHasher(0)
    }
}

const SHARD_COUNT: usize = 256;
struct ShardedHashSet {
    shards: Vec<HashSet<u64, IdentityBuildHasher>>,
}
impl ShardedHashSet {
    fn new() -> Self {
        let mut shards = Vec::with_capacity(SHARD_COUNT);
        for _ in 0..SHARD_COUNT {
            shards.push(HashSet::with_hasher(IdentityBuildHasher));
        }
        Self { shards }
    }
    #[inline]
    fn insert(&mut self, hash: u64) -> bool {
        let idx = (hash >> 56) as usize;
        self.shards[idx].insert(hash)
    }
}

#[inline]
fn fast_hash64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^= h >> 33;
    h
}

pub struct SearchProgress {
    pub total_bytes: AtomicU64,
    pub processed_bytes: AtomicU64,
    pub total_lines: AtomicU64,
    pub matched_lines: AtomicU64,
    pub duplicates: AtomicU64,
    pub files_total: AtomicU64,
    pub files_done: AtomicU64,
    pub query_labels: Vec<String>,
    pub query_groups: Vec<String>,
    pub query_counts: Vec<AtomicU64>,
    pub query_files: Mutex<Vec<Option<PathBuf>>>,
    pub cancelled: AtomicBool,
    pub paused: AtomicBool,
    pause_lock: Mutex<bool>,
    pause_cv: Condvar,
    paused_since: Mutex<Option<Instant>>,
    paused_total_ms: AtomicU64,
    pub done: AtomicBool,
    pub started_at: Instant,
    pub finished_ms: AtomicU64,
    pub error: Mutex<Option<String>>,
    pub resolved_output_dir: Mutex<Option<PathBuf>>,
}

impl SearchProgress {
    pub fn new(queries: &CompiledQueries) -> Arc<Self> {
        let n = queries.entries.len();
        Arc::new(Self {
            total_bytes: AtomicU64::new(0),
            processed_bytes: AtomicU64::new(0),
            total_lines: AtomicU64::new(0),
            matched_lines: AtomicU64::new(0),
            duplicates: AtomicU64::new(0),
            files_total: AtomicU64::new(0),
            files_done: AtomicU64::new(0),
            query_labels: queries.entries.iter().map(|e| e.label.clone()).collect(),
            query_groups: queries.entries.iter().map(|e| e.group_name.clone()).collect(),
            query_counts: (0..n).map(|_| AtomicU64::new(0)).collect(),
            query_files: Mutex::new(vec![None; n]),
            cancelled: AtomicBool::new(false),
            paused: AtomicBool::new(false),
            pause_lock: Mutex::new(false),
            pause_cv: Condvar::new(),
            paused_since: Mutex::new(None),
            paused_total_ms: AtomicU64::new(0),
            done: AtomicBool::new(false),
            started_at: Instant::now(),
            finished_ms: AtomicU64::new(0),
            error: Mutex::new(None),
            resolved_output_dir: Mutex::new(None),
        })
    }

    pub fn set_paused(&self, pause: bool) {
        self.paused.store(pause, Ordering::Release);
        if let Ok(mut ps) = self.paused_since.lock() {
            if pause {
                if ps.is_none() {
                    *ps = Some(Instant::now());
                }
            } else if let Some(since) = ps.take() {
                self.paused_total_ms
                    .fetch_add(since.elapsed().as_millis() as u64, Ordering::Relaxed);
            }
        }
        if let Ok(mut guard) = self.pause_lock.lock() {
            *guard = pause;
            self.pause_cv.notify_all();
        }
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        self.set_paused(false);
    }

    pub fn wait_if_paused(&self) -> bool {
        if self.cancelled.load(Ordering::Relaxed) {
            return false;
        }
        if !self.paused.load(Ordering::Acquire) {
            return true;
        }
        if let Ok(mut guard) = self.pause_lock.lock() {
            while *guard && !self.cancelled.load(Ordering::Relaxed) {
                guard = match self.pause_cv.wait(guard) {
                    Ok(g) => g,
                    Err(e) => e.into_inner(),
                };
            }
        }
        !self.cancelled.load(Ordering::Relaxed)
    }

    pub fn active_elapsed_ms(&self) -> u64 {
        let finished = self.finished_ms.load(Ordering::Relaxed);
        if finished > 0 {
            return finished;
        }
        let wall_ms = self.started_at.elapsed().as_millis() as u64;
        let mut paused_ms = self.paused_total_ms.load(Ordering::Relaxed);
        if let Ok(ps) = self.paused_since.lock() {
            if let Some(since) = *ps {
                paused_ms = paused_ms.saturating_add(since.elapsed().as_millis() as u64);
            }
        }
        wall_ms.saturating_sub(paused_ms)
    }

    pub fn fraction(&self) -> f32 {
        let total = self.total_bytes.load(Ordering::Relaxed);
        if total == 0 {
            return if self.done.load(Ordering::Relaxed) {
                1.0
            } else {
                0.0
            };
        }
        (self.processed_bytes.load(Ordering::Relaxed) as f64 / total as f64).clamp(0.0, 1.0) as f32
    }

    pub fn lines_per_sec(&self) -> u64 {
        let ms = self.active_elapsed_ms();
        if !self.done.load(Ordering::Acquire) && ms < 50 {
            return 0;
        }
        let ms = ms.max(1);
        let lines = self.total_lines.load(Ordering::Relaxed);
        ((lines as f64) * 1000.0 / (ms as f64)).round() as u64
    }

    pub fn eta_seconds(&self) -> Option<u64> {
        let total = self.total_bytes.load(Ordering::Relaxed);
        let done = self.processed_bytes.load(Ordering::Relaxed);
        let ms = self.active_elapsed_ms();
        if total == 0 || done == 0 || done >= total || ms < 800 {
            return None;
        }
        let remaining_ratio = (total as f64 / done as f64) - 1.0;
        if remaining_ratio <= 0.0 {
            return Some(0);
        }
        let eta_s = remaining_ratio * (ms as f64 / 1000.0);
        if eta_s.is_finite() {
            Some(eta_s.ceil() as u64)
        } else {
            None
        }
    }

    pub fn queries_with_hits(&self) -> u64 {
        self.query_counts
            .iter()
            .filter(|c| c.load(Ordering::Relaxed) > 0)
            .count() as u64
    }
}

struct MatchItem {
    query_idx: u32,
    full_off: u32,
    full_len: u32,
    pair_off: u32,
    pair_len: u32,
    login_type: LoginType,
    full_hash: u64,
    pair_hash: u64,
}

struct SearchBatch {
    bytes: u64,
    lines: u64,
    file_boundary: bool,
    data: Vec<u8>,
    items: Vec<MatchItem>,
}

fn open_sequential(path: &Path) -> std::io::Result<File> {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_SEQUENTIAL_SCAN: u32 = 0x0800_0000;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_SEQUENTIAL_SCAN)
            .open(path)
    }
    #[cfg(not(target_os = "windows"))]
    {
        File::open(path)
    }
}

fn lower_current_thread_priority() {
    #[cfg(target_os = "windows")]
    {
        use std::ffi::c_void;
        #[link(name = "kernel32")]
        extern "system" {
            fn GetCurrentThread() -> *mut c_void;
            fn SetThreadPriority(h_thread: *mut c_void, n_priority: i32) -> i32;
        }
        unsafe {
            SetThreadPriority(GetCurrentThread(), -1);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn process_search_chunk(
    chunk: &[u8],
    queries: &CompiledQueries,
    use_colon: bool,
    use_pipe: bool,
    custom_formats: &[CustomFormat],
    compute_hash: bool,
    export_pairs: bool,
    remove_space_logins: bool,
    normalize_phones: bool,
    filter_rules: &FilterRules,
    progress: Option<&SearchProgress>,
) -> SearchBatch {
    let mut lines = 0u64;
    let mut data = Vec::with_capacity(chunk.len() / 8 + 1024);
    let mut items = Vec::with_capacity(256);
    let mut clean_buf: Vec<u8> = Vec::with_capacity(512);
    let mut host_buf = [0u8; 256];
    let mut matched_q: Vec<usize> = Vec::with_capacity(4);

    for (idx, raw_line) in chunk.split(|&b| b == b'\n').enumerate() {
        if (idx & 127) == 0 {
            if let Some(p) = progress {
                if !p.wait_if_paused() {
                    break;
                }
            }
        }
        if raw_line.is_empty() {
            continue;
        }
        let slice = crate::formats::clean_raw_line_bytes(
            raw_line,
            filter_rules.strip_spaces,
            &mut clean_buf,
        );

        let text_cow = String::from_utf8_lossy(slice);
        let line = text_cow.trim_matches(&['\r', '\n', ' ', '\t'][..]);
        if line.is_empty() {
            continue;
        }
        lines += 1;

        if filter_rules.should_exclude_raw_line(line.as_bytes()) {
            continue;
        }

        let ParseOutcome::Valid(rec) =
            parse_line_outcome(line, use_colon, use_pipe, custom_formats)
        else {
            continue;
        };
        if filter_rules.should_exclude_record(&rec) {
            continue;
        }
        if rec.url.is_none() && !queries.has_cred_queries() {
            continue;
        }
        let kind = rec.kind();
        let is_num = matches!(kind, RecordKind::UrlNumPass | RecordKind::NumPass);
        if remove_space_logins
            && !(normalize_phones && is_num)
            && (rec.login.contains(' ') || rec.login.contains('\t'))
        {
            continue;
        }

        let url_bytes = rec.url.map(str::as_bytes).unwrap_or(b"");
        let host_len = if let Some(url) = rec.url {
            let host = extract_host_slice(url);
            let len = host.len().min(host_buf.len());
            host_buf[..len].copy_from_slice(&host.as_bytes()[..len]);
            host_buf[..len].make_ascii_lowercase();
            len
        } else {
            0
        };
        let host_lower = &host_buf[..host_len];

        matched_q.clear();
        queries.for_each_match(
            line.as_bytes(),
            url_bytes,
            host_lower,
            rec.is_ip_port,
            rec.login,
            rec.pass,
            |q_idx| {
                if !matched_q.contains(&q_idx) {
                    matched_q.push(q_idx);
                }
            },
        );
        if matched_q.is_empty() {
            continue;
        }

        let norm_phone = normalize_phones && is_num;
        let full_off = data.len();
        rec.write_colon_line_opts(&mut data, norm_phone);
        let full_end = data.len();
        let full_hash = if compute_hash {
            fast_hash64(&data[full_off..full_end])
        } else {
            0
        };

        let (pair_off, pair_len, pair_hash, login_type) = if export_pairs {
            let p_off = data.len();
            rec.write_creds_only_opts(&mut data, norm_phone);
            let p_end = data.len();
            let p_hash = if compute_hash {
                fast_hash64(&data[p_off..p_end])
            } else {
                0
            };
            let lt = classify_login(rec.login);
            (p_off as u32, (p_end - p_off) as u32, p_hash, lt)
        } else {
            (0, 0, 0, LoginType::Log)
        };

        for &q_idx in &matched_q {
            items.push(MatchItem {
                query_idx: q_idx as u32,
                full_off: full_off as u32,
                full_len: (full_end - full_off) as u32,
                pair_off,
                pair_len,
                login_type,
                full_hash,
                pair_hash,
            });
        }
    }

    SearchBatch {
        bytes: chunk.len() as u64,
        lines,
        file_boundary: false,
        data,
        items,
    }
}

pub fn start_search_job<F: Fn() + Send + Sync + 'static>(
    config: SearchConfig,
    queries: CompiledQueries,
    progress: Arc<SearchProgress>,
    on_update: F,
) {
    std::thread::spawn(move || {
        let result = run_search_job(&config, &queries, &progress, &on_update);
        if let Err(err) = result {
            if let Ok(mut g) = progress.error.lock() {
                *g = Some(err);
            }
        }
        let elapsed = progress.active_elapsed_ms().max(1);
        progress.finished_ms.store(elapsed, Ordering::Relaxed);
        progress.done.store(true, Ordering::Release);
        on_update();
    });
}

fn sort_file_by_length(path: &Path) -> Result<(), String> {
    crate::joiner::sort_file_by_length(path)
}

pub(crate) fn run_search_job<F: Fn() + Send + Sync>(
    config: &SearchConfig,
    queries: &CompiledQueries,
    progress: &Arc<SearchProgress>,
    on_update: &F,
) -> Result<(), String> {
    lower_current_thread_priority();
    if config.input_paths.is_empty() {
        return Err("Не выбраны входные файлы".into());
    }
    if queries.is_empty() {
        return Err("Укажите хотя бы один домен или слово для поиска".into());
    }

    let mut total_bytes = 0u64;
    for p in &config.input_paths {
        total_bytes += fs::metadata(p).map(|m| m.len()).unwrap_or(0);
    }
    progress.total_bytes.store(total_bytes, Ordering::Relaxed);
    progress
        .files_total
        .store(config.input_paths.len() as u64, Ordering::Relaxed);
    on_update();

    let base_dir = config.output_dir.clone().unwrap_or_else(exe_dir);
    let out_dir = base_dir.join(format!("search_{}", local_timestamp_str()));
    fs::create_dir_all(&out_dir)
        .map_err(|e| format!("Не удалось создать папку результатов: {e}"))?;
    if let Ok(mut g) = progress.resolved_output_dir.lock() {
        *g = Some(out_dir.clone());
    }

    let worker_count = config.threads.clamp(1, 32);
    let mut worker_txs: Vec<mpsc::SyncSender<(Vec<u8>, bool)>> = Vec::with_capacity(worker_count);
    let mut worker_rxs: Vec<mpsc::Receiver<(Vec<u8>, bool)>> = Vec::with_capacity(worker_count);
    for _ in 0..worker_count {
        let (tx, rx) = mpsc::sync_channel::<(Vec<u8>, bool)>(4);
        worker_txs.push(tx);
        worker_rxs.push(rx);
    }
    let (batch_tx, batch_rx) = mpsc::sync_channel::<SearchBatch>(worker_count * 3);

    // 1. Reader
    let files = config.input_paths.clone();
    let reader_progress = Arc::clone(progress);
    let reader_err: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let reader_err_clone = Arc::clone(&reader_err);

    let reader_handle = std::thread::spawn(move || {
        lower_current_thread_priority();
        let mut next_w = 0usize;
        let mut send_chunk = |item: (Vec<u8>, bool)| -> bool {
            let mut payload = item;
            loop {
                if !reader_progress.wait_if_paused() {
                    return false;
                }
                for _ in 0..worker_txs.len() {
                    let idx = next_w % worker_txs.len();
                    next_w = next_w.wrapping_add(1);
                    match worker_txs[idx].try_send(payload) {
                        Ok(()) => return true,
                        Err(mpsc::TrySendError::Full(p)) => payload = p,
                        Err(mpsc::TrySendError::Disconnected(_)) => return false,
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        };

        for file_path in files {
            if !reader_progress.wait_if_paused() {
                return;
            }
            let file = match open_sequential(&file_path) {
                Ok(f) => f,
                Err(e) => {
                    if let Ok(mut g) = reader_err_clone.lock() {
                        *g = Some(format!("Не удалось открыть {}: {e}", file_path.display()));
                    }
                    return;
                }
            };
            let mut reader = BufReader::with_capacity(2 * 1024 * 1024, file);
            let mut chunk = Vec::with_capacity(1024 * 1024 + 4096);
            loop {
                if !reader_progress.wait_if_paused() {
                    return;
                }
                match reader.read_until(b'\n', &mut chunk) {
                    Ok(0) => break,
                    Ok(_) => {
                        if chunk.len() >= 1024 * 1024 {
                            let full = std::mem::replace(
                                &mut chunk,
                                Vec::with_capacity(1024 * 1024 + 4096),
                            );
                            if !send_chunk((full, false)) {
                                return;
                            }
                        }
                    }
                    Err(e) => {
                        if let Ok(mut g) = reader_err_clone.lock() {
                            *g = Some(format!("Ошибка чтения {}: {e}", file_path.display()));
                        }
                        return;
                    }
                }
            }
            if reader_progress.wait_if_paused() && !send_chunk((chunk, true)) {
                return;
            }
            reader_progress.files_done.fetch_add(1, Ordering::Relaxed);
        }
    });

    // 2. Workers
    let queries_arc = Arc::new(queries.clone());
    let mut worker_handles = Vec::with_capacity(worker_count);
    for rx in worker_rxs {
        let tx = batch_tx.clone();
        let prog = Arc::clone(progress);
        let q = Arc::clone(&queries_arc);
        let use_colon = config.use_colon;
        let use_pipe = config.use_pipe;
        let custom_formats = config.custom_formats.clone();
        let compute_hash = config.remove_duplicates;
        let export_pairs = config.export_creds_pairs;
        let remove_space_logins = config.remove_space_logins;
        let normalize_phones = config.normalize_phones;
        let filter_rules = config.filter_rules.clone();

        worker_handles.push(std::thread::spawn(move || {
            lower_current_thread_priority();
            loop {
                if !prog.wait_if_paused() {
                    break;
                }
                let (chunk, file_boundary) =
                    match rx.recv_timeout(std::time::Duration::from_millis(5)) {
                        Ok(c) => c,
                        Err(mpsc::RecvTimeoutError::Timeout) => continue,
                        Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    };
                let mut batch = process_search_chunk(
                    &chunk,
                    &q,
                    use_colon,
                    use_pipe,
                    &custom_formats,
                    compute_hash,
                    export_pairs,
                    remove_space_logins,
                    normalize_phones,
                    &filter_rules,
                    Some(&prog),
                );
                batch.file_boundary = file_boundary;
                loop {
                    if !prog.wait_if_paused() {
                        return;
                    }
                    match tx.try_send(batch) {
                        Ok(()) => break,
                        Err(mpsc::TrySendError::Full(b)) => {
                            batch = b;
                            std::thread::sleep(std::time::Duration::from_millis(1));
                        }
                        Err(mpsc::TrySendError::Disconnected(_)) => return,
                    }
                }
            }
        }));
    }
    drop(batch_tx);

    // 3. Async Disk-Writer (4 файла внутри папки запроса: `<group>_url_log_pass.txt`, `_log_pass.txt`, `_mail_pass.txt`, `_num_pass.txt`)
    #[derive(Clone, Copy, PartialEq, Eq, Hash)]
    enum SubFile {
        UrlLogPass,
        LogPass,
        MailPass,
        NumPass,
    }
    enum DiskCmd {
        Write(usize, SubFile, Vec<u8>),
        FlushAll,
    }

    let (disk_tx, disk_rx) = mpsc::sync_channel::<DiskCmd>(128);
    let disk_out_dir = out_dir.clone();
    let disk_groups = progress.query_groups.clone();
    let disk_progress = Arc::clone(progress);
    let disk_err: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let disk_err_clone = Arc::clone(&disk_err);
    let written_paths: Arc<Mutex<HashSet<PathBuf>>> = Arc::new(Mutex::new(HashSet::new()));
    let written_paths_clone = Arc::clone(&written_paths);

    let disk_handle = std::thread::spawn(move || {
        lower_current_thread_priority();
        let mut writers: HashMap<(usize, SubFile), BufWriter<File>> = HashMap::new();
        let mut open_order: std::collections::VecDeque<(usize, SubFile)> =
            std::collections::VecDeque::new();
        let mut local_err: Option<String> = None;

        for cmd in disk_rx {
            match cmd {
                DiskCmd::Write(q_idx, sub, bytes) => {
                    let key = (q_idx, sub);
                    if !writers.contains_key(&key) {
                        if writers.len() >= 512 {
                            if let Some(old_k) = open_order.pop_front() {
                                if let Some(mut old_w) = writers.remove(&old_k) {
                                    let _ = old_w.flush();
                                }
                            }
                        }
                        let group = &disk_groups[key.0];
                        let gdir = disk_out_dir.join(group);
                        if let Err(err) = fs::create_dir_all(&gdir) {
                            local_err = Some(format!("Ошибка создания папки: {err}"));
                            break;
                        }
                        let suffix = match key.1 {
                            SubFile::UrlLogPass => "url_log_pass.txt",
                            SubFile::LogPass => "log_pass.txt",
                            SubFile::MailPass => "mail_pass.txt",
                            SubFile::NumPass => "num_pass.txt",
                        };
                        let target = gdir.join(format!("{group}_{suffix}"));
                        if key.1 == SubFile::UrlLogPass {
                            if let Ok(mut qf) = disk_progress.query_files.lock() {
                                if let Some(slot) = qf.get_mut(key.0) {
                                    *slot = Some(target.clone());
                                }
                            }
                        }
                        if let Ok(mut wp) = written_paths_clone.lock() {
                            wp.insert(target.clone());
                        }
                        match OpenOptions::new().create(true).append(true).open(&target) {
                            Ok(f) => {
                                writers.insert(key, BufWriter::with_capacity(512 * 1024, f));
                                open_order.push_back(key);
                            }
                            Err(err) => {
                                local_err = Some(format!("Ошибка создания файла: {err}"));
                                break;
                            }
                        }
                    }
                    if let Some(writer) = writers.get_mut(&key) {
                        if let Err(err) = writer.write_all(&bytes) {
                            local_err = Some(format!("Ошибка записи: {err}"));
                            break;
                        }
                    }
                }
                DiskCmd::FlushAll => {
                    for w in writers.values_mut() {
                        let _ = w.flush();
                    }
                }
            }
        }
        for w in writers.values_mut() {
            let _ = w.flush();
        }
        if let Some(err) = local_err {
            if let Ok(mut g) = disk_err_clone.lock() {
                *g = Some(err);
            }
            disk_progress.cancel();
        }
    });

    // 4. Дедупликация и раздача в Disk-Writer
    let mut seen_full: Option<ShardedHashSet> = if config.remove_duplicates {
        Some(ShardedHashSet::new())
    } else {
        None
    };
    let mut seen_pairs: Option<ShardedHashSet> =
        if config.remove_duplicates && config.export_creds_pairs {
            Some(ShardedHashSet::new())
        } else {
            None
        };

    let mut bufs: HashMap<(usize, SubFile), Vec<u8>> = HashMap::new();
    let flush_every = config.flush_every.max(1_000);
    let mut lines_since_flush = 0u64;
    let mut last_ui_notify = Instant::now();

    let send_disk = |cmd: DiskCmd| -> bool {
        let mut c = cmd;
        loop {
            if !progress.wait_if_paused() {
                return false;
            }
            match disk_tx.try_send(c) {
                Ok(()) => return true,
                Err(mpsc::TrySendError::Full(cmd_back)) => {
                    c = cmd_back;
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                Err(mpsc::TrySendError::Disconnected(_)) => return false,
            }
        }
    };

    loop {
        if !progress.wait_if_paused() {
            break;
        }
        let batch = match batch_rx.recv_timeout(std::time::Duration::from_millis(10)) {
            Ok(b) => b,
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        };

        let mut batch_matched = 0u64;
        let mut batch_dups = 0u64;
        let mut aborted = false;

        for item in &batch.items {
            if progress.cancelled.load(Ordering::Relaxed) {
                aborted = true;
                break;
            }
            let q_idx = item.query_idx as usize;
            let q_mix = (item.query_idx as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
            if let Some(seen) = seen_full.as_mut() {
                if !seen.insert(item.full_hash ^ q_mix) {
                    batch_dups += 1;
                    continue;
                }
            }

            let full_bytes =
                &batch.data[item.full_off as usize..(item.full_off + item.full_len) as usize];
            let b = bufs
                .entry((q_idx, SubFile::UrlLogPass))
                .or_insert_with(|| Vec::with_capacity(64 * 1024));
            b.extend_from_slice(full_bytes);
            b.push(b'\n');
            if b.len() >= 256 * 1024 {
                let to_send = std::mem::replace(b, Vec::with_capacity(64 * 1024));
                if !send_disk(DiskCmd::Write(q_idx, SubFile::UrlLogPass, to_send)) {
                    aborted = true;
                    break;
                }
            }

            progress.query_counts[q_idx].fetch_add(1, Ordering::Relaxed);
            batch_matched += 1;

            if config.export_creds_pairs && item.pair_len > 0 {
                let pair_unique = match seen_pairs.as_mut() {
                    Some(sp) => sp.insert(item.pair_hash ^ q_mix),
                    None => true,
                };
                if pair_unique {
                    let pair_bytes = &batch.data
                        [item.pair_off as usize..(item.pair_off + item.pair_len) as usize];
                    let sub = match item.login_type {
                        LoginType::Log => SubFile::LogPass,
                        LoginType::Mail => SubFile::MailPass,
                        LoginType::Num => SubFile::NumPass,
                    };
                    let pb = bufs
                        .entry((q_idx, sub))
                        .or_insert_with(|| Vec::with_capacity(32 * 1024));
                    pb.extend_from_slice(pair_bytes);
                    pb.push(b'\n');
                    if pb.len() >= 256 * 1024 {
                        let to_send = std::mem::replace(pb, Vec::with_capacity(32 * 1024));
                        if !send_disk(DiskCmd::Write(q_idx, sub, to_send)) {
                            aborted = true;
                            break;
                        }
                    }
                }
            }
        }

        if !aborted {
            progress
                .processed_bytes
                .fetch_add(batch.bytes, Ordering::Relaxed);
            progress
                .total_lines
                .fetch_add(batch.lines, Ordering::Relaxed);
            lines_since_flush += batch.lines;

            if lines_since_flush >= flush_every || batch.file_boundary {
                for (&(q_idx, sub), buf) in bufs.iter_mut() {
                    if !buf.is_empty() {
                        let to_send = std::mem::take(buf);
                        if !send_disk(DiskCmd::Write(q_idx, sub, to_send)) {
                            aborted = true;
                            break;
                        }
                    }
                }
                if !aborted {
                    let _ = send_disk(DiskCmd::FlushAll);
                }
                lines_since_flush = 0;
            }
        }
        if batch_matched > 0 {
            progress
                .matched_lines
                .fetch_add(batch_matched, Ordering::Relaxed);
        }
        if batch_dups > 0 {
            progress.duplicates.fetch_add(batch_dups, Ordering::Relaxed);
        }

        if last_ui_notify.elapsed().as_millis() >= 60 {
            last_ui_notify = Instant::now();
            on_update();
        }
        if aborted {
            break;
        }
    }

    if !progress.cancelled.load(Ordering::Relaxed) {
        for ((q_idx, sub), buf) in bufs.drain() {
            if !buf.is_empty() {
                let _ = disk_tx.send(DiskCmd::Write(q_idx, sub, buf));
            }
        }
    }

    drop(batch_rx);
    drop(disk_tx);

    let _ = reader_handle.join();
    for h in worker_handles {
        let _ = h.join();
    }
    let _ = disk_handle.join();

    if let Some(s) = seen_full.take() {
        std::thread::spawn(move || drop(s));
    }
    if let Some(s) = seen_pairs.take() {
        std::thread::spawn(move || drop(s));
    }

    let write_err = disk_err.lock().ok().and_then(|mut g| g.take());

    // Опциональная сортировка по длине + переименование папок с количеством строк (`roblox.com 12450`)
    if write_err.is_none() && !progress.cancelled.load(Ordering::Relaxed) {
        if config.sort_by_length {
            if let Ok(paths) = written_paths.lock() {
                for p in paths.iter() {
                    let _ = sort_file_by_length(p);
                }
            }
        }
        for (q_idx, group) in progress.query_groups.iter().enumerate() {
            let cnt = progress.query_counts[q_idx].load(Ordering::Relaxed);
            if cnt == 0 {
                continue;
            }
            let old_dir = out_dir.join(group);
            let new_dir = out_dir.join(format!("{group} {cnt}"));
            if old_dir.exists() && old_dir != new_dir && fs::rename(&old_dir, &new_dir).is_ok() {
                if let Ok(mut qf) = progress.query_files.lock() {
                    if let Some(slot) = qf.get_mut(q_idx) {
                        if let Some(old_file) = slot.as_ref() {
                            if let Some(fname) = old_file.file_name() {
                                *slot = Some(new_dir.join(fname));
                            }
                        }
                    }
                }
            }
        }
    }

    // Если ничего не записалось — удаляем пустую папку результата
    if let Ok(mut rd) = fs::read_dir(&out_dir) {
        if rd.next().is_none() {
            let _ = fs::remove_dir(&out_dir);
            if let Ok(mut g) = progress.resolved_output_dir.lock() {
                *g = None;
            }
        }
    }

    if let Some(err) = write_err {
        return Err(err);
    }
    if let Ok(mut g) = reader_err.lock() {
        if let Some(err) = g.take() {
            return Err(err);
        }
    }
    Ok(())
}

/// Загружает ранее сохранённую папку результатов «Поиска по URL» (`search_*`)
/// прямо в интерфейс программы без повторного прогона базы.
pub fn load_search_result_dir(dir: &Path) -> Result<Arc<SearchProgress>, String> {
    let entries = fs::read_dir(dir).map_err(|e| format!("Не удалось открыть папку: {e}"))?;
    let mut labels = Vec::new();
    let mut groups = Vec::new();
    let mut counts = Vec::new();
    let mut files = Vec::new();
    let mut total_matched = 0u64;

    for ent in entries.flatten() {
        let path = ent.path();
        if !path.is_dir() {
            continue;
        }
        let dir_name = ent.file_name().to_string_lossy().into_owned();
        let (group, parsed_cnt) = match dir_name.rsplit_once(' ') {
            Some((left, right)) if !left.is_empty() && right.parse::<u64>().is_ok() => {
                (left.to_string(), right.parse::<u64>().ok())
            }
            _ => (dir_name.clone(), None),
        };

        let primary = [
            format!("{group}_url_log_pass.txt"),
            format!("{group}_log_pass.txt"),
            format!("{group}_mail_pass.txt"),
            format!("{group}_num_pass.txt"),
        ]
        .into_iter()
        .map(|f| path.join(f))
        .find(|p| p.exists())
        .or_else(|| {
            fs::read_dir(&path).ok()?.flatten().find_map(|f| {
                let p = f.path();
                (p.is_file() && p.extension().is_some_and(|e| e.eq_ignore_ascii_case("txt")))
                    .then_some(p)
            })
        });

        let Some(primary_file) = primary else {
            continue;
        };

        let cnt = parsed_cnt.unwrap_or_else(|| count_file_lines_fast(&primary_file));
        let label = if let Some(rest) = group.strip_prefix("port_") {
            format!("port:{rest}")
        } else if let Some(rest) = group.strip_prefix("domain_") {
            format!("domain:{rest}")
        } else if let Some(rest) = group.strip_prefix("path_") {
            format!("path:{rest}")
        } else if let Some(rest) = group.strip_prefix("url_") {
            format!("url:{rest}")
        } else if let Some(rest) = group.strip_prefix("mail_") {
            format!("@{rest}")
        } else if let Some(rest) = group.strip_prefix("pass_") {
            format!("pass:{rest}")
        } else if let Some(rest) = group.strip_prefix("log_") {
            format!("log:{rest}")
        } else if let Some(rest) = group.strip_prefix("word_") {
            format!("word:{rest}")
        } else {
            group.clone()
        };

        total_matched = total_matched.saturating_add(cnt);
        labels.push(label);
        groups.push(group);
        counts.push(AtomicU64::new(cnt));
        files.push(Some(primary_file));
    }

    if labels.is_empty() {
        return Err("В выбранной папке не найдены результаты поиска по URL".into());
    }

    Ok(Arc::new(SearchProgress {
        total_bytes: AtomicU64::new(1),
        processed_bytes: AtomicU64::new(1),
        total_lines: AtomicU64::new(total_matched),
        matched_lines: AtomicU64::new(total_matched),
        duplicates: AtomicU64::new(0),
        files_total: AtomicU64::new(labels.len() as u64),
        files_done: AtomicU64::new(labels.len() as u64),
        query_labels: labels,
        query_groups: groups,
        query_counts: counts,
        query_files: Mutex::new(files),
        cancelled: AtomicBool::new(false),
        paused: AtomicBool::new(false),
        pause_lock: Mutex::new(false),
        pause_cv: Condvar::new(),
        paused_since: Mutex::new(None),
        paused_total_ms: AtomicU64::new(0),
        done: AtomicBool::new(true),
        started_at: Instant::now(),
        finished_ms: AtomicU64::new(1),
        error: Mutex::new(None),
        resolved_output_dir: Mutex::new(Some(dir.to_path_buf())),
    }))
}

fn count_file_lines_fast(path: &Path) -> u64 {
    let Ok(mut f) = File::open(path) else {
        return 0;
    };
    let mut buf = vec![0u8; 512 * 1024];
    let mut lines = 0u64;
    loop {
        match std::io::Read::read(&mut f, &mut buf) {
            Ok(0) => break,
            Ok(n) => {
                lines += buf[..n].iter().filter(|&&b| b == b'\n').count() as u64;
            }
            Err(_) => break,
        }
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_domains_and_keywords() {
        let q = parse_queries("https://www.roblox.com/login\nsteam\npaypal.com, github.com");
        assert_eq!(q.entries.len(), 4);
        assert!(q.entries[0].is_domain);
        assert_eq!(q.entries[0].label, "www.roblox.com");
        assert!(!q.entries[1].is_domain);
        assert_eq!(q.entries[1].label, "steam");
        assert!(q.entries[2].is_domain);
        assert_eq!(q.entries[2].label, "paypal.com");
    }

    #[test]
    fn matches_domain_suffixes_and_keywords_accurately() {
        let q = parse_queries("roblox.com\nsteampowered");
        let chunk = concat!(
            "https://www.roblox.com/login:user1:pass1\n",
            "https://notroblox.com/login:user2:pass2\n",
            "https://store.steampowered.com/login:gamer@mail.com:pass3\n",
            "roblox.com:user4:pass4\n",
        )
        .as_bytes();
        let rules = FilterRules::default();
        let batch = process_search_chunk(chunk, &q, true, true, &[], true, true, false, false, &rules, None);
        // Должно найти: www.roblox.com (q=0), store.steampowered.com (q=1), roblox.com (q=0). NOT notroblox.com!
        assert_eq!(batch.items.len(), 3);
        let q0: Vec<String> = batch
            .items
            .iter()
            .filter(|i| i.query_idx == 0)
            .map(|i| {
                String::from_utf8_lossy(
                    &batch.data[i.full_off as usize..(i.full_off + i.full_len) as usize],
                )
                .into_owned()
            })
            .collect();
        assert_eq!(q0.len(), 2);
        assert!(q0.contains(&"https://www.roblox.com/login:user1:pass1".to_string()));
        assert!(q0.contains(&"https://roblox.com:user4:pass4".to_string()));

        // Поддомен `console.example.com` ищет ТОЛЬКО `console.example.com`, но НЕ `web.example.com` и НЕ `example.com`
        let q_sub = parse_queries("console.example.com");
        let chunk_sub = concat!(
            "https://console.example.com/a:u1:p1\n",
            "https://web.example.com/b:u2:p2\n",
            "https://example.com/c:u3:p3\n",
        )
        .as_bytes();
        let b_sub = process_search_chunk(chunk_sub, &q_sub, true, true, &[], true, false, false, false, &rules, None);
        assert_eq!(b_sub.items.len(), 1);

        // Иерархия поддоменов: brand.com -> всё; console.brand.com -> console + v1.console; v1.console.brand.com -> только v1.console
        let hier_chunk = concat!(
            "https://brand.com/login:u1:p1\n",
            "https://console.brand.com/login:u2:p2\n",
            "https://v1.console.brand.com/login:u3:p3\n",
            "https://mail.brand.com/login:u4:p4\n",
        )
        .as_bytes();
        assert_eq!(
            process_search_chunk(hier_chunk, &parse_queries("brand.com"), true, true, &[], true, false, false, false, &rules, None).items.len(),
            4
        );
        assert_eq!(
            process_search_chunk(hier_chunk, &parse_queries("console.brand.com"), true, true, &[], true, false, false, false, &rules, None).items.len(),
            2
        );
        assert_eq!(
            process_search_chunk(hier_chunk, &parse_queries("v1.console.brand.com"), true, true, &[], true, false, false, false, &rules, None).items.len(),
            1
        );

        // Одиночный домен без зоны (`brand`): находит brand.com, brand.org, brand.net, console.brand.com, v1.console.brand.com,
        // но НЕ триггерит mybrand.com, xbrand.org, example.com/brand
        let bare_label_chunk = concat!(
            "https://brand.com/login:u1:p1\n",
            "https://brand.org/login:u2:p2\n",
            "https://brand.net/login:u3:p3\n",
            "https://console.brand.com/login:u4:p4\n",
            "https://v1.console.brand.com/login:u5:p5\n",
            "https://mybrand.com/login:u6:p6\n",
            "https://xbrand.org/login:u7:p7\n",
            "https://example.com/brand/login:u8:p8\n",
        )
        .as_bytes();
        assert_eq!(
            process_search_chunk(bare_label_chunk, &parse_queries("brand"), true, true, &[], true, false, false, false, &rules, None).items.len(),
            5
        );
    }

    #[test]
    fn matches_port_domain_zone_and_path_operators() {
        let rules = FilterRules::default();

        // 1. `port:22` — только `ip:port:log:pass` с портом 22
        let port_chunk = concat!(
            "14.97.241.91:22:root:pass1\n",
            "14.97.241.92:2222:root:pass2\n",
            "14.97.241.93:21:ftp:pass3\n",
            "https://example.com:22/login:user:pass4\n",
            "IN 37.187.101.146:22:admin:pass5\n",
        )
        .as_bytes();
        let b_port = process_search_chunk(
            port_chunk,
            &parse_queries("port:22"),
            true,
            true,
            &[],
            true,
            false,
            false,
            false,
            &rules,
            None,
        );
        assert_eq!(b_port.items.len(), 2);

        // 2. `domain:ru`, `.net`, `domain:com.br` — зоны доменов (не ловит rutube.com и site.com/ru)
        let zone_chunk = concat!(
            "https://example.ru/login:u1:p1\n",
            "https://sub.shop.ru:u2:p2\n",
            "https://rutube.com/login:u3:p3\n",
            "https://site.com/ru/login:u4:p4\n",
            "https://portal.net/auth:u5:p5\n",
            "https://loja.com.br/login:u6:p6\n",
        )
        .as_bytes();
        let b_ru = process_search_chunk(
            zone_chunk,
            &parse_queries("domain:ru"),
            true,
            true,
            &[],
            true,
            false,
            false,
            false,
            &rules,
            None,
        );
        assert_eq!(b_ru.items.len(), 2);

        let b_net = process_search_chunk(
            zone_chunk,
            &parse_queries(".net"),
            true,
            true,
            &[],
            true,
            false,
            false,
            false,
            &rules,
            None,
        );
        assert_eq!(b_net.items.len(), 1);

        let b_br = process_search_chunk(
            zone_chunk,
            &parse_queries("domain:com.br"),
            true,
            true,
            &[],
            true,
            false,
            false,
            false,
            &rules,
            None,
        );
        assert_eq!(b_br.items.len(), 1);

        // 3. `path:wp-login`, `/wp-admin`, `path:wp-` и просто `wp-` — поиск по пути URL
        let path_chunk = concat!(
            "myshop.com/wp-login:admin:pass1\n",
            "https://blog.site.org/wp-admin/index.php:editor:pass2\n",
            "https://site.net/wp-content/portal:u3:p3\n",
            "https://wp-login.com/:u4:p4\n",
            "https://normal.com/login:u5:p5\n",
        )
        .as_bytes();
        assert_eq!(
            process_search_chunk(
                path_chunk,
                &parse_queries("path:wp-login"),
                true,
                true,
                &[],
                true,
                false,
                false,
                false,
                &rules,
                None,
            )
            .items
            .len(),
            1
        );
        assert_eq!(
            process_search_chunk(
                path_chunk,
                &parse_queries("/wp-admin"),
                true,
                true,
                &[],
                true,
                false,
                false,
                false,
                &rules,
                None,
            )
            .items
            .len(),
            1
        );
        assert_eq!(
            process_search_chunk(
                path_chunk,
                &parse_queries("path:wp-"),
                true,
                true,
                &[],
                true,
                false,
                false,
                false,
                &rules,
                None,
            )
            .items
            .len(),
            3
        );
        // `wp-` без префикса также ищет как подстроку URL (ловит все 4 строки с `wp-`)
        assert_eq!(
            process_search_chunk(
                path_chunk,
                &parse_queries("wp-"),
                true,
                true,
                &[],
                true,
                false,
                false,
                false,
                &rules,
                None,
            )
            .items
            .len(),
            4
        );

        // 4. Поиск по почтовому домену, паролю и логину
        let cred_chunk = concat!(
            "https://site.com/login:user1@example.net:Pass1\n",
            "user2@example.net:Pass2\n",
            "https://example.net/login:other@example.com:Pass3\n",
            "https://site.org:user@example.com:testpass1\n",
            "plainuser:testpass1\n",
            "https://panel.net:TestUser99:Secret!\n",
        )
        .as_bytes();
        assert_eq!(
            process_search_chunk(
                cred_chunk,
                &parse_queries("@example.net"),
                true,
                true,
                &[],
                true,
                false,
                false,
                false,
                &rules,
                None,
            )
            .items
            .len(),
            2
        );
        assert_eq!(
            process_search_chunk(
                cred_chunk,
                &parse_queries("pass:testpass1"),
                true,
                true,
                &[],
                true,
                false,
                false,
                false,
                &rules,
                None,
            )
            .items
            .len(),
            2
        );
        assert_eq!(
            process_search_chunk(
                cred_chunk,
                &parse_queries("log:testuser99"),
                true,
                true,
                &[],
                true,
                false,
                false,
                false,
                &rules,
                None,
            )
            .items
            .len(),
            1
        );
    }

    #[test]
    fn matches_host_segment_wildcard_patterns() {
        let rules = FilterRules::default();
        let data = b"https://console.aws.com/login:u1:p1\n\
https://console.example.org:u2:p2\n\
http://console.aws.com/login:u3:p3\n\
https://console.example.com.br/panel:u4:p4\n\
https://console.cloud.google.com:u5:p5\n\
https://v1.console.aws.com:u6:p6\n\
https://panel.aws.com:u7:p7\n";

        // 3 сегмента + строго https:// -> только console.aws.com и console.example.org
        let q3_https = parse_queries("https://console.*.*");
        assert_eq!(q3_https.host_patterns.len(), 1);
        let r3_https = process_search_chunk(
            data, &q3_https, true, true, &[], true, false, false, false, &rules, None,
        );
        assert_eq!(r3_https.items.len(), 2);

        // 3 сегмента без схемы -> и https://, и http:// (3 строки)
        let q3_any = parse_queries("console.*.*");
        let r3_any = process_search_chunk(
            data, &q3_any, true, true, &[], true, false, false, false, &rules, None,
        );
        assert_eq!(r3_any.items.len(), 3);

        // 4 сегмента + строго https:// -> console.example.com.br и console.cloud.google.com
        let q4_https = parse_queries("https://console.*.*.*");
        let r4_https = process_search_chunk(
            data, &q4_https, true, true, &[], true, false, false, false, &rules, None,
        );
        assert_eq!(r4_https.items.len(), 2);
    }
}
