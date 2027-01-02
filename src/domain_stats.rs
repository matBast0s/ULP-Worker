//! Многопоточный счётчик доменов и почтовых доменов (модуль «Счётчик доменов»).
//! Подсчитывает самые частые домены сайтов (`roblox.com - 185 400`) или почтовые домены (`@gmail.com - 412 000`),
//! показывает живой Топ-50 и сохраняет полный отчёт в `domains.txt` и `domains_only.txt`.

use crate::formats::{parse_line_outcome, CustomFormat, FilterRules, ParseOutcome};
use crate::splitter::{exe_dir, local_timestamp_str};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::time::Instant;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum DomainStatsMode {
    WebDomains,
    MailDomains,
}

#[derive(Clone)]
pub struct DomainStatsConfig {
    pub input_paths: Vec<PathBuf>,
    pub output_dir: Option<PathBuf>,
    pub mode: DomainStatsMode,
    pub use_colon: bool,
    pub use_pipe: bool,
    pub custom_formats: Vec<CustomFormat>,
    pub filter_rules: FilterRules,
    pub threads: usize,
}

pub struct DomainStatsProgress {
    pub total_bytes: AtomicU64,
    pub processed_bytes: AtomicU64,
    pub total_lines: AtomicU64,
    pub matched_lines: AtomicU64,
    pub unique_domains: AtomicU64,
    pub top_hit_count: AtomicU64,
    pub top_preview: Mutex<Vec<(String, u64)>>,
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
    pub result_file: Mutex<Option<PathBuf>>,
}

impl DomainStatsProgress {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            total_bytes: AtomicU64::new(0),
            processed_bytes: AtomicU64::new(0),
            total_lines: AtomicU64::new(0),
            matched_lines: AtomicU64::new(0),
            unique_domains: AtomicU64::new(0),
            top_hit_count: AtomicU64::new(0),
            top_preview: Mutex::new(Vec::new()),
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
            result_file: Mutex::new(None),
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
        if let Ok(mut g) = self.pause_lock.lock() {
            *g = pause;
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
        let fin = self.finished_ms.load(Ordering::Relaxed);
        if fin > 0 {
            return fin;
        }
        let mut paused = self.paused_total_ms.load(Ordering::Relaxed);
        if let Ok(ps) = self.paused_since.lock() {
            if let Some(since) = *ps {
                paused += since.elapsed().as_millis() as u64;
            }
        }
        (self.started_at.elapsed().as_millis() as u64).saturating_sub(paused)
    }

    pub fn fraction(&self) -> f32 {
        let total = self.total_bytes.load(Ordering::Relaxed);
        if total == 0 {
            return if self.done.load(Ordering::Acquire) {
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
        if total == 0 || done == 0 || done >= total || ms < 600 {
            return None;
        }
        let ratio = (total as f64 / done as f64) - 1.0;
        if ratio <= 0.0 {
            return Some(0);
        }
        let eta = ratio * (ms as f64 / 1000.0);
        eta.is_finite().then_some(eta.ceil() as u64)
    }
}

#[cfg(windows)]
fn lower_current_thread_priority() {
    extern "system" {
        fn GetCurrentThread() -> *mut std::ffi::c_void;
        fn SetThreadPriority(hThread: *mut std::ffi::c_void, nPriority: i32) -> i32;
    }
    unsafe {
        let _ = SetThreadPriority(GetCurrentThread(), -1);
    }
}

#[cfg(not(windows))]
fn lower_current_thread_priority() {}

fn extract_web_domain(url: &str) -> Option<String> {
    let rest = if url.len() >= 8 && url.as_bytes()[..8].eq_ignore_ascii_case(b"https://") {
        &url[8..]
    } else if url.len() >= 7 && url.as_bytes()[..7].eq_ignore_ascii_case(b"http://") {
        &url[7..]
    } else {
        url
    };
    let rest = rest.strip_prefix("//").unwrap_or(rest);
    let end = rest.find(['/', '?', '#', ':']).unwrap_or(rest.len());
    let host = rest[..end].trim_end_matches('.');
    if host.is_empty() || !host.contains('.') {
        return None;
    }
    let mut lower = host.to_ascii_lowercase();
    if let Some(stripped) = lower.strip_prefix("www.") {
        if stripped.contains('.') {
            lower = stripped.to_string();
        }
    }
    Some(lower)
}

fn extract_mail_domain(login: &str) -> Option<String> {
    let at = login.rfind('@')?;
    let dom = login[at + 1..].trim().trim_end_matches('.');
    if dom.is_empty() || !dom.contains('.') || dom.contains(' ') {
        return None;
    }
    Some(format!("@{}", dom.to_ascii_lowercase()))
}

struct StatsBatch {
    bytes: u64,
    lines: u64,
    matched: u64,
    local_counts: Vec<(String, u64)>,
}

fn process_domain_chunk(
    chunk: &[u8],
    mode: DomainStatsMode,
    use_colon: bool,
    use_pipe: bool,
    custom_formats: &[CustomFormat],
    filter_rules: &FilterRules,
    progress: Option<&DomainStatsProgress>,
) -> StatsBatch {
    let mut local_map: HashMap<String, u64> = HashMap::with_capacity(4096);
    let mut clean_buf: Vec<u8> = Vec::new();
    let mut lines = 0u64;
    let mut matched = 0u64;

    for (idx, raw_line) in chunk.split(|&b| b == b'\n').enumerate() {
        if (idx & 255) == 0 {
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

        let key_opt = match mode {
            DomainStatsMode::WebDomains => {
                if rec.is_ip_port {
                    None
                } else {
                    rec.url.and_then(extract_web_domain)
                }
            }
            DomainStatsMode::MailDomains => extract_mail_domain(rec.login),
        };

        if let Some(key) = key_opt {
            matched += 1;
            *local_map.entry(key).or_insert(0) += 1;
        }
    }

    StatsBatch {
        bytes: chunk.len() as u64,
        lines,
        matched,
        local_counts: local_map.into_iter().collect(),
    }
}

pub fn start_domain_stats_job<F: Fn() + Send + Sync + 'static>(
    config: DomainStatsConfig,
    progress: Arc<DomainStatsProgress>,
    on_update: F,
) {
    std::thread::spawn(move || {
        let res = run_domain_stats_job(&config, &progress, &on_update);
        if let Err(err) = res {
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

fn format_num_spaces(mut n: u64) -> String {
    if n == 0 {
        return "0".into();
    }
    let mut parts = Vec::new();
    while n > 0 {
        if n >= 1000 {
            parts.push(format!("{:03}", n % 1000));
        } else {
            parts.push(format!("{}", n));
        }
        n /= 1000;
    }
    parts.reverse();
    parts.join(" ")
}

pub(crate) fn run_domain_stats_job<F: Fn() + Send + Sync>(
    config: &DomainStatsConfig,
    progress: &Arc<DomainStatsProgress>,
    on_update: &F,
) -> Result<(), String> {
    lower_current_thread_priority();
    if config.input_paths.is_empty() {
        return Err("Не выбраны входные файлы".into());
    }

    let mut total_bytes = 0u64;
    for p in &config.input_paths {
        total_bytes = total_bytes.saturating_add(fs::metadata(p).map(|m| m.len()).unwrap_or(0));
    }
    progress.total_bytes.store(total_bytes.max(1), Ordering::Relaxed);
    on_update();

    let worker_count = config.threads.clamp(1, 32);
    let mut worker_txs: Vec<mpsc::SyncSender<Vec<u8>>> = Vec::with_capacity(worker_count);
    let mut worker_rxs: Vec<mpsc::Receiver<Vec<u8>>> = Vec::with_capacity(worker_count);
    for _ in 0..worker_count {
        let (tx, rx) = mpsc::sync_channel::<Vec<u8>>(4);
        worker_txs.push(tx);
        worker_rxs.push(rx);
    }
    let (batch_tx, batch_rx) = mpsc::sync_channel::<StatsBatch>(worker_count * 3);

    // 1. Reader
    let files = config.input_paths.clone();
    let reader_progress = Arc::clone(progress);
    let reader_err: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let reader_err_clone = Arc::clone(&reader_err);
    let reader_handle = std::thread::spawn(move || {
        lower_current_thread_priority();
        let mut next_w = 0usize;
        const CHUNK_TARGET: usize = 2 * 1024 * 1024;
        let mut read_buf = vec![0u8; CHUNK_TARGET];

        'files: for path in files {
            if !reader_progress.wait_if_paused() {
                break;
            }
            let file = match File::open(&path) {
                Ok(f) => f,
                Err(e) => {
                    if let Ok(mut g) = reader_err_clone.lock() {
                        *g = Some(format!("Ошибка открытия файла: {e}"));
                    }
                    break;
                }
            };
            let mut reader = BufReader::with_capacity(CHUNK_TARGET, file);
            let mut leftover: Vec<u8> = Vec::new();
            let mut first = true;

            loop {
                if !reader_progress.wait_if_paused() {
                    break 'files;
                }
                let n = match reader.read(&mut read_buf) {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(e) => {
                        if let Ok(mut g) = reader_err_clone.lock() {
                            *g = Some(format!("Ошибка чтения: {e}"));
                        }
                        break 'files;
                    }
                };
                let mut start = 0usize;
                if first {
                    first = false;
                    if n >= 3 && read_buf[0] == 0xEF && read_buf[1] == 0xBB && read_buf[2] == 0xBF {
                        start = 3;
                    }
                }
                let slice = &read_buf[start..n];
                if let Some(last_nl) = slice.iter().rposition(|&b| b == b'\n') {
                    let mut chunk = Vec::with_capacity(leftover.len() + last_nl + 1);
                    chunk.extend_from_slice(&leftover);
                    chunk.extend_from_slice(&slice[..=last_nl]);
                    leftover.clear();
                    leftover.extend_from_slice(&slice[last_nl + 1..]);

                    let tx = &worker_txs[next_w % worker_txs.len()];
                    next_w = next_w.wrapping_add(1);
                    if tx.send(chunk).is_err() {
                        break 'files;
                    }
                } else {
                    leftover.extend_from_slice(slice);
                }
            }
            if !leftover.is_empty() && reader_progress.wait_if_paused() {
                let tx = &worker_txs[next_w % worker_txs.len()];
                next_w = next_w.wrapping_add(1);
                let _ = tx.send(leftover);
            }
        }
        drop(worker_txs);
    });

    // 2. Workers
    let mut worker_handles = Vec::with_capacity(worker_count);
    for rx in worker_rxs {
        let mode = config.mode;
        let use_colon = config.use_colon;
        let use_pipe = config.use_pipe;
        let custom = config.custom_formats.clone();
        let rules = config.filter_rules.clone();
        let wp = Arc::clone(progress);
        let btx = batch_tx.clone();
        worker_handles.push(std::thread::spawn(move || {
            lower_current_thread_priority();
            for chunk in rx {
                if !wp.wait_if_paused() {
                    break;
                }
                let batch = process_domain_chunk(
                    &chunk,
                    mode,
                    use_colon,
                    use_pipe,
                    &custom,
                    &rules,
                    Some(&wp),
                );
                if btx.send(batch).is_err() {
                    break;
                }
            }
        }));
    }
    drop(batch_tx);

    // 3. Aggregator
    let mut global_counts: HashMap<String, u64> = HashMap::with_capacity(65_536);
    let mut max_hit = 0u64;
    let mut last_notify = Instant::now();
    let mut last_top_refresh = Instant::now();

    for batch in batch_rx {
        for (dom, cnt) in batch.local_counts {
            let e = global_counts.entry(dom).or_insert(0);
            *e += cnt;
            if *e > max_hit {
                max_hit = *e;
            }
        }
        progress.processed_bytes.fetch_add(batch.bytes, Ordering::Relaxed);
        progress.total_lines.fetch_add(batch.lines, Ordering::Relaxed);
        progress.matched_lines.fetch_add(batch.matched, Ordering::Relaxed);
        progress
            .unique_domains
            .store(global_counts.len() as u64, Ordering::Relaxed);
        progress.top_hit_count.store(max_hit, Ordering::Relaxed);

        if last_top_refresh.elapsed().as_millis() >= 1500 {
            last_top_refresh = Instant::now();
            use std::cmp::Reverse;
            use std::collections::BinaryHeap;
            let mut heap: BinaryHeap<Reverse<(u64, &str)>> = BinaryHeap::with_capacity(51);
            for (k, &v) in &global_counts {
                if heap.len() < 50 {
                    heap.push(Reverse((v, k.as_str())));
                } else if let Some(&Reverse((min_v, _))) = heap.peek() {
                    if v > min_v {
                        heap.pop();
                        heap.push(Reverse((v, k.as_str())));
                    }
                }
            }
            let mut top: Vec<(String, u64)> = heap
                .into_iter()
                .map(|Reverse((v, k))| (k.to_string(), v))
                .collect();
            top.sort_unstable_by(|a, b| b.1.cmp(&a.1));
            if let Ok(mut g) = progress.top_preview.lock() {
                *g = top;
            }
        }
        if last_notify.elapsed().as_millis() >= 60 {
            last_notify = Instant::now();
            on_update();
        }
    }

    let _ = reader_handle.join();
    for h in worker_handles {
        let _ = h.join();
    }
    if let Ok(mut g) = reader_err.lock() {
        if let Some(err) = g.take() {
            return Err(err);
        }
    }

    if !progress.cancelled.load(Ordering::Relaxed) && !global_counts.is_empty() {
        let mut results: Vec<(String, u64)> = global_counts.into_iter().collect();
        results.sort_unstable_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

        progress
            .unique_domains
            .store(results.len() as u64, Ordering::Relaxed);
        if let Some((_, c)) = results.first() {
            progress.top_hit_count.store(*c, Ordering::Relaxed);
        }
        if let Ok(mut g) = progress.top_preview.lock() {
            *g = results.iter().take(50).cloned().collect();
        }

        let base_dir = config.output_dir.clone().unwrap_or_else(exe_dir);
        let prefix = match config.mode {
            DomainStatsMode::WebDomains => "domains",
            DomainStatsMode::MailDomains => "mail_domains",
        };
        let out_dir = base_dir.join(format!("{prefix}_{}", local_timestamp_str()));
        fs::create_dir_all(&out_dir)
            .map_err(|e| format!("Не удалось создать папку результатов: {e}"))?;

        let stats_path = out_dir.join(format!("{prefix}.txt"));
        let only_path = out_dir.join(format!("{prefix}_only.txt"));

        let f_stats = File::create(&stats_path)
            .map_err(|e| format!("Не удалось создать файл отчёта: {e}"))?;
        let f_only = File::create(&only_path)
            .map_err(|e| format!("Не удалось создать список доменов: {e}"))?;
        let mut w_stats = BufWriter::with_capacity(512 * 1024, f_stats);
        let mut w_only = BufWriter::with_capacity(512 * 1024, f_only);

        for (dom, cnt) in &results {
            let line = format!("{dom} - {}\n", format_num_spaces(*cnt));
            w_stats
                .write_all(line.as_bytes())
                .map_err(|e| format!("Ошибка записи: {e}"))?;
            w_only
                .write_all(dom.as_bytes())
                .map_err(|e| format!("Ошибка записи: {e}"))?;
            w_only
                .write_all(b"\n")
                .map_err(|e| format!("Ошибка записи: {e}"))?;
        }
        let _ = w_stats.flush();
        let _ = w_only.flush();

        if let Ok(mut g) = progress.resolved_output_dir.lock() {
            *g = Some(out_dir);
        }
        if let Ok(mut g) = progress.result_file.lock() {
            *g = Some(stats_path);
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_web_and_mail_domains_accurately() {
        let data = concat!(
            "https://www.example.com/login:u1@gmail.com:p1\n",
            "https://example.com/:u2@example.net:p2\n",
            "https://test.org/auth:u3@gmail.com:p3\n",
            "14.97.241.91:22:root:p4\n",
        )
        .as_bytes();
        let rules = FilterRules::default();

        let web = process_domain_chunk(
            data,
            DomainStatsMode::WebDomains,
            true,
            true,
            &[],
            &rules,
            None,
        );
        let web_map: HashMap<String, u64> = web.local_counts.into_iter().collect();
        assert_eq!(web_map.get("example.com"), Some(&2));
        assert_eq!(web_map.get("test.org"), Some(&1));
        assert_eq!(web_map.len(), 2);

        let mail = process_domain_chunk(
            data,
            DomainStatsMode::MailDomains,
            true,
            true,
            &[],
            &rules,
            None,
        );
        let mail_map: HashMap<String, u64> = mail.local_counts.into_iter().collect();
        assert_eq!(mail_map.get("@gmail.com"), Some(&2));
        assert_eq!(mail_map.get("@example.net"), Some(&1));
        assert_eq!(mail_map.len(), 2);
    }
}
