//! Многопоточный анализатор популярных паролей (модуль «Поиск паролей»).
//! Извлекает пароли из огромных ULP-баз (`url:log:pass`, `log:pass` и т.д.),
//! отбирает пароли, встречающиеся >= N раз, и сохраняет:
//! - `passwords.txt` (`пароль - 12 345 раз`)
//! - `passwords_only.txt` (чистый список популярных паролей по одному на строку)

use crate::formats::{parse_line_outcome, CustomFormat, FilterRules, ParseOutcome};
use crate::splitter::{exe_dir, local_timestamp_str};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::time::Instant;

#[derive(Clone)]
pub struct PasswordConfig {
    pub input_paths: Vec<PathBuf>,
    pub output_dir: Option<PathBuf>,
    pub min_count: u64,
    pub case_insensitive: bool,
    pub use_colon: bool,
    pub use_pipe: bool,
    pub custom_formats: Vec<CustomFormat>,
    pub filter_rules: FilterRules,
    pub threads: usize,
}

pub struct PasswordProgress {
    pub total_bytes: AtomicU64,
    pub processed_bytes: AtomicU64,
    pub total_lines: AtomicU64,
    pub unique_passwords: AtomicU64,
    pub popular_count: AtomicU64,
    pub top_hit_count: AtomicU64,
    pub files_total: AtomicU64,
    pub files_done: AtomicU64,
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

impl PasswordProgress {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            total_bytes: AtomicU64::new(0),
            processed_bytes: AtomicU64::new(0),
            total_lines: AtomicU64::new(0),
            unique_passwords: AtomicU64::new(0),
            popular_count: AtomicU64::new(0),
            top_hit_count: AtomicU64::new(0),
            files_total: AtomicU64::new(0),
            files_done: AtomicU64::new(0),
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
}

/// Асинхронно загружает ранее сохранённую папку результатов «Поиска паролей» (`passwords_*`)
/// в фоновом потоке с живым прогрессом и без зависания UI.
pub fn start_load_password_result_dir<F: Fn() + Send + Sync + 'static>(
    dir: PathBuf,
    progress: Arc<PasswordProgress>,
    on_update: F,
) {
    let pass_file = dir.join("passwords.txt");
    if let Ok(mut g) = progress.resolved_output_dir.lock() {
        *g = Some(dir);
    }
    if let Ok(mut g) = progress.result_file.lock() {
        *g = Some(pass_file.clone());
    }
    std::thread::spawn(move || {
        let Ok(meta) = fs::metadata(&pass_file) else {
            if let Ok(mut g) = progress.error.lock() {
                *g = Some("В выбранной папке нет файла passwords.txt".into());
            }
            progress.done.store(true, Ordering::Release);
            on_update();
            return;
        };
        let total_bytes = meta.len().max(1);
        progress.total_bytes.store(total_bytes, Ordering::Relaxed);
        progress.files_total.store(1, Ordering::Relaxed);
        on_update();

        let Ok(f) = File::open(&pass_file) else {
            progress.done.store(true, Ordering::Release);
            on_update();
            return;
        };
        let mut reader = BufReader::with_capacity(512 * 1024, f);
        let mut top = Vec::with_capacity(50);
        let mut total_popular = 0u64;
        let mut top_hit = 0u64;
        let mut line = String::new();
        let mut last_notify = Instant::now();

        loop {
            if !progress.wait_if_paused() {
                break;
            }
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(n) => {
                    progress.processed_bytes.fetch_add(n as u64, Ordering::Relaxed);
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    total_popular += 1;
                    if top.len() < 50 {
                        if let Some((pw, rest)) = trimmed.rsplit_once(" - ") {
                            let digits: String =
                                rest.chars().filter(|c| c.is_ascii_digit()).collect();
                            let cnt = digits.parse::<u64>().unwrap_or(0);
                            if cnt > top_hit {
                                top_hit = cnt;
                            }
                            top.push((pw.to_string(), cnt));
                        } else {
                            top.push((trimmed.to_string(), 0));
                        }
                        if top.len() == 50 {
                            if let Ok(mut g) = progress.top_preview.lock() {
                                *g = top.clone();
                            }
                            progress.top_hit_count.store(top_hit, Ordering::Relaxed);
                        }
                    }
                    if last_notify.elapsed().as_millis() >= 60 {
                        last_notify = Instant::now();
                        progress.popular_count.store(total_popular, Ordering::Relaxed);
                        progress.unique_passwords.store(total_popular, Ordering::Relaxed);
                        on_update();
                    }
                }
                Err(_) => break,
            }
        }

        if let Ok(mut g) = progress.top_preview.lock() {
            *g = top;
        }
        progress.popular_count.store(total_popular, Ordering::Relaxed);
        progress.unique_passwords.store(total_popular, Ordering::Relaxed);
        progress.top_hit_count.store(top_hit, Ordering::Relaxed);
        progress.files_done.store(1, Ordering::Relaxed);
        let elapsed = progress.active_elapsed_ms().max(1);
        progress.finished_ms.store(elapsed, Ordering::Relaxed);
        progress.done.store(true, Ordering::Release);
        on_update();
    });
}

struct PassBatch {
    bytes: u64,
    lines: u64,
    /// Локальная свёртка по чанку в воркере (в 3–5 раз снижает нагрузку на агрегатор!)
    local_counts: Vec<(String, u64)>,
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

fn format_num_spaces(n: u64) -> String {
    let s = n.to_string();
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (i, &b) in bytes.iter().enumerate() {
        if i > 0 && (bytes.len() - i) % 3 == 0 {
            out.push(' ');
        }
        out.push(b as char);
    }
    out
}

fn plural_times_ru(n: u64) -> &'static str {
    let m100 = n % 100;
    let m10 = n % 10;
    if (11..=14).contains(&m100) {
        "раз"
    } else if (2..=4).contains(&m10) {
        "раза"
    } else {
        "раз"
    }
}

#[allow(clippy::too_many_arguments)]
fn process_pass_chunk(
    chunk: &[u8],
    use_colon: bool,
    use_pipe: bool,
    custom_formats: &[CustomFormat],
    filter_rules: &FilterRules,
    case_insensitive: bool,
    progress: Option<&PasswordProgress>,
) -> PassBatch {
    let mut lines = 0u64;
    let mut clean_buf: Vec<u8> = Vec::with_capacity(512);
    let mut local_map: HashMap<String, u64> = HashMap::with_capacity(8192);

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
        let pass = rec.pass.trim();
        if pass.is_empty() || pass.len() > 256 {
            continue;
        }

        if case_insensitive {
            let key = pass.to_lowercase();
            *local_map.entry(key).or_insert(0) += 1;
        } else if let Some(c) = local_map.get_mut(pass) {
            *c += 1;
        } else {
            local_map.insert(pass.to_string(), 1);
        }
    }

    PassBatch {
        bytes: chunk.len() as u64,
        lines,
        local_counts: local_map.into_iter().collect(),
    }
}

pub fn start_password_job<F: Fn() + Send + Sync + 'static>(
    config: PasswordConfig,
    progress: Arc<PasswordProgress>,
    on_update: F,
) {
    std::thread::spawn(move || {
        let result = run_password_job(&config, &progress, &on_update);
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

pub(crate) fn run_password_job<F: Fn() + Send + Sync>(
    config: &PasswordConfig,
    progress: &Arc<PasswordProgress>,
    on_update: &F,
) -> Result<(), String> {
    lower_current_thread_priority();
    if config.input_paths.is_empty() {
        return Err("Не выбраны входные файлы".into());
    }

    let min_count = config.min_count.max(1);
    let mut total_bytes = 0u64;
    for p in &config.input_paths {
        total_bytes += fs::metadata(p).map(|m| m.len()).unwrap_or(0);
    }
    progress.total_bytes.store(total_bytes, Ordering::Relaxed);
    progress
        .files_total
        .store(config.input_paths.len() as u64, Ordering::Relaxed);
    on_update();

    let worker_count = config.threads.clamp(1, 32);
    let mut worker_txs: Vec<mpsc::SyncSender<Vec<u8>>> = Vec::with_capacity(worker_count);
    let mut worker_rxs: Vec<mpsc::Receiver<Vec<u8>>> = Vec::with_capacity(worker_count);
    for _ in 0..worker_count {
        let (tx, rx) = mpsc::sync_channel::<Vec<u8>>(4);
        worker_txs.push(tx);
        worker_rxs.push(rx);
    }
    let (batch_tx, batch_rx) = mpsc::sync_channel::<PassBatch>(worker_count * 3);

    // 1. Reader
    let files = config.input_paths.clone();
    let reader_progress = Arc::clone(progress);
    let reader_err: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let reader_err_clone = Arc::clone(&reader_err);

    let reader_handle = std::thread::spawn(move || {
        lower_current_thread_priority();
        let mut next_w = 0usize;
        let mut send_chunk = |item: Vec<u8>| -> bool {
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
                            if !send_chunk(full) {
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
            if !chunk.is_empty() && reader_progress.wait_if_paused() && !send_chunk(chunk) {
                return;
            }
            reader_progress.files_done.fetch_add(1, Ordering::Relaxed);
        }
    });

    // 2. Workers
    let mut worker_handles = Vec::with_capacity(worker_count);
    for rx in worker_rxs {
        let tx = batch_tx.clone();
        let prog = Arc::clone(progress);
        let use_colon = config.use_colon;
        let use_pipe = config.use_pipe;
        let custom_formats = config.custom_formats.clone();
        let filter_rules = config.filter_rules.clone();
        let case_insensitive = config.case_insensitive;

        worker_handles.push(std::thread::spawn(move || {
            lower_current_thread_priority();
            loop {
                if !prog.wait_if_paused() {
                    break;
                }
                let chunk = match rx.recv_timeout(std::time::Duration::from_millis(5)) {
                    Ok(c) => c,
                    Err(mpsc::RecvTimeoutError::Timeout) => continue,
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                };
                let mut batch = process_pass_chunk(
                    &chunk,
                    use_colon,
                    use_pipe,
                    &custom_formats,
                    &filter_rules,
                    case_insensitive,
                    Some(&prog),
                );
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

    // 3. Агрегатор с защитой ОЗУ: при > 2.5 млн уникальных паролей и `min_count >= 5`
    // подчищает одноразовые (`count == 1`), чтобы на 100 ГБ базе не вылететь по памяти!
    const PRUNE_LIMIT: usize = 2_500_000;
    let mut global_counts: HashMap<String, u64> = HashMap::with_capacity(131_072);
    let mut popular_now = 0u64;
    let mut max_hit = 0u64;
    let mut last_ui_notify = Instant::now();
    let mut last_top_refresh = Instant::now();

    loop {
        if !progress.wait_if_paused() {
            break;
        }
        let batch = match batch_rx.recv_timeout(std::time::Duration::from_millis(10)) {
            Ok(b) => b,
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        };

        for (pass, add) in batch.local_counts {
            let entry = global_counts.entry(pass).or_insert(0);
            let before = *entry;
            let after = before + add;
            *entry = after;
            if before < min_count && after >= min_count {
                popular_now += 1;
            }
            if after > max_hit {
                max_hit = after;
            }
        }

        if min_count >= 5 && global_counts.len() > PRUNE_LIMIT {
            global_counts.retain(|_, &mut c| c > 1);
        }

        progress
            .processed_bytes
            .fetch_add(batch.bytes, Ordering::Relaxed);
        progress
            .total_lines
            .fetch_add(batch.lines, Ordering::Relaxed);
        progress
            .unique_passwords
            .store(global_counts.len() as u64, Ordering::Relaxed);
        progress
            .popular_count
            .store(popular_now, Ordering::Relaxed);
        progress.top_hit_count.store(max_hit, Ordering::Relaxed);

        if last_top_refresh.elapsed().as_millis() >= 1500 {
            last_top_refresh = Instant::now();
            use std::cmp::Reverse;
            use std::collections::BinaryHeap;
            let mut heap: BinaryHeap<Reverse<(u64, &str)>> = BinaryHeap::with_capacity(51);
            for (k, &c) in &global_counts {
                if c < min_count {
                    continue;
                }
                if heap.len() < 50 {
                    heap.push(Reverse((c, k.as_str())));
                } else if let Some(&Reverse((min_v, _))) = heap.peek() {
                    if c > min_v {
                        heap.pop();
                        heap.push(Reverse((c, k.as_str())));
                    }
                }
            }
            let mut top: Vec<(String, u64)> = heap
                .into_iter()
                .map(|Reverse((c, k))| (k.to_string(), c))
                .collect();
            top.sort_unstable_by(|a, b| b.1.cmp(&a.1));
            if let Ok(mut g) = progress.top_preview.lock() {
                *g = top;
            }
        }

        if last_ui_notify.elapsed().as_millis() >= 60 {
            last_ui_notify = Instant::now();
            on_update();
        }
    }

    drop(batch_rx);
    let _ = reader_handle.join();
    for h in worker_handles {
        let _ = h.join();
    }

    if let Ok(mut g) = reader_err.lock() {
        if let Some(err) = g.take() {
            return Err(err);
        }
    }

    // Финальная сортировка и сохранение (если не отменено)
    if !progress.cancelled.load(Ordering::Relaxed) {
        let mut results: Vec<(String, u64)> = global_counts
            .into_iter()
            .filter(|(_, c)| *c >= min_count)
            .collect();
        results.sort_unstable_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

        progress
            .popular_count
            .store(results.len() as u64, Ordering::Relaxed);
        if let Some((_, top_c)) = results.first() {
            progress.top_hit_count.store(*top_c, Ordering::Relaxed);
        }
        if let Ok(mut g) = progress.top_preview.lock() {
            *g = results.iter().take(50).cloned().collect();
        }

        if !results.is_empty() {
            let base_dir = config.output_dir.clone().unwrap_or_else(exe_dir);
            let out_dir = base_dir.join(format!("passwords_{}", local_timestamp_str()));
            fs::create_dir_all(&out_dir)
                .map_err(|e| format!("Не удалось создать папку результатов: {e}"))?;

            let stats_path = out_dir.join("passwords.txt");
            let only_path = out_dir.join("passwords_only.txt");

            let f_stats = File::create(&stats_path)
                .map_err(|e| format!("Не удалось создать passwords.txt: {e}"))?;
            let f_only = File::create(&only_path)
                .map_err(|e| format!("Не удалось создать passwords_only.txt: {e}"))?;
            let mut w_stats = BufWriter::with_capacity(512 * 1024, f_stats);
            let mut w_only = BufWriter::with_capacity(512 * 1024, f_only);

            for (pass, cnt) in &results {
                writeln!(
                    w_stats,
                    "{pass} - {} {}",
                    format_num_spaces(*cnt),
                    plural_times_ru(*cnt)
                )
                .map_err(|e| format!("Ошибка записи: {e}"))?;
                writeln!(w_only, "{pass}").map_err(|e| format!("Ошибка записи: {e}"))?;
            }
            w_stats.flush().map_err(|e| format!("Ошибка flush: {e}"))?;
            w_only.flush().map_err(|e| format!("Ошибка flush: {e}"))?;

            if let Ok(mut g) = progress.resolved_output_dir.lock() {
                *g = Some(out_dir);
            }
            if let Ok(mut g) = progress.result_file.lock() {
                *g = Some(stats_path);
            }
        }
    } else {
        std::thread::spawn(move || drop(global_counts));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_popular_passwords_and_filters_junk() {
        let chunk = concat!(
            "https://a.com:u1:123456\n",
            "https://b.com:u2:123456\n",
            "https://c.com:u3:123456\n",
            "https://d.com:u4:qwerty\n",
            "https://e.com:u5:qwerty\n",
            "https://f.com:u6:unique_pass\n",
            "https://g.com:u7:*none*\n",
        )
        .as_bytes();
        let batch = process_pass_chunk(
            chunk,
            true,
            true,
            &[],
            &FilterRules::default(),
            false,
            None,
        );
        let map: HashMap<String, u64> = batch.local_counts.into_iter().collect();
        assert_eq!(map.get("123456"), Some(&3));
        assert_eq!(map.get("qwerty"), Some(&2));
        assert_eq!(map.get("unique_pass"), Some(&1));
        assert_eq!(map.get("*none*"), None);
    }
}
