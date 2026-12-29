use crate::formats::{parse_line_outcome, CustomFormat, FilterRules, ParseOutcome, RecordKind};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::hash::{BuildHasher, Hasher};
use std::io::{BufRead, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::time::Instant;

#[derive(Clone)]
pub struct SplitConfig {
    pub input_paths: Vec<PathBuf>,
    pub output_dir: Option<PathBuf>,
    pub enabled_kinds: [bool; RecordKind::COUNT],
    pub use_colon: bool,
    pub use_pipe: bool,
    pub custom_formats: Vec<CustomFormat>,
    pub remove_duplicates: bool,
    pub sort_by_length: bool,
    pub remove_space_logins: bool,
    pub normalize_phones: bool,
    pub filter_rules: FilterRules,
    pub flush_every: u64,
    pub threads: usize,
}

pub struct SplitProgress {
    pub total_bytes: AtomicU64,
    pub processed_bytes: AtomicU64,
    pub total_lines: AtomicU64,
    pub duplicates: AtomicU64,
    pub junk_filtered: AtomicU64,
    pub files_total: AtomicU64,
    pub files_done: AtomicU64,
    pub counts: [AtomicU64; RecordKind::COUNT],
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
    pub phase: Mutex<String>,
    pub resolved_output_dir: Mutex<Option<PathBuf>>,
}

impl SplitProgress {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            total_bytes: AtomicU64::new(0),
            processed_bytes: AtomicU64::new(0),
            total_lines: AtomicU64::new(0),
            duplicates: AtomicU64::new(0),
            junk_filtered: AtomicU64::new(0),
            files_total: AtomicU64::new(0),
            files_done: AtomicU64::new(0),
            counts: std::array::from_fn(|_| AtomicU64::new(0)),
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
            phase: Mutex::new(String::new()),
            resolved_output_dir: Mutex::new(None),
        })
    }

    pub fn set_phase(&self, s: &str) {
        if let Ok(mut g) = self.phase.lock() {
            g.clear();
            g.push_str(s);
        }
    }

    pub fn set_paused(&self, pause: bool) {
        let was = self.paused.swap(pause, Ordering::SeqCst);
        if was == pause {
            return;
        }
        if pause {
            if let Ok(mut g) = self.paused_since.lock() {
                *g = Some(Instant::now());
            }
            if let Ok(mut g) = self.pause_lock.lock() {
                *g = true;
            }
        } else {
            if let Ok(mut g) = self.paused_since.lock() {
                if let Some(since) = g.take() {
                    self.paused_total_ms
                        .fetch_add(since.elapsed().as_millis() as u64, Ordering::Relaxed);
                }
            }
            if let Ok(mut g) = self.pause_lock.lock() {
                *g = false;
            }
            self.pause_cv.notify_all();
        }
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        self.paused.store(false, Ordering::SeqCst);
        if let Ok(mut g) = self.pause_lock.lock() {
            *g = false;
        }
        self.pause_cv.notify_all();
    }

    #[inline]
    pub fn wait_if_paused(&self) -> bool {
        if !self.paused.load(Ordering::Relaxed) {
            return !self.cancelled.load(Ordering::Relaxed);
        }
        if let Ok(mut g) = self.pause_lock.lock() {
            while *g && !self.cancelled.load(Ordering::Relaxed) {
                g = match self.pause_cv.wait(g) {
                    Ok(guard) => guard,
                    Err(_) => break,
                };
            }
        }
        !self.cancelled.load(Ordering::Relaxed)
    }

    pub fn active_elapsed_ms(&self) -> u64 {
        let total = if self.done.load(Ordering::Acquire) {
            self.finished_ms.load(Ordering::Relaxed)
        } else {
            self.started_at.elapsed().as_millis() as u64
        };
        let mut paused = self.paused_total_ms.load(Ordering::Relaxed);
        if !self.done.load(Ordering::Acquire) && self.paused.load(Ordering::Relaxed) {
            if let Ok(g) = self.paused_since.lock() {
                if let Some(since) = *g {
                    paused = paused.saturating_add(since.elapsed().as_millis() as u64);
                }
            }
        }
        total.saturating_sub(paused).max(1)
    }

    pub fn fraction(&self) -> f32 {
        let total = self.total_bytes.load(Ordering::Relaxed);
        if total == 0 {
            if self.done.load(Ordering::Relaxed) {
                1.0
            } else {
                0.0
            }
        } else {
            let done = self.processed_bytes.load(Ordering::Relaxed);
            (done as f64 / total as f64).clamp(0.0, 1.0) as f32
        }
    }

    pub fn lines_per_sec(&self) -> u64 {
        let lines = self.total_lines.load(Ordering::Relaxed);
        if lines == 0 {
            return 0;
        }
        let ms = self.active_elapsed_ms();
        ((lines as f64) * 1000.0 / (ms as f64)).round() as u64
    }

    /// Прогноз оставшегося времени (в секундах) по обработанным байтам.
    pub fn eta_seconds(&self) -> Option<u64> {
        let total = self.total_bytes.load(Ordering::Relaxed);
        let done = self.processed_bytes.load(Ordering::Relaxed);
        if total == 0 || done == 0 || done >= total {
            return None;
        }
        let elapsed_secs = self.active_elapsed_ms() as f64 / 1000.0;
        if elapsed_secs < 0.4 {
            return None;
        }
        let remaining = ((total as f64 / done as f64) - 1.0) * elapsed_secs;
        Some(remaining.ceil().max(0.0) as u64)
    }
}

/// Асинхронно загружает ранее сохранённую папку результатов «Разделения базы» (`split_*`)
/// в фоновом потоке с живым прогресс-баром и без зависания UI даже на многогигабайтных файлах.
pub fn start_load_split_result_dir<F: Fn() + Send + Sync + 'static>(
    dir: PathBuf,
    progress: Arc<SplitProgress>,
    on_update: F,
) {
    if let Ok(mut g) = progress.resolved_output_dir.lock() {
        *g = Some(dir.clone());
    }
    std::thread::spawn(move || {
        lower_current_thread_priority();
        let all_kinds = [
            RecordKind::UrlLogPass,
            RecordKind::UrlMailPass,
            RecordKind::UrlNumPass,
            RecordKind::IpPortLogPass,
            RecordKind::LogPass,
            RecordKind::MailPass,
            RecordKind::NumPass,
            RecordKind::Unknown,
        ];

        let mut existing: Vec<(RecordKind, PathBuf, u64)> = Vec::new();
        let mut total_bytes = 0u64;
        for kind in all_kinds {
            let fpath = dir.join(kind.file_name());
            if let Ok(meta) = fs::metadata(&fpath) {
                if meta.is_file() {
                    let len = meta.len();
                    total_bytes = total_bytes.saturating_add(len);
                    existing.push((kind, fpath, len));
                }
            }
        }

        if existing.is_empty() {
            if let Ok(mut g) = progress.error.lock() {
                *g = Some("В выбранной папке не найдены файлы разделения базы".into());
            }
            progress.done.store(true, Ordering::Release);
            on_update();
            return;
        }

        progress.total_bytes.store(total_bytes.max(1), Ordering::Relaxed);
        progress
            .files_total
            .store(existing.len() as u64, Ordering::Relaxed);
        on_update();

        let mut buf = vec![0u8; 2 * 1024 * 1024];
        let mut last_notify = Instant::now();

        for (kind, fpath, _) in existing {
            if !progress.wait_if_paused() {
                break;
            }
            let Ok(mut f) = File::open(&fpath) else {
                continue;
            };
            let k_idx = kind.index();
            loop {
                if !progress.wait_if_paused() {
                    break;
                }
                match std::io::Read::read(&mut f, &mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        let nl = count_newlines_fast(&buf[..n]);
                        progress.processed_bytes.fetch_add(n as u64, Ordering::Relaxed);
                        if nl > 0 {
                            progress.counts[k_idx].fetch_add(nl, Ordering::Relaxed);
                            progress.total_lines.fetch_add(nl, Ordering::Relaxed);
                        }
                        if last_notify.elapsed().as_millis() >= 50 {
                            last_notify = Instant::now();
                            on_update();
                        }
                    }
                    Err(_) => break,
                }
            }
            progress.files_done.fetch_add(1, Ordering::Relaxed);
            on_update();
        }

        let elapsed = progress.active_elapsed_ms().max(1);
        progress.finished_ms.store(elapsed, Ordering::Relaxed);
        progress.done.store(true, Ordering::Release);
        on_update();
    });
}

/// Быстрый 64-битный хэш (FNV-1a + splitmix64 миксер для равномерного шардирования).
#[inline]
fn fast_hash64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h ^= h >> 30;
    h = h.wrapping_mul(0xbf58476d1ce4e5b9);
    h ^= h >> 27;
    h = h.wrapping_mul(0x94d049bb133111eb);
    h ^ (h >> 31)
}

/// Identity-хэшер для уже захэшированных `u64` (убирает накладные расходы SipHash).
#[derive(Default)]
struct IdentityHasher(u64);

impl Hasher for IdentityHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }
    #[inline]
    fn write(&mut self, _bytes: &[u8]) {}
    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.0 = i;
    }
}

#[derive(Clone, Default)]
struct BuildIdentityHasher;

impl BuildHasher for BuildIdentityHasher {
    type Hasher = IdentityHasher;
    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        IdentityHasher(0)
    }
}

/// 256-шардовая хэш-таблица: каждый rehash перестраивает в 256 раз меньше элементов (1–2 мс вместо 1+ сек).
struct ShardedHashSet {
    shards: Vec<HashSet<u64, BuildIdentityHasher>>,
}

impl ShardedHashSet {
    fn new() -> Self {
        let mut shards = Vec::with_capacity(256);
        for _ in 0..256 {
            shards.push(HashSet::with_capacity_and_hasher(256, BuildIdentityHasher));
        }
        Self { shards }
    }

    #[inline]
    fn insert(&mut self, hash: u64) -> bool {
        let shard_idx = (hash >> 56) as usize;
        self.shards[shard_idx].insert(hash)
    }
}

pub(crate) fn collect_input_files(paths: &[PathBuf]) -> std::io::Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    for path in paths {
        if path.is_file() {
            files.push(path.clone());
        } else if path.is_dir() {
            for entry in fs::read_dir(path)? {
                let entry = entry?;
                let p = entry.path();
                if p.is_file() {
                    if let Some(ext) = p.extension().and_then(|e| e.to_str()) {
                        if ext.eq_ignore_ascii_case("txt") {
                            files.push(p);
                        }
                    }
                }
            }
        }
    }
    files.sort();
    files.dedup();
    Ok(files)
}

#[cfg(target_os = "windows")]
pub fn local_timestamp_str() -> String {
    #[repr(C)]
    struct SystemTime {
        year: u16,
        month: u16,
        day_of_week: u16,
        day: u16,
        hour: u16,
        minute: u16,
        second: u16,
        milliseconds: u16,
    }
    extern "system" {
        fn GetLocalTime(lp_system_time: *mut SystemTime);
    }
    let mut st = SystemTime {
        year: 0,
        month: 0,
        day_of_week: 0,
        day: 0,
        hour: 0,
        minute: 0,
        second: 0,
        milliseconds: 0,
    };
    unsafe {
        GetLocalTime(&mut st);
    }
    format!(
        "{:02}.{:02}.{:04}_{:02}.{:02}.{:02}",
        st.day, st.month, st.year, st.hour, st.minute, st.second
    )
}

#[cfg(not(target_os = "windows"))]
pub fn local_timestamp_str() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("{secs}")
}

pub fn exe_dir() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            return dir.to_path_buf();
        }
    }
    PathBuf::from(".")
}

pub fn make_action_output_dir(action: &str, base_override: Option<&Path>) -> PathBuf {
    let parent = base_override.map(Path::to_path_buf).unwrap_or_else(exe_dir);
    parent.join(format!("{action}_{}", local_timestamp_str()))
}

pub fn count_newlines_fast(buf: &[u8]) -> u64 {
    let mut total = 0u64;
    for block in buf.chunks(255 * 32) {
        let mut acc = [0u8; 32];
        let chunks = block.chunks_exact(32);
        let rem = chunks.remainder();
        for c in chunks {
            for i in 0..32 {
                acc[i] += u8::from(c[i] == b'\n');
            }
        }
        total += acc.iter().map(|&v| v as u64).sum::<u64>();
        total += rem.iter().filter(|&&b| b == b'\n').count() as u64;
    }
    total
}

fn estimate_file_lines(path: &Path) -> Option<(u64, bool)> {
    let meta = fs::metadata(path).ok()?;
    let size = meta.len();
    if size == 0 {
        return Some((0, true));
    }
    const SAMPLE_SZ: usize = 1024 * 1024;
    const SAMPLES: u64 = 10;
    let mut f = File::open(path).ok()?;
    let mut buf = vec![0u8; SAMPLE_SZ];

    if size <= (SAMPLE_SZ as u64) * SAMPLES {
        let mut total = 0u64;
        let mut last_byte = b'\n';
        let mut has_any = false;
        loop {
            let n = f.read(&mut buf).ok()?;
            if n == 0 {
                break;
            }
            has_any = true;
            last_byte = buf[n - 1];
            total += count_newlines_fast(&buf[..n]);
        }
        if has_any && last_byte != b'\n' {
            total += 1;
        }
        return Some((total, true));
    }

    // 10 равномерных участков по 1 МБ по всему файлу (высокая точность при чтении всего 10 МБ)
    let max_off = size.saturating_sub(SAMPLE_SZ as u64);
    let mut sampled_bytes = 0u64;
    let mut sampled_newlines = 0u64;
    for i in 0..SAMPLES {
        let off = max_off * i / (SAMPLES - 1);
        if f.seek(SeekFrom::Start(off)).is_ok() {
            if let Ok(n) = f.read(&mut buf) {
                if n > 0 {
                    sampled_bytes += n as u64;
                    sampled_newlines += count_newlines_fast(&buf[..n]);
                }
            }
        }
    }
    if sampled_bytes == 0 || sampled_newlines == 0 {
        return Some((1, false));
    }
    let avg_len = sampled_bytes as f64 / sampled_newlines as f64;
    Some((((size as f64) / avg_len).round() as u64, false))
}

pub struct LineCountTask {
    pub estimated: AtomicU64,
    pub count: AtomicU64,
    pub is_exact: AtomicBool,
    pub done: AtomicBool,
    pub cancelled: AtomicBool,
}

impl LineCountTask {
    pub fn start(
        paths: Vec<PathBuf>,
        _threads: usize,
        on_update: impl Fn() + Send + Sync + 'static,
    ) -> Arc<Self> {
        let task = Arc::new(Self {
            estimated: AtomicU64::new(0),
            count: AtomicU64::new(0),
            is_exact: AtomicBool::new(false),
            done: AtomicBool::new(false),
            cancelled: AtomicBool::new(false),
        });
        let t_clone = Arc::clone(&task);
        let on_update = Arc::new(on_update);

        std::thread::spawn(move || {
            if let Ok(files) = collect_input_files(&paths) {
                let mut sum = 0u64;
                let mut all_exact = true;
                for file_path in &files {
                    if t_clone.cancelled.load(Ordering::Relaxed) {
                        t_clone.done.store(true, Ordering::Release);
                        on_update();
                        return;
                    }
                    if let Some((n, exact)) = estimate_file_lines(file_path) {
                        sum = sum.saturating_add(n);
                        if !exact {
                            all_exact = false;
                        }
                    }
                }
                t_clone.estimated.store(sum, Ordering::Relaxed);
                if all_exact {
                    t_clone.count.store(sum, Ordering::Relaxed);
                    t_clone.is_exact.store(true, Ordering::Release);
                }
            }
            t_clone.done.store(true, Ordering::Release);
            on_update();
        });
        task
    }
}

#[cfg(target_os = "windows")]
fn lower_current_thread_priority() {
    extern "system" {
        fn GetCurrentThread() -> *mut std::ffi::c_void;
        fn SetThreadPriority(h_thread: *mut std::ffi::c_void, n_priority: i32) -> i32;
    }
    // THREAD_PRIORITY_BELOW_NORMAL = -1: UI-поток всегда имеет приоритет и никогда не фризит
    unsafe {
        SetThreadPriority(GetCurrentThread(), -1);
    }
}

#[cfg(not(target_os = "windows"))]
fn lower_current_thread_priority() {}

pub fn start_split_job(
    config: SplitConfig,
    progress: Arc<SplitProgress>,
    on_update: impl Fn() + Send + Sync + 'static,
) {
    let on_update = Arc::new(on_update);
    std::thread::spawn(move || {
        lower_current_thread_priority();
        let res = run_split_job(&config, &progress, &on_update);
        if let Err(err) = res {
            if let Ok(mut guard) = progress.error.lock() {
                *guard = Some(err);
            }
        }
        progress.finished_ms.store(
            progress.started_at.elapsed().as_millis() as u64,
            Ordering::Relaxed,
        );
        progress.done.store(true, Ordering::Release);
        on_update();
    });
}

struct BatchEntry {
    kind: RecordKind,
    offset: u32,
    len: u32,
    hash: u64,
}

/// Плоский батч без отдельных `String`-аллокаций на каждую строку.
struct ParsedBatch {
    bytes: u64,
    lines: u64,
    junk: u64,
    file_boundary: bool,
    data: Vec<u8>,
    entries: Vec<BatchEntry>,
}

#[allow(clippy::too_many_arguments)]
fn process_raw_chunk(
    chunk: &[u8],
    use_colon: bool,
    use_pipe: bool,
    custom_formats: &[CustomFormat],
    enabled_kinds: &[bool; RecordKind::COUNT],
    compute_hash: bool,
    remove_space_logins: bool,
    normalize_phones: bool,
    filter_rules: &FilterRules,
    progress: Option<&SplitProgress>,
) -> ParsedBatch {
    let mut lines = 0u64;
    let mut junk = 0u64;
    let mut data = Vec::with_capacity(chunk.len());
    let mut entries = Vec::with_capacity(chunk.len() / 64 + 64);
    let mut clean_buf: Vec<u8> = Vec::with_capacity(512);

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
            junk += 1;
            continue;
        }

        match parse_line_outcome(line, use_colon, use_pipe, custom_formats) {
            ParseOutcome::Junk => {
                junk += 1;
            }
            ParseOutcome::Valid(rec) => {
                if filter_rules.should_exclude_record(&rec) {
                    junk += 1;
                    continue;
                }
                let kind = rec.kind();
                let is_num = matches!(kind, RecordKind::UrlNumPass | RecordKind::NumPass);
                if remove_space_logins
                    && !(normalize_phones && is_num)
                    && (rec.login.contains(' ') || rec.login.contains('\t'))
                {
                    junk += 1;
                    continue;
                }
                let norm_full = normalize_phones && is_num;
                // 1. Сохраняем полную строку (url:log:pass / url:mail:pass / url:num:pass / ip:port:log:pass, либо без URL)
                if enabled_kinds[kind.index()] {
                    let start = data.len();
                    rec.write_colon_line_opts(&mut data, norm_full);
                    let end = data.len();
                    let hash = if compute_hash {
                        fast_hash64(&data[start..end])
                    } else {
                        0
                    };
                    entries.push(BatchEntry {
                        kind,
                        offset: start as u32,
                        len: (end - start) as u32,
                        hash,
                    });
                }
                // 2. Если у записи был URL / ip:port — нормализуем и также сохраняем обрезанную пару `log:pass` / `mail:pass` / `num:pass`
                if rec.url.is_some() {
                    let pair_kind = rec.creds_only_kind();
                    if enabled_kinds[pair_kind.index()] {
                        let start = data.len();
                        rec.write_creds_only_opts(
                            &mut data,
                            normalize_phones && pair_kind == RecordKind::NumPass,
                        );
                        let end = data.len();
                        let hash = if compute_hash {
                            fast_hash64(&data[start..end])
                        } else {
                            0
                        };
                        entries.push(BatchEntry {
                            kind: pair_kind,
                            offset: start as u32,
                            len: (end - start) as u32,
                            hash,
                        });
                    }
                }
            }
            ParseOutcome::Unknown => {
                if enabled_kinds[RecordKind::Unknown.index()] {
                    let start = data.len();
                    data.extend_from_slice(line.as_bytes());
                    let end = data.len();
                    let hash = if compute_hash {
                        fast_hash64(&data[start..end])
                    } else {
                        0
                    };
                    entries.push(BatchEntry {
                        kind: RecordKind::Unknown,
                        offset: start as u32,
                        len: (end - start) as u32,
                        hash,
                    });
                }
            }
        }
    }

    ParsedBatch {
        bytes: chunk.len() as u64,
        lines,
        junk,
        file_boundary: false,
        data,
        entries,
    }
}

pub(crate) fn run_split_job(
    config: &SplitConfig,
    progress: &Arc<SplitProgress>,
    on_update: &Arc<impl Fn() + Send + Sync + 'static>,
) -> Result<(), String> {
    let files = collect_input_files(&config.input_paths)
        .map_err(|e| format!("Не удалось прочитать входные файлы: {e}"))?;
    if files.is_empty() {
        return Err("Не выбрано ни одного .txt файла".into());
    }

    let out_dir = make_action_output_dir("split", config.output_dir.as_deref());
    fs::create_dir_all(&out_dir)
        .map_err(|e| format!("Не удалось создать папку результатов: {e}"))?;
    if let Ok(mut guard) = progress.resolved_output_dir.lock() {
        *guard = Some(out_dir.clone());
    }

    let mut total_bytes = 0u64;
    for f in &files {
        if let Ok(meta) = fs::metadata(f) {
            total_bytes = total_bytes.saturating_add(meta.len());
        }
    }
    progress.total_bytes.store(total_bytes, Ordering::Relaxed);
    progress
        .files_total
        .store(files.len() as u64, Ordering::Relaxed);
    on_update();

    let worker_count = config.threads.max(1);
    let queue_cap = (worker_count * 2).max(4);
    let (batch_tx, batch_rx) = mpsc::sync_channel::<ParsedBatch>(queue_cap);

    // Персональные каналы без мьютексов для каждого воркера: (chunk_bytes, is_end_of_file)
    let mut worker_txs = Vec::with_capacity(worker_count);
    let mut worker_rxs = Vec::with_capacity(worker_count);
    for _ in 0..worker_count {
        let (tx, rx) = mpsc::sync_channel::<(Vec<u8>, bool)>(2);
        worker_txs.push(tx);
        worker_rxs.push(rx);
    }

    // 1. Reader-поток: читает файлы последовательно чанками по 1 МБ с FILE_FLAG_SEQUENTIAL_SCAN
    let reader_files = files.clone();
    let reader_progress = Arc::clone(progress);
    let reader_err: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let reader_err_clone = Arc::clone(&reader_err);

    let reader_handle = std::thread::spawn(move || {
        lower_current_thread_priority();
        const CHUNK_TARGET: usize = 1024 * 1024;
        let mut next_worker = 0usize;
        let mut send_chunk = |mut item: (Vec<u8>, bool)| -> bool {
            let n = worker_txs.len();
            loop {
                if !reader_progress.wait_if_paused() {
                    return false;
                }
                let mut disconnected = 0usize;
                for offset in 0..n {
                    let idx = (next_worker + offset) % n;
                    match worker_txs[idx].try_send(item) {
                        Ok(()) => {
                            next_worker = (idx + 1) % n;
                            return true;
                        }
                        Err(mpsc::TrySendError::Full(b)) => {
                            item = b;
                        }
                        Err(mpsc::TrySendError::Disconnected(b)) => {
                            item = b;
                            disconnected += 1;
                        }
                    }
                }
                if disconnected == n {
                    return false;
                }
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        };

        for file_path in reader_files {
            if !reader_progress.wait_if_paused() {
                break;
            }
            #[cfg(target_os = "windows")]
            let open_res = {
                use std::os::windows::fs::OpenOptionsExt;
                const FILE_FLAG_SEQUENTIAL_SCAN: u32 = 0x0800_0000;
                fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(FILE_FLAG_SEQUENTIAL_SCAN)
                    .open(&file_path)
            };
            #[cfg(not(target_os = "windows"))]
            let open_res = File::open(&file_path);

            let file = match open_res {
                Ok(f) => f,
                Err(e) => {
                    if let Ok(mut g) = reader_err_clone.lock() {
                        *g = Some(format!("Ошибка открытия {}: {e}", file_path.display()));
                    }
                    break;
                }
            };
            let mut reader = BufReader::with_capacity(1024 * 1024, file);
            let mut chunk = Vec::with_capacity(CHUNK_TARGET + 4096);
            let mut line_counter = 0u32;

            loop {
                line_counter = line_counter.wrapping_add(1);
                if (line_counter & 127) == 0 && !reader_progress.wait_if_paused() {
                    return;
                }
                match reader.read_until(b'\n', &mut chunk) {
                    Ok(0) => break,
                    Ok(_) => {
                        if chunk.len() >= CHUNK_TARGET {
                            let full = std::mem::replace(
                                &mut chunk,
                                Vec::with_capacity(CHUNK_TARGET + 4096),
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

            if reader_progress.wait_if_paused() {
                if !send_chunk((chunk, true)) {
                    return;
                }
            }
            reader_progress.files_done.fetch_add(1, Ordering::Relaxed);
        }
    });

    // 2. Worker-потоки: каждый читает свой канал без мьютекса
    let mut worker_handles = Vec::with_capacity(worker_count);
    for rx in worker_rxs {
        let tx = batch_tx.clone();
        let prog = Arc::clone(progress);
        let use_colon = config.use_colon;
        let use_pipe = config.use_pipe;
        let custom_formats = config.custom_formats.clone();
        let enabled_kinds = config.enabled_kinds;
        let compute_hash = config.remove_duplicates;
        let remove_space_logins = config.remove_space_logins;
        let normalize_phones = config.normalize_phones;
        let filter_rules = config.filter_rules.clone();

        worker_handles.push(std::thread::spawn(move || {
            lower_current_thread_priority();
            loop {
            if !prog.wait_if_paused() {
                break;
            }
            let (chunk, file_boundary) = match rx.recv_timeout(std::time::Duration::from_millis(5))
            {
                Ok(c) => c,
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            };
            let mut batch = process_raw_chunk(
                &chunk,
                use_colon,
                use_pipe,
                &custom_formats,
                &enabled_kinds,
                compute_hash,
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

    // 3. Отдельный Disk-Writer поток: всегда пишет напрямую в папку результата в реальном времени,
    // чтобы файлы можно было видеть и открывать в лайве; если включена сортировка по длине,
    // файлы сортируются на месте сразу после завершения основного прохода.
    enum WriteCmd {
        Direct(RecordKind, Vec<u8>),
        FlushAll,
    }

    let (disk_tx, disk_rx) = mpsc::sync_channel::<WriteCmd>(128);
    let disk_out_dir = out_dir.clone();
    let disk_progress = Arc::clone(progress);
    let disk_err: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let disk_err_clone = Arc::clone(&disk_err);

    let disk_handle = std::thread::spawn(move || {
        lower_current_thread_priority();
        let mut direct_writers: HashMap<RecordKind, BufWriter<File>> = HashMap::new();
        let mut local_err: Option<String> = None;

        for cmd in disk_rx {
            match cmd {
                WriteCmd::Direct(kind, bytes) => {
                    let writer = match direct_writers.entry(kind) {
                        std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
                        std::collections::hash_map::Entry::Vacant(e) => {
                            let target = disk_out_dir.join(kind.file_name());
                            match File::create(&target) {
                                Ok(f) => e.insert(BufWriter::with_capacity(4 * 1024 * 1024, f)),
                                Err(err) => {
                                    local_err = Some(format!(
                                        "Не удалось создать {}: {err}",
                                        target.display()
                                    ));
                                    break;
                                }
                            }
                        }
                    };
                    if let Err(e) = writer.write_all(&bytes) {
                        local_err = Some(format!("Ошибка записи: {e}"));
                        break;
                    }
                }
                WriteCmd::FlushAll => {
                    for w in direct_writers.values_mut() {
                        if let Err(e) = w.flush() {
                            local_err = Some(format!("Ошибка выгрузки на диск: {e}"));
                            break;
                        }
                    }
                    if local_err.is_some() {
                        break;
                    }
                }
            }
        }

        for (_, mut w) in direct_writers {
            if let Err(e) = w.flush() {
                if local_err.is_none() {
                    local_err = Some(format!("Ошибка сброса буфера: {e}"));
                }
            }
        }
        if let Some(e) = local_err {
            if let Ok(mut g) = disk_err_clone.lock() {
                *g = Some(e);
            }
            disk_progress.cancel();
        }
    });

    let send_disk = |mut cmd: WriteCmd| -> bool {
        loop {
            if !progress.wait_if_paused() {
                return false;
            }
            match disk_tx.try_send(cmd) {
                Ok(()) => return true,
                Err(mpsc::TrySendError::Full(c)) => {
                    cmd = c;
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                Err(mpsc::TrySendError::Disconnected(_)) => return false,
            }
        }
    };

    // 4. Dedup & Dispatch (текущий поток): 256-шардовая дедупликация + группировка буферов без блокирующего I/O
    let mut seen_hashes = if config.remove_duplicates {
        Some(ShardedHashSet::new())
    } else {
        None
    };

    let mut direct_bufs: [Vec<u8>; RecordKind::COUNT] =
        std::array::from_fn(|_| Vec::with_capacity(256 * 1024));
    const DIRECT_SEND_THRESHOLD: usize = 512 * 1024;

    let mut lines_since_flush = 0u64;
    let mut last_ui_notify = Instant::now();

    loop {
        if !progress.wait_if_paused() {
            break;
        }
        let batch = match batch_rx.recv_timeout(std::time::Duration::from_millis(10)) {
            Ok(b) => b,
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        };

        let mut batch_dups = 0u64;
        let mut batch_counts = [0u64; RecordKind::COUNT];
        let mut aborted_mid_batch = false;

        for (e_idx, entry) in batch.entries.iter().enumerate() {
            if (e_idx & 255) == 0 && !progress.wait_if_paused() {
                aborted_mid_batch = true;
                break;
            }
            if let Some(seen) = seen_hashes.as_mut() {
                if !seen.insert(entry.hash) {
                    batch_dups += 1;
                    continue;
                }
            }

            let line_bytes =
                &batch.data[entry.offset as usize..(entry.offset + entry.len) as usize];
            batch_counts[entry.kind.index()] += 1;

            let buf = &mut direct_bufs[entry.kind.index()];
            buf.extend_from_slice(line_bytes);
            buf.push(b'\n');
            if buf.len() >= DIRECT_SEND_THRESHOLD {
                let ready = std::mem::replace(
                    buf,
                    Vec::with_capacity(DIRECT_SEND_THRESHOLD + 4096),
                );
                if !send_disk(WriteCmd::Direct(entry.kind, ready)) {
                    aborted_mid_batch = true;
                    break;
                }
            }
        }

        if !aborted_mid_batch {
            progress
                .processed_bytes
                .fetch_add(batch.bytes, Ordering::Relaxed);
            progress
                .total_lines
                .fetch_add(batch.lines, Ordering::Relaxed);
            lines_since_flush += batch.lines;

            let need_flush = batch.file_boundary
                || (config.flush_every > 0 && lines_since_flush >= config.flush_every);
            if need_flush {
                for (i, buf) in direct_bufs.iter_mut().enumerate() {
                    if !buf.is_empty() {
                        let kind = match i {
                            0 => RecordKind::UrlLogPass,
                            1 => RecordKind::UrlMailPass,
                            2 => RecordKind::UrlNumPass,
                            3 => RecordKind::IpPortLogPass,
                            4 => RecordKind::LogPass,
                            5 => RecordKind::MailPass,
                            6 => RecordKind::NumPass,
                            _ => RecordKind::Unknown,
                        };
                        let ready = std::mem::take(buf);
                        if !send_disk(WriteCmd::Direct(kind, ready)) {
                            aborted_mid_batch = true;
                            break;
                        }
                    }
                }
                if !aborted_mid_batch {
                    let _ = send_disk(WriteCmd::FlushAll);
                }
                lines_since_flush = 0;
            }
        }
        if batch_dups > 0 {
            progress.duplicates.fetch_add(batch_dups, Ordering::Relaxed);
        }
        if batch.junk > 0 && !aborted_mid_batch {
            progress
                .junk_filtered
                .fetch_add(batch.junk, Ordering::Relaxed);
        }
        for (i, &c) in batch_counts.iter().enumerate() {
            if c > 0 {
                progress.counts[i].fetch_add(c, Ordering::Relaxed);
            }
        }

        if last_ui_notify.elapsed().as_millis() >= 60 {
            last_ui_notify = Instant::now();
            on_update();
        }

        if aborted_mid_batch {
            break;
        }
    }

    // Досылаем остатки буферов на диск (если не отменено)
    if !progress.cancelled.load(Ordering::Relaxed) {
        for (i, buf) in direct_bufs.iter_mut().enumerate() {
            if !buf.is_empty() {
                let kind = match i {
                    0 => RecordKind::UrlLogPass,
                    1 => RecordKind::UrlMailPass,
                    2 => RecordKind::UrlNumPass,
                    3 => RecordKind::IpPortLogPass,
                    4 => RecordKind::LogPass,
                    5 => RecordKind::MailPass,
                    6 => RecordKind::NumPass,
                    _ => RecordKind::Unknown,
                };
                let _ = disk_tx.send(WriteCmd::Direct(kind, std::mem::take(buf)));
            }
        }
    }

    // Мгновенно закрываем каналы, чтобы все потоки завершились без ожидания
    drop(batch_rx);
    drop(disk_tx);

    let _ = reader_handle.join();
    for h in worker_handles {
        let _ = h.join();
    }
    let _ = disk_handle.join();

    // Освобождаем огромную хэш-таблицу в фоновом потоке, чтобы остановка была мгновенной!
    if let Some(seen) = seen_hashes.take() {
        std::thread::spawn(move || {
            drop(seen);
        });
    }

    let mut write_err = disk_err.lock().ok().and_then(|mut g| g.take());

    // Если включена сортировка по длине — сортируем уже сохранённые файлы на месте после завершения
    if config.sort_by_length && write_err.is_none() && !progress.cancelled.load(Ordering::Relaxed) {
        let targets: Vec<(RecordKind, PathBuf)> = [
            RecordKind::UrlLogPass,
            RecordKind::UrlMailPass,
            RecordKind::UrlNumPass,
            RecordKind::IpPortLogPass,
            RecordKind::LogPass,
            RecordKind::MailPass,
            RecordKind::NumPass,
            RecordKind::Unknown,
        ]
        .into_iter()
        .filter_map(|k| {
            let p = out_dir.join(k.file_name());
            if p.exists() { Some((k, p)) } else { None }
        })
        .collect();
        let total_t = targets.len();
        for (idx, (kind, target)) in targets.into_iter().enumerate() {
            if !progress.wait_if_paused() {
                break;
            }
            progress.set_phase(&format!(
                "Сортировка по длине ({}/{total_t}): {}…",
                idx + 1,
                kind.file_name()
            ));
            on_update();
            if let Err(e) =
                crate::joiner::sort_file_by_length_ctrl(&target, &|| progress.wait_if_paused())
            {
                write_err = Some(e);
                break;
            }
        }
        progress.set_phase("");
    }

    // Если ничего не записалось (например, мгновенная отмена) — удаляем пустую папку результата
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_local_timestamp() {
        let ts = local_timestamp_str();
        assert_eq!(ts.len(), 19, "unexpected timestamp: {ts}");
        let b = ts.as_bytes();
        assert_eq!(b[2], b'.');
        assert_eq!(b[5], b'.');
        assert_eq!(b[10], b'_');
        assert_eq!(b[13], b'.');
        assert_eq!(b[16], b'.');
    }

    #[test]
    fn counts_newlines_fast_matches_naive() {
        let data = b"a\nb\nc\n\x0b\nd\n".repeat(1000);
        let naive = data.iter().filter(|&&b| b == b'\n').count() as u64;
        assert_eq!(count_newlines_fast(&data), naive);
    }

    #[test]
    fn dual_exports_url_and_stripped_creds() {
        let line = b"https://www.facebook.com:kuqpelipristine:kuqpeli01\nhttps://site.com:user@mail.com:pass123\nhttps://site.com:89991234567:pass456\n";
        let enabled = [true; RecordKind::COUNT];
        let batch = process_raw_chunk(line, true, true, &[], &enabled, true, false, false, &FilterRules::default(), None);
        let items: Vec<(RecordKind, String)> = batch
            .entries
            .iter()
            .map(|e| {
                (
                    e.kind,
                    String::from_utf8_lossy(
                        &batch.data[e.offset as usize..(e.offset + e.len) as usize],
                    )
                    .into_owned(),
                )
            })
            .collect();
        assert!(items.contains(&(
            RecordKind::UrlLogPass,
            "https://www.facebook.com:kuqpelipristine:kuqpeli01".into()
        )));
        assert!(items.contains(&(RecordKind::LogPass, "kuqpelipristine:kuqpeli01".into())));
        assert!(items.contains(&(RecordKind::MailPass, "user@mail.com:pass123".into())));
        assert!(items.contains(&(RecordKind::NumPass, "89991234567:pass456".into())));
    }

    #[test]
    fn filters_space_logins_and_normalizes_phones() {
        let line = b"https://site.com:+7 (929) 306-01-15:pass1\nhttps://site.com:Roman A 123:pass2\nhttps://site.com:clean_user:pass3\n";
        let enabled = [true; RecordKind::COUNT];
        let batch = process_raw_chunk(line, true, true, &[], &enabled, true, true, true, &FilterRules::default(), None);
        let items: Vec<(RecordKind, String)> = batch
            .entries
            .iter()
            .map(|e| {
                (
                    e.kind,
                    String::from_utf8_lossy(
                        &batch.data[e.offset as usize..(e.offset + e.len) as usize],
                    )
                    .into_owned(),
                )
            })
            .collect();
        // Roman A 123 удалён (пробел в логине), +7 (929) 306-01-15 -> 79293060115
        // Заметь: +7 (929) 306-01-15 содержит пробелы -> при remove_space_logins=true тоже отфильтруется,
        // поэтому проверяем нормализацию телефонов отдельно и фильтрацию пробелов отдельно!
        assert!(items.contains(&(RecordKind::LogPass, "clean_user:pass3".into())));
        assert!(!items.iter().any(|(_, s)| s.contains("Roman A 123")));

        let batch_phone = process_raw_chunk(
            b"https://site.com:+7 (929) 306-01-15:pass1\n",
            true,
            true,
            &[],
            &enabled,
            true,
            false,
            true,
            &FilterRules::default(),
            None,
        );
        let phone_items: Vec<(RecordKind, String)> = batch_phone
            .entries
            .iter()
            .map(|e| {
                (
                    e.kind,
                    String::from_utf8_lossy(
                        &batch_phone.data[e.offset as usize..(e.offset + e.len) as usize],
                    )
                    .into_owned(),
                )
            })
            .collect();
        assert!(phone_items.contains(&(
            RecordKind::UrlNumPass,
            "https://site.com:79293060115:pass1".into()
        )));
        assert!(phone_items.contains(&(RecordKind::NumPass, "79293060115:pass1".into())));
    }

    #[test]
    #[ignore]
    fn profile_optimized_large_file() {
        let path = PathBuf::from(
            r"D:\!Test\FORLOLZ\ULP worker v2\BASES\DUMP ULP 07.12.2026 Base34 2.txt",
        );
        if !path.exists() {
            println!("file not found");
            return;
        }
        let started = Instant::now();
        let file = File::open(&path).unwrap();
        let mut reader = BufReader::with_capacity(1024 * 1024, file);
        let mut chunk = Vec::with_capacity(512 * 1024 + 4096);
        let mut seen = ShardedHashSet::new();
        let enabled = [true; RecordKind::COUNT];
        let mut total_lines = 0u64;
        let mut unique = 0u64;
        let mut batch_idx = 0u64;
        let mut max_parse_ms = 0u128;
        let mut max_dedup_ms = 0u128;
        let mut dedup_stalls = 0u64;
        let mut parse_stalls = 0u64;

        loop {
            chunk.clear();
            let mut eof = false;
            loop {
                match reader.read_until(b'\n', &mut chunk).unwrap() {
                    0 => {
                        eof = true;
                        break;
                    }
                    _ if chunk.len() >= 512 * 1024 => break,
                    _ => {}
                }
            }
            if chunk.is_empty() {
                break;
            }

            let t1 = Instant::now();
            let batch = process_raw_chunk(&chunk, true, true, &[], &enabled, true, false, false, &FilterRules::default(), None);
            let parse_ms = t1.elapsed().as_millis();
            if parse_ms > max_parse_ms {
                max_parse_ms = parse_ms;
            }
            if parse_ms >= 80 {
                parse_stalls += 1;
            }

            let t2 = Instant::now();
            for e in &batch.entries {
                if seen.insert(e.hash) {
                    unique += 1;
                }
            }
            let dedup_ms = t2.elapsed().as_millis();
            if dedup_ms > max_dedup_ms {
                max_dedup_ms = dedup_ms;
            }
            if dedup_ms >= 80 {
                dedup_stalls += 1;
                println!("[STALL DEDUP] batch={batch_idx} unique={unique} dedup_ms={dedup_ms}");
            }

            total_lines += batch.lines;
            batch_idx += 1;
            if eof || batch_idx >= 1200 {
                break;
            }
        }
        let secs = started.elapsed().as_secs_f64();
        println!(
            "OPTIMIZED batches={batch_idx} lines={total_lines} unique={unique} elapsed={secs:.2}s speed={:.0} lines/s | max_parse={max_parse_ms}ms (stalls={parse_stalls}) max_dedup={max_dedup_ms}ms (stalls={dedup_stalls})",
            total_lines as f64 / secs.max(0.001)
        );
    }

    #[test]
    #[ignore]
    fn stress_test_full_pipeline_63m() {
        let path = PathBuf::from(
            r"D:\!Test\FORLOLZ\ULP worker v2\BASES\DUMP ULP 07.12.2026 Base34 2.txt",
        );
        if !path.exists() {
            println!("file not found");
            return;
        }
        let tmp_root = std::env::temp_dir().join("ulp_worker_stress_test");
        let _ = fs::remove_dir_all(&tmp_root);
        fs::create_dir_all(&tmp_root).unwrap();

        let progress = SplitProgress::new();
        let cfg = SplitConfig {
            input_paths: vec![path],
            output_dir: Some(tmp_root.clone()),
            enabled_kinds: [true; RecordKind::COUNT],
            use_colon: true,
            use_pipe: true,
            custom_formats: Vec::new(),
            remove_duplicates: true,
            sort_by_length: false,
            remove_space_logins: false,
            normalize_phones: false,
            filter_rules: FilterRules::default(),
            flush_every: 100_000,
            threads: 8,
        };
        start_split_job(cfg, Arc::clone(&progress), || {});

        let start = Instant::now();
        let mut last_lines = 0u64;
        let mut last_change = Instant::now();
        let mut max_gap_ms = 0u128;
        let mut stalls = 0u32;

        // 1. 7 секунд активной работы — ловим любые замирания > 250мс
        while start.elapsed().as_secs() < 7 && !progress.done.load(Ordering::Acquire) {
            std::thread::sleep(std::time::Duration::from_millis(25));
            let cur = progress.total_lines.load(Ordering::Relaxed);
            if cur != last_lines {
                let gap = last_change.elapsed().as_millis();
                if gap > max_gap_ms {
                    max_gap_ms = gap;
                }
                if gap >= 250 {
                    stalls += 1;
                    println!("[UI-VISIBLE STALL] at {:.2}s lines={cur} gap={gap}ms", start.elapsed().as_secs_f64());
                }
                last_lines = cur;
                last_change = Instant::now();
            }
        }
        println!(
            "AFTER 7s: lines={} speed={} lines/s max_gap={}ms stalls={}",
            progress.total_lines.load(Ordering::Relaxed),
            progress.lines_per_sec(),
            max_gap_ms,
            stalls
        );

        // 2. Тест моментальной Паузы
        let t_pause = Instant::now();
        progress.set_paused(true);
        std::thread::sleep(std::time::Duration::from_millis(50));
        let lines_at_pause = progress.total_lines.load(Ordering::Relaxed);
        std::thread::sleep(std::time::Duration::from_millis(400));
        let lines_after_pause = progress.total_lines.load(Ordering::Relaxed);
        println!(
            "PAUSE TEST: delta_during_400ms_pause={} (elapsed={}ms)",
            lines_after_pause.saturating_sub(lines_at_pause),
            t_pause.elapsed().as_millis()
        );

        // 3. Тест Продолжить
        progress.set_paused(false);
        std::thread::sleep(std::time::Duration::from_millis(1500));
        let lines_after_resume = progress.total_lines.load(Ordering::Relaxed);
        println!(
            "RESUME TEST: gained={} lines in 1.5s",
            lines_after_resume.saturating_sub(lines_after_pause)
        );

        // 4. Тест моментальной Остановки
        let t_stop = Instant::now();
        progress.cancel();
        while !progress.done.load(Ordering::Acquire) {
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        let stop_ms = t_stop.elapsed().as_millis();
        println!("STOP TEST: done in {stop_ms}ms");

        let _ = fs::remove_dir_all(&tmp_root);
        assert!(stop_ms < 500, "stop took too long: {stop_ms}ms");
    }

    #[test]
    #[ignore]
    fn stress_test_3_files_12gb() {
        let base = PathBuf::from(r"D:\!Test\FORLOLZ\ULP worker v2\BASES");
        let files = vec![
            base.join("DUMP ULP 20.11.2026 Base34 2.txt"),
            base.join("DUMP ULP 07.12.2026 Base34 2.txt"),
            base.join("DUMP ULP 10.12.2026 Base34 7.txt"),
        ];
        if !files.iter().all(|p| p.exists()) {
            println!("some test files not found");
            return;
        }

        // 1. Замер скорости LineCountTask на 12.54 ГБ (3 файла параллельно)
        let t_cnt = Instant::now();
        let lc = LineCountTask::start(files.clone(), 8, || {});
        while !lc.done.load(Ordering::Acquire) {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let cnt_secs = t_cnt.elapsed().as_secs_f64();
        let total_counted = lc.count.load(Ordering::Relaxed);
        println!(
            "LINE COUNT (3 files, 12.54 GB): lines={total_counted} in {cnt_secs:.2}s ({:.2} GB/s)",
            12.54 / cnt_secs.max(0.001)
        );

        // 2. Замер многофайловой сортировки (12 секунд работы + проверка фризов + стоп)
        let tmp_root = std::env::temp_dir().join("ulp_worker_stress_3files");
        let _ = fs::remove_dir_all(&tmp_root);
        fs::create_dir_all(&tmp_root).unwrap();

        let progress = SplitProgress::new();
        let cfg = SplitConfig {
            input_paths: files,
            output_dir: Some(tmp_root.clone()),
            enabled_kinds: [true; RecordKind::COUNT],
            use_colon: true,
            use_pipe: true,
            custom_formats: Vec::new(),
            remove_duplicates: true,
            sort_by_length: false,
            remove_space_logins: false,
            normalize_phones: false,
            filter_rules: FilterRules::default(),
            flush_every: 100_000,
            threads: 8,
        };
        start_split_job(cfg, Arc::clone(&progress), || {});

        let start = Instant::now();
        let mut last_lines = 0u64;
        let mut last_change = Instant::now();
        let mut max_gap_ms = 0u128;
        let mut stalls = 0u32;

        while start.elapsed().as_secs() < 60 && !progress.done.load(Ordering::Acquire) {
            std::thread::sleep(std::time::Duration::from_millis(25));
            let cur = progress.total_lines.load(Ordering::Relaxed);
            if cur != last_lines {
                let gap = last_change.elapsed().as_millis();
                if gap > max_gap_ms {
                    max_gap_ms = gap;
                }
                if gap >= 200 {
                    stalls += 1;
                    println!(
                        "[STALL] at {:.2}s lines={cur} files_done={} gap={gap}ms",
                        start.elapsed().as_secs_f64(),
                        progress.files_done.load(Ordering::Relaxed)
                    );
                }
                last_lines = cur;
                last_change = Instant::now();
            }
        }
        println!(
            "SPLIT 60s: lines={} speed={} lines/s max_gap={}ms stalls={} files_done={}",
            progress.total_lines.load(Ordering::Relaxed),
            progress.lines_per_sec(),
            max_gap_ms,
            stalls,
            progress.files_done.load(Ordering::Relaxed)
        );

        let t_stop = Instant::now();
        progress.cancel();
        while !progress.done.load(Ordering::Acquire) {
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        println!("STOP: done in {}ms", t_stop.elapsed().as_millis());
        let _ = fs::remove_dir_all(&tmp_root);
    }

    #[test]
    #[ignore]
    fn inspect_unknown_samples() {
        let path = PathBuf::from(
            r"D:\!Test\FORLOLZ\ULP worker v2\BASES\DUMP ULP 07.12.2026 Base34 2.txt",
        );
        if !path.exists() {
            println!("file not found");
            return;
        }
        let file = File::open(&path).unwrap();
        let mut reader = BufReader::with_capacity(1024 * 1024, file);
        let mut chunk = Vec::with_capacity(1024 * 1024 + 4096);
        let enabled = [true; RecordKind::COUNT];
        let mut counts = [0u64; RecordKind::COUNT];
        let mut junk = 0u64;
        let mut total = 0u64;
        let mut unknown_samples: Vec<String> = Vec::new();
        let mut no_url_samples: Vec<String> = Vec::new();

        for _ in 0..200 {
            chunk.clear();
            let mut eof = false;
            loop {
                match reader.read_until(b'\n', &mut chunk).unwrap() {
                    0 => {
                        eof = true;
                        break;
                    }
                    _ if chunk.len() >= 1024 * 1024 => break,
                    _ => {}
                }
            }
            if chunk.is_empty() {
                break;
            }
            let batch = process_raw_chunk(&chunk, true, true, &[], &enabled, false, false, false, &FilterRules::default(), None);
            total += batch.lines;
            junk += batch.junk;
            for e in &batch.entries {
                counts[e.kind.index()] += 1;
                let s = String::from_utf8_lossy(
                    &batch.data[e.offset as usize..(e.offset + e.len) as usize],
                );
                if e.kind == RecordKind::Unknown && unknown_samples.len() < 35 {
                    unknown_samples.push(s.chars().take(130).collect());
                } else if matches!(
                    e.kind,
                    RecordKind::LogPass | RecordKind::MailPass | RecordKind::NumPass
                ) && no_url_samples.len() < 15
                {
                    no_url_samples.push(format!("[{}] {}", e.kind.label(), s.chars().take(120).collect::<String>()));
                }
            }
            if eof {
                break;
            }
        }
        println!("TOTAL={total} JUNK={junk}");
        for k in [
            RecordKind::UrlLogPass,
            RecordKind::UrlMailPass,
            RecordKind::UrlNumPass,
            RecordKind::IpPortLogPass,
            RecordKind::LogPass,
            RecordKind::MailPass,
            RecordKind::NumPass,
            RecordKind::Unknown,
        ] {
            println!("  {:16} = {}", k.label(), counts[k.index()]);
        }
        println!("--- UNKNOWN SAMPLES ({}) ---", unknown_samples.len());
        for s in &unknown_samples {
            println!("  {s}");
        }
        println!("--- NO-URL SAMPLES ({}) ---", no_url_samples.len());
        for s in &no_url_samples {
            println!("  {s}");
        }
    }
}
