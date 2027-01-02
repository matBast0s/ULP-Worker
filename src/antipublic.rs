//! Локальный AntiPublic: сверяет новую базу против старых баз (файлов или папок),
//! показывает долю уникальных (приват) vs совпадений (паблик) в реальном времени
//! и сохраняет `private.txt` (и опционально `public.txt`).

use crate::formats::{sanitize_and_filter_stream_line, AdaptiveHashSet, FilterRules};
use crate::splitter::{exe_dir, local_timestamp_str};
use std::fs::{self, File};
use std::io::{BufWriter, Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::time::Instant;

#[derive(Clone)]
pub struct AntiPublicConfig {
    /// Новая база (файлы для проверки).
    pub check_paths: Vec<PathBuf>,
    /// Старые базы (эталонная база AntiPublic).
    pub base_paths: Vec<PathBuf>,
    pub output_dir: Option<PathBuf>,
    /// Удалять дубли также внутри самой новой базы.
    pub dedup_private: bool,
    /// Дополнительно сохранять найденный паблик в `public.txt`.
    pub save_public: bool,
    /// Дописывать найденный приват обратно в главную базу AntiPublic (`base_paths[0]`).
    pub append_to_base: bool,
    pub sort_by_length: bool,
    pub remove_space_logins: bool,
    pub normalize_phones: bool,
    pub filter_rules: FilterRules,
}

type ShardedHashSet = AdaptiveHashSet;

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

pub struct AntiPublicProgress {
    /// 0 = ожидание, 1 = индексация старой базы, 2 = проверка новой базы.
    pub phase: AtomicU8,
    pub total_bytes: AtomicU64,
    pub processed_bytes: AtomicU64,
    pub indexed_lines: AtomicU64,
    pub checked_lines: AtomicU64,
    pub private_lines: AtomicU64,
    pub public_lines: AtomicU64,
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
    pub private_file: Mutex<Option<PathBuf>>,
}

impl AntiPublicProgress {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            phase: AtomicU8::new(0),
            total_bytes: AtomicU64::new(0),
            processed_bytes: AtomicU64::new(0),
            indexed_lines: AtomicU64::new(0),
            checked_lines: AtomicU64::new(0),
            private_lines: AtomicU64::new(0),
            public_lines: AtomicU64::new(0),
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
            private_file: Mutex::new(None),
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
        let lines = self.indexed_lines.load(Ordering::Relaxed)
            + self.checked_lines.load(Ordering::Relaxed);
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

pub fn start_antipublic_job<F: Fn() + Send + Sync + 'static>(
    config: AntiPublicConfig,
    progress: Arc<AntiPublicProgress>,
    on_update: F,
) {
    std::thread::spawn(move || {
        let res = run_antipublic_job(&config, &progress, &on_update);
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

pub(crate) fn run_antipublic_job<F: Fn() + Send + Sync>(
    config: &AntiPublicConfig,
    progress: &Arc<AntiPublicProgress>,
    on_update: &F,
) -> Result<(), String> {
    lower_current_thread_priority();
    if config.check_paths.is_empty() {
        return Err("Выберите новую базу для проверки".into());
    }
    if config.base_paths.is_empty() {
        return Err("Выберите базу AntiPublic (старые файлы)".into());
    }

    let base_files = crate::splitter::collect_input_files(&config.base_paths)
        .map_err(|e| format!("Ошибка чтения главной базы: {e}"))?;
    let check_files = crate::splitter::collect_input_files(&config.check_paths)
        .map_err(|e| format!("Ошибка чтения проверяемой базы: {e}"))?;
    if base_files.is_empty() {
        return Err("В главной базе не найдено ни одного .txt файла".into());
    }
    if check_files.is_empty() {
        return Err("В проверяемой базе не найдено ни одного .txt файла".into());
    }

    let mut total_bytes = 0u64;
    for p in base_files.iter().chain(check_files.iter()) {
        total_bytes = total_bytes.saturating_add(fs::metadata(p).map(|m| m.len()).unwrap_or(0));
    }
    progress.total_bytes.store(total_bytes.max(1), Ordering::Relaxed);
    on_update();

    // Фаза 1: Многопоточная индексация базы AntiPublic (воркеры фильтруют и хешируют чанки по 2 МБ параллельно)
    progress.phase.store(1, Ordering::Relaxed);
    let mut index = ShardedHashSet::new();
    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(2, 6);

    {
        let (chunk_tx, chunk_rx) = mpsc::sync_channel::<Vec<u8>>(workers * 2);
        let chunk_rx = Arc::new(Mutex::new(chunk_rx));
        let (hash_tx, hash_rx) = mpsc::sync_channel::<(Vec<u64>, u64)>(workers * 2);
        let read_err: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));

        std::thread::scope(|s| {
            // Reader thread
            let read_err_r = Arc::clone(&read_err);
            let prog_r = Arc::clone(progress);
            let base_files_ref = &base_files;
            s.spawn(move || {
                lower_current_thread_priority();
                let mut read_buf = vec![0u8; 2 * 1024 * 1024];
                let mut leftover: Vec<u8> = Vec::with_capacity(8192);
                'base_files: for path in base_files_ref {
                    if !prog_r.wait_if_paused() {
                        break;
                    }
                    let Ok(mut f) = File::open(path) else {
                        continue;
                    };
                    leftover.clear();
                    loop {
                        if !prog_r.wait_if_paused() {
                            break 'base_files;
                        }
                        let n = match f.read(&mut read_buf) {
                            Ok(0) => break,
                            Ok(n) => n,
                            Err(e) => {
                                if let Ok(mut g) = read_err_r.lock() {
                                    *g = Some(format!("Ошибка чтения базы AntiPublic: {e}"));
                                }
                                break 'base_files;
                            }
                        };
                        let chunk = &read_buf[..n];
                        let mut batch = Vec::with_capacity(leftover.len() + n);
                        batch.extend_from_slice(&leftover);
                        leftover.clear();
                        if let Some(last_nl) = chunk.iter().rposition(|&b| b == b'\n') {
                            batch.extend_from_slice(&chunk[..=last_nl]);
                            if last_nl + 1 < n {
                                leftover.extend_from_slice(&chunk[last_nl + 1..]);
                            }
                        } else {
                            leftover.extend_from_slice(&batch);
                            leftover.extend_from_slice(chunk);
                            continue;
                        }
                        if !batch.is_empty() && chunk_tx.send(batch).is_err() {
                            break 'base_files;
                        }
                    }
                    if !leftover.is_empty() && !prog_r.cancelled.load(Ordering::Relaxed) {
                        let tail = std::mem::take(&mut leftover);
                        if chunk_tx.send(tail).is_err() {
                            break 'base_files;
                        }
                    }
                }
                drop(chunk_tx);
            });

            // Worker threads: filter + hash in parallel
            for _ in 0..workers {
                let rx = Arc::clone(&chunk_rx);
                let tx = hash_tx.clone();
                let rules = config.filter_rules.clone();
                let rm_sp = config.remove_space_logins;
                let norm_ph = config.normalize_phones;
                let prog_w = Arc::clone(progress);
                s.spawn(move || {
                    lower_current_thread_priority();
                    let mut clean_buf = Vec::with_capacity(1024);
                    let mut norm_buf = Vec::with_capacity(1024);
                    loop {
                        if !prog_w.wait_if_paused() {
                            break;
                        }
                        let batch = {
                            let Ok(g) = rx.lock() else { break };
                            match g.recv() {
                                Ok(b) => b,
                                Err(_) => break,
                            }
                        };
                        let bytes_len = batch.len() as u64;
                        let mut hashes = Vec::with_capacity(batch.len() / 48 + 64);
                        for raw in batch.split(|&b| b == b'\n') {
                            if raw.is_empty() {
                                continue;
                            }
                            if let Some(slice) = sanitize_and_filter_stream_line(
                                raw,
                                &rules,
                                rm_sp,
                                norm_ph,
                                &mut clean_buf,
                                &mut norm_buf,
                            ) {
                                hashes.push(fast_hash64(slice));
                            }
                        }
                        if tx.send((hashes, bytes_len)).is_err() {
                            break;
                        }
                    }
                });
            }
            drop(hash_tx);

            // Aggregator on current thread: pure hash-table inserts
            let mut last_notify = Instant::now();
            let mut local_bytes = 0u64;
            let mut local_lines = 0u64;
            for (hashes, bytes_len) in hash_rx {
                local_bytes += bytes_len;
                local_lines += hashes.len() as u64;
                for h in hashes {
                    index.insert(h);
                }
                if last_notify.elapsed().as_millis() >= 60 {
                    last_notify = Instant::now();
                    progress
                        .processed_bytes
                        .fetch_add(local_bytes, Ordering::Relaxed);
                    progress
                        .indexed_lines
                        .fetch_add(local_lines, Ordering::Relaxed);
                    local_bytes = 0;
                    local_lines = 0;
                    on_update();
                }
            }
            progress
                .processed_bytes
                .fetch_add(local_bytes, Ordering::Relaxed);
            progress
                .indexed_lines
                .fetch_add(local_lines, Ordering::Relaxed);
            on_update();
        });

        if let Ok(mut g) = read_err.lock() {
            if let Some(e) = g.take() {
                std::thread::spawn(move || drop(index));
                return Err(e);
            }
        };
    }

    if progress.cancelled.load(Ordering::Relaxed) {
        std::thread::spawn(move || drop(index));
        return Ok(());
    }

    // Фаза 2: Многопоточная проверка новой базы + асинхронная запись на диск
    progress.phase.store(2, Ordering::Relaxed);
    on_update();

    let base_dir = config.output_dir.clone().unwrap_or_else(exe_dir);
    let out_dir = base_dir.join(format!("antipublic_{}", local_timestamp_str()));
    fs::create_dir_all(&out_dir)
        .map_err(|e| format!("Не удалось создать папку результатов: {e}"))?;
    if let Ok(mut g) = progress.resolved_output_dir.lock() {
        *g = Some(out_dir.clone());
    }

    let priv_path = out_dir.join("private.txt");
    let pub_path = out_dir.join("public.txt");
    let append_target = base_files.first().cloned();
    let mut base_needs_leading_nl = false;
    if config.append_to_base {
        if let Some(ref primary) = append_target {
            if let Ok(mut check_f) = File::open(primary) {
                use std::io::{Seek, SeekFrom};
                if let Ok(len) = check_f.seek(SeekFrom::End(0)) {
                    if len > 0 && check_f.seek(SeekFrom::End(-1)).is_ok() {
                        let mut last_b = [0u8; 1];
                        if check_f.read_exact(&mut last_b).is_ok() && last_b[0] != b'\n' {
                            base_needs_leading_nl = true;
                        }
                    }
                }
            }
        }
    }

    enum ApWriteMsg {
        Private(Vec<u8>),
        Public(Vec<u8>),
    }
    struct ParsedCheckBatch {
        data: Vec<u8>,
        entries: Vec<(u32, u32, u64)>,
        raw_bytes: u64,
    }

    let (write_tx, write_rx) = mpsc::sync_channel::<ApWriteMsg>(16);
    let write_err: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let write_err_c = Arc::clone(&write_err);
    let priv_path_w = priv_path.clone();
    let pub_path_w = pub_path.clone();
    let append_to_base = config.append_to_base;
    let save_public = config.save_public;
    let progress_w = Arc::clone(progress);

    let writer_handle = std::thread::spawn(move || {
        lower_current_thread_priority();
        let mut priv_writer: Option<BufWriter<File>> = None;
        let mut pub_writer: Option<BufWriter<File>> = None;
        let mut base_appender: Option<BufWriter<File>> = None;
        let mut needs_nl = base_needs_leading_nl;

        let set_err = |msg: String| {
            if let Ok(mut g) = write_err_c.lock() {
                if g.is_none() {
                    *g = Some(msg);
                }
            }
        };

        for msg in write_rx {
            match msg {
                ApWriteMsg::Private(buf) => {
                    if priv_writer.is_none() {
                        match File::create(&priv_path_w) {
                            Ok(f) => {
                                priv_writer = Some(BufWriter::with_capacity(4 * 1024 * 1024, f));
                                if let Ok(mut g) = progress_w.private_file.lock() {
                                    *g = Some(priv_path_w.clone());
                                }
                            }
                            Err(e) => {
                                set_err(format!("Не удалось создать private.txt: {e}"));
                                break;
                            }
                        }
                    }
                    if let Some(ref mut w) = priv_writer {
                        if let Err(e) = w.write_all(&buf) {
                            set_err(format!("Ошибка записи private.txt: {e}"));
                            break;
                        }
                    }
                    if append_to_base {
                        if base_appender.is_none() {
                            if let Some(ref primary) = append_target {
                                match fs::OpenOptions::new().append(true).open(primary) {
                                    Ok(af) => {
                                        let mut bw = BufWriter::with_capacity(4 * 1024 * 1024, af);
                                        if needs_nl {
                                            if let Err(e) = bw.write_all(b"\n") {
                                                set_err(format!("Ошибка дописывания в базу: {e}"));
                                                break;
                                            }
                                            needs_nl = false;
                                        }
                                        base_appender = Some(bw);
                                    }
                                    Err(e) => {
                                        set_err(format!(
                                            "Не удалось дописать в главную базу {}: {e}",
                                            primary.display()
                                        ));
                                        break;
                                    }
                                }
                            }
                        }
                        if let Some(ref mut bw) = base_appender {
                            if let Err(e) = bw.write_all(&buf) {
                                set_err(format!("Ошибка дописывания в базу: {e}"));
                                break;
                            }
                        }
                    }
                }
                ApWriteMsg::Public(buf) => {
                    if !save_public {
                        continue;
                    }
                    if pub_writer.is_none() {
                        match File::create(&pub_path_w) {
                            Ok(f) => {
                                pub_writer = Some(BufWriter::with_capacity(2 * 1024 * 1024, f));
                            }
                            Err(e) => {
                                set_err(format!("Не удалось создать public.txt: {e}"));
                                break;
                            }
                        }
                    }
                    if let Some(ref mut w) = pub_writer {
                        if let Err(e) = w.write_all(&buf) {
                            set_err(format!("Ошибка записи public.txt: {e}"));
                            break;
                        }
                    }
                }
            }
        }

        if let Some(mut w) = priv_writer {
            let _ = w.flush();
        }
        if let Some(mut w) = pub_writer {
            let _ = w.flush();
        }
        if let Some(mut bw) = base_appender {
            let _ = bw.flush();
        }
    });

    let read_err2: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let mut priv_buf: Vec<u8> = Vec::with_capacity(2 * 1024 * 1024);
    let mut pub_buf: Vec<u8> = Vec::with_capacity(if save_public { 1024 * 1024 } else { 0 });
    let mut writer_broken = false;

    {
        let (chunk_tx, chunk_rx) = mpsc::sync_channel::<Vec<u8>>(workers * 2);
        let chunk_rx = Arc::new(Mutex::new(chunk_rx));
        let (parsed_tx, parsed_rx) = mpsc::sync_channel::<ParsedCheckBatch>(workers * 2);

        std::thread::scope(|s| {
            let read_err_r = Arc::clone(&read_err2);
            let prog_r = Arc::clone(progress);
            let check_files_ref = &check_files;
            s.spawn(move || {
                lower_current_thread_priority();
                let mut read_buf = vec![0u8; 2 * 1024 * 1024];
                let mut leftover: Vec<u8> = Vec::with_capacity(8192);
                'check_files: for path in check_files_ref {
                    if !prog_r.wait_if_paused() {
                        break;
                    }
                    let Ok(mut f) = File::open(path) else {
                        continue;
                    };
                    leftover.clear();
                    loop {
                        if !prog_r.wait_if_paused() {
                            break 'check_files;
                        }
                        let n = match f.read(&mut read_buf) {
                            Ok(0) => break,
                            Ok(n) => n,
                            Err(e) => {
                                if let Ok(mut g) = read_err_r.lock() {
                                    *g = Some(format!("Ошибка чтения проверяемой базы: {e}"));
                                }
                                break 'check_files;
                            }
                        };
                        let chunk = &read_buf[..n];
                        let mut batch = Vec::with_capacity(leftover.len() + n);
                        batch.extend_from_slice(&leftover);
                        leftover.clear();
                        if let Some(last_nl) = chunk.iter().rposition(|&b| b == b'\n') {
                            batch.extend_from_slice(&chunk[..=last_nl]);
                            if last_nl + 1 < n {
                                leftover.extend_from_slice(&chunk[last_nl + 1..]);
                            }
                        } else {
                            leftover.extend_from_slice(&batch);
                            leftover.extend_from_slice(chunk);
                            continue;
                        }
                        if !batch.is_empty() && chunk_tx.send(batch).is_err() {
                            break 'check_files;
                        }
                    }
                    if !leftover.is_empty() && !prog_r.cancelled.load(Ordering::Relaxed) {
                        let tail = std::mem::take(&mut leftover);
                        if chunk_tx.send(tail).is_err() {
                            break 'check_files;
                        }
                    }
                }
                drop(chunk_tx);
            });

            for _ in 0..workers {
                let rx = Arc::clone(&chunk_rx);
                let tx = parsed_tx.clone();
                let rules = config.filter_rules.clone();
                let rm_sp = config.remove_space_logins;
                let norm_ph = config.normalize_phones;
                let prog_w = Arc::clone(progress);
                s.spawn(move || {
                    lower_current_thread_priority();
                    let mut clean_buf = Vec::with_capacity(1024);
                    let mut norm_buf = Vec::with_capacity(1024);
                    loop {
                        if !prog_w.wait_if_paused() {
                            break;
                        }
                        let batch = {
                            let Ok(g) = rx.lock() else { break };
                            match g.recv() {
                                Ok(b) => b,
                                Err(_) => break,
                            }
                        };
                        let raw_bytes = batch.len() as u64;
                        let mut data = Vec::with_capacity(batch.len());
                        let mut entries = Vec::with_capacity(batch.len() / 48 + 64);
                        for raw in batch.split(|&b| b == b'\n') {
                            if raw.is_empty() {
                                continue;
                            }
                            if let Some(slice) = sanitize_and_filter_stream_line(
                                raw,
                                &rules,
                                rm_sp,
                                norm_ph,
                                &mut clean_buf,
                                &mut norm_buf,
                            ) {
                                let off = data.len() as u32;
                                data.extend_from_slice(slice);
                                data.push(b'\n');
                                entries.push((off, (slice.len() + 1) as u32, fast_hash64(slice)));
                            }
                        }
                        if tx
                            .send(ParsedCheckBatch {
                                data,
                                entries,
                                raw_bytes,
                            })
                            .is_err()
                        {
                            break;
                        }
                    }
                });
            }
            drop(parsed_tx);

            let mut last_notify = Instant::now();
            let mut local_bytes = 0u64;
            let mut local_checked = 0u64;
            let mut local_priv = 0u64;
            let mut local_pub = 0u64;

            for pb in parsed_rx {
                if writer_broken {
                    break;
                }
                local_bytes += pb.raw_bytes;
                local_checked += pb.entries.len() as u64;
                for (off, len, h) in pb.entries {
                    let is_private = if config.dedup_private {
                        index.insert(h)
                    } else {
                        !index.contains(h)
                    };
                    let s = off as usize;
                    let e = s + len as usize;
                    if is_private {
                        local_priv += 1;
                        priv_buf.extend_from_slice(&pb.data[s..e]);
                        if priv_buf.len() >= 2 * 1024 * 1024 {
                            let chunk = std::mem::replace(
                                &mut priv_buf,
                                Vec::with_capacity(2 * 1024 * 1024),
                            );
                            if write_tx.send(ApWriteMsg::Private(chunk)).is_err() {
                                writer_broken = true;
                                break;
                            }
                        }
                    } else {
                        local_pub += 1;
                        if save_public {
                            pub_buf.extend_from_slice(&pb.data[s..e]);
                            if pub_buf.len() >= 1024 * 1024 {
                                let chunk = std::mem::replace(
                                    &mut pub_buf,
                                    Vec::with_capacity(1024 * 1024),
                                );
                                if write_tx.send(ApWriteMsg::Public(chunk)).is_err() {
                                    writer_broken = true;
                                    break;
                                }
                            }
                        }
                    }
                }
                if last_notify.elapsed().as_millis() >= 60 {
                    last_notify = Instant::now();
                    progress
                        .processed_bytes
                        .fetch_add(local_bytes, Ordering::Relaxed);
                    progress
                        .checked_lines
                        .fetch_add(local_checked, Ordering::Relaxed);
                    progress
                        .private_lines
                        .fetch_add(local_priv, Ordering::Relaxed);
                    progress
                        .public_lines
                        .fetch_add(local_pub, Ordering::Relaxed);
                    local_bytes = 0;
                    local_checked = 0;
                    local_priv = 0;
                    local_pub = 0;
                    on_update();
                }
            }
            progress
                .processed_bytes
                .fetch_add(local_bytes, Ordering::Relaxed);
            progress
                .checked_lines
                .fetch_add(local_checked, Ordering::Relaxed);
            progress
                .private_lines
                .fetch_add(local_priv, Ordering::Relaxed);
            progress
                .public_lines
                .fetch_add(local_pub, Ordering::Relaxed);
            on_update();
        });
    }

    if !writer_broken && !priv_buf.is_empty() {
        let _ = write_tx.send(ApWriteMsg::Private(priv_buf));
    }
    if !writer_broken && !pub_buf.is_empty() {
        let _ = write_tx.send(ApWriteMsg::Public(pub_buf));
    }
    drop(write_tx);
    let _ = writer_handle.join();
    std::thread::spawn(move || drop(index));

    if let Ok(mut g) = read_err2.lock() {
        if let Some(err) = g.take() {
            return Err(err);
        }
    }
    if let Ok(mut g) = write_err.lock() {
        if let Some(err) = g.take() {
            return Err(err);
        }
    }

    if config.sort_by_length && !progress.cancelled.load(Ordering::Relaxed) {
        let mut targets = Vec::new();
        if priv_path.exists() {
            targets.push(priv_path.clone());
        }
        if config.save_public && pub_path.exists() {
            targets.push(pub_path.clone());
        }
        if !targets.is_empty() {
            let _ = crate::joiner::sort_files_by_length_parallel(&targets, &|| {
                progress.wait_if_paused()
            });
        }
    }

    if progress.private_lines.load(Ordering::Relaxed) == 0
        && (!config.save_public || progress.public_lines.load(Ordering::Relaxed) == 0)
    {
        let _ = fs::remove_dir(&out_dir);
        if let Ok(mut g) = progress.resolved_output_dir.lock() {
            *g = None;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn antipublic_separates_private_and_public() {
        let tmp = std::env::temp_dir().join(format!("ulp_ap_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let old_base = tmp.join("old.txt");
        let new_base = tmp.join("new.txt");
        fs::write(&old_base, "a@x.com:1\nb@x.com:2\n").unwrap();
        fs::write(&new_base, "b@x.com:2\nc@x.com:3\nc@x.com:3\nd@x.com:4\n").unwrap();

        let progress = AntiPublicProgress::new();
        let cfg = AntiPublicConfig {
            check_paths: vec![new_base.clone()],
            base_paths: vec![old_base.clone()],
            output_dir: Some(tmp.clone()),
            dedup_private: true,
            save_public: true,
            append_to_base: true,
            sort_by_length: false,
            remove_space_logins: false,
            normalize_phones: false,
            filter_rules: FilterRules::default(),
        };
        run_antipublic_job(&cfg, &progress, &|| {}).unwrap();

        assert_eq!(progress.indexed_lines.load(Ordering::Relaxed), 2);
        assert_eq!(progress.private_lines.load(Ordering::Relaxed), 2);
        assert_eq!(progress.public_lines.load(Ordering::Relaxed), 2);

        let out_dir = progress.resolved_output_dir.lock().unwrap().clone().unwrap();
        assert_eq!(
            fs::read_to_string(out_dir.join("private.txt")).unwrap(),
            "c@x.com:3\nd@x.com:4\n"
        );
        assert_eq!(
            fs::read_to_string(out_dir.join("public.txt")).unwrap(),
            "b@x.com:2\nc@x.com:3\n"
        );
        // Главная база должна пополниться найденным приватом
        assert_eq!(
            fs::read_to_string(&old_base).unwrap(),
            "a@x.com:1\nb@x.com:2\nc@x.com:3\nd@x.com:4\n"
        );

        let _ = fs::remove_dir_all(&tmp);
    }
}
