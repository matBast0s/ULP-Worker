//! Локальный AntiPublic: сверяет новую базу против старых баз (файлов или папок),
//! показывает долю уникальных (приват) vs совпадений (паблик) в реальном времени
//! и сохраняет `private.txt` (и опционально `public.txt`).

use crate::splitter::{exe_dir, local_timestamp_str};
use std::collections::HashSet;
use std::fs::{self, File};
use std::hash::{BuildHasher, Hasher};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Condvar, Mutex};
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
    /// Глобально удалять пробелы и табы из строк.
    pub strip_spaces: bool,
    pub sort_by_length: bool,
    pub remove_space_logins: bool,
    pub normalize_phones: bool,
    pub exclude_http: bool,
    pub exclude_android: bool,
    pub excluded_line_patterns: Vec<String>,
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
    #[inline]
    fn contains(&self, hash: u64) -> bool {
        let idx = (hash >> 56) as usize;
        self.shards[idx].contains(&hash)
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

    // Фаза 1: Индексация базы AntiPublic
    progress.phase.store(1, Ordering::Relaxed);
    let mut index = ShardedHashSet::new();
    let mut raw_line = Vec::with_capacity(1024);
    let mut last_notify = Instant::now();

    'base_files: for path in &base_files {
        if !progress.wait_if_paused() {
            break;
        }
        let Ok(f) = File::open(path) else {
            continue;
        };
        let mut reader = BufReader::with_capacity(2 * 1024 * 1024, f);
        let mut first_line = true;
        let mut local_lines = 0u64;
        let mut local_bytes = 0u64;

        loop {
            if (local_lines & 4095) == 0 && !progress.wait_if_paused() {
                break 'base_files;
            }
            raw_line.clear();
            let n = match reader.read_until(b'\n', &mut raw_line) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) => return Err(format!("Ошибка чтения базы AntiPublic: {e}")),
            };
            local_bytes += n as u64;

            let mut slice = &raw_line[..];
            if first_line {
                first_line = false;
                if slice.starts_with(&[0xEF, 0xBB, 0xBF]) {
                    slice = &slice[3..];
                }
            }
            while let Some(&last) = slice.last() {
                if last == b'\n' || last == b'\r' {
                    slice = &slice[..slice.len() - 1];
                } else {
                    break;
                }
            }
            slice = crate::formats::strip_country_prefix_bytes(slice);
            if slice.is_empty()
                || crate::formats::is_raw_ad_or_garbage(slice)
                || (config.exclude_http && crate::formats::is_http_line_bytes(slice))
                || (config.exclude_android && crate::formats::is_android_line_bytes(slice))
                || (!config.excluded_line_patterns.is_empty()
                    && crate::formats::matches_custom_line_patterns(
                        slice,
                        &config.excluded_line_patterns,
                    ))
            {
                continue;
            }
            let mut norm_buf: Vec<u8> = Vec::new();
            let Some(mut slice) = crate::formats::apply_global_line_opts(
                slice,
                config.remove_space_logins,
                config.normalize_phones,
                &mut norm_buf,
            ) else {
                continue;
            };
            let stripped_owned;
            if config.strip_spaces && (slice.contains(&b' ') || slice.contains(&b'\t')) {
                stripped_owned = slice
                    .iter()
                    .copied()
                    .filter(|&b| b != b' ' && b != b'\t')
                    .collect::<Vec<u8>>();
                slice = &stripped_owned;
            }
            if slice.is_empty() {
                continue;
            }
            local_lines += 1;
            index.insert(fast_hash64(slice));

            if last_notify.elapsed().as_millis() >= 60 {
                last_notify = Instant::now();
                progress.processed_bytes.fetch_add(local_bytes, Ordering::Relaxed);
                progress.indexed_lines.fetch_add(local_lines, Ordering::Relaxed);
                local_bytes = 0;
                local_lines = 0;
                on_update();
            }
        }
        progress.processed_bytes.fetch_add(local_bytes, Ordering::Relaxed);
        progress.indexed_lines.fetch_add(local_lines, Ordering::Relaxed);
        on_update();
    }

    if progress.cancelled.load(Ordering::Relaxed) {
        std::thread::spawn(move || drop(index));
        return Ok(());
    }

    // Фаза 2: Проверка новой базы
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
    let mut priv_writer: Option<BufWriter<File>> = None;
    let mut pub_writer: Option<BufWriter<File>> = None;
    let mut base_appender: Option<BufWriter<File>> = None;
    let mut base_needs_leading_nl = false;
    let append_target = base_files.first().cloned();
    if config.append_to_base {
        if let Some(ref primary) = append_target {
            if let Ok(mut check_f) = File::open(primary) {
                use std::io::{Read, Seek, SeekFrom};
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

    'check_files: for path in &check_files {
        if !progress.wait_if_paused() {
            break;
        }
        let Ok(f) = File::open(path) else {
            continue;
        };
        let mut reader = BufReader::with_capacity(2 * 1024 * 1024, f);
        let mut first_line = true;
        let mut local_checked = 0u64;
        let mut local_priv = 0u64;
        let mut local_pub = 0u64;
        let mut local_bytes = 0u64;

        loop {
            if (local_checked & 4095) == 0 && !progress.wait_if_paused() {
                break 'check_files;
            }
            raw_line.clear();
            let n = match reader.read_until(b'\n', &mut raw_line) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) => return Err(format!("Ошибка чтения проверяемой базы: {e}")),
            };
            local_bytes += n as u64;

            let mut slice = &raw_line[..];
            if first_line {
                first_line = false;
                if slice.starts_with(&[0xEF, 0xBB, 0xBF]) {
                    slice = &slice[3..];
                }
            }
            while let Some(&last) = slice.last() {
                if last == b'\n' || last == b'\r' {
                    slice = &slice[..slice.len() - 1];
                } else {
                    break;
                }
            }
            slice = crate::formats::strip_country_prefix_bytes(slice);
            if slice.is_empty()
                || crate::formats::is_raw_ad_or_garbage(slice)
                || (config.exclude_http && crate::formats::is_http_line_bytes(slice))
                || (config.exclude_android && crate::formats::is_android_line_bytes(slice))
                || (!config.excluded_line_patterns.is_empty()
                    && crate::formats::matches_custom_line_patterns(
                        slice,
                        &config.excluded_line_patterns,
                    ))
            {
                continue;
            }
            let mut norm_buf: Vec<u8> = Vec::new();
            let Some(mut slice) = crate::formats::apply_global_line_opts(
                slice,
                config.remove_space_logins,
                config.normalize_phones,
                &mut norm_buf,
            ) else {
                continue;
            };
            let stripped_owned;
            if config.strip_spaces && (slice.contains(&b' ') || slice.contains(&b'\t')) {
                stripped_owned = slice
                    .iter()
                    .copied()
                    .filter(|&b| b != b' ' && b != b'\t')
                    .collect::<Vec<u8>>();
                slice = &stripped_owned;
            }
            if slice.is_empty() {
                continue;
            }
            local_checked += 1;

            let h = fast_hash64(slice);
            let is_private = if config.dedup_private {
                index.insert(h)
            } else {
                !index.contains(h)
            };

            if is_private {
                local_priv += 1;
                if priv_writer.is_none() {
                    let f = File::create(&priv_path)
                        .map_err(|e| format!("Не удалось создать private.txt: {e}"))?;
                    priv_writer = Some(BufWriter::with_capacity(2 * 1024 * 1024, f));
                    if let Ok(mut g) = progress.private_file.lock() {
                        *g = Some(priv_path.clone());
                    }
                }
                if let Some(ref mut w) = priv_writer {
                    w.write_all(slice)
                        .map_err(|e| format!("Ошибка записи private.txt: {e}"))?;
                    w.write_all(b"\n")
                        .map_err(|e| format!("Ошибка записи private.txt: {e}"))?;
                }
                if config.append_to_base {
                    if base_appender.is_none() {
                        if let Some(ref primary) = append_target {
                            let af = fs::OpenOptions::new()
                                .append(true)
                                .open(primary)
                                .map_err(|e| {
                                    format!(
                                        "Не удалось дописать в главную базу {}: {e}",
                                        primary.display()
                                    )
                                })?;
                            let mut bw = BufWriter::with_capacity(1024 * 1024, af);
                            if base_needs_leading_nl {
                                bw.write_all(b"\n")
                                    .map_err(|e| format!("Ошибка дописывания в базу: {e}"))?;
                                base_needs_leading_nl = false;
                            }
                            base_appender = Some(bw);
                        }
                    }
                    if let Some(ref mut bw) = base_appender {
                        bw.write_all(slice)
                            .map_err(|e| format!("Ошибка дописывания в базу: {e}"))?;
                        bw.write_all(b"\n")
                            .map_err(|e| format!("Ошибка дописывания в базу: {e}"))?;
                    }
                }
            } else {
                local_pub += 1;
                if config.save_public {
                    if pub_writer.is_none() {
                        let f = File::create(&pub_path)
                            .map_err(|e| format!("Не удалось создать public.txt: {e}"))?;
                        pub_writer = Some(BufWriter::with_capacity(1024 * 1024, f));
                    }
                    if let Some(ref mut w) = pub_writer {
                        w.write_all(slice)
                            .map_err(|e| format!("Ошибка записи public.txt: {e}"))?;
                        w.write_all(b"\n")
                            .map_err(|e| format!("Ошибка записи public.txt: {e}"))?;
                    }
                }
            }

            if last_notify.elapsed().as_millis() >= 60 {
                last_notify = Instant::now();
                progress.processed_bytes.fetch_add(local_bytes, Ordering::Relaxed);
                progress.checked_lines.fetch_add(local_checked, Ordering::Relaxed);
                progress.private_lines.fetch_add(local_priv, Ordering::Relaxed);
                progress.public_lines.fetch_add(local_pub, Ordering::Relaxed);
                local_bytes = 0;
                local_checked = 0;
                local_priv = 0;
                local_pub = 0;
                on_update();
            }
        }
        progress.processed_bytes.fetch_add(local_bytes, Ordering::Relaxed);
        progress.checked_lines.fetch_add(local_checked, Ordering::Relaxed);
        progress.private_lines.fetch_add(local_priv, Ordering::Relaxed);
        progress.public_lines.fetch_add(local_pub, Ordering::Relaxed);
        on_update();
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
    std::thread::spawn(move || drop(index));

    if config.sort_by_length && !progress.cancelled.load(Ordering::Relaxed) {
        if priv_path.exists() {
            let _ = crate::joiner::sort_file_by_length(&priv_path);
        }
        if config.save_public && pub_path.exists() {
            let _ = crate::joiner::sort_file_by_length(&pub_path);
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
            strip_spaces: false,
            sort_by_length: false,
            remove_space_logins: false,
            normalize_phones: false,
            exclude_http: false,
            exclude_android: false,
            excluded_line_patterns: Vec::new(),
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
