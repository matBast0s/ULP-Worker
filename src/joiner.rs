//! Быстрый потоковый склейщик текстовых баз (модуль «Склейщик»).
//! Склеивает выбранные `.txt` файлы (или целые папки) в один `joined.txt`,
//! опционально удаляя дубликаты за O(1) через шардированный 64-битный HashSet
//! без фризов UI и с поддержкой Паузы / Остановки.

use crate::splitter::{count_newlines_fast, exe_dir, local_timestamp_str};
use std::collections::HashSet;
use std::fs::{self, File};
use std::hash::{BuildHasher, Hasher};
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::time::Instant;

#[derive(Clone)]
pub struct JoinConfig {
    pub input_paths: Vec<PathBuf>,
    pub output_dir: Option<PathBuf>,
    pub remove_duplicates: bool,
    pub shuffle: bool,
    pub strip_spaces: bool,
    pub sort_by_length: bool,
    pub remove_space_logins: bool,
    pub normalize_phones: bool,
    pub exclude_http: bool,
    pub exclude_android: bool,
    pub excluded_line_patterns: Vec<String>,
    /// Для «Удаления дублей»: заменять исходные файлы на месте (через безопасный `.ulp_tmp`).
    pub overwrite_in_place: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ChunkMode {
    ByLines,
    BySizeMb,
}

#[derive(Clone)]
pub struct ChunkConfig {
    pub input_paths: Vec<PathBuf>,
    pub output_dir: Option<PathBuf>,
    pub mode: ChunkMode,
    /// Для `ByLines` — количество строк в одном файле; для `BySizeMb` — размер в МБ.
    pub limit: u64,
    pub remove_duplicates: bool,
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

pub struct JoinProgress {
    pub total_bytes: AtomicU64,
    pub processed_bytes: AtomicU64,
    pub total_lines: AtomicU64,
    pub written_lines: AtomicU64,
    pub duplicates: AtomicU64,
    pub files_total: AtomicU64,
    pub files_done: AtomicU64,
    /// 0 = основная работа, 1 = сортировка по длине, 2 = перемешивание
    pub phase: AtomicU8,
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
    pub parts_cache: Mutex<Vec<(String, PathBuf, u64)>>,
}

impl JoinProgress {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            total_bytes: AtomicU64::new(0),
            processed_bytes: AtomicU64::new(0),
            total_lines: AtomicU64::new(0),
            written_lines: AtomicU64::new(0),
            duplicates: AtomicU64::new(0),
            files_total: AtomicU64::new(0),
            files_done: AtomicU64::new(0),
            phase: AtomicU8::new(0),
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
            parts_cache: Mutex::new(Vec::new()),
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

/// Собирает все `.txt` файлы из папки (рекурсивно, отсортировано по имени).
#[allow(dead_code)]
pub fn collect_txt_files_from_dir(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let Ok(rd) = fs::read_dir(&cur) else {
            continue;
        };
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.is_file()
                && p.extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case("txt"))
            {
                out.push(p);
            }
        }
    }
    out.sort();
    out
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

pub fn start_join_job<F: Fn() + Send + Sync + 'static>(
    config: JoinConfig,
    progress: Arc<JoinProgress>,
    on_update: F,
) {
    std::thread::spawn(move || {
        let res = run_join_job(&config, &progress, &on_update);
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

fn next_rand_u64(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    *state = x;
    x.wrapping_mul(0x2545_F491_4F6C_DD1D)
}

fn shuffle_seed() -> u64 {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9E37_79B9_7F4A_7C15);
    let pid = std::process::id() as u64;
    (nanos ^ (pid.wrapping_mul(0xBF58_476D_1CE4_E5B9))).max(1)
}

fn shuffle_lines_in_memory(lines: &mut [&[u8]], rng: &mut u64) {
    let n = lines.len();
    for i in (1..n).rev() {
        let j = (next_rand_u64(rng) as usize) % (i + 1);
        lines.swap(i, j);
    }
}

/// Перемешивает строки в файле: до 512 МБ — мгновенно в ОЗУ, крупнее — через 64 временных бакета в `exe_dir()/temp/`.
fn shuffle_file_lines(path: &Path) -> Result<(), String> {
    let Ok(meta) = fs::metadata(path) else {
        return Ok(());
    };
    let len = meta.len();
    if len == 0 {
        return Ok(());
    }
    let mut rng = shuffle_seed();
    if len <= 512 * 1024 * 1024 {
        let raw = fs::read(path).map_err(|e| format!("Ошибка чтения для перемешивания: {e}"))?;
        let mut lines: Vec<&[u8]> = raw
            .split(|&b| b == b'\n')
            .filter(|l| !l.is_empty())
            .collect();
        shuffle_lines_in_memory(&mut lines, &mut rng);
        let f = File::create(path).map_err(|e| format!("Ошибка записи: {e}"))?;
        let mut w = BufWriter::with_capacity(2 * 1024 * 1024, f);
        for l in lines {
            w.write_all(l).map_err(|e| format!("Ошибка записи: {e}"))?;
            w.write_all(b"\n").map_err(|e| format!("Ошибка записи: {e}"))?;
        }
        return w.flush().map_err(|e| format!("Ошибка flush: {e}"));
    }

    // Внешнее перемешивание через 64 бакета рядом с exe (`temp/`)
    const BUCKETS: usize = 64;
    let tmp_dir = exe_dir()
        .join("temp")
        .join(format!("shuffle_{}_{}", std::process::id(), rng & 0xFFFF));
    fs::create_dir_all(&tmp_dir).map_err(|e| format!("Ошибка создания temp: {e}"))?;

    let mut b_writers: Vec<BufWriter<File>> = Vec::with_capacity(BUCKETS);
    for i in 0..BUCKETS {
        let bf = File::create(tmp_dir.join(format!("b_{i:02}.tmp")))
            .map_err(|e| format!("Ошибка создания бакета: {e}"))?;
        b_writers.push(BufWriter::with_capacity(128 * 1024, bf));
    }

    {
        let src = File::open(path).map_err(|e| format!("Ошибка чтения: {e}"))?;
        let mut reader = BufReader::with_capacity(2 * 1024 * 1024, src);
        let mut line = Vec::with_capacity(1024);
        loop {
            line.clear();
            match reader.read_until(b'\n', &mut line) {
                Ok(0) => break,
                Ok(_) => {
                    let b = (next_rand_u64(&mut rng) as usize) % BUCKETS;
                    b_writers[b]
                        .write_all(&line)
                        .map_err(|e| format!("Ошибка записи бакета: {e}"))?;
                    if !line.ends_with(b"\n") {
                        b_writers[b]
                            .write_all(b"\n")
                            .map_err(|e| format!("Ошибка записи бакета: {e}"))?;
                    }
                }
                Err(e) => return Err(format!("Ошибка чтения: {e}")),
            }
        }
    }
    for mut bw in b_writers {
        let _ = bw.flush();
    }

    let out_f = File::create(path).map_err(|e| format!("Ошибка записи: {e}"))?;
    let mut out_w = BufWriter::with_capacity(2 * 1024 * 1024, out_f);
    for i in 0..BUCKETS {
        let bp = tmp_dir.join(format!("b_{i:02}.tmp"));
        if let Ok(raw) = fs::read(&bp) {
            let mut lines: Vec<&[u8]> = raw
                .split(|&b| b == b'\n')
                .filter(|l| !l.is_empty())
                .collect();
            shuffle_lines_in_memory(&mut lines, &mut rng);
            for l in lines {
                out_w.write_all(l).map_err(|e| format!("Ошибка записи: {e}"))?;
                out_w
                    .write_all(b"\n")
                    .map_err(|e| format!("Ошибка записи: {e}"))?;
            }
        }
        let _ = fs::remove_file(&bp);
    }
    let _ = fs::remove_dir_all(&tmp_dir);
    out_w.flush().map_err(|e| format!("Ошибка flush: {e}"))
}

/// O(N) counting sort строк по длине (0 сравнений для длин 0..=512, всего 8 байт на строку).
/// При записи использует один вызов `write_all(&raw[s..=e])`, если после строки уже идёт `\n`.
fn write_sorted_by_length_counting(raw: &[u8], out_w: &mut BufWriter<File>) -> Result<(), String> {
    const MAX_DIRECT: usize = 512;
    let mut counts = [0u32; MAX_DIRECT + 1];
    let mut total_short = 0usize;
    let mut long_lines: Vec<(u32, u32)> = Vec::new();

    let n = raw.len();
    let mut pos = 0usize;
    while pos < n {
        let start = pos;
        let end = match raw[pos..].iter().position(|&b| b == b'\n') {
            Some(rel) => {
                pos += rel + 1;
                start + rel
            }
            None => {
                pos = n;
                n
            }
        };
        let mut line_end = end;
        if line_end > start && raw[line_end - 1] == b'\r' {
            line_end -= 1;
        }
        let len = line_end - start;
        if len == 0 {
            continue;
        }
        if len <= MAX_DIRECT {
            counts[len] += 1;
            total_short += 1;
        } else {
            long_lines.push((start as u32, len as u32));
        }
    }

    let mut offsets = [0usize; MAX_DIRECT + 1];
    let mut acc = 0usize;
    for l in 0..=MAX_DIRECT {
        offsets[l] = acc;
        acc += counts[l] as usize;
    }

    let mut sorted_short: Vec<(u32, u16)> = vec![(0, 0); total_short];
    pos = 0;
    while pos < n {
        let start = pos;
        let end = match raw[pos..].iter().position(|&b| b == b'\n') {
            Some(rel) => {
                pos += rel + 1;
                start + rel
            }
            None => {
                pos = n;
                n
            }
        };
        let mut line_end = end;
        if line_end > start && raw[line_end - 1] == b'\r' {
            line_end -= 1;
        }
        let len = line_end - start;
        if len == 0 || len > MAX_DIRECT {
            continue;
        }
        let dst = offsets[len];
        offsets[len] = dst + 1;
        sorted_short[dst] = (start as u32, len as u16);
    }

    for &(off, len) in &sorted_short {
        let s = off as usize;
        let e = s + len as usize;
        if e < n && raw[e] == b'\n' {
            out_w
                .write_all(&raw[s..=e])
                .map_err(|err| format!("Ошибка записи: {err}"))?;
        } else {
            out_w
                .write_all(&raw[s..e])
                .map_err(|err| format!("Ошибка записи: {err}"))?;
            out_w
                .write_all(b"\n")
                .map_err(|err| format!("Ошибка записи: {err}"))?;
        }
    }

    if !long_lines.is_empty() {
        long_lines.sort_unstable_by_key(|&(_, len)| len);
        for &(off, len) in &long_lines {
            let s = off as usize;
            let e = s + len as usize;
            if e < n && raw[e] == b'\n' {
                out_w
                    .write_all(&raw[s..=e])
                    .map_err(|err| format!("Ошибка записи: {err}"))?;
            } else {
                out_w
                    .write_all(&raw[s..e])
                    .map_err(|err| format!("Ошибка записи: {err}"))?;
                out_w
                    .write_all(b"\n")
                    .map_err(|err| format!("Ошибка записи: {err}"))?;
            }
        }
    }
    Ok(())
}

/// Сортирует текстовый файл по длине строк (от коротких к длинным) для файлов ЛЮБОГО размера.
pub fn sort_file_by_length(path: &Path) -> Result<(), String> {
    sort_file_by_length_ctrl(path, &|| true)
}

/// Сортирует текстовый файл по длине строк с поддержкой паузы/отмены (`wait_continue` -> `false` при отмене):
/// - `<= 512 МБ`: сверхбыстрый O(N) counting sort в памяти (0 сравнений);
/// - `> 512 МБ`: потоковая разбивка 4-МБ блоками в 64 корзины с 1-МБ буферами + O(N) counting sort каждой корзины.
pub fn sort_file_by_length_ctrl<F: Fn() -> bool>(
    path: &Path,
    wait_continue: &F,
) -> Result<(), String> {
    let Ok(meta) = fs::metadata(path) else {
        return Ok(());
    };
    let file_len = meta.len();
    if file_len == 0 {
        return Ok(());
    }
    if !wait_continue() {
        return Ok(());
    }
    const IN_MEM_LIMIT: u64 = 512 * 1024 * 1024;
    if file_len <= IN_MEM_LIMIT {
        let raw = fs::read(path).map_err(|e| format!("Ошибка чтения: {e}"))?;
        if !wait_continue() {
            return Ok(());
        }
        let file = File::create(path).map_err(|e| format!("Ошибка записи: {e}"))?;
        let mut w = BufWriter::with_capacity(4 * 1024 * 1024, file);
        write_sorted_by_length_counting(&raw, &mut w)?;
        return w.flush().map_err(|e| format!("Ошибка flush: {e}"));
    }

    // Внешняя сортировка по 64 корзинам длины (шаг 4 байта для 0..252, корзина 63 для 252+)
    static SORT_SEQ: AtomicU64 = AtomicU64::new(0);
    const BUCKETS: usize = 64;
    let seq = SORT_SEQ.fetch_add(1, Ordering::Relaxed);
    let temp_root = exe_dir().join("temp");
    let tmp_dir = temp_root.join(format!("sortlen_{}_{}", std::process::id(), seq));
    fs::create_dir_all(&tmp_dir)
        .map_err(|e| format!("Ошибка создания temp для сортировки: {e}"))?;

    let mut b_writers: Vec<Option<BufWriter<File>>> = (0..BUCKETS).map(|_| None).collect();
    let mut b_paths: Vec<Option<PathBuf>> = (0..BUCKETS).map(|_| None).collect();
    let mut aborted = false;

    // Фаза 1: чанковое чтение по 4 МБ (без read_until и без лишних копирований) + 1-МБ буферы корзин
    {
        let mut src =
            File::open(path).map_err(|e| format!("Ошибка чтения для сортировки: {e}"))?;
        let mut read_buf = vec![0u8; 4 * 1024 * 1024];
        let mut leftover: Vec<u8> = Vec::with_capacity(4096);
        let mut process_block = |data: &[u8]| -> Result<(), String> {
            let mut pos = 0usize;
            let n = data.len();
            while pos < n {
                let start = pos;
                let end = match data[pos..].iter().position(|&b| b == b'\n') {
                    Some(rel) => {
                        pos += rel + 1;
                        start + rel
                    }
                    None => {
                        pos = n;
                        n
                    }
                };
                let mut line_end = end;
                if line_end > start && data[line_end - 1] == b'\r' {
                    line_end -= 1;
                }
                let len = line_end - start;
                if len == 0 {
                    continue;
                }
                let b = (len / 4).min(BUCKETS - 1);
                if b_writers[b].is_none() {
                    let bp = tmp_dir.join(format!("b_{b:02}.tmp"));
                    let bf = File::create(&bp)
                        .map_err(|e| format!("Ошибка создания корзины сортировки: {e}"))?;
                    b_writers[b] = Some(BufWriter::with_capacity(1024 * 1024, bf));
                    b_paths[b] = Some(bp);
                }
                if let Some(ref mut w) = b_writers[b] {
                    if line_end < n && data[line_end] == b'\n' {
                        w.write_all(&data[start..=line_end])
                            .map_err(|e| format!("Ошибка записи корзины: {e}"))?;
                    } else {
                        w.write_all(&data[start..line_end])
                            .map_err(|e| format!("Ошибка записи корзины: {e}"))?;
                        w.write_all(b"\n")
                            .map_err(|e| format!("Ошибка записи корзины: {e}"))?;
                    }
                }
            }
            Ok(())
        };

        loop {
            if !wait_continue() {
                aborted = true;
                break;
            }
            let n = match src.read(&mut read_buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) => {
                    let _ = fs::remove_dir_all(&tmp_dir);
                    return Err(format!("Ошибка чтения для сортировки: {e}"));
                }
            };
            let chunk = &read_buf[..n];
            if leftover.is_empty() {
                if let Some(last_nl) = chunk.iter().rposition(|&b| b == b'\n') {
                    if let Err(e) = process_block(&chunk[..=last_nl]) {
                        let _ = fs::remove_dir_all(&tmp_dir);
                        return Err(e);
                    }
                    if last_nl + 1 < n {
                        leftover.extend_from_slice(&chunk[last_nl + 1..]);
                    }
                } else {
                    leftover.extend_from_slice(chunk);
                }
            } else if let Some(first_nl) = chunk.iter().position(|&b| b == b'\n') {
                leftover.extend_from_slice(&chunk[..=first_nl]);
                if let Err(e) = process_block(&leftover) {
                    let _ = fs::remove_dir_all(&tmp_dir);
                    return Err(e);
                }
                leftover.clear();
                let rest = &chunk[first_nl + 1..];
                if !rest.is_empty() {
                    if let Some(last_nl) = rest.iter().rposition(|&b| b == b'\n') {
                        if let Err(e) = process_block(&rest[..=last_nl]) {
                            let _ = fs::remove_dir_all(&tmp_dir);
                            return Err(e);
                        }
                        if last_nl + 1 < rest.len() {
                            leftover.extend_from_slice(&rest[last_nl + 1..]);
                        }
                    } else {
                        leftover.extend_from_slice(rest);
                    }
                }
            } else {
                leftover.extend_from_slice(chunk);
            }
        }
        if !aborted && !leftover.is_empty() {
            if let Err(e) = process_block(&leftover) {
                let _ = fs::remove_dir_all(&tmp_dir);
                return Err(e);
            }
        }
    }
    for w_opt in &mut b_writers {
        if let Some(mut w) = w_opt.take() {
            let _ = w.flush();
        }
    }

    if aborted {
        let _ = fs::remove_dir_all(&tmp_dir);
        let _ = fs::remove_dir(&temp_root);
        return Ok(());
    }

    // Фаза 2: O(N) counting sort каждой корзины и потоковая запись в итоговый файл с 8-МБ буфером
    let out_f =
        File::create(path).map_err(|e| format!("Ошибка перезаписи при сортировке: {e}"))?;
    let mut out_w = BufWriter::with_capacity(8 * 1024 * 1024, out_f);
    let mut copy_buf = vec![0u8; 4 * 1024 * 1024];

    for bp_opt in &b_paths {
        let Some(bp) = bp_opt else {
            continue;
        };
        if !wait_continue() {
            break;
        }
        let b_size = fs::metadata(bp).map(|m| m.len()).unwrap_or(0);
        if b_size > 0 && b_size <= IN_MEM_LIMIT {
            if let Ok(raw) = fs::read(bp) {
                write_sorted_by_length_counting(&raw, &mut out_w)?;
            }
        } else if b_size > 0 {
            // Очень крупная корзина (>512 МБ, все строки в узком диапазоне 4 байт) — потоковое копирование
            if let Ok(mut bf) = File::open(bp) {
                loop {
                    match bf.read(&mut copy_buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            out_w
                                .write_all(&copy_buf[..n])
                                .map_err(|e| format!("Ошибка записи сортировки: {e}"))?;
                        }
                        Err(_) => break,
                    }
                }
            }
        }
        let _ = fs::remove_file(bp);
    }

    let _ = fs::remove_dir_all(&tmp_dir);
    let _ = fs::remove_dir(&temp_root);
    out_w.flush().map_err(|e| format!("Ошибка flush сортировки: {e}"))
}

pub(crate) fn run_join_job<F: Fn() + Send + Sync>(
    config: &JoinConfig,
    progress: &Arc<JoinProgress>,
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
    progress
        .files_total
        .store(config.input_paths.len() as u64, Ordering::Relaxed);
    on_update();

    let base_dir = config.output_dir.clone().unwrap_or_else(exe_dir);
    let out_dir = base_dir.join(format!("joined_{}", local_timestamp_str()));
    fs::create_dir_all(&out_dir)
        .map_err(|e| format!("Не удалось создать папку результатов: {e}"))?;
    let out_path = out_dir.join("joined.txt");

    if let Ok(mut g) = progress.resolved_output_dir.lock() {
        *g = Some(out_dir.clone());
    }
    if let Ok(mut g) = progress.result_file.lock() {
        *g = Some(out_path.clone());
    }

    let out_file =
        File::create(&out_path).map_err(|e| format!("Не удалось создать joined.txt: {e}"))?;

    // Асинхронный поток записи, чтобы хеширование и чтение не ждали диск
    let (write_tx, write_rx) = mpsc::sync_channel::<Vec<u8>>(16);
    let write_err: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let write_err_clone = Arc::clone(&write_err);
    let writer_handle = std::thread::spawn(move || {
        lower_current_thread_priority();
        let mut w = BufWriter::with_capacity(2 * 1024 * 1024, out_file);
        for buf in write_rx {
            if let Err(e) = w.write_all(&buf) {
                if let Ok(mut g) = write_err_clone.lock() {
                    *g = Some(format!("Ошибка записи: {e}"));
                }
                return;
            }
        }
        let _ = w.flush();
    });

    let mut seen: Option<ShardedHashSet> = if config.remove_duplicates {
        Some(ShardedHashSet::new())
    } else {
        None
    };

    let mut out_buf: Vec<u8> = Vec::with_capacity(2 * 1024 * 1024);
    let mut raw_line: Vec<u8> = Vec::with_capacity(1024);
    let mut last_notify = Instant::now();
    let mut written_any = false;

    'files: for path in &config.input_paths {
        if !progress.wait_if_paused() {
            break;
        }
        let f = match File::open(path) {
            Ok(f) => f,
            Err(_) => {
                progress.files_done.fetch_add(1, Ordering::Relaxed);
                continue;
            }
        };
        let mut reader = BufReader::with_capacity(2 * 1024 * 1024, f);
        let mut first_line = true;
        let mut local_lines = 0u64;
        let mut local_written = 0u64;
        let mut local_dups = 0u64;
        let mut local_bytes = 0u64;

        loop {
            if (local_lines & 4095) == 0 && !progress.wait_if_paused() {
                break 'files;
            }
            raw_line.clear();
            let n = match reader.read_until(b'\n', &mut raw_line) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) => {
                    drop(write_tx);
                    let _ = writer_handle.join();
                    return Err(format!("Ошибка чтения: {e}"));
                }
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

            let keep = if let Some(ref mut set) = seen {
                let h = fast_hash64(slice);
                if set.insert(h) {
                    true
                } else {
                    local_dups += 1;
                    false
                }
            } else {
                true
            };

            if keep {
                out_buf.extend_from_slice(slice);
                out_buf.push(b'\n');
                local_written += 1;
                written_any = true;
                if out_buf.len() >= 1024 * 1024 {
                    let chunk = std::mem::replace(&mut out_buf, Vec::with_capacity(2 * 1024 * 1024));
                    if write_tx.send(chunk).is_err() {
                        break 'files;
                    }
                }
            }

            if last_notify.elapsed().as_millis() >= 60 {
                last_notify = Instant::now();
                progress.processed_bytes.fetch_add(local_bytes, Ordering::Relaxed);
                progress.total_lines.fetch_add(local_lines, Ordering::Relaxed);
                progress.written_lines.fetch_add(local_written, Ordering::Relaxed);
                progress.duplicates.fetch_add(local_dups, Ordering::Relaxed);
                local_bytes = 0;
                local_lines = 0;
                local_written = 0;
                local_dups = 0;
                on_update();
            }
        }

        progress.processed_bytes.fetch_add(local_bytes, Ordering::Relaxed);
        progress.total_lines.fetch_add(local_lines, Ordering::Relaxed);
        progress.written_lines.fetch_add(local_written, Ordering::Relaxed);
        progress.duplicates.fetch_add(local_dups, Ordering::Relaxed);
        progress.files_done.fetch_add(1, Ordering::Relaxed);
        on_update();
    }

    if !out_buf.is_empty() && !progress.cancelled.load(Ordering::Relaxed) {
        let _ = write_tx.send(out_buf);
    }
    drop(write_tx);
    let _ = writer_handle.join();

    if let Some(s) = seen.take() {
        std::thread::spawn(move || drop(s));
    }

    if let Ok(mut g) = write_err.lock() {
        if let Some(err) = g.take() {
            return Err(err);
        }
    }

    if !written_any {
        let _ = fs::remove_file(&out_path);
        let _ = fs::remove_dir(&out_dir);
        if let Ok(mut g) = progress.resolved_output_dir.lock() {
            *g = None;
        }
        if let Ok(mut g) = progress.result_file.lock() {
            *g = None;
        }
    } else if !progress.cancelled.load(Ordering::Relaxed) {
        if config.shuffle {
            progress.phase.store(2, Ordering::Relaxed);
            on_update();
            let _ = shuffle_file_lines(&out_path);
        } else if config.sort_by_length {
            progress.phase.store(1, Ordering::Relaxed);
            on_update();
            let _ = sort_file_by_length_ctrl(&out_path, &|| progress.wait_if_paused());
        }
    }

    Ok(())
}

/// Запускает модуль «Удаление дублей»: чистит от дублей 1 или несколько файлов
/// (удаляя повторы как внутри каждого файла, так и между файлами),
/// сохраняя каждый очищенный файл под его именем в папку `dedup_DD.MM.YYYY_HH.MM.SS`.
pub fn start_dedup_job<F: Fn() + Send + Sync + 'static>(
    config: JoinConfig,
    progress: Arc<JoinProgress>,
    on_update: F,
) {
    std::thread::spawn(move || {
        let res = run_dedup_job(&config, &progress, &on_update);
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

pub(crate) fn run_dedup_job<F: Fn() + Send + Sync>(
    config: &JoinConfig,
    progress: &Arc<JoinProgress>,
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
    progress
        .files_total
        .store(config.input_paths.len() as u64, Ordering::Relaxed);
    on_update();

    let out_dir: Option<PathBuf> = if config.overwrite_in_place {
        if let Some(parent) = config.input_paths.first().and_then(|p| p.parent()) {
            if let Ok(mut g) = progress.resolved_output_dir.lock() {
                *g = Some(parent.to_path_buf());
            }
        }
        None
    } else {
        let base_dir = config.output_dir.clone().unwrap_or_else(exe_dir);
        let dir = base_dir.join(format!("dedup_{}", local_timestamp_str()));
        fs::create_dir_all(&dir)
            .map_err(|e| format!("Не удалось создать папку результатов: {e}"))?;
        if let Ok(mut g) = progress.resolved_output_dir.lock() {
            *g = Some(dir.clone());
        }
        Some(dir)
    };

    let mut seen = ShardedHashSet::new();
    let mut used_names: HashSet<String> = HashSet::new();
    let mut written_files: Vec<PathBuf> = Vec::new();
    let mut raw_line: Vec<u8> = Vec::with_capacity(1024);
    let mut last_notify = Instant::now();

    'files: for path in &config.input_paths {
        if !progress.wait_if_paused() {
            break;
        }
        let f = match File::open(path) {
            Ok(f) => f,
            Err(_) => {
                progress.files_done.fetch_add(1, Ordering::Relaxed);
                continue;
            }
        };

        let (write_target, final_target) = if config.overwrite_in_place {
            let mut tmp_os = path.as_os_str().to_os_string();
            tmp_os.push(".ulp_tmp");
            (PathBuf::from(tmp_os), path.clone())
        } else {
            let base_name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("clean.txt");
            let stem = path
                .file_stem()
                .and_then(|n| n.to_str())
                .unwrap_or("clean");
            let ext = path
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("txt");
            let mut final_name = base_name.to_string();
            let mut n_idx = 2usize;
            while !used_names.insert(final_name.to_ascii_lowercase()) {
                final_name = format!("{stem}_{n_idx}.{ext}");
                n_idx += 1;
            }
            let p = out_dir.as_ref().unwrap().join(&final_name);
            (p.clone(), p)
        };

        let mut reader = BufReader::with_capacity(2 * 1024 * 1024, f);
        let mut writer: Option<BufWriter<File>> = if config.overwrite_in_place {
            let of = File::create(&write_target)
                .map_err(|e| format!("Не удалось создать временный файл: {e}"))?;
            Some(BufWriter::with_capacity(2 * 1024 * 1024, of))
        } else {
            None
        };
        let mut out_buf: Vec<u8> = Vec::with_capacity(1024 * 1024);
        let mut first_line = true;
        let mut local_lines = 0u64;
        let mut local_written = 0u64;
        let mut local_dups = 0u64;
        let mut local_bytes = 0u64;

        let mut aborted_mid_file = false;
        loop {
            if (local_lines & 4095) == 0 && !progress.wait_if_paused() {
                aborted_mid_file = true;
                break;
            }
            raw_line.clear();
            let n = match reader.read_until(b'\n', &mut raw_line) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) => {
                    drop(writer);
                    if config.overwrite_in_place {
                        let _ = fs::remove_file(&write_target);
                    }
                    return Err(format!("Ошибка чтения: {e}"));
                }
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

            let h = fast_hash64(slice);
            if seen.insert(h) {
                out_buf.extend_from_slice(slice);
                out_buf.push(b'\n');
                local_written += 1;
                if out_buf.len() >= 1024 * 1024 {
                    if writer.is_none() {
                        let of = File::create(&write_target)
                            .map_err(|e| format!("Не удалось создать файл: {e}"))?;
                        writer = Some(BufWriter::with_capacity(2 * 1024 * 1024, of));
                        written_files.push(final_target.clone());
                        if let Ok(mut g) = progress.result_file.lock() {
                            if g.is_none() {
                                *g = Some(final_target.clone());
                            }
                        }
                    }
                    if let Some(ref mut w) = writer {
                        w.write_all(&out_buf)
                            .map_err(|e| format!("Ошибка записи: {e}"))?;
                    }
                    out_buf.clear();
                }
            } else {
                local_dups += 1;
            }

            if last_notify.elapsed().as_millis() >= 60 {
                last_notify = Instant::now();
                progress.processed_bytes.fetch_add(local_bytes, Ordering::Relaxed);
                progress.total_lines.fetch_add(local_lines, Ordering::Relaxed);
                progress.written_lines.fetch_add(local_written, Ordering::Relaxed);
                progress.duplicates.fetch_add(local_dups, Ordering::Relaxed);
                local_bytes = 0;
                local_lines = 0;
                local_written = 0;
                local_dups = 0;
                on_update();
            }
        }

        // Закрываем reader до переименования (на Windows открытый хэндл блокирует замену)
        drop(reader);

        if aborted_mid_file {
            drop(writer);
            if config.overwrite_in_place {
                let _ = fs::remove_file(&write_target);
            }
            break 'files;
        }

        if !out_buf.is_empty() && !progress.cancelled.load(Ordering::Relaxed) {
            if writer.is_none() {
                let of = File::create(&write_target)
                    .map_err(|e| format!("Не удалось создать файл: {e}"))?;
                writer = Some(BufWriter::with_capacity(2 * 1024 * 1024, of));
                written_files.push(final_target.clone());
                if let Ok(mut g) = progress.result_file.lock() {
                    if g.is_none() {
                        *g = Some(final_target.clone());
                    }
                }
            }
            if let Some(ref mut w) = writer {
                w.write_all(&out_buf)
                    .map_err(|e| format!("Ошибка записи: {e}"))?;
            }
        }
        if let Some(mut w) = writer {
            let _ = w.flush();
        }

        if config.overwrite_in_place {
            fs::remove_file(&final_target)
                .map_err(|e| format!("Не удалось заменить исходный файл: {e}"))?;
            fs::rename(&write_target, &final_target)
                .map_err(|e| format!("Не удалось переименовать временный файл: {e}"))?;
            written_files.push(final_target.clone());
            if let Ok(mut g) = progress.result_file.lock() {
                if g.is_none() {
                    *g = Some(final_target.clone());
                }
            }
        }

        progress.processed_bytes.fetch_add(local_bytes, Ordering::Relaxed);
        progress.total_lines.fetch_add(local_lines, Ordering::Relaxed);
        progress.written_lines.fetch_add(local_written, Ordering::Relaxed);
        progress.duplicates.fetch_add(local_dups, Ordering::Relaxed);
        progress.files_done.fetch_add(1, Ordering::Relaxed);
        on_update();
    }

    std::thread::spawn(move || drop(seen));

    if written_files.is_empty() {
        if let Some(dir) = out_dir {
            let _ = fs::remove_dir(&dir);
            if let Ok(mut g) = progress.resolved_output_dir.lock() {
                *g = None;
            }
        }
    } else if config.sort_by_length && !progress.cancelled.load(Ordering::Relaxed) {
        progress.phase.store(1, Ordering::Relaxed);
        on_update();
        for p in &written_files {
            if progress.cancelled.load(Ordering::Relaxed) {
                break;
            }
            let _ = sort_file_by_length_ctrl(p, &|| progress.wait_if_paused());
        }
    }

    Ok(())
}

/// Запускает модуль «Нарезка файлов»: объединяет 1 или много файлов (строго без дублей)
/// и нарезает их на части (`part_001.txt`, `part_002.txt`, ...) по кол-ву строк или по весу (МБ).
pub fn start_chunk_job<F: Fn() + Send + Sync + 'static>(
    config: ChunkConfig,
    progress: Arc<JoinProgress>,
    on_update: F,
) {
    std::thread::spawn(move || {
        let res = run_chunk_job(&config, &progress, &on_update);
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

pub(crate) fn run_chunk_job<F: Fn() + Send + Sync>(
    config: &ChunkConfig,
    progress: &Arc<JoinProgress>,
    on_update: &F,
) -> Result<(), String> {
    lower_current_thread_priority();
    if config.input_paths.is_empty() {
        return Err("Не выбраны входные файлы".into());
    }
    let limit = config.limit.max(1);
    let max_bytes_per_part: u64 = match config.mode {
        ChunkMode::BySizeMb => limit.saturating_mul(1024 * 1024),
        ChunkMode::ByLines => u64::MAX,
    };
    let max_lines_per_part: u64 = match config.mode {
        ChunkMode::ByLines => limit,
        ChunkMode::BySizeMb => u64::MAX,
    };

    let mut total_bytes = 0u64;
    for p in &config.input_paths {
        total_bytes = total_bytes.saturating_add(fs::metadata(p).map(|m| m.len()).unwrap_or(0));
    }
    progress.total_bytes.store(total_bytes.max(1), Ordering::Relaxed);
    progress
        .files_total
        .store(config.input_paths.len() as u64, Ordering::Relaxed);
    on_update();

    let base_dir = config.output_dir.clone().unwrap_or_else(exe_dir);
    let out_dir = base_dir.join(format!("chunks_{}", local_timestamp_str()));
    fs::create_dir_all(&out_dir)
        .map_err(|e| format!("Не удалось создать папку результатов: {e}"))?;
    if let Ok(mut g) = progress.resolved_output_dir.lock() {
        *g = Some(out_dir.clone());
    }

    let mut seen: Option<ShardedHashSet> = if config.remove_duplicates {
        Some(ShardedHashSet::new())
    } else {
        None
    };

    let mut part_idx: usize = 0;
    let mut cur_writer: Option<BufWriter<File>> = None;
    let mut cur_part_lines: u64 = 0;
    let mut cur_part_bytes: u64 = 0;
    let mut created_parts: Vec<PathBuf> = Vec::new();
    let mut raw_line: Vec<u8> = Vec::with_capacity(1024);
    let mut last_notify = Instant::now();

    'files: for path in &config.input_paths {
        if !progress.wait_if_paused() {
            break;
        }
        let f = match File::open(path) {
            Ok(f) => f,
            Err(_) => continue,
        };
        let mut reader = BufReader::with_capacity(2 * 1024 * 1024, f);
        let mut first_line = true;
        let mut local_lines = 0u64;
        let mut local_written = 0u64;
        let mut local_dups = 0u64;
        let mut local_bytes = 0u64;

        loop {
            if (local_lines & 4095) == 0 && !progress.wait_if_paused() {
                break 'files;
            }
            raw_line.clear();
            let n = match reader.read_until(b'\n', &mut raw_line) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) => return Err(format!("Ошибка чтения: {e}")),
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

            let keep = if let Some(ref mut set) = seen {
                let h = fast_hash64(slice);
                if set.insert(h) {
                    true
                } else {
                    local_dups += 1;
                    false
                }
            } else {
                true
            };

            if keep {
                let line_bytes = (slice.len() + 1) as u64;
                let need_new_part = cur_writer.is_none()
                    || cur_part_lines >= max_lines_per_part
                    || (cur_part_bytes > 0
                        && cur_part_bytes.saturating_add(line_bytes) > max_bytes_per_part);
                if need_new_part {
                    if let Some(mut old_w) = cur_writer.take() {
                        let _ = old_w.flush();
                    }
                    part_idx += 1;
                    let p_path = out_dir.join(format!("part_{part_idx:03}.txt"));
                    let of = File::create(&p_path)
                        .map_err(|e| format!("Не удалось создать файл части: {e}"))?;
                    cur_writer = Some(BufWriter::with_capacity(1024 * 1024, of));
                    cur_part_lines = 0;
                    cur_part_bytes = 0;
                    created_parts.push(p_path.clone());
                    progress.files_done.store(part_idx as u64, Ordering::Relaxed);
                    if let Ok(mut g) = progress.result_file.lock() {
                        if g.is_none() {
                            *g = Some(p_path);
                        }
                    }
                }
                if let Some(ref mut w) = cur_writer {
                    w.write_all(slice)
                        .map_err(|e| format!("Ошибка записи: {e}"))?;
                    w.write_all(b"\n")
                        .map_err(|e| format!("Ошибка записи: {e}"))?;
                }
                cur_part_lines += 1;
                cur_part_bytes = cur_part_bytes.saturating_add(line_bytes);
                local_written += 1;
            }

            if last_notify.elapsed().as_millis() >= 60 {
                last_notify = Instant::now();
                progress.processed_bytes.fetch_add(local_bytes, Ordering::Relaxed);
                progress.total_lines.fetch_add(local_lines, Ordering::Relaxed);
                progress.written_lines.fetch_add(local_written, Ordering::Relaxed);
                progress.duplicates.fetch_add(local_dups, Ordering::Relaxed);
                local_bytes = 0;
                local_lines = 0;
                local_written = 0;
                local_dups = 0;
                on_update();
            }
        }

        progress.processed_bytes.fetch_add(local_bytes, Ordering::Relaxed);
        progress.total_lines.fetch_add(local_lines, Ordering::Relaxed);
        progress.written_lines.fetch_add(local_written, Ordering::Relaxed);
        progress.duplicates.fetch_add(local_dups, Ordering::Relaxed);
        on_update();
    }

    if let Some(mut w) = cur_writer.take() {
        let _ = w.flush();
    }
    if let Some(s) = seen.take() {
        std::thread::spawn(move || drop(s));
    }

    if created_parts.is_empty() {
        let _ = fs::remove_dir(&out_dir);
        if let Ok(mut g) = progress.resolved_output_dir.lock() {
            *g = None;
        }
    } else {
        if config.sort_by_length && !progress.cancelled.load(Ordering::Relaxed) {
            progress.phase.store(1, Ordering::Relaxed);
            on_update();
            for p in &created_parts {
                if progress.cancelled.load(Ordering::Relaxed) {
                    break;
                }
                let _ = sort_file_by_length_ctrl(p, &|| progress.wait_if_paused());
            }
        }
        let mut cached = Vec::with_capacity(created_parts.len());
        for p in &created_parts {
            let name = p
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let sz = fs::metadata(p).map(|m| m.len()).unwrap_or(0);
            cached.push((name, p.clone(), sz));
        }
        if let Ok(mut g) = progress.parts_cache.lock() {
            *g = cached;
        }
    }

    Ok(())
}

/// Асинхронно загружает ранее сохранённую папку склейщика (`joined_*`) в интерфейс.
pub fn start_load_join_result_dir<F: Fn() + Send + Sync + 'static>(
    dir: PathBuf,
    progress: Arc<JoinProgress>,
    on_update: F,
) {
    let joined_file = dir.join("joined.txt");
    if let Ok(mut g) = progress.resolved_output_dir.lock() {
        *g = Some(dir);
    }
    if let Ok(mut g) = progress.result_file.lock() {
        *g = Some(joined_file.clone());
    }
    std::thread::spawn(move || {
        lower_current_thread_priority();
        let Ok(meta) = fs::metadata(&joined_file) else {
            if let Ok(mut g) = progress.error.lock() {
                *g = Some("В выбранной папке нет файла joined.txt".into());
            }
            progress.done.store(true, Ordering::Release);
            on_update();
            return;
        };
        progress.total_bytes.store(meta.len().max(1), Ordering::Relaxed);
        progress.files_total.store(1, Ordering::Relaxed);
        on_update();

        let Ok(mut f) = File::open(&joined_file) else {
            progress.done.store(true, Ordering::Release);
            on_update();
            return;
        };
        let mut buf = vec![0u8; 2 * 1024 * 1024];
        let mut last_notify = Instant::now();
        loop {
            if !progress.wait_if_paused() {
                break;
            }
            match f.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    let nl = count_newlines_fast(&buf[..n]);
                    progress.processed_bytes.fetch_add(n as u64, Ordering::Relaxed);
                    if nl > 0 {
                        progress.written_lines.fetch_add(nl, Ordering::Relaxed);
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
        progress.files_done.store(1, Ordering::Relaxed);
        let elapsed = progress.active_elapsed_ms().max(1);
        progress.finished_ms.store(elapsed, Ordering::Relaxed);
        progress.done.store(true, Ordering::Release);
        on_update();
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn joins_multiple_files_and_deduplicates() {
        let tmp = std::env::temp_dir().join(format!(
            "ulp_joiner_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let f1 = tmp.join("a.txt");
        let f2 = tmp.join("b.txt");
        fs::write(&f1, "\u{feff}line1\r\nline2\n\nline3\n").unwrap();
        fs::write(&f2, "line2\nline4\r\nline1\n").unwrap();

        let progress = JoinProgress::new();
        let cfg = JoinConfig {
            input_paths: vec![f1, f2],
            output_dir: Some(tmp.clone()),
            remove_duplicates: true,
            shuffle: false,
            strip_spaces: false,
            sort_by_length: false,
            remove_space_logins: false,
            normalize_phones: false,
            exclude_http: false,
            exclude_android: false,
            excluded_line_patterns: Vec::new(),
            overwrite_in_place: false,
        };
        run_join_job(&cfg, &progress, &|| {}).unwrap();

        assert_eq!(progress.written_lines.load(Ordering::Relaxed), 4);
        assert_eq!(progress.duplicates.load(Ordering::Relaxed), 2);
        assert_eq!(progress.files_done.load(Ordering::Relaxed), 2);

        let res_file = progress.result_file.lock().unwrap().clone().unwrap();
        let content = fs::read_to_string(res_file).unwrap();
        assert_eq!(content, "line1\nline2\nline3\nline4\n");

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn deduplicates_multiple_files_separately_and_across_files() {
        let tmp = std::env::temp_dir().join(format!(
            "ulp_dedup_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let f1 = tmp.join("first.txt");
        let f2 = tmp.join("second.txt");
        fs::write(&f1, "a:1\nb:2\na:1\n").unwrap();
        fs::write(&f2, "b:2\nc:3\nc:3\n").unwrap();

        let progress = JoinProgress::new();
        let cfg = JoinConfig {
            input_paths: vec![f1, f2],
            output_dir: Some(tmp.clone()),
            remove_duplicates: true,
            shuffle: false,
            strip_spaces: false,
            sort_by_length: false,
            remove_space_logins: false,
            normalize_phones: false,
            exclude_http: false,
            exclude_android: false,
            excluded_line_patterns: Vec::new(),
            overwrite_in_place: false,
        };
        run_dedup_job(&cfg, &progress, &|| {}).unwrap();

        assert_eq!(progress.written_lines.load(Ordering::Relaxed), 3);
        assert_eq!(progress.duplicates.load(Ordering::Relaxed), 3);
        let out_dir = progress.resolved_output_dir.lock().unwrap().clone().unwrap();
        assert_eq!(fs::read_to_string(out_dir.join("first.txt")).unwrap(), "a:1\nb:2\n");
        assert_eq!(fs::read_to_string(out_dir.join("second.txt")).unwrap(), "c:3\n");

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn chunks_multiple_files_deduplicated_by_lines() {
        let tmp = std::env::temp_dir().join(format!(
            "ulp_chunk_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let f1 = tmp.join("a.txt");
        let f2 = tmp.join("b.txt");
        fs::write(&f1, "l1\nl2\nl3\n").unwrap();
        fs::write(&f2, "l2\nl4\nl5\n").unwrap();

        let progress = JoinProgress::new();
        let cfg = ChunkConfig {
            input_paths: vec![f1, f2],
            output_dir: Some(tmp.clone()),
            mode: ChunkMode::ByLines,
            limit: 2,
            remove_duplicates: true,
            strip_spaces: false,
            sort_by_length: false,
            remove_space_logins: false,
            normalize_phones: false,
            exclude_http: false,
            exclude_android: false,
            excluded_line_patterns: Vec::new(),
        };
        run_chunk_job(&cfg, &progress, &|| {}).unwrap();

        assert_eq!(progress.written_lines.load(Ordering::Relaxed), 5);
        assert_eq!(progress.duplicates.load(Ordering::Relaxed), 1);
        assert_eq!(progress.files_done.load(Ordering::Relaxed), 3);
        let out_dir = progress.resolved_output_dir.lock().unwrap().clone().unwrap();
        assert_eq!(fs::read_to_string(out_dir.join("part_001.txt")).unwrap(), "l1\nl2\n");
        assert_eq!(fs::read_to_string(out_dir.join("part_002.txt")).unwrap(), "l3\nl4\n");
        assert_eq!(fs::read_to_string(out_dir.join("part_003.txt")).unwrap(), "l5\n");

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn dedup_overwrite_in_place_replaces_original() {
        let tmp = std::env::temp_dir().join(format!(
            "ulp_dedup_inplace_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let f1 = tmp.join("base.txt");
        fs::write(&f1, "x:1\ny:2\nx:1\nz:3\ny:2\n").unwrap();

        let progress = JoinProgress::new();
        let cfg = JoinConfig {
            input_paths: vec![f1.clone()],
            output_dir: None,
            remove_duplicates: true,
            shuffle: false,
            strip_spaces: false,
            sort_by_length: false,
            remove_space_logins: false,
            normalize_phones: false,
            exclude_http: false,
            exclude_android: false,
            excluded_line_patterns: Vec::new(),
            overwrite_in_place: true,
        };
        run_dedup_job(&cfg, &progress, &|| {}).unwrap();

        assert_eq!(progress.written_lines.load(Ordering::Relaxed), 3);
        assert_eq!(progress.duplicates.load(Ordering::Relaxed), 2);
        assert_eq!(fs::read_to_string(&f1).unwrap(), "x:1\ny:2\nz:3\n");

        let _ = fs::remove_dir_all(&tmp);
    }
}
