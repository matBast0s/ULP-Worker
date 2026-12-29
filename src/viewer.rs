//! Встроенный Блокнот для гигантских файлов (10–50+ ГБ) с настоящим виртуальным текстовым полем
//! в стиле MS-Notepad: точное посимвольное выделение (клик, драг, двойной/тройной клик,
//! Shift+Клик через ползунок, скролл колёсиком при зажатой ЛКМ, автопрокрутка за краем окна),
//! без `TextEdit` и без загрузки файла в ОЗУ.

use crate::theme::{blend, contrast_text, medium, AppliedTheme};
use eframe::egui::*;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

const WINDOW_READ_BYTES: usize = 64 * 1024;
const MAX_VISIBLE_BUFFER_LINES: usize = 160;

struct VisibleLine {
    /// Точное байтовое смещение начала строки в файле.
    file_start: u64,
    /// Точное байтовое смещение конца строки в файле (до `\r\n` / `\n`).
    file_end: u64,
    /// Байт начала следующей строки в файле (после `\n`).
    next_line_start: u64,
    /// Текст строки для отрисовки.
    text: String,
}

struct SearchJob {
    scanned_bytes: AtomicU64,
    total_bytes: u64,
    total_matches: AtomicU64,
    matches: Mutex<Vec<u64>>,
    done: AtomicBool,
    cancelled: AtomicBool,
}

impl SearchJob {
    fn start(path: PathBuf, query: String, total_bytes: u64, ctx: Context) -> Arc<Self> {
        let job = Arc::new(Self {
            scanned_bytes: AtomicU64::new(0),
            total_bytes,
            total_matches: AtomicU64::new(0),
            matches: Mutex::new(Vec::new()),
            done: AtomicBool::new(false),
            cancelled: AtomicBool::new(false),
        });
        let j = Arc::clone(&job);
        std::thread::spawn(move || {
            let needle_lower: Vec<u8> = query.to_lowercase().into_bytes();
            if needle_lower.is_empty() {
                j.done.store(true, Ordering::Release);
                ctx.request_repaint();
                return;
            }
            let Ok(mut file) = open_sequential_ro(&path) else {
                j.done.store(true, Ordering::Release);
                ctx.request_repaint();
                return;
            };

            let is_ascii = needle_lower.is_ascii();
            let nlen = needle_lower.len();
            let first_lo = needle_lower[0];
            let first_hi = first_lo.to_ascii_uppercase();
            let last_lo = needle_lower[nlen - 1];
            let last_hi = last_lo.to_ascii_uppercase();

            let mut buf = vec![0u8; 4 * 1024 * 1024];
            let mut leftover: Vec<u8> = Vec::with_capacity(8192);
            let mut combined: Vec<u8> = Vec::with_capacity(4 * 1024 * 1024 + 8192);
            let mut found_here: Vec<u64> = Vec::with_capacity(1024);
            let mut file_pos: u64 = 0;
            let mut last_repaint = std::time::Instant::now();

            loop {
                if j.cancelled.load(Ordering::Relaxed) {
                    break;
                }
                let n = match file.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(_) => break,
                };

                let chunk_base = file_pos.saturating_sub(leftover.len() as u64);
                combined.clear();
                combined.extend_from_slice(&leftover);
                combined.extend_from_slice(&buf[..n]);
                leftover.clear();

                let scan_end = if let Some(last_nl) = combined.iter().rposition(|&b| b == b'\n') {
                    if last_nl + 1 < combined.len() {
                        leftover.extend_from_slice(&combined[last_nl + 1..]);
                    }
                    last_nl + 1
                } else if combined.len() < 64 * 1024 {
                    leftover.extend_from_slice(&combined);
                    file_pos += n as u64;
                    j.scanned_bytes.store(file_pos, Ordering::Relaxed);
                    continue;
                } else {
                    // Сохраняем перекрытие `nlen - 1` байт, чтобы не потерять совпадение на границе чанков
                    let keep = nlen.saturating_sub(1).min(combined.len());
                    if keep > 0 {
                        leftover.extend_from_slice(&combined[combined.len() - keep..]);
                    }
                    combined.len()
                };

                found_here.clear();
                if is_ascii {
                    let hay = &combined[..scan_end];
                    let mut i = 0usize;
                    while i + nlen <= scan_end {
                        let b0 = hay[i];
                        if b0 == first_lo || b0 == first_hi {
                            let bl = hay[i + nlen - 1];
                            if (bl == last_lo || bl == last_hi)
                                && hay[i..i + nlen].eq_ignore_ascii_case(&needle_lower)
                            {
                                let line_start = hay[..i]
                                    .iter()
                                    .rposition(|&b| b == b'\n')
                                    .map(|p| p + 1)
                                    .unwrap_or(0);
                                found_here.push(chunk_base + line_start as u64);
                                if let Some(rel_nl) = hay[i + nlen..].iter().position(|&b| b == b'\n')
                                {
                                    i = i + nlen + rel_nl + 1;
                                    continue;
                                } else {
                                    break;
                                }
                            }
                        }
                        i += 1;
                    }
                } else {
                    let mut line_start = 0usize;
                    while line_start < scan_end {
                        let line_end = combined[line_start..scan_end]
                            .iter()
                            .position(|&b| b == b'\n')
                            .map(|p| line_start + p)
                            .unwrap_or(scan_end);
                        if bytes_contains_ci(&combined[line_start..line_end], &needle_lower) {
                            found_here.push(chunk_base + line_start as u64);
                        }
                        line_start = (line_end + 1).min(scan_end);
                    }
                }

                const MAX_STORED_MATCHES: usize = 500_000;
                if !found_here.is_empty() {
                    j.total_matches
                        .fetch_add(found_here.len() as u64, Ordering::Relaxed);
                    if let Ok(mut g) = j.matches.lock() {
                        if g.len() < MAX_STORED_MATCHES {
                            let avail = MAX_STORED_MATCHES - g.len();
                            let take = found_here.len().min(avail);
                            g.extend_from_slice(&found_here[..take]);
                        }
                    }
                }

                file_pos += n as u64;
                j.scanned_bytes.store(file_pos, Ordering::Relaxed);
                if last_repaint.elapsed().as_millis() >= 80 {
                    last_repaint = std::time::Instant::now();
                    ctx.request_repaint();
                }
            }

            if !leftover.is_empty() && !j.cancelled.load(Ordering::Relaxed) {
                if bytes_contains_ci(&leftover, &needle_lower) {
                    j.total_matches.fetch_add(1, Ordering::Relaxed);
                    if let Ok(mut g) = j.matches.lock() {
                        g.push(file_pos.saturating_sub(leftover.len() as u64));
                    }
                }
            }

            j.done.store(true, Ordering::Release);
            ctx.request_repaint();
        });
        job
    }
}

#[inline]
fn bytes_contains_ci(haystack: &[u8], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() {
        return true;
    }
    if haystack.len() < needle_lower.len() {
        return false;
    }
    if needle_lower.is_ascii() {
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
        return false;
    }
    let needle_str = std::str::from_utf8(needle_lower).unwrap_or("");
    String::from_utf8_lossy(haystack)
        .to_lowercase()
        .contains(needle_str)
}

#[cfg(target_os = "windows")]
fn set_windows_clipboard_text(text: &str) -> bool {
    use std::ffi::c_void;
    const CF_UNICODETEXT: u32 = 13;
    const GMEM_MOVEABLE: u32 = 0x0002;

    #[link(name = "user32")]
    extern "system" {
        fn OpenClipboard(hwnd_new_owner: *mut c_void) -> i32;
        fn EmptyClipboard() -> i32;
        fn SetClipboardData(u_format: u32, h_mem: *mut c_void) -> *mut c_void;
        fn CloseClipboard() -> i32;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GlobalAlloc(u_flags: u32, dw_bytes: usize) -> *mut c_void;
        fn GlobalLock(h_mem: *mut c_void) -> *mut c_void;
        fn GlobalUnlock(h_mem: *mut c_void) -> i32;
        fn GlobalFree(h_mem: *mut c_void) -> *mut c_void;
    }

    let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    let byte_len = wide.len() * 2;
    unsafe {
        if OpenClipboard(std::ptr::null_mut()) == 0 {
            return false;
        }
        EmptyClipboard();
        let hmem = GlobalAlloc(GMEM_MOVEABLE, byte_len);
        if hmem.is_null() {
            CloseClipboard();
            return false;
        }
        let ptr = GlobalLock(hmem) as *mut u16;
        if ptr.is_null() {
            GlobalFree(hmem);
            CloseClipboard();
            return false;
        }
        std::ptr::copy_nonoverlapping(wide.as_ptr(), ptr, wide.len());
        GlobalUnlock(hmem);
        if SetClipboardData(CF_UNICODETEXT, hmem).is_null() {
            GlobalFree(hmem);
            CloseClipboard();
            return false;
        }
        CloseClipboard();
        true
    }
}

#[cfg(not(target_os = "windows"))]
fn set_windows_clipboard_text(_text: &str) -> bool {
    false
}

fn open_sequential_ro(path: &Path) -> std::io::Result<File> {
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

fn format_count(n: u64) -> String {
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

fn format_bytes(b: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    let f = b as f64;
    if f >= GB {
        format!("{:.2} ГБ", f / GB)
    } else if f >= MB {
        format!("{:.2} МБ", f / MB)
    } else if f >= KB {
        format!("{:.1} КБ", f / KB)
    } else {
        format!("{b} Б")
    }
}

/// Переводит индекс символа (`col_chars`) внутри `line.text` в точное байтовое смещение в файле.
fn col_char_to_file_byte(line: &VisibleLine, col_chars: usize) -> u64 {
    let mut byte_in_line = 0usize;
    for (i, ch) in line.text.chars().enumerate() {
        if i >= col_chars {
            break;
        }
        byte_in_line += ch.len_utf8();
    }
    (line.file_start + byte_in_line as u64).min(line.file_end)
}

/// Переводит байтовое смещение внутри строки в индекс символа (`chars().count()`).
fn file_byte_to_col_char(line: &VisibleLine, file_byte: u64) -> usize {
    if file_byte <= line.file_start {
        return 0;
    }
    let rel = (file_byte.saturating_sub(line.file_start)) as usize;
    let mut bytes = 0usize;
    let mut chars = 0usize;
    for ch in line.text.chars() {
        if bytes >= rel {
            break;
        }
        bytes += ch.len_utf8();
        chars += 1;
    }
    chars
}

pub(crate) struct ViewerTab {
    title: String,
    path: PathBuf,
    file_size: u64,
    /// Точное байтовое смещение верхней видимой строки в файле.
    byte_offset: u64,
    /// Горизонтальный скролл в пикселях.
    h_scroll_px: f32,
    /// Максимальная длина строки в файле (сэмпл + максимум увиденных, как в VS Code).
    max_line_chars: usize,
    /// Единый источник правды выделения (точные байты файла) — как в MS-Notepad!
    sel_anchor: Option<u64>,
    sel_caret: Option<u64>,
    is_dragging: bool,
    last_visible_rows: usize,
    copy_notice: Option<(String, std::time::Instant)>,
    lines: Vec<VisibleLine>,
    highlight_query: String,
    search_input: String,
    search_job: Option<Arc<SearchJob>>,
    active_match_idx: usize,
    jumped_first_match: bool,
    load_error: Option<String>,
}

impl ViewerTab {
    pub(crate) fn sample_max_line_chars(path: &Path, file_size: u64) -> usize {
        if file_size == 0 {
            return 0;
        }
        let Ok(mut file) = File::open(path) else {
            return 0;
        };
        let chunk_sz: usize = 128 * 1024;
        let mut buf = vec![0u8; chunk_sz];
        let mut max_len = 0usize;

        if file_size <= (chunk_sz as u64) * 10 {
            let mut cur_len = 0usize;
            let mut prev_cr = false;
            loop {
                let Ok(n) = file.read(&mut buf) else {
                    break;
                };
                if n == 0 {
                    break;
                }
                for &b in &buf[..n] {
                    if b == b'\n' {
                        let line_len = if prev_cr {
                            cur_len.saturating_sub(1)
                        } else {
                            cur_len
                        };
                        if line_len > max_len {
                            max_len = line_len;
                        }
                        cur_len = 0;
                        prev_cr = false;
                    } else {
                        cur_len += 1;
                        prev_cr = b == b'\r';
                    }
                }
            }
            let line_len = if prev_cr {
                cur_len.saturating_sub(1)
            } else {
                cur_len
            };
            if line_len > max_len {
                max_len = line_len;
            }
            return max_len.min(4096);
        }

        let mut offsets = Vec::with_capacity(10);
        let span = file_size - chunk_sz as u64;
        for i in 0..10u64 {
            offsets.push((span * i) / 9);
        }

        for &off in &offsets {
            if file.seek(SeekFrom::Start(off)).is_err() {
                continue;
            }
            let Ok(n) = file.read(&mut buf) else {
                continue;
            };
            let slice = &buf[..n];
            let start = if off > 0 {
                slice
                    .iter()
                    .position(|&b| b == b'\n')
                    .map(|p| p + 1)
                    .unwrap_or(0)
            } else {
                0
            };
            for line in slice[start..].split(|&b| b == b'\n') {
                let l = line.strip_suffix(b"\r").unwrap_or(line);
                if l.len() > max_len {
                    max_len = l.len();
                }
            }
        }
        max_len.min(4096)
    }

    pub(crate) fn open(path: PathBuf) -> Self {
        let title = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.display().to_string());
        let file_size = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        let max_line_chars = Self::sample_max_line_chars(&path, file_size);
        let mut tab = Self {
            title,
            path,
            file_size,
            byte_offset: 0,
            h_scroll_px: 0.0,
            max_line_chars,
            sel_anchor: None,
            sel_caret: None,
            is_dragging: false,
            last_visible_rows: 32,
            copy_notice: None,
            lines: Vec::new(),
            highlight_query: String::new(),
            search_input: String::new(),
            search_job: None,
            active_match_idx: 0,
            jumped_first_match: false,
            load_error: None,
        };
        tab.load_at(0, true);
        tab
    }

    fn cancel_search(&mut self) {
        if let Some(job) = self.search_job.take() {
            job.cancelled.store(true, Ordering::Relaxed);
        }
    }

    fn load_at(&mut self, offset: u64, exact_line_start: bool) {
        self.file_size = fs::metadata(&self.path).map(|m| m.len()).unwrap_or(self.file_size);
        let clamped = offset.min(self.file_size);
        let mut file = match File::open(&self.path) {
            Ok(f) => f,
            Err(e) => {
                self.load_error = Some(format!("Не удалось открыть файл: {e}"));
                self.lines.clear();
                return;
            }
        };
        self.load_error = None;

        if file.seek(SeekFrom::Start(clamped)).is_err() {
            return;
        }
        let mut buf = vec![0u8; WINDOW_READ_BYTES];
        let n = match file.read(&mut buf) {
            Ok(n) => n,
            Err(e) => {
                self.load_error = Some(format!("Ошибка чтения: {e}"));
                return;
            }
        };
        buf.truncate(n);

        let mut start = 0usize;
        if !exact_line_start && clamped > 0 {
            if let Some(nl) = buf.iter().position(|&b| b == b'\n') {
                start = (nl + 1).min(buf.len());
            }
        }

        self.byte_offset = clamped + start as u64;
        self.lines.clear();

        let mut pos = start;
        while pos < buf.len() && self.lines.len() < MAX_VISIBLE_BUFFER_LINES {
            let end = buf[pos..]
                .iter()
                .position(|&b| b == b'\n')
                .map(|p| pos + p)
                .unwrap_or(buf.len());
            if end == buf.len()
                && (clamped + buf.len() as u64) < self.file_size
                && !self.lines.is_empty()
            {
                break;
            }
            let raw = &buf[pos..end];
            let has_cr = raw.ends_with(b"\r");
            let trimmed = if has_cr { &raw[..raw.len() - 1] } else { raw };
            let text = String::from_utf8_lossy(trimmed).into_owned();
            let char_len = text.chars().count();
            if char_len > self.max_line_chars {
                self.max_line_chars = char_len.min(4096);
            }
            let file_start = clamped + pos as u64;
            let file_end = file_start + trimmed.len() as u64;
            let next_line_start = (clamped + (end + 1).min(buf.len()) as u64).min(self.file_size);
            self.lines.push(VisibleLine {
                file_start,
                file_end,
                next_line_start,
                text,
            });
            pos = (end + 1).min(buf.len());
        }
    }

    fn scroll_lines(&mut self, delta_lines: i32) {
        if delta_lines == 0 || self.file_size == 0 {
            return;
        }
        if delta_lines > 0 {
            let skip = (delta_lines as usize).min(self.lines.len().saturating_sub(1));
            if let Some(target) = self.lines.get(skip) {
                if target.file_start > self.byte_offset {
                    self.load_at(target.file_start, true);
                }
            }
        } else {
            if self.byte_offset == 0 {
                return;
            }
            let want_back = (-delta_lines) as usize;
            let lookback = (want_back * 512).clamp(4096, 64 * 1024) as u64;
            let read_from = self.byte_offset.saturating_sub(lookback);
            let read_len = (self.byte_offset - read_from) as usize;
            let Ok(mut file) = File::open(&self.path) else {
                return;
            };
            if file.seek(SeekFrom::Start(read_from)).is_err() {
                return;
            }
            let mut buf = vec![0u8; read_len];
            if file.read_exact(&mut buf).is_err() {
                return;
            }
            let mut starts: Vec<u64> = Vec::new();
            if read_from == 0 {
                starts.push(0);
            }
            for (i, &b) in buf.iter().enumerate() {
                if b == b'\n' && i + 1 < buf.len() {
                    starts.push(read_from + (i + 1) as u64);
                }
            }
            let new_off = if starts.len() >= want_back {
                starts[starts.len() - want_back]
            } else {
                read_from
            };
            self.load_at(new_off, new_off == 0 || !starts.is_empty());
        }
    }

    /// Проверяет, доходит ли текущее окно до самого конца файла.
    fn is_at_eof(&self) -> bool {
        self.lines
            .last()
            .is_none_or(|l| l.next_line_start >= self.file_size)
    }

    /// Не даёт прокрутить ниже конца файла — подтягивает экран так, чтобы последняя строка была внизу окна (как в обычном Блокноте).
    fn clamp_to_bottom(&mut self, visible_rows: usize) {
        if self.byte_offset == 0 || visible_rows == 0 {
            return;
        }
        if self.is_at_eof() && self.lines.len() < visible_rows {
            let deficit = (visible_rows - self.lines.len()) as i32;
            self.scroll_lines(-deficit);
        }
    }

    fn scroll_lines_clamped(&mut self, delta_lines: i32, visible_rows: usize) {
        if delta_lines > 0 && self.is_at_eof() && self.lines.len() <= visible_rows {
            return;
        }
        self.scroll_lines(delta_lines);
        if delta_lines > 0 {
            self.clamp_to_bottom(visible_rows);
        }
    }

    fn jump_to_end(&mut self, visible_rows: usize) {
        let back = self.file_size.saturating_sub(64 * 1024);
        self.load_at(back, back == 0);
        if self.lines.len() > visible_rows {
            let skip = self.lines.len() - visible_rows;
            if let Some(target) = self.lines.get(skip) {
                let off = target.file_start;
                self.load_at(off, true);
            }
        } else {
            self.clamp_to_bottom(visible_rows);
        }
    }

    fn jump_to_match(&mut self, idx: usize) {
        let off = self.search_job.as_ref().and_then(|job| {
            job.matches.lock().ok().and_then(|g| g.get(idx).copied())
        });
        if let Some(byte_off) = off {
            self.active_match_idx = idx;
            self.load_at(byte_off, true);
            self.h_scroll_px = 0.0;
        }
    }

    fn selection_range(&self) -> Option<(u64, u64)> {
        let a = self.sel_anchor?;
        let b = self.sel_caret?;
        if a == b {
            return None;
        }
        Some((a.min(b), a.max(b)))
    }

    /// Точный хит-тест координат мыши `(x, y)` через реальный `Galley` шрифта -> точный байт файла.
    fn pos_to_file_byte(
        &self,
        ui: &Ui,
        font: &FontId,
        pos: Pos2,
        text_rect: Rect,
        row_h: f32,
        visible_rows: usize,
    ) -> Option<u64> {
        let max_rows = self.lines.len().min(visible_rows);
        if max_rows == 0 {
            return None;
        }
        let rel_y = (pos.y - text_rect.min.y) / row_h;
        let line_idx = (rel_y.floor() as isize).clamp(0, (max_rows - 1) as isize) as usize;
        let line = &self.lines[line_idx];
        let rel_x = (pos.x - (text_rect.min.x + 6.0) + self.h_scroll_px).max(0.0);
        let galley = ui.fonts(|f| f.layout_no_wrap(line.text.clone(), font.clone(), Color32::WHITE));
        let col_chars = galley.cursor_from_pos(vec2(rel_x, 0.0)).ccursor.index;
        Some(col_char_to_file_byte(line, col_chars))
    }

    fn select_word_at(
        &mut self,
        ui: &Ui,
        font: &FontId,
        pos: Pos2,
        text_rect: Rect,
        row_h: f32,
        visible_rows: usize,
    ) {
        let max_rows = self.lines.len().min(visible_rows);
        if max_rows == 0 {
            return;
        }
        let line_idx = (((pos.y - text_rect.min.y) / row_h).floor() as isize)
            .clamp(0, (max_rows - 1) as isize) as usize;
        let line = &self.lines[line_idx];
        let chars: Vec<char> = line.text.chars().collect();
        if chars.is_empty() {
            return;
        }
        let rel_x = (pos.x - (text_rect.min.x + 6.0) + self.h_scroll_px).max(0.0);
        let galley = ui.fonts(|f| f.layout_no_wrap(line.text.clone(), font.clone(), Color32::WHITE));
        let col = galley
            .cursor_from_pos(vec2(rel_x, 0.0))
            .ccursor
            .index
            .min(chars.len() - 1);
        let is_word = |c: char| !matches!(c, ' ' | '\t' | ':' | '/' | '|' | ';' | ',');
        let target_word = is_word(chars[col]);
        let mut l = col;
        while l > 0 && is_word(chars[l - 1]) == target_word {
            l -= 1;
        }
        let mut r = col + 1;
        while r < chars.len() && is_word(chars[r]) == target_word {
            r += 1;
        }
        self.sel_anchor = Some(col_char_to_file_byte(line, l));
        self.sel_caret = Some(col_char_to_file_byte(line, r));
    }

    fn select_line_at(&mut self, pos: Pos2, text_rect: Rect, row_h: f32, visible_rows: usize) {
        let max_rows = self.lines.len().min(visible_rows);
        if max_rows == 0 {
            return;
        }
        let line_idx = (((pos.y - text_rect.min.y) / row_h).floor() as isize)
            .clamp(0, (max_rows - 1) as isize) as usize;
        let line = &self.lines[line_idx];
        self.sel_anchor = Some(line.file_start);
        self.sel_caret = Some(line.file_end);
    }

    fn copy_selection(&mut self, ctx: &Context) -> bool {
        let Some((lo, hi)) = self.selection_range() else {
            return false;
        };
        const MAX_CLIP_BYTES: u64 = 256 * 1024 * 1024;
        let len = hi - lo;
        if len > MAX_CLIP_BYTES {
            self.copy_notice = Some((
                format!(
                    "Выделено {} — лимит буфера 256 МБ (используйте «Сохранить выделенное»)",
                    format_bytes(len)
                ),
                std::time::Instant::now(),
            ));
            return true;
        }
        let Ok(mut file) = File::open(&self.path) else {
            return false;
        };
        if file.seek(SeekFrom::Start(lo)).is_err() {
            return false;
        }
        let mut buf = vec![0u8; len as usize];
        if file.read_exact(&mut buf).is_err() {
            return false;
        }
        buf.retain(|&b| b != 0);
        let raw_text = String::from_utf8_lossy(&buf);
        let mut norm = String::with_capacity(raw_text.len() + raw_text.len() / 32);
        let mut prev_cr = false;
        for ch in raw_text.chars() {
            if ch == '\n' && !prev_cr {
                norm.push('\r');
            }
            norm.push(ch);
            prev_cr = ch == '\r';
        }
        if !set_windows_clipboard_text(&norm) {
            ctx.copy_text(norm);
        }
        self.copy_notice = Some((
            format!("Скопировано: {}", format_bytes(len)),
            std::time::Instant::now(),
        ));
        true
    }

    fn save_selection(&mut self) {
        let Some((lo, hi)) = self.selection_range() else {
            return;
        };
        let Some(dst) = rfd::FileDialog::new()
            .add_filter("Текстовый файл", &["txt"])
            .set_file_name("selection.txt")
            .save_file()
        else {
            return;
        };
        let Ok(mut src_f) = File::open(&self.path) else {
            return;
        };
        if src_f.seek(SeekFrom::Start(lo)).is_err() {
            return;
        }
        let Ok(mut dst_f) = File::create(&dst) else {
            return;
        };
        let mut remaining = hi - lo;
        let mut buf = vec![0u8; 4 * 1024 * 1024];
        while remaining > 0 {
            let to_read = (remaining as usize).min(buf.len());
            match src_f.read(&mut buf[..to_read]) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if dst_f.write_all(&buf[..n]).is_err() {
                        break;
                    }
                    remaining -= n as u64;
                }
            }
        }
        self.copy_notice = Some((
            format!("Сохранено: {}", format_bytes(hi - lo)),
            std::time::Instant::now(),
        ));
    }
}

pub struct FileViewerState {
    pub open: bool,
    tabs: Vec<ViewerTab>,
    active_tab: usize,
    focus_search: bool,
}

impl Default for FileViewerState {
    fn default() -> Self {
        Self {
            open: false,
            tabs: Vec::new(),
            active_tab: 0,
            focus_search: false,
        }
    }
}

impl FileViewerState {
    pub fn open_file(&mut self, path: PathBuf) {
        if !path.exists() {
            return;
        }
        if let Some(idx) = self.tabs.iter().position(|t| t.path == path) {
            self.active_tab = idx;
            let off = self.tabs[idx].byte_offset;
            self.tabs[idx].load_at(off, true);
        } else {
            self.tabs.push(ViewerTab::open(path));
            self.active_tab = self.tabs.len() - 1;
        }
        self.open = true;
    }

    pub fn pick_and_open(&mut self) {
        if let Some(files) = rfd::FileDialog::new()
            .add_filter("Текстовые файлы", &["txt", "log", "csv"])
            .add_filter("Все файлы", &["*"])
            .pick_files()
        {
            for f in files {
                self.open_file(f);
            }
        }
    }

    pub fn close_all(&mut self) {
        for t in &mut self.tabs {
            t.cancel_search();
        }
        self.tabs.clear();
        self.active_tab = 0;
        self.open = false;
    }

    pub fn show(&mut self, ctx: &Context, th: &AppliedTheme, _green: Color32, red: Color32) {
        if !self.open || self.tabs.is_empty() {
            return;
        }

        let vp_id = ViewportId::from_hash_of("ulp_worker_file_viewer");
        let builder = ViewportBuilder::default()
            .with_title("ULP Worker · Блокнот")
            .with_inner_size([960.0, 640.0])
            .with_min_inner_size([600.0, 400.0]);

        ctx.show_viewport_immediate(vp_id, builder, |vctx, _class| {
            if vctx.input(|i| i.viewport().close_requested()) {
                self.close_all();
                return;
            }

            // Drag & Drop файлов прямо в Блокнот
            let dropped = vctx.input(|i| i.raw.dropped_files.clone());
            for f in dropped {
                if let Some(p) = f.path {
                    if p.is_file() {
                        self.open_file(p);
                    }
                }
            }

            let search_focused = vctx.memory(|m| m.focused().is_some());
            let (ctrl_f, want_copy, ctrl_a, pg_dn, pg_up, key_home, key_end) = vctx.input(|i| {
                let has_copy_ev = i.events.iter().any(|e| matches!(e, Event::Copy));
                (
                    i.modifiers.ctrl && i.key_pressed(Key::F),
                    !search_focused && (has_copy_ev || (i.modifiers.ctrl && i.key_pressed(Key::C))),
                    !search_focused && i.modifiers.ctrl && i.key_pressed(Key::A),
                    i.key_pressed(Key::PageDown),
                    i.key_pressed(Key::PageUp),
                    i.modifiers.ctrl && i.key_pressed(Key::Home),
                    i.modifiers.ctrl && i.key_pressed(Key::End),
                )
            });
            if ctrl_f {
                self.focus_search = true;
            }

            if self.active_tab >= self.tabs.len() {
                self.active_tab = self.tabs.len().saturating_sub(1);
            }

            // ── Верхняя панель: вкладки + «+ Открыть файл» + поиск ──
            TopBottomPanel::top("viewer_top")
                .frame(Frame::new().fill(th.bg).inner_margin(Margin {
                    left: 14,
                    right: 14,
                    top: 10,
                    bottom: 8,
                }))
                .show_separator_line(true)
                .show(vctx, |ui| {
                    let mut close_idx: Option<usize> = None;
                    let mut want_open_file = false;

                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = vec2(6., 4.);
                        for (idx, tab) in self.tabs.iter().enumerate() {
                            let is_active = idx == self.active_tab;
                            let fill = if is_active {
                                blend(th.surface, th.accent, 0.22)
                            } else {
                                th.surface
                            };
                            let stroke = Stroke::new(
                                1.0_f32,
                                if is_active { th.accent } else { th.border },
                            );
                            Frame::new()
                                .fill(fill)
                                .stroke(stroke)
                                .corner_radius(6)
                                .inner_margin(Margin::symmetric(10, 5))
                                .show(ui, |ui| {
                                    ui.horizontal(|ui| {
                                        ui.spacing_mut().item_spacing.x = 6.;
                                        let lbl = ui.add(
                                            Label::new(
                                                RichText::new(&tab.title)
                                                    .size(13.)
                                                    .color(if is_active { th.fg } else { th.muted }),
                                            )
                                            .sense(Sense::click()),
                                        );
                                        if lbl.clicked() {
                                            self.active_tab = idx;
                                        }
                                        let x_btn = ui.add(
                                            Button::new(
                                                RichText::new("×").size(14.).color(th.muted),
                                            )
                                            .frame(false),
                                        );
                                        if x_btn.clicked() {
                                            close_idx = Some(idx);
                                        }
                                    });
                                });
                        }

                        let open_btn = Button::new(
                            RichText::new("+ Открыть файл").size(12.5).color(th.fg),
                        )
                        .fill(th.surface)
                        .stroke(Stroke::new(1.0_f32, th.border))
                        .corner_radius(6);
                        if ui.add_sized([116., 28.], open_btn).clicked() {
                            want_open_file = true;
                        }
                    });

                    if want_open_file {
                        self.pick_and_open();
                    }

                    if let Some(ci) = close_idx {
                        self.tabs[ci].cancel_search();
                        self.tabs.remove(ci);
                        if self.tabs.is_empty() {
                            self.open = false;
                            vctx.send_viewport_cmd(ViewportCommand::Close);
                            return;
                        }
                        if self.active_tab >= self.tabs.len() {
                            self.active_tab = self.tabs.len() - 1;
                        }
                    }

                    ui.add_space(8.);

                    let tab = &mut self.tabs[self.active_tab];
                    let mut trigger_search = false;

                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 6.;
                        let search_resp = ui.add(
                            TextEdit::singleline(&mut tab.search_input)
                                .desired_width(300.)
                                .margin(Margin::symmetric(10, 6))
                                .hint_text(
                                    RichText::new("Поиск по файлу (Ctrl+F)")
                                        .color(th.placeholder),
                                ),
                        );
                        if self.focus_search {
                            search_resp.request_focus();
                            self.focus_search = false;
                        }
                        if search_resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                            trigger_search = true;
                        }

                        let searching = tab
                            .search_job
                            .as_ref()
                            .is_some_and(|j| !j.done.load(Ordering::Acquire));

                        if searching {
                            let stop_btn = Button::new(medium("Стоп", 13.).color(Color32::WHITE))
                                .fill(Color32::from_rgb(201, 42, 42))
                                .corner_radius(6)
                                .stroke(Stroke::NONE);
                            if ui.add_sized([74., 30.], stop_btn).clicked() {
                                tab.cancel_search();
                            }
                        } else {
                            let can_search = !tab.search_input.trim().is_empty();
                            ui.add_enabled_ui(can_search, |ui| {
                                let find_btn = Button::new(
                                    medium("Найти", 13.).color(contrast_text(th.button_bg)),
                                )
                                .fill(th.button_bg)
                                .corner_radius(6)
                                .stroke(Stroke::NONE);
                                if ui.add_sized([74., 30.], find_btn).clicked() {
                                    trigger_search = true;
                                }
                            });
                        }

                        if let Some(job) = tab.search_job.clone() {
                            let is_done = job.done.load(Ordering::Acquire);
                            let match_count = job.matches.lock().map(|g| g.len()).unwrap_or(0);
                            if !is_done {
                                vctx.request_repaint_after(std::time::Duration::from_millis(80));
                            }

                            if match_count > 0 && !tab.jumped_first_match {
                                tab.jumped_first_match = true;
                                tab.jump_to_match(0);
                            }

                            let mut jump_target: Option<usize> = None;
                            ui.add_enabled_ui(match_count > 0, |ui| {
                                if ui.add_sized([28., 30.], Button::new("◀")).clicked() {
                                    let prev = if tab.active_match_idx == 0 {
                                        match_count - 1
                                    } else {
                                        tab.active_match_idx - 1
                                    };
                                    jump_target = Some(prev);
                                }
                                if ui.add_sized([28., 30.], Button::new("▶")).clicked() {
                                    jump_target = Some((tab.active_match_idx + 1) % match_count);
                                }
                            });
                            if let Some(target) = jump_target {
                                tab.jump_to_match(target);
                            }

                            let total_found = job.total_matches.load(Ordering::Relaxed);
                            let status = if is_done {
                                if match_count == 0 {
                                    "Не найдено".to_string()
                                } else {
                                    format!(
                                        "{} / {}",
                                        format_count((tab.active_match_idx + 1) as u64),
                                        format_count(total_found)
                                    )
                                }
                            } else {
                                let sc = job.scanned_bytes.load(Ordering::Relaxed);
                                let pct = if job.total_bytes > 0 {
                                    (sc as f64 / job.total_bytes as f64 * 100.0).min(100.0)
                                } else {
                                    0.0
                                };
                                format!("Поиск {pct:.0}% · найдено {}", format_count(total_found))
                            };
                            ui.label(RichText::new(status).size(12.5).color(th.muted));
                        }
                    });

                    if trigger_search {
                        let q = tab.search_input.trim().to_string();
                        tab.cancel_search();
                        tab.active_match_idx = 0;
                        tab.jumped_first_match = false;
                        tab.highlight_query = q.to_lowercase();
                        if !q.is_empty() {
                            tab.search_job = Some(SearchJob::start(
                                tab.path.clone(),
                                q,
                                tab.file_size,
                                vctx.clone(),
                            ));
                        }
                    }
                });

            if !self.open || self.tabs.is_empty() {
                return;
            }

            let tab = &mut self.tabs[self.active_tab];
            if ctrl_a && tab.file_size > 0 {
                tab.sel_anchor = Some(0);
                tab.sel_caret = Some(tab.file_size);
            }
            if want_copy {
                tab.copy_selection(vctx);
            }
            let vis = tab.last_visible_rows.max(1);
            if pg_dn {
                tab.scroll_lines_clamped(26, vis);
            } else if pg_up {
                tab.scroll_lines_clamped(-26, vis);
            } else if key_home {
                tab.load_at(0, true);
                tab.h_scroll_px = 0.0;
            } else if key_end {
                tab.jump_to_end(vis);
                tab.h_scroll_px = 0.0;
            }

            // ── Нижняя статусная строка ──
            TopBottomPanel::bottom("viewer_status")
                .frame(Frame::new().fill(th.bg).inner_margin(Margin {
                    left: 14,
                    right: 14,
                    top: 6,
                    bottom: 8,
                }))
                .show_separator_line(true)
                .show(vctx, |ui| {
                    ui.horizontal(|ui| {
                        let sel_info = tab
                            .selection_range()
                            .map(|(lo, hi)| format!("  ·  Выделено: {}", format_bytes(hi - lo)))
                            .unwrap_or_default();
                        ui.label(
                            RichText::new(format!(
                                "Размер: {}{}  ·  {}",
                                format_bytes(tab.file_size),
                                sel_info,
                                tab.path.display(),
                            ))
                            .size(12.)
                            .color(th.muted),
                        );
                        if tab.selection_range().is_some() {
                            if ui
                                .add(
                                    Button::new(
                                        RichText::new("Сохранить выделенное")
                                            .size(12.)
                                            .color(th.accent),
                                    )
                                    .frame(false),
                                )
                                .clicked()
                            {
                                tab.save_selection();
                            }
                        }
                        if let Some((msg, at)) = &tab.copy_notice {
                            if at.elapsed().as_secs() < 3 {
                                ui.label(RichText::new(msg).size(12.).color(th.accent));
                            }
                        }
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui
                                .add(
                                    Button::new(
                                        RichText::new("В конец").size(12.).color(th.muted),
                                    )
                                    .frame(false),
                                )
                                .clicked()
                            {
                                let vis = tab.last_visible_rows.max(1);
                                tab.jump_to_end(vis);
                            }
                            if ui
                                .add(
                                    Button::new(
                                        RichText::new("В начало").size(12.).color(th.muted),
                                    )
                                    .frame(false),
                                )
                                .clicked()
                            {
                                tab.load_at(0, true);
                            }
                        });
                    });
                });

            // ── Центральная область: настоящий виртуальный MS-Notepad canvas ──
            CentralPanel::default()
                .frame(Frame::new().fill(th.bg).inner_margin(Margin {
                    left: 10,
                    right: 10,
                    top: 6,
                    bottom: 6,
                }))
                .show(vctx, |ui| {
                    if let Some(err) = &tab.load_error {
                        ui.label(RichText::new(err).color(red));
                        return;
                    }
                    if tab.file_size == 0 {
                        ui.label(RichText::new("Файл пуст.").color(th.muted));
                        return;
                    }

                    let avail = ui.available_rect_before_wrap();
                    let vbar_w = 14.0_f32;
                    let hbar_h = 14.0_f32;

                    let text_rect = Rect::from_min_max(
                        avail.min,
                        pos2(
                            (avail.max.x - vbar_w - 4.0).max(avail.min.x + 120.0),
                            (avail.max.y - hbar_h - 4.0).max(avail.min.y + 80.0),
                        ),
                    );
                    let vbar_rect = Rect::from_min_max(
                        pos2(text_rect.max.x + 4.0, text_rect.min.y),
                        pos2(avail.max.x, text_rect.max.y),
                    );
                    let hbar_rect = Rect::from_min_max(
                        pos2(text_rect.min.x, text_rect.max.y + 4.0),
                        pos2(text_rect.max.x, avail.max.y),
                    );

                    let font = FontId::monospace(13.0);
                    let row_h = (ui.fonts(|f| f.row_height(&font)) + 2.0).max(17.0);
                    let char_w = ui.fonts(|f| f.glyph_width(&font, 'M')).max(7.8);
                    let visible_rows = ((text_rect.height() / row_h).floor() as usize).max(1);
                    tab.last_visible_rows = visible_rows;
                    tab.clamp_to_bottom(visible_rows);
                    let total_content_w =
                        ((tab.max_line_chars as f32) * char_w + 36.0).max(text_rect.width());
                    let max_h_scroll = (total_content_w - text_rect.width()).max(0.0);
                    tab.h_scroll_px = tab.h_scroll_px.clamp(0.0, max_h_scroll);

                    // ── 1. Ввод мыши и колеса (единый, без конфликтов с TextEdit!) ──
                    let text_resp = ui.allocate_rect(text_rect, Sense::click_and_drag());
                    if text_resp.hovered() {
                        vctx.set_cursor_icon(CursorIcon::Text);
                    }

                    let (lmb_down, lmb_pressed, shift_held, wheel_x, wheel_y, ptr_pos) =
                        vctx.input(|i| {
                            (
                                i.pointer.primary_down(),
                                i.pointer.primary_pressed(),
                                i.modifiers.shift,
                                i.smooth_scroll_delta.x,
                                i.smooth_scroll_delta.y,
                                i.pointer.interact_pos().or_else(|| i.pointer.hover_pos()),
                            )
                        });

                    if !lmb_down {
                        tab.is_dragging = false;
                    }

                    // Двойной / тройной клик / обычный клик / Shift+Клик
                    if text_resp.triple_clicked() {
                        if let Some(pos) = text_resp.interact_pointer_pos() {
                            tab.select_line_at(pos, text_rect, row_h, visible_rows);
                            tab.is_dragging = false;
                        }
                    } else if text_resp.double_clicked() {
                        if let Some(pos) = text_resp.interact_pointer_pos() {
                            tab.select_word_at(ui, &font, pos, text_rect, row_h, visible_rows);
                            tab.is_dragging = false;
                        }
                    } else if lmb_pressed {
                        if let Some(pos) = ptr_pos {
                            if text_rect.contains(pos) {
                                // Снимаем фокус с поля поиска, чтобы Ctrl+C работал по тексту
                                vctx.memory_mut(|m| {
                                    if let Some(fid) = m.focused() {
                                        m.surrender_focus(fid);
                                    }
                                });
                                if let Some(byte) = tab.pos_to_file_byte(
                                    ui,
                                    &font,
                                    pos,
                                    text_rect,
                                    row_h,
                                    visible_rows,
                                ) {
                                    if shift_held && tab.sel_anchor.is_some() {
                                        tab.sel_caret = Some(byte);
                                    } else {
                                        tab.sel_anchor = Some(byte);
                                        tab.sel_caret = Some(byte);
                                    }
                                    tab.is_dragging = true;
                                }
                            }
                        }
                    }

                    // Колесо мыши (работает и просто так, и ПРИ ЗАЖАТОЙ ЛКМ во время выделения!)
                    let hovered_text = ptr_pos.is_some_and(|p| text_rect.contains(p));
                    if hovered_text || tab.is_dragging {
                        if shift_held && wheel_y.abs() > 0.5 {
                            tab.h_scroll_px = (tab.h_scroll_px - wheel_y * 1.5).clamp(0.0, max_h_scroll);
                        } else if wheel_x.abs() > 0.5 {
                            tab.h_scroll_px = (tab.h_scroll_px - wheel_x * 1.5).clamp(0.0, max_h_scroll);
                        } else if wheel_y.abs() > 1.0 {
                            let lines_step = if wheel_y > 0.0 { -4 } else { 4 };
                            tab.scroll_lines_clamped(lines_step, visible_rows);
                        }
                    }

                    // Перетаскивание выделения (внутри окна + автопрокрутка при выходе за верх/низ/лево/право!)
                    if tab.is_dragging && lmb_down {
                        if let Some(pos) = ptr_pos {
                            if pos.y < text_rect.min.y {
                                let over = (text_rect.min.y - pos.y).clamp(4.0, 140.0);
                                let step = ((over / 18.0).ceil() as i32).clamp(1, 10);
                                tab.scroll_lines_clamped(-step, visible_rows);
                                vctx.request_repaint();
                            } else if pos.y > text_rect.max.y {
                                let over = (pos.y - text_rect.max.y).clamp(4.0, 140.0);
                                let step = ((over / 18.0).ceil() as i32).clamp(1, 10);
                                tab.scroll_lines_clamped(step, visible_rows);
                                vctx.request_repaint();
                            }
                            if pos.x < text_rect.min.x && tab.h_scroll_px > 0.0 {
                                let over = (text_rect.min.x - pos.x).clamp(4.0, 100.0);
                                tab.h_scroll_px = (tab.h_scroll_px - over * 0.4).max(0.0);
                                vctx.request_repaint();
                            } else if pos.x > text_rect.max.x && tab.h_scroll_px < max_h_scroll {
                                let over = (pos.x - text_rect.max.x).clamp(4.0, 100.0);
                                tab.h_scroll_px = (tab.h_scroll_px + over * 0.4).min(max_h_scroll);
                                vctx.request_repaint();
                            }

                            if let Some(byte) = tab.pos_to_file_byte(
                                ui,
                                &font,
                                pos,
                                text_rect,
                                row_h,
                                visible_rows,
                            ) {
                                tab.sel_caret = Some(byte);
                            }
                        }
                    }

                    // ── 2. Один вертикальный ползунок справа (пропорциональный размер как в Блокноте, НЕ сбрасывает sel_anchor!) ──
                    let visible_bytes: u64 = {
                        let shown = tab.lines.len().min(visible_rows);
                        if shown == 0 {
                            tab.file_size
                        } else {
                            let first_b = tab.lines[0].file_start;
                            let last_b = tab.lines[shown - 1].next_line_start;
                            if tab.byte_offset == 0 && shown < visible_rows && last_b >= tab.file_size
                            {
                                tab.file_size
                            } else {
                                last_b.saturating_sub(first_b).max(1)
                            }
                        }
                    };
                    let max_scroll_bytes = tab.file_size.saturating_sub(visible_bytes);
                    let v_thumb_ratio = if tab.file_size == 0 || max_scroll_bytes == 0 {
                        1.0_f32
                    } else {
                        (visible_bytes as f64 / tab.file_size as f64).clamp(0.0, 1.0) as f32
                    };
                    let thumb_h = (vbar_rect.height() * v_thumb_ratio)
                        .clamp(28.0_f32.min(vbar_rect.height()), vbar_rect.height());

                    let vbar_resp = ui.allocate_rect(vbar_rect, Sense::click_and_drag());
                    if (vbar_resp.clicked() || vbar_resp.dragged()) && max_scroll_bytes > 0 {
                        if let Some(pos) = vbar_resp.interact_pointer_pos() {
                            let track_span = (vbar_rect.height() - thumb_h).max(1.0);
                            let frac = ((pos.y - vbar_rect.min.y - thumb_h * 0.5) / track_span)
                                .clamp(0.0, 1.0);
                            if frac >= 0.995 {
                                tab.jump_to_end(visible_rows);
                            } else {
                                let target = (frac as f64 * max_scroll_bytes as f64) as u64;
                                tab.load_at(target, target == 0);
                                tab.clamp_to_bottom(visible_rows);
                            }
                        }
                    }
                    {
                        let p = ui.painter();
                        let bar_bg = Rect::from_center_size(
                            vbar_rect.center(),
                            vec2(6.0, vbar_rect.height()),
                        );
                        p.rect_filled(bar_bg, 3, th.surface);
                        let frac = if max_scroll_bytes > 0 {
                            (tab.byte_offset as f64 / max_scroll_bytes as f64).clamp(0.0, 1.0)
                                as f32
                        } else {
                            0.0
                        };
                        let thumb_y = vbar_rect.min.y + frac * (vbar_rect.height() - thumb_h);
                        let thumb = Rect::from_min_size(
                            pos2(vbar_rect.center().x - 3.5, thumb_y),
                            vec2(7.0, thumb_h),
                        );
                        p.rect_filled(
                            thumb,
                            3.5,
                            if vbar_resp.hovered() || vbar_resp.dragged() {
                                th.accent
                            } else {
                                blend(th.bg, th.fg, 0.48)
                            },
                        );
                    }

                    // ── 3. Один горизонтальный ползунок снизу (всегда видимый, ширина как в VS Code) ──
                    let hbar_resp = ui.allocate_rect(hbar_rect, Sense::click_and_drag());
                    let h_thumb_frac = (text_rect.width() / total_content_w).clamp(0.08, 1.0);
                    let h_thumb_w = (hbar_rect.width() * h_thumb_frac).max(28.0);
                    if (hbar_resp.clicked() || hbar_resp.dragged()) && max_h_scroll > 0.0 {
                        if let Some(pos) = hbar_resp.interact_pointer_pos() {
                            let track_span = (hbar_rect.width() - h_thumb_w).max(1.0);
                            let frac = ((pos.x - hbar_rect.min.x - h_thumb_w * 0.5) / track_span)
                                .clamp(0.0, 1.0);
                            tab.h_scroll_px = frac * max_h_scroll;
                        }
                    }
                    {
                        let p = ui.painter();
                        let bar_bg = Rect::from_center_size(
                            hbar_rect.center(),
                            vec2(hbar_rect.width(), 6.0),
                        );
                        p.rect_filled(bar_bg, 3, th.surface);
                        let h_frac = if max_h_scroll > 0.0 {
                            (tab.h_scroll_px / max_h_scroll).clamp(0.0, 1.0)
                        } else {
                            0.0
                        };
                        let thumb_x = hbar_rect.min.x + h_frac * (hbar_rect.width() - h_thumb_w);
                        let thumb = Rect::from_min_size(
                            pos2(thumb_x, hbar_rect.center().y - 3.5),
                            vec2(h_thumb_w, 7.0),
                        );
                        p.rect_filled(
                            thumb,
                            3.5,
                            if hbar_resp.hovered() || hbar_resp.dragged() {
                                th.accent
                            } else {
                                blend(th.bg, th.fg, 0.48)
                            },
                        );
                    }

                    // ── 4. Прямая пиксельно-точная отрисовка видимых строк, подсветки поиска и выделения через Galley ──
                    let p = ui.painter_at(text_rect);
                    let sel_range = tab.selection_range();
                    let sel_bg = th.accent.gamma_multiply(0.36);
                    let hl_bg = Color32::from_rgb(252, 196, 25).gamma_multiply(0.34);
                    let hl_q = &tab.highlight_query;

                    for (row_idx, line) in tab.lines.iter().take(visible_rows).enumerate() {
                        let y0 = text_rect.min.y + row_idx as f32 * row_h;
                        let base_x = text_rect.min.x + 6.0 - tab.h_scroll_px;
                        let galley = ui.fonts(|f| {
                            f.layout_no_wrap(line.text.clone(), font.clone(), th.fg)
                        });
                        let text_y = y0 + (row_h - galley.rect.height()) * 0.5;

                        // Пиксельно-точная подсветка выделения `[sel_lo..sel_hi]` на этой строке
                        if let Some((sel_lo, sel_hi)) = sel_range {
                            if sel_hi > line.file_start && sel_lo < line.next_line_start {
                                let c0 = if sel_lo <= line.file_start {
                                    0
                                } else {
                                    file_byte_to_col_char(line, sel_lo)
                                };
                                let line_chars = line.text.chars().count();
                                let c1 = if sel_hi >= line.file_end {
                                    line_chars
                                } else {
                                    file_byte_to_col_char(line, sel_hi)
                                };
                                let x0 = base_x
                                    + galley
                                        .pos_from_cursor(&galley.from_ccursor(text::CCursor::new(c0)))
                                        .min
                                        .x;
                                let x1 = base_x
                                    + galley
                                        .pos_from_cursor(&galley.from_ccursor(text::CCursor::new(c1)))
                                        .min
                                        .x;
                                if x1 > x0 {
                                    p.rect_filled(
                                        Rect::from_min_max(pos2(x0, y0), pos2(x1, y0 + row_h)),
                                        2.0,
                                        sel_bg,
                                    );
                                }
                            }
                        }

                        // Пиксельно-точная подсветка совпадений поиска
                        if !hl_q.is_empty() {
                            let lower = line.text.to_lowercase();
                            if lower.len() == line.text.len() {
                                let mut last = 0usize;
                                while let Some(rel) = lower[last..].find(hl_q.as_str()) {
                                    let hit = last + rel;
                                    let end = hit + hl_q.len();
                                    if line.text.is_char_boundary(hit)
                                        && line.text.is_char_boundary(end)
                                    {
                                        let c0 = line.text[..hit].chars().count();
                                        let c1 = c0 + line.text[hit..end].chars().count();
                                        let x0 = base_x
                                            + galley
                                                .pos_from_cursor(
                                                    &galley.from_ccursor(text::CCursor::new(c0)),
                                                )
                                                .min
                                                .x;
                                        let x1 = base_x
                                            + galley
                                                .pos_from_cursor(
                                                    &galley.from_ccursor(text::CCursor::new(c1)),
                                                )
                                                .min
                                                .x;
                                        p.rect_filled(
                                            Rect::from_min_max(pos2(x0, y0), pos2(x1, y0 + row_h)),
                                            2.0,
                                            hl_bg,
                                        );
                                        last = end;
                                    } else {
                                        break;
                                    }
                                }
                            }
                        }

                        // Текст строки (тем же самым Galley!)
                        p.galley(pos2(base_x, text_y), galley, th.fg);
                    }
                });
        });
    }
}
