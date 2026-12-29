use crate::formats::RecordKind;
use crate::splitter::exe_dir;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[allow(dead_code)]
pub struct ReportData {
    pub total_lines: u64,
    pub duplicates: u64,
    pub remove_duplicates: bool,
    pub counts: [u64; RecordKind::COUNT],
    pub enabled_kinds: [bool; RecordKind::COUNT],
    pub speed: u64,
    pub elapsed_secs: u64,
    pub files_done: u64,
    pub output_folder_name: String,
}

fn format_num(n: u64) -> String {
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

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

pub fn build_caption(r: &ReportData) -> String {
    let mut out = String::new();
    out.push_str("<b>Разделение базы</b>\n\n");
    out.push_str(&format!("Обработано: {}\n", format_num(r.total_lines)));
    if r.remove_duplicates {
        out.push_str(&format!("Удалено дублей: {}\n", format_num(r.duplicates)));
    }

    let order = [
        RecordKind::UrlLogPass,
        RecordKind::UrlMailPass,
        RecordKind::UrlNumPass,
        RecordKind::IpPortLogPass,
        RecordKind::LogPass,
        RecordKind::MailPass,
        RecordKind::NumPass,
        RecordKind::Unknown,
    ];

    let mut any_kind = false;
    for kind in order {
        let idx = kind.index();
        if r.enabled_kinds[idx] {
            if !any_kind {
                out.push('\n');
                any_kind = true;
            }
            out.push_str(&format!("{}: {}\n", kind.label(), format_num(r.counts[idx])));
        }
    }

    if !r.output_folder_name.is_empty() {
        out.push_str(&format!(
            "\nПапка с результатом: <code>{}</code>",
            escape_html(&r.output_folder_name)
        ));
    }
    out.trim_end().to_string()
}

pub struct SearchReportData {
    pub total_lines: u64,
    pub matched_lines: u64,
    pub duplicates: u64,
    pub remove_duplicates: bool,
    pub hits: Vec<(String, u64)>,
    pub output_folder_name: String,
}

fn plural_queries_ru(n: usize) -> &'static str {
    let m100 = n % 100;
    let m10 = n % 10;
    if (11..=14).contains(&m100) {
        "запросов"
    } else if m10 == 1 {
        "запрос"
    } else if (2..=4).contains(&m10) {
        "запроса"
    } else {
        "запросов"
    }
}

pub fn build_search_caption(r: &SearchReportData) -> String {
    let mut out = String::new();
    out.push_str("<b>Поиск по URL</b>\n\n");
    out.push_str(&format!("Обработано: {}\n", format_num(r.total_lines)));
    out.push_str(&format!("Найдено: {}\n", format_num(r.matched_lines)));
    if r.remove_duplicates {
        out.push_str(&format!("Удалено дублей: {}\n", format_num(r.duplicates)));
    }

    let footer = if !r.output_folder_name.is_empty() {
        format!(
            "\nПапка с результатом: <code>{}</code>",
            escape_html(&r.output_folder_name)
        )
    } else {
        String::new()
    };

    // Telegram ограничивает подпись к фото 1024 символами — вмещаем максимум запросов
    const TG_CAPTION_LIMIT: usize = 1000;
    if !r.hits.is_empty() {
        out.push('\n');
        let reserve = footer.chars().count() + 36;
        let mut shown = 0usize;
        for (label, cnt) in &r.hits {
            let line = format!("{}: {}\n", escape_html(label), format_num(*cnt));
            if out.chars().count() + line.chars().count() + reserve > TG_CAPTION_LIMIT {
                break;
            }
            out.push_str(&line);
            shown += 1;
        }
        let left = r.hits.len().saturating_sub(shown);
        if left > 0 {
            out.push_str(&format!("…и ещё {left} {}\n", plural_queries_ru(left)));
        }
    }

    if !footer.is_empty() {
        out.push_str(&footer);
    }
    out.trim_end().to_string()
}

pub struct PasswordReportData {
    pub total_lines: u64,
    pub unique_passwords: u64,
    pub popular_count: u64,
    pub min_count: u64,
    pub top: Vec<(String, u64)>,
    pub output_folder_name: String,
}

pub fn build_password_caption(r: &PasswordReportData) -> String {
    let mut out = String::new();
    out.push_str("<b>Поиск паролей</b>\n\n");
    out.push_str(&format!("Обработано: {}\n", format_num(r.total_lines)));
    out.push_str(&format!(
        "Популярных (от {}): {}\n",
        format_num(r.min_count),
        format_num(r.popular_count)
    ));

    let footer = if !r.output_folder_name.is_empty() {
        format!(
            "\nПапка с результатом: <code>{}</code>",
            escape_html(&r.output_folder_name)
        )
    } else {
        String::new()
    };

    const TG_CAPTION_LIMIT: usize = 1000;
    if !r.top.is_empty() {
        out.push('\n');
        let reserve = footer.chars().count() + 16;
        for (pass, cnt) in &r.top {
            let line = format!(
                "<code>{}</code> — {}\n",
                escape_html(pass),
                format_num(*cnt)
            );
            if out.chars().count() + line.chars().count() + reserve > TG_CAPTION_LIMIT {
                break;
            }
            out.push_str(&line);
        }
    }
    if !footer.is_empty() {
        out.push_str(&footer);
    }
    out.trim_end().to_string()
}

/// Рендерит аккуратную карточку-отчёт в PNG (нативный Windows GDI + Segoe UI, без скриншота окна).
#[cfg(target_os = "windows")]
pub fn render_report_png(r: &ReportData) -> Vec<u8> {
    let mut cards: Vec<(String, String, &str, (u8, u8, u8))> = Vec::new();
    cards.push((
        "Обработано".into(),
        format_num(r.total_lines),
        crate::svg_icons::SVG_FILE,
        (34, 139, 230),
    ));
    if r.remove_duplicates {
        cards.push((
            "Удалено дублей".into(),
            format_num(r.duplicates),
            crate::svg_icons::SVG_COPY,
            (252, 196, 25),
        ));
    }
    let kind_defs: [(RecordKind, &str, (u8, u8, u8)); 8] = [
        (RecordKind::UrlLogPass, crate::svg_icons::SVG_GLOBE, (81, 207, 102)),
        (RecordKind::UrlMailPass, crate::svg_icons::SVG_MAIL, (56, 217, 169)),
        (RecordKind::UrlNumPass, crate::svg_icons::SVG_PHONE, (177, 151, 252)),
        (RecordKind::IpPortLogPass, crate::svg_icons::SVG_GLOBE, (34, 139, 230)),
        (RecordKind::LogPass, crate::svg_icons::SVG_USER, (81, 207, 102)),
        (RecordKind::MailPass, crate::svg_icons::SVG_MAIL, (56, 217, 169)),
        (RecordKind::NumPass, crate::svg_icons::SVG_PHONE, (177, 151, 252)),
        (RecordKind::Unknown, crate::svg_icons::SVG_HELP, (255, 107, 107)),
    ];
    for (kind, svg_src, color) in kind_defs {
        let idx = kind.index();
        if r.enabled_kinds[idx] {
            cards.push((
                kind.label().to_string(),
                format_num(r.counts[idx]),
                svg_src,
                color,
            ));
        }
    }
    render_cards_png(&cards)
}

#[cfg(target_os = "windows")]
pub fn render_search_report_png(r: &SearchReportData) -> Vec<u8> {
    let mut cards: Vec<(String, String, &str, (u8, u8, u8))> = Vec::new();
    cards.push((
        "Обработано".into(),
        format_num(r.total_lines),
        crate::svg_icons::SVG_FILE,
        (34, 139, 230),
    ));
    cards.push((
        "Найдено".into(),
        format_num(r.matched_lines),
        crate::svg_icons::SVG_GLOBE,
        (81, 207, 102),
    ));
    if r.remove_duplicates {
        cards.push((
            "Удалено дублей".into(),
            format_num(r.duplicates),
            crate::svg_icons::SVG_COPY,
            (252, 196, 25),
        ));
        cards.push((
            "Запросов с хитами".into(),
            format_num(r.hits.len() as u64),
            crate::svg_icons::SVG_SPLIT,
            (56, 217, 169),
        ));
    }
    for (label, cnt) in r.hits.iter().take(6) {
        cards.push((
            label.clone(),
            format_num(*cnt),
            crate::svg_icons::SVG_GLOBE,
            (56, 217, 169),
        ));
    }
    render_cards_png(&cards)
}

#[cfg(target_os = "windows")]
pub fn render_password_report_png(r: &PasswordReportData) -> Vec<u8> {
    let mut cards: Vec<(String, String, &str, (u8, u8, u8))> = Vec::new();
    cards.push((
        "Обработано".into(),
        format_num(r.total_lines),
        crate::svg_icons::SVG_FILE,
        (34, 139, 230),
    ));
    cards.push((
        format!("Популярных (от {})", format_num(r.min_count)),
        format_num(r.popular_count),
        crate::svg_icons::SVG_USER,
        (81, 207, 102),
    ));
    cards.push((
        "Уникальных".into(),
        format_num(r.unique_passwords),
        crate::svg_icons::SVG_COPY,
        (252, 196, 25),
    ));
    if let Some((top_p, top_c)) = r.top.first() {
        let short: String = top_p.chars().take(18).collect();
        cards.push((
            format!("Топ-1: {short}"),
            format_num(*top_c),
            crate::svg_icons::SVG_SPLIT,
            (177, 151, 252),
        ));
    }
    render_cards_png(&cards)
}

pub struct GenericReportData {
    pub title: String,
    pub metrics: Vec<(String, String, (u8, u8, u8))>,
    pub extra_lines: Vec<String>,
    pub output_folder_name: String,
}

pub fn build_generic_caption(r: &GenericReportData) -> String {
    let mut lines = Vec::new();
    lines.push(format!("<b>{}</b>", escape_html(&r.title)));
    lines.push(String::new());
    for (k, v, _) in &r.metrics {
        lines.push(format!("{}: {}", escape_html(k), escape_html(v)));
    }
    if !r.extra_lines.is_empty() {
        lines.push(String::new());
        for l in r.extra_lines.iter().take(12) {
            lines.push(escape_html(l));
        }
    }
    if !r.output_folder_name.is_empty() {
        lines.push(String::new());
        lines.push(format!(
            "Папка с результатом: <code>{}</code>",
            escape_html(&r.output_folder_name)
        ));
    }
    lines.join("\n")
}

#[cfg(target_os = "windows")]
pub fn render_generic_report_png(r: &GenericReportData) -> Vec<u8> {
    let cards: Vec<(String, String, &str, (u8, u8, u8))> = r
        .metrics
        .iter()
        .map(|(k, v, col)| (k.clone(), v.clone(), crate::svg_icons::SVG_FILE, *col))
        .collect();
    if cards.is_empty() {
        return encode_rgba_png(2, 2, &[36u8; 16]);
    }
    render_cards_png(&cards)
}

#[cfg(not(target_os = "windows"))]
pub fn render_generic_report_png(_r: &GenericReportData) -> Vec<u8> {
    encode_rgba_png(2, 2, &[36u8; 16])
}

#[cfg(target_os = "windows")]
fn render_cards_png(cards: &[(String, String, &str, (u8, u8, u8))]) -> Vec<u8> {
    use std::ffi::c_void;

    #[repr(C)]
    struct BitmapInfoHeader {
        bi_size: u32,
        bi_width: i32,
        bi_height: i32,
        bi_planes: u16,
        bi_bit_count: u16,
        bi_compression: u32,
        bi_size_image: u32,
        bi_x_pels_per_meter: i32,
        bi_y_pels_per_meter: i32,
        bi_clr_used: u32,
        bi_clr_important: u32,
    }
    #[repr(C)]
    struct BitmapInfo {
        bmi_header: BitmapInfoHeader,
        bmi_colors: [u32; 1],
    }
    #[repr(C)]
    struct RectW {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    }

    #[link(name = "gdi32")]
    extern "system" {
        fn CreateCompatibleDC(hdc: *mut c_void) -> *mut c_void;
        fn DeleteDC(hdc: *mut c_void) -> i32;
        fn CreateDIBSection(
            hdc: *mut c_void,
            pbmi: *const BitmapInfo,
            usage: u32,
            ppv_bits: *mut *mut c_void,
            h_section: *mut c_void,
            offset: u32,
        ) -> *mut c_void;
        fn SelectObject(hdc: *mut c_void, h: *mut c_void) -> *mut c_void;
        fn DeleteObject(ho: *mut c_void) -> i32;
        fn SetBkMode(hdc: *mut c_void, mode: i32) -> i32;
        fn SetTextColor(hdc: *mut c_void, color: u32) -> u32;
        fn CreateFontW(
            c_height: i32,
            c_width: i32,
            c_escapement: i32,
            c_orientation: i32,
            c_weight: i32,
            b_italic: u32,
            b_underline: u32,
            b_strike_out: u32,
            i_char_set: u32,
            i_out_precision: u32,
            i_clip_precision: u32,
            i_quality: u32,
            i_pitch_and_family: u32,
            psz_face_name: *const u16,
        ) -> *mut c_void;
    }
    #[link(name = "user32")]
    extern "system" {
        fn DrawTextW(
            hdc: *mut c_void,
            lpch_text: *const u16,
            cch_text: i32,
            lprc: *mut RectW,
            format: u32,
        ) -> i32;
    }

    const fn rgb(r: u8, g: u8, b: u8) -> u32 {
        (r as u32) | ((g as u32) << 8) | ((b as u32) << 16)
    }

    fn blend_tuple(bg: (u8, u8, u8), fg: (u8, u8, u8), alpha: f32) -> (u8, u8, u8) {
        let mix = |a: u8, b: u8| -> u8 {
            ((a as f32) * (1.0 - alpha) + (b as f32) * alpha).round() as u8
        };
        (mix(bg.0, fg.0), mix(bg.1, fg.1), mix(bg.2, fg.2))
    }

    // Рендер в 2x HiDPI: сглаженные векторные карточки/SVG-иконки + чёткий 2x Segoe UI
    let width: i32 = 960;
    let pad: i32 = 26;
    let gap: i32 = 18;
    let card_h: i32 = 142;
    let rows = ((cards.len() + 1) / 2) as i32;
    let height: i32 = pad * 2 + rows * card_h + (rows - 1).max(0) * gap;
    let col_w = (width - pad * 2 - gap) / 2;

    let bg_col = (24u8, 24u8, 24u8);
    let card_bg = (34u8, 34u8, 34u8);
    let card_border = (62u8, 62u8, 62u8);

    // 1. Векторный антиалиасный слой (фон, скруглённые карточки, бейджи, SVG-иконки)
    let buf_w = width as usize;
    let buf_h = height as usize;
    let mut vec_rgba = vec![0u8; buf_w * buf_h * 4];
    for px in vec_rgba.chunks_exact_mut(4) {
        px[0] = bg_col.0;
        px[1] = bg_col.1;
        px[2] = bg_col.2;
        px[3] = 255;
    }

    for (i, (_, _, svg_src, color_tuple)) in cards.iter().enumerate() {
        let row = (i / 2) as i32;
        let col = (i % 2) as i32;
        let is_last_odd = i + 1 == cards.len() && cards.len() % 2 == 1;
        let left = if is_last_odd {
            pad
        } else {
            pad + col * (col_w + gap)
        };
        let card_w = if is_last_odd { width - pad * 2 } else { col_w };
        let top = pad + row * (card_h + gap);

        // Карточка с плавным скруглением и рамкой 2px (1px @ 2x)
        crate::svg_icons::draw_rounded_rect_aa(
            &mut vec_rgba,
            buf_w,
            buf_h,
            left as f32,
            top as f32,
            card_w as f32,
            card_h as f32,
            16.0,
            card_bg,
            Some((card_border, 1.8)),
        );

        // Мягкий цветной бейдж 48×48 под иконкой
        let bx = (left + 26) as f32;
        let by = (top + 22) as f32;
        let bsz = 48.0_f32;
        let badge_col = blend_tuple(card_bg, *color_tuple, 0.16);
        crate::svg_icons::draw_rounded_rect_aa(
            &mut vec_rgba,
            buf_w,
            buf_h,
            bx,
            by,
            bsz,
            bsz,
            11.0,
            badge_col,
            None,
        );

        // Векторная SVG-иконка 28×28 внутри бейджа с субпиксельным сглаживанием
        let icon_sz = 28.0_f32;
        let ix = bx + (bsz - icon_sz) * 0.5;
        let iy = by + (bsz - icon_sz) * 0.5;
        crate::svg_icons::draw_svg_icon_aa(
            &mut vec_rgba,
            buf_w,
            buf_h,
            svg_src,
            ix,
            iy,
            icon_sz,
            2.4,
            *color_tuple,
        );
    }

    // 2. Текстовый слой поверх векторного буфера через GDI Segoe UI @ 2x
    let bmi = BitmapInfo {
        bmi_header: BitmapInfoHeader {
            bi_size: std::mem::size_of::<BitmapInfoHeader>() as u32,
            bi_width: width,
            bi_height: -height,
            bi_planes: 1,
            bi_bit_count: 32,
            bi_compression: 0,
            bi_size_image: 0,
            bi_x_pels_per_meter: 0,
            bi_y_pels_per_meter: 0,
            bi_clr_used: 0,
            bi_clr_important: 0,
        },
        bmi_colors: [0],
    };

    let mut bits_ptr: *mut c_void = std::ptr::null_mut();
    let rgba = unsafe {
        let hdc = CreateCompatibleDC(std::ptr::null_mut());
        let hbm = CreateDIBSection(hdc, &bmi, 0, &mut bits_ptr, std::ptr::null_mut(), 0);
        let old_bm = SelectObject(hdc, hbm);
        SetBkMode(hdc, 1);

        // Копируем векторный буфер (RGBA -> BGRA) в DIB
        let pixel_count = buf_w * buf_h;
        let dib = std::slice::from_raw_parts_mut(bits_ptr as *mut u8, pixel_count * 4);
        for (dst, src) in dib.chunks_exact_mut(4).zip(vec_rgba.chunks_exact(4)) {
            dst[0] = src[2];
            dst[1] = src[1];
            dst[2] = src[0];
            dst[3] = 255;
        }

        let face_regular: Vec<u16> = "Segoe UI\0".encode_utf16().collect();
        let face_semi: Vec<u16> = "Segoe UI Semibold\0".encode_utf16().collect();

        let make_font = |px: i32, weight: i32, semi: bool| -> *mut c_void {
            CreateFontW(
                -px,
                0,
                0,
                0,
                weight,
                0,
                0,
                0,
                1,
                0,
                0,
                4, // ANTIALIASED_QUALITY
                0,
                if semi {
                    face_semi.as_ptr()
                } else {
                    face_regular.as_ptr()
                },
            )
        };

        let f_label = make_font(28, 400, false);
        let f_num = make_font(42, 600, true);

        let draw_txt = |font: *mut c_void, color: u32, text: &str, mut rect: RectW, flags: u32| {
            let old_f = SelectObject(hdc, font);
            SetTextColor(hdc, color);
            let wide: Vec<u16> = text.encode_utf16().collect();
            DrawTextW(hdc, wide.as_ptr(), wide.len() as i32, &mut rect, flags);
            SelectObject(hdc, old_f);
        };

        for (i, (title, value, _, _)) in cards.iter().enumerate() {
            let row = (i / 2) as i32;
            let col = (i % 2) as i32;
            let is_last_odd = i + 1 == cards.len() && cards.len() % 2 == 1;
            let left = if is_last_odd {
                pad
            } else {
                pad + col * (col_w + gap)
            };
            let right = if is_last_odd {
                width - pad
            } else {
                left + col_w
            };
            let top = pad + row * (card_h + gap);
            let bottom = top + card_h;

            let bx = left + 26;
            let by = top + 22;
            let bsz = 48;

            // Подпись категории справа от иконки
            draw_txt(
                f_label,
                rgb(160, 160, 160),
                title,
                RectW {
                    left: bx + bsz + 18,
                    top: by + 6,
                    right: right - 22,
                    bottom: by + bsz,
                },
                0x0020,
            );

            // Крупное число ровно под иконкой
            draw_txt(
                f_num,
                rgb(242, 242, 242),
                value,
                RectW {
                    left: bx + 2,
                    top: top + 80,
                    right: right - 22,
                    bottom: bottom - 14,
                },
                0x0020,
            );
        }

        let src = std::slice::from_raw_parts(bits_ptr as *const u8, pixel_count * 4);
        let mut out = Vec::with_capacity(pixel_count * 4);
        for px in src.chunks_exact(4) {
            out.push(px[2]);
            out.push(px[1]);
            out.push(px[0]);
            out.push(255);
        }

        DeleteObject(f_label);
        DeleteObject(f_num);
        SelectObject(hdc, old_bm);
        DeleteObject(hbm);
        DeleteDC(hdc);
        out
    };

    encode_rgba_png(width as u32, height as u32, &rgba)
}

#[cfg(not(target_os = "windows"))]
pub fn render_report_png(_r: &ReportData) -> Vec<u8> {
    encode_rgba_png(2, 2, &[36u8; 16])
}

#[cfg(not(target_os = "windows"))]
pub fn render_search_report_png(_r: &SearchReportData) -> Vec<u8> {
    encode_rgba_png(2, 2, &[36u8; 16])
}

#[cfg(not(target_os = "windows"))]
pub fn render_password_report_png(_r: &PasswordReportData) -> Vec<u8> {
    encode_rgba_png(2, 2, &[36u8; 16])
}

/// Кодирует RGBA-пиксели в валидный несжатый PNG без внешних зависимостей.
pub fn encode_rgba_png(width: u32, height: u32, rgba: &[u8]) -> Vec<u8> {
    fn crc32(data: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for &b in data {
            crc ^= b as u32;
            for _ in 0..8 {
                if (crc & 1) != 0 {
                    crc = (crc >> 1) ^ 0xEDB8_8320;
                } else {
                    crc >>= 1;
                }
            }
        }
        !crc
    }

    fn push_chunk(out: &mut Vec<u8>, tag: &[u8; 4], payload: &[u8]) {
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        let start = out.len();
        out.extend_from_slice(tag);
        out.extend_from_slice(payload);
        let crc = crc32(&out[start..]);
        out.extend_from_slice(&crc.to_be_bytes());
    }

    // Сырые строки PNG: 1 байт фильтра (0) + width * 4 байт RGBA
    let row_len = (width as usize) * 4;
    let mut raw = Vec::with_capacity((row_len + 1) * (height as usize));
    for y in 0..(height as usize) {
        raw.push(0u8);
        let start = y * row_len;
        raw.extend_from_slice(&rgba[start..start + row_len]);
    }

    // Оборачиваем в zlib-поток (stored blocks, без сжатия — мгновенно и 100% валидно)
    let mut zlib = Vec::with_capacity(raw.len() + 64);
    zlib.push(0x78);
    zlib.push(0x01);
    let mut pos = 0usize;
    while pos < raw.len() {
        let chunk_len = (raw.len() - pos).min(65535);
        let is_last = pos + chunk_len == raw.len();
        zlib.push(if is_last { 0x01 } else { 0x00 });
        let len_u16 = chunk_len as u16;
        zlib.extend_from_slice(&len_u16.to_le_bytes());
        zlib.extend_from_slice(&(!len_u16).to_le_bytes());
        zlib.extend_from_slice(&raw[pos..pos + chunk_len]);
        pos += chunk_len;
    }
    // Adler-32
    let mut s1 = 1u32;
    let mut s2 = 0u32;
    for &b in &raw {
        s1 = (s1 + b as u32) % 65521;
        s2 = (s2 + s1) % 65521;
    }
    zlib.extend_from_slice(&((s2 << 16) | s1).to_be_bytes());

    let mut png = Vec::with_capacity(zlib.len() + 128);
    png.extend_from_slice(b"\x89PNG\r\n\x1a\n");

    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.push(8); // bit depth
    ihdr.push(6); // RGBA
    ihdr.push(0); // compression
    ihdr.push(0); // filter
    ihdr.push(0); // interlace
    push_chunk(&mut png, b"IHDR", &ihdr);
    push_chunk(&mut png, b"IDAT", &zlib);
    push_chunk(&mut png, b"IEND", &[]);
    png
}

fn run_curl(args: &[String], cwd: Option<&std::path::Path>) -> Result<(), String> {
    let mut cmd = Command::new("curl.exe");
    cmd.args(args);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    #[cfg(target_os = "windows")]
    cmd.creation_flags(CREATE_NO_WINDOW);

    let output = cmd
        .output()
        .map_err(|e| format!("Не удалось запустить curl.exe: {e}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !output.status.success() {
        return Err(format!("Ошибка сети: {}", stderr.trim()));
    }
    if stdout.contains("\"ok\":true") {
        Ok(())
    } else {
        // Пытаемся извлечь description из ответа Telegram API
        if let Some(pos) = stdout.find("\"description\":\"") {
            let rest = &stdout[pos + 15..];
            if let Some(end) = rest.find('"') {
                return Err(format!("Telegram: {}", &rest[..end]));
            }
        }
        Err(format!("Ответ Telegram: {}", stdout.trim()))
    }
}

pub fn send_test_message(token: &str, chat_id: &str) -> Result<(), String> {
    let token = token.trim();
    let chat_id = chat_id.trim();
    if token.is_empty() || chat_id.is_empty() {
        return Err("Укажите Bot Token и User ID".into());
    }
    let url = format!("https://api.telegram.org/bot{token}/sendMessage");
    let args = vec![
        "-sS".into(),
        "-m".into(),
        "15".into(),
        url,
        "-d".into(),
        format!("chat_id={chat_id}"),
        "-d".into(),
        "parse_mode=HTML".into(),
        "--data-urlencode".into(),
        "text=<b>ULP Worker</b>\nПодключение к Telegram работает.".into(),
    ];
    run_curl(&args, None)
}

pub fn send_report(
    token: &str,
    chat_id: &str,
    caption: &str,
    png_bytes: Option<&[u8]>,
) -> Result<(), String> {
    let token = token.trim();
    let chat_id = chat_id.trim();
    if token.is_empty() || chat_id.is_empty() {
        return Err("Не задан Bot Token или User ID".into());
    }

    if let Some(png) = png_bytes {
        static TG_IMG_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = TG_IMG_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let fname = format!("tg_report_{}_{}.png", std::process::id(), seq);
        let temp_dir = exe_dir().join("temp");
        let _ = fs::create_dir_all(&temp_dir);
        let img_path: PathBuf = temp_dir.join(&fname);
        fs::write(&img_path, png).map_err(|e| format!("Ошибка записи скриншота: {e}"))?;

        let url = format!("https://api.telegram.org/bot{token}/sendPhoto");
        let args = vec![
            "-sS".into(),
            "-m".into(),
            "25".into(),
            url,
            "--form-string".into(),
            format!("chat_id={chat_id}"),
            "--form-string".into(),
            "parse_mode=HTML".into(),
            "--form-string".into(),
            format!("caption={caption}"),
            "-F".into(),
            format!("photo=@{fname}"),
        ];
        let res = run_curl(&args, Some(&temp_dir));
        let _ = fs::remove_file(&img_path);
        let _ = fs::remove_dir(&temp_dir);
        return res;
    }

    let url = format!("https://api.telegram.org/bot{token}/sendMessage");
    let args = vec![
        "-sS".into(),
        "-m".into(),
        "15".into(),
        url,
        "-d".into(),
        format!("chat_id={chat_id}"),
        "-d".into(),
        "parse_mode=HTML".into(),
        "--data-urlencode".into(),
        format!("text={caption}"),
    ];
    run_curl(&args, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caption_omits_disabled_kinds() {
        let mut enabled = [false; RecordKind::COUNT];
        enabled[RecordKind::UrlLogPass.index()] = true;
        enabled[RecordKind::UrlMailPass.index()] = true;
        let mut counts = [0u64; RecordKind::COUNT];
        counts[RecordKind::UrlLogPass.index()] = 1000;
        counts[RecordKind::UrlMailPass.index()] = 2000;
        counts[RecordKind::NumPass.index()] = 500;

        let cap = build_caption(&ReportData {
            total_lines: 5000,
            duplicates: 120,
            remove_duplicates: true,
            counts,
            enabled_kinds: enabled,
            speed: 1_500_000,
            elapsed_secs: 65,
            files_done: 2,
            output_folder_name: "split_29.12.2026_00.31.00".into(),
        });
        assert!(cap.contains("<b>Разделение базы</b>"));
        assert!(cap.contains("url:log:pass: 1 000"));
        assert!(cap.contains("url:mail:pass: 2 000"));
        assert!(cap.contains("Папка с результатом: <code>split_29.12.2026_00.31.00</code>"));
        assert!(!cap.contains("num:pass"));
        assert!(!cap.contains("unknown"));
    }

    #[test]
    fn encodes_valid_png_signature() {
        let png = encode_rgba_png(2, 2, &[255u8; 16]);
        assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n");
        assert!(png.ends_with(b"IEND\xae\x42\x60\x82"));
    }

    #[test]
    #[ignore]
    fn verify_all_8_telegram_reports() {
        let cfg_text = fs::read_to_string(r"target\release\config.cfg")
            .or_else(|_| fs::read_to_string(r"target\release\ulp_theme.cfg"))
            .unwrap_or_default();
        let mut token = String::new();
        let mut chat_id = String::new();
        for line in cfg_text.lines() {
            if let Some((k, v)) = line.split_once('=') {
                if k.trim() == "tg_token" {
                    token = v.trim().to_string();
                } else if k.trim() == "tg_chat_id" {
                    chat_id = v.trim().to_string();
                }
            }
        }
        assert!(!token.is_empty() && !chat_id.is_empty(), "tg credentials missing");

        // 1. Разделение базы
        let mut counts = [0u64; RecordKind::COUNT];
        counts[RecordKind::UrlLogPass.index()] = 12345;
        counts[RecordKind::UrlMailPass.index()] = 23456;
        let r1 = ReportData {
            total_lines: 50_000,
            duplicates: 1200,
            remove_duplicates: true,
            counts,
            enabled_kinds: [true; RecordKind::COUNT],
            speed: 2_400_000,
            elapsed_secs: 1,
            files_done: 1,
            output_folder_name: "test_split".into(),
        };
        send_report(&token, &chat_id, &build_caption(&r1), Some(&render_report_png(&r1))).unwrap();

        // 2. Поиск по URL
        let r2 = SearchReportData {
            total_lines: 50_000,
            matched_lines: 340,
            duplicates: 12,
            remove_duplicates: true,
            hits: vec![("roblox.com".into(), 210), ("port:22".into(), 130)],
            output_folder_name: "test_search".into(),
        };
        send_report(&token, &chat_id, &build_search_caption(&r2), Some(&render_search_report_png(&r2))).unwrap();

        // 3. Поиск паролей
        let r3 = PasswordReportData {
            total_lines: 50_000,
            unique_passwords: 18_000,
            popular_count: 15,
            min_count: 100,
            top: vec![("123456".into(), 420), ("qwerty".into(), 250)],
            output_folder_name: "test_passwords".into(),
        };
        send_report(&token, &chat_id, &build_password_caption(&r3), Some(&render_password_report_png(&r3))).unwrap();

        // 4-8. Счётчик доменов, AntiPublic, Склейщик, Удаление дублей, Разделитель файлов
        let generics = [
            GenericReportData {
                title: "Счётчик доменов".into(),
                metrics: vec![
                    ("Обработано строк".into(), "50 000".into(), (34, 139, 230)),
                    ("Найдено записей".into(), "41 200".into(), (81, 207, 102)),
                    ("Уникальных доменов".into(), "3 400".into(), (177, 151, 252)),
                ],
                extra_lines: vec!["roblox.com — 1 200".into(), "example.org — 850".into()],
                output_folder_name: "test_domains".into(),
            },
            GenericReportData {
                title: "Локальный AntiPublic".into(),
                metrics: vec![
                    ("Проверено строк".into(), "50 000".into(), (34, 139, 230)),
                    ("Приват (уникальные)".into(), "12 500 (25.0%)".into(), (81, 207, 102)),
                    ("Паблик (совпадения)".into(), "37 500".into(), (252, 196, 25)),
                    ("В главной базе".into(), "1 000 000".into(), (177, 151, 252)),
                ],
                extra_lines: vec![],
                output_folder_name: "test_antipublic".into(),
            },
            GenericReportData {
                title: "Склейщик".into(),
                metrics: vec![
                    ("Уникальных строк".into(), "85 000".into(), (81, 207, 102)),
                    ("Удалено дублей".into(), "15 000".into(), (252, 196, 25)),
                    ("Обработано файлов".into(), "3".into(), (34, 139, 230)),
                ],
                extra_lines: vec![],
                output_folder_name: "test_joined".into(),
            },
            GenericReportData {
                title: "Удаление дублей".into(),
                metrics: vec![
                    ("Уникальных строк".into(), "42 000".into(), (81, 207, 102)),
                    ("Удалено дублей".into(), "8 000".into(), (252, 196, 25)),
                    ("Обработано файлов".into(), "1".into(), (34, 139, 230)),
                ],
                extra_lines: vec![],
                output_folder_name: "test_dedup".into(),
            },
            GenericReportData {
                title: "Разделитель файлов".into(),
                metrics: vec![
                    ("Уникальных строк".into(), "120 000".into(), (81, 207, 102)),
                    ("Удалено дублей".into(), "4 500".into(), (252, 196, 25)),
                    ("Создано частей".into(), "3".into(), (34, 139, 230)),
                ],
                extra_lines: vec![],
                output_folder_name: "test_chunks".into(),
            },
        ];
        for g in &generics {
            send_report(&token, &chat_id, &build_generic_caption(g), Some(&render_generic_report_png(g)))
                .unwrap_or_else(|e| panic!("Failed sending {}: {e}", g.title));
            println!("[TG OK] {}", g.title);
        }
    }

    #[test]
    #[ignore]
    fn verify_telegram_photo_send() {
        let cfg_text = fs::read_to_string(r"target\release\config.cfg")
            .or_else(|_| fs::read_to_string(r"target\release\ulp_theme.cfg"))
            .unwrap_or_default();
        let mut token = String::new();
        let mut chat_id = String::new();
        for line in cfg_text.lines() {
            if let Some((k, v)) = line.split_once('=') {
                if k.trim() == "tg_token" {
                    token = v.trim().to_string();
                } else if k.trim() == "tg_chat_id" {
                    chat_id = v.trim().to_string();
                }
            }
        }
        assert!(!token.is_empty() && !chat_id.is_empty(), "tg credentials not found in ulp_theme.cfg");

        let base_file = PathBuf::from(r"D:\!Test\FORLOLZ\ULP worker v2\BASES\mix 23.11 #2745.txt");
        let tmp_out = std::env::temp_dir().join("ulp_tg_verify");
        let _ = fs::remove_dir_all(&tmp_out);
        fs::create_dir_all(&tmp_out).unwrap();

        let progress = crate::splitter::SplitProgress::new();
        let enabled = [true; RecordKind::COUNT];
        crate::splitter::start_split_job(
            crate::splitter::SplitConfig {
                input_paths: vec![base_file],
                output_dir: Some(tmp_out.clone()),
                enabled_kinds: enabled,
                use_colon: true,
                use_pipe: true,
                custom_formats: Vec::new(),
                remove_duplicates: true,
                sort_by_length: false,
                remove_space_logins: false,
                normalize_phones: false,
                filter_rules: crate::formats::FilterRules::default(),
                flush_every: 100_000,
                threads: 6,
            },
            std::sync::Arc::clone(&progress),
            || {},
        );
        while !progress.done.load(std::sync::atomic::Ordering::Acquire) {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }

        let mut counts = [0u64; RecordKind::COUNT];
        for i in 0..RecordKind::COUNT {
            counts[i] = progress.counts[i].load(std::sync::atomic::Ordering::Relaxed);
        }
        let report = ReportData {
            total_lines: progress.total_lines.load(std::sync::atomic::Ordering::Relaxed),
            duplicates: progress.duplicates.load(std::sync::atomic::Ordering::Relaxed),
            remove_duplicates: true,
            counts,
            enabled_kinds: enabled,
            speed: progress.lines_per_sec(),
            elapsed_secs: progress.active_elapsed_ms() / 1000,
            files_done: progress.files_done.load(std::sync::atomic::Ordering::Relaxed),
            output_folder_name: "split_29.12.2026_00.44.00".into(),
        };
        let caption = build_caption(&report);
        let png = render_report_png(&report);
        let _ = fs::write("_tg_card_preview.png", &png);
        let res = send_report(&token, &chat_id, &caption, Some(&png));
        let _ = fs::remove_dir_all(&tmp_out);
        assert!(res.is_ok(), "send_report failed: {:?}", res);
        println!("TELEGRAM SEND PHOTO OK! png_bytes={}", png.len());
    }
}
