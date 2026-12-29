use eframe::egui::{self, *};
use std::path::PathBuf;

pub const BLUE: Color32 = Color32::from_rgb(34, 139, 230);
pub const BLUE_DARK: Color32 = Color32::from_rgb(25, 113, 194);

pub fn gray(n: u8) -> Color32 {
    Color32::from_gray(n)
}

pub fn blend(a: Color32, b: Color32, t: f32) -> Color32 {
    Color32::from(egui::Rgba::from(a) * (1.0 - t) + egui::Rgba::from(b) * t)
}

pub fn medium(s: &str, size: f32) -> RichText {
    RichText::new(s).font(FontId::new(size, FontFamily::Name("medium".into())))
}

pub fn contrast_text(bg: Color32) -> Color32 {
    let lum = 0.2126 * (bg.r() as f32 / 255.0)
        + 0.7152 * (bg.g() as f32 / 255.0)
        + 0.0722 * (bg.b() as f32 / 255.0);
    if lum > 0.56 {
        Color32::from_rgb(16, 17, 19)
    } else {
        Color32::WHITE
    }
}

pub fn color_to_hex(c: Color32) -> String {
    format!("#{:02X}{:02X}{:02X}", c.r(), c.g(), c.b())
}

pub fn parse_hex_color(s: &str) -> Option<Color32> {
    let hex = s.trim().trim_start_matches('#');
    if hex.len() != 6 {
        return None;
    }
    let r = u8::from_str_radix(&hex[0..2], 16).ok()?;
    let g = u8::from_str_radix(&hex[2..4], 16).ok()?;
    let b = u8::from_str_radix(&hex[4..6], 16).ok()?;
    Some(Color32::from_rgb(r, g, b))
}

pub fn max_cpu_threads() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(1, 64)
}

#[derive(Clone, PartialEq)]
pub struct ThemeOverrides {
    pub dark: bool,
    pub use_colon: bool,
    pub use_pipe: bool,
    pub bg: Option<Color32>,
    pub surface: Option<Color32>,
    pub fg: Option<Color32>,
    pub accent: Option<Color32>,
    pub button: Option<Color32>,
    pub flush_every: u64,
    pub threads: usize,
    pub sort_by_length: bool,
    pub remove_space_logins: bool,
    pub normalize_phones: bool,
    pub tg_enabled: bool,
    pub tg_token: String,
    pub tg_chat_id: String,
    pub output_dir: String,
    pub open_folder_on_done: bool,
    pub sound_on_done: bool,
    // Настройки модулей (сохраняются в [modules] в config.cfg)
    pub active_tool: u8,
    pub enabled_kinds: [bool; 8],
    pub remove_duplicates: bool,
    pub search_queries: String,
    pub search_export_pairs: bool,
    pub pass_min_count: u64,
    pub pass_case_insensitive: bool,
    pub dom_stats_mode: u8,
    pub ap_dedup_private: bool,
    pub ap_save_public: bool,
    pub ap_append_to_base: bool,
    pub join_shuffle: bool,
    pub dedup_overwrite: bool,
    pub chunk_mode: u8,
    pub chunk_limit: u64,
}

impl Default for ThemeOverrides {
    fn default() -> Self {
        Self {
            dark: true,
            use_colon: true,
            use_pipe: true,
            bg: None,
            surface: None,
            fg: None,
            accent: None,
            button: None,
            flush_every: 100_000,
            threads: max_cpu_threads(),
            sort_by_length: false,
            remove_space_logins: false,
            normalize_phones: false,
            tg_enabled: false,
            tg_token: String::new(),
            tg_chat_id: String::new(),
            output_dir: String::new(),
            open_folder_on_done: false,
            sound_on_done: false,
            active_tool: 0,
            enabled_kinds: [true; 8],
            remove_duplicates: true,
            search_queries: String::new(),
            search_export_pairs: true,
            pass_min_count: 100,
            pass_case_insensitive: false,
            dom_stats_mode: 0,
            ap_dedup_private: true,
            ap_save_public: false,
            ap_append_to_base: false,
            join_shuffle: false,
            dedup_overwrite: false,
            chunk_mode: 0,
            chunk_limit: 100,
        }
    }
}

impl ThemeOverrides {
    /// Возвращает базовую папку для сохранения результатов (или папку рядом с `.exe`, если не задана).
    pub fn resolved_output_base(&self) -> PathBuf {
        let t = self.output_dir.trim();
        if t.is_empty() {
            crate::splitter::exe_dir()
        } else {
            PathBuf::from(t)
        }
    }
}

pub fn unified_config_path() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            return dir.join("config.cfg");
        }
    }
    PathBuf::from("config.cfg")
}

fn legacy_theme_config_path() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            return dir.join("ulp_theme.cfg");
        }
    }
    PathBuf::from("ulp_theme.cfg")
}

fn escape_cfg_multiline(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => {}
            _ => out.push(ch),
        }
    }
    out
}

fn unescape_cfg_multiline(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('\\') => out.push('\\'),
                Some('n') => out.push('\n'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

pub fn parse_theme_overrides_str(content: &str) -> ThemeOverrides {
    let mut ov = ThemeOverrides::default();
    for line in content.lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let color = parse_hex_color(v);
        match k.trim() {
            "dark" => ov.dark = v.trim() != "0",
            "use_colon" => ov.use_colon = v.trim() != "0",
            "use_pipe" => ov.use_pipe = v.trim() != "0",
            "bg" => ov.bg = color,
            "surface" => ov.surface = color,
            "fg" => ov.fg = color,
            "accent" => ov.accent = color,
            "button" => ov.button = color,
            "flush_every" => {
                if let Ok(n) = v.trim().parse::<u64>() {
                    if n >= 1000 {
                        ov.flush_every = n;
                    }
                }
            }
            "threads" => {
                if let Ok(n) = v.trim().parse::<usize>() {
                    ov.threads = n.clamp(1, max_cpu_threads());
                }
            }
            "sort_by_length" => ov.sort_by_length = v.trim() == "1",
            "remove_space_logins" => ov.remove_space_logins = v.trim() == "1",
            "normalize_phones" => ov.normalize_phones = v.trim() == "1",
            "tg_enabled" => ov.tg_enabled = v.trim() == "1",
            "tg_token" => ov.tg_token = v.trim().to_string(),
            "tg_chat_id" => ov.tg_chat_id = v.trim().to_string(),
            "output_dir" => ov.output_dir = v.trim().to_string(),
            "open_folder_on_done" => ov.open_folder_on_done = v.trim() == "1",
            "sound_on_done" => ov.sound_on_done = v.trim() == "1",
            "active_tool" => {
                if let Ok(n) = v.trim().parse::<u8>() {
                    if n <= 7 {
                        ov.active_tool = n;
                    }
                }
            }
            "enabled_kinds" => {
                let bs = v.trim().as_bytes();
                if bs.len() == 8 {
                    for i in 0..8 {
                        ov.enabled_kinds[i] = bs[i] != b'0';
                    }
                }
            }
            "remove_duplicates" => ov.remove_duplicates = v.trim() != "0",
            "search_queries" => ov.search_queries = unescape_cfg_multiline(v),
            "search_export_pairs" => ov.search_export_pairs = v.trim() != "0",
            "pass_min_count" => {
                if let Ok(n) = v.trim().parse::<u64>() {
                    ov.pass_min_count = n.max(1);
                }
            }
            "pass_case_insensitive" => ov.pass_case_insensitive = v.trim() == "1",
            "dom_stats_mode" => ov.dom_stats_mode = if v.trim() == "1" { 1 } else { 0 },
            "ap_dedup_private" => ov.ap_dedup_private = v.trim() != "0",
            "ap_save_public" => ov.ap_save_public = v.trim() == "1",
            "ap_append_to_base" => ov.ap_append_to_base = v.trim() == "1",
            "join_shuffle" => ov.join_shuffle = v.trim() == "1",
            "dedup_overwrite" => ov.dedup_overwrite = v.trim() == "1",
            "chunk_mode" => ov.chunk_mode = if v.trim() == "1" { 1 } else { 0 },
            "chunk_limit" => {
                if let Ok(n) = v.trim().parse::<u64>() {
                    ov.chunk_limit = n.max(1);
                }
            }
            _ => {}
        }
    }
    ov
}

pub fn serialize_theme_overrides_str(ov: &ThemeOverrides) -> String {
    let mut out = String::new();
    out.push_str(&format!("dark={}\n", if ov.dark { "1" } else { "0" }));
    out.push_str(&format!(
        "use_colon={}\n",
        if ov.use_colon { "1" } else { "0" }
    ));
    out.push_str(&format!(
        "use_pipe={}\n",
        if ov.use_pipe { "1" } else { "0" }
    ));
    if let Some(c) = ov.bg {
        out.push_str(&format!("bg={}\n", color_to_hex(c)));
    }
    if let Some(c) = ov.surface {
        out.push_str(&format!("surface={}\n", color_to_hex(c)));
    }
    if let Some(c) = ov.fg {
        out.push_str(&format!("fg={}\n", color_to_hex(c)));
    }
    if let Some(c) = ov.accent {
        out.push_str(&format!("accent={}\n", color_to_hex(c)));
    }
    if let Some(c) = ov.button {
        out.push_str(&format!("button={}\n", color_to_hex(c)));
    }
    out.push_str(&format!("flush_every={}\n", ov.flush_every));
    out.push_str(&format!("threads={}\n", ov.threads));
    out.push_str(&format!(
        "sort_by_length={}\n",
        if ov.sort_by_length { "1" } else { "0" }
    ));
    out.push_str(&format!(
        "remove_space_logins={}\n",
        if ov.remove_space_logins { "1" } else { "0" }
    ));
    out.push_str(&format!(
        "normalize_phones={}\n",
        if ov.normalize_phones { "1" } else { "0" }
    ));
    out.push_str(&format!("tg_enabled={}\n", if ov.tg_enabled { "1" } else { "0" }));
    if !ov.tg_token.trim().is_empty() {
        out.push_str(&format!("tg_token={}\n", ov.tg_token.trim()));
    }
    if !ov.tg_chat_id.trim().is_empty() {
        out.push_str(&format!("tg_chat_id={}\n", ov.tg_chat_id.trim()));
    }
    if !ov.output_dir.trim().is_empty() {
        out.push_str(&format!("output_dir={}\n", ov.output_dir.trim()));
    }
    out.push_str(&format!(
        "open_folder_on_done={}\n",
        if ov.open_folder_on_done { "1" } else { "0" }
    ));
    out.push_str(&format!(
        "sound_on_done={}\n",
        if ov.sound_on_done { "1" } else { "0" }
    ));
    out.push_str("\n[modules]\n");
    out.push_str(&format!("active_tool={}\n", ov.active_tool));
    let kinds_str: String = ov
        .enabled_kinds
        .iter()
        .map(|&b| if b { '1' } else { '0' })
        .collect();
    out.push_str(&format!("enabled_kinds={kinds_str}\n"));
    out.push_str(&format!(
        "remove_duplicates={}\n",
        if ov.remove_duplicates { "1" } else { "0" }
    ));
    if !ov.search_queries.is_empty() {
        out.push_str(&format!(
            "search_queries={}\n",
            escape_cfg_multiline(&ov.search_queries)
        ));
    }
    out.push_str(&format!(
        "search_export_pairs={}\n",
        if ov.search_export_pairs { "1" } else { "0" }
    ));
    out.push_str(&format!("pass_min_count={}\n", ov.pass_min_count));
    out.push_str(&format!(
        "pass_case_insensitive={}\n",
        if ov.pass_case_insensitive { "1" } else { "0" }
    ));
    out.push_str(&format!("dom_stats_mode={}\n", ov.dom_stats_mode));
    out.push_str(&format!(
        "ap_dedup_private={}\n",
        if ov.ap_dedup_private { "1" } else { "0" }
    ));
    out.push_str(&format!(
        "ap_save_public={}\n",
        if ov.ap_save_public { "1" } else { "0" }
    ));
    out.push_str(&format!(
        "ap_append_to_base={}\n",
        if ov.ap_append_to_base { "1" } else { "0" }
    ));
    out.push_str(&format!(
        "join_shuffle={}\n",
        if ov.join_shuffle { "1" } else { "0" }
    ));
    out.push_str(&format!(
        "dedup_overwrite={}\n",
        if ov.dedup_overwrite { "1" } else { "0" }
    ));
    out.push_str(&format!("chunk_mode={}\n", ov.chunk_mode));
    out.push_str(&format!("chunk_limit={}\n", ov.chunk_limit));
    out
}

/// Загружает единый `config.cfg` (с секциями `[general]`, `[rules]`, `[formats]`).
/// Если `config.cfg` ещё нет, автоматически мигрирует старые `ulp_theme.cfg` / `ulp_rules.cfg` / `ulp_formats.cfg` и удаляет их.
pub fn load_unified_config() -> (
    ThemeOverrides,
    crate::formats::FilterRules,
    Vec<crate::formats::CustomFormat>,
) {
    let cfg_path = unified_config_path();
    if let Ok(content) = std::fs::read_to_string(&cfg_path) {
        let mut sec_general = String::new();
        let mut sec_rules = String::new();
        let mut sec_formats = String::new();
        let mut cur = 0u8; // 0=general, 1=rules, 2=formats
        for line in content.lines() {
            match line.trim() {
                "[general]" | "[modules]" => {
                    cur = 0;
                    continue;
                }
                "[rules]" => {
                    cur = 1;
                    continue;
                }
                "[formats]" => {
                    cur = 2;
                    continue;
                }
                _ => {}
            }
            match cur {
                0 => {
                    sec_general.push_str(line);
                    sec_general.push('\n');
                }
                1 => {
                    sec_rules.push_str(line);
                    sec_rules.push('\n');
                }
                _ => {
                    sec_formats.push_str(line);
                    sec_formats.push('\n');
                }
            }
        }
        let ov = parse_theme_overrides_str(&sec_general);
        let rules = if sec_rules.trim().is_empty() {
            crate::formats::FilterRules::default()
        } else {
            crate::formats::parse_filter_rules_str(&sec_rules)
        };
        let fmts = crate::formats::parse_custom_formats_str(&sec_formats);
        return (ov, rules, fmts);
    }

    // Авто-миграция старых раздельных .cfg файлов
    let legacy_theme_path = legacy_theme_config_path();
    let legacy_rules_path = crate::formats::rules_config_path();
    let legacy_formats_path = crate::formats::formats_config_path();

    let mut migrated = false;
    let ov = if let Ok(s) = std::fs::read_to_string(&legacy_theme_path) {
        migrated = true;
        parse_theme_overrides_str(&s)
    } else {
        ThemeOverrides::default()
    };
    let rules = if let Some(r) = crate::formats::load_legacy_filter_rules() {
        migrated = true;
        r
    } else {
        crate::formats::FilterRules::default()
    };
    let fmts = if let Some(f) = crate::formats::load_legacy_custom_formats() {
        migrated = true;
        f
    } else {
        Vec::new()
    };

    if migrated && save_unified_config(&ov, &rules, &fmts).is_ok() {
        let _ = std::fs::remove_file(&legacy_theme_path);
        let _ = std::fs::remove_file(&legacy_rules_path);
        let _ = std::fs::remove_file(&legacy_formats_path);
    }

    (ov, rules, fmts)
}

/// Сохраняет все настройки, правила фильтрации и пользовательские форматы в единый `config.cfg`.
pub fn save_unified_config(
    ov: &ThemeOverrides,
    rules: &crate::formats::FilterRules,
    formats: &[crate::formats::CustomFormat],
) -> std::io::Result<()> {
    let mut out = String::new();
    out.push_str("[general]\n");
    out.push_str(&serialize_theme_overrides_str(ov));
    out.push_str("\n[rules]\n");
    out.push_str(&crate::formats::serialize_filter_rules_str(rules));
    out.push_str("\n[formats]\n");
    out.push_str(&crate::formats::serialize_custom_formats_str(formats));
    std::fs::write(unified_config_path(), out)
}

#[derive(Clone, Copy)]
pub enum Icon {
    Folder = 0,
    File = 1,
    Trash = 2,
    Help = 3,
    Split = 4,
    Globe = 5,
    Mail = 6,
    Phone = 7,
    User = 8,
    Settings = 9,
    Copy = 10,
    ArrowLeft = 11,
    Plus = 12,
    Eye = 13,
    Hidden = 14,
    FolderOpen = 15,
}

pub fn icon(ui: &Ui, center: Pos2, kind: Icon, color: Color32) {
    icon_sized(ui, center, kind, color, 15.5);
}

pub fn icon_sized(ui: &Ui, center: Pos2, kind: Icon, color: Color32, size: f32) {
    let p = ui.painter();
    let stroke = Stroke::new((size * 0.094).clamp(1.2, 1.6), color);
    let (vb_w, vb_h, polylines) = crate::svg_icons::cached_icon_paths(kind as usize);
    let scale = size / vb_w.max(*vb_h);
    let ox = center.x - (*vb_w * scale) * 0.5;
    let oy = center.y - (*vb_h * scale) * 0.5;

    for pl in polylines {
        if pl.pts.is_empty() {
            continue;
        }
        // Точки вида `h.01` (точка на телефоне / вопросительном знаке) рисуем аккуратным кружком
        if pl.pts.len() == 2 {
            let dx = pl.pts[1].0 - pl.pts[0].0;
            let dy = pl.pts[1].1 - pl.pts[0].1;
            if dx * dx + dy * dy < 0.05 {
                let pt = pos2(ox + pl.pts[0].0 * scale, oy + pl.pts[0].1 * scale);
                p.circle_filled(pt, stroke.width * 0.58, color);
                continue;
            }
        }
        let pts: Vec<Pos2> = pl
            .pts
            .iter()
            .map(|&(x, y)| pos2(ox + x * scale, oy + y * scale))
            .collect();
        p.add(Shape::line(pts, stroke));
    }
}

pub struct AppliedTheme {
    pub t: f32,
    pub bg: Color32,
    pub fg: Color32,
    pub muted: Color32,
    pub placeholder: Color32,
    pub surface: Color32,
    pub border: Color32,
    pub accent: Color32,
    pub button_bg: Color32,
}

pub fn apply_visuals(ctx: &Context, dark: bool, overrides: &ThemeOverrides) -> AppliedTheme {
    let t = ctx.animate_bool_with_time(Id::new("dark"), dark, 0.20);
    let default_bg = blend(gray(255), gray(24), t);
    let default_fg = blend(gray(17), gray(235), t);
    let bg = overrides.bg.unwrap_or(default_bg);
    let fg = overrides.fg.unwrap_or(default_fg);
    let neutral_tone = if dark { gray(255) } else { gray(0) };
    let muted = blend(fg, bg, if dark { 0.42 } else { 0.32 });
    let placeholder = blend(bg, fg, if dark { 0.30 } else { 0.46 });
    let surface = overrides.surface.unwrap_or_else(|| {
        if overrides.bg.is_some() {
            blend(bg, neutral_tone, if dark { 0.07 } else { 0.05 })
        } else {
            blend(gray(244), gray(34), t)
        }
    });
    let accent = overrides.accent.unwrap_or(BLUE);
    let button_bg = overrides.button.unwrap_or(BLUE_DARK);
    let border = blend(surface, neutral_tone, if dark { 0.18 } else { 0.28 });

    let mut v = if dark { Visuals::dark() } else { Visuals::light() };
    v.panel_fill = bg;
    v.window_fill = bg;
    v.override_text_color = Some(fg);
    v.extreme_bg_color = if dark { surface } else { bg };
    v.widgets.noninteractive.bg_stroke = Stroke::new(1_f32, border);
    v.selection.bg_fill = blend(bg, accent, if dark { 0.24 } else { 0.58 });
    v.hyperlink_color = accent;
    v.selection.stroke = Stroke::new(1.5_f32, accent);
    let levels = if dark {
        [0.05_f32, 0.14, 0.22]
    } else {
        [0.14_f32, 0.22, 0.30]
    };
    for (state, n) in [
        (&mut v.widgets.inactive, levels[0]),
        (&mut v.widgets.hovered, levels[1]),
        (&mut v.widgets.active, levels[2]),
    ] {
        state.corner_radius = 6.into();
        state.expansion = 0.;
        state.weak_bg_fill = blend(surface, neutral_tone, n);
        state.bg_fill = blend(surface, neutral_tone, n + 0.05);
        state.bg_stroke = Stroke::new(
            1_f32,
            if n > levels[0] + 0.01 { accent } else { border },
        );
        state.fg_stroke = Stroke::new(1.5_f32, fg);
    }
    ctx.set_visuals(v);
    AppliedTheme {
        t,
        bg,
        fg,
        muted,
        placeholder,
        surface,
        border,
        accent,
        button_bg,
    }
}
