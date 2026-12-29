#![windows_subsystem = "windows"]

mod antipublic;
mod domain_searcher;
mod domain_stats;
mod formats;
mod joiner;
mod password_stats;
mod splitter;
mod svg_icons;
mod telegram;
mod theme;
mod viewer;

#[cfg(test)]
mod audit_tests;

use eframe::egui::*;
use formats::{detect_delimiter, smart_split, CustomFormat, FieldRole, FilterRules, ParsedRecord, RecordKind};
use splitter::{exe_dir, start_split_job, LineCountTask, SplitConfig, SplitProgress};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use theme::{
    apply_visuals, blend, color_to_hex, contrast_text, gray, icon, load_unified_config,
    max_cpu_threads, medium, parse_hex_color, save_unified_config, AppliedTheme, Icon,
    ThemeOverrides,
};

fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: ViewportBuilder::default()
            .with_inner_size([520., 770.])
            .with_min_inner_size([470., 620.]),
        ..Default::default()
    };
    eframe::run_native(
        "ULP Worker",
        options,
        Box::new(|cc| {
            let mut fonts = FontDefinitions::default();
            let dir =
                PathBuf::from(std::env::var_os("WINDIR").ok_or("WINDIR не задан")?).join("Fonts");
            for (name, family) in [
                ("segoeui", FontFamily::Proportional),
                ("seguisb", FontFamily::Name("medium".into())),
            ] {
                fonts.font_data.insert(
                    name.into(),
                    FontData::from_owned(std::fs::read(dir.join(format!("{name}.ttf")))?).into(),
                );
                fonts
                    .families
                    .entry(family)
                    .or_default()
                    .insert(0, name.into());
            }
            cc.egui_ctx.set_fonts(fonts);
            Ok(Box::new(App::new()))
        }),
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tool {
    UrlSorter,
    DomainSearch,
    PasswordSearch,
    DomainStats,
    AntiPublic,
    Joiner,
    Deduplicator,
    FileChunker,
}

impl Tool {
    fn title(self) -> &'static str {
        match self {
            Tool::UrlSorter => "Разделение базы",
            Tool::DomainSearch => "Поиск по URL",
            Tool::PasswordSearch => "Поиск паролей",
            Tool::DomainStats => "Счётчик доменов",
            Tool::AntiPublic => "AntiPublic",
            Tool::Joiner => "Склейщик",
            Tool::Deduplicator => "Удаление дублей",
            Tool::FileChunker => "Разделитель файлов",
        }
    }
}

struct FormatModalState {
    open: bool,
    sample: String,
    delimiter: String,
    name: String,
    roles: Vec<FieldRole>,
    last_auto_key: String,
    auto_detected: Option<bool>,
}

impl Default for FormatModalState {
    fn default() -> Self {
        Self {
            open: false,
            sample: String::new(),
            delimiter: String::new(),
            name: String::new(),
            roles: Vec::new(),
            last_auto_key: String::new(),
            auto_detected: None,
        }
    }
}

struct DisplayStats {
    total_lines: f64,
    dups: f64,
    counts: [f64; RecordKind::COUNT],
    fraction: f32,
    speed: f64,
    last_frame: std::time::Instant,
}

impl Default for DisplayStats {
    fn default() -> Self {
        Self {
            total_lines: 0.0,
            dups: 0.0,
            counts: [0.0; RecordKind::COUNT],
            fraction: 0.0,
            speed: 0.0,
            last_frame: std::time::Instant::now(),
        }
    }
}

impl DisplayStats {
    fn reset(&mut self) {
        self.total_lines = 0.0;
        self.dups = 0.0;
        self.counts = [0.0; RecordKind::COUNT];
        self.fraction = 0.0;
        self.speed = 0.0;
        self.last_frame = std::time::Instant::now();
    }

    fn update_from(&mut self, p: &SplitProgress, snap: bool) {
        let now = std::time::Instant::now();
        let dt = now.duration_since(self.last_frame).as_secs_f64().clamp(0.001, 0.1);
        self.last_frame = now;

        let t_lines = p.total_lines.load(Ordering::Relaxed) as f64;
        let t_dups = p.duplicates.load(Ordering::Relaxed) as f64;
        let t_frac = p.fraction();
        let t_speed = p.lines_per_sec() as f64;

        if snap {
            self.total_lines = t_lines;
            self.dups = t_dups;
            for i in 0..RecordKind::COUNT {
                self.counts[i] = p.counts[i].load(Ordering::Relaxed) as f64;
            }
            self.fraction = t_frac;
            self.speed = t_speed;
            return;
        }

        // Плавное сглаживание (tau = 0.22 с) — полностью скрывает 200-500мс дисковые скачки Windows
        let alpha = 1.0 - (-dt / 0.22).exp();
        let alpha_speed = 1.0 - (-dt / 0.45).exp();
        self.total_lines += (t_lines - self.total_lines) * alpha;
        self.dups += (t_dups - self.dups) * alpha;
        for i in 0..RecordKind::COUNT {
            let target = p.counts[i].load(Ordering::Relaxed) as f64;
            self.counts[i] += (target - self.counts[i]) * alpha;
        }
        self.fraction += (t_frac - self.fraction) * (alpha as f32);
        self.speed += (t_speed - self.speed) * alpha_speed;
    }
}

struct App {
    tool: Tool,
    show_settings: bool,
    show_faq: bool,
    faq_open: std::collections::HashSet<usize>,
    dark: bool,
    theme_overrides: ThemeOverrides,
    hex_bufs: [String; 5],
    hex_editing: [bool; 5],
    flush_input: String,
    input_paths: Vec<PathBuf>,
    output_dir: Option<PathBuf>,
    use_colon: bool,
    use_pipe: bool,
    enabled_kinds: [bool; RecordKind::COUNT],
    remove_duplicates: bool,
    custom_formats: Vec<CustomFormat>,
    filter_rules: FilterRules,
    ip_list_modal_open: bool,
    ip_list_draft: String,
    junk_list_modal_open: bool,
    junk_list_draft: String,
    line_list_modal_open: bool,
    line_list_draft: String,
    format_modal: FormatModalState,
    progress: Option<Arc<SplitProgress>>,
    display_stats: DisplayStats,
    line_count_task: Option<Arc<LineCountTask>>,
    tg_reveal_token: bool,
    tg_status: Arc<Mutex<Option<Result<String, String>>>>,
    report_sent_for_job: bool,
    search_queries: String,
    search_export_pairs: bool,
    search_progress: Option<Arc<domain_searcher::SearchProgress>>,
    search_report_sent: bool,
    expanded_search_queries: std::collections::HashSet<usize>,
    pass_min_count: u64,
    pass_min_input: String,
    pass_case_insensitive: bool,
    pass_progress: Option<Arc<password_stats::PasswordProgress>>,
    pass_report_sent: bool,
    join_shuffle: bool,
    join_progress: Option<Arc<joiner::JoinProgress>>,
    dedup_overwrite: bool,
    dedup_progress: Option<Arc<joiner::JoinProgress>>,
    chunk_mode: joiner::ChunkMode,
    chunk_limit: u64,
    chunk_limit_input: String,
    chunk_progress: Option<Arc<joiner::JoinProgress>>,
    ap_base_paths: Vec<PathBuf>,
    ap_dedup_private: bool,
    ap_save_public: bool,
    ap_append_to_base: bool,
    ap_progress: Option<Arc<antipublic::AntiPublicProgress>>,
    dom_stats_mode: domain_stats::DomainStatsMode,
    dom_stats_progress: Option<Arc<domain_stats::DomainStatsProgress>>,
    len_bufs: [String; 6],
    job_done_notified: [bool; 8],
    viewer: viewer::FileViewerState,
}

impl App {
    fn new() -> Self {
        let (ov, rules, custom_formats) = load_unified_config();
        let flush_input = format_num(ov.flush_every);
        let len_bufs = [
            rules.min_login_len.to_string(),
            rules.max_login_len.to_string(),
            rules.min_pass_len.to_string(),
            rules.max_pass_len.to_string(),
            rules.min_url_len.to_string(),
            rules.max_url_len.to_string(),
        ];
        let tool = match ov.active_tool {
            1 => Tool::DomainSearch,
            2 => Tool::PasswordSearch,
            3 => Tool::DomainStats,
            4 => Tool::AntiPublic,
            5 => Tool::Joiner,
            6 => Tool::Deduplicator,
            7 => Tool::FileChunker,
            _ => Tool::UrlSorter,
        };
        let dom_stats_mode = if ov.dom_stats_mode == 1 {
            domain_stats::DomainStatsMode::MailDomains
        } else {
            domain_stats::DomainStatsMode::WebDomains
        };
        let chunk_mode = if ov.chunk_mode == 1 {
            joiner::ChunkMode::ByLines
        } else {
            joiner::ChunkMode::BySizeMb
        };
        Self {
            tool,
            show_settings: false,
            show_faq: false,
            faq_open: std::collections::HashSet::new(),
            dark: ov.dark,
            theme_overrides: ov.clone(),
            hex_bufs: std::array::from_fn(|_| String::new()),
            hex_editing: [false; 5],
            flush_input,
            input_paths: Vec::new(),
            output_dir: None,
            use_colon: ov.use_colon,
            use_pipe: ov.use_pipe,
            enabled_kinds: ov.enabled_kinds,
            remove_duplicates: ov.remove_duplicates,
            custom_formats,
            filter_rules: rules,
            ip_list_modal_open: false,
            ip_list_draft: String::new(),
            junk_list_modal_open: false,
            junk_list_draft: String::new(),
            line_list_modal_open: false,
            line_list_draft: String::new(),
            format_modal: FormatModalState::default(),
            progress: None,
            display_stats: DisplayStats::default(),
            line_count_task: None,
            tg_reveal_token: false,
            tg_status: Arc::new(Mutex::new(None)),
            report_sent_for_job: false,
            search_queries: ov.search_queries.clone(),
            search_export_pairs: ov.search_export_pairs,
            search_progress: None,
            search_report_sent: false,
            expanded_search_queries: std::collections::HashSet::new(),
            pass_min_count: ov.pass_min_count,
            pass_min_input: format_num(ov.pass_min_count),
            pass_case_insensitive: ov.pass_case_insensitive,
            pass_progress: None,
            pass_report_sent: false,
            join_shuffle: ov.join_shuffle,
            join_progress: None,
            dedup_overwrite: ov.dedup_overwrite,
            dedup_progress: None,
            chunk_mode,
            chunk_limit: ov.chunk_limit,
            chunk_limit_input: format_num(ov.chunk_limit),
            chunk_progress: None,
            ap_base_paths: Vec::new(),
            ap_dedup_private: ov.ap_dedup_private,
            ap_save_public: ov.ap_save_public,
            ap_append_to_base: ov.ap_append_to_base,
            ap_progress: None,
            dom_stats_mode,
            dom_stats_progress: None,
            len_bufs,
            job_done_notified: [true; 8],
            viewer: viewer::FileViewerState::default(),
        }
    }

    fn is_running(&self) -> bool {
        self.progress
            .as_ref()
            .is_some_and(|p| !p.done.load(Ordering::Acquire))
    }

    fn is_search_running(&self) -> bool {
        self.search_progress
            .as_ref()
            .is_some_and(|p| !p.done.load(Ordering::Acquire))
    }

    fn is_pass_running(&self) -> bool {
        self.pass_progress
            .as_ref()
            .is_some_and(|p| !p.done.load(Ordering::Acquire))
    }

    fn is_join_running(&self) -> bool {
        self.join_progress
            .as_ref()
            .is_some_and(|p| !p.done.load(Ordering::Acquire))
    }

    fn is_dedup_running(&self) -> bool {
        self.dedup_progress
            .as_ref()
            .is_some_and(|p| !p.done.load(Ordering::Acquire))
    }

    fn is_chunk_running(&self) -> bool {
        self.chunk_progress
            .as_ref()
            .is_some_and(|p| !p.done.load(Ordering::Acquire))
    }

    fn is_ap_running(&self) -> bool {
        self.ap_progress
            .as_ref()
            .is_some_and(|p| !p.done.load(Ordering::Acquire))
    }

    fn is_dom_stats_running(&self) -> bool {
        self.dom_stats_progress
            .as_ref()
            .is_some_and(|p| !p.done.load(Ordering::Acquire))
    }

    fn is_any_running(&self) -> bool {
        self.is_running()
            || self.is_search_running()
            || self.is_pass_running()
            || self.is_join_running()
            || self.is_dedup_running()
            || self.is_chunk_running()
            || self.is_ap_running()
            || self.is_dom_stats_running()
    }

    fn start_antipublic(&mut self, ctx: &Context) {
        if self.input_paths.is_empty() || self.ap_base_paths.is_empty() {
            return;
        }
        if let Some(lc) = &self.line_count_task {
            if !lc.is_exact.load(Ordering::Acquire) {
                lc.cancelled.store(true, Ordering::Relaxed);
            }
        }
        self.job_done_notified[4] = false;
        let progress = antipublic::AntiPublicProgress::new();
        let cfg = antipublic::AntiPublicConfig {
            check_paths: self.input_paths.clone(),
            base_paths: self.ap_base_paths.clone(),
            output_dir: Some(self.theme_overrides.resolved_output_base()),
            dedup_private: self.ap_dedup_private,
            save_public: self.ap_save_public,
            append_to_base: self.ap_append_to_base,
            strip_spaces: self.filter_rules.strip_spaces,
            sort_by_length: self.theme_overrides.sort_by_length,
            remove_space_logins: self.theme_overrides.remove_space_logins,
            normalize_phones: self.theme_overrides.normalize_phones,
            exclude_http: self.filter_rules.exclude_http,
            exclude_android: self.filter_rules.exclude_android,
            excluded_line_patterns: if self.filter_rules.exclude_custom_lines {
                self.filter_rules.excluded_line_patterns.clone()
            } else {
                Vec::new()
            },
        };
        let p_clone = Arc::clone(&progress);
        let ctx_clone = ctx.clone();
        self.ap_progress = Some(progress);
        antipublic::start_antipublic_job(cfg, p_clone, move || {
            ctx_clone.request_repaint();
        });
    }

    fn start_domain_stats(&mut self, ctx: &Context) {
        if self.input_paths.is_empty() {
            return;
        }
        if let Some(lc) = &self.line_count_task {
            if !lc.is_exact.load(Ordering::Acquire) {
                lc.cancelled.store(true, Ordering::Relaxed);
            }
        }
        self.job_done_notified[3] = false;
        let progress = domain_stats::DomainStatsProgress::new();
        let cfg = domain_stats::DomainStatsConfig {
            input_paths: self.input_paths.clone(),
            output_dir: Some(self.theme_overrides.resolved_output_base()),
            mode: self.dom_stats_mode,
            use_colon: self.use_colon,
            use_pipe: self.use_pipe,
            custom_formats: self.custom_formats.clone(),
            filter_rules: self.filter_rules.clone(),
            threads: self.theme_overrides.threads,
        };
        let p_clone = Arc::clone(&progress);
        let ctx_clone = ctx.clone();
        self.dom_stats_progress = Some(progress);
        domain_stats::start_domain_stats_job(cfg, p_clone, move || {
            ctx_clone.request_repaint();
        });
    }

    fn start_chunk(&mut self, ctx: &Context) {
        if self.input_paths.is_empty() {
            return;
        }
        if let Some(lc) = &self.line_count_task {
            if !lc.is_exact.load(Ordering::Acquire) {
                lc.cancelled.store(true, Ordering::Relaxed);
            }
        }
        self.job_done_notified[7] = false;
        let progress = joiner::JoinProgress::new();
        let cfg = joiner::ChunkConfig {
            input_paths: self.input_paths.clone(),
            output_dir: Some(self.theme_overrides.resolved_output_base()),
            mode: self.chunk_mode,
            limit: self.chunk_limit.max(1),
            remove_duplicates: true,
            strip_spaces: self.filter_rules.strip_spaces,
            sort_by_length: self.theme_overrides.sort_by_length,
            remove_space_logins: self.theme_overrides.remove_space_logins,
            normalize_phones: self.theme_overrides.normalize_phones,
            exclude_http: self.filter_rules.exclude_http,
            exclude_android: self.filter_rules.exclude_android,
            excluded_line_patterns: if self.filter_rules.exclude_custom_lines {
                self.filter_rules.excluded_line_patterns.clone()
            } else {
                Vec::new()
            },
        };
        let p_clone = Arc::clone(&progress);
        let ctx_clone = ctx.clone();
        self.chunk_progress = Some(progress);
        joiner::start_chunk_job(cfg, p_clone, move || {
            ctx_clone.request_repaint();
        });
    }

    fn start_join(&mut self, ctx: &Context) {
        if self.input_paths.is_empty() {
            return;
        }
        if let Some(lc) = &self.line_count_task {
            if !lc.is_exact.load(Ordering::Acquire) {
                lc.cancelled.store(true, Ordering::Relaxed);
            }
        }
        self.job_done_notified[5] = false;
        let progress = joiner::JoinProgress::new();
        let cfg = joiner::JoinConfig {
            input_paths: self.input_paths.clone(),
            output_dir: Some(self.theme_overrides.resolved_output_base()),
            remove_duplicates: self.remove_duplicates,
            shuffle: self.join_shuffle,
            strip_spaces: self.filter_rules.strip_spaces,
            sort_by_length: self.theme_overrides.sort_by_length,
            remove_space_logins: self.theme_overrides.remove_space_logins,
            normalize_phones: self.theme_overrides.normalize_phones,
            exclude_http: self.filter_rules.exclude_http,
            exclude_android: self.filter_rules.exclude_android,
            excluded_line_patterns: if self.filter_rules.exclude_custom_lines {
                self.filter_rules.excluded_line_patterns.clone()
            } else {
                Vec::new()
            },
            overwrite_in_place: false,
        };
        let p_clone = Arc::clone(&progress);
        let ctx_clone = ctx.clone();
        self.join_progress = Some(progress);
        joiner::start_join_job(cfg, p_clone, move || {
            ctx_clone.request_repaint();
        });
    }

    fn start_dedup(&mut self, ctx: &Context) {
        if self.input_paths.is_empty() {
            return;
        }
        if let Some(lc) = &self.line_count_task {
            if !lc.is_exact.load(Ordering::Acquire) {
                lc.cancelled.store(true, Ordering::Relaxed);
            }
        }
        self.job_done_notified[6] = false;
        let progress = joiner::JoinProgress::new();
        let cfg = joiner::JoinConfig {
            input_paths: self.input_paths.clone(),
            output_dir: Some(self.theme_overrides.resolved_output_base()),
            remove_duplicates: true,
            shuffle: false,
            strip_spaces: self.filter_rules.strip_spaces,
            sort_by_length: self.theme_overrides.sort_by_length,
            remove_space_logins: self.theme_overrides.remove_space_logins,
            normalize_phones: self.theme_overrides.normalize_phones,
            exclude_http: self.filter_rules.exclude_http,
            exclude_android: self.filter_rules.exclude_android,
            excluded_line_patterns: if self.filter_rules.exclude_custom_lines {
                self.filter_rules.excluded_line_patterns.clone()
            } else {
                Vec::new()
            },
            overwrite_in_place: self.dedup_overwrite,
        };
        let p_clone = Arc::clone(&progress);
        let ctx_clone = ctx.clone();
        self.dedup_progress = Some(progress);
        joiner::start_dedup_job(cfg, p_clone, move || {
            ctx_clone.request_repaint();
        });
    }

    fn load_result_folder(&mut self, dir: PathBuf, ctx: &Context) {
        if dir.join("joined.txt").exists() {
            let p = joiner::JoinProgress::new();
            let p_clone = Arc::clone(&p);
            let ctx_clone = ctx.clone();
            self.join_progress = Some(p);
            self.tool = Tool::Joiner;
            joiner::start_load_join_result_dir(dir, p_clone, move || {
                ctx_clone.request_repaint();
            });
            return;
        }
        if dir.join("passwords.txt").exists() {
            let p = password_stats::PasswordProgress::new();
            let p_clone = Arc::clone(&p);
            let ctx_clone = ctx.clone();
            self.pass_report_sent = true;
            self.pass_progress = Some(p);
            self.tool = Tool::PasswordSearch;
            password_stats::start_load_password_result_dir(dir, p_clone, move || {
                ctx_clone.request_repaint();
            });
            return;
        }
        let has_split_files = [
            RecordKind::UrlLogPass,
            RecordKind::UrlMailPass,
            RecordKind::UrlNumPass,
            RecordKind::IpPortLogPass,
            RecordKind::LogPass,
            RecordKind::MailPass,
            RecordKind::NumPass,
            RecordKind::Unknown,
        ]
        .iter()
        .any(|k| dir.join(k.file_name()).exists());
        if has_split_files {
            let p = SplitProgress::new();
            let p_clone = Arc::clone(&p);
            let ctx_clone = ctx.clone();
            self.report_sent_for_job = true;
            self.display_stats = DisplayStats::default();
            self.progress = Some(p);
            self.tool = Tool::UrlSorter;
            splitter::start_load_split_result_dir(dir, p_clone, move || {
                ctx_clone.request_repaint();
            });
            return;
        }
        if let Ok(p) = domain_searcher::load_search_result_dir(&dir) {
            self.search_report_sent = true;
            self.expanded_search_queries.clear();
            self.search_progress = Some(p);
            self.tool = Tool::DomainSearch;
        }
    }

    fn start_password_search(&mut self, ctx: &Context) {
        if self.input_paths.is_empty() {
            return;
        }
        if let Some(lc) = &self.line_count_task {
            if !lc.is_exact.load(Ordering::Acquire) {
                lc.cancelled.store(true, Ordering::Relaxed);
            }
        }
        self.pass_report_sent = false;
        self.job_done_notified[2] = false;
        let progress = password_stats::PasswordProgress::new();
        let cfg = password_stats::PasswordConfig {
            input_paths: self.input_paths.clone(),
            output_dir: Some(self.theme_overrides.resolved_output_base()),
            min_count: self.pass_min_count.max(1),
            case_insensitive: self.pass_case_insensitive,
            use_colon: self.use_colon,
            use_pipe: self.use_pipe,
            custom_formats: self.custom_formats.clone(),
            filter_rules: self.filter_rules.clone(),
            threads: self.theme_overrides.threads,
        };
        let p_clone = Arc::clone(&progress);
        let ctx_clone = ctx.clone();
        self.pass_progress = Some(progress);
        password_stats::start_password_job(cfg, p_clone, move || {
            ctx_clone.request_repaint();
        });
    }

    fn start_domain_search(&mut self, ctx: &Context) {
        if self.input_paths.is_empty() {
            return;
        }
        let queries = domain_searcher::parse_queries(&self.search_queries);
        if queries.is_empty() {
            return;
        }
        if let Some(lc) = &self.line_count_task {
            if !lc.is_exact.load(Ordering::Acquire) {
                lc.cancelled.store(true, Ordering::Relaxed);
            }
        }
        self.search_report_sent = false;
        self.job_done_notified[1] = false;
        self.expanded_search_queries.clear();
        let progress = domain_searcher::SearchProgress::new(&queries);
        let cfg = domain_searcher::SearchConfig {
            input_paths: self.input_paths.clone(),
            output_dir: Some(self.theme_overrides.resolved_output_base()),
            use_colon: self.use_colon,
            use_pipe: self.use_pipe,
            custom_formats: self.custom_formats.clone(),
            remove_duplicates: self.remove_duplicates,
            export_creds_pairs: self.search_export_pairs,
            sort_by_length: self.theme_overrides.sort_by_length,
            remove_space_logins: self.theme_overrides.remove_space_logins,
            normalize_phones: self.theme_overrides.normalize_phones,
            filter_rules: self.filter_rules.clone(),
            flush_every: self.theme_overrides.flush_every,
            threads: self.theme_overrides.threads,
        };
        let p_clone = Arc::clone(&progress);
        let ctx_clone = ctx.clone();
        self.search_progress = Some(progress);
        domain_searcher::start_search_job(cfg, queries, p_clone, move || {
            ctx_clone.request_repaint();
        });
    }

    fn start_split(&mut self, ctx: &Context) {
        if self.input_paths.is_empty() {
            return;
        }
        // Если фоновый подсчёт ещё идёт — останавливаем, чтобы не мешать диску во время сортировки
        if let Some(lc) = &self.line_count_task {
            if !lc.is_exact.load(Ordering::Acquire) {
                lc.cancelled.store(true, Ordering::Relaxed);
            }
        }
        self.display_stats.reset();
        self.report_sent_for_job = false;
        self.job_done_notified[0] = false;
        let progress = SplitProgress::new();
        let cfg = SplitConfig {
            input_paths: self.input_paths.clone(),
            output_dir: self
                .output_dir
                .clone()
                .or_else(|| Some(self.theme_overrides.resolved_output_base())),
            enabled_kinds: self.enabled_kinds,
            use_colon: self.use_colon,
            use_pipe: self.use_pipe,
            custom_formats: self.custom_formats.clone(),
            remove_duplicates: self.remove_duplicates,
            sort_by_length: self.theme_overrides.sort_by_length,
            remove_space_logins: self.theme_overrides.remove_space_logins,
            normalize_phones: self.theme_overrides.normalize_phones,
            filter_rules: self.filter_rules.clone(),
            flush_every: self.theme_overrides.flush_every,
            threads: self.theme_overrides.threads,
        };
        let p_clone = Arc::clone(&progress);
        let ctx_clone = ctx.clone();
        self.progress = Some(progress);
        start_split_job(cfg, p_clone, move || {
            ctx_clone.request_repaint();
        });
    }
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

fn format_duration(secs: u64) -> String {
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    if h > 0 {
        format!("{h}:{m:02}:{s:02}")
    } else {
        format!("{m:02}:{s:02}")
    }
}

fn open_folder_in_explorer(path: &std::path::Path) {
    #[cfg(target_os = "windows")]
    {
        let _ = std::process::Command::new("explorer").arg(path).spawn();
    }
}

fn ghost_icon_btn(ui: &mut Ui, kind: Icon, hint: &str, color: Color32) -> bool {
    let (rect, resp) = ui.allocate_exact_size(vec2(34., 34.), Sense::click());
    if resp.hovered() {
        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
        let fill = if resp.is_pointer_button_down_on() {
            ui.visuals().widgets.active.weak_bg_fill
        } else {
            ui.visuals().widgets.hovered.weak_bg_fill
        };
        ui.painter().rect_filled(rect, 6, fill);
    }
    icon(ui, rect.center(), kind, color);
    resp.on_hover_text(hint).clicked()
}

/// Интерактивная кнопка с плавной подсветкой при наведении, нажатием и курсором-рукой.
#[allow(clippy::too_many_arguments)]
fn action_btn(
    ui: &mut Ui,
    size: Vec2,
    label: &str,
    font_size: f32,
    fill: Color32,
    hover_fill: Color32,
    text_color: Color32,
    border: Option<(Color32, Color32)>,
    radius: u8,
) -> Response {
    let enabled = ui.is_enabled();
    let (rect, resp) = ui.allocate_exact_size(
        size,
        if enabled { Sense::click() } else { Sense::hover() },
    );
    let hovered = enabled && resp.hovered();
    let pressed = enabled && resp.is_pointer_button_down_on();
    if hovered {
        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
    }
    let anim = ui.ctx().animate_bool_with_time(resp.id, hovered, 0.10);
    let mut bg = blend(fill, hover_fill, anim);
    if pressed {
        bg = blend(bg, Color32::BLACK, 0.14);
    }
    let stroke = match border {
        Some((idle_b, hover_b)) => Stroke::new(1.0_f32, blend(idle_b, hover_b, anim)),
        None => Stroke::NONE,
    };
    ui.painter()
        .rect(rect, radius, bg, stroke, StrokeKind::Inside);
    ui.painter().text(
        rect.center(),
        Align2::CENTER_CENTER,
        label,
        FontId::new(font_size, FontFamily::Name("medium".into())),
        text_color,
    );
    resp
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FooterAction {
    None,
    Start,
    TogglePause,
    Stop,
}

fn render_footer_buttons(
    ui: &mut Ui,
    th: &AppliedTheme,
    running: bool,
    is_paused: bool,
    can_start: bool,
) -> FooterAction {
    let full_w = ui.available_width();
    if running {
        let half = (full_w - 8.) * 0.5;
        let mut act = FooterAction::None;
        ui.horizontal(|ui| {
            let pause_resp = if is_paused {
                action_btn(
                    ui,
                    vec2(half, 42.),
                    "Продолжить",
                    14.5,
                    th.button_bg,
                    blend(th.button_bg, Color32::WHITE, 0.16),
                    contrast_text(th.button_bg),
                    None,
                    8,
                )
            } else {
                action_btn(
                    ui,
                    vec2(half, 42.),
                    "Пауза",
                    14.5,
                    th.surface,
                    blend(th.surface, th.fg, 0.10),
                    th.fg,
                    Some((th.border, th.accent)),
                    8,
                )
            };
            if pause_resp.clicked() {
                act = FooterAction::TogglePause;
            }

            let danger = Color32::from_rgb(201, 42, 42);
            let stop_resp = action_btn(
                ui,
                vec2(half, 42.),
                "Остановить",
                14.5,
                danger,
                Color32::from_rgb(228, 62, 62),
                Color32::WHITE,
                None,
                8,
            );
            if stop_resp.clicked() {
                act = FooterAction::Stop;
            }
        });
        act
    } else {
        let btn_fill = if can_start { th.button_bg } else { gray(72) };
        let btn_hover = if can_start {
            blend(th.button_bg, Color32::WHITE, 0.16)
        } else {
            btn_fill
        };
        let btn_fg = contrast_text(btn_fill);
        let mut clicked = false;
        ui.add_enabled_ui(can_start, |ui| {
            if action_btn(
                ui,
                vec2(full_w, 42.),
                "Выполнить",
                14.5,
                btn_fill,
                btn_hover,
                btn_fg,
                None,
                8,
            )
            .clicked()
            {
                clicked = true;
            }
        });
        if clicked {
            FooterAction::Start
        } else {
            FooterAction::None
        }
    }
}

/// Рисует широкую карточку статистики на всю ширину.
fn stat_wide(
    ui: &mut Ui,
    th: &AppliedTheme,
    title: &str,
    value_text: &str,
    kind: Icon,
    color: Color32,
) {
    let height = 58.0_f32;
    let total_w = ui.available_width();
    let (rect, _) = ui.allocate_exact_size(vec2(total_w, height), Sense::hover());
    let p = ui.painter();
    p.rect(
        rect,
        8,
        th.surface,
        Stroke::new(1.0_f32, th.border),
        StrokeKind::Inside,
    );

    let badge = Rect::from_min_size(rect.min + vec2(12., 9.), vec2(22., 22.));
    p.rect_filled(badge, 5, color.gamma_multiply(0.16));
    icon(ui, badge.center(), kind, color);

    p.text(
        pos2(badge.max.x + 8., badge.center().y),
        Align2::LEFT_CENTER,
        title,
        FontId::proportional(13.),
        th.muted,
    );

    p.text(
        pos2(badge.min.x + 2., rect.max.y - 15.),
        Align2::LEFT_CENTER,
        value_text,
        FontId::new(17., FontFamily::Name("medium".into())),
        th.fg,
    );
}

/// Рисует ровно две карточки одинаковой высоты на одной горизонтали без малейшего перекоса.
/// Если передан `Option<RecordKind>` и `can_open == true` и значение > 0, карточка кликабельна.
#[allow(clippy::too_many_arguments)]
fn stat_pair(
    ui: &mut Ui,
    th: &AppliedTheme,
    can_open: bool,
    left: (&str, u64, Icon, Color32, Option<RecordKind>),
    right: (&str, u64, Icon, Color32, Option<RecordKind>),
) -> Option<RecordKind> {
    let _ = can_open;
    stat_pair_dir(ui, th, None, left, right)
}

#[allow(clippy::too_many_arguments)]
fn stat_pair_dir(
    ui: &mut Ui,
    th: &AppliedTheme,
    result_dir: Option<&std::path::Path>,
    left: (&str, u64, Icon, Color32, Option<RecordKind>),
    right: (&str, u64, Icon, Color32, Option<RecordKind>),
) -> Option<RecordKind> {
    let gap = 8.0_f32;
    let height = 62.0_f32;
    let total_w = ui.available_width();
    let col_w = ((total_w - gap) * 0.5).floor();
    let (row_rect, _) = ui.allocate_exact_size(vec2(total_w, height), Sense::hover());

    let left_rect = Rect::from_min_size(row_rect.min, vec2(col_w, height));
    let right_rect = Rect::from_min_size(
        pos2(row_rect.min.x + col_w + gap, row_rect.min.y),
        vec2(total_w - col_w - gap, height),
    );

    let mut clicked_kind: Option<RecordKind> = None;

    for (rect, (title, value, kind, color, rec_kind)) in [(left_rect, left), (right_rect, right)] {
        let file_path = result_dir.and_then(|d| rec_kind.map(|rk| d.join(rk.file_name())));
        let clickable = value > 0 && file_path.is_some();
        let resp = if clickable {
            let r = ui.interact(rect, ui.make_persistent_id(title), Sense::click());
            if r.hovered() {
                ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
            }
            if r.clicked() {
                clicked_kind = rec_kind;
            }
            if let Some(fp) = &file_path {
                let fp_clone = fp.clone();
                r.context_menu(|ui| {
                    ui.set_min_width(195.);
                    if ui.button("Открыть в Блокноте").clicked() {
                        clicked_kind = rec_kind;
                        ui.close_menu();
                    }
                    if ui.button("Скопировать путь к файлу").clicked() {
                        ui.ctx().copy_text(fp_clone.display().to_string());
                        ui.close_menu();
                    }
                    if ui.button("Открыть в проводнике").clicked() {
                        open_file_in_explorer(&fp_clone);
                        ui.close_menu();
                    }
                });
            }
            Some(r)
        } else {
            None
        };

        let hovered = resp.as_ref().is_some_and(|r| r.hovered());
        let border_col = if hovered {
            color.gamma_multiply(0.75)
        } else {
            th.border
        };

        let p = ui.painter();
        p.rect(
            rect,
            8,
            th.surface,
            Stroke::new(1.0_f32, border_col),
            StrokeKind::Inside,
        );

        let badge = Rect::from_min_size(rect.min + vec2(12., 10.), vec2(22., 22.));
        p.rect_filled(badge, 5, color.gamma_multiply(0.16));
        icon(ui, badge.center(), kind, color);

        p.text(
            pos2(badge.max.x + 8., badge.center().y),
            Align2::LEFT_CENTER,
            title,
            FontId::proportional(13.),
            th.muted,
        );

        p.text(
            pos2(badge.min.x + 2., rect.max.y - 16.),
            Align2::LEFT_CENTER,
            format_num(value),
            FontId::new(17., FontFamily::Name("medium".into())),
            th.fg,
        );
    }
    clicked_kind
}

fn setting_row(
    ui: &mut Ui,
    th: &AppliedTheme,
    kind: Icon,
    label: &str,
    right_ui: impl FnOnce(&mut Ui),
) {
    ui.horizontal(|ui| {
        ui.set_height(36.);
        let (ir, _) = ui.allocate_exact_size(vec2(20., 36.), Sense::hover());
        icon(ui, ir.center(), kind, th.muted);
        ui.label(RichText::new(label).size(14.).color(th.fg));
        ui.with_layout(Layout::right_to_left(Align::Center), right_ui);
    });
}

fn custom_checkbox(ui: &mut Ui, checked: &mut bool, accent: Color32, border: Color32) -> Response {
    let (rect, resp) = ui.allocate_exact_size(vec2(20., 20.), Sense::click());
    if resp.hovered() && ui.is_enabled() {
        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
    }
    if resp.clicked() {
        *checked = !*checked;
    }
    let p = ui.painter();
    if *checked {
        let bg = if resp.hovered() {
            blend(accent, Color32::WHITE, 0.16)
        } else {
            accent
        };
        p.rect_filled(rect, 5, bg);
        let c = rect.center();
        let fg = contrast_text(accent);
        p.add(Shape::line(
            vec![c + vec2(-4.5, 0.), c + vec2(-1.2, 3.2), c + vec2(4.5, -3.5)],
            Stroke::new(2.0_f32, fg),
        ));
    } else {
        p.rect(
            rect,
            5,
            Color32::TRANSPARENT,
            Stroke::new(1.2_f32, if resp.hovered() { accent } else { border }),
            StrokeKind::Inside,
        );
    }
    resp
}

fn open_file_in_explorer(path: &std::path::Path) {
    let _ = std::process::Command::new("explorer")
        .arg(format!("/select,{}", path.display()))
        .spawn();
}

#[cfg(windows)]
fn play_done_sound() {
    extern "system" {
        fn MessageBeep(uType: u32) -> i32;
    }
    unsafe {
        let _ = MessageBeep(0x0000_0040); // MB_ICONASTERISK
    }
}

#[cfg(not(windows))]
fn play_done_sound() {}

fn format_short_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.1} ГБ", b / GB)
    } else if b >= MB {
        format!("{:.1} МБ", b / MB)
    } else if b >= KB {
        format!("{:.0} КБ", b / KB)
    } else {
        format!("{bytes} Б")
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &Context, _frame: &mut eframe::Frame) {
        // Ограничиваем внутренний zoom (Ctrl+= / Ctrl+-), чтобы палитра и формы не выходили за пределы окна
        let z = ctx.zoom_factor();
        if !(0.75..=1.35).contains(&z) {
            ctx.set_zoom_factor(z.clamp(0.75, 1.35));
        }
        let th = apply_visuals(ctx, self.dark, &self.theme_overrides);
        let green = blend(
            Color32::from_rgb(47, 158, 68),
            Color32::from_rgb(81, 207, 102),
            th.t,
        );
        let teal = blend(
            Color32::from_rgb(12, 166, 120),
            Color32::from_rgb(56, 217, 169),
            th.t,
        );
        let purple = blend(
            Color32::from_rgb(121, 80, 242),
            Color32::from_rgb(177, 151, 252),
            th.t,
        );
        let amber = blend(
            Color32::from_rgb(217, 119, 6),
            Color32::from_rgb(252, 196, 25),
            th.t,
        );
        let red = blend(
            Color32::from_rgb(201, 42, 42),
            Color32::from_rgb(255, 107, 107),
            th.t,
        );

        let running = self.is_running();
        if self.is_any_running() {
            ctx.request_repaint_after(std::time::Duration::from_millis(33));
        }
        self.check_job_completions(ctx);
        if let Some(p) = &self.progress {
            let is_done = p.done.load(Ordering::Acquire);
            let is_paused = p.paused.load(Ordering::Relaxed);
            let is_cancelled = p.cancelled.load(Ordering::Relaxed);
            self.display_stats.update_from(p, is_done || is_paused);
            if running && !is_paused {
                ctx.request_repaint_after(std::time::Duration::from_millis(16));
            }

            // Автоотправка собранной карточки-отчёта в Telegram при завершении задачи
            if is_done
                && !is_cancelled
                && !self.report_sent_for_job
                && self.theme_overrides.tg_enabled
                && !self.theme_overrides.tg_token.trim().is_empty()
                && !self.theme_overrides.tg_chat_id.trim().is_empty()
            {
                self.report_sent_for_job = true;
                let mut counts = [0u64; RecordKind::COUNT];
                for i in 0..RecordKind::COUNT {
                    counts[i] = p.counts[i].load(Ordering::Relaxed);
                }
                let folder_name = p
                    .resolved_output_dir
                    .lock()
                    .ok()
                    .and_then(|g| g.clone())
                    .and_then(|d| d.file_name().map(|n| n.to_string_lossy().into_owned()))
                    .unwrap_or_default();
                let report = telegram::ReportData {
                    total_lines: p.total_lines.load(Ordering::Relaxed),
                    duplicates: p.duplicates.load(Ordering::Relaxed),
                    remove_duplicates: self.remove_duplicates,
                    counts,
                    enabled_kinds: self.enabled_kinds,
                    speed: p.lines_per_sec(),
                    elapsed_secs: p.active_elapsed_ms() / 1000,
                    files_done: p.files_done.load(Ordering::Relaxed),
                    output_folder_name: folder_name,
                };
                let token = self.theme_overrides.tg_token.clone();
                let chat_id = self.theme_overrides.tg_chat_id.clone();
                let status_ref = Arc::clone(&self.tg_status);
                let ctx_clone = ctx.clone();
                std::thread::spawn(move || {
                    let caption = telegram::build_caption(&report);
                    let png = telegram::render_report_png(&report);
                    let res = telegram::send_report(&token, &chat_id, &caption, Some(&png))
                        .map(|()| "Отчёт отправлен в Telegram".to_string());
                    if let Ok(mut g) = status_ref.lock() {
                        *g = Some(res);
                    }
                    ctx_clone.request_repaint();
                });
            }
        }

        // Обновление и Telegram-отчёт для модуля «Поиск по URL»
        let search_running = self.is_search_running();
        if let Some(sp) = &self.search_progress {
            let is_done = sp.done.load(Ordering::Acquire);
            let is_paused = sp.paused.load(Ordering::Relaxed);
            let is_cancelled = sp.cancelled.load(Ordering::Relaxed);
            if search_running && !is_paused {
                ctx.request_repaint_after(std::time::Duration::from_millis(33));
            }
            if is_done
                && !is_cancelled
                && !self.search_report_sent
                && self.theme_overrides.tg_enabled
                && !self.theme_overrides.tg_token.trim().is_empty()
                && !self.theme_overrides.tg_chat_id.trim().is_empty()
            {
                self.search_report_sent = true;
                let mut hits: Vec<(String, u64)> = sp
                    .query_labels
                    .iter()
                    .enumerate()
                    .filter_map(|(i, lbl)| {
                        let c = sp.query_counts[i].load(Ordering::Relaxed);
                        (c > 0).then(|| (lbl.clone(), c))
                    })
                    .collect();
                hits.sort_by(|a, b| b.1.cmp(&a.1));
                let folder_name = sp
                    .resolved_output_dir
                    .lock()
                    .ok()
                    .and_then(|g| g.clone())
                    .and_then(|d| d.file_name().map(|n| n.to_string_lossy().into_owned()))
                    .unwrap_or_default();
                let report = telegram::SearchReportData {
                    total_lines: sp.total_lines.load(Ordering::Relaxed),
                    matched_lines: sp.matched_lines.load(Ordering::Relaxed),
                    duplicates: sp.duplicates.load(Ordering::Relaxed),
                    remove_duplicates: self.remove_duplicates,
                    hits,
                    output_folder_name: folder_name,
                };
                let token = self.theme_overrides.tg_token.clone();
                let chat_id = self.theme_overrides.tg_chat_id.clone();
                let status_ref = Arc::clone(&self.tg_status);
                let ctx_clone = ctx.clone();
                std::thread::spawn(move || {
                    let caption = telegram::build_search_caption(&report);
                    let png = telegram::render_search_report_png(&report);
                    let res = telegram::send_report(&token, &chat_id, &caption, Some(&png))
                        .map(|()| "Отчёт отправлен в Telegram".to_string());
                    if let Ok(mut g) = status_ref.lock() {
                        *g = Some(res);
                    }
                    ctx_clone.request_repaint();
                });
            }
        }

        // Обновление и Telegram-отчёт для модуля «Поиск паролей»
        let pass_running = self.is_pass_running();
        if let Some(pp) = &self.pass_progress {
            let is_done = pp.done.load(Ordering::Acquire);
            let is_paused = pp.paused.load(Ordering::Relaxed);
            let is_cancelled = pp.cancelled.load(Ordering::Relaxed);
            if pass_running && !is_paused {
                ctx.request_repaint_after(std::time::Duration::from_millis(33));
            }
            if is_done
                && !is_cancelled
                && !self.pass_report_sent
                && self.theme_overrides.tg_enabled
                && !self.theme_overrides.tg_token.trim().is_empty()
                && !self.theme_overrides.tg_chat_id.trim().is_empty()
            {
                self.pass_report_sent = true;
                let top = pp.top_preview.lock().map(|g| g.clone()).unwrap_or_default();
                let folder_name = pp
                    .resolved_output_dir
                    .lock()
                    .ok()
                    .and_then(|g| g.clone())
                    .and_then(|d| d.file_name().map(|n| n.to_string_lossy().into_owned()))
                    .unwrap_or_default();
                let report = telegram::PasswordReportData {
                    total_lines: pp.total_lines.load(Ordering::Relaxed),
                    unique_passwords: pp.unique_passwords.load(Ordering::Relaxed),
                    popular_count: pp.popular_count.load(Ordering::Relaxed),
                    min_count: self.pass_min_count.max(1),
                    top,
                    output_folder_name: folder_name,
                };
                let token = self.theme_overrides.tg_token.clone();
                let chat_id = self.theme_overrides.tg_chat_id.clone();
                let status_ref = Arc::clone(&self.tg_status);
                let ctx_clone = ctx.clone();
                std::thread::spawn(move || {
                    let caption = telegram::build_password_caption(&report);
                    let png = telegram::render_password_report_png(&report);
                    let res = telegram::send_report(&token, &chat_id, &caption, Some(&png))
                        .map(|()| "Отчёт отправлен в Telegram".to_string());
                    if let Ok(mut g) = status_ref.lock() {
                        *g = Some(res);
                    }
                    ctx_clone.request_repaint();
                });
            }
        }

        // Нижняя панель действий (только на главном экране) — всегда точно внизу без обрезаний и наложений
        if !self.show_settings && !self.show_faq {
            TopBottomPanel::bottom("splitter_footer")
                .frame(
                    Frame::new()
                        .fill(th.bg)
                        .inner_margin(Margin {
                            left: 18,
                            right: 18,
                            top: 8,
                            bottom: 16,
                        }),
                )
                .show_separator_line(false)
                .show(ctx, |ui| {
                    ui.spacing_mut().item_spacing = vec2(8., 6.);
                    match self.tool {
                        Tool::UrlSorter => {
                            self.render_splitter_footer(ui, &th, green, amber, red);
                        }
                        Tool::DomainSearch => {
                            self.render_search_footer(ui, &th, green, amber, red);
                        }
                        Tool::PasswordSearch => {
                            self.render_password_footer(ui, &th, green, amber, red);
                        }
                        Tool::DomainStats => {
                            self.render_domain_stats_footer(ui, &th, green, amber, red);
                        }
                        Tool::AntiPublic => {
                            self.render_antipublic_footer(ui, &th, green, amber, red);
                        }
                        Tool::Joiner => {
                            self.render_join_like_footer(ui, &th, green, amber, red, false);
                        }
                        Tool::Deduplicator => {
                            self.render_join_like_footer(ui, &th, green, amber, red, true);
                        }
                        Tool::FileChunker => {
                            self.render_file_chunker_footer(ui, &th, green, amber, red);
                        }
                    }
                });
        }

        CentralPanel::default()
            .frame(Frame::new().fill(th.bg).inner_margin(Margin {
                left: 18,
                right: 6,
                top: 18,
                bottom: 18,
            }))
            .show(ctx, |ui| {
                ui.spacing_mut().item_spacing = vec2(8., 8.);
                ui.spacing_mut().button_padding = vec2(12., 6.);
                ui.spacing_mut().scroll.floating = false;
                ui.spacing_mut().scroll.bar_width = 5.0;
                ui.spacing_mut().scroll.bar_inner_margin = 6.0;
                ui.spacing_mut().scroll.bar_outer_margin = 4.0;
                ui.style_mut().animation_time = 0.12;
                for style in [TextStyle::Body, TextStyle::Button] {
                    ui.style_mut()
                        .text_styles
                        .insert(style, FontId::proportional(14.));
                }

                // Верхняя панель (как на референсе: селектор инструмента + Папка + Шестерёнка)
                Frame::new()
                    .inner_margin(Margin {
                        right: 14,
                        ..Default::default()
                    })
                    .show(ui, |ui| {
                ui.horizontal(|ui| {
                    if self.show_settings {
                        if ghost_icon_btn(ui, Icon::ArrowLeft, "Назад", th.fg) {
                            self.show_settings = false;
                        }
                        ui.label(medium("Настройки", 16.));
                    } else if self.show_faq {
                        if ghost_icon_btn(ui, Icon::ArrowLeft, "Назад", th.fg) {
                            self.show_faq = false;
                        }
                        ui.label(medium("Справка · FAQ", 16.));
                    } else {
                        let combo_w = (ui.available_width() - 234.).max(80.);
                        let items: [(Tool, Icon, Color32); 8] = [
                            (Tool::UrlSorter, Icon::Split, th.accent),
                            (Tool::DomainSearch, Icon::Globe, teal),
                            (Tool::PasswordSearch, Icon::User, purple),
                            (Tool::DomainStats, Icon::Globe, purple),
                            (Tool::AntiPublic, Icon::Copy, green),
                            (Tool::Joiner, Icon::Copy, amber),
                            (Tool::Deduplicator, Icon::Trash, green),
                            (Tool::FileChunker, Icon::File, th.accent),
                        ];
                        let (_, cur_ic, cur_col) = items
                            .iter()
                            .copied()
                            .find(|(t, _, _)| *t == self.tool)
                            .unwrap_or((Tool::UrlSorter, Icon::Split, th.accent));

                        let popup_id = ui.make_persistent_id("tool_selector_popup");
                        let (btn_rect, btn_resp) =
                            ui.allocate_exact_size(vec2(combo_w, 36.0), Sense::click());
                        if btn_resp.hovered() {
                            ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
                        }
                        if btn_resp.clicked() {
                            ui.memory_mut(|m| m.toggle_popup(popup_id));
                        }
                        let is_open = ui.memory(|m| m.is_popup_open(popup_id));

                        let btn_fill = if is_open {
                            blend(th.surface, cur_col, 0.14)
                        } else if btn_resp.hovered() {
                            blend(th.surface, cur_col, 0.08)
                        } else {
                            th.surface
                        };
                        let btn_stroke = Stroke::new(
                            1.0_f32,
                            if is_open || btn_resp.hovered() {
                                blend(th.border, cur_col, 0.55)
                            } else {
                                th.border
                            },
                        );
                        let btn_cr = if is_open {
                            CornerRadius {
                                nw: 8,
                                ne: 8,
                                sw: 0,
                                se: 0,
                            }
                        } else {
                            CornerRadius::same(8)
                        };
                        ui.painter().rect(
                            btn_rect,
                            btn_cr,
                            btn_fill,
                            btn_stroke,
                            StrokeKind::Inside,
                        );
                        let top_badge = Rect::from_center_size(
                            pos2(btn_rect.min.x + 19.0, btn_rect.center().y),
                            vec2(22.0, 22.0),
                        );
                        ui.painter().rect_filled(
                            top_badge,
                            6,
                            blend(th.surface, cur_col, if is_open { 0.28 } else { 0.18 }),
                        );
                        theme::icon_sized(ui, top_badge.center(), cur_ic, cur_col, 13.0);
                        ui.painter().text(
                            pos2(btn_rect.min.x + 38.0, btn_rect.center().y),
                            Align2::LEFT_CENTER,
                            self.tool.title(),
                            FontId::new(14.5, FontFamily::Name("medium".into())),
                            th.fg,
                        );
                        // Стрелка-шеврон справа (переворачивается при открытии)
                        let cx = btn_rect.max.x - 14.0;
                        let cy = btn_rect.center().y;
                        let chev = if is_open {
                            vec![
                                pos2(cx - 4.0, cy + 2.0),
                                pos2(cx, cy - 2.5),
                                pos2(cx + 4.0, cy + 2.0),
                            ]
                        } else {
                            vec![
                                pos2(cx - 4.0, cy - 2.0),
                                pos2(cx, cy + 2.5),
                                pos2(cx + 4.0, cy - 2.0),
                            ]
                        };
                        ui.painter().add(Shape::line(
                            chev,
                            Stroke::new(1.6_f32, if is_open { cur_col } else { th.muted }),
                        ));

                        if is_open {
                            let inner_w = (btn_rect.width() - 12.0).max(160.0);
                            let area_resp = Area::new(popup_id)
                                .order(Order::Foreground)
                                .fixed_pos(pos2(btn_rect.min.x, btn_rect.max.y - 1.0))
                                .interactable(true)
                                .show(ui.ctx(), |ui| {
                                    let popup_cr = CornerRadius {
                                        nw: 0,
                                        ne: 0,
                                        sw: 8,
                                        se: 8,
                                    };
                                    let fr = Frame::new()
                                        .fill(th.surface)
                                        .stroke(Stroke::NONE)
                                        .corner_radius(popup_cr)
                                        .inner_margin(Margin::same(6))
                                        .show(ui, |ui| {
                                            ui.set_min_width(inner_w);
                                            ui.set_max_width(inner_w);
                                            ui.spacing_mut().item_spacing.y = 4.;
                                            for (item, ic, ic_col) in items {
                                                let selected = self.tool == item;
                                                let (rect, resp) = ui.allocate_exact_size(
                                                    vec2(inner_w, 32.0),
                                                    Sense::click(),
                                                );
                                                if resp.hovered() {
                                                    ui.ctx().set_cursor_icon(
                                                        CursorIcon::PointingHand,
                                                    );
                                                }
                                                if selected {
                                                    ui.painter().rect(
                                                        rect,
                                                        7,
                                                        blend(th.surface, ic_col, 0.20),
                                                        Stroke::new(
                                                            1.0_f32,
                                                            blend(th.border, ic_col, 0.55),
                                                        ),
                                                        StrokeKind::Inside,
                                                    );
                                                } else if resp.hovered() {
                                                    ui.painter().rect_filled(
                                                        rect,
                                                        7,
                                                        blend(th.surface, ic_col, 0.10),
                                                    );
                                                }
                                                let badge = Rect::from_center_size(
                                                    pos2(rect.min.x + 17.0, rect.center().y),
                                                    vec2(22.0, 22.0),
                                                );
                                                ui.painter().rect_filled(
                                                    badge,
                                                    6,
                                                    blend(
                                                        th.surface,
                                                        ic_col,
                                                        if selected { 0.28 } else { 0.16 },
                                                    ),
                                                );
                                                theme::icon_sized(
                                                    ui,
                                                    badge.center(),
                                                    ic,
                                                    ic_col,
                                                    13.0,
                                                );
                                                ui.painter().text(
                                                    pos2(rect.min.x + 36.0, rect.center().y),
                                                    Align2::LEFT_CENTER,
                                                    item.title(),
                                                    if selected {
                                                        FontId::new(
                                                            13.5,
                                                            FontFamily::Name("medium".into()),
                                                        )
                                                    } else {
                                                        FontId::proportional(13.5)
                                                    },
                                                    th.fg,
                                                );
                                                if selected {
                                                    ui.painter().circle_filled(
                                                        pos2(rect.max.x - 11.0, rect.center().y),
                                                        3.0,
                                                        ic_col,
                                                    );
                                                }
                                                if resp.clicked() {
                                                    self.tool = item;
                                                    ui.memory_mut(|m| m.close_popup());
                                                }
                                            }
                                        });
                                    let exact_rect = Rect::from_min_max(
                                        pos2(btn_rect.min.x, btn_rect.max.y - 1.0),
                                        pos2(btn_rect.max.x, fr.response.rect.max.y),
                                    );
                                    ui.painter().rect_stroke(
                                        exact_rect,
                                        popup_cr,
                                        btn_stroke,
                                        StrokeKind::Inside,
                                    );
                                });

                            let escape = ui.input(|i| i.key_pressed(Key::Escape));
                            let clicked_outside = !btn_resp.clicked()
                                && ui.input(|i| {
                                    i.pointer.any_pressed()
                                        && i.pointer.interact_pos().is_some_and(|p| {
                                            !btn_rect.contains(p)
                                                && !area_resp.response.rect.contains(p)
                                        })
                                });
                            if escape || clicked_outside {
                                ui.memory_mut(|m| m.close_popup());
                            }
                        }

                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ghost_icon_btn(ui, Icon::Settings, "Настройки", th.fg) {
                                self.show_settings = true;
                                self.show_faq = false;
                            }

                            if ghost_icon_btn(ui, Icon::Help, "Справка (FAQ)", th.fg) {
                                self.show_faq = true;
                                self.show_settings = false;
                            }

                            let default_base = {
                                let b = self.theme_overrides.resolved_output_base();
                                if b.exists() {
                                    b
                                } else {
                                    exe_dir()
                                }
                            };
                            let target_dir = match self.tool {
                                Tool::UrlSorter => self
                                    .progress
                                    .as_ref()
                                    .and_then(|p| {
                                        p.resolved_output_dir.lock().ok().and_then(|g| g.clone())
                                    })
                                    .or_else(|| self.output_dir.clone())
                                    .unwrap_or_else(|| default_base.clone()),
                                Tool::DomainSearch => self
                                    .search_progress
                                    .as_ref()
                                    .and_then(|p| {
                                        p.resolved_output_dir.lock().ok().and_then(|g| g.clone())
                                    })
                                    .unwrap_or_else(|| default_base.clone()),
                                Tool::PasswordSearch => self
                                    .pass_progress
                                    .as_ref()
                                    .and_then(|p| {
                                        p.resolved_output_dir.lock().ok().and_then(|g| g.clone())
                                    })
                                    .unwrap_or_else(|| default_base.clone()),
                                Tool::DomainStats => self
                                    .dom_stats_progress
                                    .as_ref()
                                    .and_then(|p| {
                                        p.resolved_output_dir.lock().ok().and_then(|g| g.clone())
                                    })
                                    .unwrap_or_else(|| default_base.clone()),
                                Tool::AntiPublic => self
                                    .ap_progress
                                    .as_ref()
                                    .and_then(|p| {
                                        p.resolved_output_dir.lock().ok().and_then(|g| g.clone())
                                    })
                                    .unwrap_or_else(|| default_base.clone()),
                                Tool::Joiner => self
                                    .join_progress
                                    .as_ref()
                                    .and_then(|p| {
                                        p.resolved_output_dir.lock().ok().and_then(|g| g.clone())
                                    })
                                    .unwrap_or_else(|| default_base.clone()),
                                Tool::Deduplicator => self
                                    .dedup_progress
                                    .as_ref()
                                    .and_then(|p| {
                                        p.resolved_output_dir.lock().ok().and_then(|g| g.clone())
                                    })
                                    .unwrap_or_else(|| default_base.clone()),
                                Tool::FileChunker => self
                                    .chunk_progress
                                    .as_ref()
                                    .and_then(|p| {
                                        p.resolved_output_dir.lock().ok().and_then(|g| g.clone())
                                    })
                                    .unwrap_or_else(|| default_base.clone()),
                            };

                            if ghost_icon_btn(
                                ui,
                                Icon::Folder,
                                "Открыть папку результатов в проводнике",
                                th.fg,
                            ) {
                                open_folder_in_explorer(&target_dir);
                            }

                            if !self.is_any_running()
                                && ghost_icon_btn(
                                    ui,
                                    Icon::FolderOpen,
                                    "Загрузить папку с результатом в программу",
                                    th.accent,
                                )
                            {
                                if let Some(dir) = rfd::FileDialog::new()
                                    .set_directory(&default_base)
                                    .pick_folder()
                                {
                                    self.load_result_folder(dir, ui.ctx());
                                }
                            }

                            if ghost_icon_btn(
                                ui,
                                Icon::File,
                                "Открыть файл",
                                th.fg,
                            ) {
                                self.viewer.pick_and_open();
                            }
                        });
                    }
                });
                    });

                ui.add_space(6.);

                if self.show_settings {
                    self.render_settings(ui, &th, green, red);
                } else if self.show_faq {
                    self.render_faq(ui, &th, green, teal, purple, amber);
                } else {
                    match self.tool {
                        Tool::UrlSorter => {
                            self.render_splitter(ui, &th, green, teal, purple, amber, red);
                        }
                        Tool::DomainSearch => {
                            self.render_domain_search(ui, &th, green, teal, amber);
                        }
                        Tool::PasswordSearch => {
                            self.render_password_search(ui, &th, green, purple, amber);
                        }
                        Tool::DomainStats => {
                            self.render_domain_stats(ui, &th, green, purple, amber);
                        }
                        Tool::AntiPublic => {
                            self.render_antipublic(ui, &th, green, amber);
                        }
                        Tool::Joiner => {
                            self.render_join_like(ui, &th, green, amber, false);
                        }
                        Tool::Deduplicator => {
                            self.render_join_like(ui, &th, green, amber, true);
                        }
                        Tool::FileChunker => {
                            self.render_file_chunker(ui, &th, green, amber);
                        }
                    }
                }
            });

        self.render_format_modal(ctx, &th, green, amber, red);
        self.render_filter_list_modals(ctx, &th);

        // Drag & Drop .txt файлов прямо в окно (когда задача не запущена)
        if !self.is_any_running() && !self.show_settings && !self.show_faq {
            let (hovered_any, dropped) = ctx.input(|i| {
                (
                    !i.raw.hovered_files.is_empty(),
                    i.raw.dropped_files.clone(),
                )
            });

            if hovered_any {
                let screen = ctx.screen_rect();
                let painter = ctx.layer_painter(LayerId::new(
                    Order::Foreground,
                    Id::new("dnd_overlay"),
                ));
                painter.rect_filled(screen, 0, Color32::from_black_alpha(150));
                let box_rect = screen.shrink(20.0);
                painter.rect(
                    box_rect,
                    12,
                    th.surface.gamma_multiply(0.92),
                    Stroke::new(2.0_f32, th.accent),
                    StrokeKind::Inside,
                );
                painter.text(
                    box_rect.center(),
                    Align2::CENTER_CENTER,
                    "Отпустите .txt файлы для добавления",
                    FontId::new(16., FontFamily::Name("medium".into())),
                    th.fg,
                );
            }

            if !dropped.is_empty() {
                let mut added: Vec<PathBuf> = dropped
                    .into_iter()
                    .filter_map(|f| f.path)
                    .filter(|p| {
                        p.is_dir()
                            || (p.is_file()
                                && p.extension()
                                    .and_then(|e| e.to_str())
                                    .is_some_and(|e| e.eq_ignore_ascii_case("txt")))
                    })
                    .collect();
                if !added.is_empty() {
                    for p in added.drain(..) {
                        if !self.input_paths.contains(&p) {
                            self.input_paths.push(p);
                        }
                    }
                    if let Some(prev) = &self.line_count_task {
                        prev.cancelled.store(true, Ordering::Relaxed);
                    }
                    let ctx_clone = ctx.clone();
                    self.line_count_task = Some(LineCountTask::start(
                        self.input_paths.clone(),
                        self.theme_overrides.threads,
                        move || ctx_clone.request_repaint(),
                    ));
                }
            }
        }

        // Автосохранение любых изменений настроек всех модулей в единый config.cfg (асинхронно, без фризов UI)
        self.sync_and_save_module_state(false);

        // Отдельное окно встроенного просмотрщика гигантских файлов
        self.viewer.show(ctx, &th, green, red);
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.sync_and_save_module_state(true);
    }
}

impl App {
    fn sync_and_save_module_state(&mut self, sync_io: bool) {
        let tool_idx: u8 = match self.tool {
            Tool::UrlSorter => 0,
            Tool::DomainSearch => 1,
            Tool::PasswordSearch => 2,
            Tool::DomainStats => 3,
            Tool::AntiPublic => 4,
            Tool::Joiner => 5,
            Tool::Deduplicator => 6,
            Tool::FileChunker => 7,
        };
        let dom_mode: u8 = match self.dom_stats_mode {
            domain_stats::DomainStatsMode::WebDomains => 0,
            domain_stats::DomainStatsMode::MailDomains => 1,
        };
        let chunk_mode: u8 = match self.chunk_mode {
            joiner::ChunkMode::BySizeMb => 0,
            joiner::ChunkMode::ByLines => 1,
        };
        let ov = &mut self.theme_overrides;
        let dirty = ov.dark != self.dark
            || ov.use_colon != self.use_colon
            || ov.use_pipe != self.use_pipe
            || ov.active_tool != tool_idx
            || ov.enabled_kinds != self.enabled_kinds
            || ov.remove_duplicates != self.remove_duplicates
            || ov.search_queries != self.search_queries
            || ov.search_export_pairs != self.search_export_pairs
            || ov.pass_min_count != self.pass_min_count
            || ov.pass_case_insensitive != self.pass_case_insensitive
            || ov.dom_stats_mode != dom_mode
            || ov.ap_dedup_private != self.ap_dedup_private
            || ov.ap_save_public != self.ap_save_public
            || ov.ap_append_to_base != self.ap_append_to_base
            || ov.join_shuffle != self.join_shuffle
            || ov.dedup_overwrite != self.dedup_overwrite
            || ov.chunk_mode != chunk_mode
            || ov.chunk_limit != self.chunk_limit;
        if dirty {
            ov.dark = self.dark;
            ov.use_colon = self.use_colon;
            ov.use_pipe = self.use_pipe;
            ov.active_tool = tool_idx;
            ov.enabled_kinds = self.enabled_kinds;
            ov.remove_duplicates = self.remove_duplicates;
            ov.search_queries = self.search_queries.clone();
            ov.search_export_pairs = self.search_export_pairs;
            ov.pass_min_count = self.pass_min_count;
            ov.pass_case_insensitive = self.pass_case_insensitive;
            ov.dom_stats_mode = dom_mode;
            ov.ap_dedup_private = self.ap_dedup_private;
            ov.ap_save_public = self.ap_save_public;
            ov.ap_append_to_base = self.ap_append_to_base;
            ov.join_shuffle = self.join_shuffle;
            ov.dedup_overwrite = self.dedup_overwrite;
            ov.chunk_mode = chunk_mode;
            ov.chunk_limit = self.chunk_limit;
            if sync_io {
                let _ = save_unified_config(
                    &self.theme_overrides,
                    &self.filter_rules,
                    &self.custom_formats,
                );
            } else {
                let ov_c = self.theme_overrides.clone();
                let rules_c = self.filter_rules.clone();
                let fmts_c = self.custom_formats.clone();
                std::thread::spawn(move || {
                    let _ = save_unified_config(&ov_c, &rules_c, &fmts_c);
                });
            }
        }
    }
    #[allow(clippy::too_many_arguments)]
    fn render_splitter(
        &mut self,
        ui: &mut Ui,
        th: &AppliedTheme,
        green: Color32,
        teal: Color32,
        purple: Color32,
        amber: Color32,
        red: Color32,
    ) {
        let running = self.is_running();

        ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                Frame::new()
                    .inner_margin(Margin {
                        right: 12,
                        ..Default::default()
                    })
                    .show(ui, |ui| {
        // Блок настроек
        ui.add_enabled_ui(!running, |ui| {
            // 1. Вход (один или несколько .txt файлов)
            setting_row(ui, th, Icon::Folder, "Вход", |ui| {
                let label = match self.input_paths.len() {
                    0 => "Выбрать файлы".to_string(),
                    1 => self.input_paths[0]
                        .file_name()
                        .unwrap_or(self.input_paths[0].as_os_str())
                        .to_string_lossy()
                        .into_owned(),
                    n => format!("Файлов: {n}"),
                };
                let tooltip = if self.input_paths.is_empty() {
                    "Выбрать один или несколько .txt файлов".to_string()
                } else {
                    self.input_paths
                        .iter()
                        .map(|p| p.display().to_string())
                        .collect::<Vec<_>>()
                        .join("\n")
                };
                let ctrl_w = (ui.available_width() - 4.0).clamp(110.0, 206.0);
                let f_btn = ui
                    .add_sized(
                        [ctrl_w, 32.],
                        Button::new(RichText::new(label).size(13.5))
                            .truncate()
                            .fill(th.surface),
                    )
                    .on_hover_text(tooltip);
                if f_btn.clicked() {
                    if let Some(files) = rfd::FileDialog::new()
                        .add_filter("Текстовые базы", &["txt"])
                        .pick_files()
                    {
                        if !files.is_empty() {
                            if let Some(prev) = &self.line_count_task {
                                prev.cancelled.store(true, Ordering::Relaxed);
                            }
                            let ctx_clone = ui.ctx().clone();
                            self.line_count_task = Some(LineCountTask::start(
                                files.clone(),
                                self.theme_overrides.threads,
                                move || ctx_clone.request_repaint(),
                            ));
                            self.input_paths = files;
                        }
                    }
                }
            });

            // 2. Типы строк (компактное выпадающее меню)
            let selected_count = self.enabled_kinds.iter().filter(|&&b| b).count();
            setting_row(ui, th, Icon::Split, "Типы строк", |ui| {
                ui.spacing_mut().interact_size.y = 32.;
                let ctrl_w = (ui.available_width() - 4.0).clamp(110.0, 206.0);
                ComboBox::from_id_salt("kinds_multi")
                    .width(ctrl_w)
                    .close_behavior(PopupCloseBehavior::CloseOnClickOutside)
                    .selected_text(format!("Выбрано: {selected_count}"))
                    .show_ui(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = 4.;
                        ui.spacing_mut().interact_size.y = 22.;
                        let labels = [
                            "url:log:pass",
                            "url:mail:pass",
                            "url:num:pass",
                            "ip:port:log:pass",
                            "log:pass",
                            "mail:pass",
                            "num:pass",
                            "unknown",
                        ];
                        for (i, lbl) in labels.iter().enumerate() {
                            ui.checkbox(&mut self.enabled_kinds[i], *lbl);
                        }
                    });
            });

            // 3. Удалять дубликаты
            setting_row(ui, th, Icon::Copy, "Удалять дубликаты", |ui| {
                custom_checkbox(ui, &mut self.remove_duplicates, th.accent, th.border);
            });
        });

        ui.add_space(10.);

        // Широкая карточка: «Примерно строк в файлах» при сэмпл-оценке, «Всего строк в файлах» когда число точное
        let (total_title, total_in_base_text) = if let Some(p) = &self.progress {
            if p.done.load(Ordering::Acquire) && !p.cancelled.load(Ordering::Relaxed) {
                (
                    "Всего строк в файлах",
                    format_num(p.total_lines.load(Ordering::Relaxed)),
                )
            } else if let Some(t) = &self.line_count_task {
                if t.is_exact.load(Ordering::Acquire) {
                    (
                        "Всего строк в файлах",
                        format_num(t.count.load(Ordering::Relaxed)),
                    )
                } else {
                    let est = t.estimated.load(Ordering::Relaxed);
                    (
                        "Примерно строк в файлах",
                        if est > 0 {
                            format!("~{}", format_num(est))
                        } else {
                            "…".to_string()
                        },
                    )
                }
            } else {
                ("Примерно строк в файлах", "0".to_string())
            }
        } else if let Some(t) = &self.line_count_task {
            if t.is_exact.load(Ordering::Acquire) {
                (
                    "Всего строк в файлах",
                    format_num(t.count.load(Ordering::Relaxed)),
                )
            } else {
                let est = t.estimated.load(Ordering::Relaxed);
                (
                    "Примерно строк в файлах",
                    if est > 0 {
                        format!("~{}", format_num(est))
                    } else {
                        "…".to_string()
                    },
                )
            }
        } else {
            ("Примерно строк в файлах", "0".to_string())
        };
        stat_wide(ui, th, total_title, &total_in_base_text, Icon::File, th.accent);

        // Ровная сетка карточек 2 × 5 (с плавным визуальным сглаживанием 60 FPS)
        let (total_lines, dups, c_ulp, c_ump, c_unp, c_ip, c_lp, c_mp, c_np, c_unk) =
            if self.progress.is_some() {
                (
                    self.display_stats.total_lines.round() as u64,
                    self.display_stats.dups.round() as u64,
                    self.display_stats.counts[RecordKind::UrlLogPass.index()].round() as u64,
                    self.display_stats.counts[RecordKind::UrlMailPass.index()].round() as u64,
                    self.display_stats.counts[RecordKind::UrlNumPass.index()].round() as u64,
                    self.display_stats.counts[RecordKind::IpPortLogPass.index()].round() as u64,
                    self.display_stats.counts[RecordKind::LogPass.index()].round() as u64,
                    self.display_stats.counts[RecordKind::MailPass.index()].round() as u64,
                    self.display_stats.counts[RecordKind::NumPass.index()].round() as u64,
                    self.display_stats.counts[RecordKind::Unknown.index()].round() as u64,
                )
            } else {
                (0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
            };

        let result_dir: Option<PathBuf> = self
            .progress
            .as_ref()
            .and_then(|p| p.resolved_output_dir.lock().ok().and_then(|g| g.clone()));
        let dir_ref = result_dir.as_deref();
        let mut clicked_kind: Option<RecordKind> = None;

        let _ = stat_pair(
            ui,
            th,
            false,
            ("Обработано", total_lines, Icon::File, th.accent, None),
            ("Удалено дублей", dups, Icon::Copy, amber, None),
        );
        clicked_kind = clicked_kind.or(stat_pair_dir(
            ui,
            th,
            dir_ref,
            (
                "url:log:pass",
                c_ulp,
                Icon::Globe,
                green,
                Some(RecordKind::UrlLogPass),
            ),
            (
                "url:mail:pass",
                c_ump,
                Icon::Mail,
                teal,
                Some(RecordKind::UrlMailPass),
            ),
        ));
        clicked_kind = clicked_kind.or(stat_pair_dir(
            ui,
            th,
            dir_ref,
            (
                "url:num:pass",
                c_unp,
                Icon::Phone,
                purple,
                Some(RecordKind::UrlNumPass),
            ),
            (
                "ip:port:log:pass",
                c_ip,
                Icon::Globe,
                th.accent,
                Some(RecordKind::IpPortLogPass),
            ),
        ));
        clicked_kind = clicked_kind.or(stat_pair_dir(
            ui,
            th,
            dir_ref,
            (
                "log:pass",
                c_lp,
                Icon::User,
                green,
                Some(RecordKind::LogPass),
            ),
            (
                "mail:pass",
                c_mp,
                Icon::Mail,
                teal,
                Some(RecordKind::MailPass),
            ),
        ));
        clicked_kind = clicked_kind.or(stat_pair_dir(
            ui,
            th,
            dir_ref,
            (
                "num:pass",
                c_np,
                Icon::Phone,
                purple,
                Some(RecordKind::NumPass),
            ),
            (
                "unknown",
                c_unk,
                Icon::Help,
                red,
                Some(RecordKind::Unknown),
            ),
        ));

        if let (Some(kind), Some(dir)) = (clicked_kind, result_dir) {
            self.viewer.open_file(dir.join(kind.file_name()));
        }
                });
        });
    }

    fn render_domain_search(
        &mut self,
        ui: &mut Ui,
        th: &AppliedTheme,
        green: Color32,
        teal: Color32,
        amber: Color32,
    ) {
        let running = self.is_search_running();

        ScrollArea::vertical()
            .id_salt("domain_search_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                Frame::new()
                    .inner_margin(Margin {
                        right: 12,
                        ..Default::default()
                    })
                    .show(ui, |ui| {
                        ui.add_enabled_ui(!running, |ui| {
                            // 1. Входные файлы
                            setting_row(ui, th, Icon::Folder, "Вход", |ui| {
                                let label = match self.input_paths.len() {
                                    0 => "Выбрать файлы".to_string(),
                                    1 => self.input_paths[0]
                                        .file_name()
                                        .unwrap_or(self.input_paths[0].as_os_str())
                                        .to_string_lossy()
                                        .into_owned(),
                                    n => format!("Файлов: {n}"),
                                };
                                let tooltip = if self.input_paths.is_empty() {
                                    "Выбрать один или несколько .txt файлов".to_string()
                                } else {
                                    self.input_paths
                                        .iter()
                                        .map(|p| p.display().to_string())
                                        .collect::<Vec<_>>()
                                        .join("\n")
                                };
                                let f_btn = ui
                                    .add_sized(
                                        [206., 32.],
                                        Button::new(RichText::new(label).size(13.5))
                                            .truncate()
                                            .fill(th.surface),
                                    )
                                    .on_hover_text(tooltip);
                                if f_btn.clicked() {
                                    if let Some(files) = rfd::FileDialog::new()
                                        .add_filter("Текстовые базы", &["txt"])
                                        .pick_files()
                                    {
                                        if !files.is_empty() {
                                            if let Some(prev) = &self.line_count_task {
                                                prev.cancelled.store(true, Ordering::Relaxed);
                                            }
                                            let ctx_clone = ui.ctx().clone();
                                            self.line_count_task = Some(LineCountTask::start(
                                                files.clone(),
                                                self.theme_overrides.threads,
                                                move || ctx_clone.request_repaint(),
                                            ));
                                            self.input_paths = files;
                                        }
                                    }
                                }
                            });

                            // 2. Запросы (домены / ключевые слова) + загрузка из domains.txt
                            ui.add_space(2.);
                            ui.horizontal(|ui| {
                                let (ir, _) = ui.allocate_exact_size(vec2(20., 24.), Sense::hover());
                                icon(ui, ir.center(), Icon::Globe, th.muted);
                                ui.label(RichText::new("Запросы").size(14.).color(th.fg))
                                    .on_hover_text(
                                        "Домены: example.com, console.example.com\nШаблон: https://console.*.*, https://console.*.*.*\nИмя домена: steam\nЗоны: domain:net, .org, .de\nПорты (ip:port): port:22, port:3389\nПуть в URL: path:wp-login, /wp-admin, path:wp-\nПочты: @gmail.com, @example.net\nЛогин/пароль: log:admin123, pass:123456789\nСлово везде в строке: word:name@example.com",
                                    );
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    let load_btn = Button::new(
                                        RichText::new("Из файла").size(12.5).color(th.fg),
                                    )
                                    .fill(th.surface)
                                    .stroke(Stroke::new(1.0_f32, th.border))
                                    .corner_radius(5);
                                    if ui
                                        .add_sized([82., 24.], load_btn)
                                        .on_hover_text("Загрузить список доменов из одного или нескольких .txt")
                                        .clicked()
                                    {
                                        if let Some(paths) = rfd::FileDialog::new()
                                            .add_filter("Список запросов", &["txt"])
                                            .pick_files()
                                        {
                                            let mut merged = String::new();
                                            for p in paths {
                                                if let Ok(content) = std::fs::read_to_string(&p) {
                                                    if !merged.is_empty() && !merged.ends_with('\n') {
                                                        merged.push('\n');
                                                    }
                                                    merged.push_str(&content);
                                                }
                                            }
                                            if !merged.is_empty() {
                                                self.search_queries = merged;
                                            }
                                        }
                                    }
                                    if !self.search_queries.is_empty() {
                                        let clr_btn = Button::new(
                                            RichText::new("Очистить").size(12.5).color(th.muted),
                                        )
                                        .frame(false);
                                        if ui.add(clr_btn).clicked() {
                                            self.search_queries.clear();
                                        }
                                    }
                                });
                            });

                            Frame::new()
                                .fill(th.surface)
                                .stroke(Stroke::new(1.0_f32, th.border))
                                .corner_radius(8)
                                .inner_margin(Margin::symmetric(10, 8))
                                .show(ui, |ui| {
                                    ScrollArea::vertical()
                                        .id_salt("search_queries_input")
                                        .max_height(168.0)
                                        .show(ui, |ui| {
                                            ui.add(
                                                TextEdit::multiline(&mut self.search_queries)
                                                    .desired_width(f32::INFINITY)
                                                    .desired_rows(9)
                                                    .frame(false)
                                                    .font(FontId::monospace(13.))
                                                    .hint_text(
                                                        RichText::new(
                                                            "example.com\nconsole.example.com\nhttps://console.*.*\nhttps://console.*.*.*\nsteam\ndomain:net\nport:22\npath:wp-login\n@gmail.com\nlog:admin123\npass:123456789\nword:name@example.com",
                                                        )
                                                        .color(th.placeholder),
                                                    ),
                                            );
                                        });
                                });

                            let parsed_q = domain_searcher::parse_queries(&self.search_queries);
                            if !parsed_q.is_empty() {
                                let mut parts = Vec::new();
                                if !parsed_q.domain_map.is_empty() {
                                    parts.push(format!("Доменов: {}", parsed_q.domain_map.len()));
                                }
                                if !parsed_q.tld_map.is_empty() {
                                    parts.push(format!("Зон: {}", parsed_q.tld_map.len()));
                                }
                                if !parsed_q.port_map.is_empty() {
                                    parts.push(format!("Портов: {}", parsed_q.port_map.len()));
                                }
                                if !parsed_q.path_queries.is_empty() {
                                    parts.push(format!("Путей: {}", parsed_q.path_queries.len()));
                                }
                                if !parsed_q.mail_domain_map.is_empty() {
                                    parts.push(format!(
                                        "Почт: {}",
                                        parsed_q.mail_domain_map.len()
                                    ));
                                }
                                let lp_cnt = parsed_q.login_map.len()
                                    + parsed_q.login_wildcards.len()
                                    + parsed_q.pass_map.len()
                                    + parsed_q.pass_wildcards.len();
                                if lp_cnt > 0 {
                                    parts.push(format!("Лог/пар: {lp_cnt}"));
                                }
                                let k_cnt = parsed_q.label_map.len()
                                    + parsed_q.keywords.len()
                                    + parsed_q.word_queries.len();
                                if k_cnt > 0 {
                                    parts.push(format!("Имён/слов: {k_cnt}"));
                                }
                                ui.label(
                                    RichText::new(parts.join("  ·  "))
                                        .size(12.)
                                        .color(th.muted),
                                );
                            }

                            // 3. Опции
                            setting_row(ui, th, Icon::Copy, "Удалять дубликаты", |ui| {
                                custom_checkbox(
                                    ui,
                                    &mut self.remove_duplicates,
                                    th.accent,
                                    th.border,
                                );
                            });
                            setting_row(ui, th, Icon::Split, "Сохранять log/mail/num:pass", |ui| {
                                custom_checkbox(
                                    ui,
                                    &mut self.search_export_pairs,
                                    th.accent,
                                    th.border,
                                );
                            });
                        });

                        ui.add_space(6.);

                        // Широкая карточка: всего/примерно строк в файлах
                        let (total_title, total_in_base_text) =
                            if let Some(sp) = &self.search_progress {
                                if sp.done.load(Ordering::Acquire)
                                    && !sp.cancelled.load(Ordering::Relaxed)
                                {
                                    (
                                        "Всего строк в файлах",
                                        format_num(sp.total_lines.load(Ordering::Relaxed)),
                                    )
                                } else if let Some(t) = &self.line_count_task {
                                    if t.is_exact.load(Ordering::Acquire) {
                                        (
                                            "Всего строк в файлах",
                                            format_num(t.count.load(Ordering::Relaxed)),
                                        )
                                    } else {
                                        let est = t.estimated.load(Ordering::Relaxed);
                                        (
                                            "Примерно строк в файлах",
                                            if est > 0 {
                                                format!("~{}", format_num(est))
                                            } else {
                                                "…".to_string()
                                            },
                                        )
                                    }
                                } else {
                                    ("Примерно строк в файлах", "0".to_string())
                                }
                            } else if let Some(t) = &self.line_count_task {
                                if t.is_exact.load(Ordering::Acquire) {
                                    (
                                        "Всего строк в файлах",
                                        format_num(t.count.load(Ordering::Relaxed)),
                                    )
                                } else {
                                    let est = t.estimated.load(Ordering::Relaxed);
                                    (
                                        "Примерно строк в файлах",
                                        if est > 0 {
                                            format!("~{}", format_num(est))
                                        } else {
                                            "…".to_string()
                                        },
                                    )
                                }
                            } else {
                                ("Примерно строк в файлах", "0".to_string())
                            };
                        stat_wide(ui, th, total_title, &total_in_base_text, Icon::File, th.accent);

                        // 2×2 основные карточки поиска
                        let (processed, matched, dups, hit_queries) =
                            if let Some(sp) = &self.search_progress {
                                (
                                    sp.total_lines.load(Ordering::Relaxed),
                                    sp.matched_lines.load(Ordering::Relaxed),
                                    sp.duplicates.load(Ordering::Relaxed),
                                    sp.queries_with_hits(),
                                )
                            } else {
                                (0, 0, 0, 0)
                            };

                        let _ = stat_pair(
                            ui,
                            th,
                            false,
                            ("Обработано", processed, Icon::File, th.accent, None),
                            ("Найдено", matched, Icon::Globe, green, None),
                        );
                        let _ = stat_pair(
                            ui,
                            th,
                            false,
                            ("Удалено дублей", dups, Icon::Copy, amber, None),
                            ("Запросов с хитами", hit_queries, Icon::Split, teal, None),
                        );

                        // Живой раскрывающийся список найденных запросов (ЛКМ -> раскрыть файлы, ПКМ -> путь/проводник/блокнот)
                        let mut open_path: Option<PathBuf> = None;
                        if let Some(sp) = &self.search_progress {
                            let mut hits: Vec<(usize, &str, &str, u64)> = sp
                                .query_labels
                                .iter()
                                .enumerate()
                                .filter_map(|(i, lbl)| {
                                    let c = sp.query_counts[i].load(Ordering::Relaxed);
                                    (c > 0).then_some((
                                        i,
                                        lbl.as_str(),
                                        sp.query_groups[i].as_str(),
                                        c,
                                    ))
                                })
                                .collect();
                            hits.sort_by(|a, b| b.3.cmp(&a.3));

                            if !hits.is_empty() {
                                ui.add_space(4.);
                                ui.label(medium("Найденные запросы", 13.5).color(th.muted));
                                let q_files = sp.query_files.lock().ok().map(|g| g.clone());
                                Frame::new()
                                    .fill(th.surface)
                                    .stroke(Stroke::new(1.0_f32, th.border))
                                    .corner_radius(8)
                                    .inner_margin(Margin::symmetric(12, 6))
                                    .show(ui, |ui| {
                                        for (row_i, (q_idx, lbl, group, cnt)) in
                                            hits.iter().take(50).enumerate()
                                        {
                                            if row_i > 0 {
                                                ui.separator();
                                            }
                                            let file_opt = q_files
                                                .as_ref()
                                                .and_then(|v| v.get(*q_idx))
                                                .and_then(|o| o.clone());
                                            let dir_opt = file_opt
                                                .as_ref()
                                                .and_then(|p| p.parent().map(PathBuf::from));
                                            let is_expanded =
                                                self.expanded_search_queries.contains(q_idx);

                                            let w = ui.available_width();
                                            let (rect, resp) = ui.allocate_exact_size(
                                                vec2(w, 28.0),
                                                if dir_opt.is_some() {
                                                    Sense::click()
                                                } else {
                                                    Sense::hover()
                                                },
                                            );
                                            if resp.hovered() && dir_opt.is_some() {
                                                ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
                                                ui.painter().rect_filled(
                                                    rect,
                                                    5,
                                                    blend(th.surface, th.accent, 0.14),
                                                );
                                            }
                                            let text_x = if dir_opt.is_some() {
                                                let ic_center =
                                                    pos2(rect.min.x + 11.0, rect.center().y);
                                                if is_expanded {
                                                    theme::icon_sized(
                                                        ui,
                                                        ic_center,
                                                        Icon::FolderOpen,
                                                        th.accent,
                                                        15.0,
                                                    );
                                                } else {
                                                    theme::icon_sized(
                                                        ui,
                                                        ic_center,
                                                        Icon::Folder,
                                                        amber,
                                                        15.0,
                                                    );
                                                }
                                                rect.min.x + 25.0
                                            } else {
                                                rect.min.x + 4.0
                                            };
                                            ui.painter().text(
                                                pos2(text_x, rect.center().y),
                                                Align2::LEFT_CENTER,
                                                *lbl,
                                                FontId::proportional(13.5),
                                                th.fg,
                                            );
                                            ui.painter().text(
                                                pos2(rect.max.x - 4.0, rect.center().y),
                                                Align2::RIGHT_CENTER,
                                                format_num(*cnt),
                                                FontId::new(13.5, FontFamily::Name("medium".into())),
                                                green,
                                            );

                                            if let Some(dir) = dir_opt {
                                                if resp.clicked() {
                                                    if is_expanded {
                                                        self.expanded_search_queries.remove(q_idx);
                                                    } else {
                                                        self.expanded_search_queries.insert(*q_idx);
                                                    }
                                                }
                                                resp.context_menu(|ui| {
                                                    ui.set_min_width(190.);
                                                    if ui.button("Скопировать путь к папке").clicked()
                                                    {
                                                        ui.ctx().copy_text(
                                                            dir.display().to_string(),
                                                        );
                                                        ui.close_menu();
                                                    }
                                                    if ui.button("Открыть в проводнике").clicked() {
                                                        ui.ctx().copy_text(
                                                            dir.display().to_string(),
                                                        );
                                                        open_folder_in_explorer(&dir);
                                                        ui.close_menu();
                                                    }
                                                });

                                                // Раскрытый список файлов внутри папки запроса
                                                if is_expanded {
                                                    let sub_names = [
                                                        format!("{group}_url_log_pass.txt"),
                                                        format!("{group}_log_pass.txt"),
                                                        format!("{group}_mail_pass.txt"),
                                                        format!("{group}_num_pass.txt"),
                                                    ];
                                                    for fname in sub_names {
                                                        let fpath = dir.join(&fname);
                                                        let Ok(meta) = std::fs::metadata(&fpath)
                                                        else {
                                                            continue;
                                                        };
                                                        let size_str =
                                                            format_short_bytes(meta.len());
                                                        let sw = ui.available_width();
                                                        let (srect, sresp) = ui.allocate_exact_size(
                                                            vec2(sw, 25.0),
                                                            Sense::click(),
                                                        );
                                                        let inner_rect = Rect::from_min_max(
                                                            pos2(srect.min.x + 14.0, srect.min.y),
                                                            srect.max,
                                                        );
                                                        if sresp.hovered() {
                                                            ui.ctx().set_cursor_icon(
                                                                CursorIcon::PointingHand,
                                                            );
                                                            ui.painter().rect_filled(
                                                                inner_rect,
                                                                4,
                                                                blend(th.surface, th.accent, 0.12),
                                                            );
                                                        }
                                                        theme::icon_sized(
                                                            ui,
                                                            pos2(
                                                                inner_rect.min.x + 10.0,
                                                                inner_rect.center().y,
                                                            ),
                                                            Icon::File,
                                                            if sresp.hovered() {
                                                                th.accent
                                                            } else {
                                                                th.muted
                                                            },
                                                            13.0,
                                                        );
                                                        ui.painter().text(
                                                            pos2(
                                                                inner_rect.min.x + 22.0,
                                                                inner_rect.center().y,
                                                            ),
                                                            Align2::LEFT_CENTER,
                                                            &fname,
                                                            FontId::monospace(12.0),
                                                            if sresp.hovered() {
                                                                th.fg
                                                            } else {
                                                                th.muted
                                                            },
                                                        );
                                                        ui.painter().text(
                                                            pos2(
                                                                inner_rect.max.x - 4.0,
                                                                inner_rect.center().y,
                                                            ),
                                                            Align2::RIGHT_CENTER,
                                                            size_str,
                                                            FontId::proportional(11.5),
                                                            th.muted,
                                                        );
                                                        if sresp.clicked() {
                                                            open_path = Some(fpath.clone());
                                                        }
                                                        sresp.context_menu(|ui| {
                                                            ui.set_min_width(190.);
                                                            if ui
                                                                .button("Открыть в Блокноте")
                                                                .clicked()
                                                            {
                                                                open_path = Some(fpath.clone());
                                                                ui.close_menu();
                                                            }
                                                            if ui
                                                                .button("Скопировать путь")
                                                                .clicked()
                                                            {
                                                                ui.ctx().copy_text(
                                                                    fpath.display().to_string(),
                                                                );
                                                                ui.close_menu();
                                                            }
                                                            if ui
                                                                .button("Открыть в проводнике")
                                                                .clicked()
                                                            {
                                                                open_file_in_explorer(&fpath);
                                                                ui.close_menu();
                                                            }
                                                        });
                                                    }
                                                }
                                            }
                                        }
                                    });
                            }
                        }
                        if let Some(fp) = open_path {
                            self.viewer.open_file(fp);
                        }
                    });
            });
    }

    fn render_search_footer(
        &mut self,
        ui: &mut Ui,
        th: &AppliedTheme,
        green: Color32,
        amber: Color32,
        red: Color32,
    ) {
        let running = self.is_search_running();

        if let Some(sp) = &self.search_progress {
            let frac = sp.fraction().clamp(0.0, 1.0);
            let is_done = sp.done.load(Ordering::Acquire);
            let is_cancelled = sp.cancelled.load(Ordering::Relaxed);
            let is_paused = !is_done && sp.paused.load(Ordering::Relaxed);
            let err = sp.error.lock().ok().and_then(|g| g.clone());

            let (bar_rect, _) =
                ui.allocate_exact_size(vec2(ui.available_width(), 5.), Sense::hover());
            ui.painter().rect_filled(bar_rect, 3, th.border);
            if frac > 0.0 {
                let fill_rect = Rect::from_min_size(
                    bar_rect.min,
                    vec2((bar_rect.width() * frac).max(6.), bar_rect.height()),
                );
                let col = if err.is_some() {
                    red
                } else if is_done && !is_cancelled {
                    green
                } else if is_paused {
                    amber
                } else {
                    th.accent
                };
                ui.painter().rect_filled(fill_rect, 3, col);
            }

            let speed = sp.lines_per_sec();
            let (status_text, status_color) = if let Some(e) = &err {
                (format!("Ошибка: {e}"), red)
            } else if is_done {
                let elapsed = format_duration(sp.active_elapsed_ms() / 1000);
                let found = format_num(sp.matched_lines.load(Ordering::Relaxed));
                if is_cancelled {
                    (format!("Остановлено · найдено: {found}"), amber)
                } else {
                    (
                        format!(
                            "Готово · найдено: {found} · ~{} строк/с · за {elapsed}",
                            format_num(speed)
                        ),
                        green,
                    )
                }
            } else if is_paused {
                (
                    format!("Пауза · {:.0}%", frac * 100.0),
                    amber,
                )
            } else {
                let eta = sp
                    .eta_seconds()
                    .map(|s| format!(" · осталось {}", format_duration(s)))
                    .unwrap_or_default();
                let spd = if speed > 0 {
                    format!(" · ~{} строк/с", format_num(speed))
                } else {
                    String::new()
                };
                (format!("Поиск: {:.0}%{spd}{eta}", frac * 100.0), th.muted)
            };
            ui.label(RichText::new(status_text).size(12.5).color(status_color));
        }

        let has_queries = !domain_searcher::parse_queries(&self.search_queries).is_empty();
        let can_start = !self.input_paths.is_empty() && has_queries;
        let is_paused = self
            .search_progress
            .as_ref()
            .is_some_and(|p| p.paused.load(Ordering::Relaxed));
        match render_footer_buttons(ui, th, running, is_paused, can_start) {
            FooterAction::Start => self.start_domain_search(ui.ctx()),
            FooterAction::TogglePause => {
                if let Some(sp) = &self.search_progress {
                    sp.set_paused(!is_paused);
                }
            }
            FooterAction::Stop => {
                if let Some(sp) = &self.search_progress {
                    sp.cancel();
                }
            }
            FooterAction::None => {}
        }
    }

    fn render_password_search(
        &mut self,
        ui: &mut Ui,
        th: &AppliedTheme,
        green: Color32,
        purple: Color32,
        amber: Color32,
    ) {
        let running = self.is_pass_running();

        ScrollArea::vertical()
            .id_salt("password_search_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                Frame::new()
                    .inner_margin(Margin {
                        right: 12,
                        ..Default::default()
                    })
                    .show(ui, |ui| {
                        ui.add_enabled_ui(!running, |ui| {
                            // 1. Входные файлы
                            setting_row(ui, th, Icon::Folder, "Вход", |ui| {
                                let label = match self.input_paths.len() {
                                    0 => "Выбрать файлы".to_string(),
                                    1 => self.input_paths[0]
                                        .file_name()
                                        .unwrap_or(self.input_paths[0].as_os_str())
                                        .to_string_lossy()
                                        .into_owned(),
                                    n => format!("Файлов: {n}"),
                                };
                                let tooltip = if self.input_paths.is_empty() {
                                    "Выбрать один или несколько .txt файлов".to_string()
                                } else {
                                    self.input_paths
                                        .iter()
                                        .map(|p| p.display().to_string())
                                        .collect::<Vec<_>>()
                                        .join("\n")
                                };
                                let f_btn = ui
                                    .add_sized(
                                        [206., 32.],
                                        Button::new(RichText::new(label).size(13.5))
                                            .truncate()
                                            .fill(th.surface),
                                    )
                                    .on_hover_text(tooltip);
                                if f_btn.clicked() {
                                    if let Some(files) = rfd::FileDialog::new()
                                        .add_filter("Текстовые базы", &["txt"])
                                        .pick_files()
                                    {
                                        if !files.is_empty() {
                                            if let Some(prev) = &self.line_count_task {
                                                prev.cancelled.store(true, Ordering::Relaxed);
                                            }
                                            let ctx_clone = ui.ctx().clone();
                                            self.line_count_task = Some(LineCountTask::start(
                                                files.clone(),
                                                self.theme_overrides.threads,
                                                move || ctx_clone.request_repaint(),
                                            ));
                                            self.input_paths = files;
                                        }
                                    }
                                }
                            });

                            // 2. Минимум повторений (N) с автоформатированием пробелами
                            setting_row(ui, th, Icon::Split, "Повторений от", |ui| {
                                ui.label(RichText::new("раз").size(13.).color(th.muted));
                                let edit_out = TextEdit::singleline(&mut self.pass_min_input)
                                    .margin(Margin::symmetric(8, 5))
                                    .desired_width(110.)
                                    .horizontal_align(Align::RIGHT)
                                    .font(FontId::monospace(13.5))
                                    .show(ui);
                                if edit_out.response.changed() {
                                    let digits: String = self
                                        .pass_min_input
                                        .chars()
                                        .filter(|c| c.is_ascii_digit())
                                        .take(9)
                                        .collect();
                                    if digits.is_empty() {
                                        self.pass_min_input.clear();
                                    } else if let Ok(val) = digits.parse::<u64>() {
                                        let clamped = val.clamp(1, 100_000_000);
                                        let formatted = format_num(clamped);
                                        if self.pass_min_input != formatted {
                                            self.pass_min_input = formatted;
                                            let end = self.pass_min_input.chars().count();
                                            let mut state = edit_out.state;
                                            state.cursor.set_char_range(Some(
                                                text::CCursorRange::one(text::CCursor::new(end)),
                                            ));
                                            state.store(ui.ctx(), edit_out.response.id);
                                        }
                                        self.pass_min_count = clamped;
                                    }
                                }
                                if edit_out.response.lost_focus() {
                                    self.pass_min_input = format_num(self.pass_min_count);
                                }
                            });

                            // 3. Без учёта регистра
                            setting_row(ui, th, Icon::User, "Без учёта регистра", |ui| {
                                custom_checkbox(
                                    ui,
                                    &mut self.pass_case_insensitive,
                                    th.accent,
                                    th.border,
                                );
                            });
                        });

                        ui.add_space(6.);

                        // Широкая карточка: всего/примерно строк в файлах
                        let (total_title, total_in_base_text) =
                            if let Some(pp) = &self.pass_progress {
                                if pp.done.load(Ordering::Acquire)
                                    && !pp.cancelled.load(Ordering::Relaxed)
                                {
                                    (
                                        "Всего строк в файлах",
                                        format_num(pp.total_lines.load(Ordering::Relaxed)),
                                    )
                                } else if let Some(t) = &self.line_count_task {
                                    if t.is_exact.load(Ordering::Acquire) {
                                        (
                                            "Всего строк в файлах",
                                            format_num(t.count.load(Ordering::Relaxed)),
                                        )
                                    } else {
                                        let est = t.estimated.load(Ordering::Relaxed);
                                        (
                                            "Примерно строк в файлах",
                                            if est > 0 {
                                                format!("~{}", format_num(est))
                                            } else {
                                                "…".to_string()
                                            },
                                        )
                                    }
                                } else {
                                    ("Примерно строк в файлах", "0".to_string())
                                }
                            } else if let Some(t) = &self.line_count_task {
                                if t.is_exact.load(Ordering::Acquire) {
                                    (
                                        "Всего строк в файлах",
                                        format_num(t.count.load(Ordering::Relaxed)),
                                    )
                                } else {
                                    let est = t.estimated.load(Ordering::Relaxed);
                                    (
                                        "Примерно строк в файлах",
                                        if est > 0 {
                                            format!("~{}", format_num(est))
                                        } else {
                                            "…".to_string()
                                        },
                                    )
                                }
                            } else {
                                ("Примерно строк в файлах", "0".to_string())
                            };
                        stat_wide(ui, th, total_title, &total_in_base_text, Icon::File, th.accent);

                        // 2×2 карточки
                        let (processed, unique_p, popular_p, top1_c) =
                            if let Some(pp) = &self.pass_progress {
                                (
                                    pp.total_lines.load(Ordering::Relaxed),
                                    pp.unique_passwords.load(Ordering::Relaxed),
                                    pp.popular_count.load(Ordering::Relaxed),
                                    pp.top_hit_count.load(Ordering::Relaxed),
                                )
                            } else {
                                (0, 0, 0, 0)
                            };

                        let _ = stat_pair(
                            ui,
                            th,
                            false,
                            ("Обработано", processed, Icon::File, th.accent, None),
                            ("Популярных", popular_p, Icon::User, green, None),
                        );
                        let _ = stat_pair(
                            ui,
                            th,
                            false,
                            ("Уникальных", unique_p, Icon::Copy, amber, None),
                            ("Макс. повторов", top1_c, Icon::Split, purple, None),
                        );

                        // Живой Топ-50 популярных паролей + кнопка открыть `passwords.txt` в Блокноте
                        let mut open_file: Option<PathBuf> = None;
                        if let Some(pp) = &self.pass_progress {
                            let top = pp.top_preview.lock().map(|g| g.clone()).unwrap_or_default();
                            let res_file = pp.result_file.lock().ok().and_then(|g| g.clone());
                            if !top.is_empty() {
                                ui.add_space(4.);
                                ui.horizontal(|ui| {
                                    ui.label(
                                        medium("Топ популярных паролей", 13.5).color(th.muted),
                                    );
                                    if let Some(rf) = &res_file {
                                        ui.with_layout(
                                            Layout::right_to_left(Align::Center),
                                            |ui| {
                                                let btn = Button::new(
                                                    RichText::new("Открыть passwords.txt")
                                                        .size(12.)
                                                        .color(th.accent),
                                                )
                                                .frame(false);
                                                let r = ui.add(btn);
                                                if r.hovered() {
                                                    ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
                                                }
                                                if r.clicked() {
                                                    open_file = Some(rf.clone());
                                                }
                                                let rf_c = rf.clone();
                                                r.context_menu(|ui| {
                                                    ui.set_min_width(195.);
                                                    if ui.button("Открыть в Блокноте").clicked() {
                                                        open_file = Some(rf_c.clone());
                                                        ui.close_menu();
                                                    }
                                                    if ui
                                                        .button("Скопировать путь к файлу")
                                                        .clicked()
                                                    {
                                                        ui.ctx()
                                                            .copy_text(rf_c.display().to_string());
                                                        ui.close_menu();
                                                    }
                                                    if ui.button("Открыть в проводнике").clicked() {
                                                        open_file_in_explorer(&rf_c);
                                                        ui.close_menu();
                                                    }
                                                });
                                            },
                                        );
                                    }
                                });

                                Frame::new()
                                    .fill(th.surface)
                                    .stroke(Stroke::new(1.0_f32, th.border))
                                    .corner_radius(8)
                                    .inner_margin(Margin::symmetric(12, 6))
                                    .show(ui, |ui| {
                                        for (i, (pass, cnt)) in top.iter().enumerate() {
                                            if i > 0 {
                                                ui.separator();
                                            }
                                            let w = ui.available_width();
                                            let (rect, resp) = ui.allocate_exact_size(
                                                vec2(w, 26.0),
                                                Sense::click(),
                                            );
                                            if resp.hovered() {
                                                ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
                                                ui.painter().rect_filled(
                                                    rect,
                                                    5,
                                                    blend(th.surface, th.accent, 0.14),
                                                );
                                            }
                                            let display_p: String = if pass.chars().count() > 28 {
                                                format!(
                                                    "{}…",
                                                    pass.chars().take(28).collect::<String>()
                                                )
                                            } else {
                                                pass.clone()
                                            };
                                            ui.painter().text(
                                                pos2(rect.min.x + 4.0, rect.center().y),
                                                Align2::LEFT_CENTER,
                                                display_p,
                                                FontId::monospace(13.),
                                                th.fg,
                                            );
                                            ui.painter().text(
                                                pos2(rect.max.x - 4.0, rect.center().y),
                                                Align2::RIGHT_CENTER,
                                                format_num(*cnt),
                                                FontId::new(13., FontFamily::Name("medium".into())),
                                                green,
                                            );
                                            if resp.on_hover_text("Копировать пароль").clicked() {
                                                ui.ctx().copy_text(pass.clone());
                                            }
                                        }
                                    });
                            }
                        }
                        if let Some(rf) = open_file {
                            self.viewer.open_file(rf);
                        }
                    });
            });
    }

    fn render_password_footer(
        &mut self,
        ui: &mut Ui,
        th: &AppliedTheme,
        green: Color32,
        amber: Color32,
        red: Color32,
    ) {
        let running = self.is_pass_running();

        if let Some(pp) = &self.pass_progress {
            let frac = pp.fraction().clamp(0.0, 1.0);
            let is_done = pp.done.load(Ordering::Acquire);
            let is_cancelled = pp.cancelled.load(Ordering::Relaxed);
            let is_paused = !is_done && pp.paused.load(Ordering::Relaxed);
            let err = pp.error.lock().ok().and_then(|g| g.clone());

            let (bar_rect, _) =
                ui.allocate_exact_size(vec2(ui.available_width(), 5.), Sense::hover());
            ui.painter().rect_filled(bar_rect, 3, th.border);
            if frac > 0.0 {
                let fill_rect = Rect::from_min_size(
                    bar_rect.min,
                    vec2((bar_rect.width() * frac).max(6.), bar_rect.height()),
                );
                let col = if err.is_some() {
                    red
                } else if is_done && !is_cancelled {
                    green
                } else if is_paused {
                    amber
                } else {
                    th.accent
                };
                ui.painter().rect_filled(fill_rect, 3, col);
            }

            let speed = pp.lines_per_sec();
            let (status_text, status_color) = if let Some(e) = &err {
                (format!("Ошибка: {e}"), red)
            } else if is_done {
                let elapsed = format_duration(pp.active_elapsed_ms() / 1000);
                let found = format_num(pp.popular_count.load(Ordering::Relaxed));
                if is_cancelled {
                    ("Остановлено".to_string(), amber)
                } else {
                    (
                        format!(
                            "Готово · найдено: {found} · ~{} строк/с · за {elapsed}",
                            format_num(speed)
                        ),
                        green,
                    )
                }
            } else if is_paused {
                (format!("Пауза · {:.0}%", frac * 100.0), amber)
            } else {
                let eta = pp
                    .eta_seconds()
                    .map(|s| format!(" · осталось {}", format_duration(s)))
                    .unwrap_or_default();
                let spd = if speed > 0 {
                    format!(" · ~{} строк/с", format_num(speed))
                } else {
                    String::new()
                };
                (format!("Анализ: {:.0}%{spd}{eta}", frac * 100.0), th.muted)
            };
            ui.label(RichText::new(status_text).size(12.5).color(status_color));
        }

        let can_start = !self.input_paths.is_empty();
        let is_paused = self
            .pass_progress
            .as_ref()
            .is_some_and(|p| p.paused.load(Ordering::Relaxed));
        match render_footer_buttons(ui, th, running, is_paused, can_start) {
            FooterAction::Start => self.start_password_search(ui.ctx()),
            FooterAction::TogglePause => {
                if let Some(pp) = &self.pass_progress {
                    pp.set_paused(!is_paused);
                }
            }
            FooterAction::Stop => {
                if let Some(pp) = &self.pass_progress {
                    pp.cancel();
                }
            }
            FooterAction::None => {}
        }
    }

    fn check_job_completions(&mut self, ctx: &Context) {
        let open_dir = self.theme_overrides.open_folder_on_done;
        let play_snd = self.theme_overrides.sound_on_done;
        let tg_ready = self.theme_overrides.tg_enabled
            && !self.theme_overrides.tg_token.trim().is_empty()
            && !self.theme_overrides.tg_chat_id.trim().is_empty();
        let mut completed_dir: Option<Option<PathBuf>> = None;
        let mut tg_generic_report: Option<telegram::GenericReportData> = None;

        if !self.job_done_notified[0] {
            if let Some(p) = &self.progress {
                if p.done.load(Ordering::Acquire) {
                    self.job_done_notified[0] = true;
                    if !p.cancelled.load(Ordering::Relaxed)
                        && p.error.lock().ok().and_then(|g| g.clone()).is_none()
                    {
                        completed_dir = Some(
                            p.resolved_output_dir.lock().ok().and_then(|g| g.clone()),
                        );
                    }
                }
            }
        }
        if !self.job_done_notified[1] {
            if let Some(p) = &self.search_progress {
                if p.done.load(Ordering::Acquire) {
                    self.job_done_notified[1] = true;
                    if !p.cancelled.load(Ordering::Relaxed)
                        && p.error.lock().ok().and_then(|g| g.clone()).is_none()
                    {
                        completed_dir = Some(
                            p.resolved_output_dir.lock().ok().and_then(|g| g.clone()),
                        );
                    }
                }
            }
        }
        if !self.job_done_notified[2] {
            if let Some(p) = &self.pass_progress {
                if p.done.load(Ordering::Acquire) {
                    self.job_done_notified[2] = true;
                    if !p.cancelled.load(Ordering::Relaxed)
                        && p.error.lock().ok().and_then(|g| g.clone()).is_none()
                    {
                        completed_dir = Some(
                            p.resolved_output_dir.lock().ok().and_then(|g| g.clone()),
                        );
                    }
                }
            }
        }
        if !self.job_done_notified[3] {
            if let Some(p) = &self.dom_stats_progress {
                if p.done.load(Ordering::Acquire) {
                    self.job_done_notified[3] = true;
                    if !p.cancelled.load(Ordering::Relaxed)
                        && p.error.lock().ok().and_then(|g| g.clone()).is_none()
                    {
                        let out_dir = p.resolved_output_dir.lock().ok().and_then(|g| g.clone());
                        completed_dir = Some(out_dir.clone());
                        if tg_ready {
                            let folder = out_dir
                                .and_then(|d| d.file_name().map(|n| n.to_string_lossy().into_owned()))
                                .unwrap_or_default();
                            let top = p.top_preview.lock().map(|g| g.clone()).unwrap_or_default();
                            let extra_lines = top
                                .iter()
                                .take(10)
                                .map(|(d, c)| format!("{d} — {}", format_num(*c)))
                                .collect();
                            tg_generic_report = Some(telegram::GenericReportData {
                                title: "Счётчик доменов".into(),
                                metrics: vec![
                                    (
                                        "Обработано строк".into(),
                                        format_num(p.total_lines.load(Ordering::Relaxed)),
                                        (34, 139, 230),
                                    ),
                                    (
                                        "Найдено записей".into(),
                                        format_num(p.matched_lines.load(Ordering::Relaxed)),
                                        (81, 207, 102),
                                    ),
                                    (
                                        "Уникальных доменов".into(),
                                        format_num(p.unique_domains.load(Ordering::Relaxed)),
                                        (177, 151, 252),
                                    ),
                                ],
                                extra_lines,
                                output_folder_name: folder,
                            });
                        }
                    }
                }
            }
        }
        if !self.job_done_notified[4] {
            if let Some(p) = &self.ap_progress {
                if p.done.load(Ordering::Acquire) {
                    self.job_done_notified[4] = true;
                    if !p.cancelled.load(Ordering::Relaxed)
                        && p.error.lock().ok().and_then(|g| g.clone()).is_none()
                    {
                        let out_dir = p.resolved_output_dir.lock().ok().and_then(|g| g.clone());
                        completed_dir = Some(out_dir.clone());
                        if tg_ready {
                            let folder = out_dir
                                .and_then(|d| d.file_name().map(|n| n.to_string_lossy().into_owned()))
                                .unwrap_or_default();
                            let checked = p.checked_lines.load(Ordering::Relaxed);
                            let priv_n = p.private_lines.load(Ordering::Relaxed);
                            let pub_n = p.public_lines.load(Ordering::Relaxed);
                            let pct = if checked > 0 {
                                priv_n as f64 / checked as f64 * 100.0
                            } else {
                                0.0
                            };
                            tg_generic_report = Some(telegram::GenericReportData {
                                title: "Локальный AntiPublic".into(),
                                metrics: vec![
                                    (
                                        "Проверено строк".into(),
                                        format_num(checked),
                                        (34, 139, 230),
                                    ),
                                    (
                                        "Приват (уникальные)".into(),
                                        format!("{} ({pct:.1}%)", format_num(priv_n)),
                                        (81, 207, 102),
                                    ),
                                    (
                                        "Паблик (совпадения)".into(),
                                        format_num(pub_n),
                                        (252, 196, 25),
                                    ),
                                    (
                                        "В главной базе".into(),
                                        format_num(p.indexed_lines.load(Ordering::Relaxed)),
                                        (177, 151, 252),
                                    ),
                                ],
                                extra_lines: Vec::new(),
                                output_folder_name: folder,
                            });
                        }
                    }
                }
            }
        }
        for (slot, prog) in [
            (5usize, &self.join_progress),
            (6usize, &self.dedup_progress),
            (7usize, &self.chunk_progress),
        ] {
            if !self.job_done_notified[slot] {
                if let Some(p) = prog {
                    if p.done.load(Ordering::Acquire) {
                        self.job_done_notified[slot] = true;
                        if !p.cancelled.load(Ordering::Relaxed)
                            && p.error.lock().ok().and_then(|g| g.clone()).is_none()
                        {
                            let out_dir =
                                p.resolved_output_dir.lock().ok().and_then(|g| g.clone());
                            completed_dir = Some(out_dir.clone());
                            if tg_ready {
                                let folder = out_dir
                                    .and_then(|d| {
                                        d.file_name().map(|n| n.to_string_lossy().into_owned())
                                    })
                                    .unwrap_or_default();
                                let title = match slot {
                                    5 => "Склейщик",
                                    6 => "Удаление дублей",
                                    _ => "Разделитель файлов",
                                };
                                let count_label = if slot == 7 {
                                    "Создано частей"
                                } else {
                                    "Обработано файлов"
                                };
                                tg_generic_report = Some(telegram::GenericReportData {
                                    title: title.into(),
                                    metrics: vec![
                                        (
                                            "Уникальных строк".into(),
                                            format_num(p.written_lines.load(Ordering::Relaxed)),
                                            (81, 207, 102),
                                        ),
                                        (
                                            "Удалено дублей".into(),
                                            format_num(p.duplicates.load(Ordering::Relaxed)),
                                            (252, 196, 25),
                                        ),
                                        (
                                            count_label.into(),
                                            format_num(p.files_done.load(Ordering::Relaxed)),
                                            (34, 139, 230),
                                        ),
                                    ],
                                    extra_lines: Vec::new(),
                                    output_folder_name: folder,
                                });
                            }
                        }
                    }
                }
            }
        }

        if let Some(report) = tg_generic_report {
            let token = self.theme_overrides.tg_token.clone();
            let chat_id = self.theme_overrides.tg_chat_id.clone();
            let status_ref = Arc::clone(&self.tg_status);
            let ctx_clone = ctx.clone();
            std::thread::spawn(move || {
                let caption = telegram::build_generic_caption(&report);
                let png = telegram::render_generic_report_png(&report);
                let res = telegram::send_report(&token, &chat_id, &caption, Some(&png))
                    .map(|()| "Отчёт отправлен в Telegram".to_string());
                if let Ok(mut g) = status_ref.lock() {
                    *g = Some(res);
                }
                ctx_clone.request_repaint();
            });
        }

        if let Some(dir_opt) = completed_dir {
            if play_snd {
                play_done_sound();
            }
            if open_dir {
                if let Some(dir) = dir_opt {
                    if dir.exists() {
                        open_folder_in_explorer(&dir);
                    }
                }
            }
        }
    }

    fn render_antipublic(
        &mut self,
        ui: &mut Ui,
        th: &AppliedTheme,
        green: Color32,
        amber: Color32,
    ) {
        let running = self.is_ap_running();

        ScrollArea::vertical()
            .id_salt("antipublic_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                Frame::new()
                    .inner_margin(Margin {
                        right: 12,
                        ..Default::default()
                    })
                    .show(ui, |ui| {
                        ui.add_enabled_ui(!running, |ui| {
                            // 1. Новая база (что проверяем)
                            setting_row(ui, th, Icon::File, "Новая база", |ui| {
                                let label = match self.input_paths.len() {
                                    0 => "Выбрать файлы".to_string(),
                                    1 => self.input_paths[0]
                                        .file_name()
                                        .unwrap_or(self.input_paths[0].as_os_str())
                                        .to_string_lossy()
                                        .into_owned(),
                                    n => format!("Файлов: {n}"),
                                };
                                let btn = ui
                                    .add_sized(
                                        [206., 32.],
                                        Button::new(RichText::new(label).size(13.5))
                                            .truncate()
                                            .fill(th.surface),
                                    )
                                    .on_hover_text("Файлы новой базы для проверки на уникальность");
                                if btn.clicked() {
                                    if let Some(files) = rfd::FileDialog::new()
                                        .add_filter("Текстовые базы", &["txt"])
                                        .pick_files()
                                    {
                                        if !files.is_empty() {
                                            self.input_paths = files;
                                        }
                                    }
                                }
                            });

                            // 2. База AntiPublic (старые базы)
                            setting_row(ui, th, Icon::Folder, "База AntiPublic", |ui| {
                                let label = match self.ap_base_paths.len() {
                                    0 => "Выбрать файлы".to_string(),
                                    1 => self.ap_base_paths[0]
                                        .file_name()
                                        .unwrap_or(self.ap_base_paths[0].as_os_str())
                                        .to_string_lossy()
                                        .into_owned(),
                                    n => format!("Файлов: {n}"),
                                };
                                let btn = ui
                                    .add_sized(
                                        [206., 32.],
                                        Button::new(RichText::new(label).size(13.5))
                                            .truncate()
                                            .fill(th.surface),
                                    )
                                    .on_hover_text(
                                        "Старые базы, с которыми сравниваем (можно выбрать сразу много файлов)",
                                    );
                                if btn.clicked() {
                                    if let Some(files) = rfd::FileDialog::new()
                                        .add_filter("Текстовые базы", &["txt"])
                                        .pick_files()
                                    {
                                        if !files.is_empty() {
                                            self.ap_base_paths = files;
                                        }
                                    }
                                }
                            });

                            setting_row(ui, th, Icon::Copy, "Удалять дубли внутри новой", |ui| {
                                custom_checkbox(
                                    ui,
                                    &mut self.ap_dedup_private,
                                    th.accent,
                                    th.border,
                                );
                            });
                            setting_row(ui, th, Icon::File, "Сохранять public.txt", |ui| {
                                custom_checkbox(
                                    ui,
                                    &mut self.ap_save_public,
                                    th.accent,
                                    th.border,
                                );
                            });
                            setting_row(
                                ui,
                                th,
                                Icon::Plus,
                                "Дописывать приват в главную базу",
                                |ui| {
                                    custom_checkbox(
                                        ui,
                                        &mut self.ap_append_to_base,
                                        th.accent,
                                        th.border,
                                    );
                                },
                            );
                        });

                        ui.add_space(6.);

                        let (indexed, checked, priv_c, pub_c, priv_file) =
                            if let Some(ap) = &self.ap_progress {
                                (
                                    ap.indexed_lines.load(Ordering::Relaxed),
                                    ap.checked_lines.load(Ordering::Relaxed),
                                    ap.private_lines.load(Ordering::Relaxed),
                                    ap.public_lines.load(Ordering::Relaxed),
                                    ap.private_file.lock().ok().and_then(|g| g.clone()),
                                )
                            } else {
                                (0, 0, 0, 0, None)
                            };

                        let priv_text = if checked > 0 {
                            let pct = (priv_c as f64 * 100.0) / (checked as f64);
                            format!("{}  ({pct:.1}%)", format_num(priv_c))
                        } else {
                            format_num(priv_c)
                        };
                        stat_wide(ui, th, "Приват (уникальные)", &priv_text, Icon::File, green);

                        let _ = stat_pair(
                            ui,
                            th,
                            false,
                            ("Паблик (совпадения)", pub_c, Icon::Copy, amber, None),
                            ("В базе AntiPublic", indexed, Icon::Folder, th.accent, None),
                        );

                        if let Some(fp) = priv_file {
                            if !running && fp.exists() {
                                ui.add_space(4.);
                                let btn = Button::new(
                                    medium("Открыть private.txt в Блокноте", 13.5).color(th.fg),
                                )
                                .fill(th.surface)
                                .stroke(Stroke::new(1.0_f32, th.border))
                                .corner_radius(8);
                                let resp = ui.add_sized([ui.available_width(), 34.], btn);
                                if resp.clicked() {
                                    self.viewer.open_file(fp.clone());
                                }
                                resp.context_menu(|ui| {
                                    ui.set_min_width(190.);
                                    if ui.button("Открыть в Блокноте").clicked() {
                                        self.viewer.open_file(fp.clone());
                                        ui.close_menu();
                                    }
                                    if ui.button("Скопировать путь").clicked() {
                                        ui.ctx().copy_text(fp.display().to_string());
                                        ui.close_menu();
                                    }
                                    if ui.button("Открыть в проводнике").clicked() {
                                        open_file_in_explorer(&fp);
                                        ui.close_menu();
                                    }
                                });
                            }
                        }
                    });
            });
    }

    fn render_antipublic_footer(
        &mut self,
        ui: &mut Ui,
        th: &AppliedTheme,
        green: Color32,
        amber: Color32,
        red: Color32,
    ) {
        let running = self.is_ap_running();
        if let Some(ap) = &self.ap_progress {
            let frac = ap.fraction().clamp(0.0, 1.0);
            let is_done = ap.done.load(Ordering::Acquire);
            let is_cancelled = ap.cancelled.load(Ordering::Relaxed);
            let is_paused = !is_done && ap.paused.load(Ordering::Relaxed);
            let phase = ap.phase.load(Ordering::Relaxed);
            let err = ap.error.lock().ok().and_then(|g| g.clone());

            let (bar_rect, _) =
                ui.allocate_exact_size(vec2(ui.available_width(), 5.), Sense::hover());
            ui.painter().rect_filled(bar_rect, 3, th.border);
            if frac > 0.0 {
                let fill_rect = Rect::from_min_size(
                    bar_rect.min,
                    vec2((bar_rect.width() * frac).max(6.), bar_rect.height()),
                );
                let col = if err.is_some() {
                    red
                } else if is_done && !is_cancelled {
                    green
                } else if is_paused {
                    amber
                } else {
                    th.accent
                };
                ui.painter().rect_filled(fill_rect, 3, col);
            }

            let speed = ap.lines_per_sec();
            let (status_text, status_color) = if let Some(e) = &err {
                (format!("Ошибка: {e}"), red)
            } else if is_done {
                let elapsed = format_duration(ap.active_elapsed_ms() / 1000);
                let priv_c = format_num(ap.private_lines.load(Ordering::Relaxed));
                if is_cancelled {
                    (format!("Остановлено · приват: {priv_c}"), amber)
                } else {
                    (
                        format!(
                            "Готово · приват: {priv_c} · ~{} строк/с · за {elapsed}",
                            format_num(speed)
                        ),
                        green,
                    )
                }
            } else if is_paused {
                (format!("Пауза · {:.0}%", frac * 100.0), amber)
            } else {
                let eta = ap
                    .eta_seconds()
                    .map(|s| format!(" · осталось {}", format_duration(s)))
                    .unwrap_or_default();
                let spd = if speed > 0 {
                    format!(" · ~{} строк/с", format_num(speed))
                } else {
                    String::new()
                };
                let verb = if phase == 1 {
                    "Индексация"
                } else {
                    "Проверка"
                };
                (format!("{verb}: {:.0}%{spd}{eta}", frac * 100.0), th.muted)
            };
            ui.label(RichText::new(status_text).size(12.5).color(status_color));
        }

        let can_start = !self.input_paths.is_empty() && !self.ap_base_paths.is_empty();
        let is_paused = self
            .ap_progress
            .as_ref()
            .is_some_and(|p| p.paused.load(Ordering::Relaxed));
        match render_footer_buttons(ui, th, running, is_paused, can_start) {
            FooterAction::Start => self.start_antipublic(ui.ctx()),
            FooterAction::TogglePause => {
                if let Some(ap) = &self.ap_progress {
                    ap.set_paused(!is_paused);
                }
            }
            FooterAction::Stop => {
                if let Some(ap) = &self.ap_progress {
                    ap.cancel();
                }
            }
            FooterAction::None => {}
        }
    }

    fn render_domain_stats(
        &mut self,
        ui: &mut Ui,
        th: &AppliedTheme,
        green: Color32,
        purple: Color32,
        amber: Color32,
    ) {
        let running = self.is_dom_stats_running();

        ScrollArea::vertical()
            .id_salt("domain_stats_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                Frame::new()
                    .inner_margin(Margin {
                        right: 12,
                        ..Default::default()
                    })
                    .show(ui, |ui| {
                        ui.add_enabled_ui(!running, |ui| {
                            setting_row(ui, th, Icon::Folder, "Вход", |ui| {
                                let label = match self.input_paths.len() {
                                    0 => "Выбрать файлы".to_string(),
                                    1 => self.input_paths[0]
                                        .file_name()
                                        .unwrap_or(self.input_paths[0].as_os_str())
                                        .to_string_lossy()
                                        .into_owned(),
                                    n => format!("Файлов: {n}"),
                                };
                                let btn = ui
                                    .add_sized(
                                        [206., 32.],
                                        Button::new(RichText::new(label).size(13.5))
                                            .truncate()
                                            .fill(th.surface),
                                    )
                                    .on_hover_text("Выбрать один или несколько .txt файлов");
                                if btn.clicked() {
                                    if let Some(files) = rfd::FileDialog::new()
                                        .add_filter("Текстовые базы", &["txt"])
                                        .pick_files()
                                    {
                                        if !files.is_empty() {
                                            self.input_paths = files;
                                        }
                                    }
                                }
                            });

                            setting_row(ui, th, Icon::Globe, "Что считать", |ui| {
                                let mail_active =
                                    self.dom_stats_mode == domain_stats::DomainStatsMode::MailDomains;
                                let web_active = !mail_active;

                                let mail_btn = Button::new(
                                    RichText::new("Почты (@)")
                                        .size(12.5)
                                        .color(if mail_active {
                                            contrast_text(th.button_bg)
                                        } else {
                                            th.fg
                                        }),
                                )
                                .fill(if mail_active { th.button_bg } else { th.surface })
                                .stroke(if mail_active {
                                    Stroke::NONE
                                } else {
                                    Stroke::new(1.0_f32, th.border)
                                })
                                .corner_radius(6);
                                if ui.add_sized([98., 30.], mail_btn).clicked() {
                                    self.dom_stats_mode = domain_stats::DomainStatsMode::MailDomains;
                                }

                                let web_btn = Button::new(
                                    RichText::new("Домены")
                                        .size(12.5)
                                        .color(if web_active {
                                            contrast_text(th.button_bg)
                                        } else {
                                            th.fg
                                        }),
                                )
                                .fill(if web_active { th.button_bg } else { th.surface })
                                .stroke(if web_active {
                                    Stroke::NONE
                                } else {
                                    Stroke::new(1.0_f32, th.border)
                                })
                                .corner_radius(6);
                                if ui.add_sized([98., 30.], web_btn).clicked() {
                                    self.dom_stats_mode = domain_stats::DomainStatsMode::WebDomains;
                                }
                            });
                        });

                        ui.add_space(6.);

                        let (processed, matched, unique_d, top_c) =
                            if let Some(ds) = &self.dom_stats_progress {
                                (
                                    ds.total_lines.load(Ordering::Relaxed),
                                    ds.matched_lines.load(Ordering::Relaxed),
                                    ds.unique_domains.load(Ordering::Relaxed),
                                    ds.top_hit_count.load(Ordering::Relaxed),
                                )
                            } else {
                                (0, 0, 0, 0)
                            };

                        let _ = stat_pair(
                            ui,
                            th,
                            false,
                            ("Обработано", processed, Icon::File, th.accent, None),
                            ("Уникальных", unique_d, Icon::Globe, green, None),
                        );
                        let _ = stat_pair(
                            ui,
                            th,
                            false,
                            ("Распознано", matched, Icon::Copy, amber, None),
                            ("Макс. повторов", top_c, Icon::Split, purple, None),
                        );

                        let mut open_file: Option<PathBuf> = None;
                        if let Some(ds) = &self.dom_stats_progress {
                            let top = ds.top_preview.lock().map(|g| g.clone()).unwrap_or_default();
                            let res_file = ds.result_file.lock().ok().and_then(|g| g.clone());
                            if !top.is_empty() {
                                ui.add_space(4.);
                                ui.horizontal(|ui| {
                                    ui.label(medium("Топ-50", 13.5).color(th.muted));
                                    if let Some(fp) = res_file {
                                        if fp.exists() {
                                            ui.with_layout(
                                                Layout::right_to_left(Align::Center),
                                                |ui| {
                                                    let btn = Button::new(
                                                        RichText::new("Открыть файл")
                                                            .size(12.)
                                                            .color(th.fg),
                                                    )
                                                    .fill(th.surface)
                                                    .stroke(Stroke::new(1.0_f32, th.border))
                                                    .corner_radius(5);
                                                    let r = ui.add_sized([104., 22.], btn);
                                                    if r.clicked() {
                                                        open_file = Some(fp.clone());
                                                    }
                                                    r.context_menu(|ui| {
                                                        ui.set_min_width(195.);
                                                        if ui.button("Открыть в Блокноте").clicked()
                                                        {
                                                            open_file = Some(fp.clone());
                                                            ui.close_menu();
                                                        }
                                                        if ui
                                                            .button("Скопировать путь к файлу")
                                                            .clicked()
                                                        {
                                                            ui.ctx().copy_text(
                                                                fp.display().to_string(),
                                                            );
                                                            ui.close_menu();
                                                        }
                                                        if ui
                                                            .button("Открыть в проводнике")
                                                            .clicked()
                                                        {
                                                            open_file_in_explorer(&fp);
                                                            ui.close_menu();
                                                        }
                                                    });
                                                },
                                            );
                                        }
                                    }
                                });
                                Frame::new()
                                    .fill(th.surface)
                                    .stroke(Stroke::new(1.0_f32, th.border))
                                    .corner_radius(8)
                                    .inner_margin(Margin::symmetric(12, 6))
                                    .show(ui, |ui| {
                                        for (i, (dom, cnt)) in top.iter().enumerate() {
                                            if i > 0 {
                                                ui.separator();
                                            }
                                            let w = ui.available_width();
                                            let (rect, _) =
                                                ui.allocate_exact_size(vec2(w, 25.0), Sense::hover());
                                            ui.painter().text(
                                                pos2(rect.min.x + 2.0, rect.center().y),
                                                Align2::LEFT_CENTER,
                                                dom,
                                                FontId::monospace(12.5),
                                                th.fg,
                                            );
                                            ui.painter().text(
                                                pos2(rect.max.x - 2.0, rect.center().y),
                                                Align2::RIGHT_CENTER,
                                                format_num(*cnt),
                                                FontId::new(
                                                    12.5,
                                                    FontFamily::Name("medium".into()),
                                                ),
                                                green,
                                            );
                                        }
                                    });
                            }
                        }
                        if let Some(fp) = open_file {
                            self.viewer.open_file(fp);
                        }
                    });
            });
    }

    fn render_domain_stats_footer(
        &mut self,
        ui: &mut Ui,
        th: &AppliedTheme,
        green: Color32,
        amber: Color32,
        red: Color32,
    ) {
        let running = self.is_dom_stats_running();
        if let Some(ds) = &self.dom_stats_progress {
            let frac = ds.fraction().clamp(0.0, 1.0);
            let is_done = ds.done.load(Ordering::Acquire);
            let is_cancelled = ds.cancelled.load(Ordering::Relaxed);
            let is_paused = !is_done && ds.paused.load(Ordering::Relaxed);
            let err = ds.error.lock().ok().and_then(|g| g.clone());

            let (bar_rect, _) =
                ui.allocate_exact_size(vec2(ui.available_width(), 5.), Sense::hover());
            ui.painter().rect_filled(bar_rect, 3, th.border);
            if frac > 0.0 {
                let fill_rect = Rect::from_min_size(
                    bar_rect.min,
                    vec2((bar_rect.width() * frac).max(6.), bar_rect.height()),
                );
                let col = if err.is_some() {
                    red
                } else if is_done && !is_cancelled {
                    green
                } else if is_paused {
                    amber
                } else {
                    th.accent
                };
                ui.painter().rect_filled(fill_rect, 3, col);
            }

            let speed = ds.lines_per_sec();
            let (status_text, status_color) = if let Some(e) = &err {
                (format!("Ошибка: {e}"), red)
            } else if is_done {
                let elapsed = format_duration(ds.active_elapsed_ms() / 1000);
                let uniq = format_num(ds.unique_domains.load(Ordering::Relaxed));
                if is_cancelled {
                    (format!("Остановлено · уникальных: {uniq}"), amber)
                } else {
                    (
                        format!(
                            "Готово · уникальных: {uniq} · ~{} строк/с · за {elapsed}",
                            format_num(speed)
                        ),
                        green,
                    )
                }
            } else if is_paused {
                (format!("Пауза · {:.0}%", frac * 100.0), amber)
            } else {
                let eta = ds
                    .eta_seconds()
                    .map(|s| format!(" · осталось {}", format_duration(s)))
                    .unwrap_or_default();
                let spd = if speed > 0 {
                    format!(" · ~{} строк/с", format_num(speed))
                } else {
                    String::new()
                };
                (format!("Подсчёт: {:.0}%{spd}{eta}", frac * 100.0), th.muted)
            };
            ui.label(RichText::new(status_text).size(12.5).color(status_color));
        }

        let can_start = !self.input_paths.is_empty();
        let is_paused = self
            .dom_stats_progress
            .as_ref()
            .is_some_and(|p| p.paused.load(Ordering::Relaxed));
        match render_footer_buttons(ui, th, running, is_paused, can_start) {
            FooterAction::Start => self.start_domain_stats(ui.ctx()),
            FooterAction::TogglePause => {
                if let Some(ds) = &self.dom_stats_progress {
                    ds.set_paused(!is_paused);
                }
            }
            FooterAction::Stop => {
                if let Some(ds) = &self.dom_stats_progress {
                    ds.cancel();
                }
            }
            FooterAction::None => {}
        }
    }

    fn render_file_chunker(
        &mut self,
        ui: &mut Ui,
        th: &AppliedTheme,
        green: Color32,
        amber: Color32,
    ) {
        let running = self.is_chunk_running();

        ScrollArea::vertical()
            .id_salt("chunker_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                Frame::new()
                    .inner_margin(Margin {
                        right: 12,
                        ..Default::default()
                    })
                    .show(ui, |ui| {
                        ui.add_enabled_ui(!running, |ui| {
                            // 1. Вход: выбор одного или нескольких файлов
                            setting_row(ui, th, Icon::Folder, "Вход", |ui| {
                                let label = match self.input_paths.len() {
                                    0 => "Выбрать файлы".to_string(),
                                    1 => self.input_paths[0]
                                        .file_name()
                                        .unwrap_or(self.input_paths[0].as_os_str())
                                        .to_string_lossy()
                                        .into_owned(),
                                    n => format!("Файлов: {n}"),
                                };
                                let f_btn = ui
                                    .add_sized(
                                        [206., 32.],
                                        Button::new(RichText::new(label).size(13.5))
                                            .truncate()
                                            .fill(th.surface),
                                    )
                                    .on_hover_text("Выбрать один или несколько .txt файлов");
                                if f_btn.clicked() {
                                    if let Some(files) = rfd::FileDialog::new()
                                        .add_filter("Текстовые базы", &["txt"])
                                        .pick_files()
                                    {
                                        if !files.is_empty() {
                                            if let Some(prev) = &self.line_count_task {
                                                prev.cancelled.store(true, Ordering::Relaxed);
                                            }
                                            let ctx_clone = ui.ctx().clone();
                                            self.line_count_task = Some(LineCountTask::start(
                                                files.clone(),
                                                self.theme_overrides.threads,
                                                move || ctx_clone.request_repaint(),
                                            ));
                                            self.input_paths = files;
                                        }
                                    }
                                }
                            });

                            // 2. Режим разделения (По весу / По строкам)
                            setting_row(ui, th, Icon::Split, "Режим", |ui| {
                                let lines_active = self.chunk_mode == joiner::ChunkMode::ByLines;
                                let size_active = self.chunk_mode == joiner::ChunkMode::BySizeMb;

                                let lines_btn = Button::new(
                                    RichText::new("По строкам")
                                        .size(12.5)
                                        .color(if lines_active {
                                            contrast_text(th.button_bg)
                                        } else {
                                            th.fg
                                        }),
                                )
                                .fill(if lines_active { th.button_bg } else { th.surface })
                                .stroke(if lines_active {
                                    Stroke::NONE
                                } else {
                                    Stroke::new(1.0_f32, th.border)
                                })
                                .corner_radius(6);
                                if ui.add_sized([98., 30.], lines_btn).clicked() && !lines_active {
                                    self.chunk_mode = joiner::ChunkMode::ByLines;
                                    self.chunk_limit = 1_000_000;
                                    self.chunk_limit_input = format_num(self.chunk_limit);
                                }

                                let size_btn = Button::new(
                                    RichText::new("По размеру")
                                        .size(12.5)
                                        .color(if size_active {
                                            contrast_text(th.button_bg)
                                        } else {
                                            th.fg
                                        }),
                                )
                                .fill(if size_active { th.button_bg } else { th.surface })
                                .stroke(if size_active {
                                    Stroke::NONE
                                } else {
                                    Stroke::new(1.0_f32, th.border)
                                })
                                .corner_radius(6);
                                if ui.add_sized([98., 30.], size_btn).clicked() && !size_active {
                                    self.chunk_mode = joiner::ChunkMode::BySizeMb;
                                    self.chunk_limit = 100;
                                    self.chunk_limit_input = format_num(self.chunk_limit);
                                }
                            });

                            // 3. Значение лимита (МБ или строк в одном файле)
                            let (row_lbl, unit_lbl, max_val) = match self.chunk_mode {
                                joiner::ChunkMode::BySizeMb => ("Размер части", "МБ", 100_000u64),
                                joiner::ChunkMode::ByLines => {
                                    ("Строк в части", "строк", 500_000_000u64)
                                }
                            };
                            setting_row(ui, th, Icon::File, row_lbl, |ui| {
                                ui.label(RichText::new(unit_lbl).size(13.).color(th.muted));
                                let edit_out = TextEdit::singleline(&mut self.chunk_limit_input)
                                    .margin(Margin::symmetric(8, 5))
                                    .desired_width(116.)
                                    .horizontal_align(Align::RIGHT)
                                    .font(FontId::monospace(13.5))
                                    .show(ui);
                                if edit_out.response.changed() {
                                    let digits: String = self
                                        .chunk_limit_input
                                        .chars()
                                        .filter(|c| c.is_ascii_digit())
                                        .take(10)
                                        .collect();
                                    if digits.is_empty() {
                                        self.chunk_limit_input.clear();
                                    } else if let Ok(val) = digits.parse::<u64>() {
                                        let clamped = val.clamp(1, max_val);
                                        let formatted = format_num(clamped);
                                        if self.chunk_limit_input != formatted {
                                            self.chunk_limit_input = formatted;
                                            let end = self.chunk_limit_input.chars().count();
                                            let mut state = edit_out.state;
                                            state.cursor.set_char_range(Some(
                                                text::CCursorRange::one(text::CCursor::new(end)),
                                            ));
                                            state.store(ui.ctx(), edit_out.response.id);
                                        }
                                        self.chunk_limit = clamped;
                                    }
                                }
                                if edit_out.response.lost_focus() {
                                    self.chunk_limit_input = format_num(self.chunk_limit);
                                }
                            });
                        });

                        ui.add_space(6.);

                        let (written, parts_done, dups) = if let Some(cp) = &self.chunk_progress {
                            (
                                cp.written_lines.load(Ordering::Relaxed),
                                cp.files_done.load(Ordering::Relaxed),
                                cp.duplicates.load(Ordering::Relaxed),
                            )
                        } else {
                            (0, 0, 0)
                        };

                        stat_wide(
                            ui,
                            th,
                            "Уникальных строк",
                            &format_num(written),
                            Icon::File,
                            green,
                        );
                        let _ = stat_pair(
                            ui,
                            th,
                            false,
                            ("Создано частей", parts_done, Icon::Folder, th.accent, None),
                            ("Удалено дублей", dups, Icon::Copy, amber, None),
                        );

                        // Кликабельный список созданных частей из кеша (0 вызовов read_dir на кадр!)
                        let mut open_part: Option<PathBuf> = None;
                        if let Some(cp) = &self.chunk_progress {
                            if parts_done > 0 {
                                let parts: Vec<(String, PathBuf, u64)> = cp
                                    .parts_cache
                                    .lock()
                                    .map(|g| g.clone())
                                    .unwrap_or_default();

                                if !parts.is_empty() {
                                    ui.add_space(4.);
                                    ui.label(
                                        medium("Созданные файлы", 13.5).color(th.muted),
                                    );
                                    Frame::new()
                                        .fill(th.surface)
                                        .stroke(Stroke::new(1.0_f32, th.border))
                                        .corner_radius(8)
                                        .inner_margin(Margin::symmetric(12, 6))
                                        .show(ui, |ui| {
                                            for (i, (fname, fpath, sz)) in
                                                parts.iter().take(100).enumerate()
                                            {
                                                if i > 0 {
                                                    ui.separator();
                                                }
                                                let w = ui.available_width();
                                                let (rect, resp) = ui.allocate_exact_size(
                                                    vec2(w, 26.0),
                                                    Sense::click(),
                                                );
                                                if resp.hovered() {
                                                    ui.ctx().set_cursor_icon(
                                                        CursorIcon::PointingHand,
                                                    );
                                                    ui.painter().rect_filled(
                                                        rect,
                                                        4,
                                                        blend(th.surface, th.accent, 0.14),
                                                    );
                                                }
                                                theme::icon_sized(
                                                    ui,
                                                    pos2(rect.min.x + 10.0, rect.center().y),
                                                    Icon::File,
                                                    if resp.hovered() {
                                                        th.accent
                                                    } else {
                                                        th.muted
                                                    },
                                                    13.5,
                                                );
                                                ui.painter().text(
                                                    pos2(rect.min.x + 24.0, rect.center().y),
                                                    Align2::LEFT_CENTER,
                                                    fname,
                                                    FontId::monospace(12.5),
                                                    th.fg,
                                                );
                                                ui.painter().text(
                                                    pos2(rect.max.x - 4.0, rect.center().y),
                                                    Align2::RIGHT_CENTER,
                                                    format_short_bytes(*sz),
                                                    FontId::proportional(12.0),
                                                    th.muted,
                                                );
                                                if resp.clicked() {
                                                    open_part = Some(fpath.clone());
                                                }
                                                resp.context_menu(|ui| {
                                                    ui.set_min_width(190.);
                                                    if ui
                                                        .button("Открыть в Блокноте")
                                                        .clicked()
                                                    {
                                                        open_part = Some(fpath.clone());
                                                        ui.close_menu();
                                                    }
                                                    if ui
                                                        .button("Скопировать путь")
                                                        .clicked()
                                                    {
                                                        ui.ctx().copy_text(
                                                            fpath.display().to_string(),
                                                        );
                                                        ui.close_menu();
                                                    }
                                                    if ui
                                                        .button("Открыть в проводнике")
                                                        .clicked()
                                                    {
                                                        open_file_in_explorer(fpath);
                                                        ui.close_menu();
                                                    }
                                                });
                                            }
                                            if parts.len() > 100 {
                                                ui.separator();
                                                ui.label(
                                                    RichText::new(format!(
                                                        "…и ещё {} частей (откройте папку результатов)",
                                                        parts.len() - 100
                                                    ))
                                                    .size(12.0)
                                                    .color(th.muted),
                                                );
                                            }
                                        });
                                }
                            }
                        }
                        if let Some(fp) = open_part {
                            self.viewer.open_file(fp);
                        }
                    });
            });
    }

    fn render_file_chunker_footer(
        &mut self,
        ui: &mut Ui,
        th: &AppliedTheme,
        green: Color32,
        amber: Color32,
        red: Color32,
    ) {
        let running = self.is_chunk_running();
        if let Some(cp) = &self.chunk_progress {
            let frac = cp.fraction().clamp(0.0, 1.0);
            let is_done = cp.done.load(Ordering::Acquire);
            let is_cancelled = cp.cancelled.load(Ordering::Relaxed);
            let is_paused = !is_done && cp.paused.load(Ordering::Relaxed);
            let err = cp.error.lock().ok().and_then(|g| g.clone());

            let (bar_rect, _) =
                ui.allocate_exact_size(vec2(ui.available_width(), 5.), Sense::hover());
            ui.painter().rect_filled(bar_rect, 3, th.border);
            if frac > 0.0 {
                let fill_rect = Rect::from_min_size(
                    bar_rect.min,
                    vec2((bar_rect.width() * frac).max(6.), bar_rect.height()),
                );
                let col = if err.is_some() {
                    red
                } else if is_done && !is_cancelled {
                    green
                } else if is_paused {
                    amber
                } else {
                    th.accent
                };
                ui.painter().rect_filled(fill_rect, 3, col);
            }

            let speed = cp.lines_per_sec();
            let (status_text, status_color) = if let Some(e) = &err {
                (format!("Ошибка: {e}"), red)
            } else if is_done {
                let elapsed = format_duration(cp.active_elapsed_ms() / 1000);
                let parts = cp.files_done.load(Ordering::Relaxed);
                if is_cancelled {
                    (format!("Остановлено · частей: {parts}"), amber)
                } else {
                    (
                        format!(
                            "Готово · частей: {parts} · ~{} строк/с · за {elapsed}",
                            format_num(speed)
                        ),
                        green,
                    )
                }
            } else if is_paused {
                let phase = cp.phase.load(Ordering::Relaxed);
                let txt = if phase == 1 {
                    "Пауза · Сортировка по длине…".to_string()
                } else if phase == 2 {
                    "Пауза · Перемешивание строк…".to_string()
                } else {
                    format!("Пауза · {:.0}%", frac * 100.0)
                };
                (txt, amber)
            } else {
                let eta = cp
                    .eta_seconds()
                    .map(|s| format!(" · осталось {}", format_duration(s)))
                    .unwrap_or_default();
                let spd = if speed > 0 {
                    format!(" · ~{} строк/с", format_num(speed))
                } else {
                    String::new()
                };
                (format!("Разделение: {:.0}%{spd}{eta}", frac * 100.0), th.muted)
            };
            ui.label(RichText::new(status_text).size(12.5).color(status_color));
        }

        let can_start = !self.input_paths.is_empty();
        let is_paused = self
            .chunk_progress
            .as_ref()
            .is_some_and(|p| p.paused.load(Ordering::Relaxed));
        match render_footer_buttons(ui, th, running, is_paused, can_start) {
            FooterAction::Start => self.start_chunk(ui.ctx()),
            FooterAction::TogglePause => {
                if let Some(cp) = &self.chunk_progress {
                    cp.set_paused(!is_paused);
                }
            }
            FooterAction::Stop => {
                if let Some(cp) = &self.chunk_progress {
                    cp.cancel();
                }
            }
            FooterAction::None => {}
        }
    }

    fn render_join_like(
        &mut self,
        ui: &mut Ui,
        th: &AppliedTheme,
        green: Color32,
        amber: Color32,
        is_dedup: bool,
    ) {
        let running = if is_dedup {
            self.is_dedup_running()
        } else {
            self.is_join_running()
        };

        ScrollArea::vertical()
            .id_salt(if is_dedup { "dedup_scroll" } else { "join_scroll" })
            .auto_shrink([false, false])
            .show(ui, |ui| {
                Frame::new()
                    .inner_margin(Margin {
                        right: 12,
                        ..Default::default()
                    })
                    .show(ui, |ui| {
                        ui.add_enabled_ui(!running, |ui| {
                            // 1. Вход: выбор одного или нескольких файлов
                            setting_row(ui, th, Icon::Folder, "Вход", |ui| {
                                let label = match self.input_paths.len() {
                                    0 => "Выбрать файлы".to_string(),
                                    1 => self.input_paths[0]
                                        .file_name()
                                        .unwrap_or(self.input_paths[0].as_os_str())
                                        .to_string_lossy()
                                        .into_owned(),
                                    n => format!("Файлов: {n}"),
                                };
                                let tooltip = if self.input_paths.is_empty() {
                                    "Выбрать один или несколько .txt файлов".to_string()
                                } else {
                                    self.input_paths
                                        .iter()
                                        .map(|p| p.display().to_string())
                                        .collect::<Vec<_>>()
                                        .join("\n")
                                };
                                let f_btn = ui
                                    .add_sized(
                                        [206., 32.],
                                        Button::new(RichText::new(label).size(13.5))
                                            .truncate()
                                            .fill(th.surface),
                                    )
                                    .on_hover_text(tooltip);
                                if f_btn.clicked() {
                                    if let Some(files) = rfd::FileDialog::new()
                                        .add_filter("Текстовые базы", &["txt"])
                                        .pick_files()
                                    {
                                        if !files.is_empty() {
                                            if let Some(prev) = &self.line_count_task {
                                                prev.cancelled.store(true, Ordering::Relaxed);
                                            }
                                            let ctx_clone = ui.ctx().clone();
                                            self.line_count_task = Some(LineCountTask::start(
                                                files.clone(),
                                                self.theme_overrides.threads,
                                                move || ctx_clone.request_repaint(),
                                            ));
                                            self.input_paths = files;
                                        }
                                    }
                                }
                            });

                            if is_dedup {
                                setting_row(ui, th, Icon::Trash, "Заменить исходные файлы", |ui| {
                                    custom_checkbox(
                                        ui,
                                        &mut self.dedup_overwrite,
                                        th.accent,
                                        th.border,
                                    );
                                });
                            } else {
                                setting_row(ui, th, Icon::Copy, "Удалять дубликаты", |ui| {
                                    custom_checkbox(
                                        ui,
                                        &mut self.remove_duplicates,
                                        th.accent,
                                        th.border,
                                    );
                                });
                                setting_row(ui, th, Icon::Split, "Перемешать строки", |ui| {
                                    custom_checkbox(
                                        ui,
                                        &mut self.join_shuffle,
                                        th.accent,
                                        th.border,
                                    );
                                });
                            }
                        });

                        ui.add_space(6.);

                        let prog_opt = if is_dedup {
                            &self.dedup_progress
                        } else {
                            &self.join_progress
                        };
                        let (written, files_done, dups, res_file) = if let Some(jp) = prog_opt {
                            (
                                jp.written_lines.load(Ordering::Relaxed),
                                jp.files_done.load(Ordering::Relaxed),
                                jp.duplicates.load(Ordering::Relaxed),
                                jp.result_file.lock().ok().and_then(|g| g.clone()),
                            )
                        } else {
                            (0, 0, 0, None)
                        };

                        let wide_title = if is_dedup {
                            "Уникальных строк"
                        } else {
                            "Строк"
                        };
                        stat_wide(ui, th, wide_title, &format_num(written), Icon::File, green);

                        let _ = stat_pair(
                            ui,
                            th,
                            false,
                            ("Файлов", files_done, Icon::Folder, th.accent, None),
                            ("Удалено дублей", dups, Icon::Copy, amber, None),
                        );

                        if let Some(fp) = res_file {
                            if !running && fp.exists() {
                                ui.add_space(4.);
                                let open_lbl = if is_dedup && files_done > 1 {
                                    "Открыть первый очищенный файл"
                                } else {
                                    "Открыть результат в Блокноте"
                                };
                                let btn = Button::new(medium(open_lbl, 13.5).color(th.fg))
                                    .fill(th.surface)
                                    .stroke(Stroke::new(1.0_f32, th.border))
                                    .corner_radius(8);
                                let resp = ui.add_sized([ui.available_width(), 34.], btn);
                                if resp.clicked() {
                                    self.viewer.open_file(fp.clone());
                                }
                                resp.context_menu(|ui| {
                                    ui.set_min_width(190.);
                                    if ui.button("Открыть в Блокноте").clicked() {
                                        self.viewer.open_file(fp.clone());
                                        ui.close_menu();
                                    }
                                    if ui.button("Скопировать путь").clicked() {
                                        ui.ctx().copy_text(fp.display().to_string());
                                        ui.close_menu();
                                    }
                                    if ui.button("Открыть в проводнике").clicked() {
                                        open_file_in_explorer(&fp);
                                        ui.close_menu();
                                    }
                                });
                            }
                        }
                    });
            });
    }

    fn render_join_like_footer(
        &mut self,
        ui: &mut Ui,
        th: &AppliedTheme,
        green: Color32,
        amber: Color32,
        red: Color32,
        is_dedup: bool,
    ) {
        let running = if is_dedup {
            self.is_dedup_running()
        } else {
            self.is_join_running()
        };
        let prog_opt = if is_dedup {
            &self.dedup_progress
        } else {
            &self.join_progress
        };

        if let Some(jp) = prog_opt {
            let frac = jp.fraction().clamp(0.0, 1.0);
            let is_done = jp.done.load(Ordering::Acquire);
            let is_cancelled = jp.cancelled.load(Ordering::Relaxed);
            let is_paused = !is_done && jp.paused.load(Ordering::Relaxed);
            let err = jp.error.lock().ok().and_then(|g| g.clone());

            let (bar_rect, _) =
                ui.allocate_exact_size(vec2(ui.available_width(), 5.), Sense::hover());
            ui.painter().rect_filled(bar_rect, 3, th.border);
            if frac > 0.0 {
                let fill_rect = Rect::from_min_size(
                    bar_rect.min,
                    vec2((bar_rect.width() * frac).max(6.), bar_rect.height()),
                );
                let col = if err.is_some() {
                    red
                } else if is_done && !is_cancelled {
                    green
                } else if is_paused {
                    amber
                } else {
                    th.accent
                };
                ui.painter().rect_filled(fill_rect, 3, col);
            }

            let speed = jp.lines_per_sec();
            let (status_text, status_color) = if let Some(e) = &err {
                (format!("Ошибка: {e}"), red)
            } else if is_done {
                let elapsed = format_duration(jp.active_elapsed_ms() / 1000);
                let files = jp.files_done.load(Ordering::Relaxed);
                if is_cancelled {
                    (format!("Остановлено · файлов: {files}"), amber)
                } else {
                    (
                        format!(
                            "Готово · файлов: {files} · ~{} строк/с · за {elapsed}",
                            format_num(speed)
                        ),
                        green,
                    )
                }
            } else if is_paused {
                let phase = jp.phase.load(Ordering::Relaxed);
                let txt = if phase == 1 {
                    "Пауза · Сортировка по длине…".to_string()
                } else if phase == 2 {
                    "Пауза · Перемешивание строк…".to_string()
                } else {
                    format!("Пауза · {:.0}%", frac * 100.0)
                };
                (txt, amber)
            } else {
                let phase = jp.phase.load(Ordering::Relaxed);
                if phase == 1 {
                    ("Сортировка по длине…".to_string(), th.accent)
                } else if phase == 2 {
                    ("Перемешивание строк…".to_string(), th.accent)
                } else {
                    let eta = jp
                        .eta_seconds()
                        .map(|s| format!(" · осталось {}", format_duration(s)))
                        .unwrap_or_default();
                    let spd = if speed > 0 {
                        format!(" · ~{} строк/с", format_num(speed))
                    } else {
                        String::new()
                    };
                    let verb = if is_dedup {
                        "Очистка"
                    } else {
                        "Склейка"
                    };
                    (format!("{verb}: {:.0}%{spd}{eta}", frac * 100.0), th.muted)
                }
            };
            ui.label(RichText::new(status_text).size(12.5).color(status_color));
        }

        let can_start = !self.input_paths.is_empty();
        let is_paused = prog_opt
            .as_ref()
            .is_some_and(|p| p.paused.load(Ordering::Relaxed));
        match render_footer_buttons(ui, th, running, is_paused, can_start) {
            FooterAction::Start => {
                if is_dedup {
                    self.start_dedup(ui.ctx());
                } else {
                    self.start_join(ui.ctx());
                }
            }
            FooterAction::TogglePause => {
                if let Some(jp) = if is_dedup {
                    &self.dedup_progress
                } else {
                    &self.join_progress
                } {
                    jp.set_paused(!is_paused);
                }
            }
            FooterAction::Stop => {
                if let Some(jp) = if is_dedup {
                    &self.dedup_progress
                } else {
                    &self.join_progress
                } {
                    jp.cancel();
                }
            }
            FooterAction::None => {}
        }
    }

    fn render_splitter_footer(
        &mut self,
        ui: &mut Ui,
        th: &AppliedTheme,
        green: Color32,
        amber: Color32,
        red: Color32,
    ) {
        let running = self.is_running();

        if let Some(p) = &self.progress {
            let frac = self.display_stats.fraction.clamp(0.0, 1.0);
            let is_done = p.done.load(Ordering::Acquire);
            let is_cancelled = p.cancelled.load(Ordering::Relaxed);
            let is_paused = !is_done && p.paused.load(Ordering::Relaxed);
            let err = p.error.lock().ok().and_then(|g| g.clone());
            let phase = p.phase.lock().map(|g| g.clone()).unwrap_or_default();

            let (bar_rect, _) =
                ui.allocate_exact_size(vec2(ui.available_width(), 5.), Sense::hover());
            ui.painter().rect_filled(bar_rect, 3, th.border);
            if frac > 0.0 {
                let fill_rect = Rect::from_min_size(
                    bar_rect.min,
                    vec2(bar_rect.width() * frac, bar_rect.height()),
                );
                let bar_color = if is_done {
                    green
                } else if is_paused {
                    amber
                } else {
                    th.accent
                };
                ui.painter().rect_filled(fill_rect, 3, bar_color);
            }

            let speed = self.display_stats.speed.round() as u64;
            let speed_suffix = if speed > 0 {
                format!(" · ~{} строк/с", format_num(speed))
            } else {
                String::new()
            };
            let eta_suffix = if !is_done {
                p.eta_seconds()
                    .map(|s| format!(" · осталось {}", format_duration(s)))
                    .unwrap_or_default()
            } else {
                format!(" · за {}", format_duration(p.active_elapsed_ms() / 1000))
            };

            let status = if let Some(e) = err {
                RichText::new(e).size(12.5).color(red)
            } else if is_cancelled {
                RichText::new(format!("Остановлено{speed_suffix}"))
                    .size(12.5)
                    .color(amber)
            } else if is_done {
                let files = p.files_done.load(Ordering::Relaxed);
                RichText::new(format!("Готово · файлов: {files}{speed_suffix}{eta_suffix}"))
                    .size(12.5)
                    .color(green)
            } else if is_paused {
                let txt = if !phase.is_empty() {
                    format!("На паузе · {phase}")
                } else {
                    format!("На паузе · {}%", (frac * 100.0).round() as i32)
                };
                RichText::new(txt).size(12.5).color(amber)
            } else if !phase.is_empty() {
                RichText::new(phase).size(12.5).color(th.accent)
            } else {
                RichText::new(format!(
                    "Обработка: {}%{speed_suffix}{eta_suffix}",
                    (frac * 100.0).round() as i32
                ))
                .size(12.5)
                .color(th.muted)
            };
            ui.label(status);
        }

        let can_start = !self.input_paths.is_empty()
            && (self.use_colon
                || self.use_pipe
                || self.custom_formats.iter().any(|f| f.enabled));
        let is_paused = self
            .progress
            .as_ref()
            .is_some_and(|p| p.paused.load(Ordering::Relaxed));
        match render_footer_buttons(ui, th, running, is_paused, can_start) {
            FooterAction::Start => self.start_split(ui.ctx()),
            FooterAction::TogglePause => {
                if let Some(p) = &self.progress {
                    p.set_paused(!is_paused);
                }
            }
            FooterAction::Stop => {
                if let Some(p) = &self.progress {
                    p.cancel();
                }
            }
            FooterAction::None => {}
        }
    }

    fn render_faq(
        &mut self,
        ui: &mut Ui,
        th: &AppliedTheme,
        green: Color32,
        teal: Color32,
        purple: Color32,
        amber: Color32,
    ) {
        let section_hdr = |ui: &mut Ui, label: &str| {
            ui.add_space(4.);
            ui.label(
                RichText::new(label)
                    .size(11.0)
                    .strong()
                    .color(th.muted),
            );
        };

        let faq_spoiler = |ui: &mut Ui,
                           open_set: &mut std::collections::HashSet<usize>,
                           idx: usize,
                           ic: Icon,
                           ic_color: Color32,
                           title: &str,
                           _badge: &str,
                           body: &dyn Fn(&mut Ui)| {
            let is_open = open_set.contains(&idx);
            let card_stroke = if is_open {
                Stroke::new(1.0_f32, blend(th.border, ic_color, 0.55))
            } else {
                Stroke::new(1.0_f32, th.border)
            };
            Frame::new()
                .fill(th.surface)
                .stroke(card_stroke)
                .corner_radius(10)
                .inner_margin(Margin::symmetric(12, 9))
                .show(ui, |ui| {
                    let w = ui.available_width();
                    let (rect, resp) = ui.allocate_exact_size(vec2(w, 32.0), Sense::click());
                    if resp.hovered() {
                        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
                        ui.painter().rect_filled(
                            rect.expand2(vec2(4.0, 2.0)),
                            7,
                            blend(th.surface, ic_color, 0.09),
                        );
                    }
                    // Цветной значок-бейдж слева
                    let badge_rect = Rect::from_center_size(
                        pos2(rect.min.x + 15.0, rect.center().y),
                        vec2(28.0, 28.0),
                    );
                    ui.painter().rect_filled(
                        badge_rect,
                        7,
                        blend(th.surface, ic_color, if is_open { 0.24 } else { 0.15 }),
                    );
                    theme::icon_sized(ui, badge_rect.center(), ic, ic_color, 14.5);

                    // Заголовок
                    ui.painter().text(
                        pos2(rect.min.x + 38.0, rect.center().y),
                        Align2::LEFT_CENTER,
                        title,
                        FontId::new(14., FontFamily::Name("medium".into())),
                        th.fg,
                    );

                    // Стрелка-шеврон
                    let cx = rect.max.x - 9.0;
                    let cy = rect.center().y;
                    let pts = if is_open {
                        vec![
                            pos2(cx - 4.0, cy - 2.0),
                            pos2(cx, cy + 2.5),
                            pos2(cx + 4.0, cy - 2.0),
                        ]
                    } else {
                        vec![
                            pos2(cx - 2.0, cy - 4.0),
                            pos2(cx + 2.5, cy),
                            pos2(cx - 2.0, cy + 4.0),
                        ]
                    };
                    ui.painter().add(Shape::line(
                        pts,
                        Stroke::new(1.6_f32, if is_open { ic_color } else { th.muted }),
                    ));

                    if resp.clicked() {
                        if is_open {
                            open_set.remove(&idx);
                        } else {
                            open_set.insert(idx);
                        }
                    }

                    if is_open {
                        ui.add_space(6.);
                        ui.separator();
                        ui.add_space(6.);
                        body(ui);
                    }
                });
        };

        let op_row = |ui: &mut Ui, code: &str, copy_sample: &str, desc: &str| {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = vec2(8., 3.);
                let chip = Button::new(
                    RichText::new(code)
                        .monospace()
                        .size(12.0)
                        .color(th.accent),
                )
                .fill(blend(th.bg, th.accent, 0.08))
                .stroke(Stroke::new(1.0_f32, blend(th.border, th.accent, 0.35)))
                .corner_radius(5);
                let resp = ui
                    .add(chip)
                    .on_hover_text(format!("Копировать «{copy_sample}»"));
                if resp.hovered() {
                    ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
                }
                if resp.clicked() {
                    ui.ctx().copy_text(copy_sample.to_string());
                }
                ui.label(RichText::new(desc).size(12.5).color(th.muted));
            });
            ui.add_space(3.);
        };

        let lead_text = |ui: &mut Ui, text: &str| {
            ui.label(RichText::new(text).size(13.0).color(th.fg));
            ui.add_space(4.);
        };

        let bullet = |ui: &mut Ui, dot_color: Color32, text: &str| {
            ui.horizontal_top(|ui| {
                ui.spacing_mut().item_spacing.x = 7.;
                let (r, _) = ui.allocate_exact_size(vec2(6.0, 16.0), Sense::hover());
                ui.painter()
                    .circle_filled(pos2(r.center().x, r.min.y + 8.5), 2.5, dot_color);
                ui.add(Label::new(RichText::new(text).size(12.5).color(th.muted)).wrap());
            });
            ui.add_space(2.);
        };

        // Компактная панель управления FAQ (Развернуть / Свернуть всё)
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("Клик по оператору копирует пример")
                    .size(12.0)
                    .color(th.muted),
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = 6.;
                let all_open = self.faq_open.len() >= 11;
                let toggle_lbl = if all_open {
                    "Свернуть всё"
                } else {
                    "Развернуть всё"
                };
                if ui
                    .add(
                        Button::new(RichText::new(toggle_lbl).size(12.0).color(th.fg))
                            .fill(th.surface)
                            .stroke(Stroke::new(1.0_f32, th.border))
                            .corner_radius(6),
                    )
                    .clicked()
                {
                    if all_open {
                        self.faq_open.clear();
                    } else {
                        for i in 0..=10 {
                            self.faq_open.insert(i);
                        }
                    }
                }
            });
        });
        ui.add_space(4.);

        ScrollArea::vertical()
            .id_salt("faq_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                Frame::new()
                    .inner_margin(Margin {
                        right: 12,
                        bottom: 12,
                        ..Default::default()
                    })
                    .show(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = 7.;

                        section_hdr(ui, "ПОИСК И ОПЕРАТОРЫ");

                        // 0. Операторы поиска (раскрыт по умолчанию как шпаргалка)
                        faq_spoiler(
                            ui,
                            &mut self.faq_open,
                            0,
                            Icon::Globe,
                            green,
                            "Операторы поиска",
                            "11 правил",
                            &|ui| {
                                op_row(ui, "roblox.com", "roblox.com", "Домен и все его поддомены (www, web, auth...)");
                                op_row(ui, "console.example.com", "console.example.com", "Только этот поддомен и глубже (v1.console.example.com)");
                                op_row(ui, "https://console.*.*", "https://console.*.*", "Шаблон домена по сегментам (console.aws.com; 4 сегмента — https://console.*.*.*)");
                                op_row(ui, "steam", "steam", "Точное имя домена (steam.com, steam.net, steam.org; без my-steam)");
                                op_row(ui, "domain:net / .org", "domain:net", "Любая доменная зона (.net, .org, .de, .com.br)");
                                op_row(ui, "port:22", "port:22", "Только ip:port:log:pass с точным портом (22, 3389...)");
                                op_row(ui, "path:wp-login", "path:wp-login", "Совпадение в пути URL после домена");
                                op_row(ui, "/wp-admin / path:wp-", "/wp-admin", "Короткий поиск по пути URL (myshop.com/wp-login)");
                                op_row(ui, "@gmail.com / @example.net", "@gmail.com", "Точный поиск по почтовому домену (и без URL)");
                                op_row(ui, "log:admin123", "log:admin*", "Поиск по логину (поддерживает * как log:admin*)");
                                op_row(ui, "pass:123456789", "pass:qwerty*", "Поиск по паролю (поддерживает * как pass:qwerty*)");
                                op_row(ui, "word:name@example.com", "word:name@example.com", "Точное слово/подстрока в любом месте строки");
                            },
                        );

                        // 2. Поиск по URL
                        faq_spoiler(
                            ui,
                            &mut self.faq_open,
                            2,
                            Icon::Globe,
                            teal,
                            "Поиск по URL",
                            "2+ млн/с",
                            &|ui| {
                                lead_text(
                                    ui,
                                    "Ищет нужные сайты, зоны, порты, пути, почты, логины и пароли по гигантским базам.",
                                );
                                bullet(ui, teal, "Каждый запрос сохраняется в папку <запрос> <кол-во> с 4 файлами: _url_log_pass, _log_pass, _mail_pass, _num_pass.");
                                bullet(ui, teal, "ЛКМ по строке результата раскрывает список файлов внутри папки.");
                                bullet(ui, teal, "ПКМ по папке или файлу: открыть в Блокноте, скопировать путь или открыть в Проводнике.");
                            },
                        );

                        section_hdr(ui, "МОДУЛИ ОБРАБОТКИ");

                        // 1. Разделение базы
                        faq_spoiler(
                            ui,
                            &mut self.faq_open,
                            1,
                            Icon::Split,
                            th.accent,
                            "Разделение базы",
                            "8 категорий",
                            &|ui| {
                                lead_text(
                                    ui,
                                    "Разбирает любые текстовые базы на url:log/mail/num:pass, ip:port:log:pass, чистые пары log/mail/num:pass и unknown.",
                                );
                                bullet(ui, th.accent, "Автоматически вырезает URL для чистых пар и нормализует example.com -> https://example.com.");
                                bullet(ui, th.accent, "Удаляет рекламу, битые кодировки, Zalgo-символы, куки и мусорные заглушки.");
                                bullet(ui, th.accent, "Клик по любой карточке результата сразу открывает файл во встроенном Блокноте.");
                            },
                        );

                        // 3. Поиск паролей
                        faq_spoiler(
                            ui,
                            &mut self.faq_open,
                            3,
                            Icon::User,
                            purple,
                            "Поиск паролей",
                            "Топ-словарь",
                            &|ui| {
                                lead_text(
                                    ui,
                                    "Анализирует частоту паролей по одной или множеству баз и собирает самые популярные.",
                                );
                                bullet(ui, purple, "Задаёшь порог «Повторений от N раз» (100, 1000...) и опционально отключаешь учёт регистра.");
                                bullet(ui, purple, "Сохраняет passwords.txt (формат: пароль - 12 345 раз) и passwords_only.txt (чистый словарь).");
                            },
                        );

                        // 10. Счётчик доменов и почт
                        faq_spoiler(
                            ui,
                            &mut self.faq_open,
                            10,
                            Icon::Globe,
                            purple,
                            "Счётчик доменов и почт",
                            "Топ-50 + файл",
                            &|ui| {
                                lead_text(
                                    ui,
                                    "Подсчитывает самые частые домены сайтов (example.com) или почтовые домены (@gmail.com, @example.net).",
                                );
                                bullet(ui, purple, "Выводит живой Топ-50 прямо в окне и сохраняет полный рейтинг в domains.txt и domains_only.txt.");
                            },
                        );

                        // 9. Локальный AntiPublic
                        faq_spoiler(
                            ui,
                            &mut self.faq_open,
                            9,
                            Icon::Copy,
                            green,
                            "Локальный AntiPublic",
                            "Приват / Паблик",
                            &|ui| {
                                lead_text(
                                    ui,
                                    "Сверяет новую базу против твоих старых баз (файлов или целой папки) и выгружает уникальные строки в private.txt.",
                                );
                                bullet(ui, green, "Показывает в реальном времени % привата, совпадения и объём проиндексированной базы.");
                                bullet(ui, green, "Галка «Дописывать найденный приват в главную базу» автоматически пополняет твой AntiPublic.");
                                bullet(ui, green, "Опционально сохраняет совпадения в public.txt.");
                            },
                        );

                        // 4. Склейщик
                        faq_spoiler(
                            ui,
                            &mut self.faq_open,
                            4,
                            Icon::Copy,
                            amber,
                            "Склейщик",
                            "Join + Shuffle",
                            &|ui| {
                                lead_text(
                                    ui,
                                    "Объединяет выбранные .txt файлы или папку в один общий файл joined.txt.",
                                );
                                bullet(ui, amber, "Удаление дубликатов работает на лету без фризов, чистит BOM / CRLF и пустые строки.");
                                bullet(ui, amber, "Опция «Перемешать строки» случайно тасует итоговый файл (поддерживает и гигантские базы).");
                            },
                        );

                        // 5. Удаление дублей
                        faq_spoiler(
                            ui,
                            &mut self.faq_open,
                            5,
                            Icon::Trash,
                            green,
                            "Удаление дублей",
                            "Копия / Замена",
                            &|ui| {
                                lead_text(
                                    ui,
                                    "Чистит от повторов 1 файл или сразу множество файлов / папку.",
                                );
                                bullet(ui, green, "Удаляет дубли как внутри каждого файла, так и между разными файлами.");
                                bullet(ui, green, "Можно сохранять очищенные копии в dedup_* или атомарно перезаписывать исходные файлы на месте.");
                            },
                        );

                        // 6. Разделитель файлов
                        faq_spoiler(
                            ui,
                            &mut self.faq_open,
                            6,
                            Icon::File,
                            th.accent,
                            "Разделитель файлов",
                            "По МБ / строкам",
                            &|ui| {
                                lead_text(
                                    ui,
                                    "Склеивает выбранные файлы строго без дублей и нарезает на ровные части part_001.txt, part_002.txt...",
                                );
                                bullet(ui, th.accent, "Два режима: «По размеру» (в МБ) и «По строкам».");
                                bullet(ui, th.accent, "Строки никогда не режутся пополам, а остаток сохраняется последним файлом.");
                            },
                        );

                        section_hdr(ui, "ИНСТРУМЕНТЫ И НАСТРОЙКИ");

                        // 7. Правила фильтрации и настройки
                        faq_spoiler(
                            ui,
                            &mut self.faq_open,
                            7,
                            Icon::Settings,
                            teal,
                            "Исключать из поиска и настройки",
                            "Глобально",
                            &|ui| {
                                lead_text(
                                    ui,
                                    "Глобальные правила в Настройках применяются ко всем модулям сразу:",
                                );
                                bullet(ui, teal, "Мусорные пароли — редактируемый список заглушек (NOT_SAVED, (empty), *none*, [fail*, [ENCRYPTED]*).");
                                bullet(ui, teal, "Исключать локальные IP и свой список IP/масок/CIDR (34.0.0.0/8, 34.*.*.*).");
                                bullet(ui, teal, "Только ASCII, исключение ссылок Telegram, удаление пробелов и лимиты длины (логин / пароль / URL).");
                                bullet(ui, teal, "Путь для сохранения результатов (папка создаётся автоматически), звук и открытие папки по завершении.");
                            },
                        );

                        // 8. Встроенный Блокнот и загрузка прошлых папок
                        faq_spoiler(
                            ui,
                            &mut self.faq_open,
                            8,
                            Icon::FolderOpen,
                            amber,
                            "Блокнот и прошлые результаты",
                            "10–50+ ГБ",
                            &|ui| {
                                bullet(ui, amber, "Встроенный Блокнот открывает файлы 10–50+ ГБ мгновенно: поиск (Ctrl+F), выделение мышью, Shift+клик через ползунок, Ctrl+C и «Сохранить выделенное».");
                                bullet(ui, amber, "Синяя иконка открытой папки вверху загружает любую прошлую папку (split_*, search_*, passwords_*, domains_*, joined_*) обратно в интерфейс без повторного прогона.");
                                bullet(ui, amber, "Drag & Drop: перетащи .txt файлы или папку прямо в окно, чтобы добавить их во вход.");
                            },
                        );
                    });
            });
    }

    fn render_settings(&mut self, ui: &mut Ui, th: &AppliedTheme, green: Color32, red: Color32) {
        let mut changed = false;
        let viewport_w = ui.available_width();

        ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                // Резервируем место под скроллбар (15px) и комфортный правый отступ (12px)
                let content_w = (viewport_w - 28.0).max(220.0);
                ui.allocate_ui_with_layout(
                    vec2(content_w, 0.0),
                    Layout::top_down(Align::LEFT),
                    |ui| {
                        ui.set_min_width(content_w);
                        ui.set_max_width(content_w);
                // ── Оформление ──
                let has_overrides = !self.dark
                    || self.theme_overrides.bg.is_some()
                    || self.theme_overrides.surface.is_some()
                    || self.theme_overrides.fg.is_some()
                    || self.theme_overrides.accent.is_some()
                    || self.theme_overrides.button.is_some();

                ui.horizontal(|ui| {
                    ui.label(medium("Оформление", 15.));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.add_enabled_ui(has_overrides, |ui| {
                            let reset_btn = Button::new(
                                RichText::new("Сбросить")
                                    .size(12.5)
                                    .color(if has_overrides { th.fg } else { th.muted }),
                            )
                            .fill(th.surface)
                            .stroke(Stroke::new(1.0_f32, th.border))
                            .corner_radius(5);
                            if ui.add_sized([78., 24.], reset_btn).clicked() {
                                let keep_flush = self.theme_overrides.flush_every;
                                let keep_threads = self.theme_overrides.threads;
                                let keep_sort = self.theme_overrides.sort_by_length;
                                let keep_space = self.theme_overrides.remove_space_logins;
                                let keep_phones = self.theme_overrides.normalize_phones;
                                let keep_tg_en = self.theme_overrides.tg_enabled;
                                let keep_tg_tok = self.theme_overrides.tg_token.clone();
                                let keep_tg_id = self.theme_overrides.tg_chat_id.clone();
                                let keep_out_dir = self.theme_overrides.output_dir.clone();
                                let keep_open_done = self.theme_overrides.open_folder_on_done;
                                let keep_sound_done = self.theme_overrides.sound_on_done;
                                self.dark = true;
                                self.theme_overrides = ThemeOverrides {
                                    flush_every: keep_flush,
                                    threads: keep_threads,
                                    sort_by_length: keep_sort,
                                    remove_space_logins: keep_space,
                                    normalize_phones: keep_phones,
                                    tg_enabled: keep_tg_en,
                                    tg_token: keep_tg_tok,
                                    tg_chat_id: keep_tg_id,
                                    output_dir: keep_out_dir,
                                    open_folder_on_done: keep_open_done,
                                    sound_on_done: keep_sound_done,
                                    ..Default::default()
                                };
                                self.hex_editing = [false; 5];
                                changed = true;
                            }
                        });
                    });
                });
                ui.add_space(4.);

                ui.horizontal(|ui| {
                    ui.set_height(36.);
                    ui.label(RichText::new("Тёмная тема").size(14.).color(th.fg));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let (r, resp) = ui.allocate_exact_size(vec2(38., 20.), Sense::click());
                        if resp.clicked() {
                            self.dark = !self.dark;
                            self.theme_overrides.dark = self.dark;
                            changed = true;
                        }
                        let anim = ui.ctx().animate_bool_with_time(resp.id, self.dark, 0.16);
                        ui.painter()
                            .rect_filled(r, 10, blend(gray(120), th.accent, anim));
                        ui.painter().circle_filled(
                            r.left_center() + vec2(10. + 18. * anim, 0.),
                            7.5,
                            Color32::WHITE,
                        );
                    });
                });

                Frame::new()
                    .fill(th.surface)
                    .stroke(Stroke::new(1.0_f32, th.border))
                    .corner_radius(8)
                    .inner_margin(Margin::symmetric(14, 4))
                    .show(ui, |ui| {
                        let rows: [(&str, Option<Color32>, Color32, usize); 5] = [
                            ("Фон", self.theme_overrides.bg, th.bg, 0),
                            ("Карточки", self.theme_overrides.surface, th.surface, 1),
                            ("Текст", self.theme_overrides.fg, th.fg, 2),
                            ("Акцент", self.theme_overrides.accent, th.accent, 3),
                            ("Кнопки", self.theme_overrides.button, th.button_bg, 4),
                        ];

                        for (row_idx, (label, ov_opt, current, idx)) in rows.into_iter().enumerate() {
                            if row_idx > 0 {
                                ui.separator();
                            }
                            let mut c = ov_opt.unwrap_or(current);
                            if !self.hex_editing[idx] {
                                self.hex_bufs[idx] = color_to_hex(c);
                            }

                            ui.horizontal(|ui| {
                                ui.set_height(40.);
                                ui.label(medium(label, 14.));

                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    Frame::new()
                                        .fill(th.bg)
                                        .stroke(Stroke::new(1.0_f32, th.border))
                                        .corner_radius(6)
                                        .inner_margin(Margin::symmetric(8, 4))
                                        .show(ui, |ui| {
                                            ui.horizontal(|ui| {
                                                if color_picker::color_edit_button_srgba(
                                                    ui,
                                                    &mut c,
                                                    color_picker::Alpha::Opaque,
                                                )
                                                .changed()
                                                {
                                                    self.hex_bufs[idx] = color_to_hex(c);
                                                    self.hex_editing[idx] = false;
                                                    match idx {
                                                        0 => self.theme_overrides.bg = Some(c),
                                                        1 => self.theme_overrides.surface = Some(c),
                                                        2 => self.theme_overrides.fg = Some(c),
                                                        3 => self.theme_overrides.accent = Some(c),
                                                        4 => self.theme_overrides.button = Some(c),
                                                        _ => {}
                                                    }
                                                    changed = true;
                                                }

                                                let hex_w = (ui.available_width() - 4.0).clamp(58.0, 74.0);
                                                let edit = ui.add_sized(
                                                    [hex_w, 22.],
                                                    TextEdit::singleline(&mut self.hex_bufs[idx])
                                                        .frame(false)
                                                        .font(FontId::monospace(13.)),
                                                );
                                                if edit.gained_focus() {
                                                    self.hex_editing[idx] = true;
                                                }
                                                if edit.changed() {
                                                    if let Some(parsed) =
                                                        parse_hex_color(&self.hex_bufs[idx])
                                                    {
                                                        match idx {
                                                            0 => self.theme_overrides.bg = Some(parsed),
                                                            1 => {
                                                                self.theme_overrides.surface =
                                                                    Some(parsed)
                                                            }
                                                            2 => self.theme_overrides.fg = Some(parsed),
                                                            3 => {
                                                                self.theme_overrides.accent =
                                                                    Some(parsed)
                                                            }
                                                            4 => {
                                                                self.theme_overrides.button =
                                                                    Some(parsed)
                                                            }
                                                            _ => {}
                                                        }
                                                        changed = true;
                                                    }
                                                }
                                                if edit.lost_focus() {
                                                    self.hex_editing[idx] = false;
                                                }
                                            });
                                        });
                                });
                            });
                        }
                    });

                ui.add_space(16.);

                // ── Разделители ──
                ui.label(medium("Разделители", 15.));
                ui.add_space(4.);

                let mut formats_changed = false;
                let mut remove_idx: Option<usize> = None;

                Frame::new()
                    .fill(th.surface)
                    .stroke(Stroke::new(1.0_f32, th.border))
                    .corner_radius(8)
                    .inner_margin(Margin::symmetric(14, 6))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.set_height(34.);
                            ui.label(RichText::new("Двоеточие").size(14.));
                            ui.label(RichText::new(":").monospace().color(th.muted));
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if custom_checkbox(ui, &mut self.use_colon, th.accent, th.border)
                                    .clicked()
                                {
                                    self.theme_overrides.use_colon = self.use_colon;
                                    changed = true;
                                }
                            });
                        });
                        ui.separator();
                        ui.horizontal(|ui| {
                            ui.set_height(34.);
                            ui.label(RichText::new("Вертикальная черта").size(14.));
                            ui.label(RichText::new("|").monospace().color(th.muted));
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if custom_checkbox(ui, &mut self.use_pipe, th.accent, th.border)
                                    .clicked()
                                {
                                    self.theme_overrides.use_pipe = self.use_pipe;
                                    changed = true;
                                }
                            });
                        });

                        for (idx, fmt) in self.custom_formats.iter_mut().enumerate() {
                            ui.separator();
                            ui.horizontal(|ui| {
                                ui.set_height(34.);
                                ui.label(RichText::new(&fmt.name).size(14.));
                                ui.label(
                                    RichText::new(&fmt.delimiter).monospace().color(th.muted),
                                );
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if custom_checkbox(ui, &mut fmt.enabled, th.accent, th.border)
                                        .clicked()
                                    {
                                        formats_changed = true;
                                    }
                                    ui.add_space(4.);
                                    let del = ui
                                        .add_sized([26., 26.], Button::new("").frame(false))
                                        .on_hover_text("Удалить");
                                    icon(ui, del.rect.center(), Icon::Trash, red);
                                    if del.clicked() {
                                        remove_idx = Some(idx);
                                    }
                                });
                            });
                        }
                    });

                if let Some(idx) = remove_idx {
                    self.custom_formats.remove(idx);
                    formats_changed = true;
                }
                if formats_changed {
                    let _ = save_unified_config(&self.theme_overrides, &self.filter_rules, &self.custom_formats);
                }

                ui.add_space(8.);

                let btn_fg = contrast_text(th.button_bg);
                let add_btn = Button::new(medium("Добавить новый", 14.).color(btn_fg))
                    .fill(th.button_bg)
                    .corner_radius(6)
                    .stroke(Stroke::NONE);
                let resp = ui.add_sized([ui.available_width(), 36.], add_btn);
                icon(
                    ui,
                    pos2(resp.rect.center().x - 68., resp.rect.center().y),
                    Icon::Plus,
                    btn_fg,
                );
                if resp.clicked() {
                    self.format_modal = FormatModalState {
                        open: true,
                        ..Default::default()
                    };
                }

                ui.add_space(16.);

                // ── Производительность ──
                ui.label(medium("Производительность", 15.));
                ui.add_space(4.);

                Frame::new()
                    .fill(th.surface)
                    .stroke(Stroke::new(1.0_f32, th.border))
                    .corner_radius(8)
                    .inner_margin(Margin::symmetric(14, 6))
                    .show(ui, |ui| {
                        {
                            let w = ui.available_width();
                            let (row_rect, _) = ui.allocate_exact_size(vec2(w, 38.), Sense::hover());
                            ui.painter().text(
                                pos2(row_rect.min.x, row_rect.center().y),
                                Align2::LEFT_CENTER,
                                "Потоки",
                                FontId::proportional(14.),
                                th.fg,
                            );
                            ui.painter().text(
                                pos2(row_rect.max.x, row_rect.center().y),
                                Align2::RIGHT_CENTER,
                                self.theme_overrides.threads.to_string(),
                                FontId::new(13.5, FontFamily::Name("medium".into())),
                                th.fg,
                            );
                            let slider_w = 136.0_f32;
                            let num_area = 28.0_f32;
                            let slider_rect = Rect::from_min_size(
                                pos2(
                                    row_rect.max.x - num_area - slider_w,
                                    row_rect.center().y - 10.,
                                ),
                                vec2(slider_w, 20.),
                            );
                            let max_t = max_cpu_threads();
                            ui.spacing_mut().slider_width = slider_w;
                            if ui
                                .put(
                                    slider_rect,
                                    Slider::new(&mut self.theme_overrides.threads, 1..=max_t)
                                        .show_value(false)
                                        .trailing_fill(true),
                                )
                                .changed()
                            {
                                changed = true;
                            }
                        }

                        ui.separator();

                        ui.horizontal(|ui| {
                            ui.set_height(38.);
                            ui.label(RichText::new("Выгружать каждые").size(14.).color(th.fg));
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                ui.label(RichText::new("строк").size(13.).color(th.muted));
                                let edit_out = TextEdit::singleline(&mut self.flush_input)
                                    .margin(Margin::symmetric(8, 5))
                                    .desired_width(110.)
                                    .horizontal_align(Align::RIGHT)
                                    .font(FontId::monospace(13.5))
                                    .show(ui);

                                if edit_out.response.changed() {
                                    let digits: String = self
                                        .flush_input
                                        .chars()
                                        .filter(|c| c.is_ascii_digit())
                                        .take(10)
                                        .collect();
                                    if digits.is_empty() {
                                        self.flush_input.clear();
                                    } else if let Ok(val) = digits.parse::<u64>() {
                                        let clamped = val.min(1_000_000_000);
                                        let formatted = format_num(clamped);
                                        if self.flush_input != formatted {
                                            self.flush_input = formatted;
                                            let end = self.flush_input.chars().count();
                                            let mut state = edit_out.state;
                                            state.cursor.set_char_range(Some(
                                                text::CCursorRange::one(text::CCursor::new(end)),
                                            ));
                                            state.store(ui.ctx(), edit_out.response.id);
                                        }
                                        if clamped >= 1_000 {
                                            self.theme_overrides.flush_every = clamped;
                                            changed = true;
                                        }
                                    }
                                }
                                if edit_out.response.lost_focus() {
                                    self.flush_input = format_num(self.theme_overrides.flush_every);
                                }
                            });
                        });

                        ui.separator();

                        ui.horizontal(|ui| {
                            ui.set_height(36.);
                            ui.label(
                                RichText::new("Сортировать по длине")
                                    .size(14.)
                                    .color(th.fg),
                            );
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if custom_checkbox(
                                    ui,
                                    &mut self.theme_overrides.sort_by_length,
                                    th.accent,
                                    th.border,
                                )
                                .clicked()
                                {
                                    changed = true;
                                }
                            });
                        });

                        ui.separator();

                        ui.horizontal(|ui| {
                            ui.set_height(36.);
                            ui.label(
                                RichText::new("Удалять логины с пробелами")
                                    .size(14.)
                                    .color(th.fg),
                            );
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if custom_checkbox(
                                    ui,
                                    &mut self.theme_overrides.remove_space_logins,
                                    th.accent,
                                    th.border,
                                )
                                .clicked()
                                {
                                    changed = true;
                                }
                            });
                        });

                        ui.separator();

                        ui.horizontal(|ui| {
                            ui.set_height(36.);
                            ui.label(
                                RichText::new("Нормализовать телефоны")
                                    .size(14.)
                                    .color(th.fg),
                            )
                            .on_hover_text("+7 (929) 306-01-15 -> 79293060115");
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if custom_checkbox(
                                    ui,
                                    &mut self.theme_overrides.normalize_phones,
                                    th.accent,
                                    th.border,
                                )
                                .clicked()
                                {
                                    changed = true;
                                }
                            });
                        });

                        ui.separator();

                        ui.add_space(4.);
                        ui.label(
                            RichText::new("Путь для сохранения")
                                .size(13.5)
                                .color(th.fg),
                        )
                        .on_hover_text(
                            "Папка для всех результатов. Если папки нет — создастся автоматически при первом запуске.",
                        );
                        ui.add_space(2.);
                        ui.horizontal(|ui| {
                            let pick_w = 84.0_f32;
                            // margin(8, 5) добавляет 16px к ширине TextEdit
                            let edit_w = (ui.available_width() - pick_w - 8.0 - 16.0).max(100.0);
                            let resp = ui.add(
                                TextEdit::singleline(&mut self.theme_overrides.output_dir)
                                    .desired_width(edit_w)
                                    .margin(Margin::symmetric(8, 5))
                                    .font(FontId::monospace(12.0))
                                    .hint_text(
                                        RichText::new("Рядом с exe (по умолчанию)")
                                            .color(th.placeholder),
                                    ),
                            );
                            if resp.changed() {
                                changed = true;
                            }
                            let pick_btn = Button::new(
                                RichText::new("Выбрать").size(12.5).color(th.fg),
                            )
                            .fill(th.bg)
                            .stroke(Stroke::new(1.0_f32, th.border))
                            .corner_radius(6);
                            if ui.add_sized([pick_w, 28.], pick_btn).clicked() {
                                let start = self.theme_overrides.resolved_output_base();
                                let mut dlg = rfd::FileDialog::new();
                                if start.exists() {
                                    dlg = dlg.set_directory(start);
                                }
                                if let Some(dir) = dlg.pick_folder() {
                                    self.theme_overrides.output_dir = dir.display().to_string();
                                    changed = true;
                                }
                            }
                        });
                        ui.add_space(4.);

                        ui.separator();

                        ui.horizontal(|ui| {
                            ui.set_height(36.);
                            ui.label(
                                RichText::new("Открывать папку по завершении")
                                    .size(14.)
                                    .color(th.fg),
                            );
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if custom_checkbox(
                                    ui,
                                    &mut self.theme_overrides.open_folder_on_done,
                                    th.accent,
                                    th.border,
                                )
                                .clicked()
                                {
                                    changed = true;
                                }
                            });
                        });

                        ui.separator();

                        ui.horizontal(|ui| {
                            ui.set_height(36.);
                            ui.label(
                                RichText::new("Звук по завершении")
                                    .size(14.)
                                    .color(th.fg),
                            );
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if custom_checkbox(
                                    ui,
                                    &mut self.theme_overrides.sound_on_done,
                                    th.accent,
                                    th.border,
                                )
                                .clicked()
                                {
                                    changed = true;
                                }
                            });
                        });
                    });

                ui.add_space(16.);

                // ── Исключать из поиска (глобально для всех модулей) ──
                let mut rules_changed = false;
                ui.horizontal(|ui| {
                    ui.label(medium("Исключать из поиска", 15.));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let rst_btn = Button::new(
                            RichText::new("Сбросить").size(12.5).color(th.muted),
                        )
                        .fill(th.surface)
                        .stroke(Stroke::new(1.0_f32, th.border))
                        .corner_radius(5);
                        if ui.add_sized([78., 24.], rst_btn).clicked() {
                            self.filter_rules = FilterRules::default();
                            self.len_bufs = std::array::from_fn(|_| "0".to_string());
                            rules_changed = true;
                        }
                    });
                });
                ui.add_space(4.);

                Frame::new()
                    .fill(th.surface)
                    .stroke(Stroke::new(1.0_f32, th.border))
                    .corner_radius(8)
                    .inner_margin(Margin::symmetric(14, 6))
                    .show(ui, |ui| {
                        // 1. Мусорные / несобранные пароли
                        ui.horizontal(|ui| {
                            ui.set_height(36.);
                            ui.label(
                                RichText::new("Мусорные пароли")
                                    .size(14.)
                                    .color(th.fg),
                            )
                            .on_hover_text(
                                "Удаляет строки с заглушками вроде NOT_SAVED, (empty), *none*, [ENCRYPTED]*",
                            );
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if custom_checkbox(
                                    ui,
                                    &mut self.filter_rules.filter_junk_passwords,
                                    th.accent,
                                    th.border,
                                )
                                .clicked()
                                {
                                    rules_changed = true;
                                }
                                ui.add_space(8.);
                                let junk_cnt = self.filter_rules.junk_passwords.len();
                                let list_lbl = if junk_cnt > 0 {
                                    format!("Список ({junk_cnt})")
                                } else {
                                    "Список".to_string()
                                };
                                let list_btn = Button::new(
                                    RichText::new(list_lbl).size(12.5).color(th.fg),
                                )
                                .fill(th.bg)
                                .stroke(Stroke::new(1.0_f32, th.border))
                                .corner_radius(6);
                                if ui.add_sized([92., 26.], list_btn).clicked() {
                                    self.junk_list_draft =
                                        self.filter_rules.junk_passwords.join("\n");
                                    self.junk_list_modal_open = true;
                                }
                            });
                        });

                        ui.separator();

                        // 1б. Мусорные строки (свой список слов/шаблонов — работает во всех модулях)
                        ui.horizontal(|ui| {
                            ui.set_height(36.);
                            ui.label(
                                RichText::new("Мусорные строки")
                                    .size(14.)
                                    .color(th.fg),
                            )
                            .on_hover_text(
                                "Отбрасывает строки по началу (префиксу) из списка во всех модулях — чем длиннее начало, тем точнее фильтр",
                            );
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if custom_checkbox(
                                    ui,
                                    &mut self.filter_rules.exclude_custom_lines,
                                    th.accent,
                                    th.border,
                                )
                                .clicked()
                                {
                                    rules_changed = true;
                                }
                                ui.add_space(8.);
                                let line_cnt = self.filter_rules.excluded_line_patterns.len();
                                let list_lbl = if line_cnt > 0 {
                                    format!("Список ({line_cnt})")
                                } else {
                                    "Список".to_string()
                                };
                                let list_btn = Button::new(
                                    RichText::new(list_lbl).size(12.5).color(th.fg),
                                )
                                .fill(th.bg)
                                .stroke(Stroke::new(1.0_f32, th.border))
                                .corner_radius(6);
                                if ui.add_sized([92., 26.], list_btn).clicked() {
                                    self.line_list_draft =
                                        self.filter_rules.excluded_line_patterns.join("\n");
                                    self.line_list_modal_open = true;
                                }
                            });
                        });

                        ui.separator();

                        // 2. Исключать локальные IP и localhost
                        ui.horizontal(|ui| {
                            ui.set_height(36.);
                            ui.label(
                                RichText::new("Исключать локальные IP")
                                    .size(14.)
                                    .color(th.fg),
                            )
                            .on_hover_text(
                                "127.*.*.*, 10.*.*.*, 192.168.*.*, 172.16-31.*.*, 0.0.0.0, localhost, [::1]",
                            );
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if custom_checkbox(
                                    ui,
                                    &mut self.filter_rules.exclude_local_ips,
                                    th.accent,
                                    th.border,
                                )
                                .clicked()
                                {
                                    rules_changed = true;
                                }
                            });
                        });

                        ui.separator();

                        // 3. Исключать IP по списку (IP, маски `34.*.*.*`, CIDR `34.0.0.0/8`)
                        ui.horizontal(|ui| {
                            ui.set_height(36.);
                            ui.label(
                                RichText::new("Исключать IP")
                                    .size(14.)
                                    .color(th.fg),
                            )
                            .on_hover_text(
                                "Поддерживает IP (1.2.3.4), маски (34.*.*.*, 192.168.*.*) и CIDR (34.0.0.0/8)",
                            );
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if custom_checkbox(
                                    ui,
                                    &mut self.filter_rules.exclude_custom_ips,
                                    th.accent,
                                    th.border,
                                )
                                .clicked()
                                {
                                    rules_changed = true;
                                }
                                ui.add_space(8.);
                                let ip_cnt = self.filter_rules.excluded_ip_masks.len();
                                let list_lbl = if ip_cnt > 0 {
                                    format!("Список ({ip_cnt})")
                                } else {
                                    "Список".to_string()
                                };
                                let list_btn = Button::new(
                                    RichText::new(list_lbl).size(12.5).color(th.fg),
                                )
                                .fill(th.bg)
                                .stroke(Stroke::new(1.0_f32, th.border))
                                .corner_radius(6);
                                if ui.add_sized([92., 26.], list_btn).clicked() {
                                    self.ip_list_draft =
                                        self.filter_rules.excluded_ip_masks.join("\n");
                                    self.ip_list_modal_open = true;
                                }
                            });
                        });

                        ui.separator();

                        // 4. Только ASCII
                        ui.horizontal(|ui| {
                            ui.set_height(36.);
                            ui.label(RichText::new("Только ASCII").size(14.).color(th.fg))
                                .on_hover_text(
                                    "Отбрасывает строки с любыми не-ASCII символами в URL, логине или пароле",
                                );
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if custom_checkbox(
                                    ui,
                                    &mut self.filter_rules.ascii_only,
                                    th.accent,
                                    th.border,
                                )
                                .clicked()
                                {
                                    rules_changed = true;
                                }
                            });
                        });

                        ui.separator();

                        // 5. Исключать ссылки на Telegram
                        ui.horizontal(|ui| {
                            ui.set_height(36.);
                            ui.label(
                                RichText::new("Исключать ссылки Telegram")
                                    .size(14.)
                                    .color(th.fg),
                            )
                            .on_hover_text("t.me, telegram.me, telegram.org, telegram.dog");
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if custom_checkbox(
                                    ui,
                                    &mut self.filter_rules.exclude_telegram,
                                    th.accent,
                                    th.border,
                                )
                                .clicked()
                                {
                                    rules_changed = true;
                                }
                            });
                        });

                        ui.separator();

                        // 5б. Исключать http:// (https:// остаётся)
                        ui.horizontal(|ui| {
                            ui.set_height(36.);
                            ui.label(
                                RichText::new("Удалять http://")
                                    .size(14.)
                                    .color(th.fg),
                            )
                            .on_hover_text(
                                "Исключает строки, начинающиеся с http:// во всех модулях (https:// остаётся)",
                            );
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if custom_checkbox(
                                    ui,
                                    &mut self.filter_rules.exclude_http,
                                    th.accent,
                                    th.border,
                                )
                                .clicked()
                                {
                                    rules_changed = true;
                                }
                            });
                        });

                        ui.separator();

                        // 5в. Исключать Android-строки (android://, WAandroid://, ht2p://and16id://...)
                        ui.horizontal(|ui| {
                            ui.set_height(36.);
                            ui.label(
                                RichText::new("Удалять Android-строки")
                                    .size(14.)
                                    .color(th.fg),
                            )
                            .on_hover_text(
                                "Исключает строки android://... во всех модулях (включая префиксы стран WAandroid://...)",
                            );
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if custom_checkbox(
                                    ui,
                                    &mut self.filter_rules.exclude_android,
                                    th.accent,
                                    th.border,
                                )
                                .clicked()
                                {
                                    rules_changed = true;
                                }
                            });
                        });

                        ui.separator();

                        // 6. Удалять пробелы из строк (глобально во всех модулях)
                        ui.horizontal(|ui| {
                            ui.set_height(36.);
                            ui.label(
                                RichText::new("Удалять пробелы из строк")
                                    .size(14.)
                                    .color(th.fg),
                            )
                            .on_hover_text(
                                "Удаляет все пробелы и табы из строк во всех модулях (полезно при лишних пробелах вокруг разделителей)",
                            );
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if custom_checkbox(
                                    ui,
                                    &mut self.filter_rules.strip_spaces,
                                    th.accent,
                                    th.border,
                                )
                                .clicked()
                                {
                                    rules_changed = true;
                                }
                            });
                        });

                        ui.separator();

                        // 7. Лимиты длины (0 = без ограничения)
                        ui.add_space(4.);
                        ui.label(
                            RichText::new("Лимиты длины (0 = без ограничения)")
                                .size(12.5)
                                .color(th.muted),
                        );
                        ui.add_space(2.);
                        let len_rows: [(&str, usize, usize); 3] = [
                            ("Логин", 0, 1),
                            ("Пароль", 2, 3),
                            ("URL", 4, 5),
                        ];
                        for (lbl, min_i, max_i) in len_rows {
                            ui.horizontal(|ui| {
                                ui.set_height(32.);
                                ui.label(RichText::new(lbl).size(13.5).color(th.fg));
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    let max_r = ui.add(
                                        TextEdit::singleline(&mut self.len_bufs[max_i])
                                            .desired_width(54.)
                                            .margin(Margin::symmetric(6, 4))
                                            .horizontal_align(Align::RIGHT)
                                            .font(FontId::monospace(12.5)),
                                    );
                                    ui.label(RichText::new("до").size(12.).color(th.muted));
                                    let min_r = ui.add(
                                        TextEdit::singleline(&mut self.len_bufs[min_i])
                                            .desired_width(54.)
                                            .margin(Margin::symmetric(6, 4))
                                            .horizontal_align(Align::RIGHT)
                                            .font(FontId::monospace(12.5)),
                                    );
                                    ui.label(RichText::new("от").size(12.).color(th.muted));

                                    for (resp, idx) in [(min_r, min_i), (max_r, max_i)] {
                                        if resp.changed() {
                                            let digits: String = self.len_bufs[idx]
                                                .chars()
                                                .filter(|c| c.is_ascii_digit())
                                                .take(4)
                                                .collect();
                                            let val: usize = digits.parse().unwrap_or(0);
                                            self.len_bufs[idx] = if digits.is_empty() {
                                                String::new()
                                            } else {
                                                val.to_string()
                                            };
                                            match idx {
                                                0 => self.filter_rules.min_login_len = val,
                                                1 => self.filter_rules.max_login_len = val,
                                                2 => self.filter_rules.min_pass_len = val,
                                                3 => self.filter_rules.max_pass_len = val,
                                                4 => self.filter_rules.min_url_len = val,
                                                5 => self.filter_rules.max_url_len = val,
                                                _ => {}
                                            }
                                            rules_changed = true;
                                        }
                                        if resp.lost_focus() {
                                            if self.len_bufs[idx].is_empty() {
                                                self.len_bufs[idx] = "0".into();
                                            }
                                            // Авто-выравнивание инвертированного диапазона (от > до)
                                            let (min_v, max_v) = match min_i {
                                                0 => (
                                                    &mut self.filter_rules.min_login_len,
                                                    &mut self.filter_rules.max_login_len,
                                                ),
                                                2 => (
                                                    &mut self.filter_rules.min_pass_len,
                                                    &mut self.filter_rules.max_pass_len,
                                                ),
                                                _ => (
                                                    &mut self.filter_rules.min_url_len,
                                                    &mut self.filter_rules.max_url_len,
                                                ),
                                            };
                                            if *max_v > 0 && *min_v > *max_v {
                                                *max_v = *min_v;
                                                self.len_bufs[max_i] = (*max_v).to_string();
                                                rules_changed = true;
                                            }
                                        }
                                    }
                                });
                            });
                            let (cur_min, cur_max) = match min_i {
                                0 => (
                                    self.filter_rules.min_login_len,
                                    self.filter_rules.max_login_len,
                                ),
                                2 => (
                                    self.filter_rules.min_pass_len,
                                    self.filter_rules.max_pass_len,
                                ),
                                _ => (
                                    self.filter_rules.min_url_len,
                                    self.filter_rules.max_url_len,
                                ),
                            };
                            if cur_max > 0 && cur_min > cur_max {
                                ui.label(
                                    RichText::new("«От» больше «до» — будет выровнено при сохранении")
                                        .size(11.5)
                                        .color(red),
                                );
                            }
                        }
                    });

                if rules_changed {
                    let _ = save_unified_config(&self.theme_overrides, &self.filter_rules, &self.custom_formats);
                }

                ui.add_space(16.);

                // ── Telegram-отчёт ──
                ui.label(medium("Telegram-отчёт", 15.));
                ui.add_space(4.);

                Frame::new()
                    .fill(th.surface)
                    .stroke(Stroke::new(1.0_f32, th.border))
                    .corner_radius(8)
                    .inner_margin(Margin::symmetric(14, 6))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.set_height(36.);
                            ui.label(RichText::new("Отправлять по завершении").size(14.).color(th.fg));
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                let (r, resp) = ui.allocate_exact_size(vec2(38., 20.), Sense::click());
                                if resp.clicked() {
                                    self.theme_overrides.tg_enabled = !self.theme_overrides.tg_enabled;
                                    changed = true;
                                }
                                let anim = ui.ctx().animate_bool_with_time(
                                    resp.id,
                                    self.theme_overrides.tg_enabled,
                                    0.16,
                                );
                                ui.painter()
                                    .rect_filled(r, 10, blend(gray(120), th.accent, anim));
                                ui.painter().circle_filled(
                                    r.left_center() + vec2(10. + 18. * anim, 0.),
                                    7.5,
                                    Color32::WHITE,
                                );
                            });
                        });

                        ui.separator();

                        ui.add_space(4.);
                        ui.label(RichText::new("Bot Token").size(12.5).color(th.muted));
                        ui.horizontal(|ui| {
                            // margin(10, 6) добавляет 20px + иконка глаза (32px) + spacing (8px)
                            let w = (ui.available_width() - 60.).max(100.);
                            if ui
                                .add(
                                    TextEdit::singleline(&mut self.theme_overrides.tg_token)
                                        .password(!self.tg_reveal_token)
                                        .margin(Margin::symmetric(10, 6))
                                        .desired_width(w),
                                )
                                .changed()
                            {
                                changed = true;
                            }
                            let (eye_icon, hint) = if self.tg_reveal_token {
                                (Icon::Hidden, "Скрыть токен")
                            } else {
                                (Icon::Eye, "Показать токен")
                            };
                            if ghost_icon_btn(ui, eye_icon, hint, th.fg) {
                                self.tg_reveal_token = !self.tg_reveal_token;
                            }
                        });

                        ui.add_space(4.);
                        ui.label(RichText::new("User ID").size(12.5).color(th.muted));
                        let id_w = (ui.available_width() - 20.).max(100.);
                        if ui
                            .add(
                                TextEdit::singleline(&mut self.theme_overrides.tg_chat_id)
                                    .margin(Margin::symmetric(10, 6))
                                    .desired_width(id_w),
                            )
                            .changed()
                        {
                            changed = true;
                        }

                        ui.add_space(8.);
                        let can_test = !self.theme_overrides.tg_token.trim().is_empty()
                            && !self.theme_overrides.tg_chat_id.trim().is_empty();
                        ui.add_enabled_ui(can_test, |ui| {
                            let test_btn = Button::new(
                                medium("Проверить отправку", 13.5).color(if can_test {
                                    th.fg
                                } else {
                                    th.muted
                                }),
                            )
                            .fill(th.bg)
                            .stroke(Stroke::new(1.0_f32, th.border))
                            .corner_radius(6);
                            if ui.add_sized([ui.available_width(), 34.], test_btn).clicked() {
                                let token = self.theme_overrides.tg_token.clone();
                                let chat_id = self.theme_overrides.tg_chat_id.clone();
                                let status_ref = Arc::clone(&self.tg_status);
                                let ctx_clone = ui.ctx().clone();
                                if let Ok(mut g) = status_ref.lock() {
                                    *g = Some(Ok("Отправка…".into()));
                                }
                                std::thread::spawn(move || {
                                    let res = telegram::send_test_message(&token, &chat_id)
                                        .map(|()| "Тестовое сообщение отправлено".to_string());
                                    if let Ok(mut g) = status_ref.lock() {
                                        *g = Some(res);
                                    }
                                    ctx_clone.request_repaint();
                                });
                            }
                        });

                        if let Ok(guard) = self.tg_status.lock() {
                            if let Some(st) = guard.as_ref() {
                                ui.add_space(4.);
                                match st {
                                    Ok(msg) => {
                                        ui.label(RichText::new(msg).size(12.5).color(green));
                                    }
                                    Err(err) => {
                                        ui.label(RichText::new(err).size(12.5).color(red));
                                    }
                                }
                            }
                        }
                        ui.add_space(4.);
                    });
                ui.add_space(8.);
                    },
                );
            });

        if changed {
            let _ = save_unified_config(&self.theme_overrides, &self.filter_rules, &self.custom_formats);
        }
    }

    fn render_format_modal(
        &mut self,
        ctx: &Context,
        th: &AppliedTheme,
        green: Color32,
        amber: Color32,
        red: Color32,
    ) {
        if !self.format_modal.open {
            return;
        }
        let mut close = false;
        let modal = Modal::new(Id::new("custom_format_modal")).show(ctx, |ui| {
            ui.set_width(380.);
            Frame::new().fill(th.bg).inner_margin(14).show(ui, |ui| {
                ui.label(medium("Новый формат строки", 15.5));
                ui.add_space(8.);

                ui.label(RichText::new("Вставьте строку вашего формата").size(13.).color(th.muted));
                let sample_w = (ui.available_width() - 20.).max(120.);
                let sample_resp = ui.add(
                    TextEdit::singleline(&mut self.format_modal.sample)
                        .margin(Margin::symmetric(10, 7))
                        .desired_width(sample_w)
                        .hint_text(
                            RichText::new("https://example.com/?login?pass").color(th.placeholder),
                        ),
                );
                if sample_resp.changed() {
                    if self.format_modal.sample.trim().is_empty() {
                        self.format_modal.delimiter.clear();
                        self.format_modal.auto_detected = None;
                    } else if let Some(det) = detect_delimiter(&self.format_modal.sample) {
                        self.format_modal.delimiter = det;
                        self.format_modal.auto_detected = Some(true);
                    } else {
                        self.format_modal.delimiter.clear();
                        self.format_modal.auto_detected = Some(false);
                    }
                }

                // Статус автоопределения
                match self.format_modal.auto_detected {
                    Some(true) if !self.format_modal.delimiter.is_empty() => {
                        ui.label(
                            RichText::new(format!(
                                "Определён разделитель: {}",
                                self.format_modal.delimiter
                            ))
                            .size(12.5)
                            .color(green),
                        );
                    }
                    Some(false) if self.format_modal.delimiter.is_empty() => {
                        ui.label(
                            RichText::new("Разделитель не определился — укажите вручную")
                                .size(12.5)
                                .color(amber),
                        );
                    }
                    _ => {}
                }

                ui.add_space(4.);
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Разделитель").size(13.).color(th.muted));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let delim_resp = ui.add(
                            TextEdit::singleline(&mut self.format_modal.delimiter)
                                .margin(Margin::symmetric(10, 6))
                                .desired_width(120.),
                        );
                        if delim_resp.changed() && !self.format_modal.delimiter.is_empty() {
                            self.format_modal.auto_detected = None;
                        }
                    });
                });

                let parts: Vec<String> = if !self.format_modal.sample.trim().is_empty()
                    && !self.format_modal.delimiter.is_empty()
                {
                    smart_split(
                        self.format_modal.sample.trim(),
                        &self.format_modal.delimiter,
                    )
                    .into_iter()
                    .map(str::to_string)
                    .collect()
                } else {
                    Vec::new()
                };

                let auto_key = format!("{}::{}", self.format_modal.delimiter, parts.len());
                if self.format_modal.roles.len() != parts.len()
                    || self.format_modal.last_auto_key != auto_key
                {
                    self.format_modal.last_auto_key = auto_key;
                    self.format_modal.roles = vec![FieldRole::Ignore; parts.len()];
                    if parts.len() >= 3 {
                        self.format_modal.roles[0] = FieldRole::Url;
                        self.format_modal.roles[1] = FieldRole::Login;
                        self.format_modal.roles[2] = FieldRole::Password;
                    } else if parts.len() == 2 {
                        self.format_modal.roles[0] = FieldRole::Login;
                        self.format_modal.roles[1] = FieldRole::Password;
                    }
                }

                if parts.len() >= 2 {
                    ui.add_space(6.);
                    Frame::new()
                        .fill(th.surface)
                        .stroke(Stroke::new(1.0_f32, th.border))
                        .corner_radius(6)
                        .inner_margin(Margin::symmetric(10, 8))
                        .show(ui, |ui| {
                            for (i, part) in parts.iter().enumerate() {
                                ui.horizontal(|ui| {
                                    ui.set_height(28.);
                                    let combo_w = 116.0_f32;
                                    let label_w = (ui.available_width() - combo_w - 14.).max(80.);
                                    ui.allocate_ui_with_layout(
                                        vec2(label_w, 28.),
                                        Layout::left_to_right(Align::Center),
                                        |ui| {
                                            ui.set_max_width(label_w);
                                            ui.add(
                                                Label::new(
                                                    RichText::new(format!("#{}  {}", i + 1, part))
                                                        .size(12.5)
                                                        .monospace(),
                                                )
                                                .truncate(),
                                            )
                                            .on_hover_text(part);
                                        },
                                    );
                                    ui.with_layout(
                                        Layout::right_to_left(Align::Center),
                                        |ui| {
                                            ui.spacing_mut().interact_size.y = 26.;
                                            ComboBox::from_id_salt(format!("role_pick_{i}"))
                                                .width(combo_w)
                                                .selected_text(self.format_modal.roles[i].label())
                                                .show_ui(ui, |ui| {
                                                    for role in [
                                                        FieldRole::Url,
                                                        FieldRole::Login,
                                                        FieldRole::Password,
                                                        FieldRole::Ignore,
                                                    ] {
                                                        ui.selectable_value(
                                                            &mut self.format_modal.roles[i],
                                                            role,
                                                            role.label(),
                                                        );
                                                    }
                                                });
                                        },
                                    );
                                });
                            }
                        });
                }

                let mut url_idx: Option<usize> = None;
                let mut login_idx: Option<usize> = None;
                let mut pass_idx: Option<usize> = None;
                let mut dup_error: Option<&'static str> = None;

                for (i, &role) in self.format_modal.roles.iter().enumerate() {
                    match role {
                        FieldRole::Url => {
                            if url_idx.is_some() {
                                dup_error = Some("Роль URL выбрана больше одного раза");
                            }
                            url_idx = Some(i);
                        }
                        FieldRole::Login => {
                            if login_idx.is_some() {
                                dup_error = Some("Роль Логин выбрана больше одного раза");
                            }
                            login_idx = Some(i);
                        }
                        FieldRole::Password => {
                            if pass_idx.is_some() {
                                dup_error = Some("Роль Пароль выбрана больше одного раза");
                            }
                            pass_idx = Some(i);
                        }
                        FieldRole::Ignore => {}
                    }
                }

                if let (None, Some(li), Some(pi)) = (dup_error, login_idx, pass_idx) {
                    if let (Some(l_val), Some(p_val)) = (parts.get(li), parts.get(pi)) {
                        let u_val = url_idx
                            .and_then(|ui_idx| parts.get(ui_idx))
                            .map(String::as_str);
                        let rec = ParsedRecord {
                            url: u_val,
                            login: l_val,
                            pass: p_val,
                            is_ip_port: false,
                        };
                        ui.add_space(4.);
                        ui.label(
                            RichText::new(format!("Распознано как: {}", rec.kind().label()))
                                .size(12.5)
                                .color(green),
                        );
                    }
                } else if let Some(err) = dup_error {
                    ui.add_space(4.);
                    ui.label(RichText::new(err).size(12.5).color(red));
                }

                ui.add_space(4.);
                ui.label(RichText::new("Название").size(13.).color(th.muted));
                let name_w = (ui.available_width() - 20.).max(120.);
                ui.add(
                    TextEdit::singleline(&mut self.format_modal.name)
                        .margin(Margin::symmetric(10, 6))
                        .desired_width(name_w),
                );

                ui.add_space(10.);
                ui.horizontal(|ui| {
                    let can_save = dup_error.is_none()
                        && login_idx.is_some()
                        && pass_idx.is_some()
                        && !self.format_modal.delimiter.is_empty()
                        && parts.len() >= 2;
                    let half = (ui.available_width() - 8.) * 0.5;
                    let btn_fill = if can_save { th.button_bg } else { gray(72) };
                    let btn_fg = contrast_text(btn_fill);
                    ui.add_enabled_ui(can_save, |ui| {
                        let save_btn = Button::new(medium("Сохранить", 14.).color(btn_fg))
                            .fill(btn_fill)
                            .corner_radius(6)
                            .stroke(Stroke::NONE);
                        if ui.add_sized([half, 36.], save_btn).clicked() {
                            if let (Some(li), Some(pi)) = (login_idx, pass_idx) {
                                let final_name = if self.format_modal.name.trim().is_empty() {
                                    let order: Vec<&str> = self
                                        .format_modal
                                        .roles
                                        .iter()
                                        .filter_map(|r| match r {
                                            FieldRole::Url => Some("url"),
                                            FieldRole::Login => Some("log"),
                                            FieldRole::Password => Some("pass"),
                                            FieldRole::Ignore => None,
                                        })
                                        .collect();
                                    order.join(&self.format_modal.delimiter)
                                } else {
                                    self.format_modal.name.trim().to_string()
                                };
                                self.custom_formats.push(CustomFormat {
                                    name: final_name,
                                    delimiter: self.format_modal.delimiter.clone(),
                                    url_idx,
                                    login_idx: li,
                                    pass_idx: pi,
                                    enabled: true,
                                });
                                let _ = save_unified_config(&self.theme_overrides, &self.filter_rules, &self.custom_formats);
                                close = true;
                            }
                        }
                    });
                    let cancel_btn = Button::new(medium("Отмена", 14.).color(th.fg))
                        .fill(th.surface)
                        .stroke(Stroke::new(1.0_f32, th.border))
                        .corner_radius(6);
                    if ui.add_sized([half, 36.], cancel_btn).clicked() {
                        close = true;
                    }
                });
            });
        });
        if close || modal.should_close() {
            self.format_modal.open = false;
        }
    }

    fn render_filter_list_modals(&mut self, ctx: &Context, th: &AppliedTheme) {
        // 1. Модалка «Список исключённых IP» (IP, маски `34.*.*.*`, CIDR `34.0.0.0/8`)
        if self.ip_list_modal_open {
            let mut close = false;
            let modal = Modal::new(Id::new("ip_exclude_list_modal")).show(ctx, |ui| {
                ui.set_width(380.);
                Frame::new().fill(th.bg).inner_margin(14).show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(medium("Список исключённых IP", 15.5));
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui
                                .add(
                                    Button::new(
                                        RichText::new("Очистить").size(12.5).color(th.muted),
                                    )
                                    .frame(false),
                                )
                                .clicked()
                            {
                                self.ip_list_draft.clear();
                            }
                        });
                    });
                    ui.add_space(4.);
                    ui.label(
                        RichText::new(
                            "По одному правилу на строку: IP, маска (34.*.*.*) или CIDR (34.0.0.0/8)",
                        )
                        .size(12.5)
                        .color(th.muted),
                    );
                    ui.add_space(6.);

                    Frame::new()
                        .fill(th.surface)
                        .stroke(Stroke::new(1.0_f32, th.border))
                        .corner_radius(6)
                        .inner_margin(Margin::symmetric(8, 6))
                        .show(ui, |ui| {
                            ScrollArea::vertical()
                                .id_salt("ip_list_modal_scroll")
                                .max_height(210.)
                                .show(ui, |ui| {
                                    ui.add(
                                        TextEdit::multiline(&mut self.ip_list_draft)
                                            .frame(false)
                                            .desired_width(f32::INFINITY)
                                            .desired_rows(9)
                                            .font(FontId::monospace(13.))
                                            .hint_text(
                                                RichText::new(
                                                    "34.0.0.0/8\n34.*.*.*\n192.168.*.*\n127.*.*.*",
                                                )
                                                .color(th.placeholder),
                                            ),
                                    );
                                });
                        });

                    let cnt = self
                        .ip_list_draft
                        .lines()
                        .filter(|l| !l.trim().is_empty())
                        .count();
                    ui.add_space(4.);
                    ui.label(
                        RichText::new(format!("Правил: {cnt}"))
                            .size(12.5)
                            .color(th.muted),
                    );

                    ui.add_space(8.);
                    ui.horizontal(|ui| {
                        let half = (ui.available_width() - 8.) * 0.5;
                        let btn_fg = contrast_text(th.button_bg);
                        let save_btn = Button::new(medium("Сохранить", 14.).color(btn_fg))
                            .fill(th.button_bg)
                            .corner_radius(6)
                            .stroke(Stroke::NONE);
                        if ui.add_sized([half, 36.], save_btn).clicked() {
                            let mut parsed: Vec<String> = Vec::new();
                            for line in self.ip_list_draft.lines() {
                                let t = line.trim();
                                if t.is_empty() {
                                    continue;
                                }
                                if !parsed.iter().any(|x| x.eq_ignore_ascii_case(t)) {
                                    parsed.push(t.to_string());
                                }
                            }
                            if !parsed.is_empty() {
                                self.filter_rules.exclude_custom_ips = true;
                            }
                            self.filter_rules.excluded_ip_masks = parsed;
                            let _ = save_unified_config(&self.theme_overrides, &self.filter_rules, &self.custom_formats);
                            close = true;
                        }
                        let cancel_btn = Button::new(medium("Отмена", 14.).color(th.fg))
                            .fill(th.surface)
                            .stroke(Stroke::new(1.0_f32, th.border))
                            .corner_radius(6);
                        if ui.add_sized([half, 36.], cancel_btn).clicked() {
                            close = true;
                        }
                    });
                });
            });
            if close || modal.should_close() {
                self.ip_list_modal_open = false;
            }
        }

        // 2. Модалка «Список мусорных паролей»
        if self.junk_list_modal_open {
            let mut close = false;
            let modal = Modal::new(Id::new("junk_pass_list_modal")).show(ctx, |ui| {
                ui.set_width(380.);
                Frame::new().fill(th.bg).inner_margin(14).show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(medium("Список мусорных паролей", 15.5));
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui
                                .add(
                                    Button::new(
                                        RichText::new("По умолчанию").size(12.5).color(th.muted),
                                    )
                                    .frame(false),
                                )
                                .clicked()
                            {
                                self.junk_list_draft =
                                    FilterRules::default_junk_passwords().join("\n");
                            }
                        });
                    });
                    ui.add_space(4.);
                    ui.label(
                        RichText::new(
                            "По одному шаблону на строку (поддерживается * и без учёта регистра)",
                        )
                        .size(12.5)
                        .color(th.muted),
                    );
                    ui.add_space(6.);

                    Frame::new()
                        .fill(th.surface)
                        .stroke(Stroke::new(1.0_f32, th.border))
                        .corner_radius(6)
                        .inner_margin(Margin::symmetric(8, 6))
                        .show(ui, |ui| {
                            ScrollArea::vertical()
                                .id_salt("junk_list_modal_scroll")
                                .max_height(210.)
                                .show(ui, |ui| {
                                    ui.add(
                                        TextEdit::multiline(&mut self.junk_list_draft)
                                            .frame(false)
                                            .desired_width(f32::INFINITY)
                                            .desired_rows(9)
                                            .font(FontId::monospace(13.))
                                            .hint_text(
                                                RichText::new("NOT_SAVED\n*none*\n(empty)")
                                                    .color(th.placeholder),
                                            ),
                                    );
                                });
                        });

                    let cnt = self
                        .junk_list_draft
                        .lines()
                        .filter(|l| !l.trim().is_empty())
                        .count();
                    ui.add_space(4.);
                    ui.label(
                        RichText::new(format!("Шаблонов: {cnt}"))
                            .size(12.5)
                            .color(th.muted),
                    );

                    ui.add_space(8.);
                    ui.horizontal(|ui| {
                        let half = (ui.available_width() - 8.) * 0.5;
                        let btn_fg = contrast_text(th.button_bg);
                        let save_btn = Button::new(medium("Сохранить", 14.).color(btn_fg))
                            .fill(th.button_bg)
                            .corner_radius(6)
                            .stroke(Stroke::NONE);
                        if ui.add_sized([half, 36.], save_btn).clicked() {
                            let mut parsed: Vec<String> = Vec::new();
                            for line in self.junk_list_draft.lines() {
                                let t = line.trim();
                                if t.is_empty() {
                                    continue;
                                }
                                if !parsed.iter().any(|x| x.eq_ignore_ascii_case(t)) {
                                    parsed.push(t.to_string());
                                }
                            }
                            self.filter_rules.junk_passwords = parsed;
                            let _ = save_unified_config(&self.theme_overrides, &self.filter_rules, &self.custom_formats);
                            close = true;
                        }
                        let cancel_btn = Button::new(medium("Отмена", 14.).color(th.fg))
                            .fill(th.surface)
                            .stroke(Stroke::new(1.0_f32, th.border))
                            .corner_radius(6);
                        if ui.add_sized([half, 36.], cancel_btn).clicked() {
                            close = true;
                        }
                    });
                });
            });
            if close || modal.should_close() {
                self.junk_list_modal_open = false;
            }
        }

        // 3. Модалка «Список мусорных строк» (подстроки и маски `*`, глобально для всех модулей)
        if self.line_list_modal_open {
            let mut close = false;
            let modal = Modal::new(Id::new("line_exclude_list_modal")).show(ctx, |ui| {
                ui.set_width(380.);
                Frame::new().fill(th.bg).inner_margin(14).show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(medium("Список мусорных строк", 15.5));
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui
                                .add(
                                    Button::new(
                                        RichText::new("Очистить").size(12.5).color(th.muted),
                                    )
                                    .frame(false),
                                )
                                .clicked()
                            {
                                self.line_list_draft.clear();
                            }
                        });
                    });
                    ui.add_space(4.);
                    ui.label(
                        RichText::new(
                            "Определение по первым символам строки (по одному на строку; чем длиннее начало — тем точнее, поддерживается *)",
                        )
                        .size(12.5)
                        .color(th.muted),
                    );
                    ui.add_space(6.);

                    Frame::new()
                        .fill(th.surface)
                        .stroke(Stroke::new(1.0_f32, th.border))
                        .corner_radius(6)
                        .inner_margin(Margin::symmetric(8, 6))
                        .show(ui, |ui| {
                            ScrollArea::vertical()
                                .id_salt("line_list_modal_scroll")
                                .max_height(210.)
                                .show(ui, |ui| {
                                    ui.add(
                                        TextEdit::multiline(&mut self.line_list_draft)
                                            .frame(false)
                                            .desired_width(f32::INFINITY)
                                            .desired_rows(9)
                                            .font(FontId::monospace(13.))
                                            .hint_text(
                                                RichText::new(
                                                    "android://\nhttp://\nhttps://example.com\nftp://",
                                                )
                                                .color(th.placeholder),
                                            ),
                                    );
                                });
                        });

                    let cnt = self
                        .line_list_draft
                        .lines()
                        .filter(|l| !l.trim().is_empty())
                        .count();
                    ui.add_space(4.);
                    ui.label(
                        RichText::new(format!("Шаблонов: {cnt}"))
                            .size(12.5)
                            .color(th.muted),
                    );

                    ui.add_space(8.);
                    ui.horizontal(|ui| {
                        let half = (ui.available_width() - 8.) * 0.5;
                        let btn_fg = contrast_text(th.button_bg);
                        let save_btn = Button::new(medium("Сохранить", 14.).color(btn_fg))
                            .fill(th.button_bg)
                            .corner_radius(6)
                            .stroke(Stroke::NONE);
                        if ui.add_sized([half, 36.], save_btn).clicked() {
                            let mut parsed: Vec<String> = Vec::new();
                            for line in self.line_list_draft.lines() {
                                let t = line.trim();
                                if t.is_empty() {
                                    continue;
                                }
                                if !parsed.iter().any(|x| x.eq_ignore_ascii_case(t)) {
                                    parsed.push(t.to_string());
                                }
                            }
                            if !parsed.is_empty() {
                                self.filter_rules.exclude_custom_lines = true;
                            }
                            self.filter_rules.excluded_line_patterns = parsed;
                            let _ = save_unified_config(
                                &self.theme_overrides,
                                &self.filter_rules,
                                &self.custom_formats,
                            );
                            close = true;
                        }
                        let cancel_btn = Button::new(medium("Отмена", 14.).color(th.fg))
                            .fill(th.surface)
                            .stroke(Stroke::new(1.0_f32, th.border))
                            .corner_radius(6);
                        if ui.add_sized([half, 36.], cancel_btn).clicked() {
                            close = true;
                        }
                    });
                });
            });
            if close || modal.should_close() {
                self.line_list_modal_open = false;
            }
        }
    }
}
