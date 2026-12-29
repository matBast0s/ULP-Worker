//! Комплексный аудит-набор для проверки всех 8 модулей + Блокнота
//! на граничных, повреждённых, сверхдлинных, сверхкоротких и многофайловых базах.

use crate::antipublic::{run_antipublic_job, AntiPublicConfig, AntiPublicProgress};
use crate::domain_searcher::{
    load_search_result_dir, parse_queries, run_search_job, SearchConfig, SearchProgress,
};
use crate::domain_stats::{
    run_domain_stats_job, DomainStatsConfig, DomainStatsMode, DomainStatsProgress,
};
use crate::formats::{FilterRules, RecordKind};
use crate::joiner::{
    run_chunk_job, run_dedup_job, run_join_job, ChunkConfig, ChunkMode, JoinConfig, JoinProgress,
};
use crate::password_stats::{run_password_job, PasswordConfig, PasswordProgress};
use crate::splitter::{run_split_job, SplitConfig, SplitProgress};
use crate::viewer::ViewerTab;
use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::Ordering;

fn make_tmp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ulp_audit_{name}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// 1. Аудит «Разделение базы» на жёсткой синтетике:
/// пустые файлы, BOM, CRLF, NUL-байты, сверхкороткие, 127/129-символьные границы,
/// 2.5 МБ строка без переноса, пробелы вокруг разделителей (`strip_spaces`),
/// `ascii_only`, `exclude_telegram`, CIDR `34.0.0.0/8`, лимиты длины, дедупликация между файлами.
#[test]
fn audit_splitter_all_edge_cases() {
    let tmp = make_tmp_dir("splitter");
    let empty_f = tmp.join("empty.txt");
    let blanks_f = tmp.join("blanks.txt");
    let f1 = tmp.join("edge1.txt");
    let f2 = tmp.join("edge2.txt");
    let huge_f = tmp.join("huge_line.txt");

    fs::write(&empty_f, b"").unwrap();
    fs::write(&blanks_f, b"\r\n\n   \t\r\n").unwrap();

    let ok_127 = "a".repeat(127);
    let bad_129 = "b".repeat(129);
    let mut c1 = Vec::new();
    c1.extend_from_slice(b"\xEF\xBB\xBF");
    c1.extend_from_slice(b"example.com:user1:pass1\r\n");
    c1.extend_from_slice(b"https://example.com:user1:pass1\n"); // дубль после нормализации https://
    c1.extend_from_slice(b"https://shop.net/login:a\0bc@example.net:P@ss:123\r\n"); // NUL-байт + `:` в пароле
    c1.extend_from_slice(b"IN 37.187.101.146:22:root:SshPass!\n"); // префикс страны + ip:port
    c1.extend_from_slice(b"34.120.55.1:22:blocked:Pass123\n"); // должен отсекаться CIDR 34.0.0.0/8
    c1.extend_from_slice(b"https://t.me/channel:spam:Pass123\n"); // должен отсекаться exclude_telegram
    c1.extend_from_slice("https://site.org:иван:пароль123\n".as_bytes()); // не-ASCII
    c1.extend_from_slice(format!("https://len.com:{ok_127}:GoodPass1\n").as_bytes());
    c1.extend_from_slice(format!("https://len.com:{bad_129}:GoodPass2\n").as_bytes());
    c1.extend_from_slice(b"https://x.io:u:p"); // нет финального \n, короткие 1-симв. поля
    fs::write(&f1, &c1).unwrap();

    // Второй файл: кросс-файловый дубль + строка с пробелами вокруг `:`
    fs::write(
        &f2,
        "https://example.com:user1:pass1\nhttps://spaced.org : test@gmail.com : Pass777\n",
    )
    .unwrap();

    // Файл с одной 2.5 МБ строкой (больше 2 МБ чанка) + нормальная строка после неё
    let mut huge = Vec::with_capacity(2_600_000);
    huge.extend_from_slice(b"https://giant.com/");
    huge.resize(2_500_000, b'x');
    huge.extend_from_slice(b":user:pass\nhttps://aftergiant.com:okuser:okpass\n");
    fs::write(&huge_f, &huge).unwrap();

    let mut rules = FilterRules::default();
    rules.exclude_custom_ips = true;
    rules.excluded_ip_masks = vec!["34.0.0.0/8".into()];
    rules.exclude_telegram = true;
    rules.ascii_only = true;
    rules.strip_spaces = true;
    rules.min_pass_len = 2; // отсечёт `p` (1 символ)

    let out_base = tmp.join("out");
    let prog = SplitProgress::new();
    let cfg = SplitConfig {
        input_paths: vec![empty_f, blanks_f, f1, f2, huge_f],
        output_dir: Some(out_base.clone()),
        enabled_kinds: [true; RecordKind::COUNT],
        use_colon: true,
        use_pipe: true,
        custom_formats: vec![],
        remove_duplicates: true,
        sort_by_length: true,
        remove_space_logins: false,
        normalize_phones: true,
        filter_rules: rules,
        flush_every: 1000,
        threads: 4,
    };
    let noop = std::sync::Arc::new(|| {});
    run_split_job(&cfg, &prog, &noop).unwrap();

    let out_dir = prog.resolved_output_dir.lock().unwrap().clone().unwrap();
    let ulp = fs::read_to_string(out_dir.join("url_log_pass.txt")).unwrap();
    let ump = fs::read_to_string(out_dir.join("url_mail_pass.txt")).unwrap();
    let ip = fs::read_to_string(out_dir.join("ip_port_log_pass.txt")).unwrap();

    // Дедупликация example.com + https://example.com между файлами -> ровно 1 раз
    assert_eq!(ulp.matches("https://example.com:user1:pass1").count(), 1);
    // Строка после 2.5 МБ строки НЕ потерялась!
    assert!(ulp.contains("https://aftergiant.com:okuser:okpass"));
    // 127-символьный логин прошёл, 129-символьный отброшен
    assert!(ulp.contains(&ok_127));
    assert!(!ulp.contains(&bad_129));
    // Короткий пароль `p` (1 символ) отброшен min_pass_len=2
    assert!(!ulp.contains("https://x.io:u:p"));
    // Telegram и не-ASCII отброшены
    assert!(!ulp.contains("t.me"));
    assert!(!ulp.contains("иван"));
    // NUL-байт вычищен + пробелы вычищены `strip_spaces`
    assert!(ump.contains("https://shop.net/login:abc@example.net:P@ss:123"));
    assert!(ump.contains("https://spaced.org:test@gmail.com:Pass777"));
    // CIDR 34.0.0.0/8 отброшен, а 37.187.101.146:22 остался чистым без `IN `
    assert!(ip.contains("37.187.101.146:22:root:SshPass!"));
    assert!(!ip.contains("34.120.55.1"));

    // Пустой запуск (все файлы пустые) должен сам удалить пустую папку результата
    let empty_only = tmp.join("only_empty.txt");
    fs::write(&empty_only, b"").unwrap();
    let out_empty = tmp.join("out_empty");
    let prog2 = SplitProgress::new();
    let mut cfg2 = cfg.clone();
    cfg2.input_paths = vec![empty_only];
    cfg2.output_dir = Some(out_empty);
    run_split_job(&cfg2, &prog2, &noop).unwrap();
    assert!(prog2.resolved_output_dir.lock().unwrap().is_none());

    let _ = fs::remove_dir_all(&tmp);
}

/// 2. Аудит «Поиск по URL»: все операторы (`domain:`, `.org`, `port:`, `path:`, `/`, `@mail`, `log:`, `pass:`, `word:`),
/// пустой результат (удаление папки) и обратная загрузка через `load_search_result_dir`.
#[test]
fn audit_domain_searcher_all_operators_and_reload() {
    let tmp = make_tmp_dir("search");
    let f = tmp.join("base.txt");
    fs::write(
        &f,
        concat!(
            "\u{feff}https://www.roblox.com/login:u1@example.net:Pass123\r\n",
            "https://sub.portal.net/wp-admin/index.php:Admin_99:SuperPass\n",
            "14.97.241.91:22:sshroot:MySecretWord\n",
            "plain@example.net:123456789\n",
            "https://example.org/auth:someone:UniqueTokenXYZ\n",
        ),
    )
    .unwrap();

    let queries = parse_queries(concat!(
        "roblox.com\n",
        "domain:net\n",
        ".org\n",
        "port:22\n",
        "path:wp-admin\n",
        "@example.net\n",
        "log:admin_*\n",
        "pass:123456789\n",
        "word:UniqueTokenXYZ\n",
    ));
    let prog = SearchProgress::new(&queries);
    let cfg = SearchConfig {
        input_paths: vec![f],
        output_dir: Some(tmp.join("out")),
        use_colon: true,
        use_pipe: true,
        custom_formats: vec![],
        remove_duplicates: true,
        export_creds_pairs: true,
        sort_by_length: false,
        remove_space_logins: false,
        normalize_phones: false,
        filter_rules: FilterRules::default(),
        flush_every: 1000,
        threads: 4,
    };
    run_search_job(&cfg, &queries, &prog, &|| {}).unwrap();

    let out_dir = prog.resolved_output_dir.lock().unwrap().clone().unwrap();
    // Проверяем обратную загрузку папки результата в интерфейс!
    let reloaded = load_search_result_dir(&out_dir).unwrap();
    assert_eq!(reloaded.query_labels.len(), 9);
    for (lbl, cnt) in reloaded.query_labels.iter().zip(reloaded.query_counts.iter()) {
        assert!(
            cnt.load(Ordering::Relaxed) >= 1,
            "Expected >=1 hit for reloaded query {lbl}"
        );
    }

    let _ = fs::remove_dir_all(&tmp);
}

/// 3. Аудит «Поиск паролей» + «Счётчик доменов».
#[test]
fn audit_password_and_domain_stats() {
    let tmp = make_tmp_dir("stats");
    let f = tmp.join("base.txt");
    fs::write(
        &f,
        concat!(
            "https://www.roblox.com:u1@gmail.com:Qwerty123\n",
            "https://roblox.com:u2@gmail.com:qwerty123\n",
            "https://site.net:u3@example.net:QWERTY123\n",
            "https://site.net:u4@example.net:[fail\n", // мусорный пароль
            "https://site.net:u5@example.net:rare_pass\n",
        ),
    )
    .unwrap();

    // Поиск паролей (case_insensitive = true, min_count = 3 -> только `qwerty123` = 3)
    let pp = PasswordProgress::new();
    let pcfg = PasswordConfig {
        input_paths: vec![f.clone()],
        output_dir: Some(tmp.join("out_p")),
        min_count: 3,
        case_insensitive: true,
        use_colon: true,
        use_pipe: true,
        custom_formats: vec![],
        filter_rules: FilterRules::default(),
        threads: 2,
    };
    run_password_job(&pcfg, &pp, &|| {}).unwrap();
    assert_eq!(pp.popular_count.load(Ordering::Relaxed), 1);
    let pfile = pp.result_file.lock().unwrap().clone().unwrap();
    let ptxt = fs::read_to_string(pfile).unwrap();
    assert!(ptxt.contains("qwerty123 - 3"));
    assert!(!ptxt.contains("[fail"));

    // Счётчик доменов (Web + Mail)
    let dp = DomainStatsProgress::new();
    let dcfg = DomainStatsConfig {
        input_paths: vec![f.clone()],
        output_dir: Some(tmp.join("out_d")),
        mode: DomainStatsMode::WebDomains,
        use_colon: true,
        use_pipe: true,
        custom_formats: vec![],
        filter_rules: FilterRules::default(),
        threads: 2,
    };
    run_domain_stats_job(&dcfg, &dp, &|| {}).unwrap();
    assert_eq!(dp.unique_domains.load(Ordering::Relaxed), 2); // roblox.com (2), site.net (2; [fail отброшен)

    let mp = DomainStatsProgress::new();
    let mut mcfg = dcfg;
    mcfg.mode = DomainStatsMode::MailDomains;
    run_domain_stats_job(&mcfg, &mp, &|| {}).unwrap();
    assert_eq!(mp.unique_domains.load(Ordering::Relaxed), 2); // @gmail.com (2), @example.net (2)

    let _ = fs::remove_dir_all(&tmp);
}

/// 4. Аудит AntiPublic: база без финального `\n` + `append_to_base` + повторный прогон (0 приват!).
#[test]
fn audit_antipublic_no_trailing_newline_and_idempotency() {
    let tmp = make_tmp_dir("ap");
    let base = tmp.join("ap_base.txt");
    let fresh = tmp.join("fresh.txt");

    // Главная база БЕЗ завершающего \n!
    fs::write(&base, "old1@a.com:1\nold2@a.com:2").unwrap();
    fs::write(&fresh, "old2@a.com:2\nnew1@a.com:3\nnew2@a.com:4\n").unwrap();

    let p1 = AntiPublicProgress::new();
    let cfg = AntiPublicConfig {
        check_paths: vec![fresh.clone()],
        base_paths: vec![base.clone()],
        output_dir: Some(tmp.join("out")),
        dedup_private: true,
        save_public: false,
        append_to_base: true,
        strip_spaces: false,
        sort_by_length: false,
        remove_space_logins: false,
        normalize_phones: false,
        exclude_http: false,
        exclude_android: false,
        excluded_line_patterns: Vec::new(),
    };
    run_antipublic_job(&cfg, &p1, &|| {}).unwrap();
    assert_eq!(p1.private_lines.load(Ordering::Relaxed), 2);
    assert_eq!(
        fs::read_to_string(&base).unwrap(),
        "old1@a.com:1\nold2@a.com:2\nnew1@a.com:3\nnew2@a.com:4\n"
    );

    // Повторный прогон той же свежей базы -> должно быть 0 привата и пустая папка удалена!
    let p2 = AntiPublicProgress::new();
    run_antipublic_job(&cfg, &p2, &|| {}).unwrap();
    assert_eq!(p2.private_lines.load(Ordering::Relaxed), 0);
    assert_eq!(p2.public_lines.load(Ordering::Relaxed), 3);
    assert!(p2.resolved_output_dir.lock().unwrap().is_none());

    let _ = fs::remove_dir_all(&tmp);
}

/// 5. Аудит Склейщика (с Shuffle), Удаления дублей (одинаковые имена из разных папок + 100%-дубль файл при in-place)
/// и Разделителя файлов (BySizeMb + ByLines с остатком).
#[test]
fn audit_joiner_dedup_chunker_edge_cases() {
    let tmp = make_tmp_dir("jdc");
    let d1 = tmp.join("d1");
    let d2 = tmp.join("d2");
    fs::create_dir_all(&d1).unwrap();
    fs::create_dir_all(&d2).unwrap();

    let a1 = d1.join("same.txt");
    let a2 = d2.join("same.txt");
    fs::write(&a1, "\u{feff}l1\r\nl2\nl3\n").unwrap();
    fs::write(&a2, "l2\nl4\nl5\n").unwrap();

    // 5a. Joiner + Shuffle: точное сохранение множества всех 5 уникальных строк
    let jp = JoinProgress::new();
    let jcfg = JoinConfig {
        input_paths: vec![a1.clone(), a2.clone()],
        output_dir: Some(tmp.join("out_j")),
        remove_duplicates: true,
        shuffle: true,
        strip_spaces: false,
        sort_by_length: false,
        remove_space_logins: false,
        normalize_phones: false,
        exclude_http: false,
        exclude_android: false,
        excluded_line_patterns: Vec::new(),
        overwrite_in_place: false,
    };
    run_join_job(&jcfg, &jp, &|| {}).unwrap();
    let jfile = jp.result_file.lock().unwrap().clone().unwrap();
    let jlines: HashSet<String> = fs::read_to_string(jfile)
        .unwrap()
        .lines()
        .map(String::from)
        .collect();
    assert_eq!(jlines.len(), 5);
    for k in ["l1", "l2", "l3", "l4", "l5"] {
        assert!(jlines.contains(k));
    }

    // 5b. Dedup с одинаковыми именами файлов (`d1/same.txt` + `d2/same.txt` -> `same.txt` + `same_2.txt`)
    let dp = JoinProgress::new();
    let dcfg = JoinConfig {
        input_paths: vec![a1.clone(), a2.clone()],
        output_dir: Some(tmp.join("out_d")),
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
    run_dedup_job(&dcfg, &dp, &|| {}).unwrap();
    let ddir = dp.resolved_output_dir.lock().unwrap().clone().unwrap();
    assert!(ddir.join("same.txt").exists());
    assert!(ddir.join("same_2.txt").exists());

    // 5c. Dedup overwrite_in_place, когда 2-й файл состоит на 100% из дублей 1-го файла!
    let ip1 = tmp.join("ip1.txt");
    let ip2 = tmp.join("ip2.txt");
    fs::write(&ip1, "x:1\ny:2\n").unwrap();
    fs::write(&ip2, "x:1\ny:2\n").unwrap();
    let dp2 = JoinProgress::new();
    let dcfg2 = JoinConfig {
        input_paths: vec![ip1.clone(), ip2.clone()],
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
    run_dedup_job(&dcfg2, &dp2, &|| {}).unwrap();
    assert_eq!(fs::read_to_string(&ip1).unwrap(), "x:1\ny:2\n");
    assert_eq!(fs::read_to_string(&ip2).unwrap(), ""); // стал пустым без ошибок и без .ulp_tmp!
    assert!(!tmp.join("ip2.txt.ulp_tmp").exists());

    // 5d. Chunker BySizeMb (1 МБ на 2.3 МБ данных -> 3 файла, последний — остаток ~0.3 МБ)
    let big = tmp.join("big_2_3mb.txt");
    let mut big_data = Vec::with_capacity(2_400_000);
    for i in 0..24_000u32 {
        big_data.extend_from_slice(format!("https://site{i:06}.com/login:user{i:06}:PassWord{i:06}1234567890123456789012345678901234567890\n").as_bytes());
    }
    fs::write(&big, &big_data).unwrap();
    let cp = JoinProgress::new();
    let ccfg = ChunkConfig {
        input_paths: vec![big],
        output_dir: Some(tmp.join("out_c")),
        mode: ChunkMode::BySizeMb,
        limit: 1,
        remove_duplicates: true,
        strip_spaces: false,
        sort_by_length: false,
        remove_space_logins: false,
        normalize_phones: false,
        exclude_http: false,
        exclude_android: false,
        excluded_line_patterns: Vec::new(),
    };
    run_chunk_job(&ccfg, &cp, &|| {}).unwrap();
    assert_eq!(cp.written_lines.load(Ordering::Relaxed), 24_000);
    assert!(cp.files_done.load(Ordering::Relaxed) >= 2);

    let _ = fs::remove_dir_all(&tmp);
}

/// 6. Аудит встроенного Блокнота (`viewer.rs`):
/// пустой файл, 1-байтовый файл, файл 300 КБ с длинной строкой в самом конце (`sample_max_line_chars`),
/// и строка длиннее 64 КБ без переноса.
#[test]
fn audit_viewer_edge_cases() {
    let tmp = make_tmp_dir("viewer");

    let empty = tmp.join("empty.txt");
    fs::write(&empty, b"").unwrap();
    let _t_empty = ViewerTab::open(empty);

    let one_byte = tmp.join("one.txt");
    fs::write(&one_byte, b"x").unwrap();
    let _t_one = ViewerTab::open(one_byte);

    // Файл 300 КБ: короткие строки в начале, а строка длиной 500 символов — в самом конце!
    let med = tmp.join("medium_300kb.txt");
    let mut med_data = Vec::with_capacity(320_000);
    for i in 0..10_000 {
        med_data.extend_from_slice(format!("short_{i:05}:pass\n").as_bytes());
    }
    let long_tail = format!("https://tail.com/{}:u:p\n", "z".repeat(480));
    med_data.extend_from_slice(long_tail.as_bytes());
    fs::write(&med, &med_data).unwrap();
    let sampled = ViewerTab::sample_max_line_chars(&med, med_data.len() as u64);
    assert!(
        sampled >= 480,
        "Viewer sample_max_line_chars missed long line at end of 300KB file: got {sampled}"
    );

    // Строка > 64 КБ без \n + файл только из пустых строк
    let giant_line = tmp.join("giant_line.txt");
    fs::write(&giant_line, "A".repeat(500_000)).unwrap();
    let _t_giant = ViewerTab::open(giant_line);

    let blank_only = tmp.join("blanks.txt");
    fs::write(&blank_only, "\n\n\r\n\n").unwrap();
    let _t_blank = ViewerTab::open(blank_only);

    let _ = fs::remove_dir_all(&tmp);
}

/// 7. Аудит битых кодировок (non-UTF-8 / Windows-1251) в `sort_by_length`,
/// экстремально длинной строки (> 1 МБ) в Разделителе `BySizeMb` и внешней сортировки Splitter.
#[test]
fn audit_non_utf8_sort_and_oversized_chunk() {
    let tmp = make_tmp_dir("non_utf8_and_oversize");

    // 7A. Склейщик + sort_by_length: битая non-UTF-8 строка (\xC0\xC1\xC2 -> U+FFFD) отсекается, валидные сортируются
    let raw_cp1251 = tmp.join("cp1251.txt");
    let mut bytes = Vec::new();
    bytes.extend_from_slice(b"http://dev-manager.asport.tv:8000:|\xFF\xFE?IJE\xC0\xC1:pass\n");
    bytes.extend_from_slice(b"IN 37.187.101.146:21:user:pass123\n");
    bytes.extend_from_slice(b"a:1\n");
    bytes.extend_from_slice(b"mid:user:pass\n");
    fs::write(&raw_cp1251, &bytes).unwrap();

    let jprog = JoinProgress::new();
    let jcfg = JoinConfig {
        input_paths: vec![raw_cp1251.clone()],
        remove_duplicates: true,
        sort_by_length: true,
        remove_space_logins: false,
        normalize_phones: false,
        exclude_http: false,
        exclude_android: false,
        excluded_line_patterns: Vec::new(),
        shuffle: false,
        strip_spaces: false,
        overwrite_in_place: false,
        output_dir: Some(tmp.join("join_cp1251")),
    };
    run_join_job(&jcfg, &jprog, &|| {}).unwrap();
    let jfile = jprog.result_file.lock().unwrap().clone().unwrap();
    let out_bytes = fs::read(&jfile).unwrap();
    let out_lines: Vec<&[u8]> = out_bytes.split(|&b| b == b'\n').filter(|l| !l.is_empty()).collect();
    assert_eq!(out_lines.len(), 3);
    assert_eq!(out_lines[0], b"a:1");
    assert_eq!(out_lines[1], b"mid:user:pass");
    assert_eq!(out_lines[2], b"37.187.101.146:21:user:pass123");

    // 7B. Splitter с sort_by_length=true и маленьким flush_every=3 на смешанных длинах + non-UTF-8
    let sp_in = tmp.join("sp_mixed.txt");
    let mut sp_bytes = Vec::new();
    sp_bytes.extend_from_slice(format!("https://long.example.com/{}:user:pass\n", "x".repeat(400)).as_bytes());
    sp_bytes.extend_from_slice(b"https://a.co:u:p\n");
    sp_bytes.extend_from_slice(b"https://mid.net:user_\xD0:pass12\n");
    sp_bytes.extend_from_slice(b"https://b.io:ab:cd\n");
    fs::write(&sp_in, &sp_bytes).unwrap();

    let noop = std::sync::Arc::new(|| {});
    let s_prog = SplitProgress::new();
    let s_cfg = SplitConfig {
        input_paths: vec![sp_in],
        threads: 2,
        flush_every: 3,
        remove_duplicates: true,
        sort_by_length: true,
        remove_space_logins: false,
        normalize_phones: false,
        use_colon: true,
        use_pipe: true,
        custom_formats: vec![],
        enabled_kinds: [true; RecordKind::COUNT],
        filter_rules: FilterRules::default(),
        output_dir: Some(tmp.join("split_sorted")),
    };
    run_split_job(&s_cfg, &s_prog, &noop).unwrap();
    let s_dir = s_prog.resolved_output_dir.lock().unwrap().clone().unwrap();
    let ulp = fs::read_to_string(s_dir.join("url_log_pass.txt")).unwrap();
    let ulp_lines: Vec<&str> = ulp.lines().collect();
    // Битая non-UTF-8 строка (\xD0 -> U+FFFD) корректно отброшена фильтром битой кодировки,
    // а 3 валидные строки отсортированы строго по длине от короткой к длинной.
    assert_eq!(ulp_lines.len(), 3);
    assert!(ulp_lines[0].len() <= ulp_lines[1].len());
    assert!(ulp_lines[1].len() <= ulp_lines[2].len());

    // 7C. Разделитель файлов BySizeMb=1, когда одна строка весит 1.2 МБ (не должна зависнуть)
    let big_line_file = tmp.join("big_line.txt");
    let mut bl = Vec::with_capacity(1_300_000);
    bl.extend_from_slice(b"short_before:1\n");
    bl.extend(std::iter::repeat(b'Z').take(1_200_000));
    bl.push(b'\n');
    bl.extend_from_slice(b"short_after:2\n");
    fs::write(&big_line_file, &bl).unwrap();

    let cprog = JoinProgress::new();
    let ccfg = ChunkConfig {
        input_paths: vec![big_line_file],
        mode: ChunkMode::BySizeMb,
        limit: 1,
        remove_duplicates: true,
        sort_by_length: false,
        remove_space_logins: false,
        normalize_phones: false,
        exclude_http: false,
        exclude_android: false,
        excluded_line_patterns: Vec::new(),
        strip_spaces: false,
        output_dir: Some(tmp.join("chunk_oversize")),
    };
    run_chunk_job(&ccfg, &cprog, &|| {}).unwrap();
    assert_eq!(cprog.written_lines.load(Ordering::Relaxed), 3);
    assert_eq!(cprog.files_done.load(Ordering::Relaxed), 3);
    assert_eq!(cprog.parts_cache.lock().unwrap().len(), 3);

    let _ = fs::remove_dir_all(&tmp);
}

/// 8. Регрессионный тест на все фиксы QA-01..QA-05 и QA-D01..QA-D11.
#[test]
fn audit_qa_fixes_regression() {
    let tmp = make_tmp_dir("qa_fixes_reg");

    // QA-D01: AntiPublic append_to_base при выборе папки в качестве главной базы
    let base_dir = tmp.join("ap_folder");
    fs::create_dir_all(&base_dir).unwrap();
    let main_txt = base_dir.join("main.txt");
    fs::write(&main_txt, "a:1\nb:2").unwrap();
    let chk_txt = tmp.join("chk.txt");
    fs::write(&chk_txt, "a:1\nc:3\n").unwrap();

    let ap = AntiPublicProgress::new();
    let acfg = AntiPublicConfig {
        base_paths: vec![base_dir],
        check_paths: vec![chk_txt],
        dedup_private: true,
        save_public: false,
        append_to_base: true,
        strip_spaces: false,
        sort_by_length: false,
        remove_space_logins: false,
        normalize_phones: false,
        exclude_http: false,
        exclude_android: false,
        excluded_line_patterns: Vec::new(),
        output_dir: Some(tmp.join("ap_out")),
    };
    run_antipublic_job(&acfg, &ap, &|| {}).unwrap();
    ap.finished_ms.store(5, Ordering::Relaxed);
    ap.done.store(true, Ordering::Release);
    assert_eq!(fs::read_to_string(&main_txt).unwrap(), "a:1\nb:2\nc:3\n");
    // QA-05: короткая задача (<50ms) после done показывает реальную скорость > 0
    assert!(ap.lines_per_sec() > 0);

    // QA-D02 & QA-D11: уникальность group_name при коллизии + Unicode-ci word: + ci pass:
    let q = parse_queries("word:a/b\nword:a_b\npass:x*y\npass:x:y\nword:Пароль\npass:Admin");
    let gnames: HashSet<String> = q.entries.iter().map(|e| e.group_name.clone()).collect();
    assert_eq!(gnames.len(), q.entries.len(), "group_name collision detected");

    let s_in = tmp.join("search_ci.txt");
    fs::write(
        &s_in,
        "https://site.org:user1:admin\nhttps://site.org:user2:мой_пароль_123\n",
    )
    .unwrap();
    let sp = SearchProgress::new(&q);
    let scfg = SearchConfig {
        input_paths: vec![s_in],
        threads: 2,
        flush_every: 1000,
        remove_duplicates: true,
        sort_by_length: false,
        export_creds_pairs: false,
        remove_space_logins: false,
        normalize_phones: false,
        use_colon: true,
        use_pipe: true,
        custom_formats: vec![],
        filter_rules: FilterRules::default(),
        output_dir: Some(tmp.join("search_ci_out")),
    };
    run_search_job(&scfg, &q, &sp, &|| {}).unwrap();
    assert_eq!(sp.query_counts[4].load(Ordering::Relaxed), 1); // word:Пароль -> пароль
    assert_eq!(sp.query_counts[5].load(Ordering::Relaxed), 1); // pass:Admin -> admin

    // QA-D08: ftp:// + IDN домены валидны, small-caps реклама -> Junk
    use crate::formats::{parse_line_outcome, ParseOutcome};
    assert!(matches!(
        parse_line_outcome("ftp://ftp3.dhl.com:21:ftpmache:PLokJNbh", true, true, &[]),
        ParseOutcome::Valid(_)
    ));
    assert!(matches!(
        parse_line_outcome(
            "https://www.lambo77.移动/account/login:APLES77:LLonat5@4",
            true,
            true,
            &[]
        ),
        ParseOutcome::Valid(_)
    ));
    assert!(matches!(
        parse_line_outcome("Bᴇsᴛ U L P - russia34.eth", true, true, &[]),
        ParseOutcome::Junk
    ));
    assert!(matches!(
        parse_line_outcome("Cloud web site: russia34.eth.limo", true, true, &[]),
        ParseOutcome::Junk
    ));

    // Реальные баннеры, box-drawing и замаскированная реклама из DUMP ULP Base34
    let ad_samples = [
        "============================================",
        "            DUMP ULP // BASE 34",
        "             Admin - @logslead",
        "              Cloud links: ",
        "          https://russia34.eth",
        "               INFO",
        "Use Brave browser to open site. ",
        "Site is located on Web3; it cannot be accessed ",
        "via standard browsers. ",
        "https://║╔╗║──────────║╔═╗║║─║║/completesignup:vHqDy6Jo24V9OhY",
        "https://║╚╝╚╦══╦══╦══╗╚╝╔╝║╚═╝║/:Meelimachado8@gmail.com:I2dbq",
        "https://╔══╗──────────╔═══╦╗─╔╗/signup:Addy.tii:AiqTCVUXI5ecpV",
        "https://╚═══╩╝╚╩══╩══╝╚═══╝──╚╝/:sachinkonda84@gmail.com:iGHci",
        "https://ventasplanetario.dguiaf-gcba.gov.ar/:Ch4nn3l_https://russia34link.eth(Use-brouser-Brave-):UrvK3rEnjT",
        "https://ws.connect.accesspi.piwebservices.com/:Pr1v47e_Ch4nn3l_---t.-me----/+UzlnWQ101KBjYjlh----:0KEyd5pCJk",
        "https://idcs-38baad52a8f44b908926d6069ef9a116.identity.oraclecloud.com/:Tg_L1nk_---@be_st_data---:oYJrkE67LW",
        "https://www.hfhfb.homes/:424478:abcdBot@UsmanFreshDatahttps://t.me/UsmanFreshDataSubscribeArizonaLogsCloud56",
        "https://watanchat.com/afghan/:Rashid:Bot@CrimsonLogsFreehttps://t.me/CrimsonLogsFreeSubscribeCrimsonLogsFree",
        "https://www.sinotrack.com/:smartprobe:Bot@QueenCloudLogshttps://t.me/QueenCloudLogsSubscribeQueenCloudLogs56",
        "http://android://com.crunchyroll.crunchyroid:Full_D4ta_https://russia34.eth(-Use-brouser-Brave--):OAqgSXzBOo",
        "/:vkaylane111@gmail.com:@mirela123:.php:hack741901:da112281",
        "hun74:irfanBot@UsmanFreshData:/reset-password:jozef.ulrich123@gmail.com:Pokus123@",
        "RWhttps://winner.rw/:0p3n_L1nk_@clou_d123:Dy0BjPMzJV",
        "PHhttps://tg777.cc/:Tg@rmsopsss:wqYnpuJJCZ",
        "KEhttps://x.com/:L1nk_@masonebrute:GtyXiVxXPv",
        "LBhttps://x.com/:Tg@link_tg_data:eydwnurSbf",
        "BDhttps://mega.nz/:___[[[[BEST[[[t.[me/+OxnfOyF3P11iZWZh]]]]]]]:wFEhz1bVG1",
        "INhttps://bank.sbi/:Tg--@rus_ssi_a_3_4--:DOuOsh11jD",
        "ARhttps://itch.io:http://joelasar.itch.io/:meRRE12v#de",
    ];
    for s in ad_samples {
        let stripped = crate::formats::strip_country_prefix_bytes(s.as_bytes());
        assert!(
            crate::formats::is_raw_ad_or_garbage(stripped),
            "Ad/garbage slipped through raw filter: {s}"
        );
        assert!(
            matches!(parse_line_outcome(s, true, true, &[]), ParseOutcome::Junk),
            "Ad/garbage slipped through parser: {s}"
        );
    }

    // Слитный 2-буквенный код страны перед https:// должен срезаться, а сама строка — сохраняться!
    assert_eq!(
        crate::formats::strip_country_prefix_bytes(b"MAhttps://ftploy.com/:dawson:Gioca1n%Cl0ud"),
        b"https://ftploy.com/:dawson:Gioca1n%Cl0ud"
    );
    assert!(matches!(
        parse_line_outcome("MAhttps://ftploy.com/:dawson:Gioca1n%Cl0ud", true, true, &[]),
        ParseOutcome::Valid(_)
    ));

    // Валидные реальные строки из того же файла НЕ должны отбрасываться!
    let valid_samples = [
        "https://login.nvgs.nvidia.com/pt-PT/profile-management/reset-password:nunoalves2501@gmail.com:Nunoalves129++",
        "https://toggid.togg.cloud/auth/realms/toggid/login-actions/required-action:bilal.yilmaz@hotmail.de:By332300.",
        "https://www.hirist.tech/j/uiux-designer-illustratorphotoshop-1396158.html:samrat.eeciem@gmail.com:Samrat007@",
        "https://discord.com/channels/792989914253361183/792989914253361185:nishaangunatilake@gmail.com:NewtScamander",
        "https://www.paypal.com/webscr&cmd=_express-checkout&token=EC-2TF98094VA384094R:Rickusa501@gmail.com:R13579za",
        "https://www.icloud.com/applications/find/current/vi-vi/index.html:bao.hoang27092004@hcmut.edu.vn:Baozxc2kar4",
    ];
    for s in valid_samples {
        assert!(
            !crate::formats::is_raw_ad_or_garbage(s.as_bytes()),
            "Valid line wrongly dropped by raw filter: {s}"
        );
        assert!(
            matches!(parse_line_outcome(s, true, true, &[]), ParseOutcome::Valid(_)),
            "Valid line wrongly rejected by parser: {s}"
        );
    }

    let _ = fs::remove_dir_all(&tmp);
}
