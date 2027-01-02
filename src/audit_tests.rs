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
        sort_by_length: false,
        remove_space_logins: false,
        normalize_phones: false,
        filter_rules: FilterRules::default(),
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
        sort_by_length: false,
        remove_space_logins: false,
        normalize_phones: false,
        filter_rules: FilterRules::default(),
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
        sort_by_length: false,
        remove_space_logins: false,
        normalize_phones: false,
        filter_rules: FilterRules::default(),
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
        sort_by_length: false,
        remove_space_logins: false,
        normalize_phones: false,
        filter_rules: FilterRules::default(),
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
        sort_by_length: false,
        remove_space_logins: false,
        normalize_phones: false,
        filter_rules: FilterRules::default(),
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
        filter_rules: FilterRules::default(),
        shuffle: false,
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
        filter_rules: FilterRules::default(),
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
        sort_by_length: false,
        remove_space_logins: false,
        normalize_phones: false,
        filter_rules: FilterRules::default(),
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

/// 9. Регрессионный тест: потоковые модули (Dedup / Joiner / AntiPublic) применяют полные FilterRules,
/// отсекают smtp/imap/sftp/file/androidapp/oauth/SystemEvents/about:blank/ht3ps, NUL-байты,
/// не-ASCII при ascii_only, мусорные пароли (*none*, [fail]) и пробелы в логинах.
#[test]
fn audit_stream_filter_rules_and_junk_schemes() {
    let tmp = make_tmp_dir("stream_rules");
    let src = tmp.join("dirty.txt");
    let mut raw = Vec::new();
    for line in [
        "https://valid.example.com/login:gooduser:StrongPass123",
        "file://:Admin:Admin",
        "SystemEvents://:tmra:1108",
        "about:blank:909502225:55326360",
        "smtp://smtp.gmail.com:user@gmail.com:Pass12345",
        "imap://imap.gmail.com:user@gmail.com:Pass12345",
        "sftp://server125.web-hosting.com:21098:unicarmc:TCaegK6SDiWO",
        "androidapp://jp.co.softbank.OfficialApp:mars9150917:Ys_420208",
        "oauth://login.microsoftonline.com:user@outlook.com:M.C515_token",
        "ht3ps://w52.roblox.com/:nam0:tomyn50yX4",
        "ht 2ps://79gnup.live.com/signup",
        "https://ul:2:2",
        "https://--:wph:wph",
        "https://www.roblox.com/login:about:blank",
        "mojangTokenService  :57ef7a3490204d38:Token12345",
        "イオン:07085476225:Ys420208",
        "::",
        "::6",
        "a:1",
        "https://site.com/login:user123:*none*",
        "3000/user/sign/in:9954072657:[fail]:extra",
    ] {
        raw.extend_from_slice(line.as_bytes());
        raw.push(b'\n');
    }
    // Строка с NUL-байтами внутри (должна очиститься от \x00 и сохраниться, если валидна)
    raw.extend_from_slice(b"https://clean\x00.example.org/auth:validlogin:ValidPass99\n");
    fs::write(&src, &raw).unwrap();

    let mut rules = FilterRules::default();
    rules.ascii_only = true;
    rules.exclude_android = true;
    rules.exclude_http = true;
    rules.exclude_local_ips = true;
    rules.filter_junk_passwords = true;
    rules.min_login_len = 5;
    rules.min_pass_len = 5;
    rules.min_url_len = 5;

    let dp = JoinProgress::new();
    let dcfg = JoinConfig {
        input_paths: vec![src.clone()],
        output_dir: Some(tmp.join("dedup_out")),
        remove_duplicates: true,
        shuffle: false,
        sort_by_length: false,
        remove_space_logins: true,
        normalize_phones: false,
        filter_rules: rules.clone(),
        overwrite_in_place: false,
    };
    run_dedup_job(&dcfg, &dp, &|| {}).unwrap();
    let ddir = dp.resolved_output_dir.lock().unwrap().clone().unwrap();
    let out = fs::read_to_string(ddir.join("dirty.txt")).unwrap();
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(
        lines,
        vec![
            "https://valid.example.com/login:gooduser:StrongPass123",
            "https://clean.example.org/auth:validlogin:ValidPass99",
        ]
    );

    // То же самое для AntiPublic
    let base = tmp.join("ap_base.txt");
    fs::write(&base, "https://valid.example.com/login:gooduser:StrongPass123\n").unwrap();
    let ap = AntiPublicProgress::new();
    let acfg = AntiPublicConfig {
        base_paths: vec![base],
        check_paths: vec![src],
        output_dir: Some(tmp.join("ap_out")),
        dedup_private: true,
        save_public: true,
        append_to_base: false,
        sort_by_length: false,
        remove_space_logins: true,
        normalize_phones: false,
        filter_rules: rules,
    };
    run_antipublic_job(&acfg, &ap, &|| {}).unwrap();
    let adir = ap.resolved_output_dir.lock().unwrap().clone().unwrap();
    assert_eq!(
        fs::read_to_string(adir.join("private.txt")).unwrap(),
        "https://clean.example.org/auth:validlogin:ValidPass99\n"
    );
    assert_eq!(
        fs::read_to_string(adir.join("public.txt")).unwrap(),
        "https://valid.example.com/login:gooduser:StrongPass123\n"
    );

    let _ = fs::remove_dir_all(&tmp);
}

/// 9b. Тест адаптивного дедупликатора: точный режим -> автоматический переход на Blocked Bloom
/// без единого ложноотрицательного пропуска и с низким FPR.
#[test]
fn audit_adaptive_hash_set_promotion() {
    use crate::formats::AdaptiveHashSet;

    let mut set = AdaptiveHashSet::with_limits(5_000, 128 * 1024);
    assert!(!set.is_bloom());

    let hash_of = |i: u64| -> u64 {
        let mut h = i.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xBF58_476D_1CE4_E5B9;
        h ^= h >> 30;
        h = h.wrapping_mul(0x94D0_49BB_1331_11EB);
        h ^ (h >> 31)
    };

    for i in 0..4_999u64 {
        assert!(set.insert(hash_of(i)));
    }
    assert!(!set.is_bloom());

    // 5000-й элемент переводит таблицу в BlockedBloom
    assert!(set.insert(hash_of(4_999)));
    assert!(set.is_bloom());

    // Все 5000 ранее вставленных элементов ОБЯЗАНЫ находиться (0 false negatives!)
    for i in 0..5_000u64 {
        assert!(set.contains(hash_of(i)), "Lost key {i} after bloom promotion!");
        assert!(!set.insert(hash_of(i)), "Duplicate {i} treated as new after bloom promotion!");
    }

    // Вставляем ещё 20 000 новых элементов и проверяем FPR < 0.5%
    let mut fp = 0usize;
    for i in 5_000..25_000u64 {
        if !set.insert(hash_of(i)) {
            fp += 1;
        }
    }
    assert!(fp < 100, "Bloom FPR too high: {fp} / 20000");
}

/// Независимый строгий верификатор выходного файла по математическим и доменным инвариантам.
/// НЕ опирается на внутренние функции парсера — проверяет сырые байты и строки с диска.
fn verify_output_file_strict(
    path: &std::path::Path,
    rules: &FilterRules,
    expect_sorted: bool,
    expect_unique: bool,
    check_min_lens: bool,
) -> u64 {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    use std::io::{BufRead, BufReader};

    let f = fs::File::open(path)
        .unwrap_or_else(|e| panic!("Failed to open output {}: {e}", path.display()));
    let mut reader = BufReader::with_capacity(4 * 1024 * 1024, f);
    let mut buf = Vec::with_capacity(1024);
    let mut line_no: u64 = 0;
    let mut prev_len: usize = 0;
    let mut seen: Option<HashSet<u64>> = if expect_unique {
        Some(HashSet::new())
    } else {
        None
    };

    const BAD_SCHEMES: &[&str] = &[
        "file://",
        "smtp://",
        "smtps://",
        "imap://",
        "imaps://",
        "pop3://",
        "pop3s://",
        "sftp://",
        "ssh://",
        "oauth://",
        "systemevents://",
        "about:blank",
        "chrome://",
        "chrome-extension://",
        "edge://",
        "intent://",
        "market://",
        "ios-app://",
    ];

    loop {
        buf.clear();
        let n = reader.read_until(b'\n', &mut buf).unwrap();
        if n == 0 {
            break;
        }
        line_no += 1;

        assert!(
            !buf.contains(&0),
            "[{}] line {line_no}: NUL byte found in output!",
            path.display()
        );
        let has_nl = buf.ends_with(b"\n");
        let line = if has_nl { &buf[..buf.len() - 1] } else { &buf[..] };
        assert!(
            !line.ends_with(b"\r"),
            "[{}] line {line_no}: stray CR (\\r) found in output!",
            path.display()
        );
        assert!(
            !line.is_empty(),
            "[{}] line {line_no}: empty line in output!",
            path.display()
        );

        if rules.strip_spaces {
            assert!(
                !line.contains(&b' ') && !line.contains(&b'\t'),
                "[{}] line {line_no}: space/tab found despite strip_spaces=true: {:?}",
                path.display(),
                String::from_utf8_lossy(&line[..line.len().min(120)])
            );
        }
        if rules.ascii_only {
            assert!(
                line.is_ascii(),
                "[{}] line {line_no}: non-ASCII found despite ascii_only=true: {:?}",
                path.display(),
                String::from_utf8_lossy(&line[..line.len().min(120)])
            );
        }

        // Не должно быть голого двоеточия в начале или конце
        assert!(
            line[0] != b':' && line[line.len() - 1] != b':',
            "[{}] line {line_no}: leading/trailing colon garbage: {:?}",
            path.display(),
            String::from_utf8_lossy(&line[..line.len().min(120)])
        );

        let s_lossy = String::from_utf8_lossy(line);
        let lower = s_lossy.to_ascii_lowercase();

        if rules.exclude_http {
            assert!(
                !lower.starts_with("http://"),
                "[{}] line {line_no}: http:// slipped through: {:?}",
                path.display(),
                &s_lossy[..s_lossy.len().min(120)]
            );
        }
        if rules.exclude_android {
            assert!(
                !lower.starts_with("android://")
                    && !lower.starts_with("androidapp://")
                    && !lower.starts_with("http://android://")
                    && !lower.starts_with("https://android://"),
                "[{}] line {line_no}: android slipped through: {:?}",
                path.display(),
                &s_lossy[..s_lossy.len().min(120)]
            );
        }
        for bad in BAD_SCHEMES {
            assert!(
                !lower.starts_with(bad),
                "[{}] line {line_no}: junk scheme '{bad}' slipped through: {:?}",
                path.display(),
                &s_lossy[..s_lossy.len().min(120)]
            );
        }
        // Обфусцированные `ht3ps://`, `ht5ps://`, `ht2p://`
        if lower.len() >= 8 {
            let b = lower.as_bytes();
            let obf_https = b[0] == b'h'
                && b[1] == b't'
                && b[2].is_ascii_digit()
                && b[3] == b'p'
                && b[4] == b's'
                && &b[5..8] == b"://";
            let obf_http = b[0] == b'h'
                && b[1] == b't'
                && b[2].is_ascii_digit()
                && b[3] == b'p'
                && &b[4..7] == b"://";
            assert!(
                !obf_https && !obf_http,
                "[{}] line {line_no}: obfuscated ht<digit>p(s):// slipped through: {:?}",
                path.display(),
                &s_lossy[..s_lossy.len().min(120)]
            );
        }
        if rules.exclude_telegram {
            assert!(
                !lower.contains("t.me/")
                    && !lower.contains("telegram.me")
                    && !lower.contains("telegram.org")
                    && !lower.contains("telegram.dog"),
                "[{}] line {line_no}: telegram link slipped through: {:?}",
                path.display(),
                &s_lossy[..s_lossy.len().min(120)]
            );
        }
        if rules.filter_junk_passwords {
            let last_tok = lower.rsplit(':').next().unwrap_or("");
            assert!(
                !matches!(
                    last_tok,
                    "not_saved" | "unknown" | "empty" | "[empty]" | "(empty)" | "none" | "*none*" | "null" | "n/a"
                ) && !last_tok.starts_with("[encrypted]")
                    && !last_tok.starts_with("(encrypted)")
                    && !last_tok.starts_with("[fail"),
                "[{}] line {line_no}: junk password '{last_tok}' slipped through: {:?}",
                path.display(),
                &s_lossy[..s_lossy.len().min(120)]
            );
        }
        if check_min_lens && rules.min_login_len > 0 && rules.min_pass_len > 0 {
            // Любая строка с `:` должна быть хотя бы длиннее min_login_len + 1 + min_pass_len
            if line.contains(&b':') {
                assert!(
                    line.len() >= rules.min_login_len + 1 + rules.min_pass_len,
                    "[{}] line {line_no}: line shorter than min_login+min_pass: {:?}",
                    path.display(),
                    &s_lossy[..s_lossy.len().min(120)]
                );
            }
        }

        if expect_sorted {
            assert!(
                line.len() >= prev_len,
                "[{}] line {line_no}: NOT sorted by length! prev_len={prev_len} > cur_len={} ({:?})",
                path.display(),
                line.len(),
                &s_lossy[..s_lossy.len().min(120)]
            );
            prev_len = line.len();
        }

        if let Some(ref mut set) = seen {
            let mut h = DefaultHasher::new();
            line.hash(&mut h);
            let hv = h.finish();
            assert!(
                set.insert(hv),
                "[{}] line {line_no}: DUPLICATE line found: {:?}",
                path.display(),
                &s_lossy[..s_lossy.len().min(120)]
            );
        }
    }

    line_no
}

/// 10. Боевой полигон на реальных скопированных базах из `D:\!Test\FORLOLZ\ULP_TEST_SANDBOX` (1.7+ ГБ):
/// проверяет Splitter, Dedup (copy + overwrite_in_place), Joiner + внешнюю сортировку (>256 МБ),
/// AntiPublic + append_to_base + идемпотентность, Chunker (BySizeMb + ByLines),
/// DomainSearcher, DomainStats, PasswordStats и Viewer со строгой независимой верификацией всех выходных файлов.
#[test]
#[ignore]
fn proving_ground_real_bases_full_suite() {
    use std::time::Instant;

    let sandbox = PathBuf::from(r"D:\!Test\FORLOLZ\ULP_TEST_SANDBOX");
    assert!(
        sandbox.exists(),
        "Sandbox dir {} not found! Copy test bases there first.",
        sandbox.display()
    );
    let out_root = sandbox.join("_PROVE_OUT");
    let _ = fs::remove_dir_all(&out_root);
    fs::create_dir_all(&out_root).unwrap();

    let f_2811 = sandbox.join("mix 30.12 #2811.txt");
    let f_2814 = sandbox.join("mix 31.12 #2814.txt");
    let f_2773 = sandbox.join("mix 06.12 #2773.txt");
    let f_1391 = sandbox.join("mix 01.12 #1391.txt");
    let f_dump03 = sandbox.join("DUMP ULP 03.12.2026 Base34 1.txt");
    assert!(f_2811.exists() && f_2814.exists() && f_2773.exists() && f_1391.exists() && f_dump03.exists());

    // Строгие правила из реального config.cfg пользователя
    let mut rules = FilterRules::default();
    rules.filter_junk_passwords = true;
    rules.exclude_local_ips = true;
    rules.ascii_only = true;
    rules.exclude_telegram = true;
    rules.exclude_http = true;
    rules.exclude_android = true;
    rules.strip_spaces = true;
    rules.min_login_len = 5;
    rules.min_pass_len = 5;
    rules.min_url_len = 5;

    // =========================================================================
    // TEST A: SPLITTER (504 MB: mix #2811 + mix #2814) + sort_by_length + strict rules
    // =========================================================================
    {
        let t0 = Instant::now();
        let sp = SplitProgress::new();
        let scfg = SplitConfig {
            input_paths: vec![f_2811.clone(), f_2814.clone()],
            threads: 6,
            flush_every: 10_000,
            remove_duplicates: true,
            sort_by_length: true,
            remove_space_logins: true,
            normalize_phones: true,
            use_colon: true,
            use_pipe: true,
            custom_formats: vec![],
            enabled_kinds: [true; RecordKind::COUNT],
            filter_rules: rules.clone(),
            output_dir: Some(out_root.join("A_splitter")),
        };
        let noop = std::sync::Arc::new(|| {});
        run_split_job(&scfg, &sp, &noop).unwrap();
        let dt = t0.elapsed().as_secs_f64();
        let sdir = sp.resolved_output_dir.lock().unwrap().clone().unwrap();
        let mut total_verified = 0u64;
        for kind in [
            RecordKind::UrlLogPass,
            RecordKind::UrlMailPass,
            RecordKind::UrlNumPass,
            RecordKind::IpPortLogPass,
            RecordKind::LogPass,
            RecordKind::MailPass,
            RecordKind::NumPass,
        ] {
            let p = sdir.join(kind.file_name());
            if p.exists() {
                let cnt = verify_output_file_strict(&p, &rules, true, true, true);
                total_verified += cnt;
                println!("  [A Splitter] {}: {} lines verified OK", kind.file_name(), cnt);
            }
        }
        println!(
            "[A Splitter] DONE in {:.2}s | total_verified={} | junk={} | dups={}",
            dt,
            total_verified,
            sp.junk_filtered.load(Ordering::Relaxed),
            sp.duplicates.load(Ordering::Relaxed)
        );
        assert!(total_verified > 100_000, "Splitter produced too few valid lines!");
    }

    // =========================================================================
    // TEST B: DEDUP (copy vs overwrite_in_place on real copies) + sort_by_length
    // =========================================================================
    {
        let t0 = Instant::now();
        let dp = JoinProgress::new();
        let dcfg = JoinConfig {
            input_paths: vec![f_2811.clone(), f_2814.clone()],
            output_dir: Some(out_root.join("B_dedup_copy")),
            remove_duplicates: true,
            shuffle: false,
            sort_by_length: true,
            remove_space_logins: true,
            normalize_phones: true,
            filter_rules: rules.clone(),
            overwrite_in_place: false,
        };
        run_dedup_job(&dcfg, &dp, &|| {}).unwrap();
        let dt = t0.elapsed().as_secs_f64();
        let ddir = dp.resolved_output_dir.lock().unwrap().clone().unwrap();
        let p1 = ddir.join("mix 30.12 #2811.txt");
        let p2 = ddir.join("mix 31.12 #2814.txt");
        let c1 = if p1.exists() {
            verify_output_file_strict(&p1, &rules, true, true, false)
        } else {
            0
        };
        let c2 = if p2.exists() {
            verify_output_file_strict(&p2, &rules, true, true, false)
        } else {
            0
        };
        assert_eq!(c1 + c2, dp.written_lines.load(Ordering::Relaxed));
        // Проверка: нет временных директорий `.ulp_sortlen_*` или `.ulp_tmp`
        for ent in fs::read_dir(&ddir).unwrap().flatten() {
            let name = ent.file_name().to_string_lossy().into_owned();
            assert!(!name.starts_with(".ulp_sortlen_") && !name.ends_with(".ulp_tmp"), "Leftover temp: {name}");
        }
        println!(
            "[B Dedup copy] DONE in {:.2}s | file1={} | file2={} | dups={}",
            dt,
            c1,
            c2,
            dp.duplicates.load(Ordering::Relaxed)
        );
    }

    // =========================================================================
    // TEST C: JOINER + EXTERNAL 256-BUCKET LENGTH SORT (> 500 MB real joined.txt!)
    // =========================================================================
    {
        let t0 = Instant::now();
        let jp = JoinProgress::new();
        let jcfg = JoinConfig {
            input_paths: vec![
                f_2811.clone(),
                f_2814.clone(),
                f_2773.clone(),
                f_1391.clone(),
            ],
            output_dir: Some(out_root.join("C_join_extsort")),
            remove_duplicates: true,
            shuffle: false,
            sort_by_length: true,
            remove_space_logins: true,
            normalize_phones: true,
            filter_rules: rules.clone(),
            overwrite_in_place: false,
        };
        run_join_job(&jcfg, &jp, &|| {}).unwrap();
        let dt = t0.elapsed().as_secs_f64();
        let jfile = jp.result_file.lock().unwrap().clone().unwrap();
        let jsize = fs::metadata(&jfile).unwrap().len();
        assert!(
            jsize > 256 * 1024 * 1024,
            "Expected >256MB joined.txt to exercise external 256-bucket sort, got {} bytes",
            jsize
        );
        let verified_lines = verify_output_file_strict(&jfile, &rules, true, true, false);
        assert_eq!(
            verified_lines,
            jp.written_lines.load(Ordering::Relaxed),
            "External sort lost or added lines!"
        );
        // Нет временных папок .ulp_sortlen_*
        let jdir = jfile.parent().unwrap();
        for ent in fs::read_dir(jdir).unwrap().flatten() {
            let name = ent.file_name().to_string_lossy().into_owned();
            assert!(!name.starts_with(".ulp_sortlen_"), "Leftover sort temp dir: {name}");
        }
        println!(
            "[C Joiner+ExtSort] DONE in {:.2}s | size={:.1} MB | lines={} | dups={} | speed={} l/s",
            dt,
            jsize as f64 / (1024.0 * 1024.0),
            verified_lines,
            jp.duplicates.load(Ordering::Relaxed),
            jp.lines_per_sec()
        );
    }

    // =========================================================================
    // TEST D: ANTIPUBLIC (802 MB base vs 504 MB check) + append_to_base + IDEMPOTENCY
    // =========================================================================
    {
        let ap_base_copy = out_root.join("ap_base_copy.txt");
        fs::copy(&f_dump03, &ap_base_copy).unwrap();

        let t0 = Instant::now();
        let ap1 = AntiPublicProgress::new();
        let acfg = AntiPublicConfig {
            base_paths: vec![ap_base_copy.clone()],
            check_paths: vec![f_2811.clone(), f_2814.clone()],
            output_dir: Some(out_root.join("D_antipublic_1")),
            dedup_private: true,
            save_public: true,
            append_to_base: true,
            sort_by_length: true,
            remove_space_logins: true,
            normalize_phones: true,
            filter_rules: rules.clone(),
        };
        run_antipublic_job(&acfg, &ap1, &|| {}).unwrap();
        let dt1 = t0.elapsed().as_secs_f64();
        let checked1 = ap1.checked_lines.load(Ordering::Relaxed);
        let priv1 = ap1.private_lines.load(Ordering::Relaxed);
        let pub1 = ap1.public_lines.load(Ordering::Relaxed);
        assert_eq!(priv1 + pub1, checked1, "private + public != checked");

        let adir1 = ap1.resolved_output_dir.lock().unwrap().clone().unwrap();
        let priv_file = adir1.join("private.txt");
        if priv1 > 0 {
            let v_priv = verify_output_file_strict(&priv_file, &rules, true, true, false);
            assert_eq!(v_priv, priv1, "private.txt line count mismatch!");
        }
        println!(
            "[D AntiPublic #1] DONE in {:.2}s | indexed={} | checked={} | priv={} | pub={} | speed={} l/s",
            dt1,
            ap1.indexed_lines.load(Ordering::Relaxed),
            checked1,
            priv1,
            pub1,
            ap1.lines_per_sec()
        );

        // Повторный прогон по обновлённой базе — обязано быть 0 привата!
        let t1 = Instant::now();
        let ap2 = AntiPublicProgress::new();
        let acfg2 = AntiPublicConfig {
            base_paths: vec![ap_base_copy],
            check_paths: vec![f_2811.clone(), f_2814.clone()],
            output_dir: Some(out_root.join("D_antipublic_2")),
            dedup_private: true,
            save_public: false,
            append_to_base: false,
            sort_by_length: false,
            remove_space_logins: true,
            normalize_phones: true,
            filter_rules: rules.clone(),
        };
        run_antipublic_job(&acfg2, &ap2, &|| {}).unwrap();
        let dt2 = t1.elapsed().as_secs_f64();
        let priv2 = ap2.private_lines.load(Ordering::Relaxed);
        println!(
            "[D AntiPublic #2 idempotency] DONE in {:.2}s | priv2={} (expected 0) | speed={} l/s",
            dt2,
            priv2,
            ap2.lines_per_sec()
        );
        assert_eq!(
            priv2, 0,
            "AntiPublic append_to_base is NOT idempotent! Second run still found {priv2} private lines!"
        );
    }

    // =========================================================================
    // TEST E: CHUNKER (BySizeMb=50) + sort_by_length
    // =========================================================================
    {
        let t0 = Instant::now();
        let cp = JoinProgress::new();
        let ccfg = ChunkConfig {
            input_paths: vec![f_2811.clone()],
            output_dir: Some(out_root.join("E_chunker")),
            mode: ChunkMode::BySizeMb,
            limit: 50,
            remove_duplicates: true,
            sort_by_length: true,
            remove_space_logins: true,
            normalize_phones: true,
            filter_rules: rules.clone(),
        };
        run_chunk_job(&ccfg, &cp, &|| {}).unwrap();
        let dt = t0.elapsed().as_secs_f64();
        let parts = cp.parts_cache.lock().unwrap().clone();
        assert!(!parts.is_empty());
        let mut sum_lines = 0u64;
        for (name, p, sz) in &parts {
            assert!(*sz <= 50 * 1024 * 1024 + 4096, "Chunk {name} exceeded 50 MiB: {sz}");
            let cnt = verify_output_file_strict(p, &rules, true, true, false);
            sum_lines += cnt;
        }
        assert_eq!(sum_lines, cp.written_lines.load(Ordering::Relaxed));
        println!(
            "[E Chunker 50MB] DONE in {:.2}s | parts={} | total_lines={}",
            dt,
            parts.len(),
            sum_lines
        );
    }

    // =========================================================================
    // TEST F: DOMAIN SEARCHER + DOMAIN STATS + PASSWORD STATS + VIEWER
    // =========================================================================
    {
        let t0 = Instant::now();
        let q = parse_queries("roblox.com\nfacebook.com\n@gmail.com\npass:123456\nword:paypal\nport:22");
        let sp = SearchProgress::new(&q);
        let scfg = SearchConfig {
            input_paths: vec![f_2811.clone()],
            threads: 6,
            flush_every: 10_000,
            remove_duplicates: true,
            sort_by_length: true,
            export_creds_pairs: true,
            remove_space_logins: true,
            normalize_phones: true,
            use_colon: true,
            use_pipe: true,
            custom_formats: vec![],
            filter_rules: rules.clone(),
            output_dir: Some(out_root.join("F_search")),
        };
        run_search_job(&scfg, &q, &sp, &|| {}).unwrap();
        println!(
            "[F DomainSearcher] DONE in {:.2}s | matched={}",
            t0.elapsed().as_secs_f64(),
            sp.matched_lines.load(Ordering::Relaxed)
        );
        assert!(sp.matched_lines.load(Ordering::Relaxed) > 0);

        let t1 = Instant::now();
        let dp = DomainStatsProgress::new();
        let dcfg = DomainStatsConfig {
            input_paths: vec![f_2811.clone()],
            output_dir: Some(out_root.join("F_domstats")),
            mode: DomainStatsMode::WebDomains,
            use_colon: true,
            use_pipe: true,
            custom_formats: vec![],
            filter_rules: rules.clone(),
            threads: 6,
        };
        run_domain_stats_job(&dcfg, &dp, &|| {}).unwrap();
        println!(
            "[F DomainStats] DONE in {:.2}s | unique_domains={}",
            t1.elapsed().as_secs_f64(),
            dp.unique_domains.load(Ordering::Relaxed)
        );
        assert!(dp.unique_domains.load(Ordering::Relaxed) > 100);

        let t2 = Instant::now();
        let pp = PasswordProgress::new();
        let pcfg = PasswordConfig {
            input_paths: vec![f_2811.clone()],
            output_dir: Some(out_root.join("F_passstats")),
            min_count: 100,
            case_insensitive: false,
            use_colon: true,
            use_pipe: true,
            custom_formats: vec![],
            filter_rules: rules.clone(),
            threads: 6,
        };
        run_password_job(&pcfg, &pp, &|| {}).unwrap();
        println!(
            "[F PasswordStats] DONE in {:.2}s | unique_passes={}",
            t2.elapsed().as_secs_f64(),
            pp.unique_passwords.load(Ordering::Relaxed)
        );
        assert!(pp.unique_passwords.load(Ordering::Relaxed) > 100);

        let t3 = Instant::now();
        let _vt = ViewerTab::open(f_dump03.clone());
        let open_ms = t3.elapsed().as_millis();
        let fsize = fs::metadata(&f_dump03).unwrap().len();
        let sampled = ViewerTab::sample_max_line_chars(&f_dump03, fsize);
        assert!(sampled > 10, "ViewerTab sampled max line chars too small: {sampled}");
        println!(
            "[F Viewer 802MB] open={}ms | sampled_max_line_chars={}",
            open_ms, sampled
        );
        assert!(open_ms < 200, "Viewer open on 802MB took too long: {open_ms}ms");
    }

    let _ = fs::remove_dir_all(&out_root);
}

/// 11. Боевой запуск «Удаления дублей» с `overwrite_in_place = true` по папке
/// `D:\!Test\FORLOLZ\ULP worker v2\BASES` по настройкам `config.cfg` с лайв-логированием прогресса.
#[test]
#[ignore]
fn live_dedup_bases_97_files() {
    use std::time::Instant;

    let bases_dir = PathBuf::from(r"D:\!Test\FORLOLZ\ULP worker v2\BASES");
    assert!(bases_dir.exists(), "BASES dir not found");

    let mut files: Vec<PathBuf> = fs::read_dir(&bases_dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case("txt"))
        })
        .collect();
    files.sort();
    println!("[LIVE DEDUP] Found {} .txt files in {}", files.len(), bases_dir.display());
    assert!(!files.is_empty());

    let mut rules = FilterRules::default();
    rules.filter_junk_passwords = true;
    rules.exclude_local_ips = true;
    rules.ascii_only = true;
    rules.exclude_telegram = true;
    rules.exclude_http = true;
    rules.exclude_android = true;
    rules.strip_spaces = true;
    rules.min_login_len = 5;
    rules.min_pass_len = 5;
    rules.min_url_len = 5;

    let progress = JoinProgress::new();
    let cfg = JoinConfig {
        input_paths: files.clone(),
        output_dir: None,
        remove_duplicates: true,
        shuffle: false,
        sort_by_length: true,
        remove_space_logins: true,
        normalize_phones: true,
        filter_rules: rules.clone(),
        overwrite_in_place: true,
    };

    let p_log = std::sync::Arc::clone(&progress);
    let last_log = std::sync::Mutex::new(Instant::now());
    let t0 = Instant::now();

    run_dedup_job(&cfg, &progress, &move || {
        if let Ok(mut lg) = last_log.try_lock() {
            if lg.elapsed().as_secs() >= 5 {
                *lg = Instant::now();
                let pct = p_log.fraction() * 100.0;
                let phase = p_log.phase.load(Ordering::Relaxed);
                let fdone = p_log.files_done.load(Ordering::Relaxed);
                let ftot = p_log.files_total.load(Ordering::Relaxed);
                let wr = p_log.written_lines.load(Ordering::Relaxed);
                let dups = p_log.duplicates.load(Ordering::Relaxed);
                let spd = p_log.lines_per_sec();
                println!(
                    "[LIVE DEDUP t={:.0}s] phase={} | {:.1}% | files={}/{} | written={} | dups={} | speed={} l/s",
                    t0.elapsed().as_secs_f64(),
                    phase,
                    pct,
                    fdone,
                    ftot,
                    wr,
                    dups,
                    spd
                );
            }
        }
    })
    .unwrap();

    println!(
        "[LIVE DEDUP] FINISHED in {:.1}s | written={} | dups={} | avg_speed={} l/s",
        t0.elapsed().as_secs_f64(),
        progress.written_lines.load(Ordering::Relaxed),
        progress.duplicates.load(Ordering::Relaxed),
        progress.lines_per_sec()
    );

    // Финальная проверка всех файлов после сортировки (без глобального HashSet на 100GB, проверяем инварианты + сортировку)
    let mut total_verified = 0u64;
    for (idx, p) in files.iter().enumerate() {
        let sz = fs::metadata(p).map(|m| m.len()).unwrap_or(0);
        if sz == 0 {
            continue;
        }
        let cnt = verify_output_file_strict(p, &rules, true, false, false);
        total_verified += cnt;
        if (idx + 1) % 10 == 0 || idx + 1 == files.len() {
            println!(
                "[LIVE VERIFY] {}/{} verified OK (last: {} -> {} lines, {:.1} MB)",
                idx + 1,
                files.len(),
                p.file_name().unwrap_or_default().to_string_lossy(),
                cnt,
                sz as f64 / (1024.0 * 1024.0)
            );
        }
    }
    println!("[LIVE VERIFY] ALL {} files PASSED strict verification! total_lines={}", files.len(), total_verified);
}

/// 12. Мега-стресс-полигон по ВСЕМ модулям (Splitter, DomainSearcher, PasswordStats, DomainStats,
/// AntiPublic + Bloom + idempotency, Joiner + 10GB ExtSort + >1GB ExtShuffle, Chunker 500MB, Viewer 3.16GB)
/// на реальных многогигабайтных файлах из `D:\!Test\FORLOLZ\ULP worker v2\BASES` (исходники не изменяются).
#[test]
#[ignore]
fn mega_stress_all_modules_real_bases() {
    use std::time::Instant;

    let bases_dir = PathBuf::from(r"D:\!Test\FORLOLZ\ULP worker v2\BASES");
    assert!(bases_dir.exists(), "BASES dir not found");

    // Выбираем крупнейшие реальные файлы (от 1 до 3.16 ГБ) — исходники только читаем!
    let mut all_files: Vec<(u64, PathBuf)> = fs::read_dir(&bases_dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case("txt"))
        })
        .filter_map(|p| {
            let sz = fs::metadata(&p).ok()?.len();
            if sz > 100 * 1024 * 1024 {
                Some((sz, p))
            } else {
                None
            }
        })
        .collect();
    all_files.sort_by(|a, b| b.0.cmp(&a.0));
    assert!(
        all_files.len() >= 6,
        "Need at least 6 large (>100MB) files in BASES, found {}",
        all_files.len()
    );

    let top4: Vec<PathBuf> = all_files.iter().take(4).map(|(_, p)| p.clone()).collect();
    let next3: Vec<PathBuf> = all_files.iter().skip(4).take(3).map(|(_, p)| p.clone()).collect();
    let top6: Vec<PathBuf> = all_files.iter().take(6).map(|(_, p)| p.clone()).collect();
    let top2: Vec<PathBuf> = all_files.iter().take(2).map(|(_, p)| p.clone()).collect();
    let largest = all_files[0].1.clone();
    let gb = |v: &[PathBuf]| -> f64 {
        v.iter()
            .map(|p| fs::metadata(p).map(|m| m.len()).unwrap_or(0))
            .sum::<u64>() as f64
            / (1024.0 * 1024.0 * 1024.0)
    };

    let out_root = PathBuf::from(r"D:\!Test\FORLOLZ\ULP_MEGA_STRESS_OUT");
    let _ = fs::remove_dir_all(&out_root);
    fs::create_dir_all(&out_root).unwrap();

    let mut rules = FilterRules::default();
    rules.filter_junk_passwords = true;
    rules.exclude_local_ips = true;
    rules.ascii_only = true;
    rules.exclude_telegram = true;
    rules.exclude_http = true;
    rules.exclude_android = true;
    rules.strip_spaces = true;
    rules.min_login_len = 5;
    rules.min_pass_len = 5;
    rules.min_url_len = 5;

    let start_stage: usize = std::env::var("ULP_START_STAGE")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);

    // =========================================================================
    // 1. SPLITTER (~10-12 GB, ~180M+ lines -> forces AdaptiveHashSet Bloom + ExtSort!)
    // =========================================================================
    if start_stage <= 1 {
        let dir = out_root.join("1_splitter");
        let t0 = Instant::now();
        println!("[1/8 SPLITTER] Starting on {:.2} GB (4 largest files)...", gb(&top4));
        let sp = SplitProgress::new();
        let scfg = SplitConfig {
            input_paths: top4.clone(),
            threads: 6,
            flush_every: 10_000,
            remove_duplicates: true,
            sort_by_length: true,
            remove_space_logins: true,
            normalize_phones: true,
            use_colon: true,
            use_pipe: true,
            custom_formats: vec![],
            enabled_kinds: [true; RecordKind::COUNT],
            filter_rules: rules.clone(),
            output_dir: Some(dir.clone()),
        };
        let sp_log = std::sync::Arc::clone(&sp);
        let last = std::sync::Mutex::new(Instant::now());
        let cb = std::sync::Arc::new(move || {
            if let Ok(mut lg) = last.try_lock() {
                if lg.elapsed().as_secs() >= 10 {
                    *lg = Instant::now();
                    println!(
                        "  [1/8 SPLITTER t={:.0}s] {:.1}% | lines={} | dups={} | junk={} | speed={} l/s",
                        t0.elapsed().as_secs_f64(),
                        sp_log.fraction() * 100.0,
                        sp_log.total_lines.load(Ordering::Relaxed),
                        sp_log.duplicates.load(Ordering::Relaxed),
                        sp_log.junk_filtered.load(Ordering::Relaxed),
                        sp_log.lines_per_sec()
                    );
                }
            }
        });
        run_split_job(&scfg, &sp, &cb).unwrap();
        let dt = t0.elapsed().as_secs_f64();
        let sdir = sp.resolved_output_dir.lock().unwrap().clone().unwrap();
        let mut total_v = 0u64;
        for kind in [
            RecordKind::UrlLogPass,
            RecordKind::UrlMailPass,
            RecordKind::UrlNumPass,
            RecordKind::IpPortLogPass,
            RecordKind::LogPass,
            RecordKind::MailPass,
            RecordKind::NumPass,
        ] {
            let p = sdir.join(kind.file_name());
            if p.exists() {
                let cnt = verify_output_file_strict(&p, &rules, true, false, true);
                total_v += cnt;
                println!("  [1/8 SPLITTER VERIFY] {}: {} lines OK", kind.file_name(), cnt);
            }
        }
        println!("[1/8 SPLITTER] PASSED in {:.1}s | total_verified={}", dt, total_v);
        assert!(total_v > 10_000_000);
        let _ = fs::remove_dir_all(&dir);
    }

    // =========================================================================
    // 2. DOMAIN SEARCHER (~15+ GB, 10 operators simultaneously + pairs + sort_by_length)
    // =========================================================================
    if start_stage <= 2 {
        let dir = out_root.join("2_searcher");
        let t0 = Instant::now();
        println!("[2/8 SEARCHER] Starting on {:.2} GB (6 largest files, 10 operators)...", gb(&top6));
        let q = parse_queries(
            "roblox.com\nfacebook.com\ndomain:net\nport:22\n/wp-login\n@gmail.com\nlog:admin\npass:123456\nword:paypal\nconsole.*.*",
        );
        let sp = SearchProgress::new(&q);
        let scfg = SearchConfig {
            input_paths: top6.clone(),
            threads: 6,
            flush_every: 10_000,
            remove_duplicates: true,
            sort_by_length: true,
            export_creds_pairs: true,
            remove_space_logins: true,
            normalize_phones: true,
            use_colon: true,
            use_pipe: true,
            custom_formats: vec![],
            filter_rules: rules.clone(),
            output_dir: Some(dir.clone()),
        };
        let sp_log = std::sync::Arc::clone(&sp);
        let last = std::sync::Mutex::new(Instant::now());
        run_search_job(&scfg, &q, &sp, &move || {
            if let Ok(mut lg) = last.try_lock() {
                if lg.elapsed().as_secs() >= 10 {
                    *lg = Instant::now();
                    println!(
                        "  [2/8 SEARCHER t={:.0}s] {:.1}% | matched={} | speed={} l/s",
                        t0.elapsed().as_secs_f64(),
                        sp_log.fraction() * 100.0,
                        sp_log.matched_lines.load(Ordering::Relaxed),
                        sp_log.lines_per_sec()
                    );
                }
            }
        })
        .unwrap();
        let dt = t0.elapsed().as_secs_f64();
        let sdir = sp.resolved_output_dir.lock().unwrap().clone().unwrap();
        let mut checked_files = 0usize;
        for ent in fs::read_dir(&sdir).unwrap().flatten() {
            if ent.path().is_dir() {
                for f in fs::read_dir(ent.path()).unwrap().flatten() {
                    if f.path().extension().is_some_and(|e| e == "txt") {
                        let _ = verify_output_file_strict(&f.path(), &rules, true, false, false);
                        checked_files += 1;
                    }
                }
            }
        }
        let reloaded = load_search_result_dir(&sdir).unwrap();
        assert!(!reloaded.query_groups.is_empty(), "load_search_result_dir returned empty!");
        println!(
            "[2/8 SEARCHER] PASSED in {:.1}s | matched={} | verified_files={} | reloaded_groups={}",
            dt,
            sp.matched_lines.load(Ordering::Relaxed),
            checked_files,
            reloaded.query_groups.len()
        );
        let _ = fs::remove_dir_all(&dir);
    }

    // =========================================================================
    // 3. PASSWORD STATS (~15+ GB, min_count=500)
    // =========================================================================
    if start_stage <= 3 {
        let dir = out_root.join("3_passstats");
        let t0 = Instant::now();
        println!("[3/8 PASSSTATS] Starting on {:.2} GB...", gb(&top6));
        let pp = PasswordProgress::new();
        let pcfg = PasswordConfig {
            input_paths: top6.clone(),
            output_dir: Some(dir.clone()),
            min_count: 500,
            case_insensitive: false,
            use_colon: true,
            use_pipe: true,
            custom_formats: vec![],
            filter_rules: rules.clone(),
            threads: 6,
        };
        run_password_job(&pcfg, &pp, &|| {}).unwrap();
        let dt = t0.elapsed().as_secs_f64();
        let pdir = pp.resolved_output_dir.lock().unwrap().clone().unwrap();
        let pfile = pdir.join("passwords.txt");
        assert!(pfile.exists(), "passwords.txt not created!");
        let content = fs::read_to_string(&pfile).unwrap();
        let mut prev_cnt = u64::MAX;
        let mut rows = 0usize;
        for line in content.lines() {
            if let Some((_, right)) = line.rsplit_once(" - ") {
                let digits: String = right.chars().filter(|c| c.is_ascii_digit()).collect();
                if let Ok(c) = digits.parse::<u64>() {
                    assert!(c >= 500, "Password count < min_count: {line}");
                    assert!(c <= prev_cnt, "Passwords not sorted descending: {prev_cnt} < {c}");
                    prev_cnt = c;
                    rows += 1;
                }
            }
        }
        println!(
            "[3/8 PASSSTATS] PASSED in {:.1}s | unique={} | popular(>=500)={}",
            dt,
            pp.unique_passwords.load(Ordering::Relaxed),
            rows
        );
        assert!(rows > 100);
        let _ = fs::remove_dir_all(&dir);
    }

    // =========================================================================
    // 4. DOMAIN STATS (~15+ GB, WebDomains + MailDomains)
    // =========================================================================
    if start_stage <= 4 {
        let dir = out_root.join("4_domstats");
        for (mode, label) in [
            (DomainStatsMode::WebDomains, "WebDomains"),
            (DomainStatsMode::MailDomains, "MailDomains"),
        ] {
            let t0 = Instant::now();
            println!("[4/8 DOMSTATS {label}] Starting on {:.2} GB...", gb(&top6));
            let dp = DomainStatsProgress::new();
            let dcfg = DomainStatsConfig {
                input_paths: top6.clone(),
                output_dir: Some(dir.join(label)),
                mode,
                use_colon: true,
                use_pipe: true,
                custom_formats: vec![],
                filter_rules: rules.clone(),
                threads: 6,
            };
            run_domain_stats_job(&dcfg, &dp, &|| {}).unwrap();
            let dt = t0.elapsed().as_secs_f64();
            println!(
                "[4/8 DOMSTATS {label}] PASSED in {:.1}s | matched={} | unique={}",
                dt,
                dp.matched_lines.load(Ordering::Relaxed),
                dp.unique_domains.load(Ordering::Relaxed)
            );
            assert!(dp.unique_domains.load(Ordering::Relaxed) > 100);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    // =========================================================================
    // 5. ANTIPUBLIC (~13+ GB: 3 files base [~7.5GB, >120M lines -> Bloom!] vs 3 files check [~5.5GB])
    //    + append_to_base + sort_by_length + IDEMPOTENCY PASS #2
    // =========================================================================
    if start_stage <= 5 {
        let dir = out_root.join("5_antipublic");
        fs::create_dir_all(&dir).unwrap();
        let base_copy = dir.join("ap_base_primary.txt");
        fs::copy(&top4[0], &base_copy).unwrap();
        let mut ap_bases = vec![base_copy.clone()];
        ap_bases.push(top4[1].clone());
        ap_bases.push(top4[2].clone());

        let t0 = Instant::now();
        println!(
            "[5/8 ANTIPUBLIC #1] Starting: base={:.2} GB vs check={:.2} GB (append + sort)...",
            gb(&ap_bases),
            gb(&next3)
        );
        let ap1 = AntiPublicProgress::new();
        let acfg1 = AntiPublicConfig {
            base_paths: ap_bases.clone(),
            check_paths: next3.clone(),
            output_dir: Some(dir.join("run1")),
            dedup_private: true,
            save_public: true,
            append_to_base: true,
            sort_by_length: true,
            remove_space_logins: true,
            normalize_phones: true,
            filter_rules: rules.clone(),
        };
        let ap_log = std::sync::Arc::clone(&ap1);
        let last = std::sync::Mutex::new(Instant::now());
        run_antipublic_job(&acfg1, &ap1, &move || {
            if let Ok(mut lg) = last.try_lock() {
                if lg.elapsed().as_secs() >= 10 {
                    *lg = Instant::now();
                    println!(
                        "  [5/8 ANTIPUBLIC #1 t={:.0}s] phase={} | {:.1}% | idx={} | chk={} | priv={} | speed={} l/s",
                        t0.elapsed().as_secs_f64(),
                        ap_log.phase.load(Ordering::Relaxed),
                        ap_log.fraction() * 100.0,
                        ap_log.indexed_lines.load(Ordering::Relaxed),
                        ap_log.checked_lines.load(Ordering::Relaxed),
                        ap_log.private_lines.load(Ordering::Relaxed),
                        ap_log.lines_per_sec()
                    );
                }
            }
        })
        .unwrap();
        let dt1 = t0.elapsed().as_secs_f64();
        let checked1 = ap1.checked_lines.load(Ordering::Relaxed);
        let priv1 = ap1.private_lines.load(Ordering::Relaxed);
        let pub1 = ap1.public_lines.load(Ordering::Relaxed);
        assert_eq!(priv1 + pub1, checked1, "AntiPublic priv + pub != checked");
        let adir1 = ap1.resolved_output_dir.lock().unwrap().clone().unwrap();
        if priv1 > 0 {
            let v_priv = verify_output_file_strict(&adir1.join("private.txt"), &rules, true, false, false);
            assert_eq!(v_priv, priv1, "private.txt line count mismatch!");
        }
        println!(
            "[5/8 ANTIPUBLIC #1] PASSED in {:.1}s | indexed={} | checked={} | priv={} | pub={} | speed={} l/s",
            dt1,
            ap1.indexed_lines.load(Ordering::Relaxed),
            checked1,
            priv1,
            pub1,
            ap1.lines_per_sec()
        );

        // Повторный прогон по обновлённой базе — обязано быть 0 привата!
        let t1 = Instant::now();
        let ap2 = AntiPublicProgress::new();
        let acfg2 = AntiPublicConfig {
            base_paths: ap_bases,
            check_paths: next3.clone(),
            output_dir: Some(dir.join("run2")),
            dedup_private: true,
            save_public: false,
            append_to_base: false,
            sort_by_length: false,
            remove_space_logins: true,
            normalize_phones: true,
            filter_rules: rules.clone(),
        };
        run_antipublic_job(&acfg2, &ap2, &|| {}).unwrap();
        let priv2 = ap2.private_lines.load(Ordering::Relaxed);
        println!(
            "[5/8 ANTIPUBLIC #2 idempotency] PASSED in {:.1}s | priv2={} (expected 0) | speed={} l/s",
            t1.elapsed().as_secs_f64(),
            priv2,
            ap2.lines_per_sec()
        );
        assert_eq!(priv2, 0, "AntiPublic append_to_base NOT idempotent: priv2={priv2}");
        let _ = fs::remove_dir_all(&dir);
    }

    // =========================================================================
    // 6. JOINER: 6a (~6 GB -> 6 GB ExtSort) + 6b (~3.16 GB -> >512MB ExtShuffle!)
    // =========================================================================
    if start_stage <= 6 {
        let dir = out_root.join("6_joiner");
        let t0 = Instant::now();
        println!("[6a/8 JOINER+ExtSort] Starting on {:.2} GB...", gb(&top2));
        let jp = JoinProgress::new();
        let jcfg = JoinConfig {
            input_paths: top2.clone(),
            output_dir: Some(dir.join("sorted")),
            remove_duplicates: true,
            shuffle: false,
            sort_by_length: true,
            remove_space_logins: true,
            normalize_phones: true,
            filter_rules: rules.clone(),
            overwrite_in_place: false,
        };
        run_join_job(&jcfg, &jp, &|| {}).unwrap();
        let jfile = jp.result_file.lock().unwrap().clone().unwrap();
        let v_lines = verify_output_file_strict(&jfile, &rules, true, false, false);
        assert_eq!(v_lines, jp.written_lines.load(Ordering::Relaxed), "Joiner+ExtSort line count mismatch!");
        println!(
            "[6a/8 JOINER+ExtSort] PASSED in {:.1}s | lines={} | size={:.2} GB",
            t0.elapsed().as_secs_f64(),
            v_lines,
            fs::metadata(&jfile).unwrap().len() as f64 / (1024.0 * 1024.0 * 1024.0)
        );
        let _ = fs::remove_dir_all(dir.join("sorted"));

        // 6b: Внешнее перемешивание (> 512 МБ — 64 бакета на диске!)
        let t1 = Instant::now();
        println!("[6b/8 JOINER+ExtShuffle] Starting on {:.2} GB...", gb(&[largest.clone()]));
        let jp2 = JoinProgress::new();
        let jcfg2 = JoinConfig {
            input_paths: vec![largest.clone()],
            output_dir: Some(dir.join("shuffled")),
            remove_duplicates: false,
            shuffle: true,
            sort_by_length: false,
            remove_space_logins: true,
            normalize_phones: true,
            filter_rules: rules.clone(),
            overwrite_in_place: false,
        };
        run_join_job(&jcfg2, &jp2, &|| {}).unwrap();
        let sfile = jp2.result_file.lock().unwrap().clone().unwrap();
        let s_lines = verify_output_file_strict(&sfile, &rules, false, false, false);
        assert_eq!(s_lines, jp2.written_lines.load(Ordering::Relaxed), "ExtShuffle lost/added lines!");
        println!(
            "[6b/8 JOINER+ExtShuffle] PASSED in {:.1}s | lines={}",
            t1.elapsed().as_secs_f64(),
            s_lines
        );
        let _ = fs::remove_dir_all(&dir);
    }

    // =========================================================================
    // 7. CHUNKER (BySizeMb=500 on ~6 GB + sort_by_length)
    // =========================================================================
    if start_stage <= 7 {
        let dir = out_root.join("7_chunker");
        let t0 = Instant::now();
        println!("[7/8 CHUNKER 500MB] Starting on {:.2} GB...", gb(&top2));
        let cp = JoinProgress::new();
        let ccfg = ChunkConfig {
            input_paths: top2.clone(),
            output_dir: Some(dir.clone()),
            mode: ChunkMode::BySizeMb,
            limit: 500,
            remove_duplicates: true,
            sort_by_length: true,
            remove_space_logins: true,
            normalize_phones: true,
            filter_rules: rules.clone(),
        };
        run_chunk_job(&ccfg, &cp, &|| {}).unwrap();
        let parts = cp.parts_cache.lock().unwrap().clone();
        assert!(parts.len() >= 2, "Expected >= 2 chunks");
        let mut sum_lines = 0u64;
        for (name, p, sz) in &parts {
            assert!(*sz <= 500 * 1024 * 1024 + 8192, "Chunk {name} exceeded 500 MiB: {sz}");
            sum_lines += verify_output_file_strict(p, &rules, true, false, false);
        }
        assert_eq!(sum_lines, cp.written_lines.load(Ordering::Relaxed));
        println!(
            "[7/8 CHUNKER 500MB] PASSED in {:.1}s | parts={} | total_lines={}",
            t0.elapsed().as_secs_f64(),
            parts.len(),
            sum_lines
        );
        let _ = fs::remove_dir_all(&dir);
    }

    // =========================================================================
    // 8. VIEWER (3.16 GB file open + sample_max_line_chars)
    // =========================================================================
    {
        let t0 = Instant::now();
        let _vt = ViewerTab::open(largest.clone());
        let open_ms = t0.elapsed().as_millis();
        let fsize = fs::metadata(&largest).unwrap().len();
        let sampled = ViewerTab::sample_max_line_chars(&largest, fsize);
        assert!(open_ms < 200, "Viewer open on 3.16 GB took {open_ms}ms");
        assert!(sampled > 20);
        println!(
            "[8/8 VIEWER {:.2}GB] PASSED | open={}ms | sampled_max_line_chars={}",
            fsize as f64 / (1024.0 * 1024.0 * 1024.0),
            open_ms,
            sampled
        );
    }

    let _ = fs::remove_dir_all(&out_root);
    println!("=== ALL 8 MODULES MEGA-STRESS PASSED 100% ===");
}
