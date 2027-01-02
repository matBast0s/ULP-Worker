use std::net::Ipv4Addr;
use std::path::PathBuf;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RecordKind {
    UrlLogPass,
    UrlMailPass,
    UrlNumPass,
    IpPortLogPass,
    LogPass,
    MailPass,
    NumPass,
    Unknown,
}

impl RecordKind {
    pub const COUNT: usize = 8;

    pub fn index(self) -> usize {
        match self {
            RecordKind::UrlLogPass => 0,
            RecordKind::UrlMailPass => 1,
            RecordKind::UrlNumPass => 2,
            RecordKind::IpPortLogPass => 3,
            RecordKind::LogPass => 4,
            RecordKind::MailPass => 5,
            RecordKind::NumPass => 6,
            RecordKind::Unknown => 7,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            RecordKind::UrlLogPass => "url:log:pass",
            RecordKind::UrlMailPass => "url:mail:pass",
            RecordKind::UrlNumPass => "url:num:pass",
            RecordKind::IpPortLogPass => "ip:port:log:pass",
            RecordKind::LogPass => "log:pass",
            RecordKind::MailPass => "mail:pass",
            RecordKind::NumPass => "num:pass",
            RecordKind::Unknown => "unknown",
        }
    }

    pub fn file_name(self) -> &'static str {
        match self {
            RecordKind::UrlLogPass => "url_log_pass.txt",
            RecordKind::UrlMailPass => "url_mail_pass.txt",
            RecordKind::UrlNumPass => "url_num_pass.txt",
            RecordKind::IpPortLogPass => "ip_port_log_pass.txt",
            RecordKind::LogPass => "log_pass.txt",
            RecordKind::MailPass => "mail_pass.txt",
            RecordKind::NumPass => "num_pass.txt",
            RecordKind::Unknown => "unknown.txt",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldRole {
    Ignore,
    Url,
    Login,
    Password,
}

impl FieldRole {
    pub fn label(self) -> &'static str {
        match self {
            FieldRole::Ignore => "Пропустить",
            FieldRole::Url => "URL",
            FieldRole::Login => "Логин",
            FieldRole::Password => "Пароль",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustomFormat {
    pub name: String,
    pub delimiter: String,
    pub url_idx: Option<usize>,
    pub login_idx: usize,
    pub pass_idx: usize,
    pub enabled: bool,
}

impl CustomFormat {
    pub fn parse_line<'a>(&self, line: &'a str) -> Option<ParsedRecord<'a>> {
        if self.delimiter.is_empty() {
            return None;
        }
        let max_idx = self
            .url_idx
            .unwrap_or(0)
            .max(self.login_idx)
            .max(self.pass_idx);
        let parts = smart_split_limit(line, &self.delimiter, max_idx, self.pass_idx == max_idx);
        if parts.len() <= max_idx {
            return None;
        }
        let login = parts[self.login_idx];
        let pass = parts[self.pass_idx];
        if login.is_empty() || pass.is_empty() {
            return None;
        }
        let url = match self.url_idx {
            Some(idx) => {
                let u = parts[idx];
                if u.is_empty() {
                    return None;
                }
                Some(u)
            }
            None => None,
        };
        Some(ParsedRecord {
            url,
            login,
            pass,
            is_ip_port: false,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoginType {
    Log,
    Mail,
    Num,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParsedRecord<'a> {
    pub url: Option<&'a str>,
    pub login: &'a str,
    pub pass: &'a str,
    pub is_ip_port: bool,
}

impl<'a> ParsedRecord<'a> {
    pub fn kind(&self) -> RecordKind {
        if self.is_ip_port {
            return RecordKind::IpPortLogPass;
        }
        let lt = classify_login(self.login);
        match (self.url.is_some(), lt) {
            (true, LoginType::Log) => RecordKind::UrlLogPass,
            (true, LoginType::Mail) => RecordKind::UrlMailPass,
            (true, LoginType::Num) => RecordKind::UrlNumPass,
            (false, LoginType::Log) => RecordKind::LogPass,
            (false, LoginType::Mail) => RecordKind::MailPass,
            (false, LoginType::Num) => RecordKind::NumPass,
        }
    }

    pub fn write_colon_line_opts(&self, out: &mut Vec<u8>, normalize_phone: bool) {
        if let Some(u) = self.url {
            if !self.is_ip_port
                && !starts_with_ascii_ci(u, "http://")
                && !starts_with_ascii_ci(u, "https://")
                && !starts_with_ascii_ci(u, "ftp://")
            {
                let host_end = u.find(|c| c == '/' || c == ':').unwrap_or(u.len());
                let host = &u[..host_end];
                let is_ip_or_local = host.starts_with('[')
                    || host.eq_ignore_ascii_case("localhost")
                    || host.parse::<Ipv4Addr>().is_ok();
                if !is_ip_or_local {
                    out.extend_from_slice(b"https://");
                }
            }
            out.extend_from_slice(u.as_bytes());
            out.push(b':');
        }
        if normalize_phone {
            for &b in self.login.as_bytes() {
                if b.is_ascii_digit() {
                    out.push(b);
                }
            }
        } else {
            out.extend_from_slice(self.login.as_bytes());
        }
        out.push(b':');
        out.extend_from_slice(self.pass.as_bytes());
    }

    /// Пишет нормализованную пару `login:pass` (без URL).
    pub fn write_creds_only_opts(&self, out: &mut Vec<u8>, normalize_phone: bool) {
        if normalize_phone {
            for &b in self.login.as_bytes() {
                if b.is_ascii_digit() {
                    out.push(b);
                }
            }
        } else {
            out.extend_from_slice(self.login.as_bytes());
        }
        out.push(b':');
        out.extend_from_slice(self.pass.as_bytes());
    }

    /// Возвращает тип пары без URL (`LogPass`, `MailPass` или `NumPass`).
    pub fn creds_only_kind(&self) -> RecordKind {
        match classify_login(self.login) {
            LoginType::Log => RecordKind::LogPass,
            LoginType::Mail => RecordKind::MailPass,
            LoginType::Num => RecordKind::NumPass,
        }
    }
}

#[inline]
fn starts_with_ascii_ci(s: &str, prefix: &str) -> bool {
    s.len() >= prefix.len() && s.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

#[inline]
fn ends_with_ascii_ci(s: &str, suffix: &str) -> bool {
    s.len() >= suffix.len()
        && s.as_bytes()[s.len() - suffix.len()..].eq_ignore_ascii_case(suffix.as_bytes())
}

#[inline]
fn contains_ascii_ci(haystack: &str, needle: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() {
        return true;
    }
    if h.len() < n.len() {
        return false;
    }
    let first_lo = n[0].to_ascii_lowercase();
    let first_hi = n[0].to_ascii_uppercase();
    let end = h.len() - n.len();
    for i in 0..=end {
        let b = h[i];
        if (b == first_lo || b == first_hi) && h[i..i + n.len()].eq_ignore_ascii_case(n) {
            return true;
        }
    }
    false
}

/// Результат разбора строки: валидная запись, отброшенный мусор или нераспознанная строка.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseOutcome<'a> {
    Valid(ParsedRecord<'a>),
    Junk,
    Unknown,
}

/// Проверяет, содержит ли строка символы псевдографики (рамки, блоки и т.п.).
pub fn has_box_drawing(s: &str) -> bool {
    if s.is_ascii() {
        return false;
    }
    s.chars().any(|ch| {
        matches!(
            ch as u32,
            0x2500..=0x257F // Box Drawing (─│┌┐└┘║╔╗┏━╋...)
            | 0x2580..=0x259F // Block Elements (▀▄█▌▐░▒▓...)
        )
    })
}

/// Проверяет, относится ли строка к не-web / мусорным схемам вроде `android://`, `smtp://`, `file://`, `ht3ps://` и т.п. (0 аллокаций).
fn has_junk_scheme(s: &str) -> bool {
    let rest = if starts_with_ascii_ci(s, "https://") {
        &s[8..]
    } else if starts_with_ascii_ci(s, "http://") {
        &s[7..]
    } else {
        s
    };
    for bad in [
        "intent://",
        "market://",
        "ios-app://",
        "itms-apps://",
        "itms-app://",
        "ms-windows-store://",
        "chrome://",
        "chrome-extension://",
        "chrome-untrusted://",
        "moz-extension://",
        "moz-icon://",
        "edge://",
        "brave://",
        "opera://",
        "vivaldi://",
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
        "view-source:",
        "javascript:",
        "mailto:",
        "data:",
        "blob:",
        "tel:",
        "ws://",
        "wss://",
    ] {
        if starts_with_ascii_ci(rest, bad) {
            return true;
        }
    }
    // Обфусцированные схемы вида `ht3ps://`, `ht5ps://`, `ht2p://`
    let rb = rest.as_bytes();
    if rb.len() >= 7
        && rb[0].eq_ignore_ascii_case(&b'h')
        && rb[1].eq_ignore_ascii_case(&b't')
        && rb[2].is_ascii_digit()
    {
        if (rb.len() >= 8
            && rb[3].eq_ignore_ascii_case(&b'p')
            && rb[4].eq_ignore_ascii_case(&b's')
            && &rb[5..8] == b"://")
            || (rb[3].eq_ignore_ascii_case(&b'p') && &rb[4..7] == b"://")
        {
            return true;
        }
    }
    false
}

fn has_banner_repeat(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut run = 1usize;
    for i in 1..bytes.len() {
        let b = bytes[i];
        if b == bytes[i - 1]
            && matches!(
                b,
                b'-' | b'=' | b'*' | b'~' | b'_' | b'#' | b'>' | b'<' | b'+' | b'!' | b'@' | b'[' | b']' | b'$'
            )
        {
            run += 1;
            if run >= 4 {
                return true;
            }
        } else {
            run = 1;
        }
    }
    false
}

/// Сверхбыстрая однопроходная проверка на мессенджер-ссылки, баннеры и вшитую рекламу (0 аллокаций, 1 проход по байтам).
pub fn is_ad_line(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return true;
    }
    let bytes = trimmed.as_bytes();
    let len = bytes.len();

    // Битые склеенные строки вида `/:vkaylane111@gmail.com:...`
    if bytes.starts_with(b"/:") {
        return true;
    }
    // Баннерные строки в звёздочках `* New user here: ... *`
    if len >= 4 && bytes[0] == b'*' && bytes[len - 1] == b'*' {
        return true;
    }
    // Типовые баннерные заголовки в шапке дампов
    if trimmed.eq_ignore_ascii_case("info")
        || trimmed.eq_ignore_ascii_case("cloud links:")
        || starts_with_ascii_ci(trimmed, "cloud web site:")
    {
        return true;
    }
    // Рекламные строки со small-caps Unicode (U+1D00..=U+1D7F) — пропускаем целиком для ASCII!
    if !trimmed.is_ascii() && trimmed.chars().any(|c| matches!(c as u32, 0x1D00..=0x1D7F)) {
        return true;
    }

    // Проверка URL-шапки (пробелы в хосте или голый URL без учётных данных)
    let after_first_scheme = scheme_prefix_end(trimmed);
    if after_first_scheme > 0 {
        let after = &trimmed[after_first_scheme..];
        let ab = after.as_bytes();
        let mut has_delim = false;
        let mut in_host = true;
        for &c in ab {
            if in_host {
                if c == b'/' || c == b':' {
                    in_host = false;
                    if c == b':' {
                        has_delim = true;
                    }
                } else if c == b' ' || c == b'\t' {
                    return true;
                }
            } else if matches!(c, b':' | b'|' | b';' | b'\t' | b'?' | b',') {
                has_delim = true;
                break;
            }
        }
        if !has_delim {
            return true;
        }
    }

    // Единый 1-проходный байтовый сканер: повторы + второе `://` + все рекламные маркеры за O(N)
    let mut run = 1usize;
    let mut has_bot_at = false;
    let mut has_bot_kw = false;

    for i in 0..len {
        let b = bytes[i];

        // 1. Декоративные повторы (`----`, `====`, `++++`, `[[[[`, `$$$$`, `@@@@`...)
        if i > 0
            && b == bytes[i - 1]
            && matches!(
                b,
                b'-' | b'=' | b'*' | b'~' | b'_' | b'#' | b'>' | b'<' | b'+' | b'!' | b'@' | b'[' | b']' | b'$'
            )
        {
            run += 1;
            if run >= 4 {
                return true;
            }
        } else {
            run = 1;
        }

        let rem = &bytes[i..];
        match b.to_ascii_lowercase() {
            // 2. Второе `http://` / `https://` внутри строки (после первого scheme)
            b'h' if i >= after_first_scheme && after_first_scheme > 0 => {
                if (rem.len() >= 8 && rem[..8].eq_ignore_ascii_case(b"https://"))
                    || (rem.len() >= 7 && rem[..7].eq_ignore_ascii_case(b"http://"))
                {
                    return true;
                }
            }
            // 3. Telegram / замаскированные ссылки `t.me/`, `t.-me`, `t_.me`, `t.[me`, `telegram.me/`, `tg_*`
            b't' => {
                if (rem.len() >= 5
                    && (rem[..5].eq_ignore_ascii_case(b"t.me/")
                        || rem[..5].eq_ignore_ascii_case(b"t.-me")
                        || rem[..5].eq_ignore_ascii_case(b"t_.me")
                        || rem[..5].eq_ignore_ascii_case(b"t.[me")))
                    || (rem.len() >= 12 && rem[..12].eq_ignore_ascii_case(b"telegram.me/"))
                    || (rem.len() >= 8
                        && (rem[..8].eq_ignore_ascii_case(b"tg_fr33_")
                            || rem[..8].eq_ignore_ascii_case(b"tg_d4ta_")
                            || rem[..8].eq_ignore_ascii_case(b"tg_l1nk_")))
                    || (rem.len() >= 11 && rem[..11].eq_ignore_ascii_case(b"tg_ch4nn3l_"))
                {
                    return true;
                }
            }
            // 4. `@handle` рекламные каналы и `Admin - @logslead` / `@logseth` (только в позиции `@`!)
            b'@' => {
                if (rem.len() >= 8
                    && (rem[..8].eq_ignore_ascii_case(b"@rmsopss")
                        || rem[..8].eq_ignore_ascii_case(b"@link_tg")
                        || rem[..8].eq_ignore_ascii_case(b"@logseth")))
                    || (rem.len() >= 9 && rem[..9].eq_ignore_ascii_case(b"@logslead"))
                    || (rem.len() >= 10 && rem[..10].eq_ignore_ascii_case(b"@clou_d123"))
                    || (rem.len() >= 11 && rem[..11].eq_ignore_ascii_case(b"@be_st_data"))
                    || (rem.len() >= 12 && rem[..12].eq_ignore_ascii_case(b"@masonebrute"))
                {
                    return true;
                }
                if after_first_scheme == 0 && (i == 0 || bytes[i - 1] == b' ') {
                    let hlen = rem[1..]
                        .iter()
                        .take_while(|c| c.is_ascii_alphanumeric() || **c == b'_')
                        .count();
                    if hlen >= 4 {
                        return true;
                    }
                }
            }
            // 5. `russia34`, `r_ussi_a`, `rus_ssi_a`
            b'r' => {
                if (rem.len() >= 8
                    && (rem[..8].eq_ignore_ascii_case(b"russia34")
                        || rem[..8].eq_ignore_ascii_case(b"r_ussi_a")))
                    || (rem.len() >= 9 && rem[..9].eq_ignore_ascii_case(b"rus_ssi_a"))
                {
                    return true;
                }
            }
            // 6. `use-brouser`, `use--brouser`, `use-browser`, `use brave browser`, `usebravebrowser`
            b'u' => {
                if (rem.len() >= 11
                    && (rem[..11].eq_ignore_ascii_case(b"use-brouser")
                        || rem[..11].eq_ignore_ascii_case(b"use-browser")))
                    || (rem.len() >= 12 && rem[..12].eq_ignore_ascii_case(b"use--brouser"))
                    || (rem.len() >= 15 && rem[..15].eq_ignore_ascii_case(b"usebravebrowser"))
                    || (rem.len() >= 17 && rem[..17].eq_ignore_ascii_case(b"use brave browser"))
                {
                    return true;
                }
            }
            // 7. `discord.gg/`, `discord.com/invite/`, `d4ta_`, `d1r3c7_`, `d41ly_`, `data-this-`, `dump ulp`, `dumpulp`
            b'd' => {
                if (rem.len() >= 5 && rem[..5].eq_ignore_ascii_case(b"d4ta_"))
                    || (rem.len() >= 6 && rem[..6].eq_ignore_ascii_case(b"d41ly_"))
                    || (rem.len() >= 7
                        && (rem[..7].eq_ignore_ascii_case(b"d1r3c7_")
                            || rem[..7].eq_ignore_ascii_case(b"dumpulp")))
                    || (rem.len() >= 8 && rem[..8].eq_ignore_ascii_case(b"dump ulp"))
                    || (rem.len() >= 10 && rem[..10].eq_ignore_ascii_case(b"data-this-"))
                    || (rem.len() >= 11 && rem[..11].eq_ignore_ascii_case(b"discord.gg/"))
                    || (rem.len() >= 19 && rem[..19].eq_ignore_ascii_case(b"discord.com/invite/"))
                {
                    return true;
                }
                if rem.len() >= 4 && rem[..4].eq_ignore_ascii_case(b"data") {
                    has_bot_kw = true;
                }
            }
            // 8. `l1nk_`, `located on web3`, `locatedonweb3`, `logs`
            b'l' => {
                if (rem.len() >= 5 && rem[..5].eq_ignore_ascii_case(b"l1nk_"))
                    || (rem.len() >= 13 && rem[..13].eq_ignore_ascii_case(b"locatedonweb3"))
                    || (rem.len() >= 15 && rem[..15].eq_ignore_ascii_case(b"located on web3"))
                {
                    return true;
                }
                if rem.len() >= 4 && rem[..4].eq_ignore_ascii_case(b"logs") {
                    has_bot_kw = true;
                }
            }
            // 9. `c_lou_d_`, `ch4nn3l_`, `cloud`
            b'c' => {
                if rem.len() >= 8
                    && (rem[..8].eq_ignore_ascii_case(b"ch4nn3l_")
                        || rem[..8].eq_ignore_ascii_case(b"c_lou_d_"))
                {
                    return true;
                }
                if rem.len() >= 5 && rem[..5].eq_ignore_ascii_case(b"cloud") {
                    has_bot_kw = true;
                }
            }
            // 10. `b45e_`, `be_st_data`, `best_data-`, `bot@`
            b'b' => {
                if (rem.len() >= 5 && rem[..5].eq_ignore_ascii_case(b"b45e_"))
                    || (rem.len() >= 10
                        && (rem[..10].eq_ignore_ascii_case(b"be_st_data")
                            || rem[..10].eq_ignore_ascii_case(b"best_data-")))
                {
                    return true;
                }
                if rem.len() >= 4 && rem[..4].eq_ignore_ascii_case(b"bot@") {
                    has_bot_at = true;
                }
            }
            // 11. Остальные редкие leet-префиксы (`pr1v47e_`, `0p3n_`, `s3cur3_`, `m41n_`, `extr4_`, `f45t_`, `fr35h_`, `h07_`, `n3w_`, `4ccess*`, `ad_mi-n-`, `via standard browsers`)
            b'p' if rem.len() >= 8 && rem[..8].eq_ignore_ascii_case(b"pr1v47e_") => return true,
            b'0' if rem.len() >= 5 && rem[..5].eq_ignore_ascii_case(b"0p3n_") => return true,
            b's' => {
                if rem.len() >= 7 && rem[..7].eq_ignore_ascii_case(b"s3cur3_") {
                    return true;
                }
                if rem.len() >= 9 && rem[..9].eq_ignore_ascii_case(b"subscribe") {
                    has_bot_kw = true;
                }
            }
            b'm' if rem.len() >= 5 && rem[..5].eq_ignore_ascii_case(b"m41n_") => return true,
            b'e' if rem.len() >= 6 && rem[..6].eq_ignore_ascii_case(b"extr4_") => return true,
            b'f' if (rem.len() >= 5 && rem[..5].eq_ignore_ascii_case(b"f45t_"))
                || (rem.len() >= 6 && rem[..6].eq_ignore_ascii_case(b"fr35h_")) =>
            {
                return true;
            }
            b'n' if rem.len() >= 4 && rem[..4].eq_ignore_ascii_case(b"n3w_") => return true,
            b'4' if (rem.len() >= 7 && rem[..7].eq_ignore_ascii_case(b"4ccess@"))
                || (rem.len() >= 9 && rem[..9].eq_ignore_ascii_case(b"4ccess---"))
                || (rem.len() >= 14 && rem[..14].eq_ignore_ascii_case(b"4ccesshttps://")) =>
            {
                return true;
            }
            b'a' if rem.len() >= 8 && rem[..8].eq_ignore_ascii_case(b"ad_mi-n-") => return true,
            b'v' if (rem.len() >= 19 && rem[..19].eq_ignore_ascii_case(b"viastandardbrowsers"))
                || (rem.len() >= 21 && rem[..21].eq_ignore_ascii_case(b"via standard browsers")) =>
            {
                return true;
            }
            _ => {}
        }
        // `h07_` (уже после `b'h'` выше)
        if (b == b'h' || b == b'H') && rem.len() >= 4 && rem[..4].eq_ignore_ascii_case(b"h07_") {
            return true;
        }
    }

    if has_bot_at && has_bot_kw {
        return true;
    }

    if after_first_scheme == 0 {
        if let Some(pos) = trimmed.find("://") {
            if trimmed[..pos].contains(' ') {
                return true;
            }
        }
    }

    false
}

/// Применяет глобальные опции `remove_space_logins` и `normalize_phones` к сырой байтовой строке
/// (для потоковых утилит: Склейщик, Удаление дублей, Разделитель, AntiPublic).
/// Использует сверхбыстрый zero-parse fast path: для ~98% обычных строк без пробелов и телефонов
/// вообще не вызывает `parse_line_outcome`.
#[allow(dead_code)]
#[inline]
pub fn apply_global_line_opts<'a>(
    slice: &'a [u8],
    remove_space_logins: bool,
    normalize_phones: bool,
    out_buf: &'a mut Vec<u8>,
) -> Option<&'a [u8]> {
    if !remove_space_logins && !normalize_phones {
        return Some(slice);
    }

    // Быстрая проверка: если нет пробелов/табов, `remove_space_logins` точно не сработает.
    let has_space = slice.contains(&b' ') || slice.contains(&b'\t');
    let need_space_check = remove_space_logins && has_space;

    // Быстрая проверка для `normalize_phones`: телефон с форматированием (`+7 (929)...`, `8-999-...`)
    // обязан содержать не-цифровой символ форматирования (`+`, `(`, `)`, `-`, ` `) в поле логина.
    // Если нет `normalize_phones` или в строке вообще нет ни `+`, ни `(`, ни пробела, ни `-` после `:` —
    // сразу выходим за O(N) без парсинга!
    let need_phone_check = if normalize_phones {
        // Быстро находим вероятное поле логина (между предпоследним и последним `:` или до первого `:`)
        if let Some(last_colon) = slice.iter().rposition(|&b| b == b':') {
            let before = &slice[..last_colon];
            let login_bytes = match before.iter().rposition(|&b| b == b':') {
                Some(prev) => &before[prev + 1..],
                None => before,
            };
            // Если в логине есть буквы или `@` — это точно не номер телефона!
            !login_bytes.is_empty()
                && !login_bytes
                    .iter()
                    .any(|&b| b.is_ascii_alphabetic() || b == b'@')
                && login_bytes.iter().any(|&b| !b.is_ascii_digit())
        } else {
            false
        }
    } else {
        false
    };

    if !need_space_check && !need_phone_check {
        return Some(slice);
    }

    let Ok(s) = std::str::from_utf8(slice) else {
        return Some(slice);
    };
    match parse_line_outcome(s, true, true, &[]) {
        ParseOutcome::Junk => return None,
        ParseOutcome::Unknown => return Some(slice),
        ParseOutcome::Valid(rec) => {
            let kind = rec.kind();
            let is_num = matches!(kind, RecordKind::UrlNumPass | RecordKind::NumPass);
            if remove_space_logins
                && !(normalize_phones && is_num)
                && (rec.login.contains(' ') || rec.login.contains('\t'))
            {
                return None;
            }
            if normalize_phones
                && is_num
                && rec.login.bytes().any(|b| !b.is_ascii_digit())
            {
                out_buf.clear();
                rec.write_colon_line_opts(out_buf, true);
                return Some(&out_buf[..]);
            }
            Some(slice)
        }
    }
}

/// Единый быстрый конвейер очистки и фильтрации сырой строки для потоковых модулей
/// (Склейщик, Удаление дублей, Разделитель, AntiPublic).
/// Применяет `clean_raw_line_bytes` (BOM, пробелы, код страны, NUL-байты),
/// `is_raw_ad_or_garbage` (реклама, псевдографика, битый UTF-8, smtp/imap/file/ht3ps и т.д.),
/// все глобальные `FilterRules` и опции `remove_space_logins` / `normalize_phones`.
#[inline]
pub fn sanitize_and_filter_stream_line<'a>(
    raw: &'a [u8],
    rules: &FilterRules,
    remove_space_logins: bool,
    normalize_phones: bool,
    clean_buf: &'a mut Vec<u8>,
    norm_buf: &'a mut Vec<u8>,
) -> Option<&'a [u8]> {
    let mut slice = raw;
    while let Some(&last) = slice.last() {
        if last == b'\n' || last == b'\r' {
            slice = &slice[..slice.len() - 1];
        } else {
            break;
        }
    }
    // Сначала чистим BOM/ведущие пробелы/код страны БЕЗ удаления внутренних пробелов,
    // чтобы `is_raw_ad_or_garbage` видел пробелы в баннерах (`DUMP ULP // BASE 34`, `Admin - @handle`, `Use Brave browser...`).
    let pre_len = {
        let mut pre = slice;
        while let Some(rest) = pre.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
            pre = rest;
        }
        let mut start = 0;
        while start < pre.len() && (pre[start] == b' ' || pre[start] == b'\t') {
            start += 1;
        }
        pre = strip_country_prefix_bytes(&pre[start..]);
        if pre.is_empty() {
            return None;
        }
        if rules.ascii_only && !pre.is_ascii() {
            return None;
        }
        if is_raw_ad_or_garbage(pre) || rules.should_exclude_raw_line(pre) {
            return None;
        }
        pre.len()
    };
    let slice = clean_raw_line_bytes(slice, rules.strip_spaces, clean_buf);
    if slice.is_empty() {
        return None;
    }
    // Если удаление NUL/пробелов изменило строку (например `ht 2ps://...` -> `ht2ps://...`),
    // повторно проверяем её на мусорные схемы и правила.
    if slice.len() != pre_len
        && (is_raw_ad_or_garbage(slice) || rules.should_exclude_raw_line(slice))
    {
        return None;
    }
    if rules.exclude_telegram {
        if let Ok(s) = std::str::from_utf8(slice) {
            if contains_ascii_ci(s, "t.me/")
                || contains_ascii_ci(s, "telegram.me")
                || contains_ascii_ci(s, "telegram.org")
                || contains_ascii_ci(s, "telegram.dog")
            {
                return None;
            }
        }
    }

    // Пустой/сломанный колоночный мусор вида `::`, `::6`, `:5:`
    if slice.first() == Some(&b':') || slice.last() == Some(&b':') {
        return None;
    }

    let has_len_limits = rules.min_login_len > 0
        || rules.max_login_len > 0
        || rules.min_pass_len > 0
        || rules.max_pass_len > 0
        || rules.min_url_len > 0
        || rules.max_url_len > 0;
    let has_ip_filter = rules.exclude_local_ips
        || (rules.exclude_custom_ips && !rules.excluded_ip_masks.is_empty());
    let has_junk_pw = rules.filter_junk_passwords && !rules.junk_passwords.is_empty();
    let has_space = slice.contains(&b' ') || slice.contains(&b'\t');
    let need_space_check = remove_space_logins && has_space;

    let need_phone_check = if normalize_phones {
        if let Some(last_colon) = slice.iter().rposition(|&b| b == b':') {
            let before = &slice[..last_colon];
            let login_bytes = match before.iter().rposition(|&b| b == b':') {
                Some(prev) => &before[prev + 1..],
                None => before,
            };
            !login_bytes.is_empty()
                && !login_bytes
                    .iter()
                    .any(|&b| b.is_ascii_alphabetic() || b == b'@')
                && login_bytes.iter().any(|&b| !b.is_ascii_digit())
        } else {
            false
        }
    } else {
        false
    };

    if !has_len_limits && !has_ip_filter && !has_junk_pw && !need_space_check && !need_phone_check {
        return Some(slice);
    }

    let Ok(s) = std::str::from_utf8(slice) else {
        return None;
    };

    match parse_line_outcome_prechecked(s, true, true, &[]) {
        ParseOutcome::Junk => None,
        ParseOutcome::Valid(rec) => {
            if rules.should_exclude_record(&rec) {
                return None;
            }
            let kind = rec.kind();
            let is_num = matches!(kind, RecordKind::UrlNumPass | RecordKind::NumPass);
            if normalize_phones && is_num && (rules.min_login_len > 0 || rules.max_login_len > 0) {
                let digits_len = rec.login.bytes().filter(|b| b.is_ascii_digit()).count();
                if (rules.min_login_len > 0 && digits_len < rules.min_login_len)
                    || (rules.max_login_len > 0 && digits_len > rules.max_login_len)
                {
                    return None;
                }
            }
            if remove_space_logins
                && !(normalize_phones && is_num)
                && (rec.login.contains(' ') || rec.login.contains('\t'))
            {
                return None;
            }
            if normalize_phones
                && is_num
                && rec.login.bytes().any(|b| !b.is_ascii_digit())
            {
                norm_buf.clear();
                rec.write_colon_line_opts(norm_buf, true);
                return Some(&norm_buf[..]);
            }
            Some(slice)
        }
        ParseOutcome::Unknown => {
            if s.contains(':') {
                if need_space_check {
                    if let Some(first_c) = s.find(':') {
                        let head = &s[..first_c];
                        if head.contains(' ') || head.contains('\t') {
                            return None;
                        }
                    }
                }
                if has_junk_pw {
                    for part in s.split(':') {
                        let p = part.trim();
                        if p.is_empty() {
                            continue;
                        }
                        for pat in &rules.junk_passwords {
                            let pat = pat.trim();
                            if !pat.is_empty() && wildcard_match_ascii_ci(pat, p) {
                                return None;
                            }
                        }
                    }
                }
            }
            Some(slice)
        }
    }
}

/// Быстрая проверка сырой байтовой строки на рекламу, псевдографику, битую кодировку (`` / mojibake / Zalgo) и баннерный мусор.
/// Для чистого ASCII не делает UTF-8 декодирования и пропускает Unicode-проверки.
#[inline]
pub fn is_raw_ad_or_garbage(slice: &[u8]) -> bool {
    if slice.is_ascii() {
        // Быстрый путь: 0 аллокаций, 0 UTF-8 декодирования
        let s = unsafe { std::str::from_utf8_unchecked(slice) };
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return true;
        }
        return has_junk_scheme(trimmed) || is_ad_line(trimmed);
    }
    // Не-ASCII: проверяем валидность UTF-8 (невалидный UTF-8 = битая строка с ``!)
    let Ok(s) = std::str::from_utf8(slice) else {
        return true;
    };
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return true;
    }
    has_box_drawing(trimmed)
        || has_broken_encoding(trimmed)
        || has_junk_scheme(trimmed)
        || is_ad_line(trimmed)
}

/// Детектор битых кодировок (UTF-8 -> CP1251 mojibake вроде `Р“вЂ`, `аё„`, `г‚Џ`, `МЂНђ`, `Р“Тђ`),
/// символа замены `U+FFFD` и Zalgo / сломанных диакритиков (`ุุุุุุ`).
/// Для обычного ASCII — мгновенный возврат `false`.
pub fn has_broken_encoding(s: &str) -> bool {
    if s.is_ascii() {
        return false;
    }
    let mut prev = '\0';
    let mut mojibake_hits = 0u32;
    let mut comb_run = 0u32;
    let mut comb_total = 0u32;

    for ch in s.chars() {
        if ch == '\u{FFFD}' {
            return true;
        }
        let cp = ch as u32;
        let is_comb = matches!(
            cp,
            0x0300..=0x036F
            | 0x0483..=0x0489
            | 0x0E31
            | 0x0E34..=0x0E3A
            | 0x0E47..=0x0E4E
            | 0x1AB0..=0x1AFF
            | 0x20D0..=0x20FF
            | 0xFE20..=0xFE2F
        );
        if is_comb {
            comb_run += 1;
            comb_total += 1;
            if comb_run >= 3 || comb_total >= 6 {
                return true;
            }
        } else {
            comb_run = 0;
        }

        let is_mojibake_pair = match prev {
            'Р' => matches!(
                ch,
                '“' | '’' | 'Ў' | 'І' | '\u{00A0}' | 'в' | 'Т' | 'В' | 'Џ' | 'Ћ' | 'Љ' | 'Њ'
                    | 'Ќ' | 'Ђ' | 'Ѓ' | '‚' | 'ƒ' | '„' | '…' | '†' | '‡' | '€' | '‰' | '‹'
                    | '‘' | '”' | '•' | '–' | '—' | '™' | '›' | '«' | '»' | '§' | '©' | '®'
                    | '°' | '±' | '·' | '№'
            ),
            'С' => matches!(
                ch,
                'љ' | 'ћ' | 'ќ' | 'ў' | 'џ' | 'в' | 'Ђ' | 'Ѓ' | '‚' | '„' | '…' | '†' | '‡'
                    | '‰' | '‹' | '‘' | '’' | '“' | '”' | '•' | '–' | '—' | '™' | '›'
            ),
            'в' => matches!(ch, 'Ђ' | '„' | '‚' | '€'),
            'Т' => ch == 'ђ',
            'а' => matches!(ch, 'ё' | '№'),
            'г' => matches!(ch, '‚' | 'Ѓ'),
            'М' | 'Н' => matches!(
                ch,
                'Ђ' | 'ђ' | '†' | '‰' | 'ї' | '¦' | '§' | 'ѕ' | '¬' | '„' | 'њ' | 'Џ' | 'Ї'
                    | 'ќ' | '™' | 'ћ' | 'Ћ' | 'љ' | '°' | '–' | '©' | 'Ј' | '«' | '№' | '—'
                    | '‚' | '…' | '‡' | '‹' | '‘' | '’' | '“' | '”' | '•' | '›'
            ),
            _ => false,
        };
        if is_mojibake_pair {
            mojibake_hits += 1;
            if mojibake_hits >= 2 {
                return true;
            }
        }
        prev = ch;
    }
    false
}

fn looks_like_url_garbage(s: &str) -> bool {
    starts_with_ascii_ci(s, "www.")
        || starts_with_ascii_ci(s, "_|warning")
        || contains_ascii_ci(s, ".com/")
        || contains_ascii_ci(s, ".net/")
        || contains_ascii_ci(s, ".org/")
        || contains_ascii_ci(s, ".ru/")
        || contains_ascii_ci(s, ".gg/")
        || contains_ascii_ci(s, ".io/")
        || contains_ascii_ci(s, "do-not-share-this")
}

/// Универсальная структурная проверка полей `login` и `pass` на вшитую рекламу,
/// битые кодировки (mojibake / zalgo), куки/токены и ссылки вместо логина/пароля (0 аллокаций).
fn is_ad_field(login: &str, pass: &str) -> bool {
    if login.len() > 128 || pass.len() > 128 {
        return true;
    }
    if has_broken_encoding(login) || has_broken_encoding(pass) {
        return true;
    }
    if contains_ascii_ci(login, "http://")
        || contains_ascii_ci(login, "https://")
        || contains_ascii_ci(pass, "http://")
        || contains_ascii_ci(pass, "https://")
        || looks_like_url_garbage(login)
        || looks_like_url_garbage(pass)
    {
        return true;
    }
    // Если `split_login_pass` разрезал вшитую ссылку прямо по `:` в `https://...` -> login=`... https`, pass=`//...`
    if pass.starts_with("//") {
        let l = login.trim_end();
        let l_bytes = l.as_bytes();
        let ends_ci = |suf: &[u8]| -> bool {
            l_bytes.len() >= suf.len()
                && l_bytes[l_bytes.len() - suf.len()..].eq_ignore_ascii_case(suf)
        };
        if ends_ci(b"https") || ends_ci(b"http") || ends_ci(b"ftp") {
            return true;
        }
    }

    let has_handle = |s: &str| -> bool {
        let bytes = s.as_bytes();
        for (i, &b) in bytes.iter().enumerate() {
            if b == b'@' {
                let prev_sep = i == 0
                    || matches!(
                        bytes[i - 1],
                        b' ' | b'\t' | b'-' | b'|' | b'/' | b'(' | b'['
                    );
                if prev_sep {
                    let after = &s[i + 1..];
                    let handle_len = after
                        .bytes()
                        .take_while(|c| c.is_ascii_alphanumeric() || *c == b'_')
                        .count();
                    if handle_len >= 4 {
                        return true;
                    }
                }
            }
        }
        false
    };
    if has_handle(login) || has_handle(pass) {
        return true;
    }

    if has_banner_repeat(login) || has_banner_repeat(pass) {
        return true;
    }

    // Склеенный многострочный мусор внутри пароля (`Pedro2003:tbcrahul:pqrs@567:/::[fail]`, `...:/:...`)
    if pass.contains(":/:") || (pass.contains("::") && pass.bytes().filter(|&b| b == b':').count() >= 3) {
        return true;
    }

    let spaces = login.bytes().filter(|&b| b == b' ').count();
    if spaces >= 3 {
        return true;
    }

    false
}

/// Проверяет, является ли значение логина или пароля мусорной заглушкой (0 аллокаций).
fn is_placeholder_value(val: &str) -> bool {
    let t = val.trim();
    if t.is_empty() {
        return true;
    }
    // Нерасшифрованные DPAPI-пароли Chrome (`[ENCRYPTED] djEw...`)
    if starts_with_ascii_ci(t, "[encrypted]") || starts_with_ascii_ci(t, "(encrypted)") {
        return true;
    }
    if t.len() > 11 {
        return false;
    }
    let inner = t
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .or_else(|| t.strip_prefix('(').and_then(|s| s.strip_suffix(')')))
        .or_else(|| t.strip_prefix('*').and_then(|s| s.strip_suffix('*')))
        .unwrap_or(t);
    inner.eq_ignore_ascii_case("NOT_SAVED")
        || inner.eq_ignore_ascii_case("UNKNOWN")
        || inner.eq_ignore_ascii_case("EMPTY")
        || inner.eq_ignore_ascii_case("NONE")
        || inner.eq_ignore_ascii_case("NULL")
        || inner.eq_ignore_ascii_case("N/A")
}

/// Классификация логина: почта, число (любой длины — num), либо обычный логин.
pub fn classify_login(login: &str) -> LoginType {
    if let Some(at) = login.find('@') {
        let local = &login[..at];
        let domain = &login[at + 1..];
        if !local.is_empty()
            && !domain.is_empty()
            && domain.contains('.')
            && !login.contains(' ')
        {
            return LoginType::Mail;
        }
    }

    let trimmed = login.trim();
    if !trimmed.is_empty() {
        let mut digits = 0usize;
        let mut valid_num = true;
        for (i, ch) in trimmed.chars().enumerate() {
            if ch.is_ascii_digit() {
                digits += 1;
            } else if (ch == '+' && i == 0) || matches!(ch, '-' | '(' | ')' | ' ') {
                continue;
            } else {
                valid_num = false;
                break;
            }
        }
        if valid_num && digits >= 1 {
            return LoginType::Num;
        }
    }

    LoginType::Log
}

fn scheme_prefix_end(s: &str) -> usize {
    let mut pos = 0usize;
    loop {
        let rest = &s[pos..];
        if let Some(idx) = rest.find("://") {
            let scheme = &rest[..idx];
            if !scheme.is_empty()
                && scheme
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
            {
                pos += idx + 3;
                continue;
            }
        }
        break;
    }
    pos
}

/// Разбивает строку по разделителю, не разрывая начальное `scheme://` (если разделитель пересекается с `://`).
pub fn smart_split<'a>(line: &'a str, delim: &str) -> Vec<&'a str> {
    if delim.is_empty() {
        return vec![line];
    }
    let protect_prefix = "://".contains(delim);
    let start_search = if protect_prefix {
        scheme_prefix_end(line)
    } else {
        0
    };
    let mut out = Vec::new();
    let mut chunk_start = 0usize;
    let mut cursor = start_search;
    while let Some(rel) = line[cursor..].find(delim) {
        let hit = cursor + rel;
        out.push(&line[chunk_start..hit]);
        chunk_start = hit + delim.len();
        cursor = chunk_start;
    }
    out.push(&line[chunk_start..]);
    out
}

/// Пытается автоматически определить разделитель в примере строки (`url<sep>log<sep>pass` или `log<sep>pass`).
pub fn detect_delimiter(sample: &str) -> Option<String> {
    let s = sample.trim();
    if s.len() < 3 {
        return None;
    }

    let multi_candidates = [" -> ", "->", " | ", " : ", "::", "||", ";;", " -- "];
    for &cand in &multi_candidates {
        let parts = smart_split(s, cand);
        if parts.len() == 3 && parts.iter().all(|p| !p.trim().is_empty()) {
            return Some(cand.to_string());
        }
    }
    for &cand in &multi_candidates {
        let parts = smart_split(s, cand);
        if parts.len() == 2 && parts.iter().all(|p| !p.trim().is_empty()) {
            return Some(cand.to_string());
        }
    }

    let single_priority = ['?', ';', '|', ',', '\t', '~', '!', '#', '$', '%', '^', '*', '=', ':'];
    for ch in single_priority {
        let mut buf = [0u8; 4];
        let cand = ch.encode_utf8(&mut buf);
        let parts = smart_split(s, cand);
        if parts.len() == 3 && parts.iter().all(|p| !p.trim().is_empty()) {
            return Some(cand.to_string());
        }
    }
    for ch in single_priority {
        let mut buf = [0u8; 4];
        let cand = ch.encode_utf8(&mut buf);
        let parts = smart_split(s, cand);
        if parts.len() == 2 && parts.iter().all(|p| !p.trim().is_empty()) {
            return Some(cand.to_string());
        }
    }

    let tail = &s[scheme_prefix_end(s)..];
    let mut seen = Vec::new();
    for ch in tail.chars() {
        if !ch.is_alphanumeric()
            && !matches!(ch, '.' | '@' | '/' | '-' | '_' | ' ')
            && !seen.contains(&ch)
        {
            seen.push(ch);
        }
    }
    for ch in seen {
        let mut buf = [0u8; 4];
        let cand = ch.encode_utf8(&mut buf);
        let parts = smart_split(s, cand);
        if parts.len() == 3 && parts.iter().all(|p| !p.trim().is_empty()) {
            return Some(cand.to_string());
        }
    }

    None
}

fn smart_split_limit<'a>(
    line: &'a str,
    delim: &str,
    max_idx: usize,
    merge_tail: bool,
) -> Vec<&'a str> {
    if delim.is_empty() {
        return vec![line];
    }
    let protect_prefix = "://".contains(delim);
    let start_search = if protect_prefix {
        scheme_prefix_end(line)
    } else {
        0
    };
    let mut out = Vec::new();
    let mut chunk_start = 0usize;
    let mut cursor = start_search;
    while let Some(rel) = line[cursor..].find(delim) {
        if merge_tail && out.len() == max_idx {
            break;
        }
        let hit = cursor + rel;
        out.push(&line[chunk_start..hit]);
        chunk_start = hit + delim.len();
        cursor = chunk_start;
    }
    out.push(&line[chunk_start..]);
    out
}

fn is_valid_host(host: &str) -> bool {
    if host.is_empty() || host.contains(' ') || host.contains('\t') || host.contains('@') {
        return false;
    }
    // IPv6 в скобках: [fe80::1]
    if host.starts_with('[') && host.ends_with(']') && host.len() >= 4 {
        return host[1..host.len() - 1]
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.');
    }
    // IPv4
    if host.parse::<Ipv4Addr>().is_ok() {
        return true;
    }
    // localhost
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    // Обычный домен / поддомен / IDN (example.com, panel.example.com, lambo77.移动, สูตรบาคาร่า2025.com)
    if !host.contains('.') || host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return false;
    }
    let has_alpha = host.chars().any(|c| c.is_alphabetic());
    has_alpha
        && host
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

fn looks_like_url(u: &str) -> bool {
    if u.is_empty() || u.contains(' ') || u.contains('\t') {
        return false;
    }
    let rest = if starts_with_ascii_ci(u, "https://") {
        &u[8..]
    } else if starts_with_ascii_ci(u, "http://") {
        &u[7..]
    } else if starts_with_ascii_ci(u, "ftp://") {
        &u[6..]
    } else {
        if u.contains("://") {
            return false;
        }
        u
    };

    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() {
        return false;
    }
    // Убираем возможный :port из authority
    let host = if authority.starts_with('[') {
        if let Some(end_b) = authority.find(']') {
            &authority[..=end_b]
        } else {
            return false;
        }
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        if !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit()) {
            h
        } else {
            authority
        }
    } else {
        authority
    };

    is_valid_host(host)
}

/// Строгий парсер `ip:port:log:pass` (например `14.97.241.91:21:tt_mov07:mds@890`).
fn parse_ip_port_log_pass(line: &str) -> Option<ParsedRecord<'_>> {
    if line.contains("://") {
        return None;
    }
    let mut it = line.splitn(4, ':');
    let ip = it.next()?;
    let port = it.next()?;
    let login = it.next()?;
    let pass = it.next()?;

    if ip.parse::<Ipv4Addr>().is_err() {
        return None;
    }
    let port_num: u16 = port.parse().ok()?;
    if port_num == 0 || login.is_empty() || pass.is_empty() {
        return None;
    }
    // Включаем ip:port как `url`, чтобы format_with(":") выдавал `ip:port:log:pass`
    let ip_port_len = ip.len() + 1 + port.len();
    Some(ParsedRecord {
        url: Some(&line[..ip_port_len]),
        login,
        pass,
        is_ip_port: true,
    })
}

fn split_login_pass(rest: &str, delim: char) -> Option<(&str, &str)> {
    let idx = rest.find(delim)?;
    let login = &rest[..idx];
    let pass = &rest[idx + delim.len_utf8()..];
    if !login.is_empty() && !pass.is_empty() {
        Some((login, pass))
    } else {
        None
    }
}

fn parse_colon_url(line: &str) -> Option<ParsedRecord<'_>> {
    // 1. Сначала проверяем `ip:port:log:pass`
    if let Some(ip_rec) = parse_ip_port_log_pass(line) {
        return Some(ip_rec);
    }

    // 2. Web/FTP URL со схемой http://, https:// или ftp://
    let prefix_end = if starts_with_ascii_ci(line, "https://") {
        8
    } else if starts_with_ascii_ci(line, "http://") {
        7
    } else if starts_with_ascii_ci(line, "ftp://") {
        6
    } else {
        0
    };

    if prefix_end > 0 {
        let bytes = line.as_bytes();
        let mut i = prefix_end;
        let mut in_path = false;
        let mut in_brackets = false;
        let mut split_at = None;

        while i < bytes.len() {
            match bytes[i] {
                b'[' if !in_path => {
                    in_brackets = true;
                    i += 1;
                }
                b']' if in_brackets => {
                    in_brackets = false;
                    i += 1;
                }
                b'/' if !in_brackets => {
                    in_path = true;
                    i += 1;
                }
                b':' if !in_brackets => {
                    if in_path {
                        split_at = Some(i);
                        break;
                    }
                    // Проверяем `:port`: это порт ТОЛЬКО если за ним идут 1..5 цифр,
                    // и ПОСЛЕ порта ещё есть как минимум два поля (`:login:pass` или `/path:login:pass`).
                    let mut j = i + 1;
                    while j < bytes.len() && bytes[j].is_ascii_digit() && j - (i + 1) < 6 {
                        j += 1;
                    }
                    let digits_len = j - (i + 1);
                    if (1..=5).contains(&digits_len) && j < bytes.len() {
                        if bytes[j] == b'/' {
                            // После `/path` должно быть хотя бы два `:` (для `:login:pass`)
                            let tail = &line[j + 1..];
                            if let Some(first_c) = tail.find(':') {
                                if tail[first_c + 1..].contains(':') {
                                    in_path = true;
                                    i = j + 1;
                                    continue;
                                }
                            }
                        } else if bytes[j] == b':' {
                            // После `:port:` должно быть хотя бы ещё одно `:` (для `login:pass`)
                            if line[j + 1..].contains(':') {
                                split_at = Some(j);
                                break;
                            }
                        }
                    }
                    split_at = Some(i);
                    break;
                }
                _ => i += 1,
            }
        }

        let idx = split_at?;
        let url = &line[..idx];
        if !looks_like_url(url) {
            return None;
        }
        let rest = &line[idx + 1..];
        let (login, pass) = split_login_pass(rest, ':')?;
        return Some(ParsedRecord {
            url: Some(url),
            login,
            pass,
            is_ip_port: false,
        });
    }

    // 3. Без схемы: `.domain.com:log:pass`, `//domain.com/path:log:pass`, `domain.com:log:pass`, `log:pass:url`, либо чистые `log:pass`
    if line.contains("://") {
        // Неизвестная схема, не http/https
        return None;
    }

    // Нормализуем ведущие `.` (cookie-домены вроде `.spotify.com:...`) или `//` (`//site.com/path:...`)
    let norm_line = line
        .strip_prefix("//")
        .or_else(|| line.strip_prefix('.'))
        .unwrap_or(line);

    let first = norm_line.find(':')?;
    let p0 = &norm_line[..first];
    let rest = &norm_line[first + 1..];
    if p0.is_empty() || rest.is_empty() {
        return None;
    }

    if looks_like_url(p0) {
        // Проверяем `domain.com:port:login:pass` (например `VPS-908123.ssh.vps1euro.fr:9054:root:58e16c8a`)
        if let Some(c2) = rest.find(':') {
            let port_cand = &rest[..c2];
            let after_port = &rest[c2 + 1..];
            if (1..=5).contains(&port_cand.len())
                && port_cand.bytes().all(|b| b.is_ascii_digit())
                && port_cand.parse::<u16>().is_ok()
                && after_port.contains(':')
            {
                if let Some((login, pass)) = split_login_pass(after_port, ':') {
                    let url_with_port = &norm_line[..first + 1 + c2];
                    return Some(ParsedRecord {
                        url: Some(url_with_port),
                        login,
                        pass,
                        is_ip_port: false,
                    });
                }
            }
        }
        if let Some((login, pass)) = split_login_pass(rest, ':') {
            return Some(ParsedRecord {
                url: Some(p0),
                login,
                pass,
                is_ip_port: false,
            });
        }
    }

    // Проверяем перевёрнутый формат `login:pass:url` (например `84992218487:suksuk123:app.kakawealthk.com/index/user/login.html`)
    if !p0.contains(' ') && !p0.starts_with('*') {
        if let Some((pass_candidate, url_candidate)) = rest.rsplit_once(':') {
            if !pass_candidate.is_empty()
                && !pass_candidate.contains(':')
                && !url_candidate.contains(' ')
                && looks_like_url(url_candidate)
            {
                return Some(ParsedRecord {
                    url: Some(url_candidate),
                    login: p0,
                    pass: pass_candidate,
                    is_ip_port: false,
                });
            }
        }
    }

    // Чистый `log:pass` / `mail:pass` / `num:pass`:
    // отсекаем мусор, ведущие `.`/`/`, текстовые шапки и склеенные строки с несколькими `:` или URL/email внутри пароля.
    if line.starts_with('.')
        || line.starts_with('/')
        || p0.contains(' ')
        || p0.contains('\t')
        || p0.starts_with('*')
        || rest.starts_with(' ')
        || rest.starts_with('\t')
        || rest.contains(':')
        || contains_ascii_ci(rest, "http")
        || contains_ascii_ci(rest, "www.")
        || contains_ascii_ci(rest, ".com")
        || contains_ascii_ci(rest, ".net")
        || contains_ascii_ci(rest, ".org")
    {
        return None;
    }

    Some(ParsedRecord {
        url: None,
        login: p0,
        pass: rest,
        is_ip_port: false,
    })
}

fn parse_pipe(line: &str) -> Option<ParsedRecord<'_>> {
    let first = line.find('|')?;
    let p0 = &line[..first];
    let rest = &line[first + 1..];
    if p0.is_empty() || rest.is_empty() {
        return None;
    }

    if looks_like_url(p0) {
        if let Some((login, pass)) = split_login_pass(rest, '|') {
            return Some(ParsedRecord {
                url: Some(p0),
                login,
                pass,
                is_ip_port: false,
            });
        }
        return None;
    }

    // Без URL: `log|pass`, только если p0 не содержит `://` и пробелов
    if p0.contains("://") || p0.contains(' ') || rest.starts_with(' ') {
        return None;
    }

    Some(ParsedRecord {
        url: None,
        login: p0,
        pass: rest,
        is_ip_port: false,
    })
}

/// Срезает 2-буквенный код страны в начале байтовой строки:
/// - с пробелом (`IN 37.187.101.146:21:...`, `FR vps.host.fr:22:...`)
/// - слитно перед схемой URL (`MAhttps://ftploy.com/:...`, `GBhttp://site.org:...`, `WAandroid://...`)
#[inline]
pub fn strip_country_prefix_bytes(b: &[u8]) -> &[u8] {
    if b.len() > 8 && b[0].is_ascii_uppercase() && b[1].is_ascii_uppercase() {
        // Вариант 1: слитный префикс страны прямо перед https://, http://, ftp://, android://, ios-app://
        let rest_glued = &b[2..];
        if (rest_glued.len() > 8 && rest_glued[..8].eq_ignore_ascii_case(b"https://"))
            || (rest_glued.len() > 7 && rest_glued[..7].eq_ignore_ascii_case(b"http://"))
            || (rest_glued.len() > 6 && rest_glued[..6].eq_ignore_ascii_case(b"ftp://"))
            || (rest_glued.len() > 10 && rest_glued[..10].eq_ignore_ascii_case(b"android://"))
            || (rest_glued.len() > 10 && rest_glued[..10].eq_ignore_ascii_case(b"ios-app://"))
        {
            return rest_glued;
        }
        // Вариант 2: префикс страны через пробел/таб (`EU https://...`, `EU android://...`, `IN 37.187.101.146:21:...`)
        if b[2] == b' ' || b[2] == b'\t' {
            let mut rest = &b[3..];
            while let Some(&c) = rest.first() {
                if c == b' ' || c == b'\t' {
                    rest = &rest[1..];
                } else {
                    break;
                }
            }
            if let Some(colon) = rest.iter().position(|&c| c == b':') {
                let head = &rest[..colon];
                if !head.is_empty()
                    && !head.contains(&b' ')
                    && !head.contains(&b'\t')
                    && (head.contains(&b'.')
                        || head.eq_ignore_ascii_case(b"http")
                        || head.eq_ignore_ascii_case(b"https")
                        || head.eq_ignore_ascii_case(b"ftp")
                        || head.eq_ignore_ascii_case(b"android")
                        || head.eq_ignore_ascii_case(b"ios-app"))
                {
                    return rest;
                }
            }
        }
    }
    b
}

/// Подготавливает сырую строку перед парсингом:
/// 1. Срезает UTF-8 BOM (`\xEF\xBB\xBF`) и ведущие пробелы/табы.
/// 2. ВСЕГДА первым делом срезает 2-буквенный префикс страны (`EU https://...`, `WAandroid://...`, `IN 37.187...`).
/// 3. Убирает NUL-байты и (при `strip_spaces`) все пробелы и табы, без лишних аллокаций на чистых строках.
#[inline]
pub fn clean_raw_line_bytes<'a>(
    mut raw: &'a [u8],
    strip_spaces: bool,
    buf: &'a mut Vec<u8>,
) -> &'a [u8] {
    while let Some(rest) = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        raw = rest;
    }
    let mut start = 0;
    while start < raw.len() && (raw[start] == b' ' || raw[start] == b'\t') {
        start += 1;
    }
    raw = strip_country_prefix_bytes(&raw[start..]);
    let need_clean = raw.contains(&0)
        || (strip_spaces && (raw.contains(&b' ') || raw.contains(&b'\t')));
    if !need_clean {
        return raw;
    }
    buf.clear();
    for &b in raw {
        if b != 0 && (!strip_spaces || (b != b' ' && b != b'\t')) {
            buf.push(b);
        }
    }
    &buf[..]
}

/// Срезает 2-буквенный код страны в начале строки (`IN 37.187.101.146:21:user:pass`, `FR vps.host.fr:22:root:pass`),
/// если после пробела идёт валидный IP/домен/URL с `:`.
fn strip_country_prefix(line: &str) -> &str {
    let b = line.as_bytes();
    let stripped = strip_country_prefix_bytes(b);
    let offset = b.len() - stripped.len();
    &line[offset..]
}

/// Проверяет (0 аллокаций), начинается ли строка с `http://` (после срезания пробелов и 2-буквенного префикса страны).
/// `https://` НЕ считается `http://`.
#[inline]
pub fn is_http_line_bytes(slice: &[u8]) -> bool {
    let mut s = slice;
    while let Some(&b) = s.first() {
        if b == b' ' || b == b'\t' {
            s = &s[1..];
        } else {
            break;
        }
    }
    let s = strip_country_prefix_bytes(s);
    s.len() >= 7 && s[..7].eq_ignore_ascii_case(b"http://")
}

/// Проверяет (0 аллокаций), является ли строка Android-записью (`android://`, `WAandroid://`,
/// `http://android://`, или обфусцированной `BDht2p://and16id://...`).
#[inline]
pub fn is_android_line_bytes(slice: &[u8]) -> bool {
    let mut s = slice;
    while let Some(&b) = s.first() {
        if b == b' ' || b == b'\t' {
            s = &s[1..];
        } else {
            break;
        }
    }
    let s = strip_country_prefix_bytes(s);
    let rest = if s.len() >= 8 && s[..8].eq_ignore_ascii_case(b"https://") {
        &s[8..]
    } else if s.len() >= 7 && s[..7].eq_ignore_ascii_case(b"http://") {
        &s[7..]
    } else {
        s
    };
    if (rest.len() >= 10 && rest[..10].eq_ignore_ascii_case(b"android://"))
        || (rest.len() >= 13 && rest[..13].eq_ignore_ascii_case(b"androidapp://"))
    {
        return true;
    }
    let head = &s[..s.len().min(28)];
    if let Some(pos) = head.windows(6).position(|w| w.eq_ignore_ascii_case(b"://and")) {
        let after = &head[pos + 6..];
        if after.len() >= 4
            && after[0].is_ascii_digit()
            && after.windows(5).any(|w| w.eq_ignore_ascii_case(b"id://"))
        {
            return true;
        }
    }
    false
}

pub fn parse_line_outcome<'a>(
    line: &'a str,
    use_colon: bool,
    use_pipe: bool,
    custom_formats: &[CustomFormat],
) -> ParseOutcome<'a> {
    let line = line.trim_start_matches('\u{feff}');
    let line = strip_country_prefix(line);
    if has_box_drawing(line) || has_broken_encoding(line) || has_junk_scheme(line) || is_ad_line(line) {
        return ParseOutcome::Junk;
    }
    parse_line_outcome_prechecked(line, use_colon, use_pipe, custom_formats)
}

#[inline]
fn parse_line_outcome_prechecked<'a>(
    line: &'a str,
    use_colon: bool,
    use_pipe: bool,
    custom_formats: &[CustomFormat],
) -> ParseOutcome<'a> {

    let validate = |rec: ParsedRecord<'a>| -> ParseOutcome<'a> {
        if rec.login.contains("://")
            || (rec.login.eq_ignore_ascii_case("about") && rec.pass.eq_ignore_ascii_case("blank"))
            || (rec.pass.starts_with("//")
                && rec
                    .login
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')))
            || has_junk_scheme(rec.login)
            || is_placeholder_value(rec.login)
            || is_placeholder_value(rec.pass)
            || is_ad_field(rec.login, rec.pass)
        {
            return ParseOutcome::Junk;
        }
        if let Some(u) = rec.url {
            if !rec.is_ip_port && !looks_like_url(u) {
                return ParseOutcome::Junk;
            }
        }
        ParseOutcome::Valid(rec)
    };

    // 1. Пользовательские форматы
    for fmt in custom_formats {
        if fmt.enabled {
            if let Some(rec) = fmt.parse_line(line) {
                return validate(rec);
            }
        }
    }

    // 2. Сначала `:` (чтобы одиночный `|` внутри пароля не ломал `url:log:pass`)
    if use_colon && line.contains(':') {
        if let Some(rec) = parse_colon_url(line) {
            return validate(rec);
        }
        // Если строка начинается с http:// / https:// / ftp://, но не разобралась (битый хост вроде `https://ul:2:2` или `https://--:wph:wph`) — это Junk
        if starts_with_ascii_ci(line, "https://")
            || starts_with_ascii_ci(line, "http://")
            || starts_with_ascii_ci(line, "ftp://")
        {
            return ParseOutcome::Junk;
        }
    }

    // 3. Затем `|`
    if use_pipe && line.contains('|') {
        if let Some(rec) = parse_pipe(line) {
            return validate(rec);
        }
    }

    ParseOutcome::Unknown
}

pub fn formats_config_path() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            return dir.join("ulp_formats.cfg");
        }
    }
    PathBuf::from("ulp_formats.cfg")
}

fn escape_field(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(ch),
        }
    }
    out
}

fn unescape_field(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('\\') => out.push('\\'),
                Some('t') => out.push('\t'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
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

pub fn parse_custom_formats_str(content: &str) -> Vec<CustomFormat> {
    let mut out = Vec::new();
    for line in content.lines() {
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() != 6 {
            continue;
        }
        let enabled = cols[0] == "1";
        let name = unescape_field(cols[1]);
        let delimiter = unescape_field(cols[2]);
        let url_idx = if cols[3] == "-" {
            None
        } else {
            cols[3].parse::<usize>().ok()
        };
        let Ok(login_idx) = cols[4].parse::<usize>() else {
            continue;
        };
        let Ok(pass_idx) = cols[5].parse::<usize>() else {
            continue;
        };
        if !delimiter.is_empty() {
            out.push(CustomFormat {
                name,
                delimiter,
                url_idx,
                login_idx,
                pass_idx,
                enabled,
            });
        }
    }
    out
}

pub fn serialize_custom_formats_str(formats: &[CustomFormat]) -> String {
    let mut buf = String::new();
    for f in formats {
        let en = if f.enabled { "1" } else { "0" };
        let url_col = match f.url_idx {
            Some(i) => i.to_string(),
            None => "-".into(),
        };
        buf.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\t{}\n",
            en,
            escape_field(&f.name),
            escape_field(&f.delimiter),
            url_col,
            f.login_idx,
            f.pass_idx
        ));
    }
    buf
}

pub fn load_legacy_custom_formats() -> Option<Vec<CustomFormat>> {
    let content = std::fs::read_to_string(formats_config_path()).ok()?;
    Some(parse_custom_formats_str(&content))
}

/// Глобальные пользовательские правила фильтрации (применяются ко всем модулям).
#[derive(Clone, Debug)]
pub struct FilterRules {
    /// Удалять мусорные/несобранные пароли по списку шаблонов.
    pub filter_junk_passwords: bool,
    pub junk_passwords: Vec<String>,
    /// Исключать локальные/приватные IP и `localhost` (127.*, 10.*, 192.168.*, 172.16-31.*, 0.0.0.0, localhost, [::1]).
    pub exclude_local_ips: bool,
    /// Включить фильтрацию по пользовательскому списку IP / масок / CIDR.
    pub exclude_custom_ips: bool,
    /// Пользовательские IP, маски и CIDR-подсети (например `34.0.0.0/8`, `34.*.*.*`, `192.168.*.*`, `1.2.3.4`).
    pub excluded_ip_masks: Vec<String>,
    /// Оставлять только чистые ASCII-строки (отбрасывать любые не-ASCII символы в URL/логине/пароле).
    pub ascii_only: bool,
    /// Исключать строки со ссылками на Telegram (`t.me`, `telegram.me`, `telegram.org`, `telegram.dog`).
    pub exclude_telegram: bool,
    /// Исключать строки, начинающиеся с `http://` (но не `https://`).
    pub exclude_http: bool,
    /// Исключать Android-строки (`android://`, `WAandroid://`, `ht2p://and16id://...`).
    pub exclude_android: bool,
    /// Включить фильтрацию по пользовательскому списку мусорных строк / слов.
    pub exclude_custom_lines: bool,
    /// Пользовательский список мусорных строк / слов (подстрока без учёта регистра или маска с `*`).
    pub excluded_line_patterns: Vec<String>,
    /// Глобально удалять все пробелы и табы из строк во всех модулях.
    pub strip_spaces: bool,
    /// Лимиты длины полей (`0` = без ограничения).
    pub min_login_len: usize,
    pub max_login_len: usize,
    pub min_pass_len: usize,
    pub max_pass_len: usize,
    pub min_url_len: usize,
    pub max_url_len: usize,
}

impl Default for FilterRules {
    fn default() -> Self {
        Self {
            filter_junk_passwords: true,
            junk_passwords: Self::default_junk_passwords(),
            exclude_local_ips: false,
            exclude_custom_ips: false,
            excluded_ip_masks: Vec::new(),
            ascii_only: false,
            exclude_telegram: false,
            exclude_http: false,
            exclude_android: false,
            exclude_custom_lines: false,
            excluded_line_patterns: Vec::new(),
            strip_spaces: false,
            min_login_len: 0,
            max_login_len: 0,
            min_pass_len: 0,
            max_pass_len: 0,
            min_url_len: 0,
            max_url_len: 0,
        }
    }
}

impl FilterRules {
    pub fn default_junk_passwords() -> Vec<String> {
        vec![
            "NOT_SAVED".into(),
            "UNKNOWN".into(),
            "EMPTY".into(),
            "[EMPTY]".into(),
            "(empty)".into(),
            "NONE".into(),
            "*none*".into(),
            "NULL".into(),
            "N/A".into(),
            "[ENCRYPTED]*".into(),
            "(ENCRYPTED)*".into(),
            "[fail*".into(),
        ]
    }

    /// Сверхбыстрая проверка (0 аллокаций) сырой байтовой строки на `exclude_http` / `exclude_android` / `exclude_custom_lines`.
    #[inline]
    pub fn should_exclude_raw_line(&self, slice: &[u8]) -> bool {
        (self.exclude_http && is_http_line_bytes(slice))
            || (self.exclude_android && is_android_line_bytes(slice))
            || (self.exclude_custom_lines
                && !self.excluded_line_patterns.is_empty()
                && matches_custom_line_patterns(slice, &self.excluded_line_patterns))
    }

    /// Быстрая проверка (0 аллокаций), должна ли валидная запись быть исключена глобальными правилами.
    pub fn should_exclude_record(&self, rec: &ParsedRecord<'_>) -> bool {
        if let Some(u) = rec.url {
            if self.exclude_http && is_http_line_bytes(u.as_bytes()) {
                return true;
            }
            if self.exclude_android && is_android_line_bytes(u.as_bytes()) {
                return true;
            }
        }
        if self.min_login_len > 0 && rec.login.len() < self.min_login_len {
            return true;
        }
        if self.max_login_len > 0 && rec.login.len() > self.max_login_len {
            return true;
        }
        if self.min_pass_len > 0 && rec.pass.len() < self.min_pass_len {
            return true;
        }
        if self.max_pass_len > 0 && rec.pass.len() > self.max_pass_len {
            return true;
        }
        if let Some(u) = rec.url {
            if self.min_url_len > 0 && u.len() < self.min_url_len {
                return true;
            }
            if self.max_url_len > 0 && u.len() > self.max_url_len {
                return true;
            }
        }

        if self.ascii_only {
            if !rec.login.is_ascii()
                || !rec.pass.is_ascii()
                || rec.url.is_some_and(|u| !u.is_ascii())
            {
                return true;
            }
        }

        if self.exclude_telegram {
            let has_tg = |s: &str| -> bool {
                contains_ascii_ci(s, "t.me/")
                    || contains_ascii_ci(s, "telegram.me")
                    || contains_ascii_ci(s, "telegram.org")
                    || contains_ascii_ci(s, "telegram.dog")
            };
            if rec.url.is_some_and(|u| {
                let h = extract_url_host(u);
                h.eq_ignore_ascii_case("t.me")
                    || h.eq_ignore_ascii_case("telegram.me")
                    || h.eq_ignore_ascii_case("telegram.org")
                    || h.eq_ignore_ascii_case("telegram.dog")
                    || ends_with_ascii_ci(h, ".t.me")
                    || ends_with_ascii_ci(h, ".telegram.org")
                    || has_tg(u)
            }) || has_tg(rec.login)
                || has_tg(rec.pass)
            {
                return true;
            }
        }

        if self.filter_junk_passwords && !self.junk_passwords.is_empty() {
            let p = rec.pass.trim();
            let l = rec.login.trim();
            let p_tail = p.rsplit(':').next().unwrap_or(p).trim();
            for pat in &self.junk_passwords {
                let pat = pat.trim();
                if pat.is_empty() {
                    continue;
                }
                if wildcard_match_ascii_ci(pat, p)
                    || wildcard_match_ascii_ci(pat, l)
                    || (p_tail.len() != p.len() && wildcard_match_ascii_ci(pat, p_tail))
                {
                    return true;
                }
            }
        }

        let check_custom = self.exclude_custom_ips && !self.excluded_ip_masks.is_empty();
        if (self.exclude_local_ips || check_custom) && rec.url.is_some() {
            let url = rec.url.unwrap();
            let host = extract_url_host(url);
            if !host.is_empty() {
                if self.exclude_local_ips && is_local_host(host) {
                    return true;
                }
                if check_custom {
                    let mut parsed_ip: Option<Option<Ipv4Addr>> = None;
                    for mask in &self.excluded_ip_masks {
                        let mask = mask.trim();
                        if mask.is_empty() {
                            continue;
                        }
                        if mask.contains('/') {
                            let ip_opt =
                                *parsed_ip.get_or_insert_with(|| host.parse::<Ipv4Addr>().ok());
                            if let Some(ip) = ip_opt {
                                if ipv4_matches_cidr(ip, mask) {
                                    return true;
                                }
                            }
                        } else if wildcard_match_ascii_ci(mask, host) {
                            return true;
                        }
                    }
                }
            }
        }

        false
    }
}

/// Проверяет попадание IPv4-адреса в CIDR-подсеть (например `34.0.0.0/8`, `192.168.0.0/16`, `1.2.3.4/32`).
pub fn ipv4_matches_cidr(ip: Ipv4Addr, cidr: &str) -> bool {
    let Some((net_str, prefix_str)) = cidr.split_once('/') else {
        return false;
    };
    let Ok(net) = net_str.trim().parse::<Ipv4Addr>() else {
        return false;
    };
    let Ok(prefix) = prefix_str.trim().parse::<u32>() else {
        return false;
    };
    if prefix > 32 {
        return false;
    }
    let mask: u32 = if prefix == 0 {
        0
    } else {
        !0u32 << (32 - prefix)
    };
    (u32::from(ip) & mask) == (u32::from(net) & mask)
}

fn extract_url_host(url: &str) -> &str {
    let rest = if starts_with_ascii_ci(url, "https://") {
        &url[8..]
    } else if starts_with_ascii_ci(url, "http://") {
        &url[7..]
    } else {
        url
    };
    let rest = rest.strip_prefix("//").unwrap_or(rest);
    if rest.starts_with('[') {
        if let Some(end) = rest.find(']') {
            return &rest[..=end];
        }
    }
    let end = rest.find(['/', '?', '#', ':']).unwrap_or(rest.len());
    rest[..end].trim_end_matches('.')
}

/// Проверяет локальные / приватные / dev IP-адреса и `localhost`.
pub fn is_local_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost")
        || host.eq_ignore_ascii_case("[::1]")
        || host.eq_ignore_ascii_case("[::]")
        || (host.len() > 6
            && host.as_bytes()[host.len() - 6..].eq_ignore_ascii_case(b".local"))
        || (host.len() > 10
            && host.as_bytes()[host.len() - 10..].eq_ignore_ascii_case(b".localhost"))
        || starts_with_ascii_ci(host, "[fe80:")
        || starts_with_ascii_ci(host, "[fc")
        || starts_with_ascii_ci(host, "[fd")
    {
        return true;
    }
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        let [a, b, _, _] = ip.octets();
        return a == 127
            || a == 10
            || a == 0
            || (a == 192 && b == 168)
            || (a == 172 && (16..=31).contains(&b))
            || (a == 169 && b == 254);
    }
    false
}

/// Быстрый регистронезависимый glob-матчер с поддержкой `*` (0 аллокаций).
/// Пример: `192.168.*.*`, `127.*`, `[ENCRYPTED]*`, `*none*`.
#[inline]
pub fn wildcard_match_ascii_ci(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    if let Some(&p0) = p.first() {
        if p0 != b'*' {
            if t.is_empty() || !p0.eq_ignore_ascii_case(&t[0]) {
                return false;
            }
        }
    }
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti: usize = 0;

    while ti < t.len() {
        if pi < p.len() && p[pi] == b'*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if pi < p.len() && p[pi].eq_ignore_ascii_case(&t[ti]) {
            pi += 1;
            ti += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

/// Проверяет, совпадает ли начало сырой строки (после срезания пробелов и 2-буквенного префикса страны)
/// с одним из пользовательских префиксов мусорных строк (без учёта регистра, 0 аллокаций).
/// Шаблон без `*` проверяется строго по началу строки (`android://`, `http://`, `https://example.com`),
/// шаблон с `*` — как glob-маска.
#[inline]
pub fn matches_custom_line_patterns(slice: &[u8], patterns: &[String]) -> bool {
    if patterns.is_empty() {
        return false;
    }
    let mut s = slice;
    while let Some(&b) = s.first() {
        if b == b' ' || b == b'\t' {
            s = &s[1..];
        } else {
            break;
        }
    }
    let s = strip_country_prefix_bytes(s);
    let mut as_str: Option<&str> = None;
    for pat in patterns {
        let p = pat.trim();
        if p.is_empty() {
            continue;
        }
        if p.contains('*') {
            let st = *as_str.get_or_insert_with(|| std::str::from_utf8(s).unwrap_or(""));
            if !st.is_empty() && wildcard_match_ascii_ci(p, st) {
                return true;
            }
        } else {
            let pb = p.as_bytes();
            if s.len() >= pb.len() && s[..pb.len()].eq_ignore_ascii_case(pb) {
                return true;
            }
        }
    }
    false
}

pub fn rules_config_path() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            return dir.join("ulp_rules.cfg");
        }
    }
    PathBuf::from("ulp_rules.cfg")
}

pub fn parse_filter_rules_str(content: &str) -> FilterRules {
    let mut rules = FilterRules::default();
    let mut has_custom_junk = false;
    let mut has_exclude_custom_ips_key = false;
    let mut has_exclude_custom_lines_key = false;
    let mut loaded_junk = Vec::new();
    let mut loaded_ips = Vec::new();
    let mut loaded_lines = Vec::new();

    for line in content.lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let v = v.trim();
        match k.trim() {
            "filter_junk_passwords" => rules.filter_junk_passwords = v == "1",
            "exclude_local_ips" => rules.exclude_local_ips = v == "1",
            "exclude_custom_ips" => {
                rules.exclude_custom_ips = v == "1";
                has_exclude_custom_ips_key = true;
            }
            "ascii_only" => rules.ascii_only = v == "1",
            "exclude_telegram" => rules.exclude_telegram = v == "1",
            "exclude_http" => rules.exclude_http = v == "1",
            "exclude_android" => rules.exclude_android = v == "1",
            "exclude_custom_lines" => {
                rules.exclude_custom_lines = v == "1";
                has_exclude_custom_lines_key = true;
            }
            "strip_spaces" => rules.strip_spaces = v == "1",
            "min_login_len" => rules.min_login_len = v.parse().unwrap_or(0),
            "max_login_len" => rules.max_login_len = v.parse().unwrap_or(0),
            "min_pass_len" => rules.min_pass_len = v.parse().unwrap_or(0),
            "max_pass_len" => rules.max_pass_len = v.parse().unwrap_or(0),
            "min_url_len" => rules.min_url_len = v.parse().unwrap_or(0),
            "max_url_len" => rules.max_url_len = v.parse().unwrap_or(0),
            "junk_list_set" => has_custom_junk = v == "1",
            "junk" if !v.is_empty() => loaded_junk.push(v.to_string()),
            "ip_mask" if !v.is_empty() => loaded_ips.push(v.to_string()),
            "junk_line" if !v.is_empty() => loaded_lines.push(v.to_string()),
            _ => {}
        }
    }
    if has_custom_junk {
        rules.junk_passwords = loaded_junk;
    }
    if !has_exclude_custom_ips_key && !loaded_ips.is_empty() {
        rules.exclude_custom_ips = true;
    }
    if !has_exclude_custom_lines_key && !loaded_lines.is_empty() {
        rules.exclude_custom_lines = true;
    }
    rules.excluded_ip_masks = loaded_ips;
    rules.excluded_line_patterns = loaded_lines;
    rules
}

pub fn serialize_filter_rules_str(rules: &FilterRules) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "filter_junk_passwords={}\n",
        if rules.filter_junk_passwords { "1" } else { "0" }
    ));
    out.push_str(&format!(
        "exclude_local_ips={}\n",
        if rules.exclude_local_ips { "1" } else { "0" }
    ));
    out.push_str(&format!(
        "exclude_custom_ips={}\n",
        if rules.exclude_custom_ips { "1" } else { "0" }
    ));
    out.push_str(&format!(
        "ascii_only={}\n",
        if rules.ascii_only { "1" } else { "0" }
    ));
    out.push_str(&format!(
        "exclude_telegram={}\n",
        if rules.exclude_telegram { "1" } else { "0" }
    ));
    out.push_str(&format!(
        "exclude_http={}\n",
        if rules.exclude_http { "1" } else { "0" }
    ));
    out.push_str(&format!(
        "exclude_android={}\n",
        if rules.exclude_android { "1" } else { "0" }
    ));
    out.push_str(&format!(
        "exclude_custom_lines={}\n",
        if rules.exclude_custom_lines { "1" } else { "0" }
    ));
    out.push_str(&format!(
        "strip_spaces={}\n",
        if rules.strip_spaces { "1" } else { "0" }
    ));
    out.push_str(&format!("min_login_len={}\n", rules.min_login_len));
    out.push_str(&format!("max_login_len={}\n", rules.max_login_len));
    out.push_str(&format!("min_pass_len={}\n", rules.min_pass_len));
    out.push_str(&format!("max_pass_len={}\n", rules.max_pass_len));
    out.push_str(&format!("min_url_len={}\n", rules.min_url_len));
    out.push_str(&format!("max_url_len={}\n", rules.max_url_len));
    out.push_str("junk_list_set=1\n");
    for j in &rules.junk_passwords {
        let t = j.trim();
        if !t.is_empty() {
            out.push_str(&format!("junk={t}\n"));
        }
    }
    for m in &rules.excluded_ip_masks {
        let t = m.trim();
        if !t.is_empty() {
            out.push_str(&format!("ip_mask={t}\n"));
        }
    }
    for p in &rules.excluded_line_patterns {
        let t = p.trim();
        if !t.is_empty() {
            out.push_str(&format!("junk_line={t}\n"));
        }
    }
    out
}

pub fn load_legacy_filter_rules() -> Option<FilterRules> {
    let content = std::fs::read_to_string(rules_config_path()).ok()?;
    Some(parse_filter_rules_str(&content))
}

// =============================================================================
// Адаптивный дедупликатор (`AdaptiveHashSet`) для работы с миллиардами строк:
// - До порога по RAM (`exact_limit`, ~90 млн на 16 ГБ ПК): точный 256-шардовый `HashSet<u64>`
//   с поворотом `rotate_left(8)` для корректного SIMD-тега h2 в hashbrown.
// - При превышении порога: однократный перенос всех хешей в кэш-линейный Blocked Bloom Filter
//   фиксированного размера (1 ГБ на 16 ГБ ПК, 2 ГБ на 32+ ГБ ПК) и немедленное освобождение HashSet.
//   Дальше RAM строго постоянна, без rehash, без свопа и без фризов даже на 1–5+ млрд строк.
// =============================================================================

#[cfg(windows)]
fn total_physical_ram_bytes() -> u64 {
    #[repr(C)]
    struct MemoryStatusEx {
        dw_length: u32,
        dw_memory_load: u32,
        ull_total_phys: u64,
        ull_avail_phys: u64,
        ull_total_page_file: u64,
        ull_avail_page_file: u64,
        ull_total_virtual: u64,
        ull_avail_virtual: u64,
        ull_avail_extended_virtual: u64,
    }
    extern "system" {
        fn GlobalMemoryStatusEx(lpBuffer: *mut MemoryStatusEx) -> i32;
    }
    let mut st = MemoryStatusEx {
        dw_length: std::mem::size_of::<MemoryStatusEx>() as u32,
        dw_memory_load: 0,
        ull_total_phys: 0,
        ull_avail_phys: 0,
        ull_total_page_file: 0,
        ull_avail_page_file: 0,
        ull_total_virtual: 0,
        ull_avail_virtual: 0,
        ull_avail_extended_virtual: 0,
    };
    unsafe {
        if GlobalMemoryStatusEx(&mut st) != 0 && st.ull_total_phys > 0 {
            return st.ull_total_phys;
        }
    }
    16u64 * 1024 * 1024 * 1024
}

#[cfg(not(windows))]
fn total_physical_ram_bytes() -> u64 {
    16u64 * 1024 * 1024 * 1024
}

#[derive(Default)]
struct RotatedIdentityHasher(u64);
impl std::hash::Hasher for RotatedIdentityHasher {
    #[inline]
    fn write(&mut self, _bytes: &[u8]) {}
    #[inline]
    fn write_u64(&mut self, i: u64) {
        // Верхние 8 бит уже использованы для выбора шарда (0..255).
        // Поворот отдаёт hashbrown 7 независимых бит для SIMD-тега h2.
        self.0 = i.rotate_left(8);
    }
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }
}

#[derive(Default, Clone, Copy)]
struct RotatedIdentityBuildHasher;
impl std::hash::BuildHasher for RotatedIdentityBuildHasher {
    type Hasher = RotatedIdentityHasher;
    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        RotatedIdentityHasher(0)
    }
}

struct BlockedBloom {
    blocks: Vec<[u64; 8]>,
    mask: usize,
}

impl BlockedBloom {
    fn new(size_bytes: usize) -> Self {
        let num_blocks = (size_bytes / 64).max(1024).next_power_of_two();
        Self {
            blocks: vec![[0u64; 8]; num_blocks],
            mask: num_blocks - 1,
        }
    }

    #[inline]
    fn bits(h: u64) -> [usize; 6] {
        let h2 = h.rotate_right(32).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        [
            ((h >> 32) as usize) & 511,
            ((h >> 41) as usize) & 511,
            ((h >> 50) as usize) & 511,
            (h2 as usize) & 511,
            ((h2 >> 9) as usize) & 511,
            ((h2 >> 18) as usize) & 511,
        ]
    }

    #[inline]
    fn insert(&mut self, h: u64) -> bool {
        let blk = &mut self.blocks[(h as usize) & self.mask];
        let mut all_set = true;
        for bit in Self::bits(h) {
            let w = bit >> 6;
            let m = 1u64 << (bit & 63);
            if (blk[w] & m) == 0 {
                all_set = false;
                blk[w] |= m;
            }
        }
        !all_set
    }

    #[inline]
    fn contains(&self, h: u64) -> bool {
        let blk = &self.blocks[(h as usize) & self.mask];
        for bit in Self::bits(h) {
            let w = bit >> 6;
            let m = 1u64 << (bit & 63);
            if (blk[w] & m) == 0 {
                return false;
            }
        }
        true
    }
}

enum AdaptiveInner {
    Exact {
        shards: Vec<std::collections::HashSet<u64, RotatedIdentityBuildHasher>>,
        count: usize,
        limit: usize,
        bloom_bytes: usize,
    },
    Bloom(BlockedBloom),
}

pub struct AdaptiveHashSet {
    inner: AdaptiveInner,
}

impl AdaptiveHashSet {
    pub fn new() -> Self {
        let ram = total_physical_ram_bytes();
        let gb = 1024u64 * 1024 * 1024;
        let (limit, bloom_bytes) = if ram >= 28 * gb {
            (150_000_000usize, 2usize << 30)
        } else if ram >= 12 * gb {
            (90_000_000usize, 1usize << 30)
        } else if ram >= 6 * gb {
            (45_000_000usize, 512usize << 20)
        } else {
            (20_000_000usize, 256usize << 20)
        };
        Self::with_limits(limit, bloom_bytes)
    }

    pub fn with_limits(exact_limit: usize, bloom_bytes: usize) -> Self {
        let mut shards = Vec::with_capacity(256);
        for _ in 0..256 {
            shards.push(std::collections::HashSet::with_hasher(
                RotatedIdentityBuildHasher,
            ));
        }
        Self {
            inner: AdaptiveInner::Exact {
                shards,
                count: 0,
                limit: exact_limit.max(1024),
                bloom_bytes: bloom_bytes.max(64 * 1024),
            },
        }
    }

    #[inline]
    pub fn insert(&mut self, hash: u64) -> bool {
        match &mut self.inner {
            AdaptiveInner::Exact {
                shards,
                count,
                limit,
                ..
            } => {
                let idx = (hash >> 56) as usize;
                if shards[idx].insert(hash) {
                    *count += 1;
                    if *count >= *limit {
                        self.promote_to_bloom();
                    }
                    true
                } else {
                    false
                }
            }
            AdaptiveInner::Bloom(bloom) => bloom.insert(hash),
        }
    }

    #[inline]
    pub fn contains(&self, hash: u64) -> bool {
        match &self.inner {
            AdaptiveInner::Exact { shards, .. } => {
                let idx = (hash >> 56) as usize;
                shards[idx].contains(&hash)
            }
            AdaptiveInner::Bloom(bloom) => bloom.contains(hash),
        }
    }

    #[cfg(test)]
    pub fn is_bloom(&self) -> bool {
        matches!(self.inner, AdaptiveInner::Bloom(_))
    }

    #[cold]
    fn promote_to_bloom(&mut self) {
        let AdaptiveInner::Exact {
            shards,
            bloom_bytes,
            ..
        } = &mut self.inner
        else {
            return;
        };
        let mut bloom = BlockedBloom::new(*bloom_bytes);
        let old_shards = std::mem::take(shards);
        for shard in &old_shards {
            for &h in shard {
                bloom.insert(h);
            }
        }
        self.inner = AdaptiveInner::Bloom(bloom);
        // Освобождаем старые шарды в фоне, чтобы не было паузы на dealloc
        std::thread::spawn(move || drop(old_shards));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_real_edge_cases() {
        // Порт + логин + пароль
        let ParseOutcome::Valid(r1) =
            parse_line_outcome("http://localhost:2018:sailasultana:popi1234", true, true, &[])
        else {
            panic!("r1");
        };
        assert_eq!(r1.url, Some("http://localhost:2018"));
        assert_eq!(r1.login, "sailasultana");
        assert_eq!(r1.pass, "popi1234");
        assert_eq!(r1.kind(), RecordKind::UrlLogPass);

        // Короткий числовой логин НЕ должен приниматься за порт
        let ParseOutcome::Valid(r2) =
            parse_line_outcome("https://tirangaapk.com:114:kshatriya9009", true, true, &[])
        else {
            panic!("r2");
        };
        assert_eq!(r2.url, Some("https://tirangaapk.com"));
        assert_eq!(r2.login, "114");
        assert_eq!(r2.pass, "kshatriya9009");
        assert_eq!(r2.kind(), RecordKind::UrlNumPass);

        // Двоеточие внутри пароля
        let ParseOutcome::Valid(r3) = parse_line_outcome(
            "https://www.tribal.mp.gov.in/mptaas/PasswordForget/SubmitUserIDPID:PR1002619026:Ram:@1234",
            true,
            true,
            &[],
        ) else {
            panic!("r3");
        };
        assert_eq!(r3.login, "PR1002619026");
        assert_eq!(r3.pass, "Ram:@1234");
        assert_eq!(r3.kind(), RecordKind::UrlLogPass);

        // Символ | внутри пароля не должен ломать url:mail:pass
        let ParseOutcome::Valid(r4) = parse_line_outcome(
            "https://www.tiktok.com/pt-BR/:bejemi9652@luckfeed.com:4bJqm4|e\\SD4&KS",
            true,
            true,
            &[],
        ) else {
            panic!("r4");
        };
        assert_eq!(r4.kind(), RecordKind::UrlMailPass);
        assert_eq!(r4.pass, "4bJqm4|e\\SD4&KS");

        // IPv6 в скобках
        let ParseOutcome::Valid(r5) = parse_line_outcome(
            "http://[fe80::162f:fdff:fe00:c62d]/doc/page/login.asp:admin:Fuckoff7869",
            true,
            true,
            &[],
        ) else {
            panic!("r5");
        };
        assert_eq!(r5.login, "admin");
        assert_eq!(r5.kind(), RecordKind::UrlLogPass);

        // ip:port:log:pass
        let ParseOutcome::Valid(r6) =
            parse_line_outcome("14.97.241.91:21:tt_mov07:mds@890", true, true, &[])
        else {
            panic!("r6");
        };
        assert_eq!(r6.kind(), RecordKind::IpPortLogPass);
        assert_eq!(r6.url, Some("14.97.241.91:21"));
        assert_eq!(r6.login, "tt_mov07");
        assert_eq!(r6.pass, "mds@890");

        // Перевёрнутый num:pass:url -> нормализуется в url:num:pass
        let ParseOutcome::Valid(r7) = parse_line_outcome(
            "84992218487:suksuk123:app.kakawealthk.com/index/user/login.html",
            true,
            true,
            &[],
        ) else {
            panic!("r7");
        };
        assert_eq!(r7.kind(), RecordKind::UrlNumPass);
        assert_eq!(r7.url, Some("app.kakawealthk.com/index/user/login.html"));
        assert_eq!(r7.login, "84992218487");
        assert_eq!(r7.pass, "suksuk123");

        // Cookie-домен с ведущей точкой -> нормализуется в url:mail:pass
        let ParseOutcome::Valid(r8) = parse_line_outcome(
            ".spotify.com:eligreen3456789@gmail.com:doodle2005",
            true,
            true,
            &[],
        ) else {
            panic!("r8");
        };
        assert_eq!(r8.kind(), RecordKind::UrlMailPass);
        assert_eq!(r8.url, Some("spotify.com"));

        // Склеенная мусорная строка не должна попадать в mail:pass
        assert_eq!(
            parse_line_outcome(
                "pany.k59spvl@utb.edu.vn:Pa140199:huysopcop33@gmail.com:0962678181Huy@",
                true,
                true,
                &[],
            ),
            ParseOutcome::Unknown
        );
    }

    #[test]
    fn filters_junk_ads_android_and_box_drawing() {
        // 2-буквенный префикс страны срезается первым делом (и слитно, и через пробел, даже при strip_spaces=false)
        let mut tmp_buf = Vec::new();
        assert_eq!(
            clean_raw_line_bytes(b"EU https://example.com/login:u:p", false, &mut tmp_buf),
            b"https://example.com/login:u:p"
        );
        assert_eq!(
            clean_raw_line_bytes(b"EU android://abc==@com.app/:u:p", false, &mut tmp_buf),
            b"android://abc==@com.app/:u:p"
        );
        assert_eq!(
            clean_raw_line_bytes(b"WAandroid://abc==@com.app/:user@mail.com:pass", false, &mut tmp_buf),
            b"android://abc==@com.app/:user@mail.com:pass"
        );
        assert!(is_android_line_bytes(b"android://abc==@com.app/:user@mail.com:pass"));
        assert!(is_android_line_bytes(b"WAandroid://abc==@com.app/:user@mail.com:pass"));
        assert!(is_android_line_bytes(b"BDht2p://and16id://abc==@c95.instagram.android/:01720:pass"));
        assert!(!is_android_line_bytes(b"https://android.com/login:user:pass"));

        assert!(is_http_line_bytes(b"http://example.com/login:user:pass"));
        assert!(is_http_line_bytes(b"GBhttp://example.com/login:user:pass"));
        assert!(!is_http_line_bytes(b"https://example.com/login:user:pass"));

        let mut rules = FilterRules::default();
        rules.exclude_android = true;
        rules.exclude_http = true;
        rules.exclude_custom_lines = true;
        rules.excluded_line_patterns = vec!["https://example.com".into(), "*bad_tag*".into()];
        assert!(rules.should_exclude_raw_line(b"WAandroid://abc==@com.app/:u:p"));
        assert!(rules.should_exclude_raw_line(b"http://site.org:u:p"));
        assert!(rules.should_exclude_raw_line(b"https://example.com/login:u:p"));
        assert!(rules.should_exclude_raw_line(b"MAhttps://example.com/login:u:p"));
        assert!(!rules.should_exclude_raw_line(b"https://other.org/ref=https://example.com:u:p"));
        assert!(rules.should_exclude_raw_line(b"https://site.org:user:123_BAD_TAG_456"));
        assert!(!rules.should_exclude_raw_line(b"https://site.org:u:p"));
        assert_eq!(
            parse_line_outcome("https://║╔╗║──────────║╔═╗║║─║║ /completesignup:c8NAFg", true, true, &[]),
            ParseOutcome::Junk
        );
        assert_eq!(
            parse_line_outcome("Coordinator: @logslead", true, true, &[]),
            ParseOutcome::Junk
        );
        assert_eq!(
            parse_line_outcome("Cloud telegram site: https://russia34.eth (Use Brave brouser)", true, true, &[]),
            ParseOutcome::Junk
        );
        assert_eq!(
            parse_line_outcome("https://site.com/:NOT_SAVED:123456", true, true, &[]),
            ParseOutcome::Junk
        );
        assert_eq!(
            parse_line_outcome("https://site.com/:user@mail.com:(empty)", true, true, &[]),
            ParseOutcome::Junk
        );
        assert_eq!(
            parse_line_outcome("https://site.com/:D1r3c7_L1nk_ @clou_d123:bHXTmFkAjW", true, true, &[]),
            ParseOutcome::Junk
        );
        // Вшитая реклама со ссылкой в поле логина (разрезанная на `:` в `https://`)
        assert_eq!(
            parse_line_outcome(
                "https://www.linkedin.com/:D1r3c7_L1nk_ https://russia34link.eth(--Use-brouser-Brave--):dX2y6YnmKS",
                true,
                true,
                &[],
            ),
            ParseOutcome::Junk
        );
        // Нерасшифрованный DPAPI пароль Chrome
        assert_eq!(
            parse_line_outcome(
                "https://livepix.gg/abrir-conta:lourencofilho:[ENCRYPTED] djEwWrhChaDNqIw3XNBJcdi==",
                true,
                true,
                &[],
            ),
            ParseOutcome::Junk
        );
        // Фейк-URL со small-caps и пробелами в хосте
        assert_eq!(
            parse_line_outcome(
                "https://Aᴅᴍɪɴ - @logslead        /idx1:1199902276:PjcVUMAawX",
                true,
                true,
                &[],
            ),
            ParseOutcome::Junk
        );
        // Системная схема chrome:// и баннер со звёздочками
        assert_eq!(
            parse_line_outcome("chrome://FirefoxAccounts:51588b26:pogon122014", true, true, &[]),
            ParseOutcome::Junk
        );
        assert_eq!(
            parse_line_outcome("* New user here:                          *", true, true, &[]),
            ParseOutcome::Junk
        );

        // Префикс страны `IN 37.187.101.146:21:user:pass` -> чистый ip:port:log:pass
        let ParseOutcome::Valid(r_ip) = parse_line_outcome(
            "IN 37.187.101.146:21:MAMBO_ANIM_2D:ZVQ6mH",
            true,
            true,
            &[],
        ) else {
            panic!("country prefix ip:port");
        };
        assert_eq!(r_ip.url, Some("37.187.101.146:21"));
        assert_eq!(r_ip.login, "MAMBO_ANIM_2D");
        assert_eq!(r_ip.pass, "ZVQ6mH");
        assert_eq!(r_ip.kind(), RecordKind::IpPortLogPass);

        // Префикс страны `FR domain:port:root:pass` -> чистый url:log:pass
        let ParseOutcome::Valid(r_host) = parse_line_outcome(
            "FR VPS-908123.ssh.vps1euro.fr:9054:root:58e16c8a",
            true,
            true,
            &[],
        ) else {
            panic!("country prefix domain:port");
        };
        assert_eq!(r_host.url, Some("VPS-908123.ssh.vps1euro.fr:9054"));
        assert_eq!(r_host.login, "root");
        assert_eq!(r_host.pass, "58e16c8a");
        assert_eq!(r_host.kind(), RecordKind::UrlLogPass);

        // Нормализация `example.com:log:pass` -> `https://example.com:log:pass`,
        // но `http://`, IP и `localhost` не трогаются
        let mut buf_a = Vec::new();
        let mut buf_b = Vec::new();
        if let ParseOutcome::Valid(a) = parse_line_outcome("example.com:log:pass", true, true, &[]) {
            a.write_colon_line_opts(&mut buf_a, false);
        }
        if let ParseOutcome::Valid(b) =
            parse_line_outcome("https://example.com:log:pass", true, true, &[])
        {
            b.write_colon_line_opts(&mut buf_b, false);
        }
        assert_eq!(buf_a, b"https://example.com:log:pass");
        assert_eq!(buf_a, buf_b);

        let mut buf_http = Vec::new();
        if let ParseOutcome::Valid(h) =
            parse_line_outcome("http://example.com:log:pass", true, true, &[])
        {
            h.write_colon_line_opts(&mut buf_http, false);
        }
        assert_eq!(buf_http, b"http://example.com:log:pass");

        let mut buf_ip = Vec::new();
        if let ParseOutcome::Valid(ip) =
            parse_line_outcome("192.168.1.1:22:root:pass", true, true, &[])
        {
            ip.write_colon_line_opts(&mut buf_ip, false);
        }
        assert_eq!(buf_ip, b"192.168.1.1:22:root:pass");
    }

    #[test]
    fn parses_custom_question_format() {
        let fmt = CustomFormat {
            name: "Формат ?".into(),
            delimiter: "?".into(),
            url_idx: Some(0),
            login_idx: 1,
            pass_idx: 2,
            enabled: true,
        };
        let ParseOutcome::Valid(rec) =
            parse_line_outcome("https://example.com/?logn?passworsd", true, true, &[fmt])
        else {
            panic!("custom");
        };
        assert_eq!(rec.url, Some("https://example.com/"));
        assert_eq!(rec.login, "logn");
        assert_eq!(rec.pass, "passworsd");
        assert_eq!(rec.kind(), RecordKind::UrlLogPass);
    }

    #[test]
    fn detects_delimiters_automatically() {
        assert_eq!(
            detect_delimiter("https://example.com/?logn?passworsd").as_deref(),
            Some("?")
        );
        assert_eq!(
            detect_delimiter("https://site.com;user@example.com;pass123").as_deref(),
            Some(";")
        );
        assert_eq!(
            detect_delimiter("https://site.com->user->pass123").as_deref(),
            Some("->")
        );
        assert_eq!(detect_delimiter("justsingleword"), None);
    }

    #[test]
    fn filter_rules_match_custom_junk_and_ip_masks() {
        let mut rules = FilterRules::default();
        rules.junk_passwords.push("NO_PASS".into());
        rules.exclude_local_ips = true;
        rules.exclude_custom_ips = true;
        rules.excluded_ip_masks.push("192.168.*.*".into());
        rules.excluded_ip_masks.push("14.97.*".into());
        rules.excluded_ip_masks.push("34.0.0.0/8".into());
        rules.excluded_ip_masks.push("45.12.0.0/16".into());

        let r_custom = ParsedRecord {
            url: Some("https://site.com"),
            login: "user",
            pass: "no_pass",
            is_ip_port: false,
        };
        assert!(rules.should_exclude_record(&r_custom));

        let r_local = ParsedRecord {
            url: Some("http://localhost:8000"),
            login: "admin",
            pass: "123456",
            is_ip_port: false,
        };
        assert!(rules.should_exclude_record(&r_local));

        let r_127 = ParsedRecord {
            url: Some("127.0.0.1:5000"),
            login: "dev",
            pass: "pass",
            is_ip_port: true,
        };
        assert!(rules.should_exclude_record(&r_127));

        let r_mask = ParsedRecord {
            url: Some("14.97.241.91:21"),
            login: "tt_mov07",
            pass: "mds@890",
            is_ip_port: true,
        };
        assert!(rules.should_exclude_record(&r_mask));

        // CIDR `34.0.0.0/8` эквивалентен `34.*.*.*`
        let r_cidr_hit = ParsedRecord {
            url: Some("34.120.44.9:22"),
            login: "root",
            pass: "GoodPass123",
            is_ip_port: true,
        };
        assert!(rules.should_exclude_record(&r_cidr_hit));

        let r_cidr16_hit = ParsedRecord {
            url: Some("http://45.12.255.1:8080/login"),
            login: "admin",
            pass: "GoodPass123",
            is_ip_port: false,
        };
        assert!(rules.should_exclude_record(&r_cidr16_hit));

        let r_cidr_miss = ParsedRecord {
            url: Some("35.120.44.9:22"),
            login: "root",
            pass: "GoodPass123",
            is_ip_port: true,
        };
        assert!(!rules.should_exclude_record(&r_cidr_miss));

        // Когда `exclude_custom_ips = false`, список IP не применяется
        rules.exclude_custom_ips = false;
        assert!(!rules.should_exclude_record(&r_cidr_hit));
        assert!(!rules.should_exclude_record(&r_mask));
        // Но локальные IP по-прежнему исключаются
        assert!(rules.should_exclude_record(&r_127));

        let r_ok = ParsedRecord {
            url: Some("8.8.8.8:22"),
            login: "root",
            pass: "GoodPass123",
            is_ip_port: true,
        };
        assert!(!rules.should_exclude_record(&r_ok));
    }

    #[test]
    fn filters_mojibake_zalgo_and_url_garbage_creds() {
        let bad_lines = [
            "https://www.roblox.com/Login:coco54801w:ญฎฎฑฤฮณธ/จๅุุุุุุุุุุุุุุุุ",
            "https://roblox.com/:NewGGBoYXD:г‚ЏгЃЊгЃѕгЃѕаё„аё§аёІаёЎа№Ђаё«а№‡аё™79",
            "https://www.roblox.com/:jone_lol101010101:bМЂНђН†М‰М‚МЂН„Н†МїН¦Н§МѕМ‰",
            "https://www.roblox.com/login:Р“вЂР’Р‚Р“вЂР’СљР“Сћ:bakugoutodorokiaizawa",
            "https://www.roblox.com/Login:*~РЎР‚РЎСљРІР‚СћРІР‚в„ў~*:eissa112009",
            "https://www.roblox.com:JacksonRage04444Р“ТђР“ТђР“ТђHydroklyt101:james002",
            "https://www.roblox.com/games/123/test:www.roblox.com/Login:www.roblox.com/games/123/test",
            "https://influencers.roblox.com/s/login/:MINHKHOA123464:tr.rbxcdn.com/30DAY-Avatar-F23BF59C",
            "https://www.roblox.com/users/1482798581/profile:_|WARNING:-DO-NOT-SHARE-THIS.--abc:Mayotte2013",
        ];
        for line in bad_lines {
            assert_eq!(
                parse_line_outcome(line, true, true, &[]),
                ParseOutcome::Junk,
                "Expected Junk for: {line}"
            );
        }

        // Обычные русские логины и пароли НЕ должны отбрасываться
        let ParseOutcome::Valid(ru_ok) = parse_line_outcome(
            "https://example.com/login:Сергей_99:ПриветМир2026!",
            true,
            true,
            &[],
        ) else {
            panic!("Normal Cyrillic creds should remain valid");
        };
        assert_eq!(ru_ok.login, "Сергей_99");
        assert_eq!(ru_ok.pass, "ПриветМир2026!");
    }
}
