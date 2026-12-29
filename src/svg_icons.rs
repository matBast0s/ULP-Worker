//! Парсер и антиалиасный векторный рендерер стандартных SVG-иконок (Lucide / OpenSVG).
//! Хранит исходные `.svg` файлы в `assets/icons/` и вшивает их в бинарник на этапе компиляции.

use std::f32::consts::PI;
use std::sync::OnceLock;

pub const SVG_FOLDER: &str = include_str!("../assets/icons/folder.svg");
pub const SVG_FILE: &str = include_str!("../assets/icons/file.svg");
pub const SVG_TRASH: &str = include_str!("../assets/icons/trash.svg");
pub const SVG_HELP: &str = include_str!("../assets/icons/help.svg");
pub const SVG_SPLIT: &str = include_str!("../assets/icons/split.svg");
pub const SVG_GLOBE: &str = include_str!("../assets/icons/globe.svg");
pub const SVG_MAIL: &str = include_str!("../assets/icons/mail.svg");
pub const SVG_PHONE: &str = include_str!("../assets/icons/phone.svg");
pub const SVG_USER: &str = include_str!("../assets/icons/user.svg");
pub const SVG_SETTINGS: &str = include_str!("../assets/icons/settings.svg");
pub const SVG_COPY: &str = include_str!("../assets/icons/copy.svg");
pub const SVG_ARROW_LEFT: &str = include_str!("../assets/icons/arrow-left.svg");
pub const SVG_PLUS: &str = include_str!("../assets/icons/plus.svg");
pub const SVG_EYE: &str = include_str!("../assets/icons/eye.svg");
pub const SVG_EYE_OFF: &str = include_str!("../assets/icons/eye-off.svg");
pub const SVG_FOLDER_OPEN: &str = include_str!("../assets/icons/folder-open.svg");

/// Одна непрерывная векторная ломаная в координатах viewBox (обычно 0..24).
pub struct Polyline {
    pub pts: Vec<(f32, f32)>,
}

/// Кэшированный набор разобранных векторных иконок для 60 FPS UI без повторного парсинга SVG.
pub fn cached_icon_paths(idx: usize) -> &'static (f32, f32, Vec<Polyline>) {
    static CACHE: OnceLock<Vec<(f32, f32, Vec<Polyline>)>> = OnceLock::new();
    let all = CACHE.get_or_init(|| {
        [
            SVG_FOLDER,
            SVG_FILE,
            SVG_TRASH,
            SVG_HELP,
            SVG_SPLIT,
            SVG_GLOBE,
            SVG_MAIL,
            SVG_PHONE,
            SVG_USER,
            SVG_SETTINGS,
            SVG_COPY,
            SVG_ARROW_LEFT,
            SVG_PLUS,
            SVG_EYE,
            SVG_EYE_OFF,
            SVG_FOLDER_OPEN,
        ]
        .iter()
        .map(|s| parse_svg(s))
        .collect()
    });
    &all[idx]
}

/// Разбирает SVG-документ (path, circle, rect, line) в набор векторных ломаных.
pub fn parse_svg(svg: &str) -> (f32, f32, Vec<Polyline>) {
    let mut vb_w = 24.0_f32;
    let mut vb_h = 24.0_f32;
    let mut strokes = Vec::new();

    let mut pos = 0;
    let bytes = svg.as_bytes();
    while let Some(lt) = svg[pos..].find('<') {
        let start = pos + lt + 1;
        let Some(gt_rel) = svg[start..].find('>') else {
            break;
        };
        let tag_body = svg[start..start + gt_rel].trim();
        pos = start + gt_rel + 1;

        if tag_body.starts_with('/') || tag_body.starts_with('!') || tag_body.starts_with('?') {
            continue;
        }

        let tag_name = tag_body
            .split(|c: char| c.is_ascii_whitespace() || c == '/')
            .next()
            .unwrap_or("");

        match tag_name {
            "svg" => {
                if let Some(vb) = attr(tag_body, "viewBox") {
                    let nums: Vec<f32> = vb
                        .split(|c: char| c.is_ascii_whitespace() || c == ',')
                        .filter(|s| !s.is_empty())
                        .filter_map(|s| s.parse::<f32>().ok())
                        .collect();
                    if nums.len() == 4 {
                        vb_w = nums[2];
                        vb_h = nums[3];
                    }
                }
            }
            "path" => {
                if let Some(d) = attr(tag_body, "d") {
                    strokes.extend(parse_path_d(&d));
                }
            }
            "circle" => {
                let cx = attr_f32(tag_body, "cx", 0.0);
                let cy = attr_f32(tag_body, "cy", 0.0);
                let r = attr_f32(tag_body, "r", 0.0);
                if r > 0.0 {
                    let steps = 48usize;
                    let mut pts = Vec::with_capacity(steps + 1);
                    for i in 0..=steps {
                        let a = 2.0 * PI * (i as f32) / (steps as f32);
                        pts.push((cx + r * a.cos(), cy + r * a.sin()));
                    }
                    strokes.push(Polyline { pts });
                }
            }
            "rect" => {
                let x = attr_f32(tag_body, "x", 0.0);
                let y = attr_f32(tag_body, "y", 0.0);
                let w = attr_f32(tag_body, "width", 0.0);
                let h = attr_f32(tag_body, "height", 0.0);
                let rx = attr_f32(tag_body, "rx", 0.0).min(w * 0.5);
                let ry = attr_f32(tag_body, "ry", rx).min(h * 0.5);
                let r = rx.max(ry);
                if w > 0.0 && h > 0.0 {
                    strokes.push(Polyline {
                        pts: rounded_rect_pts(x, y, w, h, r),
                    });
                }
            }
            "line" => {
                let x1 = attr_f32(tag_body, "x1", 0.0);
                let y1 = attr_f32(tag_body, "y1", 0.0);
                let x2 = attr_f32(tag_body, "x2", 0.0);
                let y2 = attr_f32(tag_body, "y2", 0.0);
                strokes.push(Polyline {
                    pts: vec![(x1, y1), (x2, y2)],
                });
            }
            _ => {}
        }
        let _ = bytes;
    }

    (vb_w, vb_h, strokes)
}

fn attr(tag: &str, name: &str) -> Option<String> {
    let pattern = format!("{name}=");
    let mut search = tag;
    while let Some(idx) = search.find(&pattern) {
        let valid_boundary = idx == 0
            || search.as_bytes()[idx - 1].is_ascii_whitespace();
        let rest = &search[idx + pattern.len()..];
        if valid_boundary {
            let mut chars = rest.chars();
            let quote = chars.next()?;
            if quote == '"' || quote == '\'' {
                let inner = chars.as_str();
                let end = inner.find(quote)?;
                return Some(inner[..end].to_string());
            }
        }
        search = rest;
    }
    None
}

fn attr_f32(tag: &str, name: &str, default: f32) -> f32 {
    attr(tag, name)
        .and_then(|v| v.trim().parse::<f32>().ok())
        .unwrap_or(default)
}

fn rounded_rect_pts(x: f32, y: f32, w: f32, h: f32, r: f32) -> Vec<(f32, f32)> {
    if r <= 0.01 {
        return vec![(x, y), (x + w, y), (x + w, y + h), (x, y + h), (x, y)];
    }
    let segs = 8usize;
    let mut pts = Vec::with_capacity((segs + 1) * 4 + 1);
    let corners = [
        (x + w - r, y + r, -PI * 0.5, 0.0),
        (x + w - r, y + h - r, 0.0, PI * 0.5),
        (x + r, y + h - r, PI * 0.5, PI),
        (x + r, y + r, PI, PI * 1.5),
    ];
    for &(cx, cy, a0, a1) in &corners {
        for i in 0..=segs {
            let t = i as f32 / segs as f32;
            let a = a0 + (a1 - a0) * t;
            pts.push((cx + r * a.cos(), cy + r * a.sin()));
        }
    }
    if let Some(&first) = pts.first() {
        pts.push(first);
    }
    pts
}

struct PathScanner<'a> {
    s: &'a [u8],
    i: usize,
}

impl<'a> PathScanner<'a> {
    fn new(d: &'a str) -> Self {
        Self {
            s: d.as_bytes(),
            i: 0,
        }
    }

    fn skip_sep(&mut self) {
        while self.i < self.s.len() {
            let b = self.s[self.i];
            if b.is_ascii_whitespace() || b == b',' {
                self.i += 1;
            } else {
                break;
            }
        }
    }

    fn peek_cmd(&mut self) -> Option<u8> {
        self.skip_sep();
        if self.i < self.s.len() && self.s[self.i].is_ascii_alphabetic() {
            Some(self.s[self.i])
        } else {
            None
        }
    }

    fn next_num(&mut self) -> Option<f32> {
        self.skip_sep();
        if self.i >= self.s.len() {
            return None;
        }
        let start = self.i;
        if self.s[self.i] == b'+' || self.s[self.i] == b'-' {
            self.i += 1;
        }
        let mut seen_digit = false;
        let mut seen_dot = false;
        while self.i < self.s.len() {
            let b = self.s[self.i];
            if b.is_ascii_digit() {
                seen_digit = true;
                self.i += 1;
            } else if b == b'.' && !seen_dot {
                seen_dot = true;
                self.i += 1;
            } else {
                break;
            }
        }
        if !seen_digit {
            self.i = start;
            return None;
        }
        if self.i < self.s.len() && (self.s[self.i] == b'e' || self.s[self.i] == b'E') {
            self.i += 1;
            if self.i < self.s.len() && (self.s[self.i] == b'+' || self.s[self.i] == b'-') {
                self.i += 1;
            }
            while self.i < self.s.len() && self.s[self.i].is_ascii_digit() {
                self.i += 1;
            }
        }
        std::str::from_utf8(&self.s[start..self.i])
            .ok()
            .and_then(|t| t.parse::<f32>().ok())
    }

    fn next_flag(&mut self) -> Option<bool> {
        self.skip_sep();
        if self.i < self.s.len() && (self.s[self.i] == b'0' || self.s[self.i] == b'1') {
            let v = self.s[self.i] == b'1';
            self.i += 1;
            Some(v)
        } else {
            None
        }
    }
}

fn parse_path_d(d: &str) -> Vec<Polyline> {
    let mut sc = PathScanner::new(d);
    let mut out = Vec::new();
    let mut cur_pts: Vec<(f32, f32)> = Vec::new();
    let mut cx = 0.0_f32;
    let mut cy = 0.0_f32;
    let mut sx = 0.0_f32;
    let mut sy = 0.0_f32;
    let mut cmd = 0u8;

    loop {
        if let Some(c) = sc.peek_cmd() {
            cmd = c;
            sc.i += 1;
        } else if cmd == 0 {
            break;
        }

        match cmd {
            b'M' | b'm' => {
                let Some(nx) = sc.next_num() else { break };
                let Some(ny) = sc.next_num() else { break };
                if !cur_pts.is_empty() {
                    out.push(Polyline {
                        pts: std::mem::take(&mut cur_pts),
                    });
                }
                if cmd == b'm' {
                    cx += nx;
                    cy += ny;
                } else {
                    cx = nx;
                    cy = ny;
                }
                sx = cx;
                sy = cy;
                cur_pts.push((cx, cy));
                cmd = if cmd == b'm' { b'l' } else { b'L' };
            }
            b'L' | b'l' => {
                let Some(nx) = sc.next_num() else {
                    cmd = 0;
                    continue;
                };
                let Some(ny) = sc.next_num() else { break };
                if cmd == b'l' {
                    cx += nx;
                    cy += ny;
                } else {
                    cx = nx;
                    cy = ny;
                }
                cur_pts.push((cx, cy));
            }
            b'H' | b'h' => {
                let Some(nx) = sc.next_num() else {
                    cmd = 0;
                    continue;
                };
                cx = if cmd == b'h' { cx + nx } else { nx };
                cur_pts.push((cx, cy));
            }
            b'V' | b'v' => {
                let Some(ny) = sc.next_num() else {
                    cmd = 0;
                    continue;
                };
                cy = if cmd == b'v' { cy + ny } else { ny };
                cur_pts.push((cx, cy));
            }
            b'C' | b'c' => {
                let Some(x1) = sc.next_num() else {
                    cmd = 0;
                    continue;
                };
                let Some(y1) = sc.next_num() else { break };
                let Some(x2) = sc.next_num() else { break };
                let Some(y2) = sc.next_num() else { break };
                let Some(x) = sc.next_num() else { break };
                let Some(y) = sc.next_num() else { break };
                let (p1x, p1y, p2x, p2y, p3x, p3y) = if cmd == b'c' {
                    (cx + x1, cy + y1, cx + x2, cy + y2, cx + x, cy + y)
                } else {
                    (x1, y1, x2, y2, x, y)
                };
                let steps = 16usize;
                for i in 1..=steps {
                    let t = i as f32 / steps as f32;
                    let mt = 1.0 - t;
                    let px = mt * mt * mt * cx
                        + 3.0 * mt * mt * t * p1x
                        + 3.0 * mt * t * t * p2x
                        + t * t * t * p3x;
                    let py = mt * mt * mt * cy
                        + 3.0 * mt * mt * t * p1y
                        + 3.0 * mt * t * t * p2y
                        + t * t * t * p3y;
                    cur_pts.push((px, py));
                }
                cx = p3x;
                cy = p3y;
            }
            b'Q' | b'q' => {
                let Some(x1) = sc.next_num() else {
                    cmd = 0;
                    continue;
                };
                let Some(y1) = sc.next_num() else { break };
                let Some(x) = sc.next_num() else { break };
                let Some(y) = sc.next_num() else { break };
                let (p1x, p1y, p2x, p2y) = if cmd == b'q' {
                    (cx + x1, cy + y1, cx + x, cy + y)
                } else {
                    (x1, y1, x, y)
                };
                let steps = 12usize;
                for i in 1..=steps {
                    let t = i as f32 / steps as f32;
                    let mt = 1.0 - t;
                    let px = mt * mt * cx + 2.0 * mt * t * p1x + t * t * p2x;
                    let py = mt * mt * cy + 2.0 * mt * t * p1y + t * t * p2y;
                    cur_pts.push((px, py));
                }
                cx = p2x;
                cy = p2y;
            }
            b'A' | b'a' => {
                let Some(rx) = sc.next_num() else {
                    cmd = 0;
                    continue;
                };
                let Some(ry) = sc.next_num() else { break };
                let Some(rot_deg) = sc.next_num() else { break };
                let Some(large_arc) = sc.next_flag() else { break };
                let Some(sweep) = sc.next_flag() else { break };
                let Some(x) = sc.next_num() else { break };
                let Some(y) = sc.next_num() else { break };
                let (ex, ey) = if cmd == b'a' {
                    (cx + x, cy + y)
                } else {
                    (x, y)
                };
                sample_svg_arc(
                    &mut cur_pts,
                    cx,
                    cy,
                    rx,
                    ry,
                    rot_deg,
                    large_arc,
                    sweep,
                    ex,
                    ey,
                );
                cx = ex;
                cy = ey;
            }
            b'Z' | b'z' => {
                if !cur_pts.is_empty() {
                    cur_pts.push((sx, sy));
                }
                cx = sx;
                cy = sy;
                cmd = 0;
            }
            _ => break,
        }
    }

    if !cur_pts.is_empty() {
        out.push(Polyline { pts: cur_pts });
    }
    out
}

/// Стандартное преобразование SVG elliptical arc (endpoint -> center parameterization).
#[allow(clippy::too_many_arguments)]
fn sample_svg_arc(
    pts: &mut Vec<(f32, f32)>,
    x1: f32,
    y1: f32,
    mut rx: f32,
    mut ry: f32,
    rot_deg: f32,
    large_arc: bool,
    sweep: bool,
    x2: f32,
    y2: f32,
) {
    rx = rx.abs();
    ry = ry.abs();
    if rx < 1e-5 || ry < 1e-5 || ((x1 - x2).abs() < 1e-5 && (y1 - y2).abs() < 1e-5) {
        pts.push((x2, y2));
        return;
    }

    let phi = rot_deg.to_radians();
    let cos_p = phi.cos();
    let sin_p = phi.sin();

    let dx2 = (x1 - x2) * 0.5;
    let dy2 = (y1 - y2) * 0.5;
    let x1p = cos_p * dx2 + sin_p * dy2;
    let y1p = -sin_p * dx2 + cos_p * dy2;

    let mut rx2 = rx * rx;
    let mut ry2 = ry * ry;
    let x1p2 = x1p * x1p;
    let y1p2 = y1p * y1p;

    let lam = x1p2 / rx2 + y1p2 / ry2;
    if lam > 1.0 {
        let s = lam.sqrt();
        rx *= s;
        ry *= s;
        rx2 = rx * rx;
        ry2 = ry * ry;
    }

    let num = (rx2 * ry2 - rx2 * y1p2 - ry2 * x1p2).max(0.0);
    let den = (rx2 * y1p2 + ry2 * x1p2).max(1e-9);
    let coef = (num / den).sqrt() * if large_arc == sweep { -1.0 } else { 1.0 };
    let cxp = coef * (rx * y1p / ry);
    let cyp = coef * -(ry * x1p / rx);

    let cx = cos_p * cxp - sin_p * cyp + (x1 + x2) * 0.5;
    let cy = sin_p * cxp + cos_p * cyp + (y1 + y2) * 0.5;

    let vec_angle = |ux: f32, uy: f32, vx: f32, vy: f32| -> f32 {
        let dot = ux * vx + uy * vy;
        let det = ux * vy - uy * vx;
        det.atan2(dot)
    };

    let ux = (x1p - cxp) / rx;
    let uy = (y1p - cyp) / ry;
    let vx = (-x1p - cxp) / rx;
    let vy = (-y1p - cyp) / ry;

    let theta1 = vec_angle(1.0, 0.0, ux, uy);
    let mut dtheta = vec_angle(ux, uy, vx, vy);
    if !sweep && dtheta > 0.0 {
        dtheta -= 2.0 * PI;
    } else if sweep && dtheta < 0.0 {
        dtheta += 2.0 * PI;
    }

    let steps = ((dtheta.abs() / (PI / 18.0)).ceil() as usize).clamp(8, 48);
    for i in 1..=steps {
        let t = i as f32 / steps as f32;
        let a = theta1 + dtheta * t;
        let ca = a.cos();
        let sa = a.sin();
        let px = cos_p * (rx * ca) - sin_p * (ry * sa) + cx;
        let py = sin_p * (rx * ca) + cos_p * (ry * sa) + cy;
        pts.push((px, py));
    }
}

#[inline]
fn dist_point_to_seg(px: f32, py: f32, ax: f32, ay: f32, bx: f32, by: f32) -> f32 {
    let abx = bx - ax;
    let aby = by - ay;
    let apx = px - ax;
    let apy = py - ay;
    let ab_len2 = abx * abx + aby * aby;
    let t = if ab_len2 < 1e-8 {
        0.0
    } else {
        ((apx * abx + apy * aby) / ab_len2).clamp(0.0, 1.0)
    };
    let dx = apx - abx * t;
    let dy = apy - aby * t;
    (dx * dx + dy * dy).sqrt()
}

#[inline]
fn blend_pixel(rgba: &mut [u8], idx: usize, color: (u8, u8, u8), alpha: f32) {
    let a = alpha.clamp(0.0, 1.0);
    if a <= 0.001 {
        return;
    }
    let inv = 1.0 - a;
    rgba[idx] = (rgba[idx] as f32 * inv + color.0 as f32 * a).round() as u8;
    rgba[idx + 1] = (rgba[idx + 1] as f32 * inv + color.1 as f32 * a).round() as u8;
    rgba[idx + 2] = (rgba[idx + 2] as f32 * inv + color.2 as f32 * a).round() as u8;
    rgba[idx + 3] = 255;
}

/// Рисует SVG-иконку поверх RGBA-буфера с аналитическим субпиксельным сглаживанием (round caps/joins).
#[allow(clippy::too_many_arguments)]
pub fn draw_svg_icon_aa(
    rgba: &mut [u8],
    buf_w: usize,
    buf_h: usize,
    svg: &str,
    dst_x: f32,
    dst_y: f32,
    dst_size: f32,
    stroke_width: f32,
    color: (u8, u8, u8),
) {
    let (vb_w, vb_h, polylines) = parse_svg(svg);
    let scale = dst_size / vb_w.max(vb_h);
    let half_w = stroke_width * 0.5;

    // Преобразуем в экранные сегменты
    let mut segs: Vec<(f32, f32, f32, f32)> = Vec::new();
    for pl in &polylines {
        if pl.pts.len() == 1 {
            let (x, y) = pl.pts[0];
            let sx = dst_x + x * scale;
            let sy = dst_y + y * scale;
            segs.push((sx, sy, sx, sy));
        } else {
            for w in pl.pts.windows(2) {
                segs.push((
                    dst_x + w[0].0 * scale,
                    dst_y + w[0].1 * scale,
                    dst_x + w[1].0 * scale,
                    dst_y + w[1].1 * scale,
                ));
            }
        }
    }
    if segs.is_empty() {
        return;
    }

    let pad = (half_w + 2.0).ceil() as i32;
    let x0 = (dst_x.floor() as i32 - pad).max(0) as usize;
    let y0 = (dst_y.floor() as i32 - pad).max(0) as usize;
    let x1 = ((dst_x + dst_size).ceil() as i32 + pad).min(buf_w as i32) as usize;
    let y1 = ((dst_y + dst_size).ceil() as i32 + pad).min(buf_h as i32) as usize;

    for y in y0..y1 {
        let py = y as f32 + 0.5;
        for x in x0..x1 {
            let px = x as f32 + 0.5;
            let mut min_d = f32::INFINITY;
            for &(ax, ay, bx, by) in &segs {
                let d = dist_point_to_seg(px, py, ax, ay, bx, by);
                if d < min_d {
                    min_d = d;
                }
            }
            let cov = (half_w + 0.6 - min_d).clamp(0.0, 1.0);
            if cov > 0.002 {
                let idx = (y * buf_w + x) * 4;
                blend_pixel(rgba, idx, color, cov);
            }
        }
    }
}

/// Рисует сглаженный (SDF AA) прямоугольник со скруглёнными углами и опциональной рамкой.
#[allow(clippy::too_many_arguments)]
pub fn draw_rounded_rect_aa(
    rgba: &mut [u8],
    buf_w: usize,
    buf_h: usize,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    radius: f32,
    fill: (u8, u8, u8),
    stroke: Option<((u8, u8, u8), f32)>,
) {
    let cx = x + w * 0.5;
    let cy = y + h * 0.5;
    let bx = w * 0.5 - radius;
    let by = h * 0.5 - radius;

    let x0 = (x.floor() as i32 - 2).max(0) as usize;
    let y0 = (y.floor() as i32 - 2).max(0) as usize;
    let x1 = ((x + w).ceil() as i32 + 2).min(buf_w as i32) as usize;
    let y1 = ((y + h).ceil() as i32 + 2).min(buf_h as i32) as usize;

    for py_i in y0..y1 {
        let py = py_i as f32 + 0.5;
        let qy = (py - cy).abs() - by;
        for px_i in x0..x1 {
            let px = px_i as f32 + 0.5;
            let qx = (px - cx).abs() - bx;
            let ox = qx.max(0.0);
            let oy = qy.max(0.0);
            let sdf = (ox * ox + oy * oy).sqrt() + qx.max(qy).min(0.0) - radius;

            let outer_cov = (0.5 - sdf).clamp(0.0, 1.0);
            if outer_cov <= 0.002 {
                continue;
            }
            let idx = (py_i * buf_w + px_i) * 4;
            blend_pixel(rgba, idx, fill, outer_cov);

            if let Some((scol, sw)) = stroke {
                let inner_cov = (0.5 - (sdf + sw)).clamp(0.0, 1.0);
                let border_cov = (outer_cov - inner_cov).clamp(0.0, 1.0);
                if border_cov > 0.002 {
                    blend_pixel(rgba, idx, scol, border_cov);
                }
            }
        }
    }
}
