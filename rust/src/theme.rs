//! Accent color math, dynamic CSS variables and tinted app icon generation.

pub const COR_PADRAO: &str = "#2aabee";
const ICONE_BASE_PNG: &[u8] = include_bytes!("../../assets/icon.png");

/// Accepts `#rgb`, `#rrggbb`, or the same forms without `#`, trims spaces, and returns `#rrggbb`.
pub fn normalizar_cor(s: &str) -> Result<String, String> {
    let t = s.trim();
    let t = t.strip_prefix('#').unwrap_or(t);
    if !t.is_ascii() || !t.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("Invalid color: {s}"));
    }
    let h = match t.len() {
        3 => {
            let mut out = String::with_capacity(6);
            for c in t.chars() {
                out.push(c);
                out.push(c);
            }
            out
        }
        6 => t.to_string(),
        _ => return Err(format!("Invalid color: {s}")),
    };
    Ok(format!("#{}", h.to_ascii_lowercase()))
}

pub fn rgb(hex: &str) -> [u8; 3] {
    let n = normalizar_cor(hex).unwrap_or_else(|_| COR_PADRAO.to_string());
    let b = n.as_bytes();
    let p = |i: usize| u8::from_str_radix(&n[i..i + 2], 16).unwrap_or(0);
    let _ = b;
    [p(1), p(3), p(5)]
}

pub fn hex_de(c: [u8; 3]) -> String {
    format!("#{:02x}{:02x}{:02x}", c[0], c[1], c[2])
}

fn canal_linear(v: f32) -> f32 {
    if v <= 0.04045 { v / 12.92 } else { ((v + 0.055) / 1.055).powf(2.4) }
}

/// WCAG relative luminance (0..1).
pub fn luminancia(c: [u8; 3]) -> f32 {
    0.2126 * canal_linear(c[0] as f32 / 255.0)
        + 0.7152 * canal_linear(c[1] as f32 / 255.0)
        + 0.0722 * canal_linear(c[2] as f32 / 255.0)
}

fn contraste(a: [u8; 3], b: [u8; 3]) -> f32 {
    let (la, lb) = (luminancia(a), luminancia(b));
    let (hi, lo) = if la > lb { (la, lb) } else { (lb, la) };
    (hi + 0.05) / (lo + 0.05)
}

/// Picks the readable foreground (#06131d or white) with the highest contrast.
pub fn texto_sobre(cor: [u8; 3]) -> &'static str {
    let escuro = [0x06, 0x13, 0x1d];
    let claro = [0xff, 0xff, 0xff];
    if contraste(cor, escuro) >= contraste(cor, claro) { "#06131d" } else { "#ffffff" }
}

/// Mixes `a` toward `b` by `t` (0 = a, 1 = b).
pub fn misturar(a: [u8; 3], b: [u8; 3], t: f32) -> [u8; 3] {
    let t = t.clamp(0.0, 1.0);
    let f = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * t).round().clamp(0.0, 255.0) as u8;
    [f(a[0], b[0]), f(a[1], b[1]), f(a[2], b[2])]
}

pub fn rgb_para_hsv([r, g, b]: [u8; 3]) -> (f32, f32, f32) {
    let rf = r as f32 / 255.0;
    let gf = g as f32 / 255.0;
    let bf = b as f32 / 255.0;
    let mx = rf.max(gf).max(bf);
    let mn = rf.min(gf).min(bf);
    let d = mx - mn;
    let h = if d <= f32::EPSILON {
        0.0
    } else if mx == rf {
        60.0 * (((gf - bf) / d) % 6.0)
    } else if mx == gf {
        60.0 * (((bf - rf) / d) + 2.0)
    } else {
        60.0 * (((rf - gf) / d) + 4.0)
    };
    let h = if h < 0.0 { h + 360.0 } else { h };
    let s = if mx <= f32::EPSILON { 0.0 } else { d / mx };
    (h, s, mx)
}

pub fn hsv_para_rgb(h: f32, s: f32, v: f32) -> [u8; 3] {
    let h = h.rem_euclid(360.0);
    let s = s.clamp(0.0, 1.0);
    let v = v.clamp(0.0, 1.0);
    let c = v * s;
    let x = c * (1.0 - (((h / 60.0) % 2.0) - 1.0).abs());
    let m = v - c;
    let (r, g, b) = match (h / 60.0) as u32 {
        0 => (c, x, 0.0),
        1 => (x, c, 0.0),
        2 => (0.0, c, x),
        3 => (0.0, x, c),
        4 => (x, 0.0, c),
        _ => (c, 0.0, x),
    };
    let f = |q: f32| ((q + m) * 255.0).round().clamp(0.0, 255.0) as u8;
    [f(r), f(g), f(b)]
}

/// Lightens the color by shifting HSV value/saturation softly toward a brighter tone.
pub fn clarear(c: [u8; 3], quanto: f32) -> [u8; 3] {
    let (h, s, v) = rgb_para_hsv(c);
    hsv_para_rgb(h, (s * (1.0 - quanto * 0.35)).clamp(0.0, 1.0), (v + (1.0 - v) * quanto).clamp(0.0, 1.0))
}

pub fn escurecer(c: [u8; 3], quanto: f32) -> [u8; 3] {
    let (h, s, v) = rgb_para_hsv(c);
    hsv_para_rgb(h, s, (v * (1.0 - quanto)).clamp(0.0, 1.0))
}

/// Dynamic stylesheet overriding the static fallback variables in style.css.
pub fn css_tema(accent: &str) -> String {
    let cor = normalizar_cor(accent).unwrap_or_else(|_| COR_PADRAO.to_string());
    let base = rgb(&cor);
    let claro = clarear(base, 0.16);
    let escuro = escurecer(base, 0.26);
    let topo1 = misturar([0x10, 0x1c, 0x27], base, 0.14);
    let topo2 = misturar([0x0b, 0x14, 0x1d], base, 0.08);
    let trilho = misturar([0x08, 0x11, 0x1a], base, 0.14);
    let (r, g, b) = (base[0], base[1], base[2]);
    let (rc, gc, bc) = (claro[0], claro[1], claro[2]);
    format!(
        ":root{{--azul:{cor};--azul-claro:{};--azul-escuro:{};--azul-rgb:{r}, {g}, {b};--azul-rgb-claro:{rc}, {gc}, {bc};--topo-1:{};--topo-2:{};--trilho:{};--anel:rgba({r}, {g}, {b}, .34);--texto-sobre-azul:{};}}",
        hex_de(claro),
        hex_de(escuro),
        hex_de(topo1),
        hex_de(topo2),
        hex_de(trilho),
        texto_sobre(base),
    )
}

fn decodificar_rgba(png_bytes: &[u8]) -> Result<(Vec<u8>, u32, u32), String> {
    let decoder = png::Decoder::new(std::io::Cursor::new(png_bytes));
    let mut reader = decoder.read_info().map_err(|e| format!("PNG header error: {e}"))?;
    let mut buf = vec![0u8; reader.output_buffer_size().ok_or("PNG buffer size unavailable")?];
    let info = reader.next_frame(&mut buf).map_err(|e| format!("PNG decode error: {e}"))?;
    if info.color_type != png::ColorType::Rgba || info.bit_depth != png::BitDepth::Eight {
        return Err("Unsupported icon PNG format".to_string());
    }
    buf.truncate(info.buffer_size());
    Ok((buf, info.width, info.height))
}

fn codificar_rgba(rgba: &[u8], w: u32, h: u32) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    {
        let mut enc = png::Encoder::new(&mut out, w, h);
        enc.set_color(png::ColorType::Rgba);
        enc.set_depth(png::BitDepth::Eight);
        let mut writer = enc.write_header().map_err(|e| format!("PNG header encode error: {e}"))?;
        writer.write_image_data(rgba).map_err(|e| format!("PNG data encode error: {e}"))?;
        writer.finish().map_err(|e| format!("PNG finish error: {e}"))?;
    }
    Ok(out)
}

/// Returns the app icon PNG with its blue gradient/details recolored to `accent`.
/// White/neutral pixels, transparency and the green LED (hue 110..165) are preserved.
pub fn tingir_icone_png(accent: &str) -> Result<Vec<u8>, String> {
    let cor = normalizar_cor(accent).unwrap_or_else(|_| COR_PADRAO.to_string());
    // The default accent is the untouched source icon (no re-encode, exact same bytes).
    if cor == COR_PADRAO { return Ok(ICONE_BASE_PNG.to_vec()); }
    let base = rgb(&cor);
    let (alvo_h, _, _) = rgb_para_hsv(base);
    let (mut rgba, w, h) = decodificar_rgba(ICONE_BASE_PNG)?;
    for px in rgba.chunks_exact_mut(4) {
        if px[3] == 0 {
            continue;
        }
        let (ph, ps, pv) = rgb_para_hsv([px[0], px[1], px[2]]);
        // Only the saturated blue family (background gradient and dark-blue details) is recolored.
        // The green LED sits around hue 135-150 and stays untouched.
        if ps > 0.04 && (170.0..=262.0).contains(&ph) {
            let novo = hsv_para_rgb(alvo_h, ps, pv);
            px[0] = novo[0];
            px[1] = novo[1];
            px[2] = novo[2];
        }
    }
    codificar_rgba(&rgba, w, h)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decodificar(bytes: &[u8]) -> (Vec<u8>, u32, u32) {
        decodificar_rgba(bytes).expect("valid PNG")
    }

    #[test]
    fn normaliza_cores_validas_e_rejeita_invalidas() {
        assert_eq!(normalizar_cor("#2AABEE").unwrap(), "#2aabee");
        assert_eq!(normalizar_cor(" 22C55E ").unwrap(), "#22c55e");
        assert_eq!(normalizar_cor("abc").unwrap(), "#aabbcc");
        assert_eq!(normalizar_cor("#0f0").unwrap(), "#00ff00");
        for bad in ["", "#12", "#12345", "red", "#gggggg", "##123456", "1234567", "#12 345"] {
            assert!(normalizar_cor(bad).is_err(), "should reject {bad:?}");
        }
    }

    #[test]
    fn css_do_tema_reflete_a_cor_e_tem_fallback() {
        let azul = css_tema(COR_PADRAO);
        let verde = css_tema("#22c55e");
        assert!(azul.contains("--azul:#2aabee"));
        assert!(verde.contains("--azul:#22c55e"));
        assert!(verde.contains("--azul-rgb:34, 197, 94"));
        assert!(verde.contains("--anel:rgba(34, 197, 94,"));
        assert!(!verde.contains("#2aabee"));
        assert!(verde.contains("--topo-1:#"));
        assert!(verde.contains("--trilho:#"));
        assert_eq!(css_tema("not-a-color"), azul);
        assert_ne!(azul, verde);
        let [r, g, b] = rgb("#22c55e");
        assert_eq!((r, g, b), (0x22, 0xc5, 0x5e));
        assert_eq!(texto_sobre(rgb(COR_PADRAO)), "#06131d");
        assert_eq!(texto_sobre([0x0a, 0x0a, 0x0a]), "#ffffff");
    }

    #[test]
    fn icone_tingido_mantem_dimensoes_alpha_e_led_verde() {
        let (base, bw, bh) = decodificar(ICONE_BASE_PNG);
        let (verde_png, vw, vh) = decodificar(&tingir_icone_png("#22c55e").unwrap());
        assert_eq!((bw, bh), (512, 512));
        assert_eq!((vw, vh), (512, 512));
        assert_eq!(base.len(), verde_png.len());
        assert_ne!(base, verde_png, "green theme must change the icon");

        let mut led_idx = None;
        for (i, p) in base.chunks_exact(4).enumerate() {
            assert_eq!(p[3], verde_png[i * 4 + 3], "alpha must be preserved");
            let (h, s, _) = rgb_para_hsv([p[0], p[1], p[2]]);
            if p[3] > 200 && s > 0.5 && (120.0..165.0).contains(&h) {
                led_idx = Some(i);
                break;
            }
        }
        let i = led_idx.expect("green LED pixel in base icon");
        assert_eq!(&base[i * 4..i * 4 + 4], &verde_png[i * 4..i * 4 + 4], "LED kept");
        // Background pixel near the top center was blue and is now green-dominant.
        let top = (50 * 512 + 256) * 4;
        assert!(verde_png[top + 1] > verde_png[top] && verde_png[top + 1] > verde_png[top + 2]);
    }

    #[test]
    fn icone_com_cor_padrao_fica_proximo_do_original() {
        let original = tingir_icone_png(COR_PADRAO).unwrap();
        let (base, _, _) = decodificar(ICONE_BASE_PNG);
        let (azul, _, _) = decodificar(&original);
        let mut soma = 0u64;
        let mut n = 0u64;
        for (a, b) in azul.chunks_exact(4).zip(base.chunks_exact(4)) {
            for c in 0..3 {
                soma += (a[c] as i32 - b[c] as i32).unsigned_abs() as u64;
                n += 1;
            }
        }
        assert!(soma / n.max(1) < 8, "average channel drift {}", soma / n.max(1));
        let _ = (hex_de([1, 2, 3]), misturar([0, 0, 0], [255, 255, 255], 0.5), clarear([10, 20, 30], 0.1), escurecer([10, 20, 30], 0.1), luminancia([1, 2, 3]));
    }
}
