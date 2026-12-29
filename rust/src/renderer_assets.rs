// The original UI files are embedded unchanged from the repository's renderer/ folder.
pub const INDEX_HTML: &str = include_str!("../../renderer/index.html");
pub const STYLE_CSS: &str = include_str!("../../renderer/style.css");
pub const APP_JS: &str = include_str!("../../renderer/app.js");
pub const ICON_PNG: &[u8] = include_bytes!("../../assets/icon.png");
const ICON_ICO: &[u8] = include_bytes!("../../assets/icon.ico");

pub fn asset(path: &str) -> Option<(&'static str, &'static [u8])> {
    match path {
        "/" | "/index.html" => Some(("text/html; charset=utf-8", INDEX_HTML.as_bytes())),
        "/style.css" => Some(("text/css; charset=utf-8", STYLE_CSS.as_bytes())),
        "/app.js" => Some(("text/javascript; charset=utf-8", APP_JS.as_bytes())),
        "/assets/icon.png" | "/icon.png" => Some(("image/png", ICON_PNG)),
        "/assets/icon.ico" | "/icon.ico" | "/favicon.ico" => Some(("image/x-icon", ICON_ICO)),
        _ => None,
    }
}

fn decodificar_png(bytes: &[u8]) -> Option<(Vec<u8>, u32, u32)> {
    let decoder = png::Decoder::new(std::io::Cursor::new(bytes));
    let mut reader = decoder.read_info().ok()?;
    let mut buf = vec![0u8; reader.output_buffer_size()?];
    let info = reader.next_frame(&mut buf).ok()?;
    if info.color_type != png::ColorType::Rgba || info.bit_depth != png::BitDepth::Eight { return None; }
    buf.truncate(info.buffer_size());
    Some((buf, info.width, info.height))
}

fn icone_de_png(bytes: &[u8]) -> Option<tao::window::Icon> {
    let (buf, w, h) = decodificar_png(bytes)?;
    tao::window::Icon::from_rgba(buf, w, h).ok()
}

/// Dynamic accent stylesheet.
pub fn theme_css(accent: &str) -> String {
    crate::theme::css_tema(accent)
}

/// Tinted PNG for the current accent; falls back to the base icon if generation fails.
pub fn theme_icon_png(accent: &str) -> Vec<u8> {
    crate::theme::tingir_icone_png(accent).unwrap_or_else(|_| ICON_PNG.to_vec())
}

/// Native window/taskbar icon decoded from the icon tinted for `accent`.
pub fn window_icon_for(accent: &str) -> Option<tao::window::Icon> {
    let bytes = theme_icon_png(accent);
    icone_de_png(&bytes).or_else(|| icone_de_png(ICON_PNG))
}

/// Decodes the embedded PNG logo into the icon of the native window (title bar, taskbar, Alt-Tab).
pub fn window_icon() -> Option<tao::window::Icon> {
    window_icon_for(crate::theme::COR_PADRAO)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tema_css_usa_a_cor_escolhida() {
        let css = theme_css("#22c55e");
        assert!(css.contains("--azul:#22c55e"));
        assert!(theme_css("invalida") == theme_css(crate::theme::COR_PADRAO));
    }

    #[test]
    fn icone_do_tema_muda_com_a_cor_e_tem_fallback() {
        let azul = theme_icon_png(crate::theme::COR_PADRAO);
        let verde = theme_icon_png("#22c55e");
        assert_eq!(azul, ICON_PNG, "default accent keeps the base icon bytes");
        assert_ne!(verde, azul);
        assert_eq!(theme_icon_png("invalida"), ICON_PNG);
        let (buf, w, h) = decodificar_png(&verde).expect("green icon is a valid PNG");
        assert_eq!((w, h), (512, 512));
        assert_eq!(buf.len(), 512 * 512 * 4);
    }

    #[test]
    fn icone_nativo_aceita_cor_personalizada() {
        assert!(window_icon_for("#22c55e").is_some());
        assert!(window_icon_for("#8b5cf6").is_some());
        assert!(window_icon().is_some());
    }
}
