// The original UI files are embedded unchanged from the repository's renderer/ folder.
pub const INDEX_HTML: &str = include_str!("../../renderer/index.html");
pub const STYLE_CSS: &str = include_str!("../../renderer/style.css");
pub const APP_JS: &str = include_str!("../../renderer/app.js");
const ICON_PNG: &[u8] = include_bytes!("../../assets/icon.png");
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
