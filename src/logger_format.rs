//! floor logger line formatting — the byte-exact mirror of
//! `primebrick-v3-core/src/logger.ts` defaultWrite (logger-format surface).
//!
//! The module is pure formatting: strings in, string out, zero I/O — the
//! console sink of the reference never enters core (the zero-I/O invariant
//! holds). Callers own emission; the conformance surface measures bytes.

use crate::Value;

/// ANSI palette — the visual language of the reference floor logger. The
/// palette is data: color-off output is the same structure with zero ANSI
/// bytes, one code path (the reference contract verbatim).
pub struct FloorPalette {
    pub reset: &'static str,
    pub dim: &'static str,
    pub gray: &'static str,
    pub cyan: &'static str,
    pub yellow: &'static str,
    pub blue: &'static str,
    pub magenta: &'static str,
    pub magenta_dark: &'static str,
    pub red: &'static str,
}

pub const FLOOR_PALETTE: FloorPalette = FloorPalette {
    reset: "\x1b[0m",
    dim: "\x1b[2m",
    gray: "\x1b[90m",
    cyan: "\x1b[36m",
    yellow: "\x1b[33m",
    blue: "\x1b[94m",
    magenta: "\x1b[95m",
    magenta_dark: "\x1b[35m",
    red: "\x1b[31m",
};

fn paint(code: &str, s: &str, color: bool) -> String {
    if color {
        format!("{code}{s}\x1b[0m")
    } else {
        s.to_string()
    }
}

/// Fixed width of the `[service#version]` column — same contract as the
/// reference floor and host loggers.
pub const TAG_COLUMN_WIDTH: usize = 26;

fn floor_level_color(level: &str) -> &'static str {
    match level {
        "debug" => FLOOR_PALETTE.gray,
        "info" => FLOOR_PALETTE.cyan,
        "warn" => FLOOR_PALETTE.yellow,
        _ => FLOOR_PALETTE.red,
    }
}

/// The `[service#version]` tag column — identical byte shape in floor and
/// host: `[name` bright magenta, `#version` dark magenta, `]` bright magenta,
/// then right-padding spaces to the fixed column width measured on the RAW
/// (uncolored) tag length.
pub fn format_service_tag(service: &str, version: Option<&str>, color: bool) -> String {
    let raw_tag = match version {
        Some(v) => format!("[{service}#{v}]"),
        None => format!("[{service}]"),
    };
    let mut out = paint(FLOOR_PALETTE.magenta, &format!("[{service}"), color);
    if let Some(v) = version {
        out.push_str(&paint(FLOOR_PALETTE.magenta_dark, &format!("#{v}"), color));
    }
    out.push_str(&paint(FLOOR_PALETTE.magenta, "]", color));
    let pad = TAG_COLUMN_WIDTH.saturating_sub(raw_tag.len());
    out.push_str(&" ".repeat(pad));
    out
}

/// Format one floor line exactly like the reference defaultWrite — the
/// trailing newline is NOT part of the format (the console sink owns it in
/// the reference; the conformance adapter appends it where the capture
/// contract requires).
///
/// Byte-shape (verified against the golden corpus):
/// `<blue>ts<reset> <levelcolor>level-pad5<reset> <tag><msg><metasuffix>`
/// — the message attaches DIRECTLY to the tag padding (no separator space:
/// the host logger has one, the floor does not — the byte difference is the
/// contract).
pub fn format_floor_line(
    level: &str,
    msg: &str,
    meta: Option<&Value>,
    service: &str,
    version: Option<&str>,
    color: bool,
    timestamp_iso: &str,
) -> String {
    let mut meta_suffix = String::new();
    if let Some(m) = meta {
        let is_non_empty_object = matches!(m, Value::Object(o) if !o.is_empty());
        if is_non_empty_object {
            let compact = crate::ext_json_stringify(m, None);
            meta_suffix = paint(FLOOR_PALETTE.dim, &format!(" {compact}"), color);
        }
    }
    let tag = format_service_tag(service, version, color);
    let level_padded = format!("{level:<5}");
    format!(
        "{} {} {tag}{msg}{meta_suffix}",
        paint(FLOOR_PALETTE.blue, timestamp_iso, color),
        paint(floor_level_color(level), &level_padded, color),
    )
}
