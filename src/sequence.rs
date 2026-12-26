//! Sequence pattern grammar — the construction gate of the ONE sequence
//! generator, mirror of `core/sequence.ts` (canonical home, same as
//! core-py/sequence.py). Anything outside the closed grammar is refused
//! with the byte-exact reference message, so an invalid pattern can never
//! be persisted on a sequence row nor accepted on the wire.
//!
//! Grammar (closed):
//!
//!   segment   := literal | counter | dateToken | timeToken | partition
//!   counter   := "{seq}" | "{seq:" width "}"     — exactly ONE per pattern
//!   dateToken := "{yyyy}" | "{yy}" | "{MM}" | "{dd}" | "{q}"
//!   timeToken := "{HH}" | "{hh}" | "{mm}" | "{ss}" — at most once each
//!   partition := "{sez}" | "{sez2}" | "{sez3}"   — up to 3, any position
//!   literal   := any chars except unescaped braces; "{{"→"{", "}}"→"}"
//!
//! Only the parse gate lives here for now — the rendering/period machinery
//! lands with the sequence-runtime surface, same module.

/// Width cap — bigint capacity: PG bigint is signed 64-bit, 19 digits.
pub const MAX_COUNTER_WIDTH: u32 = 19;

const DATE_TOKENS: [&str; 5] = ["yyyy", "yy", "MM", "dd", "q"];
const TIME_TOKENS: [&str; 4] = ["HH", "hh", "mm", "ss"];
const SEZ_TOKENS: [&str; 3] = ["sez", "sez2", "sez3"];
const SEZ_SLOT_ORDER: [&str; 3] = ["sez", "sez2", "sez3"];

#[derive(Debug, Clone, PartialEq)]
pub enum Segment {
    Literal(String),
    Counter { width: u32 },
    Date { token: String },
    Time { token: String },
    Sez { slot: String },
}

#[derive(Debug, Clone, PartialEq)]
pub struct ParsedPattern {
    pub source: String,
    pub segments: Vec<Segment>,
    pub counter_width: u32,
    /// Finest period the date tokens imply — none/year/quarter/month/day.
    pub period_kind: String,
    pub sez_slots: Vec<String>,
}

/// Mirror of JS `Number(str)` for the `{seq:W}` width parse: whitespace
/// trimmed, empty → 0, decimal and scientific notation accepted, garbage →
/// NaN (None here). Returns the float; integer-ness is the caller's check.
fn js_number(text: &str) -> Option<f64> {
    let stripped = text.trim();
    if stripped.is_empty() {
        return Some(0.0);
    }
    // fullmatch of [+-]?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)? — hand-rolled,
    // byte-exact acceptance set, zero regex dependency.
    let bytes = stripped.as_bytes();
    let mut i = 0usize;
    if i < bytes.len() && (bytes[i] == b'+' || bytes[i] == b'-') {
        i += 1;
    }
    let mut digits_before = 0usize;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
        digits_before += 1;
    }
    let mut digits_after = 0usize;
    if i < bytes.len() && bytes[i] == b'.' {
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
            digits_after += 1;
        }
    }
    // \d+\.?\d* needs ≥1 digit before the dot; \.\d+ needs ≥1 after.
    if digits_before == 0 && digits_after == 0 {
        return None;
    }
    if i < bytes.len() && (bytes[i] == b'e' || bytes[i] == b'E') {
        i += 1;
        if i < bytes.len() && (bytes[i] == b'+' || bytes[i] == b'-') {
            i += 1;
        }
        let mut exp_digits = 0usize;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
            exp_digits += 1;
        }
        if exp_digits == 0 {
            return None;
        }
    }
    if i != bytes.len() {
        return None;
    }
    stripped.parse::<f64>().ok()
}

/// Mirror of parseSequencePattern — the closed-grammar construction gate.
/// Errors are byte-exact reference messages.
pub fn parse_sequence_pattern(source: &str) -> Result<ParsedPattern, String> {
    if source.is_empty() {
        return Err("sequence pattern must be a non-empty string".to_string());
    }
    let chars: Vec<char> = source.chars().collect();
    let mut segments: Vec<Segment> = Vec::new();
    let mut seen_dates: Vec<String> = Vec::new();
    let mut seen_times: Vec<String> = Vec::new();
    let mut seen_sez: Vec<String> = Vec::new();
    let mut counter_width = 0u32;
    let mut counters = 0u32;
    let mut literal = String::new();

    macro_rules! flush {
        () => {
            if !literal.is_empty() {
                segments.push(Segment::Literal(std::mem::take(&mut literal)));
            }
        };
    }

    let mut i = 0usize;
    while i < chars.len() {
        let ch = chars[i];
        if ch == '{' {
            if i + 1 < chars.len() && chars[i + 1] == '{' {
                literal.push('{');
                i += 2;
                continue;
            }
            // find the closing brace
            let mut end = i + 1;
            while end < chars.len() && chars[end] != '}' {
                end += 1;
            }
            if end >= chars.len() {
                return Err(format!("sequence pattern: unclosed '{{' at index {i}"));
            }
            flush!();
            let token: String = chars[i + 1..end].iter().collect();
            if token == "seq" || token.starts_with("seq:") {
                counters += 1;
                if token != "seq" {
                    let w_raw = &token[4..];
                    let num = js_number(w_raw);
                    let integral = num.is_some() && num == Some(num.unwrap().trunc());
                    let w = if integral { num.unwrap() as i64 } else { 0 };
                    if !integral || w < 1 || w > MAX_COUNTER_WIDTH as i64 {
                        return Err(format!(
                            "sequence pattern: {{{token}}} — width must be an integer 1..{MAX_COUNTER_WIDTH}"
                        ));
                    }
                    counter_width = w as u32;
                }
                segments.push(Segment::Counter {
                    width: counter_width,
                });
            } else if SEZ_TOKENS.contains(&token.as_str()) {
                if seen_sez.contains(&token) {
                    return Err(format!("sequence pattern: {{{token}}} appears twice"));
                }
                seen_sez.push(token.clone());
                segments.push(Segment::Sez { slot: token });
            } else if DATE_TOKENS.contains(&token.as_str()) {
                if seen_dates.contains(&token) {
                    return Err(format!("sequence pattern: {{{token}}} appears twice"));
                }
                seen_dates.push(token.clone());
                segments.push(Segment::Date { token });
            } else if TIME_TOKENS.contains(&token.as_str()) {
                if seen_times.contains(&token) {
                    return Err(format!("sequence pattern: {{{token}}} appears twice"));
                }
                seen_times.push(token.clone());
                segments.push(Segment::Time { token });
            } else {
                return Err(format!(
                    "sequence pattern: unknown token {{{token}}} — allowed: {{seq[:W]}}, {{yyyy}}, {{yy}}, {{MM}}, {{dd}}, {{q}}, {{HH}}, {{hh}}, {{mm}}, {{ss}}, {{sez}}, {{sez2}}, {{sez3}}"
                ));
            }
            i = end + 1;
            continue;
        }
        if ch == '}' {
            if i + 1 < chars.len() && chars[i + 1] == '}' {
                literal.push('}');
                i += 2;
                continue;
            }
            return Err(format!("sequence pattern: unmatched '}}' at index {i}"));
        }
        literal.push(ch);
        i += 1;
    }
    flush!();

    if counters == 0 {
        return Err("sequence pattern: missing the {seq} counter slot".to_string());
    }
    if counters > 1 {
        return Err("sequence pattern: exactly one {seq} counter slot is allowed".to_string());
    }

    let period_rank = |p: &str| -> usize {
        ["none", "year", "quarter", "month", "day"]
            .iter()
            .position(|x| *x == p)
            .unwrap_or(0)
    };
    let mut period_kind = "none".to_string();
    for t in &seen_dates {
        let p = match t.as_str() {
            "yyyy" | "yy" => "year",
            "q" => "quarter",
            "MM" => "month",
            "dd" => "day",
            _ => "none",
        };
        if period_rank(p) > period_rank(&period_kind) {
            period_kind = p.to_string();
        }
    }
    let sez_slots: Vec<String> = SEZ_SLOT_ORDER
        .iter()
        .filter(|s| seen_sez.iter().any(|x| x == *s))
        .map(|s| s.to_string())
        .collect();

    Ok(ParsedPattern {
        source: source.to_string(),
        segments,
        counter_width,
        period_kind,
        sez_slots,
    })
}
