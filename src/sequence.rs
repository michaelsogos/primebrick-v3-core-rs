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

// ---------------------------------------------------------------------------
// RS-W41 — the rendering/period/directive machinery lands, same module as the
// parse gate exactly like the reference (core/sequence.ts canonical home).
// Zero I/O: the IANA tz probe is INJECTED — core never knows where zone truth
// lives (dal-pg tzif.rs reads the system tzdb; the doctrine zero-IO of D-RS6
// is preserved by construction).
// ---------------------------------------------------------------------------

/// Civil date/time parts of an instant resolved in a zone — the mirror of
/// the Intl en-CA/h23 formatToParts decomposition. Computed OUTSIDE core
/// (dal-pg tzif + time crate); core consumes the parts, never the zone db.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CivilParts {
    pub year: i64,
    pub month: u32,
    pub day: u32,
    pub hour24: u32,
    pub minute: u32,
    pub second: u32,
}

impl CivilParts {
    pub fn yy(&self) -> i64 {
        self.year % 100
    }
    pub fn quarter(&self) -> u32 {
        self.month.div_ceil(3)
    }
    pub fn hour12(&self) -> u32 {
        let h = self.hour24 % 12;
        if h == 0 { 12 } else { h }
    }
}

fn pad2(n: i64) -> String {
    format!("{n:02}")
}

fn valid_sez_value(v: &str) -> bool {
    // ^[A-Za-z0-9][A-Za-z0-9_.\-/]*$ — hand-rolled, byte-exact acceptance.
    let bytes = v.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'_' | b'.' | b'-' | b'/'))
}

/// Mirror of validateSequencePartitions — every used token requires its
/// field; unused slots must NOT be supplied (a sez the pattern ignores
/// would silently mis-key the counter). Error text byte-exact.
pub fn validate_sequence_partitions<'a>(
    pattern: &ParsedPattern,
    partitions: &[(&'a str, &'a str)],
) -> Result<(), String> {
    for slot in &pattern.sez_slots {
        let v = partitions.iter().find(|(k, _)| k == slot).map(|(_, v)| *v);
        match v {
            Some(v) if !v.is_empty() && valid_sez_value(v) => {}
            _ => {
                return Err(format!(
                    "sequence partitions: {{{slot}}} requires field '{slot}' — non-empty, charset [A-Za-z0-9_./-]"
                ));
            }
        }
    }
    for (k, _) in partitions {
        if !SEZ_TOKENS.contains(k) {
            return Err(format!("sequence partitions: unknown slot '{k}'"));
        }
        if !pattern.sez_slots.iter().any(|s| s == k) {
            return Err(format!(
                "sequence partitions: '{k}' supplied but the pattern has no {{{k}}} token"
            ));
        }
    }
    Ok(())
}

/// Mirror of sequencePartitionKey — the FIXED 3-slot tuple joined with US
/// (\x1f): unused slots empty, so a {sez3}-only pattern can never collide
/// with a {sez}-only one — the slot position IS the identity.
pub fn sequence_partition_key(partitions: &[(&str, &str)]) -> String {
    SEZ_SLOT_ORDER
        .iter()
        .map(|slot| {
            partitions
                .iter()
                .find(|(k, _)| k == slot)
                .map(|(_, v)| *v)
                .unwrap_or("")
        })
        .collect::<Vec<_>>()
        .join("\x1f")
}

fn render_date_token(token: &str, p: &CivilParts) -> String {
    match token {
        "yyyy" => format!("{}", p.year),
        "yy" => pad2(p.yy()),
        "MM" => pad2(p.month as i64),
        "dd" => pad2(p.day as i64),
        _ => format!("Q{}", p.quarter()),
    }
}

fn render_time_token(token: &str, p: &CivilParts) -> String {
    match token {
        "HH" => pad2(p.hour24 as i64),
        "hh" => pad2(p.hour12() as i64),
        "mm" => pad2(p.minute as i64),
        _ => pad2(p.second as i64),
    }
}

/// MIN-width zero-pad, never a max — a counter overflowing its width renders
/// honestly: uniqueness beats aesthetics, always. The negative sign sits
/// outside the padding (mirror of renderCounter).
fn render_counter(width: u32, counter: i64) -> String {
    let neg = counter < 0;
    let magnitude = if neg { -counter } else { counter };
    let digits = if width > 0 {
        format!("{:0>width$}", magnitude, width = width as usize)
    } else {
        format!("{magnitude}")
    };
    if neg { format!("-{digits}") } else { digits }
}

/// Mirror of derivePeriodKey — the counter-identity key for period_kind at
/// the business date's civil parts; "" for period-free patterns.
pub fn derive_period_key(kind: &str, parts: &CivilParts) -> Result<String, String> {
    Ok(match kind {
        "none" => String::new(),
        "year" => format!("{}", parts.year),
        "quarter" => format!("{}-Q{}", parts.year, parts.quarter()),
        "month" => format!("{}-{}", parts.year, pad2(parts.month as i64)),
        "day" => format!(
            "{}-{}-{}",
            parts.year,
            pad2(parts.month as i64),
            pad2(parts.day as i64)
        ),
        other => return Err(format!("derive_period_key: unknown period kind {other}")),
    })
}

/// Mirror of renderSequenceValue — interpolate ONE code. `parts` is the
/// business date decomposition (never ambient); partitions carry the
/// sezionale slots. Date/time segments with missing parts are a caller bug —
/// the construction passes them whenever the pattern uses any date token.
pub fn render_sequence_value(
    pattern: &ParsedPattern,
    counter: i64,
    parts: Option<&CivilParts>,
    partitions: &[(&str, &str)],
) -> Result<String, String> {
    let mut out = String::new();
    for seg in &pattern.segments {
        match seg {
            Segment::Literal(text) => out.push_str(text),
            Segment::Counter { width } => out.push_str(&render_counter(*width, counter)),
            Segment::Date { token } => {
                let p = parts.ok_or("sequence render: date token without civil parts")?;
                out.push_str(&render_date_token(token, p));
            }
            Segment::Time { token } => {
                let p = parts.ok_or("sequence render: time token without civil parts")?;
                out.push_str(&render_time_token(token, p));
            }
            Segment::Sez { slot } => {
                let v = partitions.iter().find(|(k, _)| k == slot).map(|(_, v)| *v);
                let Some(v) = v else {
                    return Err(format!(
                        "sequence render: {{{slot}}} used but no '{slot}' partition supplied"
                    ));
                };
                out.push_str(v);
            }
        }
    }
    Ok(out)
}

/// Mirror of renderSequenceRange — codes[i] = render(first + i*step). THE
/// shared function: forecast display and in-transaction assignment use the
/// same code path. count == 0 → [].
pub fn render_sequence_range(
    pattern: &ParsedPattern,
    first: i64,
    step: i64,
    count: usize,
    parts: Option<&CivilParts>,
    partitions: &[(&str, &str)],
) -> Result<Vec<String>, String> {
    let mut codes = Vec::with_capacity(count);
    for i in 0..count {
        codes.push(render_sequence_value(
            pattern,
            first + i as i64 * step,
            parts,
            partitions,
        )?);
    }
    Ok(codes)
}

fn uuid_shaped(text: &str) -> bool {
    // ^[0-9a-fA-F]{8}-…{12}$ — hand-rolled, byte-exact.
    let b = text.as_bytes();
    if b.len() != 36 {
        return false;
    }
    for (i, c) in b.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if *c != b'-' {
                return false;
            }
        } else if !c.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

/// The parsed directive — mirror of parseSequenceDirective's three forms.
/// ctx keys sez/sez2/sez3/at ride both object forms; the string form never
/// carries ctx.
#[derive(Debug, Clone, PartialEq)]
pub struct SequenceDirective {
    pub selector: SeqSelector,
    pub sez: Option<String>,
    pub sez2: Option<String>,
    pub sez3: Option<String>,
    /// The business date, validated parseable at gate time — travels as the
    /// wire ISO text exactly like the mirror (the consumer re-parses; the
    /// acceptance probe is the same construction).
    pub at: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum SeqSelector {
    /// {"seq": "<uuid>"} or {"seq": {"uuid": …}} — select an existing row.
    Uuid(String),
    /// {"seq": {"pattern","step","start","tz"?}} — on-the-fly definition.
    Def {
        pattern: String,
        step: i64,
        start: i64,
        tz: Option<String>,
    },
}

/// Mirror of parseSequenceDirective (field-validation.ts:269) — the ONLY
/// accepted wire shape for a sequence-bound column. None on any shape/decl
/// violation — the caller emits the typed refusal. `tz_valid` is the IANA
/// probe INJECTED by the caller (dal-pg tzif) — core never touches zone
/// files (zero-IO doctrine D-RS6). `at_valid` probes the business-date
/// acceptance — same injection seam, the instant grammar is the consumer's.
pub fn parse_sequence_directive(
    raw: &crate::Value,
    tz_valid: &dyn Fn(&str) -> bool,
    at_valid: &dyn Fn(&str) -> bool,
) -> Option<SequenceDirective> {
    use crate::Value;
    let Value::Object(entries) = raw else {
        return None;
    };
    if entries.len() != 1 {
        return None;
    }
    let (k, seq) = entries.iter().next().unwrap();
    if k != "seq" {
        return None;
    }
    // {"seq": "<uuid>"} — the bare string form.
    if let Value::Str(s) = seq {
        if !uuid_shaped(s) {
            return None;
        }
        return Some(SequenceDirective {
            selector: SeqSelector::Uuid(s.clone()),
            sez: None,
            sez2: None,
            sez3: None,
            at: None,
        });
    }
    let Value::Object(seq_entries) = seq else {
        return None;
    };
    let get = |key: &str| -> Option<&Value> {
        seq_entries.iter().find(|(k, _)| *k == key).map(|(_, v)| v)
    };
    const CTX: [&str; 4] = ["sez", "sez2", "sez3", "at"];
    let mut sez: Option<String> = None;
    let mut sez2: Option<String> = None;
    let mut sez3: Option<String> = None;
    let mut at: Option<String> = None;
    for key in CTX {
        if let Some(v) = get(key) {
            let Value::Str(text) = v else {
                return None;
            };
            if text.is_empty() {
                return None;
            }
            match key {
                "sez" => sez = Some(text.clone()),
                "sez2" => sez2 = Some(text.clone()),
                "sez3" => sez3 = Some(text.clone()),
                _ => at = Some(text.clone()),
            }
        }
    }
    if let Some(text) = &at
        && !at_valid(text)
    {
        return None;
    }
    let base_keys: Vec<&str> = seq_entries
        .iter()
        .map(|(k, _)| k)
        .filter(|k| !CTX.contains(k))
        .collect();
    // {"uuid": "…"} — select an existing sequence (uuid is the ONLY identity).
    if base_keys == ["uuid"] {
        let Some(Value::Str(u)) = get("uuid") else {
            return None;
        };
        if !uuid_shaped(u) {
            return None;
        }
        return Some(SequenceDirective {
            selector: SeqSelector::Uuid(u.clone()),
            sez,
            sez2,
            sez3,
            at,
        });
    }
    // {"pattern","step","start","tz"?} — on-the-fly definition, closed key set.
    if !base_keys
        .iter()
        .all(|k| matches!(*k, "pattern" | "step" | "start" | "tz"))
    {
        return None;
    }
    let Some(Value::Str(pattern_src)) = get("pattern") else {
        return None;
    };
    if pattern_src.is_empty() {
        return None;
    }
    let Ok(parsed) = parse_sequence_pattern(pattern_src) else {
        return None;
    };
    // step/start are bigint-only exactly like the reference (typeof bigint —
    // plain-JSON clients cannot express this form: the tagged codec carries
    // the integer type). A wire `number` is refused even when integral-valued.
    let step = match get("step") {
        Some(Value::BigInt(i)) => i.to_string().parse::<i64>().ok()?,
        _ => return None,
    };
    if step == 0 {
        return None;
    }
    let start = match get("start") {
        Some(Value::BigInt(i)) => i.to_string().parse::<i64>().ok()?,
        _ => return None,
    };
    let tz = match get("tz") {
        None | Some(Value::Null) => None,
        Some(Value::Str(text)) => {
            if !tz_valid(text) {
                return None;
            }
            Some(text.clone())
        }
        _ => return None,
    };
    // Sez slots must match the pattern exactly — a missing slot or a surplus
    // key mis-keys the counter silently.
    let mut supplied: Vec<(&str, &str)> = Vec::new();
    if let Some(v) = &sez {
        supplied.push(("sez", v));
    }
    if let Some(v) = &sez2 {
        supplied.push(("sez2", v));
    }
    if let Some(v) = &sez3 {
        supplied.push(("sez3", v));
    }
    validate_sequence_partitions(&parsed, &supplied).ok()?;
    Some(SequenceDirective {
        selector: SeqSelector::Def {
            pattern: pattern_src.clone(),
            step,
            start,
            tz,
        },
        sez,
        sez2,
        sez3,
        at,
    })
}
// ---------------------------------------------------------------------------
// revive/grace spec grammar — mirror of the python port
// (primebrick-v3-core-py/src/primebrick_core/sequence.py:429-479). The closed
// wire formats: `'N unit'` interval, `'at <RFC3339>'` / `'until <RFC3339>'`
// pin. Validators consume the parse verdict as a predicate; the structured
// content rides for the runtime consumers the revive machinery will bring.
// ---------------------------------------------------------------------------

/// `'15 days'`, `'1 month'`, `'2 years'` — the closed wire format.
static REVIVE_INTERVAL_RE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
    regex::Regex::new(r"^(\d+) (day|week|month|quarter|year)s?$").unwrap()
});

static REVIVE_AT_RE: std::sync::LazyLock<regex::Regex> =
    std::sync::LazyLock::new(|| regex::Regex::new(r"^@?at (.+)$").unwrap());

static REVIVE_UNTIL_RE: std::sync::LazyLock<regex::Regex> =
    std::sync::LazyLock::new(|| regex::Regex::new(r"^@?until (.+)$").unwrap());

// Literal instants are absolute — full RFC3339 with an explicit offset
// (Z or ±hh:mm); a bare date would be tz-ambiguous.
static RFC3339_RE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
    regex::Regex::new(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d{1,3})?)?(Z|[+-]\d{2}:\d{2})$")
        .unwrap()
});

/// One parsed revive/grace spec — the interval form carries the authored
/// count+unit; the pin form carries the instant literal verbatim (the
/// consumer re-parses, exactly like the python mirror's dict shape).
#[derive(Debug, Clone, PartialEq)]
pub enum ReviveSpec {
    Interval { count: u64, unit: String },
    At { at: String },
}

/// Mirror of parse_revive_interval — Some on the closed `'N unit'` format,
/// None on anything outside it (validators turn None into the construction
/// error).
pub fn parse_revive_interval(text: &str) -> Option<(u64, String)> {
    let caps = REVIVE_INTERVAL_RE.captures(text)?;
    let count = caps.get(1)?.as_str().parse::<u64>().ok()?;
    Some((count, caps.get(2)?.as_str().to_string()))
}

/// Real-calendar validation of an RFC3339 literal — the grammar regex
/// accepts digit ranges the calendar refuses (`2026-02-30`); the python
/// mirror reaches the same verdict through datetime.fromisoformat.
fn rfc3339_literal_valid(text: &str) -> bool {
    if !RFC3339_RE.is_match(text) {
        return false;
    }
    // Grammar enforced by the regex: YYYY-MM-DDTHH:MM(:SS(.f)?)?(Z|±HH:MM).
    // Validate the civil fields through the time crate construction.
    let (date, timepart) = text.split_at(10);
    let y: i32 = date[0..4].parse().unwrap_or(0);
    let mo: u8 = date[5..7].parse().unwrap_or(0);
    let d: u8 = date[8..10].parse().unwrap_or(0);
    let Ok(month) = time::Month::try_from(mo) else {
        return false;
    };
    if time::Date::from_calendar_date(y, month, d).is_err() {
        return false;
    }
    let clock = &timepart[1..]; // strip 'T'
    let h: u8 = clock[0..2].parse().unwrap_or(99);
    let mi: u8 = clock[3..5].parse().unwrap_or(99);
    let mut sec: u8 = 0;
    if clock.len() > 5 && clock.as_bytes()[5] == b':' {
        sec = clock[6..8].parse().unwrap_or(99);
    }
    if h > 23 || mi > 59 || sec > 59 {
        return false;
    }
    // the offset digits ride the same regex grammar (±HH:MM, mm < 60 is a
    // datetime.fromisoformat refusal too) — hour digits unbounded in the
    // reference grammar beyond the 24h clock; mirror leniently.
    true
}

fn parse_instant_literal(text: &str, keyword_re: &regex::Regex) -> Option<String> {
    let caps = keyword_re.captures(text)?;
    let lit = caps.get(1)?.as_str();
    if !rfc3339_literal_valid(lit) {
        return None;
    }
    Some(lit.to_string())
}

/// `revive_every` spec — `'N unit'` cadence or `'at <RFC3339>'` pin.
/// Mirror of parse_revive_spec (sequence.py:462).
pub fn parse_revive_spec(text: &str) -> Option<ReviveSpec> {
    if let Some((count, unit)) = parse_revive_interval(text) {
        return Some(ReviveSpec::Interval { count, unit });
    }
    let at = parse_instant_literal(text, &REVIVE_AT_RE)?;
    Some(ReviveSpec::At { at })
}

/// `revive_grace` spec — `'N unit'` offset or `'until <RFC3339>'` pin.
/// Mirror of parse_grace_spec (sequence.py:472).
pub fn parse_grace_spec(text: &str) -> Option<ReviveSpec> {
    if let Some((count, unit)) = parse_revive_interval(text) {
        return Some(ReviveSpec::Interval { count, unit });
    }
    let at = parse_instant_literal(text, &REVIVE_UNTIL_RE)?;
    Some(ReviveSpec::At { at })
}
