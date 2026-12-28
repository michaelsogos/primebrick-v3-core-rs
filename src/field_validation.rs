//! field_validation — the single source of truth for entity FIELD
//! validation rules (Rust port of primebrick-v3-core/src/field-validation.ts,
//! mirrored through the python-ratified transcription
//! primebrick-v3-core-py/src/primebrick_core/field_validation.py).
//!
//! The complete value-level machine: `check_field_value` (per-column type
//! coherence, format vocabulary, numeric exactness, json_schema embedding,
//! sequence directives), `check_entity_fields` (entity-level composition —
//! required/managed/immutable/write_once/pair-atomicity), `json_schema_check`
//! (the portable schema subset).
//!
//! Byte-parity notes the Rust reality forces explicit (ledgered, never
//! silent):
//!
//!   - JS string `.length` counts UTF-16 CODE UNITS — `js_strlen` encodes
//!     through char::encode_utf16 so an astral-plane character counts 2
//!     exactly like the reference.
//!   - The python bool-is-int trap does not exist here: the closed `Value`
//!     enum carries Bool/BigInt/Number as distinct variants — the typeof
//!     distinctions the reference gates on are structural, never defensive.
//!   - bigint materializes as `Value::BigInt` — arbitrary precision exact at
//!     any length, the native wire integer of the closed model.
//!   - decimal exactness rides primebrick-decimal — the semantic Decimal of
//!     the value model, same semantics the reference reaches through
//!     @primebrick/decimal.
//!   - `is_datetime` mirrors the ISO/RFC3339-parseable branch of the JS Date
//!     grammar — the lenient month-name forms are diverged deliberately
//!     (implementation-defined even across JS runtimes — ledgered in the
//!     reference ports, never contract: the vectors carry only
//!     universally-agreeing cases). The further python fringe (week dates,
//!     colon-less offsets) stays out here too — same ledgered class.
//!   - `new URL()` acceptance is emulated with a scheme+authority structural
//!     check — the WHATWG exotica are ledgered fringe.
//!   - The tz probe is INJECTED (`tz_valid` parameter) — core is zero-IO by
//!     doctrine (D-RS6): the zone database lives in dal-pg tzif and the
//!     caller threads the probe. The python/TS references probe ambiently
//!     (zoneinfo/Intl) — same verdict, explicit seam.
//!
//! Presence semantics are the reference contract verbatim: KEY presence
//! (the `in` operator), never value-nullness — a null-travelling key is a
//! present key.

use std::sync::LazyLock;

use num_bigint::BigInt;
use regex::Regex;

use crate::sequence::{
    parse_grace_spec, parse_revive_spec, parse_sequence_directive, parse_sequence_pattern,
    render_sequence_value,
};
use crate::{OrderedObject, Value, ext_json_stringify};

/// The floor every recurring schedule spec must respect: one minute. The
/// 5-field cron grammar is already minute-floored by design, so `@every` —
/// the only grammar able to go sub-minute — must not undercut it.
pub const MIN_SCHEDULE_INTERVAL_MS: u64 = 60_000;

/// One wire-validation issue — the plain shape the SDK serializes into
/// ValidationError.extra.issues (path/code/message, never more).
#[derive(Debug, Clone, PartialEq)]
pub struct FieldIssue {
    pub path: String,
    pub code: String,
    pub message: String,
}

pub fn field_issue(path: &str, code: &str, message: &str) -> FieldIssue {
    FieldIssue {
        path: path.to_string(),
        code: code.to_string(),
        message: message.to_string(),
    }
}

impl FieldIssue {
    /// The wire projection — plain object, keys in contract order
    /// (path, code, message): the FE error surface consumes this shape.
    pub fn to_wire(&self) -> Value {
        Value::object([
            ("path".to_string(), Value::string(&self.path)),
            ("code".to_string(), Value::string(&self.code)),
            ("message".to_string(), Value::string(&self.message)),
        ])
    }
}

/// i18n carrier — the message is a TRANSLATION KEY, never prose:
/// `app.common.validation.<token>` suffixed `|<json-params>` when
/// parameterized (the translateError wire format).
fn kmsg(key: &str, params: Option<Value>) -> String {
    match params {
        None => key.to_string(),
        Some(p) => format!("{}|{}", key, ext_json_stringify(&p, None)),
    }
}

/// Numeric params object for kmsg — one key, one numeric value carried as
/// the exact wire number it arrived as.
fn params_num(key: &str, n: f64) -> Value {
    Value::object([(key.to_string(), Value::Number(n))])
}

/// JS `.length` semantics — UTF-16 code units, never Unicode scalar count.
fn js_strlen(v: &str) -> usize {
    v.encode_utf16().count()
}

fn truthy_flag(col: &OrderedObject, key: &str) -> bool {
    matches!(col.get(key), Some(Value::Bool(true)))
}

/// Meta-numeric fact extraction — the meta object travels plain JSON, whose
/// numeric literals materialize as `Number` or `BigInt` depending on shape;
/// the reference's isinstance(int|float) gate accepts both. Exact-magnitude
/// conversion is never at stake here: bounds/counts are small authored
/// numbers by construction.
fn meta_num(v: Option<&Value>) -> Option<f64> {
    match v {
        Some(Value::Number(n)) => Some(*n),
        Some(Value::BigInt(i)) => i.to_string().parse::<f64>().ok(),
        _ => None,
    }
}

fn obj_str<'a>(obj: &'a OrderedObject, key: &str) -> Option<&'a str> {
    obj.get(key).and_then(Value::as_str)
}

// ---------------------------------------------------------------------------
// Shared format predicates — ONE implementation, every consumer delegates here.
// ---------------------------------------------------------------------------

static EMAIL_REGEX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[^\s@]+@[^\s@]+\.[^\s@]+$").unwrap());

pub fn is_email(v: &str) -> bool {
    EMAIL_REGEX.is_match(v)
}

/// `new URL()` acceptance emulation — absolute scheme + authority, no
/// whitespace/control characters. The WHATWG exotica (backslash auth
/// separators, unicode domain edge cases) are ledgered fringe.
pub fn is_valid_url(v: &str) -> bool {
    if v.is_empty() || v.chars().count() > 2083 {
        return false;
    }
    if v.chars().any(|c| c.is_whitespace() || (c as u32) < 0x20) {
        return false;
    }
    static URL_SHAPE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?s)^([A-Za-z][A-Za-z0-9+.-]*):(//)?(.*)$").unwrap());
    let Some(caps) = URL_SHAPE.captures(v) else {
        return false;
    };
    let scheme = caps.get(1).unwrap().as_str().to_lowercase();
    let rest = caps.get(3).unwrap().as_str();
    // special schemes (http/https/ws/wss/ftp) require the authority form
    if matches!(scheme.as_str(), "http" | "https" | "ws" | "wss" | "ftp") {
        if !v.to_lowercase().starts_with(&format!("{scheme}://")) {
            return false;
        }
        let authority = rest
            .split('/')
            .next()
            .unwrap_or("")
            .split('?')
            .next()
            .unwrap_or("")
            .split('#')
            .next()
            .unwrap_or("");
        if authority.is_empty() {
            return false;
        }
    }
    true
}

// NATS subject grammar — wildcard-permitting (`*` segment, `>` tail),
// mirroring validateEventsDeclaration (sdk) and the form's isValidNatsSubject.
static SUBJECT_SEGMENT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9_-]+$").unwrap());

pub fn is_valid_nats_subject(subject: &str) -> bool {
    if subject.is_empty() || subject.chars().any(|c| c.is_whitespace()) {
        return false;
    }
    let segs: Vec<&str> = subject.split('.').collect();
    for (i, s) in segs.iter().enumerate() {
        if *s == "*" {
            continue;
        }
        if *s == ">" {
            return i == segs.len() - 1;
        }
        if !SUBJECT_SEGMENT.is_match(s) {
            return false;
        }
    }
    true
}

/// `#RGB`/`#RRGGBB`/`#RRGGBBAA` hex color — the grammar is the reference
/// regex verbatim (3–8 digits, mirroring the source text exactly).
pub fn is_color_hex(v: &str) -> bool {
    static RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^#[0-9a-fA-F]{3,8}$").unwrap());
    RE.is_match(v)
}

/// `YYYY-MM-DD` with real calendar semantics.
pub fn is_iso_date(v: &str) -> bool {
    static RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\d{4}-\d{2}-\d{2}$").unwrap());
    if !RE.is_match(v) {
        return false;
    }
    let y: i32 = v[0..4].parse().unwrap_or(0);
    let mo: u8 = v[5..7].parse().unwrap_or(0);
    let d: u8 = v[8..10].parse().unwrap_or(0);
    let Ok(month) = time::Month::try_from(mo) else {
        return false;
    };
    time::Date::from_calendar_date(y, month, d).is_ok()
}

/// `HH:MM`/`HH:MM:SS` 24h clock.
pub fn is_clock_time(v: &str) -> bool {
    static RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^([01]\d|2[0-3]):[0-5]\d(:[0-5]\d)?$").unwrap());
    RE.is_match(v)
}

/// ISO-8601/RFC3339 instant acceptance — the universally-defined branch of
/// the JS Date grammar: date-only, datetime with T or space separator,
/// optional fractional seconds, Z or numeric offset. Verdict-only: the
/// instant itself never leaves the predicate (python mirror verbatim).
fn parse_instant_valid(text: &str) -> bool {
    let mut t = text.trim().to_string();
    static DATE_ONLY: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^\d{4}-\d{2}-\d{2}$").unwrap());
    if DATE_ONLY.is_match(&t) {
        t = format!("{t}T00:00:00");
    }
    if t.contains(' ') && !t.contains('T') {
        t = t.replacen(' ', "T", 1);
    }
    static DIGIT_Z: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\dZ$").unwrap());
    if DIGIT_Z.is_match(&t) {
        t = format!("{}+00:00", &t[..t.len() - 1]);
    }
    // Grammar: YYYY-MM-DDTHH:MM(:SS(.frac)?)?(±HH:MM)? — the deterministic
    // ISO branch, real-calendar enforced below.
    static GRAMMAR: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2})(?:\.\d+)?)?(?:([+-])(\d{2}):(\d{2}))?$").unwrap()
    });
    let Some(caps) = GRAMMAR.captures(&t) else {
        return false;
    };
    let y: i32 = caps[1].parse().unwrap_or(0);
    let mo: u8 = caps[2].parse().unwrap_or(0);
    let d: u8 = caps[3].parse().unwrap_or(0);
    let h: u8 = caps[4].parse().unwrap_or(99);
    let mi: u8 = caps[5].parse().unwrap_or(99);
    let sec: u8 = caps.get(6).map_or(0, |m| m.as_str().parse().unwrap_or(99));
    let Ok(month) = time::Month::try_from(mo) else {
        return false;
    };
    if time::Date::from_calendar_date(y, month, d).is_err() {
        return false;
    }
    if h > 23 || mi > 59 || sec > 59 {
        return false;
    }
    if let Some(off_h) = caps.get(8) {
        let oh: u8 = off_h.as_str().parse().unwrap_or(99);
        let om: u8 = caps[9].parse().unwrap_or(99);
        // datetime.fromisoformat refuses offsets beyond ±24h and minute>=60.
        if oh > 23 || om > 59 {
            return false;
        }
    }
    // JS parses offset-less datetimes as LOCAL time, but for validation
    // purposes parseability is the only question — the instant itself
    // never leaves the predicate.
    true
}

/// Parseable ISO/RFC3339 datetime — the universally-defined branch of the
/// JS Date grammar. The lenient month-name forms are diverged deliberately
/// (implementation-defined even across JS runtimes — ledgered, never
/// contract).
pub fn is_datetime(v: &str) -> bool {
    if v.trim().is_empty() {
        return false;
    }
    parse_instant_valid(v)
}

/// `+`/`00` optional E.164-ish phone — intentionally permissive.
pub fn is_phone(v: &str) -> bool {
    static RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\+?[0-9][0-9 ()-]{4,}$").unwrap());
    RE.is_match(v)
}

// ---- schedule_spec grammar (pure — no croner dependency) ------------------

static EVERY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^@every\s+(\d+)([smhd])$").unwrap());

/// `@every` interval in ms, or None when `spec` is not an `@every` spec.
pub fn schedule_every_ms(spec: &str) -> Option<u64> {
    let caps = EVERY_RE.captures(spec.trim())?;
    let n: u64 = caps.get(1)?.as_str().parse().ok()?;
    let unit_ms = match caps.get(2)?.as_str() {
        "s" => 1_000,
        "m" => 60_000,
        "h" => 3_600_000,
        _ => 86_400_000,
    };
    Some(n * unit_ms)
}

fn cron_name_value(tok: &str, field_idx: usize) -> Option<i64> {
    let lower = tok.to_lowercase();
    match field_idx {
        3 => match lower.as_str() {
            "jan" => Some(1),
            "feb" => Some(2),
            "mar" => Some(3),
            "apr" => Some(4),
            "may" => Some(5),
            "jun" => Some(6),
            "jul" => Some(7),
            "aug" => Some(8),
            "sep" => Some(9),
            "oct" => Some(10),
            "nov" => Some(11),
            "dec" => Some(12),
            _ => None,
        },
        4 => match lower.as_str() {
            "sun" => Some(0),
            "mon" => Some(1),
            "tue" => Some(2),
            "wed" => Some(3),
            "thu" => Some(4),
            "fri" => Some(5),
            "sat" => Some(6),
            _ => None,
        },
        _ => None,
    }
}

fn cron_atom_value(tok: &str, field_idx: usize) -> Option<i64> {
    if let Some(v) = cron_name_value(tok, field_idx) {
        return Some(v);
    }
    static DIGITS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\d+$").unwrap());
    if !DIGITS.is_match(tok) {
        return None;
    }
    tok.parse::<i64>().ok()
}

const CRON_RANGES: [(i64, i64); 5] = [
    (0, 59), // minute
    (0, 23), // hour
    (1, 31), // day of month
    (1, 12), // month
    (0, 7),  // day of week (0 and 7 = Sunday)
];

fn cron_field_valid(field: &str, field_idx: usize) -> bool {
    let (lo, hi) = CRON_RANGES[field_idx];
    let bound = |v: Option<i64>| v.is_some_and(|n| (lo..=hi).contains(&n));
    for part in field.split(',') {
        if part.is_empty() || part == "?" {
            return part == "?" && (field_idx == 2 || field_idx == 4);
        }
        let slash: Vec<&str> = part.split('/').collect();
        if slash.len() > 2 {
            return false;
        }
        let base = slash[0];
        if slash.len() == 2 {
            let step = slash[1];
            static DIGITS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\d+$").unwrap());
            if !DIGITS.is_match(step) || step.parse::<i64>().unwrap_or(0) == 0 {
                return false;
            }
        }
        if base == "*" {
            continue;
        }
        let rng: Vec<&str> = base.split('-').collect();
        if rng.len() > 2 {
            return false;
        }
        if !bound(cron_atom_value(rng[0], field_idx)) {
            return false;
        }
        if rng.len() == 2 && !bound(cron_atom_value(rng[1], field_idx)) {
            return false;
        }
    }
    true
}

/// `schedule_spec` grammar: `@every <n>[smhd]` (>= MIN_SCHEDULE_INTERVAL_MS),
/// `@at <RFC3339>` or a 5-field cron. Returns Some("invalid") |
/// Some("below_min_interval") | None — the floor gets its own key so the
/// form can say WHY, not just THAT.
pub fn schedule_spec_error(raw: &str) -> Option<&'static str> {
    let spec = raw.trim();
    if spec.is_empty() {
        return Some("invalid");
    }
    if spec.starts_with("@every") {
        let Some(ms) = schedule_every_ms(spec) else {
            return Some("invalid");
        };
        return if ms < MIN_SCHEDULE_INTERVAL_MS {
            Some("below_min_interval")
        } else {
            None
        };
    }
    if let Some(after_at) = spec.strip_prefix("@at") {
        let rest = after_at.trim();
        return if !rest.is_empty() && is_datetime(rest) {
            None
        } else {
            Some("invalid")
        };
    }
    if spec.starts_with('@') {
        return Some("invalid");
    }
    let parts: Vec<&str> = spec.split_whitespace().collect();
    if parts.len() != 5 {
        return Some("invalid");
    }
    if parts
        .iter()
        .enumerate()
        .all(|(i, f)| cron_field_valid(f, i))
    {
        None
    } else {
        Some("invalid")
    }
}

pub fn is_valid_schedule_spec(raw: &str) -> bool {
    schedule_spec_error(raw).is_none()
}

// ---------------------------------------------------------------------------
// Identifier-family tokens — the canonical name-grammar vocabulary, usable
// BOTH as MetaColumn.format and as a JSON-Schema format string.
// ---------------------------------------------------------------------------

static UUID_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
        .unwrap()
});
static IDENTIFIER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-z0-9]([a-z0-9._-]*[a-z0-9])?$").unwrap());
static SNAKE_KEY_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[a-z][a-z0-9_]*$").unwrap());
static DOTTED_KEY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$").unwrap());
static DOTTED_GLOB_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^([a-z][a-z0-9_]*|\*)(\.([a-z][a-z0-9_]*|\*))*$").unwrap());
static SLUG_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[a-z][a-z0-9_-]*$").unwrap());
static NO_SPACE_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\S+$").unwrap());
static LANG_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-z]{2,3}(?:-[a-zA-Z0-9]{2,8})*$").unwrap());

pub fn is_identifier(v: &str) -> bool {
    IDENTIFIER_RE.is_match(v)
}

pub fn is_snake_key(v: &str) -> bool {
    SNAKE_KEY_RE.is_match(v)
}

pub fn is_dotted_key(v: &str) -> bool {
    DOTTED_KEY_RE.is_match(v)
}

pub fn is_dotted_glob(v: &str) -> bool {
    DOTTED_GLOB_RE.is_match(v)
}

pub fn is_slug(v: &str) -> bool {
    SLUG_RE.is_match(v)
}

pub fn is_no_space(v: &str) -> bool {
    NO_SPACE_RE.is_match(v)
}

pub fn is_lang(v: &str) -> bool {
    LANG_RE.is_match(v)
}

// ---------------------------------------------------------------------------
// numeric_kind — the single kind-resolution mapping for numeric columns
// (mirror of numeric-kind.ts / numeric_kind.py). Consumed by the numeric
// gate — ONE mapping for every surface so a column can never validate as
// `number` on the form and `decimal` on the wire.
// ---------------------------------------------------------------------------

const DECIMAL_PG: [&str; 2] = ["numeric", "decimal"];
const BIGINT_PG: [&str; 2] = ["int8", "bigint"];
const NUMBER_PG: [&str; 9] = [
    "int2",
    "int4",
    "float4",
    "float8",
    "smallint",
    "integer",
    "int",
    "real",
    "double precision",
];

/// Base-name matcher — strips `(...)` parameters, lowercase.
fn pg_base(pg: Option<&str>) -> String {
    pg.unwrap_or("")
        .trim()
        .to_lowercase()
        .split('(')
        .next()
        .unwrap_or("")
        .to_string()
}

fn numeric_kind_of(col: &OrderedObject) -> Option<&'static str> {
    let pg = pg_base(obj_str(col, "pg_type"));
    if obj_str(col, "format") == Some("money") || DECIMAL_PG.contains(&pg.as_str()) {
        return Some("decimal");
    }
    if BIGINT_PG.contains(&pg.as_str()) || obj_str(col, "type") == Some("ref_count") {
        return Some("bigint");
    }
    if obj_str(col, "format") == Some("number")
        || obj_str(col, "type") == Some("number")
        || NUMBER_PG.contains(&pg.as_str())
    {
        return Some("number");
    }
    None
}

// ---------------------------------------------------------------------------
// jsonSchemaCheck — the portable JSON-Schema subset checker.
// ---------------------------------------------------------------------------

fn validation_format_key(fmt: &str) -> String {
    format!("app.common.validation.{fmt}")
}

/// `expected_type` is a PER-TYPE key family — a type name is a noun whose
/// article and gender change per language, so no {types} template can carry
/// it through seven languages. A null union arm means "optional", never a
/// displayable noun.
const EXPECTED_TYPE_NAMES: [&str; 6] =
    ["string", "number", "integer", "boolean", "array", "object"];

fn expected_type_msg(types: &[&str]) -> String {
    let named: Vec<&str> = types.iter().filter(|t| **t != "null").copied().collect();
    if named.len() == 1 && EXPECTED_TYPE_NAMES.contains(&named[0]) {
        return format!("app.common.validation.expected_type.{}", named[0]);
    }
    kmsg(
        "app.common.validation.expected_type",
        Some(Value::object([(
            "types".to_string(),
            Value::string(named.join(", ")),
        )])),
    )
}

fn json_type_matches(value: &Value, type_name: &str) -> bool {
    match type_name {
        "string" => matches!(value, Value::Str(_)),
        // wire integers materialize as BigInt — every BigInt IS the number it
        // represents (Bool never confuses: the closed enum carries them apart).
        "number" => matches!(value, Value::Number(_) | Value::BigInt(_)),
        "integer" => match value {
            Value::BigInt(_) => true,
            Value::Number(n) => n.fract() == 0.0,
            _ => false,
        },
        "boolean" => matches!(value, Value::Bool(_)),
        "array" => matches!(value, Value::Array(_)),
        "object" => matches!(value, Value::Object(_)),
        "null" => matches!(value, Value::Null),
        // unknown type keyword — do not fail on it
        _ => true,
    }
}

/// Exact comparison of a wire integer against an f64 — the floor technique:
/// compare against floor(f) as BigInt, then the fractional tail decides.
/// Exact at any magnitude, never a float conversion of the integer.
fn cmp_bigint_f64(b: &BigInt, f: f64) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    if f.is_nan() {
        // NaN never reaches here through the closed model or plain JSON —
        // treat as unordered-equal to stay total, never panicking.
        return Ordering::Equal;
    }
    if f == f64::INFINITY {
        return Ordering::Less;
    }
    if f == f64::NEG_INFINITY {
        return Ordering::Greater;
    }
    let floor_f = f.floor();
    let floor_big: BigInt = format!("{floor_f:.0}")
        .parse()
        .unwrap_or_else(|_| BigInt::from(0));
    match b.cmp(&floor_big) {
        Ordering::Less => Ordering::Less,
        Ordering::Greater => Ordering::Greater,
        Ordering::Equal => {
            if f > floor_f {
                Ordering::Less
            } else {
                Ordering::Equal
            }
        }
    }
}

/// Numeric-aware equality for enum/const — a wire integer must match the
/// schema's numeric literal. Everything else strict-equals; bool never
/// numeric-equals.
fn json_value_equals(schema_literal: &Value, value: &Value) -> bool {
    // same-type strict equality first (deep for array/object — python dict/list
    // equality semantics, key order-insensitive on objects).
    if json_deep_equals(schema_literal, value) {
        return true;
    }
    if matches!(schema_literal, Value::Bool(_)) || matches!(value, Value::Bool(_)) {
        return false;
    }
    // numeric-aware cross-type: BigInt↔Number exact comparison.
    match (schema_literal, value) {
        (Value::BigInt(a), Value::Number(b)) | (Value::Number(b), Value::BigInt(a)) => {
            cmp_bigint_f64(a, *b) == std::cmp::Ordering::Equal
        }
        _ => false,
    }
}

/// Deep structural equality mirroring python `==` on dict/list — objects
/// compare key-insensitive-order (python dict equality), arrays positional.
fn json_deep_equals(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Null, Value::Null) => true,
        (Value::Bool(x), Value::Bool(y)) => x == y,
        (Value::Number(x), Value::Number(y)) => x == y,
        (Value::BigInt(x), Value::BigInt(y)) => x == y,
        (Value::Str(x), Value::Str(y)) => x == y,
        (Value::Array(x), Value::Array(y)) => {
            x.len() == y.len() && x.iter().zip(y.iter()).all(|(u, v)| json_deep_equals(u, v))
        }
        (Value::Object(x), Value::Object(y)) => {
            if x.len() != y.len() {
                return false;
            }
            x.iter()
                .all(|(k, v)| y.get(k).is_some_and(|other| json_deep_equals(v, other)))
        }
        _ => false,
    }
}

fn join_path(base: &str, key: &str) -> String {
    if base.is_empty() {
        key.to_string()
    } else {
        format!("{base}.{key}")
    }
}

/// The FORMAT_CHECKS dispatch of the reference — schema format strings onto
/// the shared predicates. `uuid` joins the identifier family here.
fn format_check(fmt: &str) -> Option<fn(&str) -> bool> {
    match fmt {
        "email" => Some(is_email),
        "uuid" => Some(|v| UUID_REGEX.is_match(v)),
        "uri" | "url" => Some(is_valid_url),
        "date-time" => Some(is_datetime),
        "date" => Some(is_iso_date),
        "time" => Some(is_clock_time),
        "identifier" => Some(is_identifier),
        "snake_key" => Some(is_snake_key),
        "dotted_key" => Some(is_dotted_key),
        "dotted_glob" => Some(is_dotted_glob),
        "slug" => Some(is_slug),
        "no_space" => Some(is_no_space),
        "lang" => Some(is_lang),
        _ => None,
    }
}

/// jsonSchemaCheck — the portable JSON-Schema subset checker, mirror of the
/// reference. `path` carries the recursion base; issue paths are relative
/// to the checked root (the caller joins them onto the column path).
pub fn json_schema_check(value: &Value, schema: &OrderedObject, path: &str) -> Vec<FieldIssue> {
    let mut out: Vec<FieldIssue> = Vec::new();
    let at = |out: &mut Vec<FieldIssue>, code: &str, message: String, sub: &str| {
        let p = if sub.is_empty() { path } else { sub };
        out.push(field_issue(p, code, &message));
    };

    if let Some(raw_type) = schema.get("type") {
        let types: Vec<&str> = match raw_type {
            Value::Array(items) => items.iter().filter_map(Value::as_str).collect(),
            Value::Str(s) => vec![s.as_str()],
            _ => vec![],
        };
        if !types.iter().any(|t| json_type_matches(value, t)) {
            at(&mut out, "invalid_type", expected_type_msg(&types), "");
            return out; // type mismatch — deeper checks are meaningless
        }
    }
    if let Some(Value::Array(enum_items)) = schema.get("enum")
        && !enum_items.iter().any(|e| json_value_equals(e, value))
    {
        at(
            &mut out,
            "not_in_vocab",
            "app.common.validation.not_in_vocab".to_string(),
            "",
        );
    }
    if let Some(const_val) = schema.get("const")
        && !json_value_equals(const_val, value)
    {
        let dumped = ext_json_stringify(const_val, None);
        at(
            &mut out,
            "schema_mismatch",
            kmsg(
                "app.common.validation.must_equal",
                Some(Value::object([(
                    "value".to_string(),
                    Value::string(dumped),
                )])),
            ),
            "",
        );
    }

    if let Value::Str(s) = value {
        let vlen = js_strlen(s);
        if let Some(min_l) = meta_num(schema.get("minLength"))
            && (vlen as f64) < min_l
        {
            at(
                &mut out,
                "too_small",
                kmsg(
                    "app.common.validation.min_chars",
                    Some(params_num("count", min_l)),
                ),
                "",
            );
        }
        if let Some(max_l) = meta_num(schema.get("maxLength"))
            && (vlen as f64) > max_l
        {
            at(
                &mut out,
                "too_big",
                kmsg(
                    "app.common.validation.max_chars",
                    Some(params_num("count", max_l)),
                ),
                "",
            );
        }
        // format before pattern: zod projects BOTH for .email()/.uuid()/
        // friends, so when the format check fails the pattern issue is
        // guaranteed redundant — emit one.
        let mut format_failed = false;
        if let Some(fmt) = obj_str(schema, "format")
            && let Some(check) = format_check(fmt)
            && !check(s)
        {
            format_failed = true;
            at(&mut out, "invalid_string", validation_format_key(fmt), "");
        }
        if !format_failed
            && let Some(pattern) = obj_str(schema, "pattern")
            && let Ok(re) = Regex::new(pattern)
            && !re.is_match(s)
        {
            at(
                &mut out,
                "invalid_string",
                "app.common.validation.regex_mismatch".to_string(),
                "",
            );
        }
        // unverifiable pattern — never fail-closed on it
    }

    // numeric constraints — Number or BigInt, exact mixed comparison.
    let numeric_value: Option<&Value> = match value {
        Value::Number(_) | Value::BigInt(_) => Some(value),
        _ => None,
    };
    if let Some(num) = numeric_value {
        let cmp_to = |bound: f64| -> std::cmp::Ordering {
            match num {
                Value::Number(n) => n.partial_cmp(&bound).unwrap_or(std::cmp::Ordering::Equal),
                Value::BigInt(b) => cmp_bigint_f64(b, bound),
                _ => std::cmp::Ordering::Equal,
            }
        };
        if let Some(minimum) = meta_num(schema.get("minimum"))
            && cmp_to(minimum) == std::cmp::Ordering::Less
        {
            at(
                &mut out,
                "too_small",
                kmsg(
                    "app.common.validation.minimum",
                    Some(params_num("min", minimum)),
                ),
                "",
            );
        }
        if let Some(maximum) = meta_num(schema.get("maximum"))
            && cmp_to(maximum) == std::cmp::Ordering::Greater
        {
            at(
                &mut out,
                "too_big",
                kmsg(
                    "app.common.validation.maximum",
                    Some(params_num("max", maximum)),
                ),
                "",
            );
        }
        if let Some(ex_min) = meta_num(schema.get("exclusiveMinimum"))
            && cmp_to(ex_min) != std::cmp::Ordering::Greater
        {
            at(
                &mut out,
                "too_small",
                kmsg(
                    "app.common.validation.exclusive_minimum",
                    Some(params_num("min", ex_min)),
                ),
                "",
            );
        }
        if let Some(ex_max) = meta_num(schema.get("exclusiveMaximum"))
            && cmp_to(ex_max) != std::cmp::Ordering::Less
        {
            at(
                &mut out,
                "too_big",
                kmsg(
                    "app.common.validation.exclusive_maximum",
                    Some(params_num("max", ex_max)),
                ),
                "",
            );
        }
        if let Some(multiple) = meta_num(schema.get("multipleOf"))
            && multiple != 0.0
            && !is_multiple_of(num, multiple)
        {
            at(
                &mut out,
                "schema_mismatch",
                kmsg(
                    "app.common.validation.multiple_of",
                    Some(params_num("of", multiple)),
                ),
                "",
            );
        }
    }

    if let Value::Array(items) = value {
        if let Some(min_items) = meta_num(schema.get("minItems"))
            && (items.len() as f64) < min_items
        {
            at(
                &mut out,
                "too_small",
                kmsg(
                    "app.common.validation.min_items",
                    Some(params_num("count", min_items)),
                ),
                "",
            );
        }
        if let Some(max_items) = meta_num(schema.get("maxItems"))
            && (items.len() as f64) > max_items
        {
            at(
                &mut out,
                "too_big",
                kmsg(
                    "app.common.validation.max_items",
                    Some(params_num("count", max_items)),
                ),
                "",
            );
        }
        if let Some(Value::Object(item_schema)) = schema.get("items") {
            for (i, item) in items.iter().enumerate() {
                let sub_path = format!("{path}[{i}]");
                out.extend(json_schema_check(item, item_schema, &sub_path));
            }
        }
    }

    if let Value::Object(obj) = value {
        if let Some(Value::Array(required)) = schema.get("required") {
            for k in required {
                if let Value::Str(key) = k
                    && obj.get(key).is_none()
                {
                    let sub = join_path(path, key);
                    at(
                        &mut out,
                        "required",
                        "app.common.validation.required".to_string(),
                        &sub,
                    );
                }
            }
        }
        let properties = schema.get("properties").and_then(Value::as_object);
        let additional = schema
            .get("additionalProperties")
            .and_then(Value::as_object);
        for (key, v) in obj.iter() {
            let prop = properties
                .and_then(|p| p.get(key))
                .and_then(Value::as_object);
            if let Some(prop_schema) = prop {
                let sub = join_path(path, key);
                out.extend(json_schema_check(v, prop_schema, &sub));
            } else if let Some(additional_schema) = additional {
                let sub = join_path(path, key);
                out.extend(json_schema_check(v, additional_schema, &sub));
            }
            // additionalProperties:false — intentionally not enforced (zod
            // strip semantics)
        }
    }
    out
}

/// multipleOf verdict — exact BigInt path when the divisor is an integral
/// magnitude in range, f64 modulo otherwise (zero-ness is sign-invariant
/// across the python floored / rust truncated modulo divide — the only
/// consumption here is the != 0 test).
fn is_multiple_of(num: &Value, multiple: f64) -> bool {
    if let Value::BigInt(b) = num
        && multiple.fract() == 0.0
        && multiple.abs() < 9.0e15
    {
        let divisor: BigInt = format!("{multiple:.0}")
            .parse()
            .unwrap_or_else(|_| BigInt::from(1));
        return (b % divisor) == BigInt::from(0);
    }
    let x = match num {
        Value::Number(n) => *n,
        Value::BigInt(b) => b.to_string().parse::<f64>().unwrap_or(f64::NAN),
        _ => return true,
    };
    x % multiple == 0.0
}

// ---------------------------------------------------------------------------
// check_field_value — per-column rules (the wire value, already parsed).
// ---------------------------------------------------------------------------

/// Exact-decimal materialization mirroring dec(): accepts Decimal instances,
/// canonical/wire strings, BigInt (the bigint wire form) and Number. A
/// Number converts through its shortest-roundtrip decimal text (Rust f64
/// Display is shortest-roundtrip exactly like the python repr) — never
/// through the binary expansion.
fn decimal_of(value: &Value) -> Option<primebrick_decimal::Decimal> {
    match value {
        Value::Decimal(d) => Some(d.clone()),
        Value::BigInt(i) => Some(primebrick_decimal::from_big_int(i.clone(), 0)),
        Value::Number(n) => {
            if !n.is_finite() {
                return None;
            }
            primebrick_decimal::try_from_number(*n).ok()
        }
        Value::Str(s) => primebrick_decimal::try_parse(s).ok(),
        _ => None,
    }
}

/// Validate one column's wire value (JSON fields already parsed).
/// `required` handled by the caller (check_entity_fields). `tz_valid` is the
/// IANA probe injected by the caller — core is zero-IO, the zone database
/// lives in dal-pg tzif (module docstring).
pub fn check_field_value(
    col: &OrderedObject,
    value: &Value,
    path: Option<&str>,
    tz_valid: &dyn Fn(&str) -> bool,
) -> Vec<FieldIssue> {
    let col_key = obj_str(col, "key").unwrap_or("");
    let p = path.unwrap_or(col_key).to_string();
    let mut out: Vec<FieldIssue> = Vec::new();
    macro_rules! at {
        ($code:expr, $message:expr) => {
            out.push(field_issue(&p, $code, "app.common.validation.not_in_vocab"))
        };
        ($code:expr, $message:expr, $sub:expr) => {
            out.push(field_issue(&$sub, $code, &$message))
        };
    }

    // Seq-bound: the wire value is a SEQUENCE DIRECTIVE, never the literal —
    // the repository resolves it in-transaction. Checked before every type
    // branch: the directive object is not the column type.
    if obj_str(col, "format") == Some("sequence") {
        let directive = parse_sequence_directive(value, tz_valid, &|t| is_datetime(t));
        if directive.is_none() {
            at!(
                "schema_mismatch",
                "app.common.validation.sequence_directive".to_string()
            );
            return out;
        }
        // D4-A: an expr directive whose rendered `start` value overflows the
        // column can only fail at INSERT — reject it here.
        if let Some(crate::sequence::SequenceDirective {
            selector: crate::sequence::SeqSelector::Def { pattern, start, .. },
            ..
        }) = &directive
            && let Some(max_length) = meta_num(col.get("max_length"))
            && let Ok(parsed) = parse_sequence_pattern(pattern)
        {
            // The rendered length is what matters — civil parts of now
            // in UTC. LEDGERED FRONTIER: a tz-carrying directive would
            // render in its zone at write time; the zone conversion
            // needs the tzif database (dal-pg) and core is zero-IO —
            // the first-net verdict here is UTC-based, the resolver
            // enforces the exact length at write. No golden vector
            // carries tz — measured, never assumed.
            let now = time::OffsetDateTime::now_utc();
            let parts = crate::sequence::CivilParts {
                year: now.year() as i64,
                month: now.month() as u32,
                day: now.day() as u32,
                hour24: now.hour() as u32,
                minute: now.minute() as u32,
                second: now.second() as u32,
            };
            // {sez} partitions are supplied at write — the resolver
            // enforces; a render error here is never a verdict.
            if let Ok(rendered) = render_sequence_value(&parsed, *start, Some(&parts), &[])
                && (js_strlen(&rendered) as f64) > max_length
            {
                at!(
                    "too_big",
                    kmsg(
                        "app.common.validation.max_chars",
                        Some(params_num("count", max_length)),
                    )
                );
            }
        }
        return out;
    }

    if obj_str(col, "type") == Some("boolean") || obj_str(col, "pg_type") == Some("boolean") {
        if !matches!(value, Value::Bool(_)) {
            at!("invalid_type", expected_type_msg(&["boolean"]));
        }
        return out;
    }

    if let Some(kind) = numeric_kind_of(col) {
        if kind == "decimal" {
            // Exact path — pg numeric/format:"money" values compare through
            // Decimal so bounds keep full precision.
            let Some(d) = decimal_of(value) else {
                at!("invalid_type", expected_type_msg(&["number"]));
                return out;
            };
            let zero = primebrick_decimal::try_parse("0").unwrap_or_else(|_| unreachable!());
            if truthy_flag(col, "unsigned") && primebrick_decimal::cmp(&d, &zero) < 0 {
                at!(
                    "too_small",
                    kmsg(
                        "app.common.validation.minimum",
                        Some(params_num("min", 0.0))
                    )
                );
            }
            if let Some(min) = meta_num(col.get("min"))
                && let Ok(bound) = primebrick_decimal::try_from_number(min)
                && primebrick_decimal::cmp(&d, &bound) < 0
            {
                at!(
                    "too_small",
                    kmsg(
                        "app.common.validation.minimum",
                        Some(params_num("min", min))
                    )
                );
            }
            if let Some(max) = meta_num(col.get("max"))
                && let Ok(bound) = primebrick_decimal::try_from_number(max)
                && primebrick_decimal::cmp(&d, &bound) > 0
            {
                at!(
                    "too_big",
                    kmsg(
                        "app.common.validation.maximum",
                        Some(params_num("max", max))
                    )
                );
            }
            return out;
        }
        // number/bigint kinds — wire integers materialize as BigInt.
        let is_numeric = matches!(value, Value::Number(_) | Value::BigInt(_));
        if !is_numeric {
            at!("invalid_type", expected_type_msg(&["number"]));
            return out;
        }
        let cmp_to = |bound: f64| -> std::cmp::Ordering {
            match value {
                Value::Number(n) => n.partial_cmp(&bound).unwrap_or(std::cmp::Ordering::Equal),
                Value::BigInt(b) => cmp_bigint_f64(b, bound),
                _ => std::cmp::Ordering::Equal,
            }
        };
        if truthy_flag(col, "unsigned") && cmp_to(0.0) == std::cmp::Ordering::Less {
            at!(
                "too_small",
                kmsg(
                    "app.common.validation.minimum",
                    Some(params_num("min", 0.0))
                )
            );
        }
        if let Some(min) = meta_num(col.get("min"))
            && cmp_to(min) == std::cmp::Ordering::Less
        {
            at!(
                "too_small",
                kmsg(
                    "app.common.validation.minimum",
                    Some(params_num("min", min))
                )
            );
        }
        if let Some(max) = meta_num(col.get("max"))
            && cmp_to(max) == std::cmp::Ordering::Greater
        {
            at!(
                "too_big",
                kmsg(
                    "app.common.validation.maximum",
                    Some(params_num("max", max))
                )
            );
        }
        return out;
    }

    let is_json_column = obj_str(col, "format") == Some("json")
        || matches!(obj_str(col, "pg_type"), Some("jsonb") | Some("json"));
    if is_json_column {
        // truthiness of the reference: an empty/absent schema object never
        // constrains — `if col.get("json_schema")` is falsy on {}.
        if let Some(Value::Object(schema)) = col.get("json_schema")
            && !schema.is_empty()
        {
            for i in json_schema_check(value, schema, "") {
                let code = if i.code == "invalid_type" {
                    "schema_mismatch"
                } else {
                    i.code.as_str()
                };
                let sub = if i.path.is_empty() {
                    p.clone()
                } else {
                    join_path(&p, &i.path)
                };
                at!(code, i.message, sub);
            }
        }
        return out;
    }

    // string-ish columns
    let Value::Str(s) = value else {
        at!("invalid_type", expected_type_msg(&["string"]));
        return out;
    };
    let vlen = js_strlen(s);
    if let Some(max_length) = meta_num(col.get("max_length"))
        && (vlen as f64) > max_length
    {
        at!(
            "too_big",
            kmsg(
                "app.common.validation.max_chars",
                Some(params_num("count", max_length)),
            )
        );
    }
    if let Some(min_length) = meta_num(col.get("min_length"))
        && (vlen as f64) < min_length
    {
        at!(
            "too_small",
            kmsg(
                "app.common.validation.min_chars",
                Some(params_num("count", min_length)),
            )
        );
    }

    // `format` before `pattern` — same dedupe as json_schema_check: when
    // the format check fails the pattern issue is redundant.
    let issues_before_format = out.len();
    let fmt_key = obj_str(col, "format").map(validation_format_key);
    let fmt_fail = |out: &mut Vec<FieldIssue>| {
        if let Some(key) = &fmt_key {
            out.push(field_issue(&p, "invalid_string", key));
        }
    };

    match obj_str(col, "format") {
        Some("email") => {
            if !is_email(s) {
                fmt_fail(&mut out);
            }
        }
        Some("url") => {
            if !is_valid_url(s) {
                fmt_fail(&mut out);
            }
        }
        Some("nats_subject") => {
            if !is_valid_nats_subject(s) {
                fmt_fail(&mut out);
            }
        }
        Some("schedule_spec") => {
            let spec_err = schedule_spec_error(s);
            // The floor gets its own key — "runs too often" is not "invalid
            // format" and the user must know the minimum exists.
            if spec_err == Some("below_min_interval") {
                at!(
                    "schema_mismatch",
                    "app.common.validation.schedule_spec_min_interval".to_string()
                );
            } else if spec_err.is_some() {
                fmt_fail(&mut out);
            }
        }
        Some("color_hex") => {
            if !is_color_hex(s) {
                fmt_fail(&mut out);
            }
        }
        Some("phone") => {
            if !is_phone(s) {
                fmt_fail(&mut out);
            }
        }
        Some("date") => {
            if !is_iso_date(s) {
                fmt_fail(&mut out);
            }
        }
        Some("datetime") => {
            if !is_datetime(s) {
                fmt_fail(&mut out);
            }
        }
        Some("time") => {
            if !is_clock_time(s) {
                fmt_fail(&mut out);
            }
        }
        Some("identifier") => {
            if !is_identifier(s) {
                fmt_fail(&mut out);
            }
        }
        Some("snake_key") => {
            if !is_snake_key(s) {
                fmt_fail(&mut out);
            }
        }
        Some("dotted_key") => {
            if !is_dotted_key(s) {
                fmt_fail(&mut out);
            }
        }
        Some("dotted_glob") => {
            if !is_dotted_glob(s) {
                fmt_fail(&mut out);
            }
        }
        Some("slug") => {
            if !is_slug(s) {
                fmt_fail(&mut out);
            }
        }
        Some("no_space") => {
            if !is_no_space(s) {
                fmt_fail(&mut out);
            }
        }
        Some("lang") => {
            if !is_lang(s) {
                fmt_fail(&mut out);
            }
        }
        Some("sequence_pattern") => {
            // Authored pattern string — the SAME parser the wire directive and
            // the form widget run; the verdict can never drift.
            if parse_sequence_pattern(s).is_err() {
                fmt_fail(&mut out);
            }
        }
        Some("revive_interval") => {
            // axis grammar: `'N unit'` interval or the `'at <ISO>'` pin.
            if parse_revive_spec(s).is_none() {
                fmt_fail(&mut out);
            }
        }
        Some("revive_offset") => {
            // the switch axis — interval or `'until <ISO>'`.
            if parse_grace_spec(s).is_none() {
                fmt_fail(&mut out);
            }
        }
        _ => {}
    }

    if out.len() == issues_before_format
        && let Some(pattern) = obj_str(col, "pattern")
        && !pattern.is_empty()
        && let Ok(re) = Regex::new(pattern)
        && !re.is_match(s)
    {
        at!(
            "invalid_string",
            "app.common.validation.regex_mismatch".to_string()
        );
    }
    // authored pattern invalid — config bug, not a value failure

    if obj_str(col, "type") == Some("badge")
        && let Some(Value::Object(vocab)) = col
            .get("badge")
            .and_then(|b| b.as_object())
            .and_then(|b| b.get("values"))
    {
        // jsonb-array storage means the column IS a value set: every
        // element must be in the declared vocabulary. Scalar storage
        // keeps the single-membership check.
        if let Value::Array(entries) = value {
            let all_in = entries
                .iter()
                .all(|e| matches!(e, Value::Str(es) if vocab.get(es).is_some()));
            if !all_in {
                at!(
                    "not_in_vocab",
                    "app.common.validation.not_in_vocab".to_string()
                );
            }
        } else if let Value::Str(sv) = value
            && vocab.get(sv).is_none()
        {
            at!(
                "not_in_vocab",
                "app.common.validation.not_in_vocab".to_string()
            );
        }
    }
    out
}

// ---------------------------------------------------------------------------
// check_entity_fields — entity-level wire validation.
// ---------------------------------------------------------------------------

/// Validate a wire entity object against `meta.columns` — mirror of
/// checkEntityFields (field-validation.ts).
///
/// Required = `nullable is False` AND client-writable: `audited` columns,
/// `meta.uid` (server-generated identity), `managed` columns (server-filled
/// keys), `kind calculated/virtual` (server-computed read projections),
/// seq-bound and db_default columns (the write completes by construction)
/// are system-managed — an absent one is NOT a violation. A PRESENT empty
/// value still fails `nullable is False` — clients must not send managed
/// fields at all. Presence semantics are the reference contract verbatim:
/// KEY presence, never value-nullness. Unknown entity keys are ignored.
///
/// `partial` — update semantics: only present keys validated, absent
/// required fields skipped. `existing` — the pre-write row state for the
/// write_once lifecycle; None on create and whenever the caller does not
/// carry the row (the rule is vacuous then, exactly like the reference).
/// `tz_valid` — the injected IANA probe (zero-IO doctrine, module docs).
pub fn check_entity_fields(
    meta: &Value,
    entity: &OrderedObject,
    partial: bool,
    existing: Option<&OrderedObject>,
    tz_valid: &dyn Fn(&str) -> bool,
) -> Vec<FieldIssue> {
    let mut out: Vec<FieldIssue> = Vec::new();
    let meta_obj = meta.as_object();
    let columns: &[Value] = match meta_obj
        .and_then(|m| m.get("columns"))
        .and_then(Value::as_array)
    {
        Some(c) => c,
        None => &[],
    };
    let uid = meta_obj
        .and_then(|m| m.get("uid"))
        .and_then(Value::as_str)
        .unwrap_or("");

    for col_value in columns {
        let Some(col) = col_value.as_object() else {
            continue;
        };
        let key = col.get("key").and_then(Value::as_str).unwrap_or("");
        let present = entity.get(key).is_some();
        if !present {
            let kind = col.get("kind").and_then(Value::as_str).unwrap_or("");
            let managed = truthy_flag(col, "audited")
                || key == uid
                || truthy_flag(col, "managed")
                || kind == "calculated"
                || kind == "virtual"
                // Seq-bound: absent on create = allocate from the field's
                // default sequence — the directive is optional input,
                // never a literal.
                || matches!(col.get("seq"), Some(v) if !v.is_null())
                // db_default: the physical defaultSql completes the write
                // when the key is absent — omission is completable by
                // construction, never an incomplete write.
                || truthy_flag(col, "db_default");
            if !partial && matches!(col.get("nullable"), Some(Value::Bool(false))) && !managed {
                out.push(field_issue(
                    key,
                    "required",
                    "app.common.validation.required",
                ));
            }
            continue;
        }
        // `immutable` is create-set / frozen afterwards — its presence in an
        // update payload is a contract violation in itself (the merged-value
        // question never arises: the field is simply not writable on update).
        // Relation edge ends are the first producers (@Relation injects it);
        // create (`not partial`) is exempt — create IS the write that sets it.
        if partial && truthy_flag(col, "immutable") {
            out.push(field_issue(
                key,
                "immutable",
                "app.common.validation.immutable",
            ));
            continue;
        }
        let value = entity.get(key).unwrap_or(&Value::Null);
        // `write_once` is the until-set lifecycle (NOT immutable): writable
        // while the row holds no value, frozen forever once set — absolute,
        // no correction path: a same-value rewrite IS a write on a frozen
        // column, and clearing is one too. A touch = key present — the wire
        // carries no undefined, so a present key IS a defined value (a null
        // write on a frozen column is the clearing attempt, refused alike).
        // Evaluated only when the caller passes the pre-write row state;
        // writing a still-empty column is the legitimate first write.
        if partial
            && truthy_flag(col, "write_once")
            && let Some(existing_row) = existing
        {
            let cur = existing_row.get(key);
            let frozen = match cur {
                Some(Value::Null) | None => false,
                Some(Value::Str(cs)) => !cs.is_empty(),
                Some(_) => true,
            };
            if frozen {
                out.push(field_issue(
                    key,
                    "write_once",
                    "app.common.validation.write_once",
                ));
                continue;
            }
        }
        let empty_string = matches!(value, Value::Str(s) if s.is_empty());
        if value.is_null() || empty_string {
            if matches!(col.get("nullable"), Some(Value::Bool(false))) {
                out.push(field_issue(
                    key,
                    "required",
                    "app.common.validation.required",
                ));
            }
            continue;
        }
        out.extend(check_field_value(col, value, None, tz_valid));
    }

    // ── `@IanaOf` pair atomicity — the instant+zone pair is ONE logical
    //    field: any write carrying exactly ONE of the two columns is a
    //    malformed write of that field, on create and update alike.
    //    Presence-based and stateless — the pair either travels together
    //    or not at all (both-null is a coherent write; one-absent never
    //    is). The pairing fact lives on the INSTANT column's meta
    //    (`datetime_iana_toggle.record_iana_field`); the issue lands on
    //    the MISSING partner so the writer learns what to add, not what
    //    to remove.
    for col_value in columns {
        let Some(col) = col_value.as_object() else {
            continue;
        };
        let zone_key = col
            .get("datetime_iana_toggle")
            .and_then(Value::as_object)
            .and_then(|t| t.get("record_iana_field"))
            .and_then(Value::as_str)
            .unwrap_or("");
        if zone_key.is_empty() {
            continue;
        }
        let key = col.get("key").and_then(Value::as_str).unwrap_or("");
        let has_instant = entity.get(key).is_some();
        let has_zone = entity.get(zone_key).is_some();
        if has_instant != has_zone {
            let missing = if has_instant { zone_key } else { key };
            out.push(field_issue(
                missing,
                "incomplete_pair",
                "app.common.validation.incomplete_pair",
            ));
        }
    }
    out
}
