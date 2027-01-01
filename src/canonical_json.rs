//! canonical_json — the canonical serialization every platform signature is
//! computed over (fabric-spec spec/canonical-json.md): migration manifests,
//! brick enrollment proofs, runtime certificates, service payload proofs.
//! Byte-exactness across languages is the entire contract — one divergent
//! byte and every cross-language verification fails silently.
//!
//! Native port, never converter-generated (documented D-RS6 classification):
//! the TypeScript reference `primebrick-dal-v3 migrations/manifest.ts
//! canonicalJson` is compact BECAUSE it delegates scalar semantics and key
//! ordering to the ECMAScript host (`JSON.stringify`, `Array.sort`). The
//! porting difficulty lives entirely in reproducing host semantics the
//! converter has no source to draw from — the same classification the python
//! lane reached (`primebrick_core/canonical_json.py`). The golden vectors
//! are the contract; judgment stays in the harness, never here.
//!
//! Scalar formatting and string escaping mirror the ext-json wire codec
//! byte-for-byte (same ECMAScript semantics: ryu-js number printing, JSON
//! escape rules) — the two surfaces pin the same bytes through independent
//! golden corpora, so any drift is measured on both, never silent.

use crate::Value;

/// Serialize a value to its single canonical byte string.
///
/// Rules (spec/canonical-json.md):
/// - integers emit decimal digits, type-agnostic (bigint and number-typed
///   integers produce identical bytes — load-bearing for the sign-before /
///   verify-after ext-json boundary crossing);
/// - floats print byte-exact ECMAScript `Number::toString` semantics via
///   ryu-js; non-finite emits `null`, negative zero emits `0`;
/// - object keys sort in UTF-16 CODE UNIT order recursively — the sort key
///   is the UTF-16BE byte encoding, whose byte order preserves code-unit
///   magnitude ordering byte-wise;
/// - arrays keep insertion order — never sorted;
/// - string escaping follows JSON.stringify: only `"` `\` and control
///   characters below 0x20 escape (shorthands where they exist, `\u00xx`
///   lowercase otherwise); non-ASCII stays raw;
/// - zero whitespace anywhere.
///
/// Semantic kinds (Decimal/Instant/Bytes/Vector) canonicalize through their
/// wire degradation — the reference domain carries plain JSON only, so the
/// degraded tree is the honest mirror of what the TypeScript side signs.
pub fn canonical_json(value: &Value) -> String {
    let mut out = String::new();
    write_canonical(&mut out, value);
    out
}

fn write_canonical(out: &mut String, value: &Value) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::BigInt(v) => out.push_str(&v.to_string()),
        Value::Number(n) => write_number(out, *n),
        Value::Str(s) => write_string(out, s),
        Value::Array(arr) => {
            out.push('[');
            for (idx, item) in arr.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_canonical(out, item);
            }
            out.push(']');
        }
        Value::Object(obj) => {
            // UTF-16 code unit order: encode each key as UTF-16BE bytes —
            // big-endian byte order preserves code-unit magnitude ordering
            // byte-wise. The divergence from rust's native (UTF-8 byte)
            // ordering is contractual on astral-plane keys: a key whose
            // first UTF-16 unit is a high surrogate sorts BEFORE BMP
            // characters above 0xDFFF, where codepoint order would place
            // every astral character after all BMP characters.
            let mut keyed: Vec<(Vec<u8>, &str, &Value)> =
                obj.iter().map(|(k, v)| (utf16be_bytes(k), k, v)).collect();
            keyed.sort_by(|a, b| a.0.cmp(&b.0));
            out.push('{');
            for (idx, (_, k, v)) in keyed.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_string(out, k);
                out.push(':');
                write_canonical(out, v);
            }
            out.push('}');
        }
        Value::Decimal(_) | Value::Instant(_) | Value::Bytes(_) | Value::Vector(_) => {
            write_canonical(out, &value.to_wire());
        }
    }
}

fn utf16be_bytes(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(|u| u.to_be_bytes()).collect()
}

fn write_number(out: &mut String, n: f64) {
    if !n.is_finite() {
        // JSON.stringify serializes NaN/Infinity as null
        out.push_str("null");
        return;
    }
    out.push_str(ryu_js::Buffer::new().format(n));
}

fn write_string(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}
