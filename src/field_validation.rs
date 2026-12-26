//! field_validation — entity-level wire validation (Rust port of
//! primebrick-v3-core/src/field-validation.ts `checkEntityFields`).
//!
//! The pair-atomicity wave (RS-W40) port scope — honest, evidence-based,
//! mirroring the python-ratified precedent
//! (primebrick-v3-core-py/src/primebrick_core/field_validation.py:1-110):
//! every rule implemented here is backed by facts the served meta already
//! emits today (nullable, db_default, managed, audited, uid,
//! datetime_iana_toggle). The shape of the function IS the reference: rules
//! land in the same order, grow by addition, never by redesign.
//!
//! LEDGERED FRONTIER (not ported in this wave, explicit):
//!   - checkFieldValue type coherence — the value-level rulebook (datetime
//!     parsing, closed vocabularies, badge values…): its own wave owns it.
//!     The 8-case golden census never reaches it: the fixture columns carry
//!     no format/pattern/vocabulary facts, so the string-ish branch is
//!     constraint-free by construction.
//!   - `immutable` on update — no immutable column binding exists in the
//!     Rust authoring yet: the rule could never fire honestly.
//!   - `write_once` update-with-existing — structurally present in the
//!     reference for the FE zod binding; no rust consumer passes `existing`
//!     today, and the physical freeze enforcement lives in the write path
//!     (RS-W38) untouched. The parameter exists for signature parity; the
//!     rule activates with its first consumer.
//!
//! Presence semantics are the reference contract verbatim: KEY presence
//! (the `in` operator), never value-nullness — a null-travelling key is a
//! present key.

use crate::Value;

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

fn truthy_flag(col: &crate::OrderedObject, key: &str) -> bool {
    matches!(col.get(key), Some(Value::Bool(true)))
}

/// Validate a wire entity object against `meta.columns` — mirror of
/// checkEntityFields (field-validation.ts:787-866).
///
/// Required = `nullable === false` AND client-writable — `audited` columns,
/// `meta.uid` (server-generated identity), `managed` columns (server-filled
/// keys), `kind calculated/virtual` (server-computed read projections),
/// seq-bound and db_default columns (the write completes by construction)
/// are system-managed — an absent one is NOT a violation. A PRESENT empty
/// value still fails `nullable === false` — clients must not send managed
/// fields at all. Unknown entity keys are ignored — system columns
/// (`uuid`, `version`) need no column.
///
/// `partial` — update semantics: only present keys validated, absent
/// required fields skipped. `existing` — signature parity with the
/// reference; the write_once-with-existing rule is ledgered frontier
/// (module docstring).
pub fn check_entity_fields(
    meta: &Value,
    entity: &crate::OrderedObject,
    partial: bool,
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
                || col.get("seq").is_some()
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
        let value = entity.get(key).unwrap_or(&Value::Null);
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
        // value-level coherence (checkFieldValue) — ledgered frontier, see
        // module docstring: lands with its own wave, never silently half-here.
    }

    // ── `@IanaOf` pair atomicity — the instant+zone pair is ONE logical
    //    field: any write carrying exactly ONE of the two columns is a
    //    malformed write of that field, on create and update alike.
    //    Presence-based and stateless — the pair either travels together
    //    or not at all (both-null is a coherent write; one-absent never
    //    is). The pairing fact lives on the INSTANT column's meta
    //    (`datetime_iana_toggle.record_iana_field`); the issue lands on
    //    the MISSING partner so the writer learns what to add, not what
    //    to remove. (field-validation.ts:846-865 verbatim)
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
