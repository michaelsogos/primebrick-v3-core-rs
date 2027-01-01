//! value model, ext-json codec and crypto primitives of the Primebrick fabric
//!
//! Surfaces land slice-per-slice against the conformance harness — RS-W02
//! brings the ext-json codec (conversion of primebrick-v3-core/src/ext-json.ts).

pub mod canonical_json;
pub mod field_crypto;
pub mod field_validation;
pub mod generated;
pub mod logger_format;
pub mod nav_tree;
pub mod os_random;
pub mod sequence;

pub use generated::ext_json::{
    ExtJsonError, OrderedObject, Value, ext_json_parse, ext_json_stringify, instant_iso_millis,
};
pub use generated::message_envelope::{
    ENVELOPE_MARKER, MessageEnvelope, MessageOpenError, OpenedEnvelope, is_envelope, open_envelope,
    rewrap_envelope, seal_envelope,
};
pub use generated::message_key_provider::derive_message_key;

pub use canonical_json::canonical_json;

/// The unscaled-magnitude type of wire integers is part of the public
/// surface — re-exported so consumers never need their own pin.
pub use num_bigint::BigInt;
/// The instant type of `Value::Instant` is likewise public surface —
/// consumers convert/hydrate instants without pinning time themselves
/// (load-bearing: sdk-rs export helpers consume it).
pub use time::OffsetDateTime;
