//! value model, ext-json codec and crypto primitives of the Primebrick fabric
//!
//! Surfaces land slice-per-slice against the conformance harness — RS-W02
//! brings the ext-json codec (conversion of primebrick-v3-core/src/ext-json.ts).

pub mod error;
pub mod generated;
pub mod value;

pub use error::ExtJsonError;
pub use generated::ext_json::{ext_json_parse, ext_json_stringify};
pub use value::{OrderedObject, Value};

/// The unscaled-magnitude type of wire integers is part of the public
/// surface — re-exported so consumers never need their own pin.
pub use num_bigint::BigInt;
