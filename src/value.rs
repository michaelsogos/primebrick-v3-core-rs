//! The closed `Value` model of the Primebrick wire — the language-native
//! materialization of ext-json payloads.
//!
//! Mirror of the reference dynamic tree, made honest by the type system:
//! wire values are exactly one of seven kinds. Integer-valued numerics are
//! always [`BigInt`] — arbitrary precision, exact at any length (the wire
//! contract: a signed 64-bit integer is not sufficient). Non-integer
//! numerics are IEEE754 doubles. Objects preserve insertion order — the
//! wire order, contractual in both directions.
//!
//! The model is closed per-slice: the type-mapping surface (RS-W04)
//! additively registers decimal/instant/vector/bytea variants with their
//! documented serialization degradation; ext-json proper never sees them.

use num_bigint::BigInt;

/// Insertion-ordered object node of the wire tree. Insertion order is
/// contractual (the wire order); setting an existing key updates in place,
/// a new key appends — the JavaScript object mutation semantics the
/// reference implementation mirrors.
#[derive(Debug, Clone, PartialEq)]
pub struct OrderedObject {
    entries: Vec<(String, Value)>,
}

impl OrderedObject {
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Upsert — update in place when the key exists, append otherwise.
    pub fn insert(&mut self, key: impl Into<String>, value: Value) {
        let key = key.into();
        if let Some(slot) = self.entries.iter_mut().find(|(k, _)| *k == key) {
            slot.1 = value;
        } else {
            self.entries.push((key, value));
        }
    }

    /// Missing-key-tolerant read.
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.entries.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    /// Keys in insertion order — wire order is contract.
    pub fn keys(&self) -> impl Iterator<Item = &str> {
        self.entries.iter().map(|(k, _)| k.as_str())
    }

    /// Key-value pairs in insertion order.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &Value)> {
        self.entries.iter().map(|(k, v)| (k.as_str(), v))
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl Default for OrderedObject {
    fn default() -> Self {
        Self::new()
    }
}

impl FromIterator<(String, Value)> for OrderedObject {
    fn from_iter<T: IntoIterator<Item = (String, Value)>>(iter: T) -> Self {
        let mut obj = Self::new();
        for (k, v) in iter {
            obj.insert(k, v);
        }
        obj
    }
}

/// A wire value — closed over the seven ext-json kinds.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    /// IEEE754 double — non-integer numerics only in well-formed trees.
    Number(f64),
    /// Integer-valued numerics — arbitrary precision, exact at any length.
    BigInt(BigInt),
    Str(String),
    Array(Vec<Value>),
    Object(OrderedObject),
}

impl Value {
    /// Convenience constructor for object values.
    pub fn object(entries: impl IntoIterator<Item = (String, Value)>) -> Self {
        Self::Object(entries.into_iter().collect())
    }

    /// Convenience constructor for string values.
    pub fn string(s: impl Into<String>) -> Self {
        Self::Str(s.into())
    }

    /// Convenience constructor for bigint values from any integer type.
    pub fn bigint(v: impl Into<BigInt>) -> Self {
        Self::BigInt(v.into())
    }

    pub fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }

    /// Type-test helpers mirroring the reference `typeof` guards.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s),
            _ => None,
        }
    }
    pub fn as_number(&self) -> Option<f64> {
        match self {
            Self::Number(n) => Some(*n),
            _ => None,
        }
    }
    pub fn as_bigint(&self) -> Option<&BigInt> {
        match self {
            Self::BigInt(v) => Some(v),
            _ => None,
        }
    }
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }
    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Self::Array(a) => Some(a),
            _ => None,
        }
    }
    pub fn as_object(&self) -> Option<&OrderedObject> {
        match self {
            Self::Object(o) => Some(o),
            _ => None,
        }
    }
}
