//! Error shapes of primebrick-core — hand-written, zero-dependency,
//! byte-contractual Display text where the wire contract owns the message.

use std::fmt;

/// The ext-json contract violation error. The Display text carries the
/// byte-exact contractual marker (`ext-json: … @position`) — the wire
/// contract compares from that marker onward; the `ExtJsonError:` prefix
/// is the engine-detail mirror of the reference `SyntaxError:` prefix
/// (explicitly non-contractual, spec §6.2).
#[derive(Debug, Clone, PartialEq)]
pub struct ExtJsonError {
    /// The contractual message body — everything after the engine prefix,
    /// starting with the `ext-json:` marker.
    pub body: String,
}

impl ExtJsonError {
    pub fn new(body: impl Into<String>) -> Self {
        Self { body: body.into() }
    }
}

impl fmt::Display for ExtJsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ExtJsonError: {}", self.body)
    }
}

impl std::error::Error for ExtJsonError {}
