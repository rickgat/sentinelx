//! Error type for catalog loading / validation.

/// Errors raised while parsing or validating the embedded catalog.
#[derive(Debug, thiserror::Error)]
pub enum ThreatLandscapeError {
    /// A catalog document is not valid JSON for the model.
    #[error("catalog parse error in '{file}': {source}")]
    Parse {
        /// Embedded file name.
        file: &'static str,
        /// Underlying serde error.
        #[source]
        source: serde_json::Error,
    },
    /// A catalog document parsed but violates an invariant.
    #[error("catalog case '{case}' invalid: {reason}")]
    Invalid {
        /// Offending case id.
        case: String,
        /// Human-readable reason.
        reason: String,
    },
}
