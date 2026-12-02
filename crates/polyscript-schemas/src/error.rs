//! Operating errors for live schema fetching, parsing, and snapshot persistence.

use std::fmt;

/// Operating error returned by `polyscript-schemas` (never panics on network/upstream errors).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SchemaError {
    Config(String),
    Http { url: String, message: String },
    Parse { source: String, message: String },
    MissingUpstreamSymbol { source: String, symbol: String },
    Io { path: String, message: String },
}

impl fmt::Display for SchemaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(msg) => write!(f, "schema config error: {msg}"),
            Self::Http { url, message } => write!(f, "HTTP fetch failed for `{url}`: {message}"),
            Self::Parse { source, message } => write!(f, "failed to parse `{source}`: {message}"),
            Self::MissingUpstreamSymbol { source, symbol } => {
                write!(
                    f,
                    "live upstream schema drift in `{source}`: expected symbol `{symbol}` was missing"
                )
            }
            Self::Io { path, message } => write!(f, "IO error at `{path}`: {message}"),
        }
    }
}

impl std::error::Error for SchemaError {}
