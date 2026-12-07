use thiserror::Error;

/// Errors produced by core parsing/serialization.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error("invalid JSON-RPC message: {0}")]
    Parse(String),
}
