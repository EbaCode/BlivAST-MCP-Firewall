#![forbid(unsafe_code)]

//! Core types for BlivAST: JSON-RPC 2.0 message model and errors.

mod context;
mod error;
mod message;

pub use context::{Direction, MsgContext};
pub use error::CoreError;
pub use message::{Message, RpcError};

pub use serde_json::Value;
