#![forbid(unsafe_code)]

//! Policy engine for BlivAST: the [`Interceptor`] trait, [`Decision`] type,
//! the fail-closed [`InterceptorChain`], and built-in interceptors.

mod builtins;
mod chain;
mod decision;
mod detect_adapter;

pub use builtins::{DenyPaths, ScopeTools};
pub use chain::{Interceptor, InterceptorChain, PANIC_DENY_CODE};
pub use decision::Decision;
pub use detect_adapter::DetectAdapter;
