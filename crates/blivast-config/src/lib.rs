#![forbid(unsafe_code)]

//! Declarative, versioned policy configuration for BlivAST.

mod schema;

pub use schema::{
    Action, AuditCfg, AuthCfg, Config, ConfigError, InjectionCfg, MlConfig, Mode, PolicyCfg,
    ServerCfg, TlsCfg, Transport, WebhookCfg,
};
