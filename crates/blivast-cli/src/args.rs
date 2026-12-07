use std::path::PathBuf;

use clap::{Parser, Subcommand};

/// BlivAST — zero-trust security firewall for AI agents & MCP.
#[derive(Debug, Parser)]
#[command(name = "blivast", version, about)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run the proxy for the configured MCP server, wiring agent stdio.
    Run {
        #[arg(long)]
        config: PathBuf,
    },
    /// Load and validate a config file without running.
    Validate {
        #[arg(long)]
        config: PathBuf,
    },
    /// Audit log operations.
    Audit {
        #[command(subcommand)]
        cmd: AuditCmd,
    },
}

#[derive(Debug, Subcommand)]
pub enum AuditCmd {
    /// Verify the hash chain of an audit log.
    Verify {
        #[arg(long)]
        path: PathBuf,
    },
}
