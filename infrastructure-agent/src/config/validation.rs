use crate::config::settings::AgentConfig;
use thiserror::Error;

pub const MIN_INTERVAL_SECONDS: u64 = 1;
pub const MAX_INTERVAL_SECONDS: u64 = 86_400;
pub const MAX_NODE_ID_LEN: usize = 128;

const ALLOWED_LOG_LEVELS: &[&str] = &["trace", "debug", "info", "warn", "error"];

/// Errors returned when validating [`AgentConfig`].
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ValidationError {
    #[error("agent.node_id must not be empty (set in config or via ICC_NODE_ID)")]
    EmptyNodeId,

    #[error("agent.node_id exceeds maximum length of {MAX_NODE_ID_LEN} characters")]
    NodeIdTooLong,

    #[error(
        "agent.node_id contains invalid characters; allowed: ASCII alphanumeric, '-', '_', '.'"
    )]
    InvalidNodeIdChars,

    #[error("agent.state_dir must not be empty")]
    EmptyStateDir,

    #[error("intervals.{field} must be between {MIN_INTERVAL_SECONDS} and {MAX_INTERVAL_SECONDS} seconds, got {value}")]
    InvalidInterval { field: &'static str, value: u64 },

    #[error("logging.level '{0}' is invalid; expected one of: trace, debug, info, warn, error")]
    InvalidLogLevel(String),
}

/// Validates all configuration invariants before the agent starts.
pub fn validate_config(config: &AgentConfig) -> Result<(), ValidationError> {
    validate_node_id(&config.agent.node_id)?;

    if config.agent.state_dir.as_os_str().is_empty() {
        return Err(ValidationError::EmptyStateDir);
    }

    let intervals = [
        ("cpu_seconds", config.intervals.cpu_seconds),
        ("memory_seconds", config.intervals.memory_seconds),
        ("network_seconds", config.intervals.network_seconds),
        ("disk_seconds", config.intervals.disk_seconds),
        ("disk_io_seconds", config.intervals.disk_io_seconds),
        ("system_seconds", config.intervals.system_seconds),
    ];

    for (field, value) in intervals {
        if !(MIN_INTERVAL_SECONDS..=MAX_INTERVAL_SECONDS).contains(&value) {
            return Err(ValidationError::InvalidInterval { field, value });
        }
    }

    let normalized_level = config.logging.level.trim().to_ascii_lowercase();
    if !ALLOWED_LOG_LEVELS.contains(&normalized_level.as_str()) {
        return Err(ValidationError::InvalidLogLevel(
            config.logging.level.clone(),
        ));
    }

    Ok(())
}

fn validate_node_id(node_id: &str) -> Result<(), ValidationError> {
    if node_id.is_empty() {
        return Err(ValidationError::EmptyNodeId);
    }
    if node_id.len() > MAX_NODE_ID_LEN {
        return Err(ValidationError::NodeIdTooLong);
    }
    if !node_id
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
    {
        return Err(ValidationError::InvalidNodeIdChars);
    }
    Ok(())
}
