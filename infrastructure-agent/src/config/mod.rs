pub mod settings;
pub mod validation;

use settings::AgentConfig;
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;
use uuid::Uuid;
use validation::{validate_config, ValidationError};

const AGENT_ID_FILENAME: &str = "agent_id";

/// Errors that can occur while loading configuration or resolving persistent agent identity.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read config file '{path}': {source}")]
    ReadFile {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to parse TOML configuration: {0}")]
    ParseToml(#[from] toml::de::Error),

    #[error("configuration validation failed: {0}")]
    Validation(#[from] ValidationError),

    #[error("failed to access state directory '{path}': {source}")]
    StateDirIo {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("persisted agent_id in '{path}' is invalid: {details}")]
    InvalidPersistedAgentId { path: PathBuf, details: String },
}

/// Loads configuration from a TOML file, applies environment overrides, and validates it.
pub fn load_config(path: &Path) -> Result<AgentConfig, ConfigError> {
    let raw = fs::read_to_string(path).map_err(|source| ConfigError::ReadFile {
        path: path.to_path_buf(),
        source,
    })?;
    load_config_from_str(&raw)
}

/// Parses configuration from a TOML string, applies environment overrides, and validates it.
pub fn load_config_from_str(toml_str: &str) -> Result<AgentConfig, ConfigError> {
    let mut config: AgentConfig = toml::from_str(toml_str)?;
    apply_env_overrides(&mut config);
    validate_config(&config)?;
    Ok(config)
}

/// Applies supported environment variable overrides to a parsed [`AgentConfig`].
pub fn apply_env_overrides(config: &mut AgentConfig) {
    apply_env_overrides_with(config, |key| std::env::var(key).ok());
}

/// Deterministic helper for testing environment overrides without mutating process-wide env vars.
pub fn apply_env_overrides_with<F>(config: &mut AgentConfig, lookup: F)
where
    F: Fn(&str) -> Option<String>,
{
    if let Some(node_id) = lookup("ICC_NODE_ID").filter(|v| !v.trim().is_empty()) {
        config.agent.node_id = node_id.trim().to_string();
    }
    if let Some(state_dir) = lookup("ICC_STATE_DIR").filter(|v| !v.trim().is_empty()) {
        config.agent.state_dir = PathBuf::from(state_dir.trim());
    }
    if let Some(log_level) = lookup("ICC_LOG_LEVEL").filter(|v| !v.trim().is_empty()) {
        config.logging.level = log_level.trim().to_string();
    }
}

/// Loads the persistent `agent_id` UUID from `state_dir/agent_id`, or generates and
/// atomically persists a new UUIDv4 once if the file does not yet exist.
///
/// Safe against concurrent initialization: uses a unique temp file + `hard_link` so an
/// existing valid `agent_id` is never overwritten and partial writes are never exposed.
pub fn resolve_or_create_agent_id(state_dir: &Path) -> Result<Uuid, ConfigError> {
    ensure_state_dir(state_dir)?;

    let id_path = state_dir.join(AGENT_ID_FILENAME);
    if let Some(existing) = try_read_agent_id(&id_path)? {
        return Ok(existing);
    }

    let generated = Uuid::new_v4();
    let tmp_path = state_dir.join(format!("{AGENT_ID_FILENAME}.tmp.{}", Uuid::new_v4()));

    let write_result = write_private_file(&tmp_path, format!("{generated}\n").as_bytes());
    if let Err(source) = write_result {
        let _ = fs::remove_file(&tmp_path);
        return Err(ConfigError::StateDirIo {
            path: tmp_path,
            source,
        });
    }

    match fs::hard_link(&tmp_path, &id_path) {
        Ok(()) => {
            let _ = fs::remove_file(&tmp_path);
            sync_parent_dir(state_dir);
            Ok(generated)
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            let _ = fs::remove_file(&tmp_path);
            try_read_agent_id(&id_path)?.ok_or_else(|| ConfigError::StateDirIo {
                path: id_path,
                source: std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "agent_id disappeared concurrently",
                ),
            })
        }
        Err(source) => {
            let _ = fs::remove_file(&tmp_path);
            Err(ConfigError::StateDirIo {
                path: id_path,
                source,
            })
        }
    }
}

fn ensure_state_dir(state_dir: &Path) -> Result<(), ConfigError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(state_dir)
            .map_err(|source| ConfigError::StateDirIo {
                path: state_dir.to_path_buf(),
                source,
            })?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(state_dir).map_err(|source| ConfigError::StateDirIo {
            path: state_dir.to_path_buf(),
            source,
        })?;
    }
    Ok(())
}

fn try_read_agent_id(id_path: &Path) -> Result<Option<Uuid>, ConfigError> {
    match fs::read_to_string(id_path) {
        Ok(raw) => {
            let parsed = Uuid::parse_str(raw.trim()).map_err(|err| {
                ConfigError::InvalidPersistedAgentId {
                    path: id_path.to_path_buf(),
                    details: err.to_string(),
                }
            })?;
            Ok(Some(parsed))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(ConfigError::StateDirIo {
            path: id_path.to_path_buf(),
            source,
        }),
    }
}

fn write_private_file(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    use std::io::Write;

    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts.open(path)?;
    file.write_all(contents)?;
    file.sync_all()?;
    Ok(())
}

/// Best-effort parent directory fsync on Unix so the newly linked `agent_id`
/// directory entry is durable across power loss. Windows NTFS does not support
/// `sync_all` on directory handles opened this way.
fn sync_parent_dir(dir: &Path) {
    #[cfg(unix)]
    {
        if let Ok(handle) = fs::File::open(dir) {
            let _ = handle.sync_all();
        }
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
}
