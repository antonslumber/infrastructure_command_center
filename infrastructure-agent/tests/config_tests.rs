use infrastructure_agent::config::settings::AgentConfig;
use infrastructure_agent::config::validation::{validate_config, ValidationError};
use infrastructure_agent::config::{
    apply_env_overrides_with, load_config, load_config_from_str, resolve_or_create_agent_id,
    ConfigError,
};
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use tempfile::TempDir;

#[test]
fn parses_example_config_file() {
    let example_path = Path::new("config/agent.example.toml");
    let config = load_config(example_path).expect("example config must parse and validate");

    assert_eq!(config.agent.node_id, "node_001");
    assert_eq!(config.intervals.cpu_seconds, 15);
    assert_eq!(config.intervals.memory_seconds, 60);
    assert_eq!(config.intervals.network_seconds, 15);
    assert_eq!(config.intervals.disk_seconds, 60);
    assert_eq!(config.intervals.disk_io_seconds, 15);
    assert_eq!(config.intervals.system_seconds, 300);
    assert!(config.collectors.cpu);
    assert!(config.collectors.disk_io);
    assert!(config.collectors.network);
    assert!(config.network.exclude_interfaces.is_empty());
    assert!(!config.output.pretty);
    assert_eq!(config.logging.level, "info");
}

#[test]
fn applies_defaults_for_omitted_sections() {
    let toml = r#"
[agent]
node_id = "vps-eu-01"
"#;
    let config = load_config_from_str(toml).expect("minimal config with node_id must succeed");

    assert_eq!(config.agent.node_id, "vps-eu-01");
    assert_eq!(config.intervals.cpu_seconds, 15);
    assert_eq!(config.intervals.disk_seconds, 60);
    assert!(config.collectors.network);
    assert!(config
        .disk
        .exclude_filesystems
        .contains(&"tmpfs".to_string()));
}

#[test]
fn applies_environment_overrides_deterministically() {
    let mut config = AgentConfig::default();
    config.agent.node_id = "initial-node".to_string();

    let mut env_map = HashMap::new();
    env_map.insert("ICC_NODE_ID", "override-node-99");
    env_map.insert("ICC_STATE_DIR", "/var/lib/icc-agent");
    env_map.insert("ICC_LOG_LEVEL", "debug");

    apply_env_overrides_with(&mut config, |key| {
        env_map.get(key).map(|v| (*v).to_string())
    });
    validate_config(&config).expect("overridden config must be valid");

    assert_eq!(config.agent.node_id, "override-node-99");
    assert_eq!(
        config.agent.state_dir,
        Path::new("/var/lib/icc-agent").to_path_buf()
    );
    assert_eq!(config.logging.level, "debug");
}

#[test]
fn rejects_empty_node_id() {
    let toml = r#"
[agent]
node_id = ""
"#;
    let err = load_config_from_str(toml).expect_err("empty node_id must fail validation");
    assert!(matches!(
        err,
        ConfigError::Validation(ValidationError::EmptyNodeId)
    ));
}

#[test]
fn rejects_invalid_node_id_characters_and_length() {
    let mut cfg = AgentConfig::default();
    cfg.agent.node_id = "bad node/id".to_string();
    assert_eq!(
        validate_config(&cfg),
        Err(ValidationError::InvalidNodeIdChars)
    );

    cfg.agent.node_id = "a".repeat(129);
    assert_eq!(validate_config(&cfg), Err(ValidationError::NodeIdTooLong));
}

#[test]
fn rejects_out_of_range_intervals() {
    let mut cfg = AgentConfig::default();
    cfg.agent.node_id = "node_ok".to_string();
    cfg.intervals.cpu_seconds = 0;

    assert_eq!(
        validate_config(&cfg),
        Err(ValidationError::InvalidInterval {
            field: "cpu_seconds",
            value: 0,
        })
    );

    cfg.intervals.cpu_seconds = 15;
    cfg.intervals.disk_seconds = 86_401;
    assert_eq!(
        validate_config(&cfg),
        Err(ValidationError::InvalidInterval {
            field: "disk_seconds",
            value: 86_401,
        })
    );
}

#[test]
fn rejects_invalid_log_level_and_empty_state_dir() {
    let mut cfg = AgentConfig::default();
    cfg.agent.node_id = "node_ok".to_string();
    cfg.logging.level = "verbose".to_string();

    assert_eq!(
        validate_config(&cfg),
        Err(ValidationError::InvalidLogLevel("verbose".to_string()))
    );

    cfg.logging.level = "info".to_string();
    cfg.agent.state_dir = "".into();
    assert_eq!(validate_config(&cfg), Err(ValidationError::EmptyStateDir));
}

#[test]
fn persists_and_reuses_agent_id_without_regeneration() {
    let temp = TempDir::new().expect("tempdir");
    let state_dir = temp.path().join("state");

    let first = resolve_or_create_agent_id(&state_dir).expect("create agent_id");
    let second = resolve_or_create_agent_id(&state_dir).expect("read existing agent_id");

    assert_eq!(first, second);
    assert!(state_dir.join("agent_id").exists());
}

#[test]
fn fails_explicitly_on_corrupted_agent_id_file() {
    let temp = TempDir::new().expect("tempdir");
    let state_dir = temp.path();
    fs::write(state_dir.join("agent_id"), "not-a-valid-uuid\n").expect("write corrupt id");

    let err = resolve_or_create_agent_id(state_dir).expect_err("corrupt agent_id must fail");
    assert!(matches!(err, ConfigError::InvalidPersistedAgentId { .. }));
}

#[test]
fn concurrent_agent_id_initialization_converges_on_single_uuid() {
    let temp = TempDir::new().expect("tempdir");
    let state_dir = temp.path().join("concurrent_state");

    let handles: Vec<_> = (0..8)
        .map(|_| {
            let dir = state_dir.clone();
            std::thread::spawn(move || resolve_or_create_agent_id(&dir).expect("resolve id"))
        })
        .collect();

    let ids: Vec<_> = handles
        .into_iter()
        .map(|h| h.join().expect("thread join"))
        .collect();

    for id in &ids[1..] {
        assert_eq!(id, &ids[0]);
    }
}
