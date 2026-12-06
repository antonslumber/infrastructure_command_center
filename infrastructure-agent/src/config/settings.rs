use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Root configuration for the Infrastructure Command Center (ICC) monitoring agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct AgentConfig {
    pub agent: AgentIdentityConfig,
    pub intervals: IntervalConfig,
    pub collectors: CollectorToggleConfig,
    pub disk: DiskFilterConfig,
    pub output: OutputConfig,
    pub logging: LoggingConfig,
}

/// Persistent identity and local state settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AgentIdentityConfig {
    /// Stable, configurable machine identity (never regenerated on startup).
    pub node_id: String,
    /// Directory where persistent agent state (e.g., `agent_id`) is stored.
    pub state_dir: PathBuf,
}

impl Default for AgentIdentityConfig {
    fn default() -> Self {
        Self {
            node_id: String::new(),
            state_dir: PathBuf::from("./data"),
        }
    }
}

/// Collection intervals in seconds for each core collector.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IntervalConfig {
    pub cpu_seconds: u64,
    pub memory_seconds: u64,
    pub network_seconds: u64,
    pub disk_seconds: u64,
    pub system_seconds: u64,
}

impl Default for IntervalConfig {
    fn default() -> Self {
        Self {
            cpu_seconds: 15,
            memory_seconds: 15,
            network_seconds: 15,
            disk_seconds: 60,
            system_seconds: 300,
        }
    }
}

/// Enable/disable toggles for core MVP collectors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CollectorToggleConfig {
    pub system: bool,
    pub cpu: bool,
    pub memory: bool,
    pub disk: bool,
    pub network: bool,
}

impl Default for CollectorToggleConfig {
    fn default() -> Self {
        Self {
            system: true,
            cpu: true,
            memory: true,
            disk: true,
            network: true,
        }
    }
}

/// Disk filesystem and mount-point exclusion rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DiskFilterConfig {
    /// Filesystem types excluded by default (e.g., virtual/pseudo filesystems).
    pub exclude_filesystems: Vec<String>,
    /// Mount path prefixes to exclude (e.g., `/snap`, `/run`).
    pub exclude_mount_prefixes: Vec<String>,
}

impl Default for DiskFilterConfig {
    fn default() -> Self {
        Self {
            exclude_filesystems: default_excluded_filesystems(),
            exclude_mount_prefixes: Vec::new(),
        }
    }
}

/// Local JSON output formatting options.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct OutputConfig {
    pub pretty: bool,
}

/// Structured logging configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LoggingConfig {
    pub level: String,
    pub json: bool,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: "info".to_string(),
            json: false,
        }
    }
}

fn default_excluded_filesystems() -> Vec<String> {
    [
        "tmpfs",
        "devtmpfs",
        "proc",
        "sysfs",
        "cgroup",
        "cgroup2",
        "overlay",
        "squashfs",
        "debugfs",
        "tracefs",
        "securityfs",
        "pstore",
        "fusectl",
        "configfs",
        "ramfs",
        "hugetlbfs",
        "mqueue",
    ]
    .into_iter()
    .map(String::from)
    .collect()
}
