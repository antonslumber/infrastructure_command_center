pub mod cpu;
pub mod disk;
pub mod memory;
pub mod network;
pub mod system;

pub const MAX_ERROR_MESSAGE_LEN: usize = 256;

/// Formats and bounds short, controlled collector error descriptions before
/// placing them into `MetricState::Error` or `MetricState::Unavailable`.
///
/// Policy:
/// - This helper is a formatting and length guard (strips control characters,
///   trims whitespace, bounds to `MAX_ERROR_MESSAGE_LEN`), **not** a complete
///   sensitive-data sanitizer.
/// - Callers must pass short, controlled descriptions rather than raw OS error
///   strings, filesystem paths, usernames, environment variables, or secrets.
pub fn sanitize_error_message(controlled_msg: &str) -> String {
    let cleaned: String = controlled_msg
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return "unspecified collector error".to_string();
    }
    if trimmed.chars().count() <= MAX_ERROR_MESSAGE_LEN {
        return trimmed.to_string();
    }
    let truncated: String = trimmed.chars().take(MAX_ERROR_MESSAGE_LEN - 3).collect();
    format!("{truncated}...")
}
