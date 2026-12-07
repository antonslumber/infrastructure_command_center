use crate::telemetry::TelemetryEnvelope;
use std::io::{self, Write};
use thiserror::Error;

/// Errors that can occur when serializing or writing local telemetry JSON.
#[derive(Debug, Error)]
pub enum OutputError {
    #[error("failed to serialize telemetry envelope: {0}")]
    Serialize(#[from] serde_json::Error),

    #[error("failed to write telemetry output: {0}")]
    Write(#[from] io::Error),
}

/// Writes a single [`TelemetryEnvelope`] as one complete JSON object followed by
/// a newline and flushes the underlying writer.
///
/// Called from a single scheduler/output task so JSON records never interleave.
pub fn write_envelope<W: Write>(
    writer: &mut W,
    envelope: &TelemetryEnvelope,
    pretty: bool,
) -> Result<(), OutputError> {
    if pretty {
        serde_json::to_writer_pretty(&mut *writer, envelope)?;
    } else {
        serde_json::to_writer(&mut *writer, envelope)?;
    }
    writer.write_all(b"\n")?;
    writer.flush()?;
    Ok(())
}
