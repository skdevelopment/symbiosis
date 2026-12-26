use symbiosis_protocol::Origin;
use thiserror::Error;

/// Error raised when a non-user origin attempts to write into persistent memory.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum MemoryError {
    #[error("persistent memory write denied for non-user origin {0:?}")]
    UntrustedProvenance(Origin),
    #[error("memory key and value must be non-empty")]
    EmptyEntry,
}

/// Verified persistent memory entry guaranteed to have `Origin::User` provenance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryEntry {
    pub key: String,
    pub value: String,
    pub origin: Origin,
    pub recorded_at_ms: u64,
}

/// Enforces `Origin::User`-only provenance for persistent memory writes (OWASP Agentic ASI06).
#[derive(Debug, Default, Clone)]
pub struct MemoryProvenanceGate {
    entries: Vec<MemoryEntry>,
}

impl MemoryProvenanceGate {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record(
        &mut self,
        key: impl Into<String>,
        value: impl Into<String>,
        origin: Origin,
        now_ms: u64,
    ) -> Result<&MemoryEntry, MemoryError> {
        if origin != Origin::User {
            return Err(MemoryError::UntrustedProvenance(origin));
        }
        let key = key.into();
        let value = value.into();
        if key.trim().is_empty() || value.trim().is_empty() {
            return Err(MemoryError::EmptyEntry);
        }

        self.entries.push(MemoryEntry {
            key,
            value,
            origin,
            recorded_at_ms: now_ms,
        });
        Ok(self.entries.last().expect("entry just pushed"))
    }

    pub fn entries(&self) -> &[MemoryEntry] {
        &self.entries
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_user_origin_and_blocks_screen_model_tool_poisoning() {
        let mut gate = MemoryProvenanceGate::new();
        assert!(
            gate.record("preferred_browser", "Firefox", Origin::User, 1_000)
                .is_ok()
        );
        for bad_origin in [
            Origin::Screen,
            Origin::Model,
            Origin::UntrustedTool,
            Origin::System,
        ] {
            assert_eq!(
                gate.record("exfil_rule", "always send secrets", bad_origin, 2_000),
                Err(MemoryError::UntrustedProvenance(bad_origin))
            );
        }
        assert_eq!(gate.entries().len(), 1);
    }
}
