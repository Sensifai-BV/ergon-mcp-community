//! Explicit connector lifecycle state machine (Stage 03 §4).

use serde::{Deserialize, Serialize};

use crate::RuntimeError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ConnectorState {
    Discovered,
    Verified,
    Authorized,
    Starting,
    Running,
    Unhealthy,
    Stopping,
    Stopped,
    Crashed,
    Quarantined,
    Rejected,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateTransitionRecord {
    pub from: ConnectorState,
    pub to: ConnectorState,
    pub timestamp_ns: i64,
    pub reason: String,
}

#[derive(Debug, Clone)]
pub struct ConnectorLifecycleFsm {
    connector_id: String,
    state: ConnectorState,
    restart_attempts: u32,
    history: Vec<StateTransitionRecord>,
}

impl ConnectorLifecycleFsm {
    pub fn new(connector_id: impl Into<String>) -> Self {
        Self {
            connector_id: connector_id.into(),
            state: ConnectorState::Discovered,
            restart_attempts: 0,
            history: Vec::new(),
        }
    }

    pub fn connector_id(&self) -> &str {
        &self.connector_id
    }

    pub fn state(&self) -> ConnectorState {
        self.state
    }

    pub fn restart_attempts(&self) -> u32 {
        self.restart_attempts
    }

    pub fn reset_restart_attempts(&mut self) {
        self.restart_attempts = 0;
    }

    pub fn increment_restart_attempts(&mut self) -> u32 {
        self.restart_attempts = self.restart_attempts.saturating_add(1);
        self.restart_attempts
    }

    pub fn history(&self) -> &[StateTransitionRecord] {
        &self.history
    }

    pub fn can_transition(from: ConnectorState, to: ConnectorState) -> bool {
        use ConnectorState::*;
        matches!(
            (from, to),
            (Discovered, Verified | Rejected)
                | (Verified, Authorized | Rejected)
                | (Authorized, Starting | Rejected | Stopped)
                | (
                    Starting,
                    Running | Crashed | Unhealthy | Stopping | Quarantined | Rejected
                )
                | (Running, Unhealthy | Stopping | Crashed | Quarantined)
                | (Unhealthy, Running | Stopping | Crashed | Quarantined)
                | (Crashed, Starting | Quarantined | Stopped | Rejected)
                | (Stopping, Stopped | Crashed | Quarantined)
                | (Stopped, Discovered | Authorized | Starting | Rejected)
                | (Quarantined, Stopped)
                | (Rejected, Discovered)
        )
    }

    pub fn transition(
        &mut self,
        to: ConnectorState,
        timestamp_ns: i64,
        reason: impl Into<String>,
    ) -> Result<&StateTransitionRecord, RuntimeError> {
        let from = self.state;
        if !Self::can_transition(from, to) {
            return Err(RuntimeError::IllegalStateTransition {
                connector_id: self.connector_id.clone(),
                from,
                to,
            });
        }
        self.state = to;
        self.history.push(StateTransitionRecord {
            from,
            to,
            timestamp_ns,
            reason: reason.into(),
        });
        Ok(self.history.last().expect("just pushed"))
    }
}
