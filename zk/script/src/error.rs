//! CLI errors: a stable code, a message and a process exit code.

use bz_zk_lib::{request::RequestError, StatementError};
use serde_json::{json, Value};

/// Process exit codes of `bzprove`.
pub mod exit {
    /// The statement does not hold, or a proof / artifact failed verification.
    pub const REJECTED: i32 = 1;
    /// The request, artifact or command line is malformed.
    pub const INPUT: i32 = 2;
    /// The environment cannot do what was asked (prover unavailable, proving failed).
    pub const ENVIRONMENT: i32 = 3;
}

#[derive(Debug)]
pub struct CliError {
    pub code: &'static str,
    pub message: String,
    pub exit: i32,
    pub details: Option<Value>,
}

impl CliError {
    pub fn input(code: &'static str, message: impl Into<String>) -> Self {
        Self { code, message: message.into(), exit: exit::INPUT, details: None }
    }

    pub fn rejected(code: &'static str, message: impl Into<String>) -> Self {
        Self { code, message: message.into(), exit: exit::REJECTED, details: None }
    }

    pub fn environment(code: &'static str, message: impl Into<String>) -> Self {
        Self { code, message: message.into(), exit: exit::ENVIRONMENT, details: None }
    }

    pub fn with_details(mut self, details: Value) -> Self {
        self.details = Some(details);
        self
    }

    pub fn to_json(&self, command: &str) -> Value {
        let mut error = json!({ "code": self.code, "message": self.message });
        if let Some(details) = &self.details {
            error["details"] = details.clone();
        }
        json!({ "success": false, "command": command, "error": error })
    }
}

impl From<StatementError> for CliError {
    fn from(error: StatementError) -> Self {
        let exit = match error {
            StatementError::InvalidInput(_) => exit::INPUT,
            _ => exit::REJECTED,
        };
        Self { code: error.code(), message: error.to_string(), exit, details: None }
    }
}

impl From<RequestError> for CliError {
    fn from(error: RequestError) -> Self {
        let code = match error {
            RequestError::SchemaVersion(_) => "E_SCHEMA_VERSION",
            RequestError::MissingScenario => "E_MISSING_SCENARIO",
            RequestError::MissingSalt => "E_MISSING_SALT",
        };
        Self::input(code, error.to_string())
    }
}

pub type CliResult<T> = Result<T, CliError>;
