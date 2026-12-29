//! The PLC directory client, gated (spec § Creating a new account, decided 2026-12-22).
//!
//! A client reads any https directory, but submits only to a loopback one (tests and
//! local development) or with a [`Confirmed`] token for that very operation. The token
//! comes only from [`confirm_on_tty`], which shows the operation on `/dev/tty` and wants
//! the DID typed back. The gate is here, not in the CLI, so daemon commands and resumed
//! operations pass it too. Redirects are refused: a 307 would re-send the operation
//! elsewhere.

use pdsswarm_core::plc::{
    log_status, parse_audit_log, validate_log, AuditEntry, DidStatus, PlcError, PlcOp, PlcState,
};
use pdsswarm_core::Cid;
use reqwest::{StatusCode, Url};
use serde_json::Value;

use crate::tty::Tty;

#[derive(Debug, thiserror::Error)]
pub enum PlcClientError {
    #[error("directory {0}")]
    BadBase(String),
    #[error("this operation was not confirmed on the terminal for this directory")]
    NotConfirmed,
    #[error("confirmation refused: {0}")]
    ConfirmRefused(String),
    #[error("the directory answered with a redirect ({0}); refused")]
    Redirect(u16),
    /// The directory refused the operation (a 4xx): it was not applied.
    #[error("the directory refused the operation ({status}): {message}")]
    Rejected { status: u16, message: String },
    /// No answer, or a 5xx: the operation may or may not have been applied.
    #[error("the directory is unreachable: {0}")]
    Transport(String),
    #[error("the directory has no log for {0}")]
    NoLog(String),
    #[error("the directory's answer: {0}")]
    Plc(#[from] PlcError),
    #[error("terminal: {0}")]
    Tty(String),
}

/// What a client may submit to.
pub enum Gate {
    /// A loopback directory only.
    Loopback,
    /// Any directory, reads only.
    ReadOnly,
    /// Any directory, and the one operation that was confirmed on the terminal.
    Confirmed(Confirmed),
}

/// A typed-back confirmation of one operation. Only [`confirm_on_tty`] makes one, and
/// the identity journal keeps its CID (decided 2026-12-22) so a resumed operation is
/// sent without asking again.
#[derive(Debug)]
pub struct Confirmed {
    cid: Cid,
}

impl Confirmed {
    /// A confirmation the identity journal recorded, taken on a terminal earlier.
    pub(crate) fn recorded(cid: Cid) -> Confirmed {
        Confirmed { cid }
    }

    pub fn cid(&self) -> Cid {
        self.cid
    }
}

/// Show `op` and the `directory` it goes to on the terminal, and require
/// `did_or_create` (the DID, or `create` for a genesis) typed back exactly.
pub fn confirm_on_tty(
    tty: &dyn Tty,
    op: impl Into<PlcOp>,
    did_or_create: &str,
    directory: &str,
) -> Result<Confirmed, PlcClientError> {
    let op: PlcOp = op.into();
    let cid = op
        .cid()
        .map_err(|e| PlcClientError::Plc(PlcError::Encode(e)))?;
    let shown = serde_json::to_string_pretty(&op.to_json()).unwrap_or_default();
    let tty_err = |e: std::io::Error| PlcClientError::Tty(e.to_string());
    tty.show(&format!(
        "This operation goes to the PLC directory {directory} and cannot be taken back:\n{shown}\n"
    ))
    .map_err(tty_err)?;
    let answer = tty
        .read_line(&format!("Type {did_or_create} to submit it: "))
        .map_err(tty_err)?;
    if answer.trim() != did_or_create {
        return Err(PlcClientError::ConfirmRefused(format!(
            "expected {did_or_create}"
        )));
    }
    Ok(Confirmed { cid })
}

pub struct PlcClient {
    base: Url,
    loopback: bool,
    confirmed: Option<Cid>,
    http: reqwest::Client,
}

impl PlcClient {
    pub fn new(base: Url, gate: Gate) -> Result<PlcClient, PlcClientError> {
        crate::daemon::check_runtime_url(base.as_str()).map_err(PlcClientError::BadBase)?;
        let loopback = crate::daemon::is_loopback(&base);
        let confirmed = match gate {
            Gate::Loopback if !loopback => {
                return Err(PlcClientError::BadBase(format!(
                    "{base} is not loopback, and nothing was confirmed on the terminal"
                )))
            }
            Gate::Loopback | Gate::ReadOnly => None,
            Gate::Confirmed(c) => Some(c.cid),
        };
        Ok(PlcClient {
            base,
            loopback,
            confirmed,
            http: crate::http::client(crate::http::Config::SERVICE).expect("reqwest client"),
        })
    }

    pub fn base(&self) -> &Url {
        &self.base
    }

    /// Whether this client submits without a terminal confirmation.
    pub fn is_loopback(&self) -> bool {
        self.loopback
    }

    /// The same directory, treated as public: every submission needs a terminal
    /// confirmation, loopback or not. Only stricter; tests use it to drive the
    /// confirmation path against a loopback mock.
    pub fn strict(mut self) -> PlcClient {
        self.loopback = false;
        self
    }

    /// The same directory, submitting the confirmed operation.
    pub fn confirmed(&self, c: Confirmed) -> PlcClient {
        PlcClient {
            base: self.base.clone(),
            loopback: self.loopback,
            confirmed: Some(c.cid),
            http: self.http.clone(),
        }
    }

    fn url(&self, did: &str, tail: &str) -> Result<Url, PlcClientError> {
        if !did.starts_with("did:plc:") || did.contains(['/', '?', '#']) {
            return Err(PlcClientError::BadBase(format!("not a did:plc: {did}")));
        }
        self.base
            .join(&format!("/{did}{tail}"))
            .map_err(|e| PlcClientError::BadBase(e.to_string()))
    }

    /// `/{did}/log/audit`, parsed and checked; empty if the directory has no such DID.
    pub async fn audit_log(&self, did: &str) -> Result<Vec<AuditEntry>, PlcClientError> {
        let resp = self
            .http
            .get(self.url(did, "/log/audit")?)
            .send()
            .await
            .map_err(|e| PlcClientError::Transport(e.to_string()))?;
        let status = resp.status();
        if status.is_redirection() {
            return Err(PlcClientError::Redirect(status.as_u16()));
        }
        if status == StatusCode::NOT_FOUND {
            return Ok(Vec::new());
        }
        if !status.is_success() {
            return Err(PlcClientError::Transport(format!("audit log: {status}")));
        }
        let v: Value = resp
            .json()
            .await
            .map_err(|e| PlcClientError::Transport(e.to_string()))?;
        Ok(parse_audit_log(did, &v)?)
    }

    /// The DID's current state (the audit log, validated); a tombstoned DID has none
    /// (`PlcError::Tombstoned`).
    pub async fn state(&self, did: &str) -> Result<PlcState, PlcClientError> {
        let log = self.audit_log(did).await?;
        if log.is_empty() {
            return Err(PlcClientError::NoLog(did.into()));
        }
        Ok(validate_log(did, &log)?)
    }

    /// Whether the DID is active or tombstoned (the audit log, validated).
    pub async fn status(&self, did: &str) -> Result<DidStatus, PlcClientError> {
        let log = self.audit_log(did).await?;
        if log.is_empty() {
            return Err(PlcClientError::NoLog(did.into()));
        }
        Ok(log_status(did, &log)?)
    }

    /// POST `op` to `/{did}`.
    pub async fn submit(&self, did: &str, op: impl Into<PlcOp>) -> Result<(), PlcClientError> {
        let op: PlcOp = op.into();
        let cid = op
            .cid()
            .map_err(|e| PlcClientError::Plc(PlcError::Encode(e)))?;
        if !self.loopback && self.confirmed != Some(cid) {
            return Err(PlcClientError::NotConfirmed);
        }
        let resp = self
            .http
            .post(self.url(did, "")?)
            .json(&op.to_json())
            .send()
            .await
            .map_err(|e| PlcClientError::Transport(e.to_string()))?;
        let status = resp.status();
        if status.is_success() {
            return Ok(());
        }
        if status.is_redirection() {
            return Err(PlcClientError::Redirect(status.as_u16()));
        }
        if status.is_client_error() {
            let body: Value = resp.json().await.unwrap_or(Value::Null);
            return Err(PlcClientError::Rejected {
                status: status.as_u16(),
                message: body["message"]
                    .as_str()
                    .or(body["error"].as_str())
                    .unwrap_or("")
                    .to_string(),
            });
        }
        Err(PlcClientError::Transport(format!("submit: {status}")))
    }
}
