//! How a call fails, as the vault reads it (`src/plugins/agent_rdp.rs`
//! `worker_error`): a non-zero status and `{"error": "<code>: <message>"}`,
//! where `<code>` is lower-case ASCII and `_`. The vault maps
//! `tls_pin_mismatch` to `mcp_session_host_key_mismatch` and every other code
//! to `mcp_rdp_refused`, so the message may reach the model: it never carries
//! the password, the username, typed text or pixels.

use bastion_plugin_sdk::Response;
use serde_json::json;
use zeroize::Zeroizing;

/// The longest message the worker returns.
const MAX_MESSAGE_CHARS: usize = 400;

/// Every stable code the worker answers with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Code {
    /// The invocation is malformed or an action is outside the vault's rules.
    BadRequest,
    /// Not `write v2/rdp/act`.
    NotFound,
    /// No caller block on the invocation.
    Forbidden,
    /// The host refused `resource_rdp_credential`.
    CredentialRefused,
    /// The release is not a password for an NLA logon at this call's target.
    CredentialUnsupported,
    /// TCP to the endpoint failed.
    ConnectFailed,
    /// The TLS handshake failed for a reason other than the pin.
    TlsFailed,
    /// The target's certificate is not the pinned one.
    TlsPinMismatch,
    /// The target would not negotiate CredSSP (NLA).
    NlaRequired,
    /// Bastion leg: the bastion's listener did not take the ticket (it asked
    /// for NLA, which only its classical login path does).
    TicketRefused,
    /// CredSSP failed: the target refused the login.
    LogonFailed,
    /// The target sent a Server Redirection PDU, which is not followed.
    Redirected,
    /// The target did not give the fixed 1280x800 desktop.
    DesktopSizeRefused,
    /// The RDP exchange failed after the logon.
    ProtocolError,
    /// The target ended the session before the capture.
    SessionEnded,
    /// `timeout_ms` elapsed.
    TimedOut,
    /// The host cancelled the invocation, or a lifecycle event ended it.
    Cancelled,
    /// The compressed frame does not fit one plugin-protocol message.
    FrameTooLarge,
    Internal,
}

impl Code {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BadRequest => "bad_request",
            Self::NotFound => "not_found",
            Self::Forbidden => "forbidden",
            Self::CredentialRefused => "credential_refused",
            Self::CredentialUnsupported => "credential_unsupported",
            Self::ConnectFailed => "connect_failed",
            Self::TlsFailed => "tls_failed",
            Self::TlsPinMismatch => "tls_pin_mismatch",
            Self::NlaRequired => "nla_required",
            Self::TicketRefused => "ticket_refused",
            Self::LogonFailed => "logon_failed",
            Self::Redirected => "redirected",
            Self::DesktopSizeRefused => "desktop_size_refused",
            Self::ProtocolError => "protocol_error",
            Self::SessionEnded => "session_ended",
            Self::TimedOut => "timed_out",
            Self::Cancelled => "cancelled",
            Self::FrameTooLarge => "frame_too_large",
            Self::Internal => "internal",
        }
    }

    /// The process-protocol status: any non-zero value is a failure to the
    /// host; the classes only help a reader of the host log.
    fn status(self) -> i32 {
        match self {
            Self::BadRequest => 1,
            Self::NotFound => 2,
            Self::Forbidden => 3,
            Self::CredentialRefused
            | Self::CredentialUnsupported
            | Self::TlsPinMismatch
            | Self::NlaRequired
            | Self::TicketRefused
            | Self::LogonFailed
            | Self::Redirected
            | Self::DesktopSizeRefused => 4,
            Self::ConnectFailed
            | Self::TlsFailed
            | Self::ProtocolError
            | Self::SessionEnded
            | Self::TimedOut
            | Self::Cancelled
            | Self::FrameTooLarge => 5,
            Self::Internal => 7,
        }
    }
}

/// A refusal or failure with its stable code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerError {
    pub code: Code,
    pub message: String,
}

impl WorkerError {
    /// `message` is flattened to one line and bounded.
    pub fn new(code: Code, message: impl AsRef<str>) -> Self {
        Self { code, message: one_line(message.as_ref()) }
    }

    pub fn bad_request(message: impl AsRef<str>) -> Self {
        Self::new(Code::BadRequest, message)
    }

    pub fn into_response(self) -> Response {
        let body = json!({ "error": format!("{}: {}", self.code.as_str(), self.message) });
        Response::err(self.code.status(), serde_json::to_vec(&body).unwrap_or_default())
    }
}

impl std::fmt::Display for WorkerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code.as_str(), self.message)
    }
}

/// Control characters become spaces and the text is cut at
/// [`MAX_MESSAGE_CHARS`], so one error is one bounded line.
fn one_line(text: &str) -> String {
    let mut out: String = text.chars().map(|c| if c.is_control() { ' ' } else { c }).take(MAX_MESSAGE_CHARS).collect();
    if text.chars().count() > MAX_MESSAGE_CHARS {
        out.push('…');
    }
    out
}

/// The secrets of one call (the released password and username, or the
/// bastion's ticket, and every typed text), removed from any message before
/// it leaves the worker. A second line behind the first: no code path puts
/// them in a message.
#[derive(Default)]
pub struct Redactor {
    needles: Vec<Zeroizing<String>>,
}

/// What replaces a secret in a message.
pub const REDACTED: &str = "[redacted]";

impl Redactor {
    pub fn new() -> Self {
        Self::default()
    }

    /// Remove `secret` from every later message. Empty strings are ignored.
    pub fn add(&mut self, secret: &str) {
        if !secret.is_empty() {
            self.needles.push(Zeroizing::new(secret.to_string()));
        }
    }

    pub fn scrub_text(&self, text: &str) -> String {
        let mut out = text.to_string();
        // Longest first, so a secret containing another is removed whole.
        let mut needles: Vec<&str> = self.needles.iter().map(|n| n.as_str()).collect();
        needles.sort_by_key(|n| std::cmp::Reverse(n.len()));
        for needle in needles {
            if out.contains(needle) {
                out = out.replace(needle, REDACTED);
            }
        }
        out
    }

    pub fn scrub(&self, error: WorkerError) -> WorkerError {
        WorkerError { code: error.code, message: self.scrub_text(&error.message) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_code_is_one_the_vault_accepts() {
        // `agent_rdp::is_code`: non-empty, lower-case ASCII and `_` only.
        for code in [
            Code::BadRequest,
            Code::NotFound,
            Code::Forbidden,
            Code::CredentialRefused,
            Code::CredentialUnsupported,
            Code::ConnectFailed,
            Code::TlsFailed,
            Code::TlsPinMismatch,
            Code::NlaRequired,
            Code::TicketRefused,
            Code::LogonFailed,
            Code::Redirected,
            Code::DesktopSizeRefused,
            Code::ProtocolError,
            Code::SessionEnded,
            Code::TimedOut,
            Code::Cancelled,
            Code::FrameTooLarge,
            Code::Internal,
        ] {
            let s = code.as_str();
            assert!(!s.is_empty() && s.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'), "{s}");
            assert_ne!(code.status(), 0, "{s} must fail the invocation");
        }
    }

    #[test]
    fn the_error_body_is_code_colon_message() {
        let r = WorkerError::new(Code::TlsPinMismatch, "the certificate is not the pinned one").into_response();
        assert_eq!(r.status, 4);
        let v: serde_json::Value = serde_json::from_slice(&r.bytes).unwrap();
        assert_eq!(v["error"], "tls_pin_mismatch: the certificate is not the pinned one");
    }

    #[test]
    fn a_message_is_one_bounded_line() {
        let e = WorkerError::new(Code::ProtocolError, format!("a\nb\r\u{1b}[2J{}", "x".repeat(1000)));
        assert!(!e.message.chars().any(char::is_control), "{:?}", e.message);
        assert!(e.message.chars().count() <= MAX_MESSAGE_CHARS + 1);
    }

    #[test]
    fn the_redactor_removes_every_secret_longest_first() {
        let mut r = Redactor::new();
        r.add("hunter2");
        r.add("hunter2-and-more");
        r.add("");
        let e = WorkerError::new(Code::LogonFailed, "server said hunter2-and-more and hunter2 twice");
        let scrubbed = r.scrub(e);
        assert_eq!(scrubbed.message, "server said [redacted] and [redacted] twice");
        assert_eq!(scrubbed.code, Code::LogonFailed);
    }
}
