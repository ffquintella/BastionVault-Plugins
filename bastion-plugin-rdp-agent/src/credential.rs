//! The call's login, redeemed once with `resource_rdp_credential`
//! (`src/plugins/rdp_host.rs`): bound by the host to this invocation, the
//! resource, the profile, the handle and the checked endpoint, and burnt on
//! the first presentation. The worker redeems it only after the target's
//! TLS identity passed the pin check (src/session.rs).

use bastion_plugin_sdk::process::HostCallError;
use serde_json::{json, Value};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{Code, WorkerError};
use crate::request::{ActRequest, Leg};

/// The host call.
pub const HOST_CALL: &str = "resource_rdp_credential";

/// Where the worker gets the login: the host in production, a mock in tests.
pub trait CredentialSource {
    /// One `resource_rdp_credential` call with `params`; the raw reply.
    fn release(&self, params: Value) -> Result<Value, HostCallError>;
}

/// A released login. Every field is wiped on drop; `Debug` shows none.
pub struct RdpLogin {
    /// The account without its domain qualifier.
    pub username: Zeroizing<String>,
    /// From `DOMAIN\user`; `None` for a UPN or a bare name.
    pub domain: Option<Zeroizing<String>>,
    pub password: Zeroizing<String>,
}

impl std::fmt::Debug for RdpLogin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RdpLogin(<redacted>)")
    }
}

/// Wipe every string of a reply the worker does not keep.
fn scrub(v: &mut Value) {
    match v {
        Value::String(s) => s.zeroize(),
        Value::Object(m) => m.values_mut().for_each(scrub),
        Value::Array(a) => a.iter_mut().for_each(scrub),
        _ => {}
    }
}

/// `DOMAIN\user` splits; a UPN (`user@domain`) stays whole with no domain,
/// as CredSSP takes it (the desktop client's `normalize_logon`).
fn split_logon(name: &str) -> (Zeroizing<String>, Option<Zeroizing<String>>) {
    match name.split_once('\\') {
        Some((domain, user)) => (
            Zeroizing::new(user.to_string()),
            Some(domain).filter(|d| !d.is_empty()).map(|d| Zeroizing::new(d.to_string())),
        ),
        None => (Zeroizing::new(name.to_string()), None),
    }
}

/// Redeem the call's grant and check that what came back is a password for
/// an NLA logon at exactly this call's resource, profile and endpoint. A
/// bastion call has no grant to redeem: it is refused here, before the host
/// is asked, so the worker never even tries a release on that leg.
pub fn redeem(source: &dyn CredentialSource, req: &ActRequest) -> Result<RdpLogin, WorkerError> {
    let Leg::Direct { credential_handle } = &req.leg else {
        return Err(WorkerError::new(
            Code::Internal,
            "a bastion call holds no login: the bastion logs on, and nothing is released to the worker",
        ));
    };
    let params = json!({
        "resource": req.resource,
        "profile": req.profile,
        "handle": credential_handle.as_str(),
        "endpoint": req.endpoint.to_string(),
    });
    let mut reply = source.release(params).map_err(|e| {
        WorkerError::new(
            Code::CredentialRefused,
            format!("the vault did not release this call's login ({}: {})", e.code, e.detail),
        )
    })?;
    let result = parse_release(&mut reply, req);
    scrub(&mut reply);
    result
}

fn parse_release(reply: &mut Value, req: &ActRequest) -> Result<RdpLogin, WorkerError> {
    let unsupported = |m: &str| WorkerError::new(Code::CredentialUnsupported, m);
    let text = |k: &str| reply.get(k).and_then(Value::as_str).unwrap_or_default();
    if text("kind") != "password" {
        return Err(unsupported("the released login is not a password; this worker logs on with a password over NLA"));
    }
    if text("security") != "nla" {
        return Err(unsupported("the released password is not for an NLA logon; it is never sent any other way"));
    }
    let endpoint = req.endpoint.to_string();
    let bound = text("resource") == req.resource
        && text("profile") == req.profile
        && text("endpoint") == endpoint
        && text("session_id") == req.session_id;
    if !bound {
        return Err(unsupported("the released login is bound to another call's target; it was not used"));
    }
    let username = text("username");
    if username.is_empty() || username.len() > 256 || username.chars().any(char::is_control) {
        return Err(unsupported("the released login has no usable username"));
    }
    let (username, domain) = split_logon(username);
    if username.is_empty() {
        return Err(unsupported("the released login has no usable username"));
    }
    let password = match reply.get_mut("password").map(Value::take) {
        Some(Value::String(p)) if !p.is_empty() => Zeroizing::new(p),
        Some(mut other) => {
            scrub(&mut other);
            return Err(unsupported("the released login has no password"));
        }
        None => return Err(unsupported("the released login has no password")),
    };
    Ok(RdpLogin { username, domain, password })
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;
    use crate::request::parse_act;

    const PASSWORD: &str = "Tr0ub4dor&3-planted";

    fn request() -> ActRequest {
        let data = json!({
            "session_id": "ar_1", "resource": "win-01", "profile": "agent-ops",
            "target": { "endpoint": "10.0.0.20:3389", "server_name": "win-01", "tls_pin_sha256": null },
            "credential_handle": "h-1", "security": "nla", "desktop": { "width": 1280, "height": 800 },
            "actions": [], "timeout_ms": 45000
        });
        parse_act(data.as_object().unwrap()).unwrap()
    }

    fn reply() -> Value {
        json!({ "kind": "password", "resource": "win-01", "profile": "agent-ops", "endpoint": "10.0.0.20:3389",
                "session_id": "ar_1", "username": "CORP\\svc", "password": PASSWORD, "security": "nla" })
    }

    struct Mock {
        reply: Result<Value, HostCallError>,
        seen: RefCell<Vec<Value>>,
    }

    impl CredentialSource for Mock {
        fn release(&self, params: Value) -> Result<Value, HostCallError> {
            self.seen.borrow_mut().push(params);
            self.reply.clone()
        }
    }

    fn mock(reply: Result<Value, HostCallError>) -> Mock {
        Mock { reply, seen: RefCell::new(Vec::new()) }
    }

    #[test]
    fn the_grant_is_presented_for_exactly_this_call() {
        let m = mock(Ok(reply()));
        let login = redeem(&m, &request()).unwrap();
        assert_eq!(
            m.seen.borrow()[0],
            json!({ "resource": "win-01", "profile": "agent-ops", "handle": "h-1", "endpoint": "10.0.0.20:3389" })
        );
        assert_eq!((login.username.as_str(), login.domain.as_deref().map(String::as_str)), ("svc", Some("CORP")));
        assert_eq!(login.password.as_str(), PASSWORD);
        assert!(!format!("{login:?}").contains(PASSWORD) && !format!("{login:?}").contains("svc"));
    }

    #[test]
    fn a_upn_keeps_its_suffix_and_no_domain() {
        let mut r = reply();
        r["username"] = json!("svc@corp.example");
        let login = redeem(&mock(Ok(r)), &request()).unwrap();
        assert_eq!((login.username.as_str(), login.domain.is_none()), ("svc@corp.example", true));
    }

    /// Each host refusal keeps its code in the message and says nothing else.
    #[test]
    fn a_host_refusal_is_credential_refused() {
        for code in ["forbidden", "no_invocation", "not_granted", "refused", "bad_request"] {
            let e =
                HostCallError { code: code.into(), detail: "handle_mismatch: the handle is not this call's".into() };
            let err = redeem(&mock(Err(e)), &request()).unwrap_err();
            assert_eq!(err.code, Code::CredentialRefused);
            assert!(err.message.contains(code), "{}", err.message);
        }
    }

    /// Anything but an NLA password for this very target is refused, and the
    /// refusal never quotes the password.
    #[test]
    fn a_release_for_anything_else_is_not_used() {
        let cases: Vec<(&str, Value)> = vec![
            ("kind", json!("rustion-ticket")),
            ("security", json!("tls")),
            ("security", Value::Null),
            ("resource", json!("win-02")),
            ("profile", json!("admin")),
            ("endpoint", json!("10.0.0.21:3389")),
            ("session_id", json!("ar_2")),
            ("username", json!("")),
            ("username", json!("CORP\\")),
            ("username", json!("a\nb")),
            ("password", json!("")),
            ("password", json!(5)),
        ];
        for (key, value) in cases {
            let mut r = reply();
            r[key] = value.clone();
            let err = redeem(&mock(Ok(r)), &request()).unwrap_err();
            assert_eq!(err.code, Code::CredentialUnsupported, "{key} = {value}");
            assert!(!err.message.contains(PASSWORD));
        }
        let mut r = reply();
        r.as_object_mut().unwrap().remove("password");
        assert!(redeem(&mock(Ok(r)), &request()).is_err());
    }

    /// On the bastion leg the host is never asked for a login.
    #[test]
    fn a_bastion_call_never_asks_for_a_release() {
        let data = json!({
            "session_id": "ar_1", "resource": "win-01", "profile": "agent-ops",
            "target": { "route": "bastion", "endpoint": "192.0.2.10:3390", "server_name": "b",
                        "tls_pin_sha256": "ab".repeat(32), "ticket": "tkt_00ff" },
            "security": "rustion-tls", "desktop": { "width": 1280, "height": 800 },
            "actions": [], "timeout_ms": 45000
        });
        let req = parse_act(data.as_object().unwrap()).unwrap();
        let m = mock(Ok(reply()));
        assert_eq!(redeem(&m, &req).unwrap_err().code, Code::Internal);
        assert!(m.seen.borrow().is_empty(), "resource_rdp_credential was not called");
    }

    #[test]
    fn scrub_wipes_every_string() {
        let mut v = reply();
        scrub(&mut v);
        assert!(!v.to_string().contains(PASSWORD));
        assert!(!v.to_string().contains("svc"));
    }
}
