//! The invocation the vault builds for one agent RDP call
//! (`src/plugins/agent_rdp.rs` `act_request`), parsed strictly. The vault
//! validated the actions before the operator confirmed them; the worker
//! checks them again with the same rules (`bv_mcp::dispatcher::
//! check_rdp_actions`) and refuses, never cleans, anything outside them.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use serde_json::{Map, Value};
use zeroize::Zeroizing;

use crate::error::WorkerError;
use crate::keys::{self, KeyChord};

/// The fixed logical desktop (`RDP_DESKTOP_WIDTH` / `_HEIGHT`): every
/// coordinate is in it, and the worker asks the target for exactly it.
pub const DESKTOP_WIDTH: u16 = 1280;
pub const DESKTOP_HEIGHT: u16 = 800;

/// The vault's per-call bounds (`bv_mcp::dispatcher`, §7.2).
pub const MAX_ACTIONS: usize = 16;
pub const MAX_TYPE_CHARS: usize = 256;
pub const MAX_TYPE_TOTAL_CHARS: usize = 1024;
pub const MAX_SCROLL_NOTCHES: i64 = 10;
pub const MAX_WAIT_MS: u64 = 5000;
pub const MAX_TOTAL_WAIT_MS: u64 = 10_000;

/// `timeout_ms` bounds. The vault's ceiling is 120 s
/// (`BROKERED_CALL_TIMEOUT_SECS_CEILING`); a little room above it.
pub const MIN_TIMEOUT_MS: u64 = 1_000;
pub const MAX_TIMEOUT_MS: u64 = 300_000;

/// Largest invocation accepted (16 actions of at most 1024 typed chars).
pub const MAX_INPUT_BYTES: usize = 64 * 1024;

/// The one operation this worker serves.
pub const ACT_OP: &str = "write";
pub const ACT_PATH: &str = "v2/rdp/act";

const MAX_NAME_LEN: usize = 256;

/// The host's envelope: `{op, path, data, caller}`.
pub struct Envelope {
    pub op: String,
    pub path: String,
    pub data: Map<String, Value>,
    pub has_caller: bool,
}

impl Envelope {
    pub fn parse(input: &[u8]) -> Result<Self, WorkerError> {
        if input.len() > MAX_INPUT_BYTES {
            return Err(WorkerError::bad_request("the invocation is larger than any agent RDP call"));
        }
        let v: Value =
            serde_json::from_slice(input).map_err(|_| WorkerError::bad_request("the envelope is not JSON"))?;
        let text = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        let data = match v.get("data") {
            None | Some(Value::Null) => Map::new(),
            Some(Value::Object(m)) => m.clone(),
            Some(_) => return Err(WorkerError::bad_request("`data` must be an object")),
        };
        let has_caller = v.get("caller").is_some_and(Value::is_object);
        Ok(Self { op: text("op"), path: text("path").trim_matches('/').to_string(), data, has_caller })
    }
}

/// A mouse button.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Button {
    Left,
    Right,
    Middle,
}

/// One validated action, in desktop coordinates.
#[derive(Clone, PartialEq, Eq)]
pub enum Action {
    Click {
        x: u16,
        y: u16,
        button: Button,
        double: bool,
    },
    /// Sent as RDP Unicode keyboard events.
    Type {
        text: Zeroizing<String>,
    },
    Key {
        chord: KeyChord,
    },
    Scroll {
        x: u16,
        y: u16,
        notches: i8,
    },
    Wait {
        ms: u32,
    },
}

impl std::fmt::Debug for Action {
    /// Typed text is never shown, only its length.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Click { x, y, button, double } => write!(f, "Click({x},{y},{button:?},double={double})"),
            Self::Type { text } => write!(f, "Type({} chars)", text.chars().count()),
            Self::Key { chord } => write!(f, "Key({chord:?})"),
            Self::Scroll { x, y, notches } => write!(f, "Scroll({x},{y},{notches})"),
            Self::Wait { ms } => write!(f, "Wait({ms}ms)"),
        }
    }
}

/// How the call is logged on (`target.route`).
pub enum Leg {
    /// The worker logs on to the target over NLA with the login it redeems
    /// once with this handle (`resource_rdp_credential`).
    Direct { credential_handle: Zeroizing<String> },
    /// The worker presents this Rustion ticket in the X.224 routing cookie
    /// at the bastion's RDP listener, over TLS pinned to the listener; the
    /// bastion logs on to the target. No login is released to the worker.
    Bastion { ticket: Zeroizing<String> },
}

impl Leg {
    /// `direct` or `bastion`, for the host log.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Direct { .. } => "direct",
            Self::Bastion { .. } => "bastion",
        }
    }
}

/// One call, validated.
pub struct ActRequest {
    pub session_id: String,
    pub resource: String,
    pub profile: String,
    /// The `ip:port` the vault resolved: the checked target, or the
    /// bastion's RDP listener. The only address the worker dials.
    pub endpoint: SocketAddr,
    /// TLS SNI and, direct, the CredSSP SPN `TERMSRV/<server_name>`; never
    /// dialed.
    pub server_name: String,
    /// SHA-256 of the DER leaf the peer must present: optional direct,
    /// always set for the bastion.
    pub tls_pin: Option<[u8; 32]>,
    pub leg: Leg,
    pub actions: Vec<Action>,
    pub timeout: Duration,
}

impl std::fmt::Debug for ActRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActRequest")
            .field("session_id", &self.session_id)
            .field("resource", &self.resource)
            .field("profile", &self.profile)
            .field("endpoint", &self.endpoint)
            .field("server_name", &self.server_name)
            .field("tls_pinned", &self.tls_pin.is_some())
            .field("leg", &self.leg.name())
            .field("credential_handle_or_ticket", &"<redacted>")
            .field("actions", &self.actions)
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl ActRequest {
    /// Characters typed by the call, for the redactor.
    pub fn typed_texts(&self) -> impl Iterator<Item = &str> {
        self.actions.iter().filter_map(|a| match a {
            Action::Type { text } => Some(text.as_str()),
            _ => None,
        })
    }
}

/// Longest ticket accepted (`tkt_` and 32 hex digits from Rustion today).
pub const MAX_TICKET_LEN: usize = 128;

/// A ticket the worker may write into the X.224 cookie line: `tkt_` and
/// `[A-Za-z0-9_]`, so no CR, LF or space can forge the line's framing.
pub fn parse_ticket(text: &str) -> Option<Zeroizing<String>> {
    let ok = text.len() <= MAX_TICKET_LEN
        && text
            .strip_prefix("tkt_")
            .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'));
    ok.then(|| Zeroizing::new(text.to_string()))
}

/// `data` of `write v2/rdp/act`: exactly the vault's keys, each checked.
/// `target.route` absent (or `direct`) is the direct leg, in exactly the
/// shape vaults before the bastion leg send; `bastion` is the bastion leg,
/// which carries a ticket, a required pin and no credential handle.
pub fn parse_act(data: &Map<String, Value>) -> Result<ActRequest, WorkerError> {
    const KEYS: [&str; 9] = [
        "session_id",
        "resource",
        "profile",
        "target",
        "credential_handle",
        "security",
        "desktop",
        "actions",
        "timeout_ms",
    ];
    if let Some(extra) = data.keys().find(|k| !KEYS.contains(&k.as_str())) {
        return Err(WorkerError::bad_request(format!("unknown field `{}`", printable(extra))));
    }
    let session_id = name(data, "session_id")?;
    let resource = name(data, "resource")?;
    let profile = name(data, "profile")?;
    let target = data
        .get("target")
        .and_then(Value::as_object)
        .ok_or_else(|| WorkerError::bad_request("`target` must be {endpoint, server_name, tls_pin_sha256}"))?;
    let bastion = match target.get("route") {
        None => false,
        Some(Value::String(r)) if r == "direct" => false,
        Some(Value::String(r)) if r == "bastion" => true,
        Some(_) => return Err(WorkerError::bad_request("`target.route` must be \"direct\" or \"bastion\"")),
    };

    let security = data.get("security").and_then(Value::as_str);
    let leg = if bastion {
        if data.contains_key("credential_handle") {
            return Err(WorkerError::bad_request(
                "a bastion call carries no `credential_handle`: the bastion logs on, the worker holds no login",
            ));
        }
        if security != Some("rustion-tls") {
            return Err(WorkerError::bad_request(
                "`security` must be \"rustion-tls\" for a bastion call: TLS to the pinned listener",
            ));
        }
        let ticket = target.get("ticket").and_then(Value::as_str).and_then(parse_ticket).ok_or_else(|| {
            WorkerError::bad_request("`target.ticket` must be a Rustion ticket (`tkt_` and letters, digits or `_`)")
        })?;
        Leg::Bastion { ticket }
    } else {
        let credential_handle = Zeroizing::new(name(data, "credential_handle")?);
        if security != Some("nla") {
            return Err(WorkerError::bad_request("`security` must be \"nla\": the worker logs on with NLA only"));
        }
        Leg::Direct { credential_handle }
    };
    let desktop = data.get("desktop").and_then(Value::as_object).ok_or_else(|| {
        WorkerError::bad_request(format!("`desktop` must be {{width: {DESKTOP_WIDTH}, height: {DESKTOP_HEIGHT}}}"))
    })?;
    let (w, h) = (desktop.get("width").and_then(Value::as_u64), desktop.get("height").and_then(Value::as_u64));
    if desktop.len() != 2 || w != Some(u64::from(DESKTOP_WIDTH)) || h != Some(u64::from(DESKTOP_HEIGHT)) {
        return Err(WorkerError::bad_request(format!(
            "`desktop` must be {{width: {DESKTOP_WIDTH}, height: {DESKTOP_HEIGHT}}}, the fixed agent desktop"
        )));
    }

    let target_keys: &[&str] = if bastion {
        &["route", "endpoint", "server_name", "tls_pin_sha256", "ticket"]
    } else {
        &["route", "endpoint", "server_name", "tls_pin_sha256"]
    };
    if let Some(extra) = target.keys().find(|k| !target_keys.contains(&k.as_str())) {
        return Err(WorkerError::bad_request(format!("unknown field `target.{}`", printable(extra))));
    }
    let endpoint = parse_endpoint(target.get("endpoint").and_then(Value::as_str).unwrap_or(""))?;
    let server_name = parse_server_name(target.get("server_name").and_then(Value::as_str).unwrap_or(""))?;
    let tls_pin = match target.get("tls_pin_sha256") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(parse_pin(s).ok_or_else(|| {
            WorkerError::bad_request("`target.tls_pin_sha256` must be a SHA-256 thumbprint (64 hex digits)")
        })?),
        Some(_) => return Err(WorkerError::bad_request("`target.tls_pin_sha256` must be a string or null")),
    };
    // The bastion's listener is authenticated by its pin and nothing else.
    if bastion && tls_pin.is_none() {
        return Err(WorkerError::bad_request(
            "a bastion call needs `target.tls_pin_sha256`: the listener is never dialed unpinned",
        ));
    }

    let actions = check_actions(data.get("actions")).map_err(WorkerError::bad_request)?;
    let timeout_ms = data
        .get("timeout_ms")
        .and_then(Value::as_u64)
        .filter(|n| (MIN_TIMEOUT_MS..=MAX_TIMEOUT_MS).contains(n))
        .ok_or_else(|| {
            WorkerError::bad_request(format!("`timeout_ms` must be an integer in {MIN_TIMEOUT_MS}..={MAX_TIMEOUT_MS}"))
        })?;

    Ok(ActRequest {
        session_id,
        resource,
        profile,
        endpoint,
        server_name,
        tls_pin,
        leg,
        actions,
        timeout: Duration::from_millis(timeout_ms),
    })
}

/// A required name: 1-256 characters, no control character.
fn name(data: &Map<String, Value>, key: &str) -> Result<String, WorkerError> {
    match data.get(key).and_then(Value::as_str) {
        Some(s) if !s.is_empty() && s.len() <= MAX_NAME_LEN && !s.chars().any(char::is_control) => Ok(s.to_string()),
        _ => Err(WorkerError::bad_request(format!("`{key}` must be 1-{MAX_NAME_LEN} printable characters"))),
    }
}

/// An `ip:port` literal: the worker never resolves a name. The address must
/// be one a host can be at (not unspecified, multicast or broadcast) and the
/// port non-zero. The vault's destination policy decided the rest.
pub fn parse_endpoint(text: &str) -> Result<SocketAddr, WorkerError> {
    let addr: SocketAddr = text.parse().map_err(|_| {
        WorkerError::bad_request("`target.endpoint` must be an `ip:port` address the vault resolved and checked")
    })?;
    let unusable = match addr.ip() {
        IpAddr::V4(ip) => ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast(),
        IpAddr::V6(ip) => ip.is_unspecified() || ip.is_multicast(),
    };
    if unusable || addr.port() == 0 {
        return Err(WorkerError::bad_request("`target.endpoint` is not an address an RDP host can be at"));
    }
    Ok(addr)
}

/// The vault's well-formedness rule for a target host
/// (`agent_rdp/profile.rs`): at most 253 characters, no whitespace,
/// control, `/`, `@`, `?`, `#` or `\`.
pub fn parse_server_name(text: &str) -> Result<String, WorkerError> {
    let ok = !text.is_empty()
        && text.len() <= 253
        && !text.chars().any(|c| c.is_whitespace() || c.is_control() || matches!(c, '/' | '@' | '?' | '#' | '\\'));
    if ok {
        Ok(text.to_string())
    } else {
        Err(WorkerError::bad_request("`target.server_name` is not a host name or address"))
    }
}

/// A SHA-256 thumbprint: 64 hex digits, any case, an optional `sha256:`.
pub fn parse_pin(text: &str) -> Option<[u8; 32]> {
    let lower = text.trim().to_ascii_lowercase();
    let hex = lower.strip_prefix("sha256:").unwrap_or(&lower);
    if hex.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(hex.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

/// A value from the request, safe to quote in an error.
fn printable(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).take(64).collect()
}

/// The characters a typed text may not hold (`bv_mcp::sanitize::
/// forbidden_command_char` plus `char::is_control`): controls, bidi
/// controls, zero-width, tag and interlinear-annotation characters, the line
/// and paragraph separators, and invisible format characters.
pub fn is_forbidden_in_text(c: char) -> bool {
    let bidi = matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}' | '\u{061C}');
    let zero_width = matches!(c, '\u{200B}'..='\u{200D}' | '\u{2060}'..='\u{2064}' | '\u{FEFF}');
    let tag = ('\u{E0000}'..='\u{E007F}').contains(&c);
    let interlinear = ('\u{FFF9}'..='\u{FFFB}').contains(&c);
    let separator = matches!(c, '\u{2028}' | '\u{2029}');
    let invisible = matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{180E}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{E0100}'..='\u{E01EF}'
            | '\u{115F}'
            | '\u{1160}'
            | '\u{3164}'
            | '\u{FFA0}'
    );
    c.is_control() || bidi || zero_width || tag || interlinear || separator || invisible
}

fn coordinate(obj: &Map<String, Value>, key: &str, limit: u16) -> Result<u16, String> {
    obj.get(key).and_then(Value::as_u64).filter(|n| *n < u64::from(limit)).map(|n| n as u16).ok_or_else(|| {
        format!("`{key}` must be an integer in 0..{limit} (the desktop is {DESKTOP_WIDTH}x{DESKTOP_HEIGHT})")
    })
}

/// The actions, by the vault's rules: 0-16 objects, each exactly one of
/// `click`, `type`, `key`, `scroll` or `wait` with its own keys, inside every
/// bound. `keys` must already be canonical, as the vault routes it.
pub fn check_actions(value: Option<&Value>) -> Result<Vec<Action>, String> {
    let list = match value {
        Some(Value::Array(list)) => list,
        None | Some(Value::Null) => return Err("`actions` is required (an empty list only takes a screenshot)".into()),
        Some(_) => return Err("`actions` must be a list".into()),
    };
    if list.len() > MAX_ACTIONS {
        return Err(format!("`actions` holds {} actions; at most {MAX_ACTIONS}", list.len()));
    }
    let (mut typed_total, mut wait_total) = (0usize, 0u64);
    let mut out = Vec::with_capacity(list.len());
    for (i, raw) in list.iter().enumerate() {
        let at = |m: String| format!("action {}: {m}", i + 1);
        let obj = raw.as_object().ok_or_else(|| at("an action must be an object".into()))?;
        let kind = obj.get("type").and_then(Value::as_str).ok_or_else(|| at("`type` is required".into()))?;
        let allowed: &[&str] = match kind {
            "click" => &["type", "x", "y", "button", "double"],
            "type" => &["type", "text"],
            "key" => &["type", "keys"],
            "scroll" => &["type", "x", "y", "notches"],
            "wait" => &["type", "ms"],
            other => {
                return Err(at(format!(
                    "`type` is `{}`; it must be click, type, key, scroll or wait",
                    printable(other)
                )))
            }
        };
        if let Some(extra) = obj.keys().find(|k| !allowed.contains(&k.as_str())) {
            return Err(at(format!("a `{kind}` action has no `{}`", printable(extra))));
        }
        let action = match kind {
            "click" => {
                let button = match obj.get("button") {
                    None | Some(Value::Null) => Button::Left,
                    Some(Value::String(b)) if b == "left" => Button::Left,
                    Some(Value::String(b)) if b == "right" => Button::Right,
                    Some(Value::String(b)) if b == "middle" => Button::Middle,
                    Some(_) => return Err(at("`button` must be left, right or middle".into())),
                };
                let double = match obj.get("double") {
                    None | Some(Value::Null) => false,
                    Some(Value::Bool(b)) => *b,
                    Some(_) => return Err(at("`double` must be a boolean".into())),
                };
                Action::Click {
                    x: coordinate(obj, "x", DESKTOP_WIDTH).map_err(at)?,
                    y: coordinate(obj, "y", DESKTOP_HEIGHT).map_err(at)?,
                    button,
                    double,
                }
            }
            "type" => {
                let text = obj.get("text").and_then(Value::as_str).ok_or_else(|| at("`text` is required".into()))?;
                let chars = text.chars().count();
                if chars == 0 || chars > MAX_TYPE_CHARS {
                    return Err(at(format!("`text` is {chars} characters; it must be 1-{MAX_TYPE_CHARS}")));
                }
                if let Some(c) = text.chars().find(|c| is_forbidden_in_text(*c)) {
                    return Err(at(format!(
                        "`text` contains U+{:04X}, which typed text may not hold; line breaks and tabs are `key` actions",
                        c as u32
                    )));
                }
                typed_total += chars;
                if typed_total > MAX_TYPE_TOTAL_CHARS {
                    return Err(at(format!("the call types more than {MAX_TYPE_TOTAL_CHARS} characters in all")));
                }
                Action::Type { text: Zeroizing::new(text.to_string()) }
            }
            "key" => {
                let keys = obj.get("keys").and_then(Value::as_str).ok_or_else(|| at("`keys` is required".into()))?;
                Action::Key { chord: keys::parse_chord(keys).map_err(at)? }
            }
            "scroll" => {
                let notches = obj
                    .get("notches")
                    .and_then(Value::as_i64)
                    .filter(|n| (-MAX_SCROLL_NOTCHES..=MAX_SCROLL_NOTCHES).contains(n))
                    .ok_or_else(|| {
                        at(format!("`notches` must be an integer in -{MAX_SCROLL_NOTCHES}..={MAX_SCROLL_NOTCHES}"))
                    })?;
                Action::Scroll {
                    x: coordinate(obj, "x", DESKTOP_WIDTH).map_err(at)?,
                    y: coordinate(obj, "y", DESKTOP_HEIGHT).map_err(at)?,
                    notches: notches as i8,
                }
            }
            _ => {
                let ms = obj
                    .get("ms")
                    .and_then(Value::as_u64)
                    .filter(|n| *n <= MAX_WAIT_MS)
                    .ok_or_else(|| at(format!("`ms` must be an integer in 0..={MAX_WAIT_MS}")))?;
                wait_total += ms;
                if wait_total > MAX_TOTAL_WAIT_MS {
                    return Err(at(format!("the call waits more than {MAX_TOTAL_WAIT_MS} ms in all")));
                }
                Action::Wait { ms: ms as u32 }
            }
        };
        out.push(action);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const PIN: &str = "abababababababababababababababababababababababababababababababab";

    fn data() -> Map<String, Value> {
        json!({
            "session_id": "ar_1", "resource": "win-01", "profile": "agent-ops",
            "target": { "endpoint": "10.0.0.20:3389", "server_name": "win-01.corp", "tls_pin_sha256": PIN },
            "credential_handle": "h-1", "security": "nla", "desktop": { "width": 1280, "height": 800 },
            "actions": [
                { "type": "click", "x": 412, "y": 220, "button": "left", "double": false },
                { "type": "type", "text": "Get-Service W3SVC" },
                { "type": "key", "keys": "enter" },
                { "type": "scroll", "x": 640, "y": 400, "notches": -3 },
                { "type": "wait", "ms": 1500 }
            ],
            "timeout_ms": 45000
        })
        .as_object()
        .unwrap()
        .clone()
    }

    #[test]
    fn the_vaults_invocation_parses() {
        let r = parse_act(&data()).unwrap();
        assert_eq!(r.endpoint, "10.0.0.20:3389".parse().unwrap());
        assert_eq!(r.server_name, "win-01.corp");
        assert_eq!(r.tls_pin, Some([0xab; 32]));
        assert_eq!(r.actions.len(), 5);
        assert_eq!(r.timeout, Duration::from_secs(45));
        assert_eq!(r.actions[0], Action::Click { x: 412, y: 220, button: Button::Left, double: false });
        assert_eq!(r.actions[3], Action::Scroll { x: 640, y: 400, notches: -3 });
        assert_eq!(r.typed_texts().collect::<Vec<_>>(), vec!["Get-Service W3SVC"]);
    }

    #[test]
    fn debug_never_shows_the_handle_or_typed_text() {
        let r = parse_act(&data()).unwrap();
        let shown = format!("{r:?}");
        assert!(!shown.contains("h-1") && !shown.contains("W3SVC"), "{shown}");
        assert!(shown.contains("Type(17 chars)"), "{shown}");
    }

    #[test]
    fn an_unpinned_target_has_no_pin() {
        let mut d = data();
        d["target"]["tls_pin_sha256"] = Value::Null;
        assert_eq!(parse_act(&d).unwrap().tls_pin, None);
    }

    /// Everything outside the contract is refused, not adjusted.
    #[test]
    fn the_envelope_data_is_strict() {
        let cases: Vec<(&str, Value)> = vec![
            ("extra", json!(1)),
            ("security", json!("tls")),
            ("security", json!("rdp")),
            ("desktop", json!({ "width": 1920, "height": 1080 })),
            ("desktop", json!({ "width": 1280, "height": 800, "scale": 2 })),
            ("target", json!({ "endpoint": "win-01.corp:3389", "server_name": "x" })),
            ("target", json!({ "endpoint": "0.0.0.0:3389", "server_name": "x" })),
            ("target", json!({ "endpoint": "224.0.0.1:3389", "server_name": "x" })),
            ("target", json!({ "endpoint": "10.0.0.20:0", "server_name": "x" })),
            ("target", json!({ "endpoint": "10.0.0.20:3389", "server_name": "a b" })),
            ("target", json!({ "endpoint": "10.0.0.20:3389", "server_name": "u@h" })),
            ("target", json!({ "endpoint": "10.0.0.20:3389", "server_name": "x", "tls_pin_sha256": "abcd" })),
            ("target", json!({ "endpoint": "10.0.0.20:3389", "server_name": "x", "proxy": "y" })),
            ("timeout_ms", json!(10)),
            ("timeout_ms", json!(600_000)),
            ("timeout_ms", json!("45000")),
            ("credential_handle", json!("")),
            ("session_id", json!("a\nb")),
            ("actions", Value::Null),
        ];
        for (key, value) in cases {
            let mut d = data();
            d.insert(key.into(), value.clone());
            let err = parse_act(&d).unwrap_err();
            assert_eq!(err.code, crate::error::Code::BadRequest, "{key} = {value}");
        }
        let mut d = data();
        d.remove("timeout_ms");
        assert!(parse_act(&d).is_err());
    }

    const TICKET: &str = "tkt_0123456789abcdef0123456789abcdef";

    /// The bastion leg (§7.7): the listener, its pin, the ticket, no handle.
    fn bastion_data() -> Map<String, Value> {
        let mut d = data();
        d.remove("credential_handle");
        d["security"] = json!("rustion-tls");
        d["target"] = json!({ "route": "bastion", "endpoint": "192.0.2.10:3390", "server_name": "bastion-1.internal",
                              "tls_pin_sha256": PIN, "ticket": TICKET });
        d
    }

    #[test]
    fn a_bastion_call_parses_with_its_ticket_and_no_handle() {
        let r = parse_act(&bastion_data()).unwrap();
        assert_eq!(r.endpoint, "192.0.2.10:3390".parse().unwrap());
        assert_eq!(r.tls_pin, Some([0xab; 32]));
        match &r.leg {
            Leg::Bastion { ticket } => assert_eq!(ticket.as_str(), TICKET),
            Leg::Direct { .. } => panic!("a bastion leg"),
        }
        assert!(!format!("{r:?}").contains(TICKET), "Debug never shows the ticket");
        // The direct shape is unchanged: no `route` key needed, or `direct`.
        assert!(matches!(parse_act(&data()).unwrap().leg, Leg::Direct { .. }));
        let mut d = data();
        d["target"]["route"] = json!("direct");
        assert!(matches!(parse_act(&d).unwrap().leg, Leg::Direct { .. }));
    }

    /// The bastion leg is as strict: no handle, no NLA claim, a pin always,
    /// a ticket that cannot break the cookie line; a ticket on the direct
    /// leg is an unknown field.
    #[test]
    fn a_bastion_call_is_strict() {
        let mut cases: Vec<Map<String, Value>> = Vec::new();
        let mut d = bastion_data();
        d.insert("credential_handle".into(), json!("h-1"));
        cases.push(d);
        let mut d = bastion_data();
        d["security"] = json!("nla");
        cases.push(d);
        for (key, value) in [
            ("tls_pin_sha256", Value::Null),
            ("ticket", json!("")),
            ("ticket", json!("tkt_a\r\nCookie: x")),
            ("ticket", json!("tkt_a b")),
            ("ticket", json!("abc")),
            ("ticket", json!(format!("tkt_{}", "a".repeat(MAX_TICKET_LEN)))),
            ("route", json!("rustion")),
            ("route", json!(true)),
            ("proxy", json!("y")),
        ] {
            let mut d = bastion_data();
            d["target"][key] = value;
            cases.push(d);
        }
        let mut d = bastion_data();
        d["target"].as_object_mut().unwrap().remove("ticket");
        cases.push(d);
        let mut d = data();
        d["target"]["ticket"] = json!(TICKET);
        cases.push(d);
        for d in cases {
            assert_eq!(parse_act(&d).unwrap_err().code, crate::error::Code::BadRequest, "{d:?}");
        }
    }

    #[test]
    fn a_pin_may_carry_its_prefix_and_any_case() {
        assert_eq!(parse_pin(&format!("sha256:{}", PIN.to_uppercase())), Some([0xab; 32]));
        assert_eq!(parse_pin(&PIN[..62]), None);
        assert_eq!(parse_pin(&format!("{}zz", &PIN[..62])), None);
    }

    /// The vault's own refusals (`agent_rdp::tests`, the Testing section's
    /// "RDP" malformed inputs), refused again here.
    #[test]
    fn the_actions_are_rechecked_with_the_vaults_rules() {
        for actions in [
            json!(vec![json!({ "type": "wait", "ms": 0 }); 17]),
            json!([{ "type": "click", "x": 1280, "y": 1 }]),
            json!([{ "type": "click", "x": 1, "y": 800 }]),
            json!([{ "type": "click", "x": -1, "y": 1 }]),
            json!([{ "type": "click", "x": 1, "y": 1, "button": "back" }]),
            json!([{ "type": "click", "x": 1, "y": 1, "double": "yes" }]),
            json!([{ "type": "key", "keys": "ctrl+alt+delete" }]),
            json!([{ "type": "key", "keys": "ctrl+alt+end" }]),
            json!([{ "type": "key", "keys": "f13" }]),
            json!([{ "type": "key", "keys": "Enter" }]),
            json!([{ "type": "key", "keys": "shift+ctrl+t" }]),
            json!([{ "type": "key", "keys": "ctrl" }]),
            json!([{ "type": "type", "text": "a\nb" }]),
            json!([{ "type": "type", "text": "tab\there" }]),
            json!([{ "type": "type", "text": "ls\u{202E}fdp" }]),
            json!([{ "type": "type", "text": "r\u{200B}m" }]),
            json!([{ "type": "type", "text": "x\u{E0041}" }]),
            json!([{ "type": "type", "text": "soft\u{00AD}hyphen" }]),
            json!([{ "type": "type", "text": "" }]),
            json!([{ "type": "type", "text": "x".repeat(257) }]),
            json!(vec![json!({ "type": "type", "text": "x".repeat(256) }); 5]),
            json!([{ "type": "scroll", "x": 1, "y": 1, "notches": 11 }]),
            json!([{ "type": "wait", "ms": 5001 }]),
            json!([{ "type": "wait", "ms": 5000 }, { "type": "wait", "ms": 5000 }, { "type": "wait", "ms": 1 }]),
            json!([{ "type": "sas" }]),
            json!([{ "type": "wait", "ms": 1, "extra": 1 }]),
            json!([5]),
            json!({ "type": "wait" }),
        ] {
            assert!(check_actions(Some(&actions)).is_err(), "{actions}");
        }
        assert_eq!(check_actions(Some(&json!([]))).unwrap(), vec![], "an empty list only looks");
        let ok = check_actions(Some(&json!([
            { "type": "type", "text": "grep 'ação' /var/log 😀" },
            { "type": "click", "x": 0, "y": 799 },
            { "type": "key", "keys": "ctrl+alt+shift+win+f12" }
        ])))
        .unwrap();
        assert_eq!(ok[1], Action::Click { x: 0, y: 799, button: Button::Left, double: false });
    }
}
