//! The built binary through the testkit's process harness (the host's wire
//! protocol and its mocked `resource_rdp_credential`), against an RDP server
//! from the same IronRDP revision running in this process: TLS with a
//! throwaway certificate, CredSSP (NTLM) checking the login, one known frame
//! on a 1280x800 desktop, and every input event recorded.

// This is not a Windows host: it proves the wire path (X.224, TLS and the
// pin, CredSSP, activation, fast-path input, bitmap decode) and the worker's
// contract, not Windows' logon, session or rendering behaviour.

use std::net::SocketAddr;
use std::num::{NonZeroU16, NonZeroUsize};
use std::path::Path;
use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use bastion_plugin_rdp_agent::tls;
use bastion_plugin_testkit::rdp::MockRdpGrant;
use bastion_plugin_testkit::{TestCaller, TestHost, TestInvocation};
use bv_plugin_manifest::PluginManifest;
use ironrdp_server::{
    BitmapUpdate, Credentials, DesktopSize, DisplayContext, DisplayUpdate, KeyboardEvent, MouseEvent, PixelFormat,
    RdpServer, RdpServerDisplay, RdpServerDisplayUpdates, RdpServerInputHandler, ServerResult, TlsIdentityCtx,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{json, Value};

const EXE: &str = env!("CARGO_BIN_EXE_bastion-plugin-rdp-agent");
const PASSWORD: &str = "Pl4nted-rdp-password-7f3a91";
const USER: &str = "svc";
const DOMAIN: &str = "CORP";
const TYPED: &str = "Get-Service W3SVC é";
const W: usize = 1280;
const H: usize = 800;

fn exe() -> &'static Path {
    Path::new(EXE)
}

#[test]
fn the_manifest_passes_the_hosts_rules() {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/plugin.toml")).unwrap();
    let m: PluginManifest = toml::from_str(&text).unwrap();
    m.validate().unwrap();
    assert_eq!(m.version, env!("CARGO_PKG_VERSION"));
    assert_eq!(m.abi_version, "1.4");
    let c = &m.capabilities;
    assert!(c.long_lived && c.concurrent && c.caller_identity);
    assert!(c.requests_resource_credentials(bv_plugin_manifest::ResourceCredentialKind::Rdp));
    assert_eq!(c.resource_credentials.len(), 1, "rdp only");
    assert!(!c.sql_gate && !c.sql_console && !c.audit_emit && c.storage_prefix.is_none());
    assert!(c.allowed_hosts.is_empty(), "no declared egress: the endpoint comes from the vault");
}

// ── the test server ─────────────────────────────────────────────────────

/// The colour of the 160x100 block holding (x, y).
fn block_colour(x: usize, y: usize) -> [u8; 3] {
    [(x / 160 * 32 + 16) as u8, (y / 100 * 32 + 16) as u8, 0x80]
}

struct Display;

struct Updates {
    sent: bool,
}

#[async_trait::async_trait]
impl RdpServerDisplayUpdates for Updates {
    async fn next_update(&mut self) -> ServerResult<Option<DisplayUpdate>> {
        if self.sent {
            return std::future::pending().await;
        }
        self.sent = true;
        let mut data = Vec::with_capacity(W * H * 4);
        for y in 0..H {
            for x in 0..W {
                let [r, g, b] = block_colour(x, y);
                data.extend_from_slice(&[b, g, r, 0xFF]);
            }
        }
        Ok(Some(DisplayUpdate::Bitmap(BitmapUpdate {
            x: 0,
            y: 0,
            width: NonZeroU16::new(W as u16).unwrap(),
            height: NonZeroU16::new(H as u16).unwrap(),
            format: PixelFormat::BgrA32,
            data: data.into(),
            stride: NonZeroUsize::new(W * 4).unwrap(),
        })))
    }
}

#[async_trait::async_trait]
impl RdpServerDisplay for Display {
    async fn size(&mut self) -> DesktopSize {
        DesktopSize { width: W as u16, height: H as u16 }
    }

    async fn updates(&mut self, _: DisplayContext) -> ServerResult<Box<dyn RdpServerDisplayUpdates>> {
        Ok(Box::new(Updates { sent: false }))
    }
}

/// Every input event the server receives, as text.
#[derive(Clone, Default)]
struct Recorder(Arc<Mutex<Vec<String>>>);

impl Recorder {
    fn events(&self) -> Vec<String> {
        self.0.lock().unwrap().clone()
    }
}

impl RdpServerInputHandler for Recorder {
    fn keyboard(&mut self, event: KeyboardEvent) {
        let line = match event {
            KeyboardEvent::Pressed { code, extended } => format!("key down {code:#04x} ext={extended}"),
            KeyboardEvent::Released { code, extended } => format!("key up {code:#04x} ext={extended}"),
            KeyboardEvent::UnicodePressed(u) => format!("unicode down {u:#06x}"),
            KeyboardEvent::UnicodeReleased(u) => format!("unicode up {u:#06x}"),
            KeyboardEvent::Synchronize(f) => format!("sync {:#x}", f.bits()),
        };
        self.0.lock().unwrap().push(line);
    }

    fn mouse(&mut self, event: MouseEvent) {
        let line = match event {
            MouseEvent::Move { x, y } => format!("move {x},{y}"),
            MouseEvent::Button { x, y, button, pressed } => format!("button {button:?} {pressed} {x},{y}"),
            MouseEvent::VerticalScroll { value } => format!("wheel {value}"),
            other => format!("{other:?}"),
        };
        self.0.lock().unwrap().push(line);
    }
}

/// Which security the test server offers.
#[derive(Clone, Copy, PartialEq)]
enum Security {
    /// CredSSP (NLA), as a Windows host with NLA required.
    Hybrid,
    /// TLS only: a host that does not do NLA.
    TlsOnly,
}

struct Server {
    addr: SocketAddr,
    /// SHA-256 of the server's DER leaf: the profile's pin.
    pin: [u8; 32],
    input: Recorder,
}

/// An RDP server on loopback for `USER`/`DOMAIN` with `password`, serving
/// connections one after another on its own thread until the test ends.
fn start_server(security: Security, password: &str) -> Server {
    start_server_with(security, Some(password))
}

/// As [`start_server`]; `None` checks no Client Info login (the server
/// behind a bastion, which logs on itself).
fn start_server_with(security: Security, password: Option<&str>) -> Server {
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec!["rdp-test.local".to_string()]).unwrap();
    let der = cert.der().to_vec();
    let identity = TlsIdentityCtx {
        certs: vec![CertificateDer::from(der.clone())],
        priv_key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(signing_key.serialize_der())),
        pub_key: tls::server_public_key(&der).unwrap(),
    };
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let input = Recorder::default();
    let (recorder, password) = (input.clone(), password.map(str::to_string));
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async move {
            let acceptor = identity.make_acceptor().unwrap();
            let builder = RdpServer::builder().with_addr(addr);
            let builder = match security {
                Security::Hybrid => builder.with_hybrid(acceptor, identity.pub_key.clone()),
                Security::TlsOnly => builder.with_tls(acceptor),
            };
            let mut server = builder.with_input_handler(recorder).with_display_handler(Display).build();
            server.set_credentials(password.map(|password| Credentials {
                username: USER.into(),
                password,
                domain: Some(DOMAIN.into()),
            }));
            let listener = tokio::net::TcpListener::from_std(listener).unwrap();
            loop {
                let Ok((stream, _)) = listener.accept().await else { return };
                let _ = server.run_connection(stream).await;
            }
        });
    });
    Server { addr, pin: tls::sha256(&der), input }
}

// ── the calls ───────────────────────────────────────────────────────────

fn grant(endpoint: SocketAddr) -> MockRdpGrant {
    MockRdpGrant {
        resource: "win-01".into(),
        profile: "agent-ops".into(),
        handle: "h-0123456789".into(),
        endpoint: endpoint.to_string(),
        username: format!("{DOMAIN}\\{USER}"),
        password: PASSWORD.into(),
    }
}

fn host(endpoint: SocketAddr, granted: bool) -> TestHost {
    TestHost::builder("rdp-agent").abi_minor(4).caller_identity(true).rdp_grant(granted, grant(endpoint)).build()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The vault's invocation data (`agent_rdp::act_request`). The testkit's
/// release answers for session `ar_testkit`.
fn act(endpoint: SocketAddr, pin: Option<[u8; 32]>, actions: Value, timeout_ms: u64) -> Value {
    json!({
        "session_id": "ar_testkit", "resource": "win-01", "profile": "agent-ops",
        "target": { "endpoint": endpoint.to_string(), "server_name": "rdp-test.local",
                    "tls_pin_sha256": pin.map(|p| hex(&p)) },
        "credential_handle": "h-0123456789", "security": "nla", "desktop": { "width": 1280, "height": 800 },
        "actions": actions, "timeout_ms": timeout_ms
    })
}

fn call(h: &TestHost, data: Value) -> TestInvocation {
    h.invoke_process_as(exe(), &TestCaller::new("ent-operator"), "write", "v2/rdp/act", data).unwrap()
}

fn error_of(out: &TestInvocation) -> String {
    out.response_json().and_then(|v| v["error"].as_str().map(str::to_string)).unwrap_or_default()
}

/// Whether the call's grant is still unspent: the release was never asked.
fn grant_unspent(h: &TestHost, endpoint: SocketAddr) -> bool {
    let params = json!({ "resource": "win-01", "profile": "agent-ops", "handle": "h-0123456789",
                         "endpoint": endpoint.to_string() });
    h.process_host_call(Some(&TestCaller::new("ent-operator")), "resource_rdp_credential", &params).is_ok()
}

/// No password, username or typed text in anything the worker emitted.
fn assert_clean(h: &TestHost, out: &TestInvocation) {
    let response = String::from_utf8_lossy(&out.response);
    for secret in [PASSWORD, TYPED, "W3SVC"] {
        assert!(!response.contains(secret), "response leaks {secret}");
        for line in h.process_stderr() {
            assert!(!line.contains(secret), "stderr leaks {secret}: {line}");
        }
        for l in h.logs() {
            assert!(!l.line.contains(secret), "log leaks {secret}: {}", l.line);
        }
    }
}

fn inflate(data: &Value) -> Vec<u8> {
    let zlib = STANDARD.decode(data["pixels"].as_str().unwrap()).unwrap();
    miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(&zlib, W * H * 3).unwrap()
}

/// The whole call: NLA logon, every kind of action reaching the server as the
/// right input event, and the server's frame coming back as raw RGB.
#[test]
fn a_call_logs_on_with_nla_applies_the_actions_and_returns_the_frame() {
    let server = start_server(Security::Hybrid, PASSWORD);
    let h = host(server.addr, true);
    let actions = json!([
        { "type": "click", "x": 412, "y": 220, "button": "left", "double": false },
        { "type": "type", "text": TYPED },
        { "type": "key", "keys": "ctrl+shift+left" },
        { "type": "key", "keys": "up" },
        { "type": "scroll", "x": 640, "y": 400, "notches": -2 },
        { "type": "click", "x": 10, "y": 20, "button": "right", "double": true },
        { "type": "wait", "ms": 100 }
    ]);
    let out = call(&h, act(server.addr, Some(server.pin), actions, 25_000));
    assert!(out.is_success(), "{}", error_of(&out));
    let data = out.data().unwrap();
    assert_eq!((data["width"].as_u64(), data["height"].as_u64()), (Some(1280), Some(800)));
    assert_eq!(data["actions_applied"], 7);
    assert_eq!((data["security"].as_str(), data["pixel_format"].as_str()), (Some("nla"), Some("rgb8")));
    assert_eq!(data["encoding"], "zlib");

    // The frame: each block's centre is the server's colour (the server may
    // pick a lossy codec, so within a small tolerance).
    let rgb = inflate(&data);
    assert_eq!(rgb.len(), W * H * 3);
    for by in 0..8 {
        for bx in 0..8 {
            let (x, y) = (bx * 160 + 80, by * 100 + 50);
            let got = &rgb[(y * W + x) * 3..][..3];
            let want = block_colour(x, y);
            let close = got.iter().zip(want).all(|(g, w)| g.abs_diff(w) <= 12);
            assert!(close, "block ({bx},{by}): got {got:?}, want {want:?}");
        }
    }

    // The input, in order, as the server decoded it.
    let events = server.input.events();
    let pos =
        |needle: &str| events.iter().position(|e| e == needle).unwrap_or_else(|| panic!("{needle} in {events:#?}"));
    let click = [pos("move 412,220"), pos("button Left true 412,220"), pos("button Left false 412,220")];
    assert!(click.windows(2).all(|w| w[0] < w[1]), "{events:#?}");
    let typed: Vec<u16> = events
        .iter()
        .filter_map(|e| e.strip_prefix("unicode down 0x"))
        .map(|u| u16::from_str_radix(u, 16).unwrap())
        .collect();
    assert_eq!(String::from_utf16(&typed).unwrap(), TYPED, "typed as Unicode, character for character");
    assert_eq!(events.iter().filter(|e| e.starts_with("unicode up")).count(), typed.len());
    let chord = [
        pos("key down 0x1d ext=false"),
        pos("key down 0x2a ext=false"),
        pos("key down 0x4b ext=true"),
        pos("key up 0x4b ext=true"),
        pos("key up 0x2a ext=false"),
        pos("key up 0x1d ext=false"),
    ];
    assert!(chord.windows(2).all(|w| w[0] < w[1]), "{events:#?}");
    assert!(pos("key down 0x48 ext=true") > chord[5], "the arrow key carries the extended flag");
    assert_eq!(events.iter().filter(|e| *e == "wheel -120").count(), 2, "{events:#?}");
    assert!(pos("move 640,400") < events.iter().rposition(|e| e == "wheel -120").unwrap());
    assert_eq!(events.iter().filter(|e| e.starts_with("button Right true 10,20")).count(), 2, "a double click");
    assert!(events.iter().all(|e| !e.starts_with("key down 0x53") && !e.starts_with("key down 0x38")), "no SAS");

    assert!(!grant_unspent(&h, server.addr), "the grant was redeemed");
    assert_clean(&h, &out);
    assert!(h.process_stderr().iter().any(|l| l.contains("session=ar_testkit") && l.contains("outcome=ok")));
}

/// An empty action list only looks.
#[test]
fn no_actions_is_a_screenshot_only() {
    let server = start_server(Security::Hybrid, PASSWORD);
    let h = host(server.addr, true);
    let out = call(&h, act(server.addr, None, json!([]), 25_000));
    assert!(out.is_success(), "{}", error_of(&out));
    assert_eq!(out.data().unwrap()["actions_applied"], 0);
    assert!(server.input.events().iter().all(|e| !e.starts_with("key") && !e.starts_with("unicode")));
}

/// §7.5: the pin is checked before CredSSP, so a mismatch never releases
/// the login, let alone sends it.
#[test]
fn a_pin_mismatch_is_refused_before_the_login_is_released() {
    let server = start_server(Security::Hybrid, PASSWORD);
    let h = host(server.addr, true);
    let out = call(&h, act(server.addr, Some([0x11; 32]), json!([{ "type": "key", "keys": "enter" }]), 25_000));
    assert!(!out.is_success());
    let err = error_of(&out);
    eprintln!("pin mismatch -> {err}");
    assert!(err.starts_with("tls_pin_mismatch: "), "{err}");
    assert!(err.contains(&hex(&server.pin)), "names the observed thumbprint: {err}");
    assert!(grant_unspent(&h, server.addr), "the release was never asked for");
    assert!(server.input.events().is_empty());
    assert_clean(&h, &out);
}

/// The target refusing the login is `logon_failed`, without the password.
#[test]
fn a_wrong_password_is_logon_failed() {
    let server = start_server(Security::Hybrid, "another-password");
    let h = host(server.addr, true);
    let out = call(&h, act(server.addr, Some(server.pin), json!([]), 25_000));
    let err = error_of(&out);
    eprintln!("wrong password -> {err}");
    assert!(err.starts_with("logon_failed: "), "{err}");
    assert!(!grant_unspent(&h, server.addr), "released, then refused by the target");
    assert_clean(&h, &out);
}

/// A host that will not do NLA gets nothing: the worker offers CredSSP only
/// and never falls back to TLS-only security.
#[test]
fn a_target_without_nla_is_refused_before_the_login_is_released() {
    let server = start_server(Security::TlsOnly, PASSWORD);
    let h = host(server.addr, true);
    let out = call(&h, act(server.addr, None, json!([]), 25_000));
    let err = error_of(&out);
    eprintln!("tls-only target -> {err}");
    assert!(err.starts_with("nla_required: "), "{err}");
    assert!(grant_unspent(&h, server.addr));
    assert_clean(&h, &out);
}

/// Without the admin grant the host refuses the release; the worker stops.
#[test]
fn a_refused_release_is_credential_refused() {
    let server = start_server(Security::Hybrid, PASSWORD);
    let h = host(server.addr, false);
    let out = call(&h, act(server.addr, Some(server.pin), json!([]), 25_000));
    let err = error_of(&out);
    assert!(err.starts_with("credential_refused: ") && err.contains("not_granted"), "{err}");
    assert!(server.input.events().is_empty());
    assert_clean(&h, &out);
}

/// Nothing listening: `connect_failed`, and the login never released.
#[test]
fn an_unreachable_endpoint_is_connect_failed() {
    let addr = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap()
    };
    let h = host(addr, true);
    let out = call(&h, act(addr, None, json!([]), 10_000));
    assert!(error_of(&out).starts_with("connect_failed: "), "{}", error_of(&out));
    assert!(grant_unspent(&h, addr));
}

/// A target that accepts TCP and never answers: the call ends at its
/// timeout, with the session (the socket) closed.
#[test]
fn a_silent_target_times_out() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let hold = std::thread::spawn(move || listener.accept().map(|(s, _)| s));
    let h = host(addr, true);
    let started = std::time::Instant::now();
    let out = call(&h, act(addr, None, json!([]), 2_000));
    assert!(error_of(&out).starts_with("timed_out: "), "{}", error_of(&out));
    assert!(started.elapsed() < std::time::Duration::from_secs(10));
    assert!(grant_unspent(&h, addr));
    drop(hold);
}

/// Malformed calls are refused before anything is dialed or released.
#[test]
fn malformed_calls_are_refused_before_any_release() {
    let addr: SocketAddr = "127.0.0.1:9".parse().unwrap();
    let h = host(addr, true);
    let ok = act(addr, None, json!([]), 10_000);
    let mut cases = Vec::new();
    for (key, value) in [
        ("security", json!("tls")),
        ("desktop", json!({ "width": 1920, "height": 1080 })),
        ("actions", json!([{ "type": "key", "keys": "ctrl+alt+delete" }])),
        ("actions", json!([{ "type": "type", "text": "a\u{202E}b" }])),
        ("actions", json!([{ "type": "click", "x": 1280, "y": 0 }])),
        ("timeout_ms", json!(0)),
        ("unexpected", json!(true)),
    ] {
        let mut d = ok.clone();
        d[key] = value;
        cases.push(d);
    }
    let mut d = ok.clone();
    d["target"]["endpoint"] = json!("rdp.example.com:3389");
    cases.push(d);
    for data in cases {
        let out = call(&h, data.clone());
        assert!(error_of(&out).starts_with("bad_request: "), "{data}: {}", error_of(&out));
    }
    let out = h.invoke_process_as(exe(), &TestCaller::new("e"), "read", "v2/rdp/act", ok).unwrap();
    assert!(error_of(&out).starts_with("not_found: "));
    assert!(grant_unspent(&h, addr));
}

// ── the bastion leg (§7.7) ──────────────────────────────────────────────

// A stand-in for Rustion's RDP listener (modelled on Rustion's rustion-rdp
// proxy.rs and ticket_auth.rs, read, not run): the ticket comes from the
// X.224 `Cookie: mstshash=` line; a known one is relayed to a TLS-only RDP
// server whose certificate plays the listener's, any other gets the NLA
// confirm of Rustion's classical login path.

// Not a Rustion: the real listener terminates TLS itself and logs on to the
// target with the sealed password, which this relay does not model.

const TICKET: &str = "tkt_0123456789abcdef0123456789abcdef";

struct Bastion {
    addr: SocketAddr,
    /// The relayed server's certificate pin: the listener's.
    pin: [u8; 32],
    input: Recorder,
    /// Every cookie the listener read, in order.
    cookies: Arc<Mutex<Vec<String>>>,
}

/// The `Cookie: mstshash=` value of an X.224 Connection Request.
fn cookie_of(request: &[u8]) -> Option<String> {
    const PREFIX: &[u8] = b"Cookie: mstshash=";
    let at = request.windows(PREFIX.len()).position(|w| w == PREFIX)? + PREFIX.len();
    let end = request[at..].windows(2).position(|w| w == b"\r\n")? + at;
    String::from_utf8(request[at..end].to_vec()).ok()
}

/// An X.224 Connection Confirm selecting PROTOCOL_HYBRID: what Rustion's
/// classical path answers a request it did not take a ticket from.
const NLA_CONFIRM: [u8; 19] =
    [0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00, 0x02, 0x00, 0x08, 0x00, 0x02, 0x00, 0x00, 0x00];

fn start_bastion(expected_ticket: &'static str) -> Bastion {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let upstream = start_server_with(Security::TlsOnly, None);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let cookies = Arc::new(Mutex::new(Vec::new()));
    let (seen, target) = (cookies.clone(), upstream.addr);
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async move {
            let listener = tokio::net::TcpListener::from_std(listener).unwrap();
            loop {
                let Ok((mut client, _)) = listener.accept().await else { return };
                let mut header = [0u8; 4];
                if client.read_exact(&mut header).await.is_err() {
                    continue;
                }
                let length = usize::from(u16::from_be_bytes([header[2], header[3]]));
                let mut request = header.to_vec();
                request.resize(length.max(4), 0);
                if client.read_exact(&mut request[4..]).await.is_err() {
                    continue;
                }
                let cookie = cookie_of(&request).unwrap_or_default();
                seen.lock().unwrap().push(cookie.clone());
                if cookie != expected_ticket {
                    let _ = client.write_all(&NLA_CONFIRM).await;
                    continue;
                }
                let Ok(mut server) = tokio::net::TcpStream::connect(target).await else { continue };
                if server.write_all(&request).await.is_err() {
                    continue;
                }
                let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
            }
        });
    });
    Bastion { addr, pin: upstream.pin, input: upstream.input, cookies }
}

/// The vault's bastion invocation (`agent_rdp::act_request`, `RdpLeg::
/// Bastion`): the listener, its pin and the ticket; no credential handle.
fn bastion_act(endpoint: SocketAddr, pin: [u8; 32], ticket: &str, actions: Value) -> Value {
    json!({
        "session_id": "ar_testkit", "resource": "win-01", "profile": "agent-ops",
        "target": { "route": "bastion", "endpoint": endpoint.to_string(), "server_name": "rdp-test.local",
                    "tls_pin_sha256": hex(&pin), "ticket": ticket },
        "security": "rustion-tls", "desktop": { "width": 1280, "height": 800 },
        "actions": actions, "timeout_ms": 25_000
    })
}

/// Nothing about the ticket in what the worker emitted.
fn assert_no_ticket(h: &TestHost, out: &TestInvocation) {
    assert!(!String::from_utf8_lossy(&out.response).contains(TICKET), "the response leaks the ticket");
    for line in h.process_stderr() {
        assert!(!line.contains(TICKET), "stderr leaks the ticket: {line}");
    }
}

/// The bastion leg end to end: the ticket in the X.224 cookie, TLS pinned
/// to the listener, no CredSSP and no release of any login, the actions,
/// the frame, and `rustion-tls` reported.
#[test]
fn a_bastion_call_presents_the_ticket_and_never_asks_for_a_login() {
    let bastion = start_bastion(TICKET);
    // The host would release a login for this endpoint if asked: it must
    // still hold it afterwards.
    let h = host(bastion.addr, true);
    let actions = json!([{ "type": "type", "text": TYPED }, { "type": "key", "keys": "enter" }]);
    let out = call(&h, bastion_act(bastion.addr, bastion.pin, TICKET, actions));
    assert!(out.is_success(), "{}", error_of(&out));
    let data = out.data().unwrap();
    assert_eq!(data["security"], "rustion-tls");
    assert_eq!(data["actions_applied"], 2);
    assert_eq!(inflate(&data).len(), W * H * 3);
    assert_eq!(*bastion.cookies.lock().unwrap(), vec![TICKET.to_string()], "the ticket, in the mstshash cookie");
    let events = bastion.input.events();
    let typed: Vec<u16> = events
        .iter()
        .filter_map(|e| e.strip_prefix("unicode down 0x"))
        .map(|u| u16::from_str_radix(u, 16).unwrap())
        .collect();
    assert_eq!(String::from_utf16(&typed).unwrap(), TYPED);
    assert!(grant_unspent(&h, bastion.addr), "resource_rdp_credential was never called");
    assert!(h.process_stderr().iter().any(|l| l.contains("route=bastion") && l.contains("outcome=ok")));
    assert_clean(&h, &out);
    assert_no_ticket(&h, &out);
}

/// A listener whose certificate is not the pinned one: refused inside the
/// TLS handshake, before anything but the X.224 request (which carries the
/// ticket, where Rustion reads it) crossed; no input is sent.
#[test]
fn a_bastion_with_another_certificate_is_refused_at_the_pin() {
    let bastion = start_bastion(TICKET);
    let h = host(bastion.addr, true);
    let out = call(&h, bastion_act(bastion.addr, [0x11; 32], TICKET, json!([{ "type": "key", "keys": "enter" }])));
    let err = error_of(&out);
    assert!(err.starts_with("tls_pin_mismatch: "), "{err}");
    assert!(bastion.input.events().is_empty(), "nothing was typed");
    assert!(grant_unspent(&h, bastion.addr));
    assert_no_ticket(&h, &out);
}

/// A ticket the listener does not take (its classical path asks for NLA):
/// `ticket_refused`, and the worker -- which holds no login -- sends nothing
/// more.
#[test]
fn a_ticket_the_bastion_does_not_take_is_ticket_refused() {
    let bastion = start_bastion("tkt_another");
    let h = host(bastion.addr, true);
    let out = call(&h, bastion_act(bastion.addr, bastion.pin, TICKET, json!([])));
    let err = error_of(&out);
    assert!(err.starts_with("ticket_refused: "), "{err}");
    assert!(grant_unspent(&h, bastion.addr));
    assert_no_ticket(&h, &out);
}
