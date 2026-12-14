//! Request-level tests through `Plugin::dispatch` with a scripted host.
//! Live PostgreSQL tests are in `live_tests.rs` (ignored by default).

use serde_json::{json, Value};

use crate::profile::tests::{profile_json, target_json};
use crate::testutil::{call, code, loopback_config, FakeServer, MockHost, PASSWORD};
use crate::Plugin;

fn local_profile(id: &str, ceiling: &[&str], port: u16, tls: &str) -> Value {
    let mut p = profile_json(id, ceiling);
    p["endpoint"] = json!(format!("127.0.0.1:{port}"));
    p["host"] = json!("127.0.0.1");
    p["port"] = json!(port);
    p["tls"]["mode"] = json!(tls);
    p
}

fn host_for(privs: &[&str], profiles: Vec<Value>, endpoint: &str) -> std::sync::Arc<MockHost> {
    let h = MockHost::new(target_json("database-first", privs, profiles));
    *h.credential.lock().unwrap() = Ok((endpoint.into(), "svc".into()));
    h
}

fn open(p: &Plugin, h: &MockHost, data: Value) -> (i32, Value, Vec<u8>) {
    call(p, h, "ent-ana", "write", "v2/sessions", data)
}

#[test]
fn a_caller_without_an_entity_cannot_open() {
    let p = Plugin::new();
    let h = host_for(&["sql_select"], vec![profile_json("ro", &["sql_select"])], "10.0.0.5:5432");
    let (st, v, _) = call(&p, &h, "", "write", "v2/sessions", json!({"resource": "db"}));
    assert_ne!(st, 0);
    assert_eq!(code(&v), "forbidden");
    assert!(!h.called("resource_sql_target"));
}

#[test]
fn refusals_before_release_never_ask_for_the_credential() {
    let p = Plugin::new();
    // The host refuses the target: the caller holds no SQL privilege.
    let h = host_for(&["sql_select"], vec![], "x:1");
    *h.target.lock().unwrap() = Err(crate::host::HostError::new("no_sql_privilege", "none"));
    assert_eq!(code(&open(&p, &h, json!({"resource": "db"})).1), "no_sql_privilege");
    assert!(!h.called("resource_sql_credential"));

    // An engine this plugin does not serve.
    let mut t = target_json("database-first", &["sql_select"], vec![profile_json("ro", &["sql_select"])]);
    t["target"]["engine"] = json!("db2");
    let h = MockHost::new(t);
    assert_eq!(code(&open(&p, &h, json!({"resource": "db"})).1), "unsupported");
    assert!(!h.called("resource_sql_credential"));

    // MySQL / MariaDB without TLS, or with verify-ca: refused before the
    // login is released (T127).
    for (engine, mode, want) in [
        ("mysql", "disable", "tls_required"),
        ("mariadb", "disable", "tls_required"),
        ("mysql", "verify-ca", "tls_mode_unsupported"),
        // SQL Server: SQL authentication's password is only obfuscated (T128).
        ("mssql", "disable", "tls_required"),
        // Oracle: TCPS only; O5LOGON in the clear invites offline attack (T129).
        ("oracle", "disable", "tls_required"),
    ] {
        let mut prof = profile_json("ro", &["sql_select"]);
        prof["tls"]["mode"] = json!(mode);
        let mut t = target_json("database-first", &["sql_select"], vec![prof]);
        t["target"]["engine"] = json!(engine);
        let h = MockHost::new(t);
        assert_eq!(code(&open(&p, &h, json!({"resource": "db"})).1), want, "{engine} {mode}");
        assert!(!h.called("resource_sql_credential"));
    }

    // A named instance on another engine.
    let mut prof = profile_json("ro", &["sql_select"]);
    prof["instance"] = json!("SQLEXPRESS");
    let h = MockHost::new(target_json("database-first", &["sql_select"], vec![prof]));
    assert_eq!(code(&open(&p, &h, json!({"resource": "db"})).1), "invalid_profile");
    assert!(!h.called("resource_sql_credential"));

    // A read-only grant on a resource with only an admin login.
    let h = host_for(&["sql_select"], vec![profile_json("admin", &crate::profile::STATEMENT_CAPS)], "x:1");
    assert_eq!(code(&open(&p, &h, json!({"resource": "db"})).1), "no_profile_for_grant");
    assert!(!h.called("resource_sql_credential"));

    // Unknown fields are refused, not ignored.
    let h = host_for(&["sql_select"], vec![profile_json("ro", &["sql_select"])], "x:1");
    assert_eq!(code(&open(&p, &h, json!({"resource": "db", "password": "x"})).1), "bad_request");
}

#[test]
fn an_mfa_profile_needs_a_redeemed_ticket_before_release() {
    let p = Plugin::new();
    let mut prof = profile_json("ro", &["sql_select"]);
    prof["require_mfa"] = json!(true);
    let h = host_for(&["sql_select"], vec![prof], "10.0.0.5:5432");
    assert_eq!(code(&open(&p, &h, json!({"resource": "db"})).1), "mfa_required");
    assert!(!h.called("resource_sql_credential"));
    assert_eq!(code(&open(&p, &h, json!({"resource": "db", "mfa_ticket": "nope"})).1), "refused");
    assert!(!h.called("resource_sql_credential"));
    h.tickets.lock().unwrap().push("t-1".into());
    // Redeemed, then released; the release names another endpoint here, so
    // the open stops right after the MFA gate without dialling.
    *h.credential.lock().unwrap() = Ok(("10.9.9.9:5432".into(), "svc".into()));
    let (_, v, bytes) = open(&p, &h, json!({"resource": "db", "mfa_ticket": "t-1"}));
    assert!(h.called("resource_sql_credential"), "{v}");
    assert_eq!(code(&v), "endpoint_mismatch");
    h.assert_no_leak(&bytes);
}

#[test]
fn host_release_refusals_pass_through() {
    let p = Plugin::new();
    let h = host_for(&["sql_select"], vec![profile_json("ro", &["sql_select"])], "x:1");
    *h.credential.lock().unwrap() =
        Err(crate::host::HostError::new("refused", "endpoint_unbound: the credential is not bound to an endpoint"));
    let (st, v, _) = open(&p, &h, json!({"resource": "db"}));
    assert_ne!(st, 0);
    assert_eq!(code(&v), "refused");
    assert!(v["error"].as_str().unwrap().contains("endpoint_unbound"));
    assert!(p.registry().is_empty());
}

#[test]
fn a_credential_for_another_endpoint_is_not_used() {
    let p = Plugin::new();
    let h = host_for(&["sql_select"], vec![profile_json("ro", &["sql_select"])], "10.9.9.9:5432");
    let (_, v, bytes) = open(&p, &h, json!({"resource": "db"}));
    assert_eq!(code(&v), "endpoint_mismatch");
    h.assert_no_leak(&bytes);
    let ev = h.audit_events();
    assert_eq!(ev.last().unwrap()["outcome"], "failed");
    assert_eq!(ev.last().unwrap()["reason"], "endpoint_mismatch");
}

#[test]
fn loopback_and_metadata_addresses_are_never_dialled_by_default() {
    let p = Plugin::new();
    for host in ["127.0.0.1", "169.254.169.254"] {
        let mut prof = profile_json("ro", &["sql_select"]);
        prof["endpoint"] = json!(format!("{host}:5432"));
        prof["host"] = json!(host);
        let h = host_for(&["sql_select"], vec![prof], &format!("{host}:5432"));
        let (_, v, bytes) = open(&p, &h, json!({"resource": "db"}));
        assert_eq!(code(&v), "network_not_allowed", "{host}");
        h.assert_no_leak(&bytes);
    }
}

#[test]
fn cleartext_and_md5_authentication_without_tls_never_receive_the_password() {
    for auth in [vec![b'R', 0, 0, 0, 8, 0, 0, 0, 3], vec![b'R', 0, 0, 0, 12, 0, 0, 0, 5, 1, 2, 3, 4]] {
        let server = FakeServer::start(b'N', auth);
        let p = Plugin::new();
        let endpoint = format!("127.0.0.1:{}", server.port);
        let h =
            host_for(&["sql_select"], vec![local_profile("ro", &["sql_select"], server.port, "disable")], &endpoint);
        h.set_config(loopback_config());
        let (st, v, bytes) = open(&p, &h, json!({"resource": "db"}));
        assert_ne!(st, 0);
        assert_eq!(code(&v), "weak_auth_refused", "{v}");
        h.assert_no_leak(&bytes);
        let after = server.finish();
        assert!(!after.contains(&b'p'), "the client sent a password message: {after:?}");
        assert!(!String::from_utf8_lossy(&after).contains(PASSWORD));
    }
}

#[test]
fn a_tls_profile_never_falls_back_to_plaintext() {
    // The server refuses TLS ('N'); the client must stop, not continue in
    // plaintext with the startup packet.
    let server = FakeServer::start(b'N', Vec::new());
    let p = Plugin::new();
    let endpoint = format!("127.0.0.1:{}", server.port);
    let h = host_for(&["sql_select"], vec![local_profile("ro", &["sql_select"], server.port, "require")], &endpoint);
    h.set_config(loopback_config());
    let (st, v, bytes) = open(&p, &h, json!({"resource": "db"}));
    assert_ne!(st, 0);
    assert_eq!(code(&v), "connect_failed", "{v}");
    h.assert_no_leak(&bytes);
    assert!(server.finish().is_empty(), "nothing is sent after the server refused TLS");
}

#[test]
fn a_closed_port_fails_cleanly_without_leaking() {
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let p = Plugin::new();
    let h = host_for(
        &["sql_select"],
        vec![local_profile("ro", &["sql_select"], port, "disable")],
        &format!("127.0.0.1:{port}"),
    );
    h.set_config(loopback_config());
    let (_, v, bytes) = open(&p, &h, json!({"resource": "db"}));
    assert_eq!(code(&v), "connect_failed");
    h.assert_no_leak(&bytes);
    assert!(p.registry().is_empty());
}

#[test]
fn session_paths_check_the_id_and_the_node() {
    let p = Plugin::new();
    let h = host_for(&["sql_select"], vec![], "x:1");
    let (_, v, _) = call(&p, &h, "ent-ana", "read", "v2/sessions/not-an-id", json!({}));
    assert_eq!(code(&v), "bad_request");
    let other = format!("{}-{}", "0123456789abcdef", "a".repeat(64));
    let (_, v, _) = call(&p, &h, "ent-ana", "read", &format!("v2/sessions/{other}"), json!({}));
    assert_eq!(code(&v), "session_on_other_node");
    let mine = crate::ids::session_id(&p.registry().instance).unwrap();
    let (_, v, _) = call(&p, &h, "ent-ana", "read", &format!("v2/sessions/{mine}"), json!({}));
    assert_eq!(code(&v), "not_found");
    let (_, v, _) = call(&p, &h, "ent-ana", "read", "v1/sessions", json!({}));
    assert_eq!(code(&v), "not_found", "v1 is not served");
}

#[test]
fn config_writes_are_validated_and_audited() {
    let p = Plugin::new();
    let h = host_for(&["sql_select"], vec![], "x:1");
    let (st, v, _) = call(&p, &h, "ent-admin", "write", "v2/config", json!({"page_rows": 100}));
    assert_eq!(st, 0, "{v}");
    assert_eq!(v["data"]["page_rows"], 100);
    let (_, v, _) = call(&p, &h, "ent-admin", "write", "v2/config", json!({"page_rows": 999_999}));
    assert_eq!(code(&v), "bad_request");
    let (_, v, _) = call(&p, &h, "ent-admin", "read", "v2/config", json!({}));
    assert_eq!(v["data"]["page_rows"], 100);
    assert!(h.audit_events().iter().any(|e| e["event"] == "dbms.config"));
}

/// A `Read` fed line by line from a channel; EOF when the sender drops.
struct ChannelReader {
    rx: std::sync::mpsc::Receiver<Vec<u8>>,
    buf: std::io::Cursor<Vec<u8>>,
}

impl std::io::Read for ChannelReader {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        loop {
            let n = std::io::Read::read(&mut self.buf, out)?;
            if n > 0 {
                return Ok(n);
            }
            match self.rx.recv() {
                Ok(next) => self.buf = std::io::Cursor::new(next),
                Err(_) => return Ok(0),
            }
        }
    }
}

#[derive(Clone, Default)]
struct SharedOut(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for SharedOut {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn the_seal_message_is_handled_and_acknowledged_on_the_multiplexed_protocol() {
    let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
    let out = SharedOut::default();
    let reader = std::io::BufReader::new(ChannelReader { rx, buf: std::io::Cursor::new(Vec::new()) });
    let plugin = std::sync::Arc::new(Plugin::new());
    let (o, p) = (out.clone(), plugin.clone());
    let runner = std::thread::spawn(move || {
        bastion_plugin_sdk::process::serve(p, Box::new(reader), Box::new(o), true, "tok").unwrap()
    });
    tx.send(b"{\"type\":\"init\",\"protocol\":\"multiplexed\"}\n".to_vec()).unwrap();
    tx.send(b"{\"type\":\"lifecycle\",\"event\":\"seal\"}\n".to_vec()).unwrap();
    let t0 = std::time::Instant::now();
    loop {
        let text = String::from_utf8_lossy(&out.0.lock().unwrap()).to_string();
        if text.contains("lifecycle_ack") {
            assert!(text.contains("\"seal\""), "{text}");
            break;
        }
        assert!(t0.elapsed() < std::time::Duration::from_secs(9), "no ack within the host's deadline: {text}");
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    drop(tx);
    runner.join().unwrap();
}

// ── the Rustion SQL relay (ABI 1.6, features/sql-browser.md §6.6) ───────

/// A relayed release: the session dials the relay listener, asks for TLS
/// there before anything else, never contacts the database endpoint, sends
/// the release its catalog, and its audit names the relay session; neither
/// the ticket nor a password reaches a reply, the audit or a log.
#[test]
fn a_relayed_session_dials_the_relay_with_tls_and_never_the_database() {
    use crate::host::RelayTarget;
    use crate::profile::{Tls, TlsMode};
    use crate::testutil::RELAY_TICKET;
    use std::io::{Read, Write};

    let db = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    db.set_nonblocking(true).unwrap();
    let db_port = db.local_addr().unwrap().port();
    let relay = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let relay_port = relay.local_addr().unwrap().port();
    let first = std::thread::spawn(move || {
        let (mut s, _) = relay.accept().unwrap();
        s.set_read_timeout(Some(std::time::Duration::from_secs(3))).unwrap();
        let mut req = [0u8; 8];
        s.read_exact(&mut req).unwrap();
        // Refuse TLS: a relay leg must then stop, never go on in plaintext.
        s.write_all(b"N").unwrap();
        let mut rest = Vec::new();
        let _ = s.read_to_end(&mut rest);
        (req, rest)
    });

    let p = Plugin::new();
    let endpoint = format!("127.0.0.1:{db_port}");
    let h = host_for(&["sql_select"], vec![local_profile("ro", &["sql_select"], db_port, "verify-full")], &endpoint);
    h.set_config(loopback_config());
    *h.relay.lock().unwrap() = Some(RelayTarget {
        host: "127.0.0.1".into(),
        port: relay_port,
        // The instance's pinned certificate: no trust store involved.
        tls: Tls {
            mode: TlsMode::Pinned,
            server_name: None,
            ca_pem: Some(rcgen::generate_simple_self_signed(vec!["relay.internal".to_string()]).unwrap().cert.pem()),
        },
        session_id: "rs-1".into(),
        bastion_id: "rt_1".into(),
        recording_id: "rec_1".into(),
    });
    let (st, v, bytes) = open(&p, &h, json!({"resource": "db", "catalog": "reports"}));
    assert_ne!(st, 0);
    assert_eq!(code(&v), "connect_failed", "{v}");
    let (req, rest) = first.join().unwrap();
    assert_eq!(&req[4..8], &80_877_103u32.to_be_bytes(), "the relay leg starts with an SSLRequest");
    assert!(rest.is_empty(), "nothing is sent after the relay refused TLS");
    assert!(db.accept().is_err(), "the database endpoint is never dialled on a relayed session");
    assert_eq!(h.catalogs.lock().unwrap().as_slice(), ["reports".to_string()]);

    h.assert_no_leak(&bytes);
    assert!(!String::from_utf8_lossy(&bytes).contains(RELAY_TICKET));
    let audit = h.audit.lock().unwrap().clone();
    assert!(!serde_json::to_string(&audit).unwrap().contains(RELAY_TICKET));
    let failed = audit.iter().find(|e| e["event"] == "dbms.session.open").expect("the failed open is audited");
    assert_eq!(failed["transport"], "rustion");
    assert_eq!((failed["bastion_id"].as_str(), failed["rustion_session_id"].as_str()), (Some("rt_1"), Some("rs-1")));
    assert_eq!(failed["recording_id"], "rec_1");
    assert!(p.registry().is_empty());
}

/// The relay's dial profile: its listener and TLS, the session's ceiling;
/// refused for Oracle, for a release naming another endpoint, and for a
/// relay without a listener or TLS.
#[test]
fn the_relay_dial_profile_is_checked_before_anything_is_dialled() {
    use crate::engine::Engine;
    use crate::host::{Credential, RelayTarget};
    use crate::profile::{Profile, Tls, TlsMode};
    use crate::session::relay_dial_profile;

    let p = Profile::parse(&local_profile("ro", &["sql_select"], 5432, "verify-full")).unwrap();
    let relay = RelayTarget {
        host: "relay.internal".into(),
        port: 15432,
        tls: Tls { mode: TlsMode::Pinned, server_name: None, ca_pem: Some("pem".into()) },
        session_id: "rs-1".into(),
        bastion_id: "rt_1".into(),
        recording_id: "rec_1".into(),
    };
    let cred = |endpoint: &str| Credential {
        secret_id: "s".into(),
        endpoint: endpoint.into(),
        username: "bv-ticket".into(),
        password: zeroize::Zeroizing::new("tkt".into()),
        relay: None,
    };
    let rp = relay_dial_profile(Engine::PostgreSql, &p, &cred(&p.endpoint), &relay).unwrap();
    assert_eq!((rp.endpoint.as_str(), rp.host.as_str(), rp.port), ("relay.internal:15432", "relay.internal", 15432));
    assert_eq!(rp.tls.mode, TlsMode::Pinned);
    assert_eq!((rp.ceiling.clone(), rp.instance.clone()), (p.ceiling.clone(), None));

    let code_of = |r: Result<Profile, crate::api::ApiError>| r.unwrap_err().code.to_string();
    assert_eq!(code_of(relay_dial_profile(Engine::Oracle, &p, &cred(&p.endpoint), &relay)), "rustion_sql_unavailable");
    assert_eq!(code_of(relay_dial_profile(Engine::MySql, &p, &cred("evil:5432"), &relay)), "endpoint_mismatch");
    let plaintext =
        RelayTarget { tls: Tls { mode: TlsMode::Disable, server_name: None, ca_pem: None }, ..relay.clone() };
    assert_eq!(code_of(relay_dial_profile(Engine::MsSql, &p, &cred(&p.endpoint), &plaintext)), "rustion_sql_rejected");
    let nowhere = RelayTarget { port: 0, ..relay };
    assert_eq!(code_of(relay_dial_profile(Engine::MsSql, &p, &cred(&p.endpoint), &nowhere)), "rustion_sql_rejected");
}
