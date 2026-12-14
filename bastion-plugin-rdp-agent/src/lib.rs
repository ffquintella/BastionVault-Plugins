//! `rdp-agent`: the vault-side RDP worker behind the MCP tool
//! `bv_resource_rdp_act` (features/mcp-brokered-sessions.md §7, S111, T138).
//! A long-lived, multiplexed process plugin. One `write v2/rdp/act`
//! invocation is one call: NLA logon to the endpoint the vault checked (or a
//! Rustion ticket at a bastion's pinned listener, §7.7), the confirmed
//! actions, one settled screenshot as raw pixels, disconnect.

#![forbid(unsafe_code)]

pub mod credential;
pub mod error;
pub mod frame;
pub mod input;
pub mod keys;
pub mod request;
pub mod session;
pub mod tls;

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bastion_plugin_sdk::process::{HostCallError, Invocation, Lifecycle, ProcessPlugin};
use bastion_plugin_sdk::Response;
use serde_json::{json, Value};
use tokio::runtime::Runtime;

use credential::CredentialSource;
use error::{Code, Redactor, WorkerError};
use request::{Envelope, ACT_OP, ACT_PATH};
use session::Limits;

/// Time kept between the worker's own deadline and the call's `timeout_ms`,
/// for the answer to reach the vault before the vault gives up.
const ANSWER_MARGIN: Duration = Duration::from_millis(1500);
/// The host kills the child 10 s after a lifecycle message; finish first.
const LIFECYCLE_DEADLINE: Duration = Duration::from_secs(8);
/// How often a running call checks for cancellation.
const CANCEL_POLL: Duration = Duration::from_millis(25);

/// The calls in flight, each with a flag a lifecycle event sets to end it.
#[derive(Default)]
struct InFlight {
    next: AtomicU64,
    flags: Mutex<HashMap<u64, Arc<AtomicBool>>>,
}

/// Deregisters its call when the call ends, however it ends.
struct InFlightGuard<'a> {
    owner: &'a InFlight,
    id: u64,
    aborted: Arc<AtomicBool>,
}

impl InFlight {
    fn register(&self) -> InFlightGuard<'_> {
        let id = self.next.fetch_add(1, Ordering::SeqCst);
        let aborted = Arc::new(AtomicBool::new(false));
        self.flags.lock().unwrap_or_else(|p| p.into_inner()).insert(id, aborted.clone());
        InFlightGuard { owner: self, id, aborted }
    }

    /// End every call in flight and wait, up to `deadline`, until they have.
    fn abort_all(&self, deadline: Duration) -> usize {
        let flags: Vec<Arc<AtomicBool>> =
            self.flags.lock().unwrap_or_else(|p| p.into_inner()).values().cloned().collect();
        for f in &flags {
            f.store(true, Ordering::SeqCst);
        }
        let until = std::time::Instant::now() + deadline;
        while std::time::Instant::now() < until && !self.flags.lock().unwrap_or_else(|p| p.into_inner()).is_empty() {
            std::thread::sleep(Duration::from_millis(20));
        }
        flags.len()
    }
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        self.owner.flags.lock().unwrap_or_else(|p| p.into_inner()).remove(&self.id);
    }
}

/// The plugin: a runtime for the sessions, the calls in flight, the limits.
pub struct Plugin {
    rt: Runtime,
    inflight: InFlight,
    limits: Limits,
}

impl Default for Plugin {
    fn default() -> Self {
        Self::new()
    }
}

/// `resource_rdp_credential` through the invocation's host handle.
struct HostCredentials<'a> {
    inv: &'a Invocation,
}

impl CredentialSource for HostCredentials<'_> {
    fn release(&self, params: Value) -> Result<Value, HostCallError> {
        self.inv.host().call(credential::HOST_CALL, params)
    }
}

impl Plugin {
    pub fn new() -> Self {
        Self::with_limits(Limits::default())
    }

    pub fn with_limits(limits: Limits) -> Self {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("rdp-agent")
            .enable_all()
            .build()
            .expect("the plugin cannot run without its runtime");
        Self { rt, inflight: InFlight::default(), limits }
    }

    /// One invocation: `credentials` answers `resource_rdp_credential`,
    /// `cancelled` says when the host gave up on it.
    pub fn dispatch(&self, credentials: &dyn CredentialSource, cancelled: &dyn Fn() -> bool, input: &[u8]) -> Response {
        match self.route(credentials, cancelled, input) {
            Ok(data) => Response::ok(serde_json::to_vec(&json!({ "data": data })).unwrap_or_default()),
            Err(e) => e.into_response(),
        }
    }

    fn route(
        &self,
        credentials: &dyn CredentialSource,
        cancelled: &dyn Fn() -> bool,
        input: &[u8],
    ) -> Result<Value, WorkerError> {
        let env = Envelope::parse(input)?;
        if (env.op.as_str(), env.path.as_str()) != (ACT_OP, ACT_PATH) {
            return Err(WorkerError::new(Code::NotFound, "this worker serves `write v2/rdp/act` only"));
        }
        if !env.has_caller {
            return Err(WorkerError::new(Code::Forbidden, "an agent RDP call always carries its caller"));
        }
        let req = request::parse_act(&env.data)?;
        let started = std::time::Instant::now();
        let outcome = self.act(&req, credentials, cancelled);
        // One line per call for the host log: ids, outcome and timing only.
        let (code, applied) = match &outcome {
            Ok(c) => ("ok", c.actions_applied),
            Err(e) => (e.code.as_str(), 0),
        };
        eprintln!(
            "rdp-agent: session={} route={} endpoint={} outcome={code} actions_applied={applied} elapsed_ms={}",
            req.session_id,
            req.leg.name(),
            req.endpoint,
            started.elapsed().as_millis()
        );
        let captured = outcome?;
        frame::answer(&captured.rgb, captured.actions_applied, session::security_reported(&req.leg))
    }

    fn act(
        &self,
        req: &request::ActRequest,
        credentials: &dyn CredentialSource,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<session::Captured, WorkerError> {
        let mut redactor = Redactor::new();
        for text in req.typed_texts() {
            redactor.add(text);
        }
        if let request::Leg::Bastion { ticket } = &req.leg {
            redactor.add(ticket);
        }
        let guard = self.inflight.register();
        let budget = req.timeout.saturating_sub(ANSWER_MARGIN).max(Duration::from_millis(500));
        let result = self.rt.block_on(async {
            let deadline = tokio::time::Instant::now() + budget;
            let session = tokio::time::timeout_at(
                deadline,
                session::run(req, credentials, &self.limits, deadline, &mut redactor),
            );
            let stop = async {
                loop {
                    if cancelled() {
                        return WorkerError::new(
                            Code::Cancelled,
                            "the vault cancelled the call; the session was ended",
                        );
                    }
                    if guard.aborted.load(Ordering::SeqCst) {
                        return WorkerError::new(
                            Code::Cancelled,
                            "the worker is sealing or stopping; the session was ended",
                        );
                    }
                    tokio::time::sleep(CANCEL_POLL).await;
                }
            };
            // Dropping the session future closes the connection.
            tokio::select! {
                biased;
                e = stop => Err(e),
                r = session => r.unwrap_or_else(|_| Err(WorkerError::new(
                    Code::TimedOut,
                    "the call's timeout elapsed before the screenshot; the session was ended",
                ))),
            }
        });
        drop(guard);
        result.map_err(|e| redactor.scrub(e))
    }

    /// Seal, reload or shutdown: end every session and drop its buffers
    /// before acknowledging. Calls hold nothing between invocations.
    pub fn lifecycle(&self, event: Lifecycle) {
        let ended = self.inflight.abort_all(LIFECYCLE_DEADLINE);
        let event = match event {
            Lifecycle::Seal => "seal",
            Lifecycle::Reload => "reload",
            Lifecycle::Shutdown => "shutdown",
        };
        eprintln!("rdp-agent: {event}: {ended} session(s) ended");
    }
}

impl ProcessPlugin for Plugin {
    fn handle(&self, inv: &Invocation, input: &[u8]) -> Response {
        self.dispatch(&HostCredentials { inv }, &|| inv.is_cancelled(), input)
    }

    fn on_lifecycle(&self, event: Lifecycle) {
        self.lifecycle(event);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct NoCredentials;

    impl CredentialSource for NoCredentials {
        fn release(&self, _: Value) -> Result<Value, HostCallError> {
            panic!("no call in these tests reaches the release")
        }
    }

    fn error_of(r: &Response) -> String {
        serde_json::from_slice::<Value>(&r.bytes).unwrap()["error"].as_str().unwrap().to_string()
    }

    #[test]
    fn only_write_v2_rdp_act_is_served() {
        let p = Plugin::new();
        for (op, path) in [("read", "v2/rdp/act"), ("write", "v1/rdp/act"), ("write", "v2/sessions"), ("delete", "")] {
            let input = serde_json::to_vec(&json!({ "op": op, "path": path, "data": {}, "caller": {} })).unwrap();
            let r = p.dispatch(&NoCredentials, &|| false, &input);
            assert_ne!(r.status, 0);
            assert!(error_of(&r).starts_with("not_found: "), "{op} {path}");
        }
    }

    #[test]
    fn a_call_without_a_caller_or_with_bad_data_is_refused_before_any_release() {
        let p = Plugin::new();
        let input = serde_json::to_vec(&json!({ "op": "write", "path": "v2/rdp/act", "data": {} })).unwrap();
        assert!(error_of(&p.dispatch(&NoCredentials, &|| false, &input)).starts_with("forbidden: "));
        let input =
            serde_json::to_vec(&json!({ "op": "write", "path": "v2/rdp/act", "data": { "x": 1 }, "caller": {} }))
                .unwrap();
        assert!(error_of(&p.dispatch(&NoCredentials, &|| false, &input)).starts_with("bad_request: "));
        assert!(error_of(&p.dispatch(&NoCredentials, &|| false, b"not json")).starts_with("bad_request: "));
        let big = vec![b' '; request::MAX_INPUT_BYTES + 1];
        assert!(error_of(&p.dispatch(&NoCredentials, &|| false, &big)).starts_with("bad_request: "));
    }

    #[test]
    fn a_lifecycle_event_ends_the_calls_in_flight() {
        let inflight = InFlight::default();
        let guard = inflight.register();
        std::thread::scope(|s| {
            let waiter = s.spawn(|| inflight.abort_all(Duration::from_secs(5)));
            while !guard.aborted.load(Ordering::SeqCst) {
                std::thread::yield_now();
            }
            drop(guard);
            assert_eq!(waiter.join().unwrap(), 1);
        });
        assert!(inflight.flags.lock().unwrap().is_empty());
        assert_eq!(inflight.abort_all(Duration::from_millis(1)), 0);
    }

    /// A call to a target that accepts TCP and then says nothing.
    fn silent_call(endpoint: std::net::SocketAddr, timeout_ms: u64) -> Vec<u8> {
        serde_json::to_vec(&json!({ "op": "write", "path": "v2/rdp/act", "caller": {}, "data": {
            "session_id": "ar_1", "resource": "win-01", "profile": "p",
            "target": { "endpoint": endpoint.to_string(), "server_name": "win-01", "tls_pin_sha256": null },
            "credential_handle": "h", "security": "nla", "desktop": { "width": 1280, "height": 800 },
            "actions": [], "timeout_ms": timeout_ms } }))
        .unwrap()
    }

    /// The vault cancelling the invocation (its own deadline, a revocation)
    /// ends the call and closes the connection to the target.
    #[test]
    fn a_cancelled_call_ends_its_session() {
        use std::io::Read as _;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let p = Plugin::new();
        let polls = std::sync::atomic::AtomicU32::new(0);
        let cancelled = || polls.fetch_add(1, Ordering::SeqCst) > 8;
        let started = std::time::Instant::now();
        let r = p.dispatch(&NoCredentials, &cancelled, &silent_call(addr, 60_000));
        assert!(error_of(&r).starts_with("cancelled: "), "{}", error_of(&r));
        assert!(started.elapsed() < Duration::from_secs(5), "ended at the cancel, not the timeout");
        let (mut socket, _) = listener.accept().unwrap();
        socket.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut rest = Vec::new();
        let read = socket.read_to_end(&mut rest);
        assert!(read.is_ok(), "the worker closed the connection: {read:?}");
        assert!(p.inflight.flags.lock().unwrap().is_empty(), "the call is no longer in flight");
    }

    /// A lifecycle event (seal) ends a call in flight the same way.
    #[test]
    fn a_seal_ends_a_call_in_flight() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let p = Plugin::new();
        std::thread::scope(|s| {
            let call = s.spawn(|| p.dispatch(&NoCredentials, &|| false, &silent_call(addr, 60_000)));
            let _held = listener.accept().unwrap();
            while p.inflight.flags.lock().unwrap().is_empty() {
                std::thread::yield_now();
            }
            p.lifecycle(Lifecycle::Seal);
            let r = call.join().unwrap();
            assert!(error_of(&r).starts_with("cancelled: "), "{}", error_of(&r));
        });
    }
}
