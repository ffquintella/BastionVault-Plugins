//! One agent RDP call against the target, start to finish: TCP to the one
//! checked endpoint, X.224 offering CredSSP only, TLS with the pin, the
//! credential release, CredSSP (NTLM), activation, the actions in order, a
//! settled frame, disconnect. Extracted from the desktop client
//! (gui/src-tauri/src/session/rdp.rs) without its clipboard, display-control,
//! graphics-pipeline and reconnect paths. The bastion leg (§7.7) replaces
//! CredSSP and the release with a Rustion ticket in the X.224 cookie.

use std::net::SocketAddr;
use std::time::Duration;

use ironrdp::connector::connection_activation::{ConnectionActivationFactory, ConnectionActivationState};
use ironrdp::connector::{
    AudioPlaybackMode, ClientConnector, ClientConnectorState, Config as ConnectorConfig, ConnectionResult,
    ConnectorError, ConnectorErrorKind, Credentials, DesktopSize,
};
use ironrdp::graphics::image_processing::PixelFormat;
use ironrdp::pdu::gcc::{ConnectionType, KeyboardType, RdpVersion};
use ironrdp::pdu::input::fast_path::FastPathInputEvent;
use ironrdp::pdu::mcs::{DisconnectProviderUltimatum, DisconnectReason};
use ironrdp::pdu::nego::{NegoRequestData, SecurityProtocol};
use ironrdp::pdu::rdp::capability_sets::{InputFlags, MajorPlatformType, RailSupportLevel};
use ironrdp::pdu::rdp::client_info::{PerformanceFlags, TimezoneInfo};
use ironrdp::pdu::x224::X224;
use ironrdp::session::image::DecodedImage;
use ironrdp::session::{ActiveStage, ActiveStageBuilder, ActiveStageOutput};
use ironrdp_async::{single_sequence_step_read, FramedWrite, NetworkClient};
use ironrdp_core::WriteBuf;
use ironrdp_tokio::TokioFramed;
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpStream;
use tokio::time::Instant;
use tokio_rustls::client::TlsStream;
use zeroize::Zeroize as _;

use crate::credential::{self, CredentialSource};
use crate::error::{Code, Redactor, WorkerError};
use crate::frame;
use crate::input;
use crate::request::{ActRequest, Action, Leg, DESKTOP_HEIGHT, DESKTOP_WIDTH};
use crate::tls;

/// How long the phases may take, each also bounded by the call's deadline.
#[derive(Debug, Clone)]
pub struct Limits {
    /// TCP connect to the endpoint.
    pub connect: Duration,
    /// After activation, before the first action: the desktop must have
    /// been quiet this long after the logon notification...
    pub initial_quiet: Duration,
    /// ...or this long when the target sent graphics but no notification.
    pub initial_quiet_without_logon: Duration,
    /// The longest the worker waits for the desktop before acting anyway.
    pub initial_max: Duration,
    /// Between actions, so the target processes one before the next.
    pub action_pacing: Duration,
    /// Between batches of one `type` action.
    pub type_pacing: Duration,
    /// After the last action: quiet this long and the frame is settled...
    pub final_quiet: Duration,
    /// ...or it is captured after this long regardless.
    pub final_max: Duration,
    /// Kept free before the deadline for the capture and the answer.
    pub capture_reserve: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(10),
            initial_quiet: Duration::from_millis(1000),
            initial_quiet_without_logon: Duration::from_millis(2000),
            initial_max: Duration::from_secs(20),
            action_pacing: Duration::from_millis(60),
            type_pacing: Duration::from_millis(15),
            final_quiet: Duration::from_millis(700),
            final_max: Duration::from_secs(5),
            capture_reserve: Duration::from_millis(1500),
        }
    }
}

/// What a successful call captured.
pub struct Captured {
    /// RGB, exactly one desktop; wiped on drop.
    pub rgb: zeroize::Zeroizing<Vec<u8>>,
    pub actions_applied: u32,
}

impl std::fmt::Debug for Captured {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Captured({} RGB bytes, {} actions)", self.rgb.len(), self.actions_applied)
    }
}

/// Refuses every network request CredSSP makes (a KDC lookup): the worker
/// dials the checked endpoint and nothing else. With no Kerberos
/// configuration the connector runs NTLM, which makes none.
struct NoNetwork;

impl NetworkClient for NoNetwork {
    async fn send(
        &mut self,
        _request: &ironrdp::connector::sspi::generator::NetworkRequest,
    ) -> ironrdp::connector::ConnectorResult<Vec<u8>> {
        Err(ironrdp::connector::general_err!("the RDP worker makes no network request besides the target"))
    }
}

/// The connector configuration: NLA only (CredSSP, never TLS-only or
/// standard RDP security), the fixed desktop, no audio, no RemoteApp, no
/// channels. Credentials are filled in only after the TLS pin check.
fn connector_config() -> ConnectorConfig {
    ConnectorConfig {
        // An empty username also suppresses the X.224 `mstshash` cookie, so
        // nothing about the login crosses before TLS.
        credentials: Credentials::UsernamePassword { username: String::new(), password: String::new() },
        domain: None,
        enable_tls: false,
        enable_credssp: true,
        keyboard_type: KeyboardType::IBM_ENHANCED,
        keyboard_subtype: 0,
        keyboard_layout: 0,
        keyboard_functional_keys_count: 12,
        ime_file_name: String::new(),
        dig_product_id: String::new(),
        desktop_size: DesktopSize { width: DESKTOP_WIDTH, height: DESKTOP_HEIGHT },
        monitor_layout: None,
        desktop_physical_size: None,
        desktop_orientation: None,
        device_scale_factor: None,
        monitor_extended_layout: None,
        relative_mouse_input: false,
        rdp_version: RdpVersion::V5_PLUS,
        enable_standard_rdp_security: false,
        connection_type: ConnectionType::Lan,
        enable_audio_capture: false,
        remote_application_mode: false,
        rail_support_level: RailSupportLevel::empty(),
        bitmap: None,
        client_build: 0,
        client_name: "BastionVault".to_owned(),
        client_dir: "C:\\Windows\\System32\\mstscax.dll".to_owned(),
        alternate_shell: String::new(),
        work_dir: String::new(),
        // No bulk compression: one decoder fewer parsing server data.
        compression_type: None,
        multitransport_flags: None,
        platform: MajorPlatformType::UNIX,
        // The pointer is not drawn into the frame and its PDUs are ignored.
        enable_server_pointer: false,
        request_data: None,
        // CredSSP delegates the login; the Client Info PDU asks for no
        // separate automatic logon.
        autologon: false,
        audio_playback_mode: Some(AudioPlaybackMode::Disabled),
        #[expect(deprecated, reason = "a Config literal must still name the legacy field; `audio_playback_mode` wins")]
        enable_audio_playback: false,
        pointer_software_rendering: false,
        performance_flags: PerformanceFlags::default(),
        support_dyn_vc_gfx_protocol: false,
        desktop_scale_factor: 0,
        hardware_id: None,
        license_cache: None,
        timezone_info: TimezoneInfo::default(),
    }
}

/// The bastion leg's configuration: TLS only to the bastion's listener (the
/// bastion runs NLA to the target with the credential sealed to it), and
/// the ticket in the X.224 `Cookie: mstshash=` line, the slot Rustion's RDP
/// listener reads it from (as the desktop app sends it). No credential:
/// the Client Info PDU carries none, and the bastion rewrites its logon.
fn bastion_connector_config(ticket: &str) -> ConnectorConfig {
    ConnectorConfig {
        enable_tls: true,
        enable_credssp: false,
        request_data: Some(NegoRequestData::cookie(ticket.to_owned())),
        ..connector_config()
    }
}

/// What the worker reports it negotiated, by leg: NLA to the target, or
/// pinned TLS to a Rustion bastion.
pub fn security_reported(leg: &Leg) -> &'static str {
    match leg {
        Leg::Direct { .. } => "nla",
        Leg::Bastion { .. } => "rustion-tls",
    }
}

fn timed_out() -> WorkerError {
    WorkerError::new(Code::TimedOut, "the call's timeout elapsed before the screenshot; the session was ended")
}

/// `fut`, or `timed_out` at `deadline`.
async fn within<T>(deadline: Instant, fut: impl std::future::Future<Output = T>) -> Result<T, WorkerError> {
    tokio::time::timeout_at(deadline, fut).await.map_err(|_| timed_out())
}

fn report(e: &ConnectorError) -> String {
    format!("{}", e.report())
}

/// The X.224 phase: the only security this worker offers is CredSSP, so a
/// negotiation failure is the target refusing NLA.
fn begin_error(e: ConnectorError) -> WorkerError {
    match e.kind() {
        ConnectorErrorKind::Negotiation(_) => WorkerError::new(
            Code::NlaRequired,
            format!(
                "the target refused Network Level Authentication (CredSSP), the only security offered: {}",
                report(&e)
            ),
        ),
        _ => WorkerError::new(Code::ConnectFailed, format!("RDP connection request failed: {}", report(&e))),
    }
}

/// The X.224 phase at a bastion: the worker offers TLS only, and Rustion's
/// listener confirms TLS for a ticket it took; any other answer (NLA, a
/// negotiation failure) is its classical login path, i.e. the ticket was
/// not taken.
fn bastion_begin_error(e: ConnectorError) -> WorkerError {
    match e.kind() {
        ConnectorErrorKind::Negotiation(_) | ConnectorErrorKind::Reason(_) => WorkerError::new(
            Code::TicketRefused,
            format!("the bastion did not accept the ticket (it negotiated another login): {}", report(&e)),
        ),
        _ => WorkerError::new(
            Code::ConnectFailed,
            format!("RDP connection request to the bastion failed: {}", report(&e)),
        ),
    }
}

/// CredSSP and the rest of the connection sequence.
fn finalize_error(e: ConnectorError) -> WorkerError {
    match e.kind() {
        ConnectorErrorKind::Credssp(_) | ConnectorErrorKind::AccessDenied => {
            WorkerError::new(Code::LogonFailed, format!("the target refused the NLA logon: {}", report(&e)))
        }
        _ => WorkerError::new(Code::ProtocolError, format!("RDP connection sequence failed: {}", report(&e))),
    }
}

/// Run one call. Every error is passed through `redactor`, which learns the
/// released login as soon as the worker holds it.
pub async fn run(
    req: &ActRequest,
    credentials: &dyn CredentialSource,
    limits: &Limits,
    deadline: Instant,
    redactor: &mut Redactor,
) -> Result<Captured, WorkerError> {
    let result = run_inner(req, credentials, limits, deadline, redactor).await;
    result.map_err(|e| redactor.scrub(e))
}

async fn run_inner(
    req: &ActRequest,
    credentials: &dyn CredentialSource,
    limits: &Limits,
    deadline: Instant,
    redactor: &mut Redactor,
) -> Result<Captured, WorkerError> {
    let mut live = connect(req, credentials, limits, deadline, redactor).await?;
    let settle_cap = deadline.checked_sub(limits.capture_reserve).unwrap_or(deadline);
    let activated = Instant::now();
    live.settle_initial(limits, (activated + limits.initial_max).min(settle_cap)).await?;
    let applied = live.apply(&req.actions, limits, deadline).await?;
    let last_action = Instant::now();
    live.settle_final(last_action, limits.final_quiet, (last_action + limits.final_max).min(settle_cap)).await?;
    let rgb = live.capture()?;
    live.disconnect().await;
    Ok(Captured { rgb, actions_applied: applied })
}

/// Stages 1-4: TCP, X.224, TLS and the pin, then (direct) the release and
/// CredSSP, or (bastion) nothing more: the ticket went in the X.224 cookie
/// and the bastion logs on to the target.
async fn connect(
    req: &ActRequest,
    credentials: &dyn CredentialSource,
    limits: &Limits,
    deadline: Instant,
    redactor: &mut Redactor,
) -> Result<Live, WorkerError> {
    let tcp = dial(req.endpoint, (Instant::now() + limits.connect).min(deadline), deadline).await?;
    let local = tcp
        .local_addr()
        .map_err(|e| WorkerError::new(Code::ConnectFailed, format!("the TCP connection has no local address: {e}")))?;
    let mut framed = TokioFramed::new(tcp);
    let bastion = matches!(req.leg, Leg::Bastion { .. });
    let config = match &req.leg {
        Leg::Direct { .. } => connector_config(),
        Leg::Bastion { ticket } => bastion_connector_config(ticket),
    };
    let mut connector = ClientConnector::new(config, local);
    let begun = within(deadline, ironrdp_async::connect_begin(&mut framed, &mut connector)).await?;
    let on_begin_error: fn(ConnectorError) -> WorkerError = if bastion { bastion_begin_error } else { begin_error };
    let should_upgrade = begun.map_err(on_begin_error)?;
    let selected = match connector.state {
        ClientConnectorState::EnhancedSecurityUpgrade { selected_protocol } => Some(selected_protocol),
        _ => None,
    };
    if bastion {
        // TLS and nothing else: a bastion asking for NLA did not take the
        // ticket, and the worker has no credential to answer CredSSP with.
        if selected != Some(SecurityProtocol::SSL) {
            return Err(WorkerError::new(
                Code::TicketRefused,
                "the bastion did not confirm TLS for the ticket (it did not accept it); nothing else was sent",
            ));
        }
    } else if !selected.is_some_and(|p| p.intersects(SecurityProtocol::HYBRID | SecurityProtocol::HYBRID_EX)) {
        return Err(WorkerError::new(
            Code::NlaRequired,
            "the target did not select Network Level Authentication (CredSSP); nothing was sent",
        ));
    }

    // Nothing may arrive between the X.224 confirm and our ClientHello; data
    // there is refused, not dropped (`into_inner_no_leftover` only asserts).
    let (tcp, leftover) = framed.into_inner();
    if !leftover.is_empty() {
        return Err(WorkerError::new(Code::ProtocolError, "the target sent data before the TLS handshake"));
    }
    // The pin is checked inside the handshake, before anything else is sent
    // over the connection. On the bastion leg the ticket already crossed in
    // the X.224 request (where Rustion's listener reads it); the vault ends
    // the bastion session on a mismatch.
    let (tls_stream, leaf) = within(deadline, tls::upgrade(tcp, &req.server_name, req.tls_pin)).await??;
    let server_public_key = tls::server_public_key(&leaf)?;

    if !bastion {
        // The target is authenticated as far as the profile allows: only
        // now is the login released, and it goes nowhere but this
        // connection.
        let login = credential::redeem(credentials, req)?;
        redactor.add(&login.password);
        redactor.add(&login.username);
        connector.config.credentials = Credentials::UsernamePassword {
            username: login.username.to_string(),
            password: login.password.to_string(),
        };
        connector.config.domain = login.domain.as_ref().map(|d| d.to_string());
        drop(login);
    }

    let upgraded = ironrdp_async::mark_as_upgraded(should_upgrade, &mut connector);
    let mut framed = TokioFramed::new(tls_stream);
    let outcome = within(
        deadline,
        ironrdp_async::connect_finalize(
            upgraded,
            connector,
            &mut framed,
            &mut NoNetwork,
            req.server_name.as_str().into(),
            server_public_key,
            None,
        ),
    )
    .await?
    .map_err(finalize_error)?;
    let result = outcome.into_connected().map_err(|_| {
        WorkerError::new(
            Code::Redirected,
            "the target redirected the connection to another host, which is not followed",
        )
    })?;
    let size = result.desktop_size;
    if (size.width, size.height) != (DESKTOP_WIDTH, DESKTOP_HEIGHT) {
        return Err(WorkerError::new(
            Code::DesktopSizeRefused,
            format!(
                "the target gave a {}x{} desktop; agent sessions use {DESKTOP_WIDTH}x{DESKTOP_HEIGHT}",
                size.width, size.height
            ),
        ));
    }
    Ok(Live::new(framed, result))
}

/// TCP to the endpoint, and only it.
async fn dial(endpoint: SocketAddr, connect_by: Instant, deadline: Instant) -> Result<TcpStream, WorkerError> {
    let tcp = match tokio::time::timeout_at(connect_by, TcpStream::connect(endpoint)).await {
        Ok(Ok(tcp)) => tcp,
        Ok(Err(e)) => return Err(WorkerError::new(Code::ConnectFailed, format!("TCP connect to {endpoint}: {e}"))),
        Err(_) if Instant::now() >= deadline => return Err(timed_out()),
        Err(_) => return Err(WorkerError::new(Code::ConnectFailed, format!("TCP connect to {endpoint} timed out"))),
    };
    let _ = tcp.set_nodelay(true);
    Ok(tcp)
}

/// An activated session.
struct Live {
    framed: TokioFramed<TlsStream<TcpStream>>,
    stage: ActiveStage,
    image: DecodedImage,
    activation: ConnectionActivationFactory,
    fastpath_input: bool,
    /// When the last graphics update arrived.
    last_update: Option<Instant>,
    /// When the target said the logon completed.
    logon_at: Option<Instant>,
    activated: Instant,
}

impl Live {
    fn new(framed: TokioFramed<TlsStream<TcpStream>>, result: ConnectionResult) -> Self {
        let fastpath_input = result.input_flags.intersects(InputFlags::FASTPATH_INPUT | InputFlags::FASTPATH_INPUT_2);
        let image = DecodedImage::new(PixelFormat::RgbA32, result.desktop_size.width, result.desktop_size.height);
        let stage = ActiveStageBuilder {
            static_channels: result.static_channels,
            user_channel_id: result.user_channel_id,
            io_channel_id: result.io_channel_id,
            message_channel_id: result.message_channel_id,
            share_id: result.share_id,
            compression_type: result.compression_type,
            enable_server_pointer: result.enable_server_pointer,
            pointer_software_rendering: result.pointer_software_rendering,
        }
        .build();
        Self {
            framed,
            stage,
            image,
            activation: result.activation_factory,
            fastpath_input,
            last_update: None,
            logon_at: None,
            activated: Instant::now(),
        }
    }

    async fn write(&mut self, frame: &[u8]) -> Result<(), WorkerError> {
        self.framed
            .write_all(frame)
            .await
            .map_err(|e| WorkerError::new(Code::SessionEnded, format!("the connection to the target was lost: {e}")))
    }

    /// Read and process server PDUs until `until`.
    async fn pump_until(&mut self, until: Instant) -> Result<(), WorkerError> {
        while Instant::now() < until {
            self.read_once(until).await?;
        }
        Ok(())
    }

    /// One server PDU, or nothing by `until`. `read_pdu` is cancel safe.
    async fn read_once(&mut self, until: Instant) -> Result<(), WorkerError> {
        let pdu = tokio::select! {
            biased;
            pdu = self.framed.read_pdu() => pdu,
            () = tokio::time::sleep_until(until) => return Ok(()),
        };
        let (action, payload) =
            pdu.map_err(|e| WorkerError::new(Code::SessionEnded, format!("the target closed the connection: {e}")))?;
        let last_read_at = self.framed.last_read_at();
        let outputs = self
            .stage
            .process(&mut self.image, action, &payload, last_read_at)
            .map_err(|e| WorkerError::new(Code::ProtocolError, format!("RDP protocol error: {}", e.report())))?;
        let mut frames = Vec::new();
        let mut reactivate = false;
        for out in outputs {
            match out {
                ActiveStageOutput::GraphicsUpdate(_) => self.last_update = Some(Instant::now()),
                ActiveStageOutput::ResponseFrame(frame) => frames.push(frame),
                ActiveStageOutput::SaveSessionInfo { logon_complete: true } => {
                    self.logon_at.get_or_insert_with(Instant::now);
                }
                ActiveStageOutput::DeactivateAll => reactivate = true,
                ActiveStageOutput::Terminate(reason) => {
                    return Err(WorkerError::new(
                        Code::SessionEnded,
                        format!("the target ended the session: {}", reason.description()),
                    ))
                }
                ActiveStageOutput::ServerRedirection(_) => {
                    return Err(WorkerError::new(
                        Code::Redirected,
                        "the target redirected the session, which is not followed",
                    ))
                }
                // Pointer, auto-reconnect cookies, keyboard indicators and the
                // rest change nothing here; a cookie is dropped unread.
                _ => {}
            }
        }
        for frame in frames {
            self.write(&frame).await?;
        }
        if reactivate {
            self.reactivate().await?;
        }
        Ok(())
    }

    /// The Deactivation-Reactivation Sequence (a logon switching sessions
    /// does one), as the desktop client runs it. The desktop must stay the
    /// fixed size.
    async fn reactivate(&mut self) -> Result<(), WorkerError> {
        let mut seq = self.activation.create();
        let mut buf = WriteBuf::new();
        loop {
            buf.clear();
            let written = single_sequence_step_read(&mut self.framed, &mut seq, &mut buf)
                .await
                .map_err(|e| WorkerError::new(Code::ProtocolError, format!("reactivation failed: {}", e.report())))?;
            if written.size().is_some() {
                let filled = buf.filled().to_vec();
                self.write(&filled).await?;
            }
            if let ConnectionActivationState::Finalized {
                desktop_size,
                share_id,
                enable_server_pointer,
                pointer_software_rendering,
                static_channel_chunk_size,
                window_support_level,
                ..
            } = seq.connection_activation_state()
            {
                let ok = self.stage.reactivate(
                    seq.io_channel_id(),
                    seq.user_channel_id(),
                    share_id,
                    enable_server_pointer,
                    pointer_software_rendering,
                    static_channel_chunk_size,
                );
                if !ok {
                    return Err(WorkerError::new(
                        Code::ProtocolError,
                        format!("reactivation: the target negotiated an invalid channel chunk size ({static_channel_chunk_size})"),
                    ));
                }
                self.stage.set_window_support_level(window_support_level);
                if (desktop_size.width, desktop_size.height) != (DESKTOP_WIDTH, DESKTOP_HEIGHT) {
                    return Err(WorkerError::new(
                        Code::DesktopSizeRefused,
                        format!("the target reactivated at {}x{}", desktop_size.width, desktop_size.height),
                    ));
                }
                self.image = DecodedImage::new(PixelFormat::RgbA32, DESKTOP_WIDTH, DESKTOP_HEIGHT);
                self.last_update = None;
                return Ok(());
            }
        }
    }

    /// Before the first action: wait for the logon notification or a first
    /// repaint, then for the desktop to go quiet; by `cap` act regardless.
    async fn settle_initial(&mut self, limits: &Limits, cap: Instant) -> Result<(), WorkerError> {
        loop {
            let now = Instant::now();
            if now >= cap {
                return Ok(());
            }
            let wake = match (self.logon_at, self.last_update) {
                (None, None) => cap,
                (logon, update) => {
                    let quiet = if logon.is_some() { limits.initial_quiet } else { limits.initial_quiet_without_logon };
                    let since = logon.max(update).unwrap_or(self.activated);
                    if now >= since + quiet {
                        return Ok(());
                    }
                    (since + quiet).min(cap)
                }
            };
            self.read_once(wake).await?;
        }
    }

    /// After the last action: quiet for `quiet` since the later of `since`
    /// and the last repaint; by `cap` capture regardless.
    async fn settle_final(&mut self, since: Instant, quiet: Duration, cap: Instant) -> Result<(), WorkerError> {
        loop {
            let now = Instant::now();
            let reference = self.last_update.map_or(since, |u| u.max(since));
            if now >= cap || now >= reference + quiet {
                return Ok(());
            }
            self.read_once((reference + quiet).min(cap)).await?;
        }
    }

    /// Send one batch of input; the encoded frames are wiped once written.
    async fn send(&mut self, events: &[FastPathInputEvent]) -> Result<(), WorkerError> {
        let outputs = self.stage.process_fastpath_input(&mut self.image, events).map_err(|e| {
            WorkerError::new(Code::ProtocolError, format!("input could not be encoded: {}", e.report()))
        })?;
        for out in outputs {
            if let ActiveStageOutput::ResponseFrame(mut frame) = out {
                let written = self.write(&frame).await;
                frame.zeroize();
                written?;
            }
        }
        Ok(())
    }

    /// The actions, in order; the count applied.
    async fn apply(&mut self, actions: &[Action], limits: &Limits, deadline: Instant) -> Result<u32, WorkerError> {
        if actions.is_empty() {
            return Ok(0);
        }
        if !self.fastpath_input {
            return Err(WorkerError::new(
                Code::ProtocolError,
                "the target does not accept fast-path input, which this worker sends",
            ));
        }
        self.send(&[input::synchronize()]).await?;
        let mut applied = 0u32;
        for action in actions {
            if Instant::now() >= deadline {
                return Err(timed_out());
            }
            if let Action::Wait { ms } = action {
                self.pump_until((Instant::now() + Duration::from_millis(u64::from(*ms))).min(deadline)).await?;
            } else {
                let mut batches = input::batches(action);
                let last = batches.len().saturating_sub(1);
                for (i, batch) in batches.iter_mut().enumerate() {
                    let sent = self.send(batch).await;
                    input::wipe(batch);
                    sent?;
                    let pause = if i == last { limits.action_pacing } else { limits.type_pacing };
                    self.pump_until((Instant::now() + pause).min(deadline)).await?;
                }
            }
            applied += 1;
        }
        Ok(applied)
    }

    /// The framebuffer as RGB.
    fn capture(&self) -> Result<zeroize::Zeroizing<Vec<u8>>, WorkerError> {
        frame::rgba_to_rgb(
            self.image.data(),
            usize::from(self.image.width()),
            usize::from(self.image.height()),
            self.image.stride(),
        )
    }

    /// Leave the Windows session disconnected, not logged off: the MCS
    /// Disconnect Provider Ultimatum, then TLS close_notify. Best effort.
    async fn disconnect(mut self) {
        let bye = X224(DisconnectProviderUltimatum::from_reason(DisconnectReason::UserRequested));
        if let Ok(bytes) = ironrdp_core::encode_vec(&bye) {
            let _ = tokio::time::timeout(Duration::from_millis(500), self.framed.write_all(&bytes)).await;
        }
        let (mut tls, _) = self.framed.into_inner();
        let _ = tokio::time::timeout(Duration::from_millis(500), tls.shutdown()).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// NLA only: CredSSP offered, TLS-only and standard RDP security not, so
    /// a target cannot downgrade the logon; no channel, audio or RemoteApp.
    #[test]
    fn the_connector_offers_nla_and_nothing_else() {
        let c = connector_config();
        assert!(c.enable_credssp && !c.enable_tls && !c.enable_standard_rdp_security);
        assert_eq!((c.desktop_size.width, c.desktop_size.height), (1280, 800));
        assert!(!c.remote_application_mode && !c.enable_audio_capture && !c.autologon);
        assert!(matches!(c.audio_playback_mode, Some(AudioPlaybackMode::Disabled)));
        assert!(c.request_data.is_none(), "no X.224 routing cookie");
        match &c.credentials {
            Credentials::UsernamePassword { username, password } => {
                assert!(username.is_empty() && password.is_empty(), "no login before the TLS pin check")
            }
            other => panic!("{other:?}"),
        }
        let connector = ClientConnector::new(c, "127.0.0.1:50000".parse().unwrap());
        assert_eq!(connector.static_channels.iter().count(), 0, "no static virtual channel is attached");
    }

    /// The bastion leg offers TLS only, carries the ticket as the
    /// `mstshash` cookie and no credential; everything else is the direct
    /// leg's (no channel, the fixed desktop).
    #[test]
    fn the_bastion_connector_offers_tls_with_the_ticket_and_no_login() {
        let c = bastion_connector_config("tkt_00ff");
        assert!(c.enable_tls && !c.enable_credssp && !c.enable_standard_rdp_security);
        match &c.request_data {
            Some(NegoRequestData::Cookie(cookie)) => assert_eq!(cookie.0, "tkt_00ff"),
            other => panic!("the ticket goes in the cookie slot Rustion reads, not {other:?}"),
        }
        match &c.credentials {
            Credentials::UsernamePassword { username, password } => assert!(username.is_empty() && password.is_empty()),
            other => panic!("{other:?}"),
        }
        assert_eq!((c.desktop_size.width, c.desktop_size.height), (1280, 800));
        assert!(!c.autologon && !c.remote_application_mode);
        let connector = ClientConnector::new(c, "127.0.0.1:50000".parse().unwrap());
        assert_eq!(connector.static_channels.iter().count(), 0, "no static virtual channel is attached");
    }

    #[test]
    fn a_bastion_asking_for_another_login_refused_the_ticket() {
        let e = ConnectorError::new(
            "negotiation failure",
            ConnectorErrorKind::Negotiation(ironrdp::pdu::nego::FailureCode::HYBRID_REQUIRED_BY_SERVER.into()),
        );
        assert_eq!(bastion_begin_error(e).code, Code::TicketRefused);
        let e = ironrdp::connector::general_err!("io");
        assert_eq!(bastion_begin_error(e).code, Code::ConnectFailed);
    }

    #[test]
    fn negotiation_failure_is_nla_required() {
        let e = ConnectorError::new(
            "negotiation failure",
            ConnectorErrorKind::Negotiation(ironrdp::pdu::nego::FailureCode::SSL_REQUIRED_BY_SERVER.into()),
        );
        assert_eq!(begin_error(e).code, Code::NlaRequired);
        let e = ironrdp::connector::general_err!("something else");
        assert_eq!(begin_error(e).code, Code::ConnectFailed);
    }

    #[test]
    fn credssp_and_access_denied_are_logon_failures() {
        let e = ConnectorError::new("CredSSP", ConnectorErrorKind::AccessDenied);
        assert_eq!(finalize_error(e).code, Code::LogonFailed);
        let e = ironrdp::connector::general_err!("decode");
        assert_eq!(finalize_error(e).code, Code::ProtocolError);
    }
}
