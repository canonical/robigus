//! Request parsing, validation, upstream connection, relaying and logging.

use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Serialize;
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use super::policy::{HostName, ProxyPolicy, is_public};
use super::tls;

/// Largest request head (request line and headers) the proxy reads.
const MAX_REQUEST_HEAD: usize = 16 * 1024;
const MAX_HEADERS: usize = 64;
/// Maximum JSON request body accepted for a scoped `llm-sub-agent` `POST`.
const MAX_LLM_REQUEST_BODY: usize = 256 * 1024;
/// Maximum JSON response body relayed back from an `llm-sub-agent` endpoint.
const MAX_LLM_RESPONSE_BODY: usize = 512 * 1024;
/// Longest client-supplied text copied into a log record.
const MAX_LOGGED_TEXT: usize = 512;

/// Cached sub-agent API key shared across calls using the same [`crate::SubagentSpec`].
pub(crate) type SubagentTokenCell =
    tokio::sync::OnceCell<Option<Arc<crate::credentials::RegistryToken>>>;

/// Host-observed `(prompt_sha256, Option<response_sha256>)` captured by the proxy.
pub(crate) type ObservedLlmDigests = std::sync::Mutex<Option<(String, Option<String>)>>;

/// Scoped upstream endpoint configuration for a single sandboxed
/// `llm-sub-agent` invocation (spec §7.6, §10.2, §17; WP-3.6).
#[derive(Clone)]
pub(crate) struct LlmProxyEndpoint {
    pub(crate) target_url: url::Url,
    pub(crate) host: HostName,
    pub(crate) port: u16,
    pub(crate) origin_path: String,
    pub(crate) credentials: crate::credentials::SubagentCredentialSource,
    pub(crate) token_cache: Arc<SubagentTokenCell>,
    pub(crate) observed_digests: Arc<ObservedLlmDigests>,
    pub(crate) allow_insecure_http_credentials: bool,
    pub(crate) request_timeout: Duration,
}

impl std::fmt::Debug for LlmProxyEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LlmProxyEndpoint")
            .field("target_url", &self.target_url)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("origin_path", &self.origin_path)
            .field("credentials", &self.credentials)
            .field("token_cache", &"<redacted>")
            .field(
                "allow_insecure_http_credentials",
                &self.allow_insecure_http_credentials,
            )
            .field("request_timeout", &self.request_timeout)
            .finish()
    }
}

impl LlmProxyEndpoint {
    pub(crate) fn take_observed_digests(&self) -> Option<(String, Option<String>)> {
        self.observed_digests
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(64);
    for b in digest {
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}
/// Headers never forwarded on plain HTTP requests (RFC 9110 §7.6.1), in
/// addition to `Host`, `Proxy-*`, and any header named by `Connection`.
const HOP_BY_HOP: [&str; 6] = [
    "connection",
    "keep-alive",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// Append-only JSON-lines request log for one execution.
#[derive(Debug)]
pub(crate) struct ProxyLog {
    path: PathBuf,
    file: std::sync::Mutex<std::fs::File>,
}

impl ProxyLog {
    /// Creates the log (`0600` on Unix); fails if `path` already exists.
    pub(crate) fn create(path: &Path) -> std::io::Result<Self> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options.open(path)?;
        Ok(Self {
            path: path.to_owned(),
            file: std::sync::Mutex::new(file),
        })
    }

    fn write(&self, record: &Record) {
        match record.decision {
            Some(Decision::Allowed) | None => tracing::info!(
                target: "robigus::proxy",
                connection = record.connection,
                event = record.event,
                method = record.method.as_deref(),
                host = record.host.as_deref(),
                port = record.port,
                upstream = record.upstream.as_deref(),
                bytes_to_upstream = record.bytes_to_upstream,
                bytes_from_upstream = record.bytes_from_upstream,
                "proxy request"
            ),
            Some(decision) => tracing::warn!(
                target: "robigus::proxy",
                connection = record.connection,
                method = record.method.as_deref(),
                target_uri = record.target.as_deref(),
                host = record.host.as_deref(),
                port = record.port,
                decision = decision.as_str(),
                reason = record.reason.as_deref(),
                "proxy request refused"
            ),
        }
        let result = serde_json::to_string(record)
            .map_err(std::io::Error::other)
            .and_then(|line| match self.file.lock() {
                Ok(mut file) => writeln!(file, "{line}"),
                Err(_) => Err(std::io::Error::other("proxy log lock poisoned")),
            });
        if let Err(error) = result {
            tracing::error!(
                target: "robigus::proxy",
                %error,
                path = %self.path.display(),
                "cannot write proxy log"
            );
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Decision {
    /// Forwarded upstream.
    Allowed,
    /// Refused by policy.
    Denied,
    /// Refused because the request was malformed or unsupported.
    Rejected,
    /// Permitted, but the upstream could not be reached.
    Failed,
}

impl Decision {
    fn as_str(self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::Denied => "denied",
            Self::Rejected => "rejected",
            Self::Failed => "failed",
        }
    }
}

/// One proxy log line. `event` is `request` for the decision and `close`
/// when a forwarded connection ends. `time` is RFC 3339 UTC; it is omitted
/// (and the clock error logged) if the system clock is unusable, because a
/// logging failure must not change a proxy decision.
#[derive(Debug, Default, Serialize)]
struct Record {
    #[serde(skip_serializing_if = "Option::is_none")]
    time: Option<String>,
    connection: u64,
    event: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    method: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    decision: Option<Decision>,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    upstream: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    bytes_to_upstream: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    bytes_from_upstream: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    duration_ms: Option<u64>,
}

/// Bounds client-supplied text and replaces control characters, so log
/// records and responses cannot be forged or flooded.
fn bounded(text: &str) -> String {
    let mut out: String = text
        .chars()
        .take(MAX_LOGGED_TEXT)
        .map(|c| if c.is_control() { '\u{fffd}' } else { c })
        .collect();
    if text.chars().nth(MAX_LOGGED_TEXT).is_some() {
        out.push('…');
    }
    out
}

/// Accepts and serves connections until `shutdown` fires (or its sender is
/// dropped), then stops accepting and waits for the connections in progress,
/// so their `close` records are written. Dropping the future instead aborts
/// every connection at once.
#[cfg(test)]
pub(crate) async fn serve(
    listener: TcpListener,
    policy: Arc<ProxyPolicy>,
    log: Arc<ProxyLog>,
    shutdown: tokio::sync::oneshot::Receiver<()>,
) {
    serve_with_llm(listener, policy, log, None, shutdown).await;
}

pub(crate) async fn serve_with_llm(
    listener: TcpListener,
    policy: Arc<ProxyPolicy>,
    log: Arc<ProxyLog>,
    llm_endpoint: Option<Arc<LlmProxyEndpoint>>,
    mut shutdown: tokio::sync::oneshot::Receiver<()>,
) {
    let max_permits = policy.max_connections.clamp(1, Semaphore::MAX_PERMITS);
    let permits = Arc::new(Semaphore::new(max_permits));
    let mut connections = JoinSet::new();
    let mut next_id = 0_u64;
    loop {
        let permit = tokio::select! {
            permit = permits.clone().acquire_owned() => permit,
            _ = &mut shutdown => break,
        };
        let Ok(permit) = permit else {
            break;
        };
        while connections.try_join_next().is_some() {}
        let accepted = tokio::select! {
            accepted = listener.accept() => accepted,
            _ = &mut shutdown => break,
        };
        match accepted {
            Ok((stream, _)) => {
                next_id += 1;
                let connection = Connection {
                    id: next_id,
                    started: Instant::now(),
                    policy: policy.clone(),
                    log: log.clone(),
                    llm_endpoint: llm_endpoint.clone(),
                };
                connections.spawn(async move {
                    connection.handle(stream).await;
                    drop(permit);
                });
            }
            Err(error) => {
                // For example EMFILE: back off rather than spin.
                tracing::warn!(target: "robigus::proxy", %error, "proxy accept failed");
                drop(permit);
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
    drop(listener);
    while connections.join_next().await.is_some() {}
}

/// A refused request: the response status, the decision, and why.
#[derive(Debug, PartialEq, Eq)]
struct Refusal {
    status: u16,
    decision: Decision,
    reason: String,
}

impl Refusal {
    fn rejected(status: u16, reason: impl Into<String>) -> Self {
        Self {
            status,
            decision: Decision::Rejected,
            reason: reason.into(),
        }
    }

    fn denied(reason: impl Into<String>) -> Self {
        Self {
            status: 403,
            decision: Decision::Denied,
            reason: reason.into(),
        }
    }

    fn failed(status: u16, reason: impl Into<String>) -> Self {
        Self {
            status,
            decision: Decision::Failed,
            reason: reason.into(),
        }
    }
}

/// What the client asked for.
#[derive(Debug, PartialEq, Eq)]
enum Kind {
    /// `CONNECT host:port`.
    Tunnel,
    /// Absolute-form `http://` request, forwarded with this origin-form target.
    Http { origin: String },
    /// Scoped `POST` to a configured [`LlmProxyEndpoint`].
    LlmPost {
        origin: String,
        content_length: usize,
    },
}

/// Whatever could be parsed from a request head, for logging.
#[derive(Debug, Default, PartialEq, Eq)]
struct Summary {
    method: Option<String>,
    target: Option<String>,
    host: Option<String>,
    port: Option<u16>,
}

/// A parsed, syntactically valid request head.
#[derive(Debug)]
struct Request {
    method: String,
    target: String,
    kind: Kind,
    host: HostName,
    port: u16,
    /// Headers forwarded on plain HTTP, in order.
    headers: Vec<(String, Vec<u8>)>,
    /// Bytes received after the request head.
    rest: Vec<u8>,
}

impl Request {
    fn summary(&self) -> Summary {
        Summary {
            method: Some(self.method.clone()),
            target: Some(self.target.clone()),
            host: Some(self.host.to_string()),
            port: Some(self.port),
        }
    }
}

struct Connection {
    id: u64,
    started: Instant,
    policy: Arc<ProxyPolicy>,
    log: Arc<ProxyLog>,
    llm_endpoint: Option<Arc<LlmProxyEndpoint>>,
}

impl Connection {
    fn record(&self, event: &'static str, summary: &Summary) -> Record {
        Record {
            time: crate::clock::now_rfc3339()
                .inspect_err(|error| {
                    tracing::error!(target: "robigus::proxy", %error, "proxy log record has no time");
                })
                .ok(),
            connection: self.id,
            event,
            method: summary.method.as_deref().map(bounded),
            target: summary.target.as_deref().map(bounded),
            host: summary.host.as_deref().map(bounded),
            port: summary.port,
            ..Record::default()
        }
    }

    fn log_refusal(&self, summary: &Summary, refusal: &Refusal) {
        let mut record = self.record("request", summary);
        record.decision = Some(refusal.decision);
        record.status = Some(refusal.status);
        record.reason = Some(bounded(&refusal.reason));
        self.log.write(&record);
    }

    fn log_allowed(&self, request: &Request, upstream: SocketAddr) {
        let mut record = self.record("request", &request.summary());
        record.decision = Some(Decision::Allowed);
        record.upstream = Some(upstream.to_string());
        self.log.write(&record);
    }

    fn log_close(&self, request: &Request, upstream: SocketAddr, to: u64, from: u64) {
        let mut summary = request.summary();
        summary.target = None;
        let mut record = self.record("close", &summary);
        record.upstream = Some(upstream.to_string());
        record.bytes_to_upstream = Some(to);
        record.bytes_from_upstream = Some(from);
        record.duration_ms =
            Some(u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX));
        self.log.write(&record);
    }

    async fn handle(&self, mut client: TcpStream) {
        let allow_llm_post = self.llm_endpoint.is_some();
        let parsed = tokio::time::timeout(
            self.policy.header_timeout,
            read_request(&mut client, allow_llm_post),
        )
        .await
        .unwrap_or_else(|_| {
            Err((
                Summary::default(),
                Refusal::rejected(408, "timed out waiting for the request head"),
            ))
        });
        let checked = parsed.and_then(|request| match authorize(&request, &self.policy) {
            Ok(()) => Ok(request),
            Err(refusal) => Err((request.summary(), refusal)),
        });
        let request = match checked {
            Ok(request) => request,
            Err((summary, refusal)) => {
                self.log_refusal(&summary, &refusal);
                respond(&mut client, refusal.status).await;
                return;
            }
        };
        if let Kind::LlmPost {
            origin,
            content_length,
        } = &request.kind
        {
            self.handle_llm_post(client, &request, origin, *content_length)
                .await;
            return;
        }
        let (mut upstream, address) = match connect(&self.policy, &request.host, request.port).await
        {
            Ok(connected) => connected,
            Err(refusal) => {
                self.log_refusal(&request.summary(), &refusal);
                respond(&mut client, refusal.status).await;
                return;
            }
        };
        match &request.kind {
            Kind::Tunnel => self.tunnel(client, upstream, address, &request).await,
            Kind::Http { origin } => {
                self.log_allowed(&request, address);
                let mut counted_upstream = CountingStream::new(&mut upstream);
                let head = origin_request(&request, origin);
                if counted_upstream.write_all(&head).await.is_err() {
                    respond(&mut client, 502).await;
                    self.log_close(
                        &request,
                        address,
                        counted_upstream.written,
                        counted_upstream.read,
                    );
                    return;
                }
                if tokio::io::copy(&mut counted_upstream, &mut client)
                    .await
                    .is_err()
                    && counted_upstream.read == 0
                {
                    respond(&mut client, 502).await;
                } else {
                    let _ = client.shutdown().await;
                }
                self.log_close(
                    &request,
                    address,
                    counted_upstream.written,
                    counted_upstream.read,
                );
            }
            Kind::LlmPost { .. } => unreachable!("handled above"),
        }
    }

    async fn handle_llm_post(
        &self,
        mut client: TcpStream,
        request: &Request,
        origin: &str,
        content_length: usize,
    ) {
        let Some(llm) = self.llm_endpoint.as_deref() else {
            let refusal = Refusal::rejected(405, "method POST is not supported");
            self.log_refusal(&request.summary(), &refusal);
            respond(&mut client, refusal.status).await;
            return;
        };
        if request.host != llm.host || request.port != llm.port || origin != llm.origin_path {
            let refusal =
                Refusal::denied("POST target does not match the configured LLM sub-agent endpoint");
            self.log_refusal(&request.summary(), &refusal);
            respond(&mut client, refusal.status).await;
            return;
        }
        if request.rest.len() > content_length {
            let refusal = Refusal::rejected(400, "request body exceeds declared Content-Length");
            self.log_refusal(&request.summary(), &refusal);
            respond(&mut client, refusal.status).await;
            return;
        }
        let mut body = Vec::with_capacity(content_length);
        body.extend_from_slice(&request.rest);
        let remaining = content_length - body.len();
        if remaining > 0 {
            let mut rest_buf = vec![0u8; remaining];
            let read_res =
                tokio::time::timeout(self.policy.header_timeout, client.read_exact(&mut rest_buf))
                    .await;
            match read_res {
                Ok(Ok(_)) => body.extend_from_slice(&rest_buf),
                Ok(Err(err)) => {
                    let refusal =
                        Refusal::rejected(400, format!("incomplete POST request body: {err}"));
                    self.log_refusal(&request.summary(), &refusal);
                    respond(&mut client, refusal.status).await;
                    return;
                }
                Err(_) => {
                    let refusal = Refusal::rejected(408, "timed out reading POST request body");
                    self.log_refusal(&request.summary(), &refusal);
                    respond(&mut client, refusal.status).await;
                    return;
                }
            }
        }

        // Record the host-observed request SHA-256 before contacting the upstream
        // so `tool_invocation` reflects the exact wire payload rather than
        // trusting self-reported digests from inside the sandbox.
        let prompt_sha256 = sha256_hex(&body);
        *llm.observed_digests
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some((prompt_sha256.clone(), None));

        let addresses = match resolve_validated_addresses(&self.policy, &llm.host, llm.port).await {
            Ok(addrs) => addrs,
            Err(refusal) => {
                self.log_refusal(&request.summary(), &refusal);
                respond(&mut client, refusal.status).await;
                return;
            }
        };
        let Some(&primary_addr) = addresses.first() else {
            let refusal = Refusal::failed(502, format!("no addresses resolved for {}", llm.host));
            self.log_refusal(&request.summary(), &refusal);
            respond(&mut client, refusal.status).await;
            return;
        };

        let token = match llm
            .token_cache
            .get_or_try_init(|| crate::credentials::obtain_subagent_token(&llm.credentials))
            .await
        {
            Ok(tok) => tok.clone(),
            Err(reason) => {
                let refusal = Refusal::failed(502, format!("LLM credential error: {reason}"));
                self.log_refusal(&request.summary(), &refusal);
                respond(&mut client, refusal.status).await;
                return;
            }
        };
        if token.is_some()
            && llm.target_url.scheme() != "https"
            && !llm.allow_insecure_http_credentials
        {
            let refusal = Refusal::denied("refusing to send LLM credentials over plain HTTP");
            self.log_refusal(&request.summary(), &refusal);
            respond(&mut client, refusal.status).await;
            return;
        }

        let redact_err = |msg: String| -> String {
            match &token {
                Some(tok) => tok.redact(&msg),
                None => msg,
            }
        };

        let mut builder = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(self.policy.connect_timeout)
            .timeout(llm.request_timeout)
            .resolve_to_addrs(llm.host.as_str(), &addresses);
        if llm.target_url.scheme() == "https" {
            builder = builder.https_only(true);
        }
        let http_client = match builder.build() {
            Ok(c) => c,
            Err(err) => {
                let refusal = Refusal::failed(
                    502,
                    redact_err(format!("cannot construct upstream HTTP client: {err}")),
                );
                self.log_refusal(&request.summary(), &refusal);
                respond(&mut client, refusal.status).await;
                return;
            }
        };

        let body_len = u64::try_from(body.len()).unwrap_or(u64::MAX);
        let mut req_builder = http_client
            .post(llm.target_url.clone())
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .header(reqwest::header::ACCEPT, "application/json")
            .body(body);
        if let Some(ref tok) = token {
            match tok.bearer_header_value() {
                Ok(hdr) => {
                    req_builder = req_builder.header(reqwest::header::AUTHORIZATION, hdr);
                }
                Err(reason) => {
                    let refusal = Refusal::failed(502, format!("LLM credential error: {reason}"));
                    self.log_refusal(&request.summary(), &refusal);
                    respond(&mut client, refusal.status).await;
                    return;
                }
            }
        }

        self.log_allowed(request, primary_addr);
        let mut upstream_resp = match req_builder.send().await {
            Ok(resp) => resp,
            Err(err) => {
                let status = if err.is_timeout() { 504 } else { 502 };
                let refusal = Refusal::failed(
                    status,
                    redact_err(format!("LLM upstream request failed: {err}")),
                );
                self.log_refusal(&request.summary(), &refusal);
                respond(&mut client, status).await;
                self.log_close(request, primary_addr, body_len, 0);
                return;
            }
        };

        let status_code = upstream_resp.status().as_u16();
        let mut resp_bytes = Vec::new();
        loop {
            match upstream_resp.chunk().await {
                Ok(Some(chunk)) => {
                    if resp_bytes.len().saturating_add(chunk.len()) > MAX_LLM_RESPONSE_BODY {
                        respond(&mut client, 502).await;
                        self.log_close(
                            request,
                            primary_addr,
                            body_len,
                            u64::try_from(resp_bytes.len()).unwrap_or(u64::MAX),
                        );
                        return;
                    }
                    resp_bytes.extend_from_slice(&chunk);
                }
                Ok(None) => break,
                Err(_) => {
                    respond(&mut client, 502).await;
                    self.log_close(
                        request,
                        primary_addr,
                        body_len,
                        u64::try_from(resp_bytes.len()).unwrap_or(u64::MAX),
                    );
                    return;
                }
            }
        }

        // Scrub any echoed API key from the response body before relaying it into the sandbox,
        // and record the host-observed SHA-256 of the scrubbed response bytes.
        let safe_body = if let Some(ref tok) = token {
            let text = String::from_utf8_lossy(&resp_bytes);
            tok.redact(&text).into_bytes()
        } else {
            resp_bytes
        };
        let resp_sha256 = sha256_hex(&safe_body);
        *llm.observed_digests
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some((prompt_sha256, Some(resp_sha256)));
        let resp_len = u64::try_from(safe_body.len()).unwrap_or(u64::MAX);
        let reason_phrase = http_reason_phrase(status_code);
        let resp_head = format!(
            "HTTP/1.1 {status_code} {reason_phrase}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            safe_body.len()
        );
        let _ = client.write_all(resp_head.as_bytes()).await;
        let _ = client.write_all(&safe_body).await;
        let _ = client.shutdown().await;
        self.log_close(request, primary_addr, body_len, resp_len);
    }

    async fn tunnel(
        &self,
        mut client: TcpStream,
        mut upstream: TcpStream,
        address: SocketAddr,
        request: &Request,
    ) {
        if client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .is_err()
        {
            return;
        }
        let hello = tokio::time::timeout(
            self.policy.header_timeout,
            read_client_hello(&mut client, request.rest.clone()),
        )
        .await
        .unwrap_or_else(|_| {
            Err(Refusal::rejected(
                408,
                "timed out waiting for the TLS ClientHello",
            ))
        })
        .and_then(|(hello, server_name)| {
            check_server_name(server_name.as_deref(), &request.host).map(|()| hello)
        });
        let hello = match hello {
            Ok(hello) => hello,
            Err(refusal) => {
                // The 200 was already sent; refusing means closing the
                // tunnel. No client byte has reached the upstream.
                self.log_refusal(&request.summary(), &refusal);
                return;
            }
        };
        self.log_allowed(request, address);
        let mut counted_upstream = CountingStream::new(&mut upstream);
        if counted_upstream.write_all(&hello).await.is_err() {
            self.log_close(
                request,
                address,
                counted_upstream.written,
                counted_upstream.read,
            );
            return;
        }
        let _ = tokio::io::copy_bidirectional(&mut client, &mut counted_upstream).await;
        self.log_close(
            request,
            address,
            counted_upstream.written,
            counted_upstream.read,
        );
    }
}

/// Wraps an upstream [`TcpStream`] to accumulate exact byte counts across
/// reads and writes even when a subsequent operation ends with `ECONNRESET`.
struct CountingStream<'a> {
    stream: &'a mut TcpStream,
    read: u64,
    written: u64,
}

impl<'a> CountingStream<'a> {
    fn new(stream: &'a mut TcpStream) -> Self {
        Self {
            stream,
            read: 0,
            written: 0,
        }
    }
}

impl tokio::io::AsyncRead for CountingStream<'_> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let poll = std::pin::Pin::new(&mut *self.stream).poll_read(cx, buf);
        if matches!(poll, std::task::Poll::Ready(Ok(()))) {
            let delta = buf.filled().len().saturating_sub(before);
            self.read = self.read.saturating_add(delta as u64);
        }
        poll
    }
}

impl tokio::io::AsyncWrite for CountingStream<'_> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let poll = std::pin::Pin::new(&mut *self.stream).poll_write(cx, buf);
        if let std::task::Poll::Ready(Ok(count)) = poll {
            self.written = self.written.saturating_add(count as u64);
        }
        poll
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut *self.stream).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut *self.stream).poll_shutdown(cx)
    }
}

fn http_reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        411 => "Length Required",
        413 => "Content Too Large",
        415 => "Unsupported Media Type",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        505 => "HTTP Version Not Supported",
        _ => "Error",
    }
}

async fn respond(client: &mut TcpStream, status: u16) {
    let reason = http_reason_phrase(status);
    let body = format!("robigus proxy: {status} {reason}\n");
    let response = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = client.write_all(response.as_bytes()).await;
    let _ = client.shutdown().await;
}

/// Reads and parses one request head.
async fn read_request(
    client: &mut TcpStream,
    allow_llm_post: bool,
) -> Result<Request, (Summary, Refusal)> {
    let mut buffer = Vec::with_capacity(4096);
    loop {
        match parse_request_with_mode(&buffer, allow_llm_post) {
            Ok(Some(request)) => return Ok(request),
            Ok(None) if buffer.len() >= MAX_REQUEST_HEAD => {
                return Err((
                    Summary::default(),
                    Refusal::rejected(431, "request head exceeds 16 KiB"),
                ));
            }
            Ok(None) => {}
            Err(error) => return Err(error),
        }
        let mut chunk = [0_u8; 4096];
        let limit = (MAX_REQUEST_HEAD + 1 - buffer.len()).min(chunk.len());
        match client.read(&mut chunk[..limit]).await {
            Ok(0) => {
                return Err((
                    Summary::default(),
                    Refusal::rejected(400, "connection closed before a complete request head"),
                ));
            }
            Ok(count) => buffer.extend_from_slice(&chunk[..count]),
            Err(error) => {
                return Err((
                    Summary::default(),
                    Refusal::rejected(400, format!("cannot read request: {error}")),
                ));
            }
        }
    }
}

/// Parses a complete request head, `Ok(None)` if more bytes are needed.
#[cfg(test)]
fn parse_request(buffer: &[u8]) -> Result<Option<Request>, (Summary, Refusal)> {
    parse_request_with_mode(buffer, false)
}

fn parse_request_with_mode(
    buffer: &[u8],
    allow_llm_post: bool,
) -> Result<Option<Request>, (Summary, Refusal)> {
    let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut parsed = httparse::Request::new(&mut headers);
    let length = match parsed.parse(buffer) {
        Ok(httparse::Status::Complete(length)) => length,
        Ok(httparse::Status::Partial) => return Ok(None),
        Err(httparse::Error::TooManyHeaders) => {
            return Err((
                Summary::default(),
                Refusal::rejected(431, "too many request headers"),
            ));
        }
        Err(error) => {
            return Err((
                Summary::default(),
                Refusal::rejected(400, format!("malformed request: {error}")),
            ));
        }
    };
    let method = parsed.method.unwrap_or_default().to_owned();
    let target = parsed.path.unwrap_or_default().to_owned();
    let mut summary = Summary {
        method: Some(method.clone()),
        target: Some(target.clone()),
        ..Summary::default()
    };
    let fail = |summary: Summary, status, reason: String| {
        Err((summary, Refusal::rejected(status, reason)))
    };
    if parsed.version != Some(1) && parsed.version != Some(0) {
        return fail(summary, 505, "only HTTP/1.x is supported".into());
    }

    let is_llm_post = method == "POST" && allow_llm_post;
    let (mut kind, authority) = if method == "CONNECT" {
        (Kind::Tunnel, target.clone())
    } else if method == "GET" || method == "HEAD" || is_llm_post {
        let Some(rest) = strip_prefix_ignore_case(&target, "http://") else {
            let reason = if strip_prefix_ignore_case(&target, "https://").is_some() {
                "https:// requests must use CONNECT"
            } else {
                "request target must be an absolute http:// URL"
            };
            return fail(summary, 400, reason.into());
        };
        let (authority, path) = match rest.find(['/', '?', '#']) {
            Some(index) => rest.split_at(index),
            None => (rest, "/"),
        };
        if path.starts_with('#') || path.contains('#') {
            return fail(
                summary,
                400,
                "request target must not contain a fragment".into(),
            );
        }
        let origin = if path.starts_with('?') {
            format!("/{path}")
        } else {
            path.to_owned()
        };
        if authority.contains('@') {
            return fail(
                summary,
                400,
                "request target must not contain user information".into(),
            );
        }
        let initial_kind = if is_llm_post {
            Kind::LlmPost {
                origin,
                content_length: 0,
            }
        } else {
            Kind::Http { origin }
        };
        (initial_kind, authority.to_owned())
    } else {
        return fail(
            summary,
            405,
            format!("method {} is not supported", bounded(&method)),
        );
    };

    let default_port = match kind {
        Kind::Tunnel => None,
        Kind::Http { .. } | Kind::LlmPost { .. } => Some(80),
    };
    let (host_text, port) = match split_authority(&authority, default_port) {
        Ok(parts) => parts,
        Err(reason) => return fail(summary, 400, reason.into()),
    };
    summary.host = Some(host_text.to_owned());
    summary.port = Some(port);
    let host = match host_text.parse::<HostName>() {
        Ok(host) => host,
        Err(error) => {
            summary.port = Some(port);
            return Err((summary, Refusal::denied(error.to_string())));
        }
    };
    summary.host = Some(host.to_string());

    let mut host_headers = 0;
    let mut content_length_headers = 0;
    let mut parsed_content_length: Option<usize> = None;
    let mut has_json_content_type = false;
    let mut forwarded = Vec::new();
    let mut connection_tokens = Vec::new();
    for header in parsed.headers.iter() {
        let name = header.name.to_ascii_lowercase();
        match name.as_str() {
            "host" => {
                host_headers += 1;
                let value = std::str::from_utf8(header.value).unwrap_or("").trim();
                let host_default_port = match kind {
                    Kind::Tunnel => Some(port),
                    Kind::Http { .. } | Kind::LlmPost { .. } => Some(80),
                };
                let matches = split_authority(value, host_default_port).ok().is_some_and(
                    |(header_host, header_port)| {
                        header_port == port
                            && header_host
                                .parse::<HostName>()
                                .is_ok_and(|header_host| header_host == host)
                    },
                );
                if !matches {
                    return fail(
                        summary,
                        400,
                        format!(
                            "Host header {:?} does not match the request target",
                            bounded(value)
                        ),
                    );
                }
            }
            "content-length" => {
                content_length_headers += 1;
                if content_length_headers > 1 {
                    return fail(summary, 400, "multiple Content-Length headers".into());
                }
                if is_llm_post {
                    let raw = std::str::from_utf8(header.value)
                        .unwrap_or("")
                        .trim()
                        .parse::<usize>()
                        .map_err(|_| ())
                        .ok();
                    match raw {
                        Some(0) => {
                            return fail(
                                summary,
                                400,
                                "POST request body must not be empty".into(),
                            );
                        }
                        Some(n) if n <= MAX_LLM_REQUEST_BODY => parsed_content_length = Some(n),
                        Some(_) => {
                            return fail(summary, 413, "POST request body exceeds 256 KiB".into());
                        }
                        None => {
                            return fail(summary, 400, "invalid Content-Length header".into());
                        }
                    }
                } else if std::str::from_utf8(header.value).map(str::trim) != Ok("0") {
                    return fail(summary, 413, "request bodies are not supported".into());
                }
            }
            "content-type" if is_llm_post => {
                let ctype = std::str::from_utf8(header.value).unwrap_or("").trim();
                let media = ctype.split(';').next().unwrap_or("").trim();
                if media.eq_ignore_ascii_case("application/json") {
                    has_json_content_type = true;
                }
            }
            "transfer-encoding" => {
                return fail(summary, 411, "request bodies are not supported".into());
            }
            "connection" => connection_tokens.extend(
                String::from_utf8_lossy(header.value)
                    .split(',')
                    .map(|token| token.trim().to_ascii_lowercase()),
            ),
            _ => {}
        }
        if !name.starts_with("proxy-")
            && name != "host"
            && name != "content-length"
            && !HOP_BY_HOP.contains(&name.as_str())
        {
            forwarded.push((header.name.to_owned(), header.value.to_vec()));
        }
    }
    if host_headers > 1 {
        return fail(summary, 400, "more than one Host header".into());
    }
    if host_headers == 0 && matches!(kind, Kind::Http { .. } | Kind::LlmPost { .. }) {
        return fail(summary, 400, "Host header is required".into());
    }
    if let Kind::LlmPost {
        ref mut content_length,
        ..
    } = kind
    {
        let Some(cl) = parsed_content_length else {
            return fail(
                summary,
                411,
                "Content-Length header is required for POST".into(),
            );
        };
        if !has_json_content_type {
            return fail(
                summary,
                415,
                "Content-Type: application/json is required for POST".into(),
            );
        }
        *content_length = cl;
    }
    forwarded.retain(|(name, _)| !connection_tokens.contains(&name.to_ascii_lowercase()));

    Ok(Some(Request {
        method,
        target,
        kind,
        host,
        port,
        headers: forwarded,
        rest: buffer[length..].to_vec(),
    }))
}

fn strip_prefix_ignore_case<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let head = text.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| &text[prefix.len()..])
}

/// Splits `host[:port]`. IPv6 literals in brackets are recognized only to be
/// refused later by [`HostName`]. Without `default_port`, a port is required.
fn split_authority(
    authority: &str,
    default_port: Option<u16>,
) -> Result<(&str, u16), &'static str> {
    if authority.is_empty() {
        return Err("request target has no host");
    }
    let (host, port) = if let Some(after) = authority.strip_prefix('[') {
        let end = after.find(']').ok_or("unterminated IPv6 literal")?;
        let port = after[end + 1..].strip_prefix(':');
        if port.is_none() && end + 1 != after.len() {
            return Err("invalid authority after IPv6 literal");
        }
        (&authority[..end + 2], port)
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        }
    };
    let port = match port {
        Some(text) => {
            if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
                return Err("invalid port");
            }
            match text.parse::<u16>() {
                Ok(port) if port != 0 => port,
                _ => return Err("invalid port"),
            }
        }
        None => default_port.ok_or("CONNECT target must be host:port")?,
    };
    if host.is_empty() {
        return Err("request target has no host");
    }
    Ok((host, port))
}

/// Applies the allowlist and port policy.
fn authorize(request: &Request, policy: &ProxyPolicy) -> Result<(), Refusal> {
    policy
        .allowlist
        .decide(&request.host)
        .map_err(Refusal::denied)?;
    if !policy.ports.contains(&request.port) {
        return Err(Refusal::denied(format!(
            "port {} is not allowed",
            request.port
        )));
    }
    Ok(())
}

/// Resolves `host:port` (pinned addresses first), rejecting names that resolve
/// to any non-public address.
async fn resolve_validated_addresses(
    policy: &ProxyPolicy,
    host: &HostName,
    port: u16,
) -> Result<Vec<SocketAddr>, Refusal> {
    let attempt = async {
        match policy.resolve.get(host) {
            Some(pinned) => Ok(pinned.iter().map(|ip| SocketAddr::new(*ip, port)).collect()),
            None => {
                let resolved: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), port))
                    .await
                    .map_err(|error| {
                        Refusal::failed(502, format!("cannot resolve {host}: {error}"))
                    })?
                    .collect();
                if let Some(address) = resolved.iter().find(|address| !is_public(address.ip())) {
                    return Err(Refusal::denied(format!(
                        "{host} resolves to non-public address {}",
                        address.ip()
                    )));
                }
                Ok(resolved)
            }
        }
    };
    tokio::time::timeout(policy.connect_timeout, attempt)
        .await
        .unwrap_or_else(|_| {
            Err(Refusal::failed(
                504,
                format!("timed out resolving {host}:{port}"),
            ))
        })
}

/// Resolves the host (pinned addresses first) and connects to the first
/// reachable address. Refuses names that resolve to any non-public address.
async fn connect(
    policy: &ProxyPolicy,
    host: &HostName,
    port: u16,
) -> Result<(TcpStream, SocketAddr), Refusal> {
    let attempt = async {
        let addresses = resolve_validated_addresses(policy, host, port).await?;
        let mut last_error = None;
        for address in &addresses {
            match TcpStream::connect(address).await {
                Ok(stream) => return Ok((stream, *address)),
                Err(error) => last_error = Some(format!("{address}: {error}")),
            }
        }
        Err(Refusal::failed(
            502,
            format!(
                "cannot connect to {host}:{port}: {}",
                last_error.unwrap_or_else(|| "no addresses".into())
            ),
        ))
    };
    tokio::time::timeout(policy.connect_timeout, attempt)
        .await
        .unwrap_or_else(|_| {
            Err(Refusal::failed(
                504,
                format!("timed out connecting to {host}:{port}"),
            ))
        })
}

/// Reads until a complete ClientHello is buffered. Returns the buffered bytes
/// and the SNI host name, if present.
async fn read_client_hello(
    client: &mut TcpStream,
    mut buffer: Vec<u8>,
) -> Result<(Vec<u8>, Option<String>), Refusal> {
    let mut inspector = tls::Inspector::default();
    loop {
        match inspector.inspect(&buffer) {
            Ok(tls::Inspection::ClientHello { server_name }) => return Ok((buffer, server_name)),
            Ok(tls::Inspection::Incomplete) => {}
            Err(tls::Malformed(reason)) => return Err(Refusal::rejected(400, reason)),
        }
        // Records add 5 bytes per 16 KiB fragment; stop well past the bound.
        if buffer.len() > tls::MAX_CLIENT_HELLO + 1024 {
            return Err(Refusal::rejected(400, "ClientHello is too large"));
        }
        let mut chunk = [0_u8; 4096];
        match client.read(&mut chunk).await {
            Ok(0) => {
                return Err(Refusal::rejected(
                    400,
                    "tunnel closed before a complete TLS ClientHello",
                ));
            }
            Ok(count) => buffer.extend_from_slice(&chunk[..count]),
            Err(error) => {
                return Err(Refusal::rejected(
                    400,
                    format!("cannot read tunnel: {error}"),
                ));
            }
        }
    }
}

fn check_server_name(server_name: Option<&str>, host: &HostName) -> Result<(), Refusal> {
    let Some(name) = server_name else {
        return Err(Refusal::denied("TLS ClientHello has no server name (SNI)"));
    };
    if name.ends_with('.') {
        return Err(Refusal::denied(
            "invalid TLS server name: trailing dot is not permitted in SNI",
        ));
    }
    match name.parse::<HostName>() {
        Ok(sni) if &sni == host => Ok(()),
        Ok(sni) => Err(Refusal::denied(format!(
            "TLS server name {sni} does not match CONNECT host {host}"
        ))),
        Err(error) => Err(Refusal::denied(format!("invalid TLS server name: {error}"))),
    }
}

/// Builds the origin-form request forwarded upstream for plain HTTP.
fn origin_request(request: &Request, origin: &str) -> Vec<u8> {
    let mut head = format!(
        "{} {origin} HTTP/1.1\r\nHost: {}",
        request.method, request.host
    );
    if request.port != 80 {
        head.push_str(&format!(":{}", request.port));
    }
    head.push_str("\r\n");
    let mut bytes = head.into_bytes();
    for (name, value) in &request.headers {
        bytes.extend_from_slice(name.as_bytes());
        bytes.extend_from_slice(b": ");
        bytes.extend_from_slice(value);
        bytes.extend_from_slice(b"\r\n");
    }
    bytes.extend_from_slice(b"Connection: close\r\n\r\n");
    bytes
}

/// Address-family check used by the bootstrap hand-off: the received socket
/// must be a listening IPv4 TCP socket bound to the sandbox proxy address.
pub(crate) fn check_listener(address: SocketAddr, expected: SocketAddr) -> Result<(), String> {
    if address != expected {
        return Err(format!(
            "sandbox proxy listener is bound to {address}, expected {expected}"
        ));
    }
    if !matches!(address.ip(), IpAddr::V4(ip) if ip.is_loopback()) {
        return Err("sandbox proxy listener must be bound to IPv4 loopback".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Request {
        parse_request(text.as_bytes())
            .unwrap_or_else(|(_, refusal)| panic!("refused: {refusal:?}"))
            .expect("complete request")
    }

    fn refused(text: &str) -> (Summary, Refusal) {
        match parse_request(text.as_bytes()) {
            Err(refusal) => refusal,
            Ok(other) => panic!("accepted {text:?}: {other:?}"),
        }
    }

    #[test]
    fn parses_connect_and_absolute_http_requests() {
        let connect = parse(
            "CONNECT Index.Crates.IO.:443 HTTP/1.1\r\nHost: index.crates.io:443\r\n\r\nEXTRA",
        );
        assert_eq!(connect.kind, Kind::Tunnel);
        assert_eq!(connect.host.as_str(), "index.crates.io");
        assert_eq!(connect.port, 443);
        assert_eq!(connect.rest, b"EXTRA");

        let get = parse(
            "GET HTTP://Archive.Ubuntu.com/ubuntu/dists?x=1 HTTP/1.1\r\nhost: archive.ubuntu.com\r\nAccept: */*\r\nProxy-Authorization: secret\r\nConnection: keep-alive, X-Drop\r\nX-Drop: 1\r\nKeep-Alive: 5\r\n\r\n",
        );
        assert_eq!(
            get.kind,
            Kind::Http {
                origin: "/ubuntu/dists?x=1".into()
            }
        );
        assert_eq!(get.port, 80);
        let forwarded = String::from_utf8(origin_request(&get, "/ubuntu/dists?x=1")).unwrap();
        assert_eq!(
            forwarded,
            "GET /ubuntu/dists?x=1 HTTP/1.1\r\nHost: archive.ubuntu.com\r\nAccept: */*\r\nConnection: close\r\n\r\n"
        );

        let query =
            parse("HEAD http://example.org:8080?q HTTP/1.0\r\nHost: example.org:8080\r\n\r\n");
        assert_eq!(
            query.kind,
            Kind::Http {
                origin: "/?q".into()
            }
        );
        assert!(
            String::from_utf8(origin_request(&query, "/?q"))
                .unwrap()
                .starts_with("HEAD /?q HTTP/1.1\r\nHost: example.org:8080\r\n")
        );
        assert!(
            parse_request(b"CONNECT a.example:443 HTTP/1.1\r\n")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn rejects_malformed_and_unsupported_requests() {
        for (text, status) in [
            ("GET /index HTTP/1.1\r\nHost: a.example\r\n\r\n", 400),
            (
                "GET https://a.example/ HTTP/1.1\r\nHost: a.example\r\n\r\n",
                400,
            ),
            (
                "GET ftp://a.example/ HTTP/1.1\r\nHost: a.example\r\n\r\n",
                400,
            ),
            (
                "POST http://a.example/ HTTP/1.1\r\nHost: a.example\r\n\r\n",
                405,
            ),
            (
                "DELETE http://a.example/ HTTP/1.1\r\nHost: a.example\r\n\r\n",
                405,
            ),
            ("CONNECT a.example HTTP/1.1\r\n\r\n", 400),
            ("CONNECT a.example:0 HTTP/1.1\r\n\r\n", 400),
            ("CONNECT a.example:99999 HTTP/1.1\r\n\r\n", 400),
            ("CONNECT a.example:+443 HTTP/1.1\r\n\r\n", 400),
            ("CONNECT :443 HTTP/1.1\r\n\r\n", 400),
            ("CONNECT [::1 HTTP/1.1\r\n\r\n", 400),
            (
                "GET http://user@a.example/ HTTP/1.1\r\nHost: a.example\r\n\r\n",
                400,
            ),
            (
                "GET http://a.example/#frag HTTP/1.1\r\nHost: a.example\r\n\r\n",
                400,
            ),
            ("GET http://a.example/ HTTP/1.1\r\n\r\n", 400),
            (
                "GET http://a.example/ HTTP/1.1\r\nHost: b.example\r\n\r\n",
                400,
            ),
            (
                "GET http://a.example/ HTTP/1.1\r\nHost: a.example:81\r\n\r\n",
                400,
            ),
            (
                "GET http://a.example:8080/ HTTP/1.1\r\nHost: a.example\r\n\r\n",
                400,
            ),
            (
                "GET http://a.example/ HTTP/1.1\r\nHost: a.example\r\nHost: a.example\r\n\r\n",
                400,
            ),
            (
                "CONNECT a.example:443 HTTP/1.1\r\nHost: b.example:443\r\n\r\n",
                400,
            ),
            (
                "GET http://a.example/ HTTP/1.1\r\nHost: a.example\r\nContent-Length: 5\r\n\r\nhello",
                413,
            ),
            (
                "GET http://a.example/ HTTP/1.1\r\nHost: a.example\r\nTransfer-Encoding: chunked\r\n\r\n",
                411,
            ),
            (
                "GET http://a.example/ HTTP/2.0\r\nHost: a.example\r\n\r\n",
                400,
            ),
            ("GET http://a.example/ HTTP/1.1\r\nBad Header\r\n\r\n", 400),
            ("\x16\x03\x01\x00\x05hello", 400),
        ] {
            let (_, refusal) = refused(text);
            assert_eq!(refusal.status, status, "{text:?}: {refusal:?}");
            assert_eq!(refusal.decision, Decision::Rejected, "{text:?}");
        }
        let headers: String = (0..=MAX_HEADERS).map(|i| format!("X-{i}: 1\r\n")).collect();
        let (_, refusal) = refused(&format!("CONNECT a.example:443 HTTP/1.1\r\n{headers}\r\n"));
        assert_eq!(refusal.status, 431);
    }

    #[test]
    fn ip_literals_and_numeric_names_are_denied() {
        for target in [
            "127.0.0.1:443",
            "[::1]:443",
            "169.254.169.254:80",
            "2130706433:443",
            "0x7f000001:443",
            "localhost.123:443",
        ] {
            let (summary, refusal) = refused(&format!("CONNECT {target} HTTP/1.1\r\n\r\n"));
            assert_eq!(refusal.decision, Decision::Denied, "{target}");
            assert_eq!(refusal.status, 403, "{target}");
            assert!(summary.host.is_some(), "{target}");
        }
        let (_, refusal) = refused("GET http://10.0.0.1/ HTTP/1.1\r\nHost: 10.0.0.1\r\n\r\n");
        assert_eq!(refusal.decision, Decision::Denied);
    }

    #[test]
    fn authorization_applies_allowlist_and_ports() {
        let policy = ProxyPolicy::default();
        let request = |text: &str| parse(text);
        assert!(
            authorize(
                &request("CONNECT static.crates.io:443 HTTP/1.1\r\n\r\n"),
                &policy
            )
            .is_ok()
        );
        assert!(
            authorize(
                &request(
                    "GET http://archive.ubuntu.com/ HTTP/1.1\r\nHost: archive.ubuntu.com\r\n\r\n"
                ),
                &policy
            )
            .is_ok()
        );
        for text in [
            "CONNECT example.org:443 HTTP/1.1\r\n\r\n",
            "CONNECT evilcrates.io:443 HTTP/1.1\r\n\r\n",
            "CONNECT crates.io.evil.example:443 HTTP/1.1\r\n\r\n",
            "CONNECT crates.io:22 HTTP/1.1\r\n\r\n",
            "CONNECT crates.io:8443 HTTP/1.1\r\n\r\n",
        ] {
            let refusal = authorize(&request(text), &policy).unwrap_err();
            assert_eq!(refusal.decision, Decision::Denied, "{text}");
        }
    }

    #[test]
    fn server_name_must_match_connect_host() {
        let host: HostName = "index.crates.io.".parse().unwrap();
        assert!(check_server_name(Some("index.crates.io"), &host).is_ok());
        assert!(check_server_name(Some("INDEX.crates.io"), &host).is_ok());
        for sni in [
            None,
            Some("INDEX.crates.io."),
            Some("index.crates.io."),
            Some("static.crates.io"),
            Some("example.org"),
            Some("127.0.0.1"),
            Some("bad_name"),
        ] {
            let refusal = check_server_name(sni, &host).unwrap_err();
            assert_eq!(refusal.decision, Decision::Denied, "{sni:?}");
        }
    }

    #[test]
    fn logged_text_is_bounded_and_control_free() {
        assert_eq!(bounded("a\r\nb\u{1b}"), "a\u{fffd}\u{fffd}b\u{fffd}");
        let long = "x".repeat(MAX_LOGGED_TEXT + 10);
        let out = bounded(&long);
        assert_eq!(out.chars().count(), MAX_LOGGED_TEXT + 1);
        assert!(out.ends_with('…'));
        assert_eq!(
            bounded(&"y".repeat(MAX_LOGGED_TEXT)).chars().count(),
            MAX_LOGGED_TEXT
        );
    }

    /// A proxy on an ephemeral host port with `policy`, logging to a temp file.
    struct Harness {
        _dir: tempfile::TempDir,
        address: SocketAddr,
        log_path: PathBuf,
        task: tokio::task::JoinHandle<()>,
        _shutdown: tokio::sync::oneshot::Sender<()>,
    }

    impl Harness {
        async fn start(policy: ProxyPolicy) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let log_path = dir.path().join("proxy.jsonl");
            let log = Arc::new(ProxyLog::create(&log_path).unwrap());
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let (shutdown, receiver) = tokio::sync::oneshot::channel();
            let task = tokio::spawn(serve(listener, Arc::new(policy), log, receiver));
            Self {
                _dir: dir,
                address,
                log_path,
                task,
                _shutdown: shutdown,
            }
        }

        /// Sends `request` and returns everything the proxy sends back.
        async fn exchange(&self, request: &[u8]) -> Vec<u8> {
            let mut stream = TcpStream::connect(self.address).await.unwrap();
            stream.write_all(request).await.unwrap();
            let mut response = Vec::new();
            tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut response))
                .await
                .expect("proxy response timed out")
                .unwrap();
            response
        }

        fn records(&self) -> Vec<serde_json::Value> {
            std::fs::read_to_string(&self.log_path)
                .unwrap()
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect()
        }

        /// Waits until `count` records are logged (close records follow the
        /// response).
        async fn wait_for_records(&self, count: usize) -> Vec<serde_json::Value> {
            for _ in 0..200 {
                let records = self.records();
                if records.len() >= count {
                    return records;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            panic!("expected {count} proxy records, got {:?}", self.records());
        }
    }

    impl Drop for Harness {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    /// Allowlists `name` (only) and pins it to `127.0.0.1`.
    fn pinned(name: &str, ports: &[u16]) -> ProxyPolicy {
        let host: HostName = name.parse().unwrap();
        let mut allowlist = super::super::Allowlist::empty();
        allowlist.allow(host.clone());
        ProxyPolicy {
            allowlist,
            ports: ports.iter().copied().collect(),
            header_timeout: Duration::from_secs(2),
            connect_timeout: Duration::from_secs(2),
            resolve: [(host, vec![IpAddr::from([127, 0, 0, 1])])].into(),
            ..ProxyPolicy::default()
        }
    }

    fn status_of(response: &[u8]) -> u16 {
        let text = String::from_utf8_lossy(response);
        text.split(' ')
            .nth(1)
            .and_then(|code| code.parse().ok())
            .unwrap_or(0)
    }

    #[tokio::test]
    async fn forwards_allowed_http_and_logs_it() {
        use wiremock::matchers::{header, header_exists, method, path};
        let origin = wiremock::MockServer::start().await;
        wiremock::Mock::given(method("GET"))
            .and(path("/ubuntu/dists/resolute/Release"))
            .and(header(
                "host",
                format!("archive.ubuntu.com:{}", origin.address().port()),
            ))
            .and(header("connection", "close"))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_string("release-body"))
            .expect(1)
            .mount(&origin)
            .await;
        // Hop-by-hop and proxy credentials must not reach the origin.
        wiremock::Mock::given(header_exists("proxy-authorization"))
            .respond_with(wiremock::ResponseTemplate::new(500))
            .expect(0)
            .mount(&origin)
            .await;
        let port = origin.address().port();
        let proxy = Harness::start(pinned("archive.ubuntu.com", &[port])).await;
        let response = proxy
            .exchange(
                format!(
                    "GET http://archive.ubuntu.com:{port}/ubuntu/dists/resolute/Release HTTP/1.1\r\n\
                     Host: archive.ubuntu.com:{port}\r\nProxy-Authorization: Basic c2VjcmV0\r\n\
                     Proxy-Connection: keep-alive\r\n\r\n"
                )
                .as_bytes(),
            )
            .await;
        assert_eq!(
            status_of(&response),
            200,
            "{}",
            String::from_utf8_lossy(&response)
        );
        assert!(response.ends_with(b"release-body"));
        let records = proxy.wait_for_records(2).await;
        for record in &records {
            let time = record["time"].as_str().unwrap();
            assert!(time.ends_with('Z'), "{time}");
            time.parse::<jiff::Timestamp>()
                .expect("RFC 3339 log timestamp");
        }
        assert_eq!(records[0]["event"], "request");
        assert_eq!(records[0]["decision"], "allowed");
        assert_eq!(records[0]["method"], "GET");
        assert_eq!(records[0]["host"], "archive.ubuntu.com");
        assert_eq!(records[0]["port"], port);
        assert_eq!(records[0]["upstream"], format!("127.0.0.1:{port}"));
        assert_eq!(records[1]["event"], "close");
        assert!(records[1]["bytes_from_upstream"].as_u64().unwrap() > 0);
        assert!(
            !std::fs::read_to_string(&proxy.log_path)
                .unwrap()
                .contains("c2VjcmV0")
        );
    }

    #[tokio::test]
    async fn denies_unlisted_hosts_ports_and_addresses_without_connecting() {
        let origin = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::any())
            .respond_with(wiremock::ResponseTemplate::new(200))
            .expect(0)
            .mount(&origin)
            .await;
        let port = origin.address().port();
        let mut policy = pinned("archive.ubuntu.com", &[port]);
        // Pinned but not allowlisted: pinning never grants access.
        policy.resolve.insert(
            "evil.example".parse().unwrap(),
            vec![IpAddr::from([127, 0, 0, 1])],
        );
        let proxy = Harness::start(policy).await;
        let cases = [
            (
                format!(
                    "GET http://evil.example:{port}/ HTTP/1.1\r\nHost: evil.example:{port}\r\n\r\n"
                ),
                403,
                "denied",
            ),
            (
                format!(
                    "GET http://archive.ubuntu.com:{}/ HTTP/1.1\r\nHost: archive.ubuntu.com:{}\r\n\r\n",
                    port + 1,
                    port + 1
                ),
                403,
                "denied",
            ),
            (
                format!("GET http://127.0.0.1:{port}/ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
                403,
                "denied",
            ),
            (
                format!("CONNECT evil.example:{port} HTTP/1.1\r\n\r\n"),
                403,
                "denied",
            ),
            (
                format!(
                    "GET http://archive.ubuntu.com:{port}/ HTTP/1.1\r\nHost: evil.example:{port}\r\n\r\n"
                ),
                400,
                "rejected",
            ),
            (
                format!("GET /direct HTTP/1.1\r\nHost: archive.ubuntu.com:{port}\r\n\r\n"),
                400,
                "rejected",
            ),
            ("NOT HTTP AT ALL\r\n\r\n".to_owned(), 400, "rejected"),
        ];
        for (request, status, _) in &cases {
            let response = proxy.exchange(request.as_bytes()).await;
            assert_eq!(status_of(&response), *status, "{request:?}");
        }
        let records = proxy.wait_for_records(cases.len()).await;
        for (record, (request, status, decision)) in records.iter().zip(&cases) {
            assert_eq!(record["decision"], *decision, "{request:?}: {record}");
            assert_eq!(record["status"], *status, "{request:?}");
            assert!(record["reason"].as_str().is_some_and(|r| !r.is_empty()));
            assert!(record.get("upstream").is_none());
        }
    }

    #[tokio::test]
    async fn refuses_names_that_resolve_to_non_public_addresses() {
        let mut allowlist = super::super::Allowlist::empty();
        allowlist.allow("localhost".parse().unwrap());
        let policy = ProxyPolicy {
            allowlist,
            header_timeout: Duration::from_secs(2),
            connect_timeout: Duration::from_secs(2),
            ..ProxyPolicy::default()
        };
        let proxy = Harness::start(policy).await;
        let response = proxy
            .exchange(b"CONNECT localhost:443 HTTP/1.1\r\n\r\n")
            .await;
        let records = proxy.wait_for_records(1).await;
        assert_eq!(status_of(&response), 403, "{records:?}");
        assert_eq!(records[0]["decision"], "denied");
        assert!(
            records[0]["reason"]
                .as_str()
                .unwrap()
                .contains("non-public"),
            "{records:?}"
        );
    }

    /// A fake TLS origin: echoes what it receives so the test can see
    /// exactly which bytes were forwarded.
    async fn echo_origin() -> (SocketAddr, tokio::task::JoinHandle<Vec<Vec<u8>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut received = Vec::new();
            while let Ok(Ok((mut stream, _))) =
                tokio::time::timeout(Duration::from_secs(3), listener.accept()).await
            {
                let mut bytes = Vec::new();
                let mut chunk = [0_u8; 4096];
                while let Ok(Ok(count)) =
                    tokio::time::timeout(Duration::from_millis(300), stream.read(&mut chunk)).await
                {
                    if count == 0 {
                        break;
                    }
                    bytes.extend_from_slice(&chunk[..count]);
                    let _ = stream.write_all(&chunk[..count]).await;
                }
                received.push(bytes);
            }
            received
        });
        (address, task)
    }

    #[tokio::test]
    async fn tunnels_only_after_a_matching_client_hello() {
        let (origin, received) = echo_origin().await;
        let proxy = Harness::start(pinned("index.crates.io", &[origin.port()])).await;
        let connect = format!(
            "CONNECT index.crates.io:{0} HTTP/1.1\r\nHost: index.crates.io:{0}\r\n\r\n",
            origin.port()
        );

        // Allowed: the ClientHello is forwarded unchanged, then bytes flow
        // both ways without inspection.
        let hello = tls::build::hello_for("index.crates.io");
        let mut stream = TcpStream::connect(proxy.address).await.unwrap();
        stream.write_all(connect.as_bytes()).await.unwrap();
        let mut established = [0_u8; 39];
        stream.read_exact(&mut established).await.unwrap();
        assert!(established.starts_with(b"HTTP/1.1 200"));
        stream.write_all(&hello).await.unwrap();
        stream.write_all(b"opaque-application-data").await.unwrap();
        let mut echoed = vec![0_u8; hello.len() + 23];
        tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut echoed))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&echoed[..hello.len()], &hello[..]);
        drop(stream);

        // Refused: missing SNI, different SNI, and non-TLS bytes. The tunnel
        // is closed without forwarding a single client byte.
        let refused: [Vec<u8>; 3] = [
            tls::build::records(&tls::build::hello_body(None), 1),
            tls::build::hello_for("evil.example"),
            b"SSH-2.0-OpenSSH_9.6\r\n".to_vec(),
        ];
        for opening in &refused {
            let mut stream = TcpStream::connect(proxy.address).await.unwrap();
            stream.write_all(connect.as_bytes()).await.unwrap();
            stream.write_all(opening).await.unwrap();
            let mut response = Vec::new();
            tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut response))
                .await
                .unwrap()
                .unwrap();
            assert!(response.starts_with(b"HTTP/1.1 200"));
            assert_eq!(response.len(), 39, "tunnel relayed data: {response:?}");
        }

        // The first tunnel's close record is written when its relay ends,
        // which may be after later connections are refused; order by
        // connection id.
        let mut records = proxy.wait_for_records(5).await;
        records.sort_by_key(|record| record["connection"].as_u64());
        let decisions: Vec<_> = records
            .iter()
            .map(|record| {
                (
                    record["event"].as_str().unwrap(),
                    record["decision"].as_str(),
                )
            })
            .collect();
        assert_eq!(
            decisions,
            [
                ("request", Some("allowed")),
                ("close", None),
                ("request", Some("denied")),
                ("request", Some("denied")),
                ("request", Some("rejected")),
            ]
        );
        assert!(
            records[2]["reason"]
                .as_str()
                .unwrap()
                .contains("no server name")
        );
        assert!(
            records[3]["reason"]
                .as_str()
                .unwrap()
                .contains("evil.example")
        );
        let received = received.await.unwrap();
        assert_eq!(
            received[0],
            [&hello[..], b"opaque-application-data"].concat()
        );
        assert!(
            received[1..].iter().all(Vec::is_empty),
            "refused tunnels forwarded bytes: {received:?}"
        );
    }

    #[tokio::test]
    async fn reports_unreachable_upstreams_and_slow_clients() {
        // Reserve a port with a bound-but-not-listening `TcpSocket` and keep it
        // alive across `exchange`: the kernel holds `port` in its bind table
        // (preventing reuse by `Harness::start`, parallel test listeners, or
        // loopback TCP self-connect) while `connect()` still receives
        // `ECONNREFUSED` because `listen()` was never called.
        let reserved = tokio::net::TcpSocket::new_v4().unwrap();
        reserved.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let port = reserved.local_addr().unwrap().port();
        assert!(
            TcpListener::bind(("127.0.0.1", port)).await.is_err(),
            "bound non-listening socket must hold port {port} against reuse"
        );

        let proxy = Harness::start(pinned("index.crates.io", &[port])).await;
        let response = proxy
            .exchange(format!("CONNECT index.crates.io:{port} HTTP/1.1\r\n\r\n").as_bytes())
            .await;
        assert_eq!(status_of(&response), 502);
        drop(reserved);

        // A client that never finishes its request head.
        let mut slow = TcpStream::connect(proxy.address).await.unwrap();
        slow.write_all(b"CONNECT index.crates.io").await.unwrap();
        let mut response = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), slow.read_to_end(&mut response))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(status_of(&response), 408);
        let records = proxy.wait_for_records(2).await;
        assert_eq!(records[0]["decision"], "failed");
        assert_eq!(records[1]["decision"], "rejected");
    }

    #[tokio::test]
    async fn preserves_byte_counts_on_tunnel_reset_and_clamps_max_connections() {
        let (origin, _received) = echo_origin().await;
        let mut policy = pinned("index.crates.io", &[origin.port()]);
        // Even if a caller bypasses `ProxyPolicy::validate()`, `serve()` clamps
        // `max_connections` to `Semaphore::MAX_PERMITS` rather than panicking.
        policy.max_connections = usize::MAX;
        let proxy = Harness::start(policy).await;
        let connect = format!(
            "CONNECT index.crates.io:{0} HTTP/1.1\r\nHost: index.crates.io:{0}\r\n\r\n",
            origin.port()
        );
        let body = tls::build::hello_body(Some(&[(
            0,
            tls::build::sni_extension(&["index.crates.io"]),
        )]));
        let split_hello = tls::build::records(&body, 3);
        let payload = b"payload-before-reset";

        let mut stream = TcpStream::connect(proxy.address).await.unwrap();
        stream.write_all(connect.as_bytes()).await.unwrap();
        let mut established = [0_u8; 39];
        stream.read_exact(&mut established).await.unwrap();
        assert!(established.starts_with(b"HTTP/1.1 200"));

        // Drip-feed the fragmented ClientHello a few bytes at a time to
        // exercise incremental deframing in `read_client_hello`.
        for chunk in split_hello.chunks(7) {
            stream.write_all(chunk).await.unwrap();
        }
        stream.write_all(payload).await.unwrap();

        let expected_len = split_hello.len() + payload.len();
        let mut echoed = vec![0_u8; expected_len];
        tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut echoed))
            .await
            .unwrap()
            .unwrap();

        // Force an immediate TCP RST (`SO_LINGER` = 0) instead of a clean FIN.
        #[cfg(unix)]
        rustix::net::sockopt::set_socket_linger(&stream, Some(Duration::ZERO)).unwrap();
        drop(stream);

        let records = proxy.wait_for_records(2).await;
        assert_eq!(records[0]["event"], "request");
        assert_eq!(records[0]["decision"], "allowed");
        assert_eq!(records[1]["event"], "close");
        assert_eq!(
            records[1]["bytes_to_upstream"].as_u64(),
            Some(expected_len as u64),
            "{records:?}"
        );
        assert_eq!(
            records[1]["bytes_from_upstream"].as_u64(),
            Some(expected_len as u64),
            "{records:?}"
        );
    }

    #[test]
    fn listener_check_requires_the_sandbox_address() {
        let expected: SocketAddr = "127.0.0.1:3128".parse().unwrap();
        assert!(check_listener(expected, expected).is_ok());
        assert!(check_listener("0.0.0.0:3128".parse().unwrap(), expected).is_err());
        assert!(check_listener("127.0.0.1:3129".parse().unwrap(), expected).is_err());
    }
}
