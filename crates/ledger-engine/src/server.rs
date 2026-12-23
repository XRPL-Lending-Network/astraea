//! API server: JSON-RPC over HTTP and WebSocket on one port, as in Clio.
//!
//! HTTP: `POST /` with `{"method": ..., "params": [{...}]}`, response is
//! `{"result": {..., "status": "success"}}`. WebSocket: `GET /` with an
//! upgrade, requests `{"command": ..., "id": ..., ...}`, response is `result`
//! plus `id`, `api_version`, `status`, `type` at the top level. Errors follow
//! Clio: inside `result` over HTTP, at the top level over WebSocket.
//!
//! Reads run on reusable blocking threads (fjall and zstd are synchronous),
//! at most `MAX_INFLIGHT` at a time; proof bundles have their own
//! budget, `MAX_PROOFS`, and no queue: when it is full they are refused with `tooBusy`.
//! Requests to a node have their own budget too, `MAX_FORWARDS`, so that nodes
//! that stopped answering can't hold the slots that reads need. A request waits
//! at most `QUEUE_WAIT` for a slot and has `REQUEST_LIMIT` to finish (`limits`);
//! past either it ends with `tooBusy`.
//!
//! Public listeners (`PublicConfig`) are a separate door to the same data: their
//! slots are their own, so public load can't fill those of `--api-addr`, the
//! limits of `guard` apply there and only there, and when the other door has
//! fewer than `OWN_HEADROOM` free slots they step aside with `tooBusy`. This
//! protects the queue, not the machine: disk and CPU stay shared, which is why
//! the public slots are few.
//!
//! subscribe and unsubscribe work only over WebSocket; `subs` keeps the subscriptions.
//! A session interleaves responses to requests with messages from its queue.
//!
//! Node methods and requests about the current ledger (`forward::forwarded`) go to
//! xrpld; the response follows Clio:
//! the node's `result` as is, with `forwarded: true`, `status`, `type` on top.
//!
//! Clients are limited per address by `guard` when it is configured.
//!
//! HTTP answers say whether they can be cached: an answer about a ledger named
//! by sequence or hash, or about a transaction, never changes once given, and
//! gets `Cache-Control: public, max-age=86400, immutable`; everything else
//! gets `no-store`. A cache in front can rely on that. JSON-RPC requests are
//! POSTs, which CDNs don't cache on their own, so the cache keys on the body.

mod readers;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use axum::Router;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, DefaultBodyLimit, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, options};
use futures_util::SinkExt;
use serde_json::{Map, Value, json};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tracing::{info, warn};

use crate::api::{Engine, RpcError, api_version};
use crate::forward::{Forwarder, forwarded, node_info, submission, submission_params};
use crate::guard::{Guard, GuardConfig, weight};
use crate::metrics::{self, lock};
use crate::subs::{self, Hub};

const MAX_INFLIGHT: usize = 32;
/// Proof bundles are expensive to build: at most this many at a time.
const MAX_PROOFS: usize = 4;
/// Requests to a node at a time.
const MAX_FORWARDS: usize = 16;
/// How long a request waits for a slot before it is refused.
const QUEUE_WAIT: std::time::Duration = std::time::Duration::from_secs(5);
/// The same on a public listener, and how long a request may run there.
const PUBLIC_QUEUE_WAIT: std::time::Duration = std::time::Duration::from_millis(500);
const PUBLIC_REQUEST_LIMIT: std::time::Duration = std::time::Duration::from_secs(5);
/// A public listener refuses requests when `--api-addr` has fewer free slots than this.
const OWN_HEADROOM: usize = 8;
/// Largest request a public listener takes, over HTTP or in one WebSocket message.
const PUBLIC_MESSAGE: usize = 256 * 1024;
/// Methods a public listener doesn't take: they change the network or make a
/// node do unbounded work on behalf of a stranger.
const NOT_PUBLIC: [&str; 3] = ["submit", "simulate", "ripple_path_find"];
/// `/health` reports a problem when the last ledger is older than this; ledgers
/// close every 3 to 5 seconds, and a network-wide pause has been seen to last 49.
const HEALTHY_AGE: i64 = 60;
/// How long one request may run (see `limits`). Real requests take well under
/// a second; the slowest, a full `ledger_data` page, about 0.7 s.
const REQUEST_LIMIT: std::time::Duration = std::time::Duration::from_secs(10);
/// Built bundles per ledger and transaction kept in memory; they never change.
const PROOF_CACHE: usize = 128;
/// How long a cache may keep an answer that never changes. A day rather than
/// a year, so a wrong answer, should one ever be served, doesn't outlive a fix.
const IMMUTABLE: &str = "public, max-age=86400, immutable";
/// How long one write to a WebSocket client may take. A client that stopped
/// reading would otherwise hold its session and its queue for good.
const SEND_LIMIT: std::time::Duration = std::time::Duration::from_secs(30);
/// A public session with no subscription is closed after this long without a
/// request: pings alone don't keep it.
const PUBLIC_IDLE: std::time::Duration = std::time::Duration::from_secs(300);
/// A public session is closed after this long without any frame from the
/// client, not even a pong to our pings.
const PUBLIC_SILENT: std::time::Duration = std::time::Duration::from_secs(900);
/// How often a public session is checked for the two limits above and pinged.
const PUBLIC_TICK: std::time::Duration = std::time::Duration::from_secs(30);
/// Accounts one session of `--api-addr` may be subscribed to in all; a public
/// listener has its own, smaller cap (`PublicConfig::max_accounts`).
const OWN_MAX_ACCOUNTS: usize = 100_000;
/// How much of a message that is not JSON goes back in the error reply.
const ECHO_MAX: usize = 128;
/// Methods the server answers itself: those of `Engine::handle`, and the two
/// that exist only over WebSocket. Used to label metrics, so a name missing
/// here is only counted as `other`.
const OWN_METHODS: &[&str] = &[
    "ping",
    "server_info",
    "ledger",
    "tx",
    "account_tx",
    "ledger_entry",
    "account_info",
    "account_objects",
    "account_lines",
    "account_offers",
    "mpt_holders",
    "account_mptoken_issuances",
    "account_mptokens",
    "vault_info",
    "feature",
    "account_nfts",
    "nft_buy_offers",
    "nft_sell_offers",
    "nft_info",
    "nft_history",
    "nfts_by_issuer",
    "ledger_data",
    "book_changes",
    "proof_ledger",
    "proof_tx",
    "proof_entry",
    "random",
    "ledger_index",
    "transaction_entry",
    "account_currencies",
    "gateway_balances",
    "noripple_check",
    "account_channels",
    "deposit_authorized",
    "book_offers",
    "amm_info",
    "get_aggregate_price",
    "subscribe",
    "unsubscribe",
];

/// Whether `method` is one the server knows: its own or one it sends to a node.
fn known_method(method: &str) -> bool {
    OWN_METHODS.contains(&method) || crate::forward::node_method(method)
}

type ProofCache = std::sync::Mutex<std::collections::VecDeque<(String, Map<String, Value>)>>;

/// How the server listens beyond its addresses.
#[derive(Debug, Clone, Default)]
pub struct ServeConfig {
    /// Limits per client on `--api-addr`; off when there is a public listener.
    pub own_limits: GuardConfig,
    /// Forward `submit` and `simulate` on `--api-addr`.
    pub forward_submissions: bool,
    pub public: Option<PublicConfig>,
}

/// Listeners for strangers, with their own slots and limits.
#[derive(Debug, Clone)]
pub struct PublicConfig {
    pub addrs: Vec<SocketAddr>,
    pub limits: GuardConfig,
    pub max_inflight: usize,
    pub max_proofs: usize,
    pub max_forwards: usize,
    pub max_sessions: usize,
    pub max_accounts: usize,
    /// Whether public requests may read state before the snapshot.
    pub old_state: bool,
}

/// What differs between `--api-addr` and a public listener.
#[derive(Debug, Clone)]
struct Public {
    /// Slots of `--api-addr`, to step aside when they run low.
    own_inflight: Arc<Semaphore>,
    sessions: Arc<Semaphore>,
    max_accounts: usize,
    old_state: bool,
}

#[derive(Debug, Clone)]
struct Shared {
    readers: Arc<readers::Readers>,
    engine: Arc<Engine>,
    inflight: Arc<Semaphore>,
    proofs: Arc<Semaphore>,
    forwards: Arc<Semaphore>,
    cache: Arc<ProofCache>,
    forwarder: Option<Arc<Forwarder>>,
    hub: Arc<Hub>,
    metrics: metrics::Shared,
    guard: Arc<Guard>,
    forward_submissions: bool,
    public: Option<Public>,
}

fn too_busy() -> RpcError {
    RpcError {
        error: "tooBusy",
        code: 9,
        message: "The server is too busy to help you now.".into(),
        searched_all: None,
    }
}

fn internal(e: impl std::fmt::Display) -> RpcError {
    RpcError {
        error: "internal",
        code: 73,
        message: e.to_string(),
        searched_all: None,
    }
}

fn unknown_method() -> RpcError {
    RpcError {
        error: "unknownCmd",
        code: 32,
        message: "Unknown method.".into(),
        searched_all: None,
    }
}

impl Shared {
    /// A public listener steps aside while the other one is short of slots.
    fn must_step_aside(&self) -> bool {
        self.public
            .as_ref()
            .is_some_and(|p| p.own_inflight.available_permits() < OWN_HEADROOM)
    }

    /// A slot from `pool`, waiting only so long.
    async fn slot(&self, pool: &Arc<Semaphore>) -> Result<OwnedSemaphorePermit, RpcError> {
        if self.must_step_aside() {
            return Err(too_busy());
        }
        let wait = if self.public.is_some() {
            PUBLIC_QUEUE_WAIT
        } else {
            QUEUE_WAIT
        };
        match tokio::time::timeout(wait, pool.clone().acquire_owned()).await {
            Ok(Ok(permit)) => Ok(permit),
            Ok(Err(e)) => Err(internal(e)),
            Err(_) => Err(too_busy()),
        }
    }

    /// The name a request is counted under: public traffic apart from our own.
    fn transport(&self, own: &'static str, public: &'static str) -> &'static str {
        if self.public.is_some() { public } else { own }
    }
}

fn slow_down() -> RpcError {
    RpcError {
        error: "slowDown",
        code: 10,
        message: "You are placing too much load on the server.".into(),
        searched_all: None,
    }
}

/// Clio's answer to a client over its limit over HTTP: 503 with the error.
fn slow_down_http() -> Response {
    let e = slow_down();
    let body = json!({
        "error": e.error,
        "error_code": e.code,
        "error_message": e.message,
        "status": "error",
        "type": "response",
    });
    (
        axum::http::StatusCode::SERVICE_UNAVAILABLE,
        [(axum::http::header::CONTENT_TYPE, "text/plain")],
        body.to_string(),
    )
        .into_response()
}

/// Methods whose answer depends only on the ledger asked for.
const FIXED_BY_LEDGER: [&str; 31] = [
    "account_channels",
    "account_currencies",
    "account_info",
    "account_lines",
    "account_mptoken_issuances",
    "account_mptokens",
    "account_nfts",
    "account_objects",
    "account_offers",
    "account_tx",
    "amm_info",
    "book_changes",
    "book_offers",
    "deposit_authorized",
    "feature",
    "gateway_balances",
    "get_aggregate_price",
    "ledger",
    "ledger_data",
    "ledger_entry",
    "mpt_holders",
    "nft_buy_offers",
    "nft_history",
    "nft_info",
    "nft_sell_offers",
    "nfts_by_issuer",
    "noripple_check",
    "proof_entry",
    "proof_ledger",
    "transaction_entry",
    "vault_info",
];

/// Whether a successful answer of our own can never change: about a
/// transaction, or about a ledger named by sequence or hash. Errors and
/// forwarded answers can.
fn immutable(method: &str, params: &Map<String, Value>, result: &Result<Reply, RpcError>) -> bool {
    if !matches!(result, Ok(Reply::Own(_))) {
        return false;
    }
    let fixed = params.get("ledger_hash").is_some_and(Value::is_string)
        || params
            .get("ledger_index")
            .is_some_and(|v| v.is_u64() || v.as_str().is_some_and(|s| s.parse::<u32>().is_ok()));
    // With api_version 1 a range bound wins over the ledger named and may run
    // to the tip, which moves.
    let ranged = params.contains_key("ledger_index_min") || params.contains_key("ledger_index_max");
    match method {
        "tx" | "proof_tx" => true,
        // A marker pages within the same fixed ledger.
        m if FIXED_BY_LEDGER.contains(&m) => fixed && !ranged,
        _ => false,
    }
}

/// Counts a finished request and its response. A method name a client made up
/// would be a new series each time, whatever the request ended with, so only
/// names the server knows are labels; the rest are counted as `other`.
fn record(
    s: &Shared,
    transport: &'static str,
    method: &str,
    result: &Result<Reply, RpcError>,
    started: Instant,
    bytes: usize,
) {
    let status = status_of(result);
    if status == "tooBusy" {
        reject(s, "busy");
    }
    let method = if known_method(method) {
        method
    } else {
        "other"
    };
    let forwarded = matches!(result, Ok(Reply::Forwarded(_)));
    lock(&s.metrics).api.record(
        transport,
        method,
        status,
        started.elapsed().as_secs_f64(),
        bytes,
        forwarded,
    );
}

/// Counts a request refused to protect the server: over the client's
/// connections or budget, at the cap of public sessions, or without a free
/// slot in time (`busy`).
fn reject(s: &Shared, reason: &'static str) {
    let door = if s.public.is_some() { "public" } else { "own" };
    *lock(&s.metrics)
        .api
        .rejected
        .entry((door, reason))
        .or_default() += 1;
}

/// `success`, or the error name the client sees.
fn status_of(result: &Result<Reply, RpcError>) -> &str {
    match result {
        Ok(Reply::Forwarded(m)) if m.get("status").and_then(Value::as_str) == Some("error") => {
            m.get("error").and_then(Value::as_str).unwrap_or("error")
        }
        Ok(_) => "success",
        Err(e) => e.error,
    }
}

/// Compact JSON text. `Value::to_string` goes through `fmt::Display` and
/// writes in small pieces; this writes straight into one buffer.
fn to_text(v: &Value) -> String {
    crate::rawjson::to_string(v)
}

fn warnings() -> Value {
    json!([{ "id": 2001, "message": "This is an Astraea server. It serves only validated data." }])
}

fn error_fields(e: &RpcError, request: &Value) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("error".into(), json!(e.error));
    m.insert("error_code".into(), json!(e.code));
    m.insert("error_message".into(), json!(e.message));
    m.insert("status".into(), json!("error"));
    m.insert("type".into(), json!("response"));
    m.insert("request".into(), request.clone());
    if let Some(all) = e.searched_all {
        m.insert("searched_all".into(), json!(all));
    }
    m
}

/// Request params: the first element of `params`, or an empty object.
fn params_of(params: Option<&Value>) -> Result<&Map<String, Value>, RpcError> {
    static EMPTY: std::sync::LazyLock<Map<String, Value>> = std::sync::LazyLock::new(Map::new);
    let first = match params {
        Some(Value::Array(a)) => a.first(),
        other => other,
    };
    match first {
        None | Some(Value::Null) => Ok(&EMPTY),
        Some(Value::String(s)) if s.is_empty() => Ok(&EMPTY),
        Some(Value::Object(o)) => Ok(o),
        Some(_) => Err(bad_syntax()),
    }
}

fn bad_syntax() -> RpcError {
    RpcError {
        error: "badSyntax",
        code: 1,
        message: "Syntax error.".into(),
        searched_all: None,
    }
}

/// A method's response: our own, or forwarded from a node.
enum Reply {
    Own(Map<String, Value>),
    Forwarded(Map<String, Value>),
}

async fn call(
    s: &Shared,
    client: std::net::IpAddr,
    method: String,
    params: Map<String, Value>,
) -> Result<Reply, RpcError> {
    if s.public.is_some() && NOT_PUBLIC.contains(&method.as_str()) {
        return Err(RpcError {
            error: "notSupported",
            code: 75,
            message: "Not supported on the public endpoint.".into(),
            searched_all: None,
        });
    }
    if submission(&method) {
        let (true, Some(f)) = (s.forward_submissions, s.forwarder.clone()) else {
            return Err(unknown_method());
        };
        let params = submission_params(&method, &params)?;
        let permit = s.slot(&s.forwards).await?;
        return tokio::task::spawn_blocking(move || {
            // Held until the node answers, also when the client has gone.
            let _permit = permit;
            if method == "submit" {
                f.send_transaction(&params)
            } else {
                f.forward(&method, &params)
            }
        })
        .await
        .unwrap_or_else(|e| Err(internal(e)))
        .map(Reply::Forwarded);
    }
    if forwarded(&method, &params) {
        let Some(f) = s.forwarder.clone() else {
            return Err(unknown_method());
        };
        let permit = s.slot(&s.forwards).await?;
        let public = s.public.is_some();
        return tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let mut r = f.forward(&method, &params)?;
            if public {
                crate::forward::hide_node(&method, &mut r);
            }
            Ok(r)
        })
        .await
        .unwrap_or_else(|e| Err(internal(e)))
        .map(Reply::Forwarded);
    }
    let info = method == "server_info";
    let mut r = call_own(s, client, method, params).await?;
    // Fee multiplier and version come from the node, as in Clio; if the node is
    // unavailable, our own response stays. The node's answer is refreshed in the
    // background, so this never waits for the node.
    if info && let Some(node) = s.forwarder.as_ref().and_then(|f| f.node_server_info()) {
        node_info(&mut r, &node);
    }
    Ok(Reply::Own(r))
}

async fn call_own(
    s: &Shared,
    client: std::net::IpAddr,
    method: String,
    params: Map<String, Value>,
) -> Result<Map<String, Value>, RpcError> {
    let is_proof = method.starts_with("proof_");
    // Bundles have their own budget and no queue: if it is full, refuse at once so
    // that waiting bundles don't take slots from the regular API.
    let permit = if is_proof {
        if s.must_step_aside() {
            return Err(too_busy());
        }
        s.proofs
            .clone()
            .try_acquire_owned()
            .map_err(|_| too_busy())?
    } else {
        s.slot(&s.inflight).await?
    };
    // A bundle for a transaction, or for a ledger given by explicit sequence or hash,
    // never changes, so it comes from the cache. An object bundle is for the latest
    // ledger, and "validated" or a request without a sequence moves with
    // validation, so those are not cached.
    let fixed_ledger = params.get("ledger_hash").is_some_and(|v| !v.is_null())
        || params
            .get("ledger_index")
            .is_some_and(|v| v.is_u64() || v.as_str().is_some_and(|s| s.parse::<u32>().is_ok()));
    let cacheable = method == "proof_tx" || (method == "proof_ledger" && fixed_ledger);
    let cache_key = cacheable.then(|| format!("{method} {}", Value::Object(params.clone())));
    if let Some(k) = &cache_key
        && let Some((_, hit)) = s
            .cache
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .find(|(c, _)| c == k)
    {
        lock(&s.metrics).api.proof_cache_hits += 1;
        return Ok(hit.clone());
    }
    let engine = s.engine.clone();
    let name = is_proof.then(|| method.clone());
    let public = s.public.as_ref().map(|p| p.old_state);
    let guard = s.guard.clone();
    let task = move || {
        let _limit = if let Some(old_state) = public {
            crate::limits::start_public(PUBLIC_REQUEST_LIMIT, old_state)
        } else {
            crate::limits::start(REQUEST_LIMIT)
        };
        let t = Instant::now();
        let r = crate::rawjson::with(|| engine.handle(&method, &params));
        guard.worked(client, t.elapsed());
        r
    };
    let result = if is_proof {
        readers::blocking(permit, task).await
    } else {
        s.readers.run(permit, task).await
    };
    if let Some(name) = name
        && let Ok(r) = &result
        && let Some(by) = r
            .get("guarantee")
            .and_then(|g| g.get("target_confirmed_by"))
            .and_then(Value::as_str)
    {
        *lock(&s.metrics)
            .api
            .proofs
            .entry((name, by.to_owned()))
            .or_default() += 1;
    }
    if let (Some(k), Ok(r)) = (cache_key, &result) {
        let mut c = s.cache.lock().unwrap_or_else(|p| p.into_inner());
        c.push_front((k, r.clone()));
        c.truncate(PROOF_CACHE);
    }
    result
}

async fn http_rpc(
    State(s): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: String,
) -> Response {
    // On a task of its own: when the client disconnects, this handler is
    // dropped, but the request it started still runs. The task keeps the
    // client's connection slot and charges its budget until that work ends.
    tokio::spawn(http_answer(s, peer, headers, body))
        .await
        .unwrap_or_else(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn http_answer(s: Shared, peer: SocketAddr, headers: HeaderMap, body: String) -> Response {
    let transport = s.transport("http", "public_http");
    let client = s.guard.client(peer.ip(), &headers);
    let Some(_connection) = s.guard.connect(client) else {
        reject(&s, "connections");
        record(&s, transport, "", &Err(slow_down()), Instant::now(), 0);
        return slow_down_http();
    };
    let started = Instant::now();
    let request: Value = match serde_json::from_str(&body) {
        Ok(v @ Value::Object(_)) => v,
        _ => {
            // Garbage is charged like a request, or it would be free to send.
            if !s.guard.request(client, 1) {
                reject(&s, "budget");
                record(&s, transport, "", &Err(slow_down()), started, 0);
                return slow_down_http();
            }
            let text = "Unable to parse JSON from the request";
            record(&s, transport, "", &Err(bad_syntax()), started, text.len());
            s.guard.sent(client, text.len());
            return (axum::http::StatusCode::BAD_REQUEST, text).into_response();
        }
    };
    let method = request
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let params = params_of(request.get("params"));
    // Params of the wrong shape are refused below, and charged all the same.
    let cost = params.as_ref().map_or(1, |p| weight(&method, p));
    if !s.guard.request(client, cost) {
        reject(&s, "budget");
        record(&s, transport, &method, &Err(slow_down()), started, 0);
        return slow_down_http();
    }
    let result = match &params {
        Ok(p) if !method.is_empty() => call(&s, client, method.clone(), (*p).clone()).await,
        Ok(_) => Err(unknown_method()),
        Err(e) => Err(e.clone()),
    };
    let cache = match &params {
        Ok(p) if immutable(&method, p, &result) => IMMUTABLE,
        _ => "no-store",
    };
    // Our own answer is moved into the body, not copied: it can be a whole
    // ledger. What is left in `result` still says how the request ended.
    let mut result = result;
    let body = match &mut result {
        Ok(Reply::Own(m)) => {
            let mut m = std::mem::take(m);
            m.insert("status".into(), json!("success"));
            let mut envelope = Map::new();
            envelope.insert("result".into(), Value::Object(m));
            envelope.insert("warnings".into(), warnings());
            Value::Object(envelope)
        }
        Ok(Reply::Forwarded(m)) => json!({
            "result": m,
            "status": "success",
            "type": "response",
            "forwarded": true,
            "warnings": warnings(),
        }),
        Err(e) => json!({ "result": error_fields(e, &request), "warnings": warnings() }),
    };
    let body = to_text(&body);
    record(&s, transport, &method, &result, started, body.len());
    s.guard.sent(client, body.len());
    (
        [
            (axum::http::header::CONTENT_TYPE, "application/json"),
            (axum::http::header::CACHE_CONTROL, cache),
        ],
        body,
    )
        .into_response()
}

async fn ws_upgrade(
    State(s): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    let transport = s.transport("ws", "public_ws");
    let client = s.guard.client(peer.ip(), &headers);
    if s.guard.connect(client).is_none() {
        reject(&s, "connections");
        record(&s, transport, "", &Err(slow_down()), Instant::now(), 0);
        return slow_down_http();
    }
    // Cap on all public sessions together: per-client limits don't bound a crowd.
    let session = match &s.public {
        Some(p) => match p.sessions.clone().try_acquire_owned() {
            Ok(permit) => Some(permit),
            Err(_) => {
                reject(&s, "sessions");
                record(&s, transport, "", &Err(slow_down()), Instant::now(), 0);
                return slow_down_http();
            }
        },
        None => None,
    };
    let ws = if s.public.is_some() {
        ws.max_message_size(PUBLIC_MESSAGE)
    } else {
        ws
    };
    ws.on_upgrade(move |socket| ws_session(s, socket, client, session))
}

async fn ws_session(
    s: Shared,
    mut socket: WebSocket,
    client: std::net::IpAddr,
    _session: Option<OwnedSemaphorePermit>,
) {
    // The session holds a connection slot for as long as it is open. A client
    // that reached its cap between the upgrade check and here is closed.
    let guard = s.guard.clone();
    let Some(_connection) = guard.connect(client) else {
        let _ = socket.close().await;
        return;
    };
    let (id, mut rx) = s.hub.join();
    {
        let mut m = lock(&s.metrics);
        m.api.ws_sessions += 1;
        m.api.ws_sessions_total += 1;
    }
    let public = s.public.is_some();
    let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + PUBLIC_TICK, PUBLIC_TICK);
    let mut last_request = Instant::now();
    let mut last_traffic = last_request;
    loop {
        tokio::select! {
            msg = socket.recv() => {
                let text = match msg {
                    Some(Ok(Message::Text(t))) => t,
                    Some(Ok(Message::Close(_))) => {
                        // The reply to a close is queued, not sent, until the next
                        // write. Without it the client sees an abnormal close (1006),
                        // and xrpl.js then reconnects a client it had disconnected.
                        let _ = tokio::time::timeout(SEND_LIMIT, socket.flush()).await;
                        break;
                    }
                    Some(Err(_)) | None => break,
                    Some(Ok(_)) => {
                        last_traffic = Instant::now();
                        continue;
                    }
                };
                last_request = Instant::now();
                last_traffic = last_request;
                let reply = ws_answer(&s, id, &text, client).await;
                if !ws_send(&mut socket, Message::Text(reply.into())).await {
                    break;
                }
            }
            out = rx.recv() => {
                // Queue closed: the session was disconnected for falling behind.
                let Some(out) = out else { break };
                if !ws_send(&mut socket, Message::Text(out)).await {
                    break;
                }
            }
            _ = tick.tick(), if public => {
                let subscribed = s.hub.subscribed(id);
                if session_expired(last_request.elapsed(), last_traffic.elapsed(), subscribed) {
                    let _ = ws_send(&mut socket, Message::Close(None)).await;
                    break;
                }
                // A live client answers a ping, so only a dead one falls silent.
                if !ws_send(&mut socket, Message::Ping(Default::default())).await {
                    break;
                }
            }
        }
    }
    s.hub.leave(id);
    let mut m = lock(&s.metrics);
    m.api.ws_sessions = m.api.ws_sessions.saturating_sub(1);
}

/// Writes one message; `false` if the client is gone or didn't take it within
/// `SEND_LIMIT`, and the session should end.
async fn ws_send(socket: &mut WebSocket, msg: Message) -> bool {
    matches!(
        tokio::time::timeout(SEND_LIMIT, socket.send(msg)).await,
        Ok(Ok(()))
    )
}

/// Whether a public session has outstayed its welcome: nothing at all from the
/// client for `PUBLIC_SILENT`, or no request for `PUBLIC_IDLE` while it is
/// subscribed to nothing.
fn session_expired(
    since_request: std::time::Duration,
    since_traffic: std::time::Duration,
    subscribed: bool,
) -> bool {
    since_traffic >= PUBLIC_SILENT || (!subscribed && since_request >= PUBLIC_IDLE)
}

/// The start of `text`, at most `ECHO_MAX` characters.
fn echo_prefix(text: &str) -> &str {
    text.char_indices()
        .nth(ECHO_MAX)
        .map_or(text, |(i, _)| &text[..i])
}

/// subscribe and unsubscribe for session `id`; with the ledger stream the response
/// carries the fields of the latest validated ledger.
async fn subscription(
    s: &Shared,
    id: u64,
    method: &str,
    params: &Map<String, Value>,
) -> Result<Reply, RpcError> {
    let api = api_version(params)?;
    let r = subs::parse(params)?;
    if method == "unsubscribe" {
        s.hub.unsubscribe(id, &r);
        return Ok(Reply::Own(Map::new()));
    }
    // Each listener caps the account set retained by a session.
    let cap = s
        .public
        .as_ref()
        .map_or(OWN_MAX_ACCOUNTS, |p| p.max_accounts);
    if s.hub.accounts_of(id) + r.accounts.len() > cap {
        return Err(RpcError {
            error: "invalidParams",
            code: 31,
            message: "accountsTooMany".into(),
            searched_all: None,
        });
    }
    if !r.ledger {
        s.hub.subscribe(id, &r, api, 0);
        return Ok(Reply::Own(Map::new()));
    }
    // Take the tip before subscribing: publishing starts with the next ledger.
    let (engine, hub) = (s.engine.clone(), s.hub.clone());
    tokio::task::spawn_blocking(move || {
        let (_, max) = engine.range()?;
        hub.subscribe(id, &r, api, max);
        engine.ledger_stream(max, None)
    })
    .await
    .unwrap_or_else(|e| Err(internal(e)))
    .map(Reply::Own)
}

async fn ws_answer(s: &Shared, id: u64, text: &str, client: std::net::IpAddr) -> String {
    let transport = s.transport("ws", "public_ws");
    let started = Instant::now();
    let Ok(Value::Object(request)) = serde_json::from_str::<Value>(text) else {
        // Charged like a request, and only the start of the text goes back:
        // otherwise garbage would be free and doubled on the way out.
        let e = if s.guard.request(client, 1) {
            bad_syntax()
        } else {
            reject(s, "budget");
            slow_down()
        };
        let mut m = error_fields(&e, &json!(echo_prefix(text)));
        m.insert("warnings".into(), warnings());
        let body = Value::Object(m).to_string();
        record(s, transport, "", &Err(e), started, body.len());
        s.guard.sent(client, body.len());
        return body;
    };
    let method = request
        .get("command")
        .or_else(|| request.get("method"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let mut params = request.clone();
    for k in ["command", "method", "id"] {
        params.remove(k);
    }
    let result = if !s.guard.request(client, weight(&method, &params)) {
        reject(s, "budget");
        Err(slow_down())
    } else if method == "subscribe" || method == "unsubscribe" {
        subscription(s, id, &method, &params).await
    } else {
        call(s, client, method.clone(), params).await
    };
    let mut result = result;
    let mut m = match &mut result {
        Ok(r) => {
            let mut m = Map::new();
            let forwarded = matches!(r, Reply::Forwarded(_));
            let (Reply::Own(r) | Reply::Forwarded(r)) = r;
            // Our own answer is moved, not copied; a forwarded one is still
            // read below to tell how the request ended.
            let mut r = if forwarded {
                r.clone()
            } else {
                std::mem::take(r)
            };
            if forwarded && r.get("status") == Some(&json!("error")) {
                // A node error stays an error over WebSocket too, as in xrpld: error
                // fields at the top, otherwise the client would take it for success.
                r.remove("status");
                r.remove("request");
                m.extend(r);
                m.insert("request".into(), Value::Object(request.clone()));
                m.insert("status".into(), json!("error"));
            } else {
                // Over WebSocket Clio removes the node's `status` from `result`.
                if forwarded && r.get("status") == Some(&json!("success")) {
                    r.remove("status");
                }
                m.insert("result".into(), Value::Object(r));
                m.insert("status".into(), json!("success"));
            }
            if forwarded {
                m.insert("forwarded".into(), json!(true));
            }
            m
        }
        Err(e) => error_fields(e, &Value::Object(request.clone())),
    };
    for k in ["id", "api_version"] {
        if let Some(v) = request.get(k).filter(|v| !v.is_null()) {
            m.insert(k.into(), v.clone());
        }
    }
    m.insert("type".into(), json!("response"));
    m.insert("warnings".into(), warnings());
    let body = to_text(&Value::Object(m));
    record(s, transport, &method, &result, started, body.len());
    s.guard.sent(client, body.len());
    body
}

/// Whether the server keeps up: 200 while the last ledger is recent, 503 when it
/// is old or there is none. This is what stopped being true on the day the nodes'
/// network went down, while the connection gauges still read 1.
async fn health(
    State(s): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let client = s.guard.client(peer.ip(), &headers);
    if !s.guard.request(client, 1) {
        reject(&s, "budget");
        return slow_down_http();
    }
    let engine = s.engine.clone();
    let last = tokio::task::spawn_blocking(move || engine.last_ledger_age())
        .await
        .unwrap_or_else(|e| Err(internal(e)));
    let (status, body) = health_answer(last.ok());
    (
        status,
        [
            (axum::http::header::CONTENT_TYPE, "application/json"),
            (axum::http::header::CACHE_CONTROL, "no-store"),
        ],
        body.to_string(),
    )
        .into_response()
}

fn health_answer(last: Option<(u32, i64)>) -> (axum::http::StatusCode, Value) {
    use axum::http::StatusCode;
    match last {
        Some((ledger, age)) if age <= HEALTHY_AGE => (
            StatusCode::OK,
            json!({"status": "ok", "ledger": ledger, "age": age}),
        ),
        Some((ledger, age)) => (
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"status": "lagging", "ledger": ledger, "age": age}),
        ),
        None => (
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"status": "noLedger"}),
        ),
    }
}

fn start_guard(config: GuardConfig) -> Arc<Guard> {
    let guard = Arc::new(Guard::new(config));
    if let Some(every) = guard.sweep_every() {
        let g = guard.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(every).await;
                g.sweep();
            }
        });
    }
    guard
}

fn routes(shared: Shared) -> Router {
    Router::new()
        .route("/", get(ws_upgrade).post(http_rpc))
        .route("/health", get(health))
        .with_state(shared)
}

/// Lets a page of any site read the public door's answers from a browser (CORS).
///
/// Only for the public door: what it serves is public, and it takes no cookies,
/// credentials or submissions. The own door never gets this, or any site open in
/// a browser that can reach it could call it.
///
/// The header goes on every answer, refusals included: without it a page can't
/// tell `slowDown` from a network failure. A preflight reads nothing and costs
/// less to answer than to refuse, so it isn't charged to the client.
fn open_to_browsers(routes: Router) -> Router {
    use axum::http::{HeaderValue, StatusCode, header};
    async fn preflight() -> impl IntoResponse {
        (
            StatusCode::NO_CONTENT,
            [
                (header::ACCESS_CONTROL_ALLOW_METHODS, "GET, POST, OPTIONS"),
                (header::ACCESS_CONTROL_ALLOW_HEADERS, "*"),
                (header::ACCESS_CONTROL_MAX_AGE, "86400"),
            ],
        )
    }
    routes
        .route("/", options(preflight))
        .route("/health", options(preflight))
        .layer(axum::middleware::map_response(
            |mut response: Response| async move {
                response.headers_mut().insert(
                    header::ACCESS_CONTROL_ALLOW_ORIGIN,
                    HeaderValue::from_static("*"),
                );
                response
            },
        ))
}

/// The routes of `--api-addr` and of the public listeners, over one set of
/// subscriptions, which starts publishing here.
fn apps(
    engine: Arc<Engine>,
    forwarder: Option<Arc<Forwarder>>,
    metrics: metrics::Shared,
    config: ServeConfig,
    streams: Option<crate::confirm::NodeStreams>,
) -> (Router, Option<Router>) {
    let shared = Shared {
        readers: Arc::default(),
        engine,
        inflight: Arc::new(Semaphore::new(MAX_INFLIGHT)),
        proofs: Arc::new(Semaphore::new(MAX_PROOFS)),
        forwards: Arc::new(Semaphore::new(MAX_FORWARDS)),
        cache: Arc::new(std::sync::Mutex::new(std::collections::VecDeque::new())),
        forwarder,
        hub: Arc::new(Hub::default()),
        metrics,
        guard: start_guard(config.own_limits),
        forward_submissions: config.forward_submissions,
        public: None,
    };
    tokio::spawn(subs::run(shared.engine.clone(), shared.hub.clone()));
    if let Some(s) = streams {
        tokio::spawn(subs::forward_streams(shared.hub.clone(), s.subscribe()));
    }
    let public = config.public.map(|p| {
        let public = Shared {
            readers: Arc::default(),
            inflight: Arc::new(Semaphore::new(p.max_inflight)),
            proofs: Arc::new(Semaphore::new(p.max_proofs)),
            forwards: Arc::new(Semaphore::new(p.max_forwards)),
            guard: start_guard(p.limits),
            forward_submissions: false,
            public: Some(Public {
                own_inflight: shared.inflight.clone(),
                sessions: Arc::new(Semaphore::new(p.max_sessions)),
                max_accounts: p.max_accounts,
                old_state: p.old_state,
            }),
            ..shared.clone()
        };
        tokio::spawn(sample_public(
            public.clone(),
            p.max_inflight,
            p.max_proofs,
            p.max_forwards,
            p.max_sessions,
        ));
        open_to_browsers(routes(public).layer(DefaultBodyLimit::max(PUBLIC_MESSAGE)))
    });
    tokio::spawn(sample(shared.clone()));
    (routes(shared), public)
}

/// Every few seconds, how much of the public listeners' budgets is in use.
async fn sample_public(
    s: Shared,
    max_inflight: usize,
    max_proofs: usize,
    max_forwards: usize,
    max_sessions: usize,
) {
    loop {
        {
            let free = s
                .public
                .as_ref()
                .map_or(max_sessions, |p| p.sessions.available_permits());
            let mut m = lock(&s.metrics);
            m.api.public_inflight = (max_inflight - s.inflight.available_permits()) as u64;
            m.api.public_inflight_proofs = (max_proofs - s.proofs.available_permits()) as u64;
            m.api.public_inflight_forwards = (max_forwards - s.forwards.available_permits()) as u64;
            m.api.public_sessions = (max_sessions - free) as u64;
        }
        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
    }
}

/// Every few seconds, what is happening now: requests in progress and
/// subscriptions.
async fn sample(s: Shared) {
    loop {
        let h = s.hub.stats();
        {
            let mut m = lock(&s.metrics);
            m.api.inflight = (MAX_INFLIGHT - s.inflight.available_permits()) as u64;
            m.api.inflight_proofs = (MAX_PROOFS - s.proofs.available_permits()) as u64;
            m.api.inflight_forwards = (MAX_FORWARDS - s.forwards.available_permits()) as u64;
            m.api.subscribers = [
                ("ledger", h.ledger),
                ("transactions", h.transactions),
                ("book_changes", h.book_changes),
                ("validations", h.validations),
                ("manifests", h.manifests),
                ("accounts", h.account_sessions),
            ]
            .into_iter()
            .collect();
            m.api.subscribed_accounts = h.accounts;
            m.api.ws_dropped = h.dropped;
        }
        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
    }
}

/// Listens on every address in `addrs` for the life of the process, with one
/// set of subscriptions behind them all. An address that can't be bound is
/// retried on its own: ingestion matters more than the API, and an address
/// still held by the server being replaced is taken over once it is freed.
pub async fn serve(
    addrs: Vec<SocketAddr>,
    engine: Arc<Engine>,
    forwarder: Option<Arc<Forwarder>>,
    metrics: metrics::Shared,
    config: ServeConfig,
    streams: Option<crate::confirm::NodeStreams>,
) {
    let public_addrs = config
        .public
        .as_ref()
        .map_or_else(Vec::new, |p| p.addrs.clone());
    let (own, public) = apps(engine, forwarder, metrics, config, streams);
    let mut listeners: Vec<(SocketAddr, Router)> =
        addrs.into_iter().map(|a| (a, own.clone())).collect();
    if let Some(public) = public {
        listeners.extend(public_addrs.into_iter().map(|a| (a, public.clone())));
    }
    for (addr, app) in listeners {
        tokio::spawn(async move {
            loop {
                match tokio::net::TcpListener::bind(addr).await {
                    Ok(listener) => {
                        info!("API at http://{addr}/ and ws://{addr}/");
                        let svc = app
                            .clone()
                            .into_make_service_with_connect_info::<SocketAddr>();
                        if let Err(e) = axum::serve(listener, svc).await {
                            warn!("API: {e}");
                        }
                    }
                    Err(e) => warn!("API: cannot listen on {addr}: {e}; retrying in 10 s"),
                }
                tokio::time::sleep(std::time::Duration::from_secs(10)).await;
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::StreamExt;
    use tokio_tungstenite::tungstenite::Message as Client;
    use tokio_tungstenite::tungstenite::protocol::CloseFrame;
    use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;

    /// Starts a router on a free port.
    async fn listen(routes: Router) -> SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let svc = routes.into_make_service_with_connect_info::<SocketAddr>();
        tokio::spawn(async move { axum::serve(listener, svc).await });
        addr
    }

    fn public_config() -> PublicConfig {
        PublicConfig {
            addrs: Vec::new(),
            limits: GuardConfig {
                max_requests: Some(1000),
                sweep: std::time::Duration::from_secs(3600),
                ..GuardConfig::default()
            },
            max_inflight: 2,
            max_proofs: 1,
            max_forwards: 1,
            max_sessions: 1,
            max_accounts: 1,
            old_state: false,
        }
    }

    /// HTTP status and body of one JSON-RPC request.
    async fn post(addr: SocketAddr, body: String) -> (u16, String) {
        tokio::task::spawn_blocking(move || {
            let agent: ureq::Agent = ureq::Agent::config_builder()
                .http_status_as_error(false)
                .build()
                .into();
            let mut r = agent.post(&format!("http://{addr}/")).send(body).unwrap();
            (r.status().as_u16(), r.body_mut().read_to_string().unwrap())
        })
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn the_public_door_has_its_own_slots_and_steps_aside() {
        let dir = tempfile::tempdir().unwrap();
        let shared = Shared {
            readers: Arc::default(),
            engine: Arc::new(test_engine(dir.path())),
            inflight: Arc::new(Semaphore::new(MAX_INFLIGHT)),
            proofs: Arc::new(Semaphore::new(MAX_PROOFS)),
            forwards: Arc::new(Semaphore::new(MAX_FORWARDS)),
            cache: Default::default(),
            forwarder: None,
            hub: Default::default(),
            metrics: Default::default(),
            guard: Arc::new(Guard::default()),
            forward_submissions: false,
            public: None,
        };
        let public = Shared {
            readers: Arc::default(),
            inflight: Arc::new(Semaphore::new(2)),
            public: Some(Public {
                own_inflight: shared.inflight.clone(),
                sessions: Arc::new(Semaphore::new(1)),
                max_accounts: 1,
                old_state: false,
            }),
            ..shared.clone()
        };
        // Filling the public slots leaves our own untouched.
        let held: Vec<_> = (0..2)
            .map(|_| public.inflight.clone().try_acquire_owned().unwrap())
            .collect();
        assert_eq!(shared.inflight.available_permits(), MAX_INFLIGHT);
        let t = Instant::now();
        let e = public.slot(&public.inflight).await.unwrap_err();
        assert_eq!(e.error, "tooBusy");
        assert!(t.elapsed() < QUEUE_WAIT);
        assert!(shared.slot(&shared.inflight).await.is_ok());
        drop(held);
        // With our own slots running out, the public door refuses at once.
        assert!(public.slot(&public.inflight).await.is_ok());
        let busy: Vec<_> = (0..=MAX_INFLIGHT - OWN_HEADROOM)
            .map(|_| shared.inflight.clone().try_acquire_owned().unwrap())
            .collect();
        let t = Instant::now();
        assert_eq!(
            public.slot(&public.inflight).await.unwrap_err().error,
            "tooBusy"
        );
        assert!(t.elapsed() < std::time::Duration::from_millis(100));
        assert!(shared.slot(&shared.inflight).await.is_ok());
        drop(busy);
    }

    #[tokio::test]
    async fn submissions_stay_off_the_public_door_and_off_by_default() {
        let dir = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        let forwarder = Arc::new(Forwarder::new(
            vec!["http://127.0.0.1:1".into()],
            std::time::Duration::from_secs(1),
        ));
        let config = ServeConfig {
            forward_submissions: true,
            public: Some(public_config()),
            ..ServeConfig::default()
        };
        let (own, public) = apps(
            Arc::new(test_engine(dir.path())),
            Some(forwarder.clone()),
            metrics::Shared::default(),
            config,
            None,
        );
        let own = listen(own).await;
        let public = listen(public.unwrap()).await;
        let submit = r#"{"method":"submit","params":[{"tx_blob":"00"}]}"#.to_owned();
        let (_, on_public) = post(public, submit.clone()).await;
        assert!(
            on_public.contains(r#""error":"notSupported""#),
            "{on_public}"
        );
        let path = r#"{"method":"ripple_path_find","params":[{"ledger_index":"current"}]}"#;
        let (_, on_public) = post(public, path.to_owned()).await;
        assert!(
            on_public.contains(r#""error":"notSupported""#),
            "{on_public}"
        );
        // On our own door it goes to the node, which is down here.
        let (_, on_own) = post(own, submit.clone()).await;
        assert!(on_own.contains(r#""error":"failedToForward""#), "{on_own}");
        let secret = r#"{"method":"submit","params":[{"tx_blob":"00","secret":"s"}]}"#;
        let (_, refused) = post(own, secret.to_owned()).await;
        assert!(refused.contains("signingNotSupported"), "{refused}");
        // Not turned on: as if the method didn't exist.
        let (off, _) = apps(
            Arc::new(test_engine(other.path())),
            Some(forwarder),
            metrics::Shared::default(),
            ServeConfig::default(),
            None,
        );
        let (_, unknown) = post(listen(off).await, submit).await;
        assert!(unknown.contains(r#""error":"unknownCmd""#), "{unknown}");
    }

    #[tokio::test]
    async fn browsers_may_call_the_public_door_and_not_ours() {
        /// Status and headers, in lower case, of one raw request.
        async fn head(addr: SocketAddr, request: &str) -> String {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
            c.write_all(request.as_bytes()).await.unwrap();
            let mut answer = String::new();
            c.read_to_string(&mut answer).await.unwrap();
            let (head, _) = answer.split_once("\r\n\r\n").unwrap();
            head.to_lowercase()
        }
        const PREFLIGHT: &str = "OPTIONS / HTTP/1.1\r\nHost: a\r\nOrigin: https://a.example\r\n\
            Access-Control-Request-Method: POST\r\n\
            Access-Control-Request-Headers: content-type\r\nConnection: close\r\n\r\n";
        const GARBAGE: &str = "POST / HTTP/1.1\r\nHost: a\r\nOrigin: https://a.example\r\n\
            Content-Length: 1\r\nConnection: close\r\n\r\nx";
        const ANY: &str = "access-control-allow-origin: *";
        let dir = tempfile::tempdir().unwrap();
        let mut public = public_config();
        public.limits.max_requests = Some(1);
        let (own, public) = apps(
            Arc::new(test_engine(dir.path())),
            None,
            metrics::Shared::default(),
            ServeConfig {
                public: Some(public),
                ..ServeConfig::default()
            },
            None,
        );
        let (own, public) = (listen(own).await, listen(public.unwrap()).await);
        // Preflights don't use up the client's one request.
        for request in [PREFLIGHT, &PREFLIGHT.replace("/ HTTP", "/health HTTP")] {
            let h = head(public, request).await;
            assert!(h.starts_with("http/1.1 204"), "{h}");
            assert!(h.contains(ANY), "{h}");
            assert!(h.contains("access-control-allow-methods: get, post"), "{h}");
            assert!(h.contains("access-control-allow-headers: *"), "{h}");
        }
        // An error and a refusal can be read by the page too.
        for status in ["400", "503"] {
            let h = head(public, GARBAGE).await;
            assert!(h.starts_with(&format!("http/1.1 {status}")), "{h}");
            assert!(h.contains(ANY), "{h}");
        }
        for request in [PREFLIGHT, GARBAGE] {
            let h = head(own, request).await;
            assert!(!h.contains("access-control"), "{h}");
        }
    }

    #[tokio::test]
    async fn the_public_door_caps_sessions_and_accounts() {
        let dir = tempfile::tempdir().unwrap();
        let config = ServeConfig {
            public: Some(public_config()),
            ..ServeConfig::default()
        };
        let (_, public) = apps(
            Arc::new(test_engine(dir.path())),
            None,
            metrics::Shared::default(),
            config,
            None,
        );
        let addr = listen(public.unwrap()).await;
        let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/"))
            .await
            .unwrap();
        // The only session is taken.
        assert!(
            tokio_tungstenite::connect_async(format!("ws://{addr}/"))
                .await
                .is_err()
        );
        let subscribe = serde_json::json!({
            "command": "subscribe",
            "accounts": ["rrrrrrrrrrrrrrrrrrrrrhoLvTp", "rrrrrrrrrrrrrrrrrrrrBZbvji"],
        });
        ws.send(Client::Text(subscribe.to_string().into()))
            .await
            .unwrap();
        let Some(Ok(Client::Text(reply))) = ws.next().await else {
            panic!("no reply");
        };
        assert!(reply.contains("accountsTooMany"), "{reply}");
    }

    #[test]
    fn health_reports_a_server_that_stopped_advancing() {
        use axum::http::StatusCode;
        assert_eq!(health_answer(Some((5, 3))).0, StatusCode::OK);
        assert_eq!(health_answer(Some((5, HEALTHY_AGE))).0, StatusCode::OK);
        let (status, body) = health_answer(Some((5, HEALTHY_AGE + 1)));
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body["status"], "lagging");
        assert_eq!(health_answer(None).0, StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn health_on_an_empty_server_is_503() {
        let dir = tempfile::tempdir().unwrap();
        let (own, _) = apps(
            Arc::new(test_engine(dir.path())),
            None,
            metrics::Shared::default(),
            ServeConfig::default(),
            None,
        );
        let addr = listen(own).await;
        let got = tokio::task::spawn_blocking(move || {
            let agent: ureq::Agent = ureq::Agent::config_builder()
                .http_status_as_error(false)
                .build()
                .into();
            let mut r = agent.get(&format!("http://{addr}/health")).call().unwrap();
            (r.status().as_u16(), r.body_mut().read_to_string().unwrap())
        })
        .await
        .unwrap();
        assert_eq!(got.0, 503);
        assert!(got.1.contains("noLedger"), "{}", got.1);
    }

    fn test_engine(dir: &std::path::Path) -> Engine {
        Engine {
            state: Arc::new(crate::state::StateStore::open(&dir.join("state")).unwrap()),
            blocks: crate::history::HistoryReader::open(&dir.join("history")).unwrap(),
            network_id: 0,
            started: Instant::now(),
            confirmer: None,
            quorum: Default::default(),
        }
    }

    #[tokio::test]
    async fn a_client_over_its_budget_gets_slow_down() {
        let dir = tempfile::tempdir().unwrap();
        let metrics = metrics::Shared::default();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let guard = GuardConfig {
            max_requests: Some(2),
            sweep: std::time::Duration::from_secs(3600),
            ..GuardConfig::default()
        };
        let config = ServeConfig {
            own_limits: guard,
            ..ServeConfig::default()
        };
        let routes = apps(
            Arc::new(test_engine(dir.path())),
            None,
            metrics.clone(),
            config,
            None,
        )
        .0
        .into_make_service_with_connect_info::<SocketAddr>();
        tokio::spawn(async move { axum::serve(listener, routes).await });
        let got = tokio::task::spawn_blocking(move || {
            let agent: ureq::Agent = ureq::Agent::config_builder()
                .http_status_as_error(false)
                .build()
                .into();
            (0..3)
                .map(|_| {
                    let mut r = agent
                        .post(&format!("http://{addr}/"))
                        .send(r#"{"method":"ping"}"#)
                        .unwrap();
                    let cache = r
                        .headers()
                        .get("cache-control")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_owned();
                    (
                        r.status().as_u16(),
                        cache,
                        r.body_mut().read_to_string().unwrap(),
                    )
                })
                .collect::<Vec<_>>()
        })
        .await
        .unwrap();
        assert_eq!((got[0].0, got[0].1.as_str()), (200, "no-store"));
        assert_eq!(got[1].0, 200);
        assert_eq!(got[2].0, 503);
        assert!(got[2].2.contains(r#""error":"slowDown""#), "{}", got[2].2);
        assert_eq!(
            lock(&metrics)
                .api
                .requests
                .get(&("http", "ping".into(), "slowDown".into())),
            Some(&1)
        );
    }

    #[test]
    fn http_params_borrow_only_the_first_object() {
        for p in [
            Value::Null,
            json!(""),
            json!([]),
            json!([null]),
            json!([""]),
        ] {
            assert!(params_of(Some(&p)).unwrap().is_empty());
        }
        let p = json!([{"n":1}, {"n":2}]);
        assert!(std::ptr::eq(
            params_of(Some(&p)).unwrap(),
            p[0].as_object().unwrap()
        ));
        assert_eq!(params_of(Some(&p[0])), params_of(Some(&p)));
        for p in [json!(1), json!([[]]), json!(["bad"]), json!(false)] {
            assert_eq!(params_of(Some(&p)).unwrap_err(), bad_syntax());
        }
    }

    #[test]
    fn only_answers_that_cannot_change_are_cacheable() {
        let ok = Ok(Reply::Own(Map::new()));
        let p = |v: Value| v.as_object().cloned().unwrap();
        assert!(immutable("tx", &Map::new(), &ok));
        assert!(immutable("ledger", &p(json!({"ledger_index": 5})), &ok));
        assert!(immutable(
            "account_info",
            &p(json!({"ledger_index": "5"})),
            &ok
        ));
        assert!(immutable(
            "ledger_entry",
            &p(json!({"ledger_hash": "AB"})),
            &ok
        ));
        assert!(!immutable(
            "ledger",
            &p(json!({"ledger_index": "validated"})),
            &ok
        ));
        assert!(!immutable("account_info", &Map::new(), &ok));
        assert!(!immutable(
            "server_info",
            &p(json!({"ledger_index": 5})),
            &ok
        ));
        assert!(!immutable("tx", &Map::new(), &Err(slow_down())));
        let fwd = Ok(Reply::Forwarded(Map::new()));
        assert!(!immutable("ledger", &p(json!({"ledger_index": 5})), &fwd));
        // A range bound can reach the moving tip whatever ledger is named.
        for bound in ["ledger_index_min", "ledger_index_max"] {
            assert!(!immutable(
                "account_tx",
                &p(json!({"ledger_index": 5, bound: -1})),
                &ok
            ));
        }
        assert!(immutable("account_tx", &p(json!({"ledger_index": 5})), &ok));
    }

    #[test]
    fn only_known_methods_are_metric_labels() {
        let dir = tempfile::tempdir().unwrap();
        let engine = test_engine(dir.path());
        // The list follows `Engine::handle`: none of its names is unknown there.
        for m in OWN_METHODS {
            if matches!(*m, "subscribe" | "unsubscribe") {
                continue;
            }
            let unknown = engine
                .handle(m, &Map::new())
                .is_err_and(|e| e.error == "unknownCmd");
            assert!(!unknown, "{m}");
            assert!(known_method(m), "{m}");
        }
        for m in ["subscribe", "fee", "book_offers", "submit", "simulate"] {
            assert!(known_method(m), "{m}");
        }
        for m in ["", "nope", "account_inf", "server_info2", "ACCOUNT_INFO"] {
            assert!(!known_method(m), "{m}");
        }
    }

    #[tokio::test]
    async fn a_made_up_method_is_counted_as_other_whatever_the_error() {
        let dir = tempfile::tempdir().unwrap();
        let metrics = metrics::Shared::default();
        let (own, _) = apps(
            Arc::new(test_engine(dir.path())),
            None,
            metrics.clone(),
            ServeConfig::default(),
            None,
        );
        let addr = listen(own).await;
        let body = r#"{"method":"made_up","params":[{"api_version":9}]}"#;
        let (_, reply) = post(addr, body.to_owned()).await;
        assert!(reply.contains("invalid_API_version"), "{reply}");
        let m = lock(&metrics);
        assert!(
            m.api
                .requests
                .keys()
                .all(|(_, method, _)| method == "other")
        );
        assert_eq!(m.api.requests.len(), 1);
    }

    #[test]
    fn public_sessions_expire_when_idle_or_silent() {
        use std::time::Duration;
        let s = Duration::from_secs;
        // No subscription: a request now and then keeps the session.
        assert!(!session_expired(s(10), s(10), false));
        assert!(session_expired(PUBLIC_IDLE, s(1), false));
        // Subscribed: no requests are needed, but the client must be alive.
        assert!(!session_expired(PUBLIC_IDLE * 10, s(1), true));
        assert!(session_expired(PUBLIC_IDLE * 10, PUBLIC_SILENT, true));
    }

    #[test]
    fn only_the_start_of_garbage_is_echoed() {
        assert_eq!(echo_prefix("abc"), "abc");
        let long = "\u{e9}".repeat(ECHO_MAX + 50);
        let cut = echo_prefix(&long);
        assert_eq!(cut.chars().count(), ECHO_MAX);
    }

    #[tokio::test]
    async fn garbage_over_websocket_is_charged_and_not_echoed_whole() {
        let dir = tempfile::tempdir().unwrap();
        let config = ServeConfig {
            own_limits: GuardConfig {
                max_requests: Some(1),
                sweep: std::time::Duration::from_secs(3600),
                ..GuardConfig::default()
            },
            ..ServeConfig::default()
        };
        let (own, _) = apps(
            Arc::new(test_engine(dir.path())),
            None,
            metrics::Shared::default(),
            config,
            None,
        );
        let addr = listen(own).await;
        let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/"))
            .await
            .unwrap();
        let garbage = "x".repeat(10_000);
        ws.send(Client::Text(garbage.clone().into())).await.unwrap();
        let Some(Ok(Client::Text(reply))) = ws.next().await else {
            panic!("no reply");
        };
        assert!(reply.contains("badSyntax"), "{reply}");
        assert!(reply.len() < 1000, "{}", reply.len());
        // The budget of one request is spent: the next one is refused.
        ws.send(Client::Text(garbage.into())).await.unwrap();
        let Some(Ok(Client::Text(reply))) = ws.next().await else {
            panic!("no reply");
        };
        assert!(reply.contains("slowDown"), "{reply}");
    }

    #[tokio::test]
    async fn garbage_over_http_is_charged() {
        let dir = tempfile::tempdir().unwrap();
        let config = ServeConfig {
            own_limits: GuardConfig {
                max_requests: Some(1),
                sweep: std::time::Duration::from_secs(3600),
                ..GuardConfig::default()
            },
            ..ServeConfig::default()
        };
        let (own, _) = apps(
            Arc::new(test_engine(dir.path())),
            None,
            metrics::Shared::default(),
            config,
            None,
        );
        let addr = listen(own).await;
        assert_eq!(post(addr, "[1]".to_owned()).await.0, 400);
        assert_eq!(post(addr, "nope".to_owned()).await.0, 503);
    }

    #[tokio::test]
    async fn a_client_close_is_answered_and_requests_are_counted() {
        let dir = tempfile::tempdir().unwrap();
        let engine = Engine {
            state: Arc::new(crate::state::StateStore::open(&dir.path().join("state")).unwrap()),
            blocks: crate::history::HistoryReader::open(&dir.path().join("history")).unwrap(),
            network_id: 0,
            started: Instant::now(),
            confirmer: None,
            quorum: Default::default(),
        };
        let metrics = metrics::Shared::default();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let routes = apps(
            Arc::new(engine),
            None,
            metrics.clone(),
            ServeConfig::default(),
            None,
        )
        .0
        .into_make_service_with_connect_info::<SocketAddr>();
        tokio::spawn(async move { axum::serve(listener, routes).await });
        let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/"))
            .await
            .unwrap();
        ws.send(Client::Text(r#"{"command":"ping","id":1}"#.into()))
            .await
            .unwrap();
        let Some(Ok(Client::Text(reply))) = ws.next().await else {
            panic!("no reply to ping");
        };
        assert!(reply.contains(r#""status":"success""#), "{reply}");
        // xrpl.js closes with 4000 and reconnects unless the same code comes back.
        ws.send(Client::Close(Some(CloseFrame {
            code: CloseCode::Library(4000),
            reason: "".into(),
        })))
        .await
        .unwrap();
        match ws.next().await {
            Some(Ok(Client::Close(Some(f)))) => assert_eq!(f.code, CloseCode::Library(4000)),
            other => panic!("expected a close reply, got {other:?}"),
        }
        for _ in 0..100 {
            if lock(&metrics).api.ws_sessions == 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let m = lock(&metrics);
        assert_eq!((m.api.ws_sessions, m.api.ws_sessions_total), (0, 1));
        assert_eq!(
            m.api.requests.get(&("ws", "ping".into(), "success".into())),
            Some(&1)
        );
    }
}
