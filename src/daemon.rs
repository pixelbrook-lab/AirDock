//! AirDock 单二进制统一守护进程（彻底取代 `service.py` + `launcher.py` + `local_server.py`）。
//!
//! 单一 `procd` 实例、单一 `axum` 端口（默认 UCI `bind:8787`）：
//! - 直接聚合输出 `/api/state` 与内嵌中文单页，消除 `8787 -> 8788` 双跳；
//! - 内置按需本地 KVM ADI（空闲 30 秒自动关闭 QEMU）；
//! - 完整支持 Apple 2FA 登录、事件驱动自动续签、无线 IPA 队列、描述文件备份与 WireGuard 设备发现；
//! - 预置 `PUT /api/ipa/jobs/{id}/chunks` 原生二进制流式分片通道（绑定一次性 Upload Ticket）。

use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::{
    body::Bytes,
    extract::{ConnectInfo, DefaultBodyLimit, Path as AxumPath, Query, Request, State},
    http::{header, HeaderMap, HeaderValue, Method, StatusCode},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{get, post, put},
    Json, Router,
};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::adi_local::LocalAdiMachine;
use crate::apple::{self, TfaChannel};
use crate::config::{
    acquire_singleton_lock, generate_random_token, now_f64, now_secs, save_jit_token, DaemonConfig,
};
use crate::events::RouterEvents;
use crate::jit::{self, JitLaunchRequest};
use crate::phone::ConnectOptions;
use crate::queue::{InstallQueue, QueueError};
use crate::scheduler::PresenceScheduler;
use crate::PAIRING_FILE;

const AIRDOCK_HTML: &str = include_str!("web/airdock.html");

#[derive(Default, Clone)]
struct LoginState {
    phase: &'static str,
    message: String,
}

struct DaemonState {
    cfg: DaemonConfig,
    queue: Arc<InstallQueue>,
    scheduler: Arc<PresenceScheduler>,
    events: Arc<RouterEvents>,
    adi: Option<Arc<LocalAdiMachine>>,
    tfa: Arc<TfaChannel>,
    login_busy: AtomicBool,
    login: Mutex<LoginState>,
    jit_token: Mutex<Option<String>>,
    jit_busy: AtomicBool,
    jit_last: Mutex<Option<Value>>,
}

pub async fn run(cfg: DaemonConfig) -> Result<(), String> {
    if !cfg.enabled {
        println!("AirDock is disabled in UCI configuration.");
        return Ok(());
    }
    if cfg.web_pin.is_none() && !cfg.bind.ip().is_loopback() {
        return Err("web_pin is required when binding to a non-loopback address".into());
    }
    if let Some(ref p) = cfg.web_pin {
        if p.chars().count() < 4 {
            return Err("web_pin must be at least 4 characters".into());
        }
    }

    std::fs::create_dir_all(&cfg.data_dir)
        .map_err(|e| format!("create data dir {}: {e}", cfg.data_dir.display()))?;
    std::env::set_current_dir(&cfg.data_dir)
        .map_err(|e| format!("chdir {}: {e}", cfg.data_dir.display()))?;

    let lock_path = cfg
        .automation_file
        .parent()
        .unwrap_or(&cfg.root_dir)
        .join(".scheduler.lock");
    let _singleton = acquire_singleton_lock(&lock_path)?;

    // 若启用本地 KVM ADI 且运行时存在，进程内托管 127.0.0.1:8791，保持 provider_url 与旧会话 100% 兼容
    let adi = if cfg.local_adi_enabled && cfg.adi_runtime.join("runtime-manifest.json").is_file() {
        let machine = LocalAdiMachine::open(&cfg.data_dir, &cfg.adi_runtime)?;
        crate::adi_local::spawn_loopback_server(machine.clone(), cfg.adi_port).await?;
        Some(machine)
    } else {
        None
    };

    let activity_lock = Arc::new(tokio::sync::Mutex::new(()));
    let queue = InstallQueue::open(&cfg.data_dir, activity_lock);
    let scheduler = PresenceScheduler::open(
        &cfg.automation_file,
        &cfg.data_dir,
        queue.clone(),
        cfg.phone,
    );
    scheduler.spawn_workers();
    queue.auto_jit.spawn(queue.clone(), cfg.ddi_dir.clone());

    let events = RouterEvents::new();
    let sched_ev = scheduler.clone();
    events.start(move |ev| {
        sched_ev.on_router_event(ev);
    });

    let state = Arc::new(DaemonState {
        cfg: cfg.clone(),
        queue,
        scheduler,
        events: events.clone(),
        adi: adi.clone(),
        tfa: Arc::new(TfaChannel::default()),
        login_busy: AtomicBool::new(false),
        login: Mutex::new(LoginState::default()),
        jit_token: Mutex::new(cfg.jit_token.clone()),
        jit_busy: AtomicBool::new(false),
        jit_last: Mutex::new(None),
    });

    let stream_router = Router::new()
        .route("/api/ipa/jobs/{id}/chunks", put(handle_stream_chunk))
        .route(
            "/airdock-stream/api/ipa/jobs/{id}/chunks",
            put(handle_stream_chunk),
        )
        .layer(DefaultBodyLimit::max(32 * 1024 * 1024));

    let app = Router::new()
        .route("/", get(handle_index))
        .route("/api/state", get(handle_state))
        .route("/api/check", post(handle_check))
        .route("/api/renew", post(handle_renew))
        .route("/api/login", post(handle_login))
        .route("/api/login/code", post(handle_login_code))
        .route("/api/login/resend", post(handle_login_resend))
        .route("/api/automation/settings", post(handle_automation_settings))
        .route("/api/automation/run", post(handle_automation_run))
        .route("/api/manager/{*tail}", post(handle_manager_action))
        .route("/api/network/{*tail}", post(handle_network_action))
        .route("/api/jit/launch", post(handle_jit_launch))
        .route("/api/jit/ddi-fetch", post(handle_jit_ddi_fetch))
        .route("/api/jit/token", post(handle_jit_token))
        .route("/api/jit/auto-settings", post(handle_auto_settings))
        .route("/api/jit/auto", post(handle_auto_open))
        .merge(stream_router)
        .layer(middleware::from_fn_with_state(state.clone(), auth_guard))
        .with_state(state.clone());

    let listener = tokio::net::TcpListener::bind(cfg.bind)
        .await
        .map_err(|e| format!("failed to bind {}: {e}", cfg.bind))?;
    println!(
        "AirDock {} listening on http://{} (data: {}, local-adi: {}, ddi-ready: {})",
        env!("CARGO_PKG_VERSION"),
        cfg.bind,
        cfg.data_dir.display(),
        adi.is_some(),
        jit::is_cryptex_ddi_ready(&cfg.ddi_dir)
    );

    let shutdown = async move {
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
        events.stop();
        if let Some(ref m) = adi {
            m.shutdown();
        }
    };

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown)
    .await
    .map_err(|e| format!("server error: {e}"))
}

fn is_private_or_vpn_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || (o[0] == 100 && (o[1] & 0xc0) == 64) // RFC 6598 CGNAT / VPN
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_private_or_vpn_ip(IpAddr::V4(v4));
            }
            let seg0 = v6.segments()[0];
            v6.is_loopback() || (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xffc0) == 0xfe80
        }
    }
}

fn const_time_eq(a: &str, b: &str) -> bool {
    let mut diff = a.len() ^ b.len();
    for i in 0..a.len().max(b.len()) {
        let ba = a.as_bytes().get(i).copied().unwrap_or(0);
        let bb = b.as_bytes().get(i).copied().unwrap_or(0);
        diff |= (ba ^ bb) as usize;
    }
    diff == 0
}

fn extract_stream_chunk_job_id(path: &str) -> Option<&str> {
    let rest = path
        .strip_prefix("/api/ipa/jobs/")
        .or_else(|| path.strip_prefix("/airdock-stream/api/ipa/jobs/"))?;
    let id = rest.strip_suffix("/chunks")?;
    if !id.is_empty() && !id.contains('/') {
        Some(id)
    } else {
        None
    }
}

async fn auth_guard(State(st): State<Arc<DaemonState>>, mut req: Request, next: Next) -> Response {
    let stream_job_id = if req.method() == Method::PUT {
        extract_stream_chunk_job_id(req.uri().path()).map(str::to_string)
    } else {
        None
    };

    let jit_token_hdr = if req.method() == Method::POST && req.uri().path() == "/api/jit/launch" {
        req.headers()
            .get("x-jit-token")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    } else {
        None
    };

    if req.method() == Method::POST && req.uri().path() == "/api/jit/auto" {
        let allowed = req
            .extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .is_some_and(|ci| is_private_or_vpn_ip(ci.0.ip()));
        if !allowed {
            return (StatusCode::FORBIDDEN, "LAN or VPN required").into_response();
        }
        let grant = req
            .headers()
            .get("x-airdock-auto-token")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| st.queue.auto_jit.authorize(s.trim()));
        let Some(grant) = grant else {
            tokio::time::sleep(Duration::from_millis(500)).await;
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({"error":"自动化令牌无效或已关闭"})),
            )
                .into_response();
        };
        req.extensions_mut().insert(grant);
    } else if let Some(job_id) = stream_job_id {
        // 二进制流式分片走绑定单次 Job 的一次性 Upload Ticket，无需暴露 Basic 密码至反代流
        let ticket = req
            .headers()
            .get("x-upload-ticket")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !st.queue.verify_upload_ticket(ticket, &job_id) {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({"error": "上传凭据无效或已过期"})),
            )
                .into_response();
        }
    } else if let Some(provided) = jit_token_hdr {
        // iPad 快捷指令免密直连模式：仅允许内网/WireGuard 源 IP 且常时间校验 16+ 位独立令牌
        let peer_ok = req
            .extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .is_some_and(|ci| is_private_or_vpn_ip(ci.0.ip()));
        if !peer_ok {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({"error": "JIT 令牌仅允许内网或 WireGuard VPN 访问"})),
            )
                .into_response();
        }
        let expected = st
            .jit_token
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let valid = expected
            .as_deref()
            .filter(|t| t.len() >= 16)
            .is_some_and(|t| const_time_eq(&provided, t));
        if !valid {
            tokio::time::sleep(Duration::from_millis(500)).await;
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({"error": "JIT 令牌无效或尚未在路由器生成"})),
            )
                .into_response();
        }
    } else {
        if st.cfg.web_pin.is_none() && !host_is_local(req.headers()) {
            return (StatusCode::FORBIDDEN, "host not allowed").into_response();
        }
        if let Some(ref pin) = st.cfg.web_pin {
            if !basic_password_ok(req.headers(), pin) {
                tokio::time::sleep(Duration::from_secs(1)).await;
                let mut res = (StatusCode::UNAUTHORIZED, "PIN required").into_response();
                res.headers_mut().insert(
                    header::WWW_AUTHENTICATE,
                    HeaderValue::from_static("Basic realm=\"airdock\""),
                );
                return res;
            }
        }
        if req.method() == Method::POST {
            let xrw = req
                .headers()
                .get("x-requested-with")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if !matches!(xrw, "airdock" | "altkeeper") {
                return (StatusCode::FORBIDDEN, "invalid request header").into_response();
            }
        }
    }

    let mut res = next.run(req).await;
    let h = res.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::X_FRAME_OPTIONS,
        HeaderValue::from_static("SAMEORIGIN"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; connect-src 'self'; style-src 'unsafe-inline'; \
             script-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'",
        ),
    );
    res
}

async fn handle_index() -> Html<&'static str> {
    Html(AIRDOCK_HTML)
}

async fn handle_state(State(st): State<Arc<DaemonState>>) -> Json<Value> {
    let now_u64 = now_secs();
    let now_f = now_f64();
    let account = apple::read_account(&st.cfg.data_dir);
    let pairing = st.cfg.data_dir.join(PAIRING_FILE).is_file();

    let mut automation = st.scheduler.automation_snapshot();
    if let Some(obj) = automation.as_object_mut() {
        obj.insert("events".into(), st.events.public());
    }
    let device_states = st.scheduler.device_states_map();
    let mut manager = st.queue.public(&device_states);
    let network = st.scheduler.network_public();

    let default_id = st.queue.default_device_id();
    let detected = default_id
        .as_deref()
        .and_then(|id| device_states.get(id))
        .cloned()
        .unwrap_or_else(|| json!({}));

    let mut phone = json!({
        "checked_at": Value::Null,
        "checking": false,
        "reachable": Value::Null,
        "address": Value::Null,
        "error": Value::Null,
        "detail": Value::Null,
        "profiles_total": 0,
    });
    let mut apps: Vec<Value> = Vec::new();
    if detected
        .get("last_query")
        .and_then(Value::as_f64)
        .unwrap_or(0.0)
        > 0.0
    {
        let checked = detected
            .get("last_query")
            .and_then(Value::as_f64)
            .unwrap_or(0.);
        let reachable = detected["online"].as_bool().unwrap_or(false);
        let latest = if reachable {
            checked
        } else {
            detected["last_probe"].as_f64().unwrap_or(checked)
        };
        phone["reachable"] = if !(0.0..=300.0).contains(&(now_f - latest)) {
            Value::Null
        } else {
            json!(reachable)
        };
        phone["checked_at"] = detected["last_probe"].clone();
        phone["verified_at"] = detected["last_query"].clone();
        phone["address"] = detected["address"].clone();
        phone["profiles_total"] = detected["profiles_total"].clone();
        phone["error"] = detected["error_code"].clone();
        if let Some(arr) = detected["apps"].as_array() {
            for a in arr {
                let mut item = a.clone();
                let left = a["expires_at"].as_f64().map(|exp| exp - now_f);
                item["days"] = json!(left.map(|s| (s / 86400.).floor() as i64));
                item["level"] = json!(match left {
                    Some(s) if s > 3. * 86400. => "ok",
                    Some(s) if s > 86400. => "soon",
                    _ => "bad",
                });
                apps.push(item);
            }
        }
    }

    if let Some(devices) = manager.get("devices").and_then(Value::as_array).cloned() {
        if let Some(sel) = default_id.as_deref().and_then(|id| {
            devices
                .iter()
                .find(|d| d.get("id").and_then(Value::as_str) == Some(id))
        }) {
            let name = sel
                .get("name")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .or_else(|| sel.get("model").and_then(Value::as_str))
                .unwrap_or("已配对设备");
            let model = sel.get("model").and_then(Value::as_str).unwrap_or("");
            if let Some(dev_obj) = manager.get_mut("device").and_then(Value::as_object_mut) {
                dev_obj.insert("name".into(), json!(name));
                dev_obj.insert("model".into(), json!(model));
            }
        }
    }

    if automation.get("running").and_then(Value::as_bool) == Some(true)
        && (automation.get("trigger").and_then(Value::as_str) == Some("manual")
            || automation
                .get("message")
                .and_then(Value::as_str)
                .is_some_and(|m| m.contains("正在自动续签")))
    {
        let dname = manager["device"]["name"]
            .as_str()
            .unwrap_or("已配对设备")
            .to_string();
        manager["resident_activity"] = json!({
            "name": dname,
            "time": automation.get("last_check").cloned().unwrap_or(json!(now_u64)),
            "message": "正在续签并验证设备上的新签名",
        });
    }

    let job = st
        .queue
        .renewal_job()
        .unwrap_or_else(|| json!({"kind": "", "running": false, "lines": [], "ok": Value::Null}));

    let asking = st.tfa.asking.load(Ordering::SeqCst);
    let login_snap = st.login.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let code_error = st.tfa.last_error.lock().ok().and_then(|e| e.clone());
    let login_phase = if asking {
        "needs_code"
    } else {
        login_snap.phase
    };

    let activity_busy = st.queue.activity_lock.try_lock().is_err();
    let automation_jit = st.queue.auto_jit.snapshot();
    let jit_running = st.jit_busy.load(Ordering::SeqCst)
        || automation_jit["rules"]
            .as_array()
            .is_some_and(|rows| rows.iter().any(|r| r["status"] == "activating"));
    let busy = st.login_busy.load(Ordering::SeqCst)
        || jit_running
        || manager
            .get("busy")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        || st.scheduler.is_busy()
        || activity_busy;
    let jit_token_configured = st
        .jit_token
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_deref()
        .is_some_and(|t| t.len() >= 16);
    let jit_last = st
        .jit_last
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();

    Json(json!({
        "now": now_u64,
        "busy": busy,
        "pairing": pairing,
        "account": {
            "present": account.is_some(),
            "apple_id": account.as_ref().map(|a| a.apple_id.clone()),
            "password_saved": account.as_ref().is_some_and(|a| !a.password.is_empty()),
            "team": account.as_ref().is_some_and(|a| a.team_id.is_some()),
        },
        "phone": phone,
        "apps": apps,
        "job": job,
        "login": {
            "phase": login_phase,
            "message": login_snap.message,
            "code_error": if asking { code_error } else { None },
        },
        "history": [],
        "automation": automation,
        "manager": manager,
        "network": network,
        "jit": {
            "available": true,
            "ddi_ready": jit::is_cryptex_ddi_ready(&st.cfg.ddi_dir),
            "ddi_dir": st.cfg.ddi_dir.join("cryptex").to_string_lossy(),
            "token_configured": jit_token_configured,
            "automation": automation_jit,
            "running": jit_running,
            "last": jit_last,
            "endpoint": format!("http://{}/api/jit/launch", st.cfg.bind),
        },
        "capabilities": {
            "stream_upload": true,
            "increased_memory_limit": true,
            "remote_jit": true,
            "txm_jit": true,
            "local_adi": st.adi.is_some(),
            "single_binary": true,
        },
    }))
}

async fn handle_check(State(st): State<Arc<DaemonState>>) -> (StatusCode, Json<Value>) {
    let res = st.scheduler.queue_now();
    (StatusCode::OK, Json(json!({"ok": true, "automation": res})))
}

async fn handle_renew(
    State(st): State<Arc<DaemonState>>,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    let mode = body.get("mode").and_then(Value::as_str).unwrap_or("due");
    let repair;
    let mode = if mode == "repair" {
        let id = body["bundle"].as_str().unwrap_or("");
        if jit::validate_bundle_id(id).is_err() {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error":"请选择待恢复的应用"})),
            );
        }
        repair = format!("repair:{id}");
        repair.as_str()
    } else if mode.starts_with("repair:") {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error":"补签请求缺少目标"})),
        );
    } else {
        mode
    };
    match st.scheduler.queue_manual(mode) {
        Ok(res) => (StatusCode::OK, Json(json!({"ok": true, "automation": res}))),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({"error": e.message}))),
    }
}

async fn handle_automation_settings(
    State(st): State<Arc<DaemonState>>,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    match st.scheduler.update_settings(&body) {
        Ok(res) => (StatusCode::OK, Json(json!({"ok": true, "automation": res}))),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({"error": e.message}))),
    }
}

async fn handle_automation_run(State(st): State<Arc<DaemonState>>) -> (StatusCode, Json<Value>) {
    let res = st.scheduler.queue_now();
    (StatusCode::OK, Json(json!({"ok": true, "automation": res})))
}

async fn handle_manager_action(
    State(st): State<Arc<DaemonState>>,
    AxumPath(tail): AxumPath<String>,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    let full = format!("/api/manager/{tail}");
    let q = st.queue.clone();
    let res = tokio::task::spawn_blocking(move || q.action(&full, &body)).await;
    match res {
        Ok(Ok(val)) => (StatusCode::OK, Json(json!({"ok": true, "automation": val}))),
        Ok(Err(QueueError { message, .. })) => {
            (StatusCode::BAD_REQUEST, Json(json!({"error": message})))
        }
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "内部任务执行异常"})),
        ),
    }
}

#[derive(Deserialize)]
struct ChunkQuery {
    offset: u64,
}

async fn handle_stream_chunk(
    State(st): State<Arc<DaemonState>>,
    AxumPath(id): AxumPath<String>,
    Query(q): Query<ChunkQuery>,
    body: Bytes,
) -> (StatusCode, Json<Value>) {
    let queue = st.queue.clone();
    let offset = q.offset;
    let res = tokio::task::spawn_blocking(move || queue.chunk_raw(&id, offset, &body)).await;
    match res {
        Ok(Ok(val)) => (StatusCode::OK, Json(json!({"ok": true, "automation": val}))),
        Ok(Err(e)) => (StatusCode::BAD_REQUEST, Json(json!({"error": e.message}))),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "写入分片失败"})),
        ),
    }
}

async fn handle_network_action(
    State(st): State<Arc<DaemonState>>,
    AxumPath(tail): AxumPath<String>,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    let full = format!("/api/network/{tail}");
    match st.scheduler.network_action(&full, &body).await {
        Ok(val) => (StatusCode::OK, Json(json!({"ok": true, "automation": val}))),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({"error": e.message}))),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AutoSettings {
    device_id: String,
    bundle_id: String,
    mode: Option<crate::auto_jit::Mode>,
    #[serde(default)]
    issue_token: bool,
}
fn set_automation(st: &DaemonState, body: AutoSettings) -> Result<Value, String> {
    use crate::auto_jit::{Key, Mode};
    let key = Key::new(&body.device_id, &body.bundle_id);
    let auto = &st.queue.auto_jit;
    if body.mode == Some(Mode::Off) && !body.issue_token {
        auto.configure(key, "", Mode::Off)?;
        return Ok(json!({"ok":true}));
    }
    let device = st
        .queue
        .devices_snapshot()
        .into_iter()
        .find(|d| d.id == body.device_id)
        .ok_or("未找到已登记设备")?;
    let team = apple::read_account(&st.cfg.data_dir)
        .and_then(|a| a.team_id)
        .ok_or("请先登录签名账户")?;
    let db = crate::inventory::Inventory::read(&st.cfg.data_dir)?;
    let record = db
        .find(&device.udid, &team, &body.bundle_id)
        .ok_or("必须选择当前账户的已核验应用")?;
    let present = st
        .scheduler
        .device_states_map()
        .get(&device.id)
        .and_then(|v| v["apps"].as_array())
        .is_some_and(|a| {
            a.iter().any(|r| {
                r["bundle"] == body.bundle_id
                    && r["status"] == "valid"
                    && r["expires_at"].as_u64().is_some_and(|t| t > now_secs())
            })
        });
    if !present || record.build.is_empty() || record.version.is_empty() {
        return Err("请先检查设备，确认应用已安装且签名有效".into());
    }
    if body.issue_token {
        if body.mode.is_some() {
            return Err("请单独生成自动化令牌".into());
        }
        if st.cfg.bind.ip().is_loopback()
            || st.cfg.bind.ip().is_unspecified()
            || !is_private_or_vpn_ip(st.cfg.bind.ip())
        {
            return Err(
                "需使用可从 iPad 访问的路由器内网地址。仅本机监听时可选择路由器监测。".into(),
            );
        }
        let token = auto.issue(&key, &team)?;
        return Ok(
            json!({"ok":true,"token":token,"endpoint":format!("http://{}/api/jit/auto",st.cfg.bind)}),
        );
    }
    auto.configure(key, &team, body.mode.ok_or("请选择智能 JIT 模式")?)?;
    Ok(json!({"ok":true}))
}

async fn handle_auto_settings(
    State(st): State<Arc<DaemonState>>,
    Json(body): Json<AutoSettings>,
) -> (StatusCode, Json<Value>) {
    match set_automation(&st, body) {
        Ok(data) => (StatusCode::OK, Json(data)),
        Err(msg) => (StatusCode::BAD_REQUEST, Json(json!({"error":msg}))),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AutoOpen {
    bundle_id: String,
}

async fn handle_auto_open(
    State(st): State<Arc<DaemonState>>,
    axum::Extension(grant): axum::Extension<crate::auto_jit::Grant>,
    Json(body): Json<AutoOpen>,
) -> (StatusCode, Json<Value>) {
    match st.queue.auto_jit.trigger(&grant, &body.bundle_id) {
        Ok(queued) => (
            StatusCode::ACCEPTED,
            Json(json!({"ok":true,"queued":queued,"status":if queued{"queued"}else{"coalesced"}})),
        ),
        Err(msg) => (StatusCode::FORBIDDEN, Json(json!({"error":msg}))),
    }
}

#[derive(Deserialize)]
struct JitLaunchBody {
    bundle_id: String,
    #[serde(default)]
    device_id: Option<String>,
    #[serde(default)]
    phone: Option<String>,
    #[serde(default = "yes")]
    disable_memory_limit: bool,
    #[serde(default = "default_jit_timeout")]
    timeout_secs: u64,
    #[serde(default = "yes")]
    kill_existing: bool,
}

fn default_jit_timeout() -> u64 {
    30
}

fn collect_jit_targets(
    st: &DaemonState,
    device_id: Option<&str>,
) -> (String, String, Vec<(SocketAddr, ConnectOptions)>) {
    let devices = st.queue.devices_snapshot();
    let wanted_id = device_id
        .map(str::to_string)
        .or_else(|| st.queue.default_device_id());
    let chosen = wanted_id
        .as_deref()
        .and_then(|id| devices.iter().find(|d| d.id == id))
        .or_else(|| devices.first());

    let mut targets = Vec::new();
    let mut dev_id = String::new();
    let mut dev_name = "已配对设备".to_string();

    if let Some(row) = chosen {
        dev_id = row.id.clone();
        dev_name = row.display_name();
        let opts = ConnectOptions {
            pairing_file: row.pairing.clone(),
            expected_udid: if row.udid.is_empty() {
                None
            } else {
                Some(row.udid.clone())
            },
            strict_target: true,
        };
        for a in &row.addresses {
            if let Ok(sock) = a.parse::<SocketAddr>() {
                targets.push((sock, opts.clone()));
            }
        }
    }
    if targets.is_empty() {
        if let Ok(sock) = st.queue.device_address().parse::<SocketAddr>() {
            targets.push((sock, ConnectOptions::default()));
        } else if let Some(sock) = st.cfg.phone {
            targets.push((sock, ConnectOptions::default()));
        }
    }
    (dev_id, dev_name, targets)
}

async fn handle_jit_launch(
    State(st): State<Arc<DaemonState>>,
    Json(body): Json<JitLaunchBody>,
) -> (StatusCode, Json<Value>) {
    let bundle_id = body.bundle_id.trim().to_string();
    if let Err(e) = jit::validate_bundle_id(&bundle_id) {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": e})));
    }
    let phone_override = match body
        .phone
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(s) => match s.parse::<SocketAddr>() {
            Ok(sock) => Some(sock),
            Err(_) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"error": "设备地址格式无效（应为 IP:端口）"})),
                );
            }
        },
        None => None,
    };

    let Ok(_activity_guard) = st.queue.activity_lock.clone().try_lock_owned() else {
        return (
            StatusCode::CONFLICT,
            Json(json!({"error": "设备正在执行安装或续签任务，请稍后再启动 JIT"})),
        );
    };
    if st
        .jit_busy
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return (
            StatusCode::CONFLICT,
            Json(json!({"error": "已有远程 JIT 握手正在进行，请稍候"})),
        );
    }

    struct BusyReset(Arc<DaemonState>);
    impl Drop for BusyReset {
        fn drop(&mut self) {
            self.0.jit_busy.store(false, Ordering::SeqCst);
        }
    }
    let _reset = BusyReset(st.clone());

    let (dev_id, dev_name, targets) = collect_jit_targets(&st, body.device_id.as_deref());
    let req = JitLaunchRequest {
        bundle_id: bundle_id.clone(),
        phone_override,
        ddi_dir: st.cfg.ddi_dir.clone(),
        disable_memory_limit: body.disable_memory_limit,
        timeout_secs: body.timeout_secs,
        kill_existing: body.kill_existing,
    };

    let rt_handle = tokio::runtime::Handle::current();
    let jit_res = tokio::task::spawn_blocking(move || {
        rt_handle.block_on(jit::launch_and_enable_jit(req, targets))
    })
    .await
    .unwrap_or_else(|_| Err("远程 JIT 执行线程异常退出".to_string()));
    match jit_res {
        Ok(res) => {
            st.queue.auto_jit.manual_result(
                &dev_id,
                &res.bundle_id,
                res.pid,
                if !res.detached {
                    "unconfirmed"
                } else if res.pages_prepared > 0 {
                    "verified"
                } else {
                    "classic"
                },
            );
            let val = serde_json::to_value(&res).unwrap_or_else(|_| json!({}));
            *st.jit_last.lock().unwrap_or_else(|e| e.into_inner()) = Some(json!({
                "ok": true,
                "time": now_secs(),
                "bundle_id": res.bundle_id,
                "message": res.message,
                "pid": res.pid,
                "pages": res.pages_prepared,
                "elapsed_ms": res.elapsed_ms,
            }));
            st.queue.record_activity(
                &dev_id,
                &dev_name,
                true,
                &format!("远程 JIT · {}", res.bundle_id),
                None,
                None,
            );
            (StatusCode::OK, Json(json!({"ok": true, "jit": val})))
        }
        Err(err) => {
            *st.jit_last.lock().unwrap_or_else(|e| e.into_inner()) = Some(json!({
                "ok": false,
                "time": now_secs(),
                "bundle_id": bundle_id,
                "message": err,
            }));
            st.queue.record_activity(
                &dev_id,
                &dev_name,
                false,
                &format!("远程 JIT · {bundle_id}"),
                Some("jit_launch_failed"),
                Some(&err),
            );
            (StatusCode::BAD_GATEWAY, Json(json!({"error": err})))
        }
    }
}

async fn handle_jit_ddi_fetch(State(st): State<Arc<DaemonState>>) -> (StatusCode, Json<Value>) {
    if st
        .jit_busy
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return (
            StatusCode::CONFLICT,
            Json(json!({"error": "远程 JIT 操作正在执行，请稍后再拉取镜像"})),
        );
    }
    struct BusyReset(Arc<DaemonState>);
    impl Drop for BusyReset {
        fn drop(&mut self) {
            self.0.jit_busy.store(false, Ordering::SeqCst);
        }
    }
    let _reset = BusyReset(st.clone());

    match jit::fetch_cryptex_ddi(&st.cfg.ddi_dir).await {
        Ok(res) => (StatusCode::OK, Json(json!({"ok": true, "ddi": res}))),
        Err(err) => (StatusCode::BAD_GATEWAY, Json(json!({"error": err}))),
    }
}

async fn handle_jit_token(State(st): State<Arc<DaemonState>>) -> (StatusCode, Json<Value>) {
    let token = match generate_random_token() {
        Ok(t) => t,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": format!("生成随机令牌失败: {e}")})),
            );
        }
    };
    if let Err(e) = save_jit_token(&token) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": format!("保存 JIT 令牌失败: {e}")})),
        );
    }
    *st.jit_token.lock().unwrap_or_else(|e| e.into_inner()) = Some(token.clone());
    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "jit_token": token,
            "endpoint": format!("http://{}/api/jit/launch", st.cfg.bind),
        })),
    )
}

#[derive(Deserialize)]
struct LoginReq {
    apple_id: String,
    password: String,
    #[serde(default = "yes")]
    save_password: bool,
}

fn yes() -> bool {
    true
}

async fn handle_login(
    State(st): State<Arc<DaemonState>>,
    Json(req): Json<LoginReq>,
) -> (StatusCode, Json<Value>) {
    let id = req.apple_id.trim().to_string();
    if id.is_empty() || id.len() > 200 || req.password.is_empty() || req.password.len() > 200 {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "Enter your Apple ID and password."})),
        );
    }
    let Ok(activity_guard) = st.queue.activity_lock.clone().try_lock_owned() else {
        return (
            StatusCode::CONFLICT,
            Json(json!({"error": "设备检查或安装任务正在进行，请稍后重试。"})),
        );
    };
    if st
        .login_busy
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return (
            StatusCode::CONFLICT,
            Json(
                json!({"error": "Another operation is already running: please wait for it to finish."}),
            ),
        );
    }
    *st.login.lock().unwrap_or_else(|e| e.into_inner()) = LoginState {
        phase: "working",
        message: String::new(),
    };
    *st.tfa.last_error.lock().unwrap_or_else(|e| e.into_inner()) = None;

    let st_clone = st.clone();
    let password = req.password;
    let save = req.save_password;
    let _ = std::thread::Builder::new()
        .stack_size(16 * 1024 * 1024)
        .spawn(move || {
            let _act = activity_guard;
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("login runtime");
                rt.block_on(async {
                    let result: Result<String, String> = async {
                        let mut sess = apple::open_session_web(
                            Path::new("."),
                            &id,
                            &password,
                            st_clone.tfa.clone(),
                        )
                        .await?;
                        let team = apple::pick_team(&mut sess, None, false).await?;
                        apple::save_account(
                            Path::new("."),
                            &apple::Account {
                                apple_id: id,
                                password: if save { password } else { String::new() },
                                team_id: Some(team.team_id.clone()),
                            },
                        )?;
                        Ok(if save {
                            format!(
                                "Signed in successfully (team {}). The password is saved for renewals.",
                                team.team_id
                            )
                        } else {
                            format!(
                                "Signed in successfully (team {}). Password not saved: automatic renewals require it.",
                                team.team_id
                            )
                        })
                    }
                    .await;
                    let mut lg = st_clone.login.lock().unwrap_or_else(|e| e.into_inner());
                    match result {
                        Ok(msg) => *lg = LoginState { phase: "done", message: msg },
                        Err(e) => *lg = LoginState { phase: "failed", message: e },
                    }
                });
            }));
            if outcome.is_err() {
                *st_clone.login.lock().unwrap_or_else(|e| e.into_inner()) = LoginState {
                    phase: "failed",
                    message: "登录流程发生内部错误，请重试。".into(),
                };
            }
            st_clone.tfa.asking.store(false, Ordering::SeqCst);
            st_clone.login_busy.store(false, Ordering::SeqCst);
        });
    (StatusCode::OK, Json(json!({"ok": true})))
}

#[derive(Deserialize)]
struct CodeReq {
    code: String,
}

async fn handle_login_code(
    State(st): State<Arc<DaemonState>>,
    Json(req): Json<CodeReq>,
) -> (StatusCode, Json<Value>) {
    let code = req.code.trim();
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "The code must contain 6 digits."})),
        );
    }
    if st.tfa.answer(apple::TfaAnswer::Code(code.to_string())) {
        (StatusCode::OK, Json(json!({"ok": true})))
    } else {
        (
            StatusCode::CONFLICT,
            Json(json!({"error": "Apple is not waiting for a code."})),
        )
    }
}

async fn handle_login_resend(State(st): State<Arc<DaemonState>>) -> (StatusCode, Json<Value>) {
    if st.tfa.answer(apple::TfaAnswer::Resend) {
        (StatusCode::OK, Json(json!({"ok": true})))
    } else {
        (
            StatusCode::CONFLICT,
            Json(json!({"error": "Apple is not waiting for a code."})),
        )
    }
}

fn host_is_local(headers: &HeaderMap) -> bool {
    let Some(host) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let name = if let Some(rest) = host.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        host.split(':').next().unwrap_or("")
    };
    matches!(name, "localhost" | "127.0.0.1" | "::1")
}

fn basic_password_ok(headers: &HeaderMap, pin: &str) -> bool {
    let Some(value) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    let Some(encoded) = value.strip_prefix("Basic ") else {
        return false;
    };
    let Some(raw) = crate::web::b64_decode(encoded.trim()) else {
        return false;
    };
    let Ok(text) = String::from_utf8(raw) else {
        return false;
    };
    let password = text.split_once(':').map(|(_, p)| p).unwrap_or(&text);
    const_time_eq(password, pin)
}

#[cfg(test)]
mod tests {
    use super::{const_time_eq, extract_stream_chunk_job_id, is_private_or_vpn_ip};
    use std::net::IpAddr;

    #[test]
    fn stream_chunk_job_id_accepts_direct_and_uhttpd_prefix() {
        let id = "0123456789abcdef0123456789abcdef";
        assert_eq!(
            extract_stream_chunk_job_id(&format!("/api/ipa/jobs/{id}/chunks")),
            Some(id)
        );
        assert_eq!(
            extract_stream_chunk_job_id(&format!("/airdock-stream/api/ipa/jobs/{id}/chunks")),
            Some(id)
        );
        assert_eq!(
            extract_stream_chunk_job_id("/api/ipa/jobs/a/b/chunks"),
            None
        );
        assert_eq!(extract_stream_chunk_job_id("/api/manager/chunk"), None);
    }

    #[test]
    fn jit_token_ip_guard_allows_lan_wg_and_blocks_public() {
        assert!(is_private_or_vpn_ip(
            "192.168.1.42".parse::<IpAddr>().unwrap()
        ));
        assert!(is_private_or_vpn_ip("10.0.0.42".parse::<IpAddr>().unwrap()));
        assert!(is_private_or_vpn_ip("127.0.0.1".parse::<IpAddr>().unwrap()));
        assert!(!is_private_or_vpn_ip("1.1.1.1".parse::<IpAddr>().unwrap()));
        assert!(const_time_eq("secret-token-1234", "secret-token-1234"));
        assert!(!const_time_eq("secret-token-1234", "secret-token-1235"));
    }
}
