//! AirDock 单二进制统一守护进程（彻底取代 `service.py` + `launcher.py` + `local_server.py`）。
//!
//! 单一 `procd` 实例、单一 `axum` 端口（默认 UCI `bind:8787`）：
//! - 直接聚合输出 `/api/state` 与内嵌中文单页，消除 `8787 -> 8788` 双跳；
//! - 内置按需本地 KVM ADI（空闲 30 秒自动关闭 QEMU）；
//! - 完整支持 Apple 2FA 登录、事件驱动自动续签、无线 IPA 队列、描述文件备份与 WireGuard 设备发现；
//! - 预置 `PUT /api/ipa/jobs/{id}/chunks` 原生二进制流式分片通道（绑定一次性 Upload Ticket）。

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::{
    Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path as AxumPath, Query, Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{get, post, put},
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::adi_local::LocalAdiMachine;
use crate::apple::{self, TfaChannel};
use crate::config::{DaemonConfig, acquire_singleton_lock, now_f64, now_secs};
use crate::events::RouterEvents;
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
    let scheduler = PresenceScheduler::open(&cfg.automation_file, &cfg.data_dir, queue.clone());
    scheduler.spawn_workers();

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
        .merge(stream_router)
        .layer(middleware::from_fn_with_state(state.clone(), auth_guard))
        .with_state(state.clone());

    let listener = tokio::net::TcpListener::bind(cfg.bind)
        .await
        .map_err(|e| format!("failed to bind {}: {e}", cfg.bind))?;
    println!(
        "AirDock {} listening on http://{} (data: {}, local-adi: {})",
        env!("CARGO_PKG_VERSION"),
        cfg.bind,
        cfg.data_dir.display(),
        adi.is_some()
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

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown)
        .await
        .map_err(|e| format!("server error: {e}"))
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

async fn auth_guard(State(st): State<Arc<DaemonState>>, req: Request, next: Next) -> Response {
    let stream_job_id = if req.method() == Method::PUT {
        extract_stream_chunk_job_id(req.uri().path()).map(str::to_string)
    } else {
        None
    };

    if let Some(job_id) = stream_job_id {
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
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("SAMEORIGIN"));
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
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
    if detected.get("last_query").and_then(Value::as_f64).unwrap_or(0.0) > 0.0 {
        phone["reachable"] = json!(detected.get("online").and_then(Value::as_bool).unwrap_or(false));
        phone["checking"] = json!(false);
        phone["checked_at"] = detected.get("last_probe").cloned().unwrap_or(Value::Null);
        phone["address"] = detected.get("address").cloned().unwrap_or(Value::Null);
        if let Some(arr) = detected.get("apps").and_then(Value::as_array) {
            for a in arr {
                if let Some(exp) = a.get("expires_at").and_then(Value::as_f64) {
                    let mut item = a.clone();
                    let days = ((exp - now_f) / 86400.0).floor() as i64;
                    item["days"] = json!(days);
                    item["level"] = json!(if days <= 1 {
                        "bad"
                    } else if days <= 3 {
                        "soon"
                    } else {
                        "ok"
                    });
                    apps.push(item);
                }
            }
        }
    }

    if let Some(devices) = manager.get("devices").and_then(Value::as_array).cloned() {
        if let Some(sel) = default_id
            .as_deref()
            .and_then(|id| devices.iter().find(|d| d.get("id").and_then(Value::as_str) == Some(id)))
        {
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

    let job = st.queue.renewal_job().unwrap_or_else(|| {
        json!({"kind": "", "running": false, "lines": [], "ok": Value::Null})
    });

    let asking = st.tfa.asking.load(Ordering::SeqCst);
    let login_snap = st.login.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let code_error = st
        .tfa
        .last_error
        .lock()
        .ok()
        .and_then(|e| e.clone());
    let login_phase = if asking { "needs_code" } else { login_snap.phase };

    let activity_busy = st.queue.activity_lock.try_lock().is_err();
    let busy = st.login_busy.load(Ordering::SeqCst)
        || manager.get("busy").and_then(Value::as_bool).unwrap_or(false)
        || st.scheduler.is_busy()
        || activity_busy;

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
        "capabilities": {
            "stream_upload": true,
            "increased_memory_limit": true,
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
            Json(json!({"error": "Another operation is already running: please wait for it to finish."})),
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
    let mut diff = password.len() ^ pin.len();
    for i in 0..password.len().max(pin.len()) {
        let a = password.as_bytes().get(i).copied().unwrap_or(0);
        let b = pin.as_bytes().get(i).copied().unwrap_or(0);
        diff |= (a ^ b) as usize;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::extract_stream_chunk_job_id;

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
        assert_eq!(extract_stream_chunk_job_id("/api/ipa/jobs/a/b/chunks"), None);
        assert_eq!(extract_stream_chunk_job_id("/api/manager/chunk"), None);
    }
}
