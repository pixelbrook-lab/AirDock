//! 事件驱动常驻设备发现、自动/手动续签调度与 WireGuard 候选扫描（取代 `presence.py` + `network_devices.py` 运行时）。
//!
//! 100% 兼容现网 `/opt/altkeeper/automation/automation.json` 的全部键与语义：
//! - 空闲时仅靠 `Notify` + 精确 `next_deadline` 休眠，零定时轮询唤醒 iPad；
//! - 续签前强制落盘 `last_attempt` + 6 小时 `retry_after` 防止异常重启重复撞 Apple 风控；
//! - 续签后逐应用核对 `expires_at` 严格递增才标记成功。

use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::SocketAddr;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Map, Value, json};
use tokio::net::TcpStream;
use tokio::sync::Notify;

use crate::config::{atomic_write_json, now_f64, now_secs};
use crate::events::DeviceEvent;
use crate::phone::ConnectOptions;
use crate::queue::{InstallQueue, QueueError};
use crate::registry::{DeviceRow, WgCandidateRow, enumerate_wg_candidates, pairing_files};

pub fn signature_time(apps: &[Value], now: f64) -> Option<f64> {
    if apps.is_empty() {
        return None;
    }
    let mut min_v = f64::INFINITY;
    for a in apps {
        let v = a.get("created").and_then(Value::as_f64)?;
        if v <= 0.0 || v > now + 300.0 {
            return None;
        }
        if v < min_v {
            min_v = v;
        }
    }
    Some(min_v)
}

pub fn renewal_decision(rule: &Value, state: &Value, now: f64) -> (bool, &'static str) {
    if rule.get("enabled").and_then(Value::as_bool) == Some(false) {
        return (false, "此设备已暂停自动续签，探测仍在运行");
    }
    let apps = state
        .get("apps")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    if apps.is_empty() {
        return (false, "设备已识别，未找到此账户的已安装应用");
    }
    let baseline = state
        .get("last_success")
        .and_then(Value::as_f64)
        .or_else(|| state.get("signature_baseline").and_then(Value::as_f64));
    if let Some(b) = baseline {
        if b > now + 300.0 {
            return (false, "系统时间早于设备签名时间，请检查时间设置");
        }
    }
    if now < state.get("retry_after").and_then(Value::as_f64).unwrap_or(0.0) {
        return (false, "此设备续签失败冷却中，继续探测");
    }
    let mode = rule.get("mode").and_then(Value::as_str).unwrap_or("due");
    let days = rule.get("days").and_then(Value::as_f64).unwrap_or(3.0);
    if mode == "elapsed" {
        let Some(b) = baseline else {
            return (false, "尚无可靠续签时间，请先手动续签一次建立记录");
        };
        let due = now - b >= days * 86400.0;
        return (
            due,
            if due {
                "距上次签名已达到设定间隔"
            } else {
                "尚未达到续签间隔，休眠等待"
            },
        );
    }
    let mut min_exp = f64::INFINITY;
    for a in apps {
        let Some(exp) = a.get("expires_at").and_then(Value::as_f64) else {
            return (false, "未能读取完整有效期，等待下次查询");
        };
        if exp < min_exp {
            min_exp = exp;
        }
    }
    let due = min_exp - now <= days * 86400.0;
    (
        due,
        if due {
            "签名剩余时间已达到续签阈值"
        } else {
            "签名未临近到期，休眠等待"
        },
    )
}

struct SchedulerInner {
    status: Map<String, Value>,
    pending_ips: HashSet<String>,
    retry_at: f64,
    wg_rows: Vec<WgCandidateRow>,
    wg_scanning: bool,
    wg_message: String,
    wg_updated: f64,
}

pub struct PresenceScheduler {
    pub state_file: PathBuf,
    pub data_dir: PathBuf,
    pub queue: Arc<InstallQueue>,
    pub wake: Arc<Notify>,
    pub wg_wake: Arc<Notify>,
    inner: Mutex<SchedulerInner>,
}

impl PresenceScheduler {
    pub fn open(state_file: &Path, data_dir: &Path, queue: Arc<InstallQueue>) -> Arc<Self> {
        let mut status: Map<String, Value> = fs::read_to_string(state_file)
            .ok()
            .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
            .and_then(|v| v.as_object().cloned())
            .unwrap_or_default();

        let now = now_secs();
        let interval_hours = status
            .get("interval_hours")
            .and_then(Value::as_f64)
            .unwrap_or_else(|| {
                status
                    .get("interval_minutes")
                    .and_then(Value::as_f64)
                    .unwrap_or(15.0)
                    / 60.0
            });
        status.entry("interval_hours").or_insert_with(|| json!(interval_hours));
        status.entry("mode").or_insert_with(|| json!("due"));
        status.entry("revision").or_insert_with(|| json!(0));
        status.entry("probe_seconds").or_insert_with(|| json!(60));
        status.entry("device_rules").or_insert_with(|| json!({}));
        status.entry("device_states").or_insert_with(|| json!({}));
        status.insert("enabled".into(), json!(true));
        status.insert("threshold_days".into(), json!(3));
        status.insert("cooldown_hours".into(), json!(6));
        status.insert("running".into(), json!(false));
        status.insert("interval_minutes".into(), json!(interval_hours * 60.0));
        status.insert("discovery_mode".into(), json!("events"));
        status.insert("periodic_probes".into(), json!(false));
        status.insert("next_check".into(), json!(now + 2));
        status.insert("trigger".into(), json!("startup"));

        let (wg_rows, wg_msg) = match enumerate_wg_candidates(queue.device_port()) {
            Ok(rows) => (rows, "已读取 WireGuard 候选；设备连接状态需配对验证".into()),
            Err(_) => (
                Vec::new(),
                "暂未读取到 WireGuard 候选；局域网事件监听继续运行".into(),
            ),
        };

        Arc::new(Self {
            state_file: state_file.to_path_buf(),
            data_dir: data_dir.to_path_buf(),
            queue,
            wake: Arc::new(Notify::new()),
            wg_wake: Arc::new(Notify::new()),
            inner: Mutex::new(SchedulerInner {
                status,
                pending_ips: HashSet::new(),
                retry_at: 0.0,
                wg_rows,
                wg_scanning: false,
                wg_message: wg_msg,
                wg_updated: now_f64(),
            }),
        })
    }

    pub fn automation_snapshot(&self) -> Value {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Value::Object(g.status.clone())
    }

    pub fn device_states_map(&self) -> HashMap<String, Value> {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.status
            .get("device_states")
            .and_then(Value::as_object)
            .map(|m| m.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
            .unwrap_or_default()
    }

    pub fn is_busy(&self) -> bool {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.status.get("running").and_then(Value::as_bool).unwrap_or(false)
            || g.status.get("manual_mode").is_some_and(|v| !v.is_null())
            || g.wg_scanning
    }

    pub fn external_cooldown(&self) -> f64 {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.status.get("retry_after").and_then(Value::as_f64).unwrap_or(0.0)
    }

    pub fn network_public(&self) -> Value {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        json!({
            "rows": g.wg_rows,
            "scanning": g.wg_scanning,
            "message": g.wg_message,
            "updated": g.wg_updated,
            "mode": self.queue.network_mode(),
            "selected": self.queue.device_address(),
            "device_port": self.queue.device_port(),
        })
    }

    fn persist_locked(&self, g: &mut SchedulerInner) {
        let _ = atomic_write_json(&self.state_file, &Value::Object(g.status.clone()));
    }

    fn rule_locked(g: &SchedulerInner, ident: &str) -> Value {
        let old = g.status.get("mode").and_then(Value::as_str).unwrap_or("due");
        let interval_h = g
            .status
            .get("interval_hours")
            .and_then(Value::as_f64)
            .unwrap_or(24.0);
        let mut def = json!({
            "mode": if old == "always" { "elapsed" } else { "due" },
            "days": if old == "always" { (interval_h / 24.0).max(0.01) } else { 3.0 },
            "enabled": true,
        });
        if let Some(custom) = g
            .status
            .get("device_rules")
            .and_then(Value::as_object)
            .and_then(|m| m.get(ident))
            .and_then(Value::as_object)
        {
            if let Some(obj) = def.as_object_mut() {
                for (k, v) in custom {
                    obj.insert(k.clone(), v.clone());
                }
            }
        }
        def
    }

    fn state_for_locked(g: &SchedulerInner, ident: &str) -> Value {
        g.status
            .get("device_states")
            .and_then(Value::as_object)
            .and_then(|m| m.get(ident))
            .cloned()
            .unwrap_or_else(|| json!({}))
    }

    fn save_device_locked(&self, g: &mut SchedulerInner, ident: &str, state: Value, durable: bool) {
        let msg = state
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("等待设备")
            .to_string();
        if !g.status.get("device_states").is_some_and(Value::is_object) {
            g.status.insert("device_states".into(), json!({}));
        }
        if let Some(m) = g.status.get_mut("device_states").and_then(Value::as_object_mut) {
            m.insert(ident.to_string(), state);
        }
        g.status.insert("message".into(), json!(msg));
        if durable {
            self.persist_locked(g);
        }
    }

    pub fn on_router_event(&self, ev: DeviceEvent) {
        let devices = self.queue.devices_snapshot();
        let known: Vec<DeviceRow> = devices
            .into_iter()
            .filter(|d| {
                d.addresses.iter().any(|a| {
                    a.parse::<SocketAddr>()
                        .map(|s| s.ip().to_string() == ev.ip)
                        .unwrap_or(false)
                })
            })
            .collect();
        if known.is_empty() {
            if ev.source == "bonjour" {
                self.wg_wake.notify_one();
            }
            return;
        }
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let now = now_f64();
        if ev.available
            && known.iter().all(|d| {
                let st = Self::state_for_locked(&g, &d.id);
                now - st.get("last_query").and_then(Value::as_f64).unwrap_or(0.0) < 15.0
            })
        {
            return;
        }
        g.pending_ips.insert(ev.ip);
        let rev = g.status.get("revision").and_then(Value::as_u64).unwrap_or(0) + 1;
        g.status.insert("next_check".into(), json!(now_secs() + 1));
        g.status.insert("trigger".into(), json!(ev.source));
        g.status.insert("last_event".into(), json!(now_secs()));
        g.status.insert("revision".into(), json!(rev));
        self.wake.notify_one();
    }

    pub fn queue_now(&self) -> Value {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let rev = g.status.get("revision").and_then(Value::as_u64).unwrap_or(0) + 1;
        g.status.insert("next_check".into(), json!(now_secs()));
        g.status.insert("revision".into(), json!(rev));
        g.status.insert("force_probe".into(), json!(true));
        g.status
            .insert("message".into(), json!("已唤醒常驻探测，识别设备后按各自规则处理"));
        self.persist_locked(&mut g);
        self.wake.notify_one();
        Value::Object(g.status.clone())
    }

    pub fn queue_manual(&self, mode_raw: &str) -> Result<Value, QueueError> {
        let mode = if mode_raw == "now" { "all" } else { mode_raw };
        if !matches!(mode, "all" | "due") {
            return Err(QueueError::new("续签方式无效"));
        }
        if self.queue.activity_lock.try_lock().is_err() {
            return Err(QueueError::new("已有设备操作，请稍后重试"));
        }
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.status.get("running").and_then(Value::as_bool).unwrap_or(false)
            || g.status.get("manual_mode").is_some_and(|v| !v.is_null())
        {
            return Err(QueueError::new("已有设备操作，请稍后重试"));
        }
        let rev = g.status.get("revision").and_then(Value::as_u64).unwrap_or(0) + 1;
        g.status.insert("manual_mode".into(), json!(mode));
        g.status.insert("next_check".into(), json!(now_secs()));
        g.status.insert("revision".into(), json!(rev));
        g.status.insert("trigger".into(), json!("manual"));
        self.wake.notify_one();
        Ok(Value::Object(g.status.clone()))
    }

    pub fn update_settings(&self, body: &Value) -> Result<Value, QueueError> {
        let ident = body
            .get("device_id")
            .and_then(Value::as_str)
            .ok_or_else(|| QueueError::new("请选择要设置的设备"))?;
        self.queue.resolve_targets(Some(&[ident.to_string()]))?;
        let mode = body
            .get("mode")
            .and_then(Value::as_str)
            .filter(|m| matches!(*m, "due" | "elapsed"))
            .ok_or_else(|| QueueError::new("请选择有效的设备续签方式。"))?;
        let enabled = body
            .get("enabled")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let days = body
            .get("days")
            .and_then(Value::as_f64)
            .filter(|d| d.is_finite())
            .ok_or_else(|| QueueError::new("天数须为 0～30；按间隔续签时至少 0.01 天。"))?;
        let min_days = if mode == "elapsed" { 0.01 } else { 0.0 };
        if days < min_days || days > 30.0 {
            return Err(QueueError::new("天数须为 0～30；按间隔续签时至少 0.01 天。"));
        }

        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let default_probe = g.status.get("probe_seconds").and_then(Value::as_f64).unwrap_or(60.0);
        let probe = body
            .get("probe_seconds")
            .and_then(Value::as_f64)
            .unwrap_or(default_probe);
        if !probe.is_finite() || !(15.0..=3600.0).contains(&probe) {
            return Err(QueueError::new("探测间隔须为 15～3600 秒。"));
        }

        if !g.status.get("device_rules").is_some_and(Value::is_object) {
            g.status.insert("device_rules".into(), json!({}));
        }
        if let Some(rules) = g.status.get_mut("device_rules").and_then(Value::as_object_mut) {
            rules.insert(
                ident.to_string(),
                json!({"mode": mode, "days": days, "enabled": enabled}),
            );
        }
        let rev = g.status.get("revision").and_then(Value::as_u64).unwrap_or(0) + 1;
        g.status.insert("probe_seconds".into(), json!(probe));
        g.status.insert("next_check".into(), json!(now_secs()));
        g.status.insert("revision".into(), json!(rev));
        g.status
            .insert("message".into(), json!("设备规则已保存，已唤醒常驻探测"));
        self.persist_locked(&mut g);
        self.wake.notify_one();
        Ok(Value::Object(g.status.clone()))
    }

    pub async fn network_action(&self, path: &str, body: &Value) -> Result<Value, QueueError> {
        if path.ends_with("/scan") {
            self.wg_wake.notify_one();
            return Ok(self.network_public());
        }
        if path.ends_with("/select") {
            let mode = body.get("mode").and_then(Value::as_str).unwrap_or("manual");
            if !matches!(mode, "auto" | "manual") {
                return Err(QueueError::new("连接方式无效"));
            }
            if mode == "auto" {
                self.queue.set_network_selection("auto", "", None)?;
                self.wg_wake.notify_one();
                return Ok(self.network_public());
            }
            let _guard = self
                .queue
                .activity_lock
                .try_lock()
                .map_err(|_| QueueError::new("任务正在运行，请稍后切换设备"))?;
            let address = body
                .get("address")
                .and_then(Value::as_str)
                .ok_or_else(|| QueueError::new("请先识别并选择已验证的设备"))?;
            let exists = {
                let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                g.wg_rows.iter().any(|r| r.address == address)
            };
            if !exists {
                return Err(QueueError::new("请先识别并选择已验证的设备"));
            }
            let sock: SocketAddr = address
                .parse()
                .map_err(|_| QueueError::new("设备地址无效"))?;
            let opts = ConnectOptions {
                strict_target: true,
                ..Default::default()
            };
            let dev = tokio::time::timeout(
                Duration::from_secs(20),
                crate::manager::probe_device_inproc(sock, &opts),
            )
            .await
            .map_err(|_| QueueError::new("设备连接超时"))?
            .map_err(QueueError::new)?;
            self.queue.set_network_selection("manual", address, Some(&dev))?;
            self.queue_now();
            return Ok(self.network_public());
        }
        Err(QueueError::new("未知设备操作"))
    }

    fn next_deadline_locked(&self, g: &SchedulerInner) -> u64 {
        let now = now_f64();
        let mut deadlines: Vec<f64> = Vec::new();
        if g.retry_at > now {
            deadlines.push(g.retry_at);
        }
        for dev in self.queue.devices_snapshot() {
            let st = Self::state_for_locked(g, &dev.id);
            let rule = Self::rule_locked(g, &dev.id);
            if rule.get("enabled").and_then(Value::as_bool) == Some(false)
                || st.get("online").and_then(Value::as_bool) != Some(true)
            {
                continue;
            }
            let apps = st
                .get("apps")
                .and_then(Value::as_array)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            if apps.is_empty() {
                continue;
            }
            let retry_after = st.get("retry_after").and_then(Value::as_f64).unwrap_or(0.0);
            if retry_after > now {
                deadlines.push(retry_after);
                continue;
            }
            let days = rule.get("days").and_then(Value::as_f64).unwrap_or(3.0);
            let dl = if rule.get("mode").and_then(Value::as_str) == Some("elapsed") {
                st.get("last_success")
                    .and_then(Value::as_f64)
                    .or_else(|| st.get("signature_baseline").and_then(Value::as_f64))
                    .map(|b| b + days * 86400.0)
                    .unwrap_or(0.0)
            } else {
                apps.iter()
                    .filter_map(|a| a.get("expires_at").and_then(Value::as_f64))
                    .fold(f64::INFINITY, f64::min)
                    - days * 86400.0
            };
            if dl.is_finite() && dl > now {
                deadlines.push(dl);
            }
        }
        deadlines
            .into_iter()
            .fold(None, |acc: Option<f64>, v| {
                Some(acc.map_or(v, |cur| cur.min(v)))
            })
            .map(|m| (m as u64) + 1)
            .unwrap_or(0)
    }

    async fn find_reachable_address(&self, target: &DeviceRow, state: &Value) -> Option<String> {
        let mut routes: Vec<String> = Vec::new();
        if let Some(a) = state.get("address").and_then(Value::as_str) {
            if !a.is_empty() {
                routes.push(a.to_string());
            }
        }
        for a in &target.addresses {
            if !routes.contains(a) {
                routes.push(a.clone());
            }
        }
        for addr in routes {
            let Ok(sock) = addr.parse::<SocketAddr>() else {
                continue;
            };
            if tokio::time::timeout(Duration::from_millis(450), TcpStream::connect(sock))
                .await
                .is_ok_and(|r| r.is_ok())
            {
                return Some(addr);
            }
        }
        None
    }

    async fn process_device(&self, target: &DeviceRow, refresh: bool, manual: Option<&str>) {
        let now = now_f64();
        let (mut state, rule) = {
            let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            (
                Self::state_for_locked(&g, &target.id),
                Self::rule_locked(&g, &target.id),
            )
        };

        let Some(address) = self.find_reachable_address(target, &state).await else {
            state["online"] = json!(false);
            state["message"] = json!("设备未连接，等待设备事件");
            state["last_probe"] = json!(now as u64);
            if manual.is_some() {
                self.queue.record_activity(
                    &target.id,
                    &target.display_name(),
                    false,
                    "手动续签失败",
                    Some("device_connection_failed"),
                    Some("设备未连接，未开始签名"),
                );
                self.queue.renewal_start(&target.udid, &target.display_name());
                self.queue
                    .renewal_finish(false, Some("device_connection_failed"), Some("设备未连接"));
            }
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            self.save_device_locked(&mut g, &target.id, state, false);
            return;
        };

        let last_query = state.get("last_query").and_then(Value::as_f64).unwrap_or(0.0);
        let was_online = state.get("online").and_then(Value::as_bool).unwrap_or(false);
        let prev_addr = state.get("address").and_then(Value::as_str).unwrap_or("");
        let needs_query = manual.is_some()
            || refresh
            || !was_online
            || now - last_query >= 300.0
            || prev_addr != address;
        let (due_pre, msg_pre) = renewal_decision(&rule, &state, now);
        if !needs_query && !due_pre {
            state["last_probe"] = json!(now as u64);
            state["message"] = json!(msg_pre);
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            self.save_device_locked(&mut g, &target.id, state, false);
            return;
        }

        let Ok(_activity) = self.queue.activity_lock.try_lock() else {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.retry_at = now_f64() + 5.0;
            state["message"] = json!("已有设备操作，等待完成后探测");
            self.save_device_locked(&mut g, &target.id, state, false);
            return;
        };

        let mut attempted = false;
        let mut live_started = false;
        let mut live_err: Option<(String, String)> = None;

        let sock: Option<SocketAddr> = address.parse().ok();
        let opts = ConnectOptions {
            pairing_file: target.pairing.clone(),
            expected_udid: Some(target.udid.clone()),
            strict_target: true,
        };

        let outcome: Result<(), (String, String)> = async {
            if manual.is_some() {
                self.queue.renewal_start(&target.udid, &target.display_name());
                live_started = true;
            }
            let inspection = tokio::time::timeout(
                Duration::from_secs(55),
                crate::manager::inspect_device_inproc(sock, &opts),
            )
            .await
            .map_err(|_| ("worker_timeout_or_verification".into(), "设备查询超时".into()))?
            .map_err(|e| (e.clone(), e))?;

            if inspection["device"]["udid"].as_str() != Some(target.udid.as_str()) {
                return Err((
                    "device_identity_mismatch".into(),
                    "设备身份验证未通过，等待正确设备".into(),
                ));
            }
            let durable = observe_inspection(&mut state, &inspection["apps"], now);
            state["address"] = json!(address);
            state["last_probe"] = json!(now as u64);
            let _ = self.queue.remember_verified_device(
                &inspection["device"],
                &address,
                target.pairing.as_deref(),
            );
            let (mut due, msg) = renewal_decision(&rule, &state, now);
            state["message"] = json!(msg);
            {
                let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                self.save_device_locked(&mut g, &target.id, state.clone(), durable);
            }
            if let Some(m) = manual {
                let apps = state
                    .get("apps")
                    .and_then(Value::as_array)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                due = m == "all"
                    || apps.iter().any(|a| {
                        a.get("expires_at").and_then(Value::as_f64).unwrap_or(0.0) - now
                            <= 3.0 * 86400.0
                    });
                if !due {
                    self.queue.record_activity(
                        &target.id,
                        &target.display_name(),
                        true,
                        "手动续签检查完成，无需续签",
                        None,
                        None,
                    );
                }
            }
            if !due {
                return Ok(());
            }

            let acc_ok = crate::apple::read_account(&self.data_dir)
                .is_some_and(|a| !a.password.is_empty() && a.team_id.is_some());
            if !acc_ok {
                let msg = "设备已识别，请先登录 Apple 账户并保存密码";
                state["message"] = json!(msg);
                if manual.is_some() {
                    return Err(("account_verification_needed".into(), msg.into()));
                }
                return Ok(());
            }
            if now < self.queue.retry_after() {
                let msg = "账户请求冷却中，继续探测设备";
                state["message"] = json!(msg);
                if manual.is_some() {
                    return Err(("cooldown".into(), msg.into()));
                }
                return Ok(());
            }

            let before_apps: HashMap<String, f64> = state
                .get("apps")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|a| {
                            Some((
                                a.get("bundle")?.as_str()?.to_string(),
                                a.get("expires_at")?.as_f64()?,
                            ))
                        })
                        .collect()
                })
                .unwrap_or_default();

            state["last_attempt"] = json!(now as u64);
            state["retry_after"] = json!((now as u64) + 21600);
            state["message"] = json!("设备规则已满足，正在自动续签");
            {
                let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                self.save_device_locked(&mut g, &target.id, state.clone(), true);
            }
            attempted = true;
            if !live_started {
                self.queue.renewal_start(&target.udid, &target.display_name());
                live_started = true;
            }

            let q_cb = self.queue.clone();
            let result = tokio::time::timeout(
                Duration::from_secs(420),
                crate::manager::renew_device_inproc(sock, &opts, |line| {
                    q_cb.renewal_line(line);
                }),
            )
            .await
            .map_err(|_| ("worker_timeout_or_verification".into(), "续签超时".into()))?
            .map_err(|e| {
                let code = crate::apple::failure_code(&e)
                    .map(|c| format!("apple_{c}"))
                    .unwrap_or_else(|| e.clone());
                (code, e)
            })?;

            let after_val = &result["apps"];
            let after_map: HashMap<String, f64> = after_val
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(|a| {
                            Some((
                                a.get("bundle")?.as_str()?.to_string(),
                                a.get("expires_at")?.as_f64()?,
                            ))
                        })
                        .collect()
                })
                .unwrap_or_default();
            let all_updated = !before_apps.is_empty()
                && before_apps
                    .iter()
                    .all(|(k, old_exp)| after_map.get(k).is_some_and(|&new_exp| new_exp > *old_exp));
            if !all_updated {
                return Err((
                    "renewal_verification_failed".into(),
                    "未确认所有应用的新签名，未记录为成功".into(),
                ));
            }
            let fin_now = now_f64();
            observe_inspection(&mut state, after_val, fin_now);
            state["last_completed"] = json!(fin_now as u64);
            state["last_success_source"] = json!("verified_renewal");
            state["retry_after"] = json!(0);
            state["error"] = Value::Null;
            state["error_code"] = Value::Null;
            state["message"] = json!("自动续签成功，签名组件将休眠");
            {
                let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                let ls = state.get("last_success").cloned().unwrap_or(json!(fin_now as u64));
                self.save_device_locked(&mut g, &target.id, state.clone(), true);
                g.status.insert("last_success".into(), ls);
                g.status.insert("last_attempt".into(), json!(now as u64));
                self.persist_locked(&mut g);
            }
            self.queue.record_activity(
                &target.id,
                &target.display_name(),
                true,
                if manual.is_some() {
                    "手动续签成功"
                } else {
                    "自动续签成功"
                },
                None,
                None,
            );
            Ok(())
        }
        .await;

        if let Err((code, msg)) = outcome {
            live_err = Some((code.clone(), msg.clone()));
            if manual.is_some() && !attempted {
                self.queue.record_activity(
                    &target.id,
                    &target.display_name(),
                    false,
                    "手动续签失败",
                    Some(&code),
                    Some(&msg),
                );
            }
            if attempted {
                self.append_worker_failure_log(target, &code, &msg);
            }
            state["error_code"] = json!(code);
            if !attempted {
                state["online"] = json!(false);
            }
            state["error"] = json!(code);
            state["message"] = json!(if attempted {
                "续签未完成，保留原成功时间，6 小时后重试"
            } else {
                "设备查询未完成，等待下轮重新识别"
            });
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            self.save_device_locked(&mut g, &target.id, state, attempted);
        } else {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            self.save_device_locked(&mut g, &target.id, state, false);
        }

        if live_started {
            match live_err {
                None => self.queue.renewal_finish(true, None, None),
                Some((c, m)) => self.queue.renewal_finish(false, Some(&c), Some(&m)),
            }
        }
    }

    fn append_worker_failure_log(&self, target: &DeviceRow, code: &str, msg: &str) {
        let lock_file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .open(self.data_dir.join(".renew-log.lock"))
            .ok();
        if let Some(ref f) = lock_file {
            let _ = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) };
        }
        let log_path = self.data_dir.join("renew.log");
        if let Ok(mut f) = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&log_path)
        {
            let _ = fs::set_permissions(&log_path, fs::Permissions::from_mode(0o600));
            let _ = writeln!(f, "=== {} (resident probe)", crate::apple::iso8601_utc(now_secs()));
            let _ = writeln!(f, "failure_stage: worker_verify\ndevice: {}", target.id);
            let _ = writeln!(f, "Error: {}", json!({"code": code, "message": msg}));
            let _ = writeln!(f, "result: 1");
        }
    }

    pub async fn tick_once(&self) {
        let (revision, refresh, manual, pending, trigger) = {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let rev = g.status.get("revision").and_then(Value::as_u64).unwrap_or(0);
            let refresh = g
                .status
                .remove("force_probe")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let manual = g
                .status
                .remove("manual_mode")
                .and_then(|v| v.as_str().map(String::from));
            let pending: HashSet<String> = g.pending_ips.drain().collect();
            let trigger = g
                .status
                .get("trigger")
                .and_then(Value::as_str)
                .unwrap_or("deadline")
                .to_string();
            g.retry_at = 0.0;
            g.status.insert("last_check".into(), json!(now_secs()));
            g.status.insert("running".into(), json!(true));
            (rev, refresh, manual, pending, trigger)
        };

        let devices = self.queue.devices_snapshot();
        let default_id = self.queue.default_device_id();
        for dev in devices {
            let is_default = default_id.as_deref().unwrap_or(&dev.id) == dev.id;
            let matches = dev.addresses.iter().any(|a| {
                a.parse::<SocketAddr>()
                    .map(|s| pending.contains(&s.ip().to_string()))
                    .unwrap_or(false)
            });
            let was_online = {
                let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                Self::state_for_locked(&g, &dev.id)
                    .get("online")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
            };
            if refresh || manual.is_some() || matches || trigger == "startup" || was_online {
                self.process_device(
                    &dev,
                    refresh || matches || trigger == "startup",
                    if is_default { manual.as_deref() } else { None },
                )
                .await;
            }
        }

        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.status.insert("running".into(), json!(false));
        g.status.insert("last_finished".into(), json!(now_secs()));
        let rc = g.status.get("run_count").and_then(Value::as_u64).unwrap_or(0) + 1;
        g.status.insert("run_count".into(), json!(rc));
        if g.status.get("revision").and_then(Value::as_u64).unwrap_or(0) == revision {
            let next = self.next_deadline_locked(&g);
            g.status.insert("next_check".into(), json!(next));
            g.status.insert("trigger".into(), json!("deadline"));
        }
    }

    pub async fn run_wg_scan_once(&self) {
        let Ok(_activity) = self.queue.activity_lock.try_lock() else {
            return;
        };
        {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.wg_scanning = true;
            g.wg_message = "识别 WireGuard 中的 iOS 设备".into();
        }
        let mut detected = false;
        let opts = ConnectOptions::default();
        if let Ok(Ok(found)) = tokio::time::timeout(
            Duration::from_secs(35),
            crate::manager::device_info_inproc(None, &opts),
        )
        .await
        {
            if found.get("udid").and_then(Value::as_str).is_some_and(|s| !s.is_empty()) {
                let addr = found.get("address").and_then(Value::as_str).unwrap_or("");
                if self.queue.remember_verified_device(&found, addr, None).is_ok() {
                    detected = true;
                }
            }
        }

        let mut rows = enumerate_wg_candidates(self.queue.device_port()).unwrap_or_default();
        let pairings = pairing_files(&self.data_dir);
        for row in &mut rows {
            let Ok(sock) = row.address.parse::<SocketAddr>() else {
                row.state = "unreachable".into();
                continue;
            };
            if tokio::time::timeout(Duration::from_millis(800), TcpStream::connect(sock))
                .await
                .is_err_and(|_| true)
            {
                row.state = "unreachable".into();
                continue;
            }
            let candidates: Vec<Option<String>> = if pairings.is_empty() {
                vec![None]
            } else {
                pairings.iter().cloned().map(Some).collect()
            };
            let mut verified = false;
            for pf in candidates {
                let p_opts = ConnectOptions {
                    pairing_file: pf.clone(),
                    expected_udid: None,
                    strict_target: true,
                };
                if let Ok(Ok(dev)) = tokio::time::timeout(
                    Duration::from_secs(20),
                    crate::manager::probe_device_inproc(sock, &p_opts),
                )
                .await
                {
                    let model = dev.get("model").and_then(Value::as_str).unwrap_or("");
                    if dev.get("udid").and_then(Value::as_str).is_some_and(|s| !s.is_empty())
                        && (model.starts_with("iPhone") || model.starts_with("iPad"))
                    {
                        let _ = self.queue.remember_verified_device(&dev, &row.address, pf.as_deref());
                        row.device = Some(dev);
                        row.state = "verified".into();
                        detected = true;
                        verified = true;
                        break;
                    }
                }
            }
            if !verified {
                row.state = "unverified".into();
            }
        }

        let verified_count = rows.iter().filter(|r| r.state == "verified").count();
        {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.wg_rows = rows;
            g.wg_scanning = false;
            g.wg_updated = now_f64();
            g.wg_message = if verified_count > 0 {
                "已识别配对的 iOS 设备".into()
            } else {
                "未识别到可连接的配对设备；请检查设备 VPN、解锁和配对状态".into()
            };
        }
        if detected {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let rev = g.status.get("revision").and_then(Value::as_u64).unwrap_or(0) + 1;
            g.status.insert("next_check".into(), json!(now_secs()));
            g.status.insert("revision".into(), json!(rev));
            self.wake.notify_one();
        }
    }

    pub fn spawn_workers(self: &Arc<Self>) {
        // 1. 事件驱动自动续签主循环
        let me = self.clone();
        tokio::spawn(async move {
            loop {
                let wait_dur = {
                    let g = me.inner.lock().unwrap_or_else(|e| e.into_inner());
                    let next = g.status.get("next_check").and_then(Value::as_u64).unwrap_or(0);
                    let now = now_secs();
                    if next == 0 {
                        None
                    } else if next <= now {
                        Some(Duration::ZERO)
                    } else {
                        Some(Duration::from_secs(next - now))
                    }
                };
                match wait_dur {
                    None => me.wake.notified().await,
                    Some(d) if d.is_zero() => {}
                    Some(d) => {
                        let _ = tokio::time::timeout(d, me.wake.notified()).await;
                    }
                }
                me.tick_once().await;
            }
        });

        // 2. WireGuard 按需扫描循环
        let me_wg = self.clone();
        tokio::spawn(async move {
            loop {
                me_wg.wg_wake.notified().await;
                me_wg.run_wg_scan_once().await;
            }
        });

        // 3. IPA 安装队列循环
        let me_q = self.clone();
        tokio::spawn(async move {
            loop {
                let cooldown = me_q.external_cooldown();
                let me_cb = me_q.clone();
                me_q.queue
                    .tick_once(cooldown, &move || {
                        me_cb.queue_now();
                    })
                    .await;
                let _ = tokio::time::timeout(Duration::from_secs(30), me_q.queue.wake.notified()).await;
            }
        });
    }
}

fn observe_inspection(state: &mut Value, apps_val: &Value, now: f64) -> bool {
    let apps = apps_val.as_array().cloned().unwrap_or_default();
    let prev: HashMap<String, f64> = state
        .get("apps")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|a| {
                    Some((
                        a.get("bundle")?.as_str()?.to_string(),
                        a.get("created")?.as_f64()?,
                    ))
                })
                .collect()
        })
        .unwrap_or_default();
    let baseline = signature_time(&apps, now);
    let changed_all = !prev.is_empty()
        && apps.len() == prev.len()
        && apps.iter().all(|a| {
            let b = a.get("bundle").and_then(Value::as_str).unwrap_or("");
            let c = a.get("created").and_then(Value::as_f64).unwrap_or(0.0);
            c > 0.0 && c > *prev.get(b).unwrap_or(&f64::INFINITY)
        });
    let initial = state.get("last_success").and_then(Value::as_f64).unwrap_or(0.0) <= 0.0;
    state["apps"] = Value::Array(apps);
    state["signature_baseline"] = baseline.map(|b| json!(b as u64)).unwrap_or(Value::Null);
    state["last_query"] = json!(now as u64);
    state["last_seen"] = json!(now as u64);
    state["online"] = json!(true);
    state["error"] = Value::Null;
    state["error_code"] = Value::Null;
    if let Some(b) = baseline {
        if (initial || changed_all)
            && b > state.get("last_success").and_then(Value::as_f64).unwrap_or(0.0)
        {
            state["last_success"] = json!(b as u64);
            state["last_success_source"] = json!("device_signature");
        }
        return initial || changed_all;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renewal_decision_respects_elapsed_and_due_rules() {
        let now = 1_796_600_000.0;
        let state = json!({
            "online": true,
            "last_success": now - 4.0 * 86400.0,
            "apps": [{"bundle": "app.ehpanda", "created": now - 4.0 * 86400.0, "expires_at": now + 3.0 * 86400.0}],
        });
        let rule_elapsed = json!({"mode": "elapsed", "days": 3.0, "enabled": true});
        assert!(renewal_decision(&rule_elapsed, &state, now).0);

        let rule_paused = json!({"mode": "elapsed", "days": 3.0, "enabled": false});
        assert!(!renewal_decision(&rule_paused, &state, now).0);

        let rule_due = json!({"mode": "due", "days": 2.0, "enabled": true});
        assert!(!renewal_decision(&rule_due, &state, now).0);
    }
}
