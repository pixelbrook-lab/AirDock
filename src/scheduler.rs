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

use serde_json::{json, Map, Value};
use tokio::net::TcpStream;
use tokio::sync::Notify;

use crate::config::{atomic_write_json, now_f64, now_secs};
use crate::events::DeviceEvent;
use crate::phone::ConnectOptions;
use crate::queue::{InstallQueue, QueueError};
use crate::registry::{enumerate_wg_candidates, pairing_files, DeviceRow, WgCandidateRow};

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

const DAY: f64 = 86400.0;
const HOUR: f64 = 3600.0;
const COOLDOWN: u64 = 21600;

fn app_deadline(rule: &Value, app: &Value) -> Option<f64> {
    if crate::inventory::blocked(app) {
        return None;
    }
    let days = rule["days"].as_f64().unwrap_or(3.).clamp(0., 30.);
    let exp = app["expires_at"].as_f64()?;
    let created = app["created"].as_f64().filter(|v| *v > 0. && *v < exp);
    if rule["mode"] == "elapsed" {
        let start = created?;
        // A longer interval must not allow a short-lived profile to lapse.
        Some((start + days.max(0.01) * DAY).min(exp - DAY.min((exp - start) * 0.25)))
    } else {
        // Protect against a threshold longer than the signature lifetime.
        let threshold = created.map_or(days * DAY, |c| (days * DAY).min((exp - c) * 0.9));
        Some(exp - threshold)
    }
}

fn selected_apps(rule: &Value, apps: &[Value], manual: Option<&str>, now: f64) -> HashSet<String> {
    apps.iter()
        .filter(|a| !crate::inventory::blocked(a))
        .filter(|a| match manual {
            Some("all") => true,
            Some("due") => a["expires_at"]
                .as_f64()
                .is_some_and(|t| t - now <= 3. * DAY),
            Some(_) => false,
            None => rule["enabled"] != false && app_deadline(rule, a).is_some_and(|d| d <= now),
        })
        .filter_map(|a| a["bundle"].as_str().map(str::to_string))
        .collect()
}

pub fn renewal_decision(rule: &Value, state: &Value, now: f64) -> (bool, &'static str) {
    if rule["enabled"] == false {
        return (false, "此设备已暂停自动续签，仍会识别设备");
    }
    let apps = state["apps"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    if apps.is_empty() {
        return (false, "未找到此账户仍安装的受管应用");
    }
    if apps.iter().any(|a| {
        !crate::inventory::blocked(a) && a["created"].as_f64().is_some_and(|v| v > now + 300.)
    }) {
        return (false, "系统时间早于设备签名时间，请检查时间设置");
    }
    if now < state["retry_after"].as_f64().unwrap_or(0.) {
        return (false, "续签请求冷却中，仍会检查设备");
    }
    if apps
        .iter()
        .any(|a| app_deadline(rule, a).is_some_and(|d| d <= now))
    {
        return (true, "存在达到续签条件的应用");
    }
    if crate::inventory::problems(apps) > 0 {
        return (false, "部分受管应用缺档或无法核验，请查看应用列表");
    }
    (false, "尚未达到续签条件")
}

fn retry_delay(apps: &[Value], now: f64) -> f64 {
    let remaining = apps
        .iter()
        .filter_map(|a| a["expires_at"].as_f64())
        .fold(f64::INFINITY, f64::min)
        - now;
    if remaining <= 6. * HOUR {
        600.
    } else if remaining <= DAY {
        1800.
    } else {
        7200.
    }
}

fn next_for(rule: &Value, state: &Value, account_retry: f64, now: f64) -> Option<f64> {
    if rule["enabled"] == false {
        return None;
    }
    let apps = state["apps"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    let probe = state["recheck_at"].as_f64().filter(|t| *t > now);
    if state["online"] != true {
        return Some(probe.unwrap_or(now + retry_delay(apps, now)));
    }
    let mut next = apps
        .iter()
        .filter_map(|a| app_deadline(rule, a))
        .reduce(f64::min);
    if let Some(due) = next {
        let allow = state["retry_after"]
            .as_f64()
            .unwrap_or(0.)
            .max(account_retry);
        let wake = due.max(allow);
        next = Some(if wake <= now {
            probe.unwrap_or(now + retry_delay(apps, now))
        } else {
            wake
        });
    }
    if let Some(p) = probe {
        next = Some(next.map_or(p, |d| d.min(p)));
    }
    if next.is_none() && crate::inventory::problems(apps) > 0 {
        next = Some(now + 2. * HOUR);
    }
    next
}

fn schedule_recheck(state: &mut Value, now: f64) {
    let apps = state["apps"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    let delay = retry_delay(apps, now);
    state["recheck_at"] = json!((now + delay) as u64);
}

fn pending_repair(mode: &str) -> Option<&str> {
    mode.strip_prefix("repair:").filter(|id| !id.is_empty())
}
fn routes(target: &DeviceRow, state: &Value, preferred: Option<&str>) -> Vec<SocketAddr> {
    let mut seen = HashSet::new();
    preferred
        .into_iter()
        .filter(|a| target.addresses.iter().any(|p| p == a))
        .chain(state["address"].as_str())
        .chain(target.addresses.iter().map(String::as_str))
        .filter_map(|s| s.parse().ok())
        .filter(|s| seen.insert(*s))
        .collect()
}
fn log_decision(state: &mut Value, now: u64, why: &str, action: &str) {
    let event = json!({"time":now,"source":why,"result":action,"online":state["online"],
        "apps":state["apps"].as_array().map_or(0,Vec::len),
        "incomplete":state["apps"].as_array().map_or(0,|a|crate::inventory::problems(a)),
        "retry":state["recheck_at"].as_u64().or_else(||state["retry_after"].as_u64())});
    if !state["checks"].is_array() {
        state["checks"] = json!([]);
    }
    let rows = state["checks"].as_array_mut().unwrap();
    rows.retain(|e| {
        e["time"]
            .as_u64()
            .is_some_and(|t| t >= now.saturating_sub(14 * 86400))
    });
    if rows.last().is_some_and(|prev| {
        prev["result"] == action
            && prev["online"] == event["online"]
            && prev["incomplete"] == event["incomplete"]
            && prev["apps"] == event["apps"]
            && now.saturating_sub(prev["time"].as_u64().unwrap_or(0)) < 3600
    }) {
        return;
    }
    rows.push(event);
    if rows.len() > 336 {
        rows.drain(..rows.len() - 336);
    }
}
fn safe_code(e: &str) -> String {
    if !e.is_empty() && e.len() <= 90 && e.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_') {
        e.to_string()
    } else {
        "renewal_operation_failed".into()
    }
}
fn problem_message(code: &str, attempted: bool) -> String {
    let msg = match code {
        "cooldown" => "签发请求处于冷却期，期满后可重试",
        "renewal_state_write_failed" => "续签保护状态无法保存，未请求 Apple，请检查磁盘",
        "account_verification_needed" => "请重新登录并保存密码",
        "recovery_target_changed" => "补签目标已变化，请刷新设备后确认",
        "certificate_unavailable_no_revocation" | "recovery_certificate_mismatch" => {
            "未找到匹配的现有签名证书，已停止，未撤销或新建证书"
        }
        "recovery_entitlements_mismatch" | "increased_memory_limit_missing" => {
            "新描述文件未授予所需权限，已停止写入"
        }
        "recovery_extension_needs_reinstall" => "扩展缺少可验证的权限信息，请检查原安装包",
        "recovery_write_unconfirmed"
        | "recovery_readback_failed"
        | "renewal_verification_failed" => "写入结果未完全确认，请重新识别设备后核对",
        "device_record_write_failed" => "保存设备记录失败，请检查存储",
        "device_connection_failed" | "device_query_timeout" | "device_query_failed" => {
            "暂时无法核验设备，等待上线事件或下次定时复查"
        }
        _ if attempted => "签发未完成，请查看错误码和设备状态",
        _ => "检查未完成，请核对设备及本地记录",
    };
    format!("{msg}（{code}）")
}

struct SchedulerInner {
    status: Map<String, Value>,
    pending_ips: HashSet<String>,
    pending_devices: HashSet<String>,
    announced: HashSet<SocketAddr>,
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
    default_phone: Option<SocketAddr>,
    inner: Mutex<SchedulerInner>,
}

impl PresenceScheduler {
    pub fn open(
        state_file: &Path,
        data_dir: &Path,
        queue: Arc<InstallQueue>,
        default_phone: Option<SocketAddr>,
    ) -> Arc<Self> {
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
        status
            .entry("interval_hours")
            .or_insert_with(|| json!(interval_hours));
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
        for key in ["manual_mode", "manual_target", "force_probe"] {
            status.remove(key);
        }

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
            default_phone,
            inner: Mutex::new(SchedulerInner {
                status,
                pending_ips: HashSet::new(),
                pending_devices: HashSet::new(),
                announced: HashSet::new(),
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
        g.status
            .get("running")
            .and_then(Value::as_bool)
            .unwrap_or(false)
            || g.status.get("manual_mode").is_some_and(|v| !v.is_null())
            || g.wg_scanning
    }

    pub fn external_cooldown(&self) -> f64 {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.status
            .get("retry_after")
            .and_then(Value::as_f64)
            .unwrap_or(0.0)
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

    fn persist_locked(&self, g: &mut SchedulerInner) -> Result<(), String> {
        let mut status = g.status.clone();
        // Never replay a manual write or stale busy flag across a restart.
        for k in ["manual_mode", "manual_target", "force_probe"] {
            status.remove(k);
        }
        status.insert("saved_at".into(), json!(now_secs()));
        let res = atomic_write_json(&self.state_file, &status);
        if res.is_ok() {
            g.status.insert("saved_at".into(), json!(now_secs()));
        }
        res
    }

    fn rule_locked(g: &SchedulerInner, ident: &str) -> Value {
        let old = g
            .status
            .get("mode")
            .and_then(Value::as_str)
            .unwrap_or("due");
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

    fn save_device_locked(&self, g: &mut SchedulerInner, ident: &str, state: Value) {
        let msg = state
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("等待设备")
            .to_string();
        if !g.status.get("device_states").is_some_and(Value::is_object) {
            g.status.insert("device_states".into(), json!({}));
        }
        if let Some(m) = g
            .status
            .get_mut("device_states")
            .and_then(Value::as_object_mut)
        {
            m.insert(ident.to_string(), state);
        }
        g.status.insert("message".into(), json!(msg));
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
        if ev.source == "bonjour" {
            if let Some(address) = ev
                .port
                .and_then(|port| ev.ip.parse().ok().map(|ip| SocketAddr::new(ip, port)))
            {
                if !known
                    .iter()
                    .any(|d| d.addresses.contains(&address.to_string()))
                {
                    let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                    if g.announced.len() < 16 {
                        g.announced.insert(address);
                    }
                    self.wg_wake.notify_one();
                }
            }
        }
        if known.is_empty() {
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
        let rev = g
            .status
            .get("revision")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            + 1;
        g.status.insert("next_check".into(), json!(now_secs() + 1));
        g.status.insert("trigger".into(), json!(ev.source));
        g.status.insert("last_event".into(), json!(now_secs()));
        g.status.insert("revision".into(), json!(rev));
        self.wake.notify_one();
    }

    pub fn queue_now(&self) -> Value {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let rev = g
            .status
            .get("revision")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            + 1;
        g.status.insert("next_check".into(), json!(now_secs()));
        g.status.insert("revision".into(), json!(rev));
        g.status.insert("force_probe".into(), json!(true));
        g.status.insert("trigger".into(), json!("check"));
        g.status.insert(
            "message".into(),
            json!("已唤醒常驻探测，识别设备后按各自规则处理"),
        );
        self.wake.notify_one();
        Value::Object(g.status.clone())
    }

    pub fn queue_manual(&self, mode_raw: &str) -> Result<Value, QueueError> {
        let mode = if mode_raw == "now" { "all" } else { mode_raw };
        let target = self
            .queue
            .default_device_id()
            .ok_or_else(|| QueueError::new("请先识别设备"))?;
        if !matches!(mode, "all" | "due") && pending_repair(mode).is_none() {
            return Err(QueueError::new("续签方式无效"));
        }
        if self.queue.activity_lock.try_lock().is_err() {
            return Err(QueueError::new("已有设备操作，请稍后重试"));
        }
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.status
            .get("running")
            .and_then(Value::as_bool)
            .unwrap_or(false)
            || g.status.get("manual_mode").is_some_and(|v| !v.is_null())
        {
            return Err(QueueError::new("已有设备操作，请稍后重试"));
        }
        let rev = g
            .status
            .get("revision")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            + 1;
        if let Some(id) = pending_repair(mode) {
            let st = Self::state_for_locked(&g, &target);
            if !st["apps"].as_array().is_some_and(|apps| {
                apps.iter()
                    .any(|a| a["bundle"] == id && a["can_repair"] == true)
            }) {
                return Err(QueueError::new("目标不是已核验的缺档应用，请刷新后重试"));
            }
        }
        g.status.insert("manual_target".into(), json!(target));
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
        let enabled = body.get("enabled").and_then(Value::as_bool).unwrap_or(true);
        let days = body
            .get("days")
            .and_then(Value::as_f64)
            .filter(|d| d.is_finite())
            .ok_or_else(|| QueueError::new("天数须为 0～30；按间隔续签时至少 0.01 天。"))?;
        let min_days = if mode == "elapsed" { 0.01 } else { 0.0 };
        if days < min_days || days > 30.0 {
            return Err(QueueError::new(
                "天数须为 0～30；按间隔续签时至少 0.01 天。",
            ));
        }

        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let old_status = g.status.clone();
        let old_pending = g.pending_devices.clone();
        let default_probe = g
            .status
            .get("probe_seconds")
            .and_then(Value::as_f64)
            .unwrap_or(60.0);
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
        if let Some(rules) = g
            .status
            .get_mut("device_rules")
            .and_then(Value::as_object_mut)
        {
            rules.insert(
                ident.to_string(),
                json!({"mode": mode, "days": days, "enabled": enabled}),
            );
        }
        let rev = g
            .status
            .get("revision")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            + 1;
        g.status.insert("probe_seconds".into(), json!(probe));
        g.pending_devices.insert(ident.to_owned());
        g.status.insert("trigger".into(), json!("settings"));
        g.status.insert("next_check".into(), json!(now_secs()));
        g.status.insert("revision".into(), json!(rev));
        g.status
            .insert("message".into(), json!("设备规则已保存，已唤醒常驻探测"));
        if self.persist_locked(&mut g).is_err() {
            g.status = old_status;
            g.pending_devices = old_pending;
            return Err(QueueError::new("无法保存续签规则，请检查存储"));
        }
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
            self.queue
                .set_network_selection("manual", address, Some(&dev))?;
            self.queue_now();
            return Ok(self.network_public());
        }
        Err(QueueError::new("未知设备操作"))
    }

    fn next_deadline_locked(&self, g: &SchedulerInner) -> u64 {
        let now = now_f64();
        let retry = self.queue.retry_after();
        let mut deadline = (g.retry_at > 0.).then_some(g.retry_at.max(now));
        for dev in self.queue.devices_snapshot() {
            let st = Self::state_for_locked(g, &dev.id);
            let rule = Self::rule_locked(g, &dev.id);
            if let Some(t) = next_for(&rule, &st, retry, now) {
                deadline = Some(deadline.map_or(t, |v| v.min(t)));
            }
        }
        deadline.map_or(0, |d| d as u64 + 1)
    }

    async fn inspect_target(
        &self,
        target: &DeviceRow,
        state: &Value,
        opts: &ConnectOptions,
    ) -> Result<(SocketAddr, Value), String> {
        let choice = (self.queue.network_mode() == "manual").then(|| self.queue.device_address());
        let mut last = "device_connection_failed".to_owned();
        for sock in routes(target, state, choice.as_deref()) {
            if !matches!(
                tokio::time::timeout(Duration::from_millis(1200), TcpStream::connect(sock)).await,
                Ok(Ok(_))
            ) {
                continue;
            }
            match tokio::time::timeout(
                Duration::from_secs(24),
                crate::manager::inspect_device_inproc(Some(sock), opts),
            )
            .await
            {
                Ok(Ok(v)) if v["device"]["udid"] == target.udid => return Ok((sock, v)),
                Ok(Ok(_)) => last = "device_identity_mismatch".into(),
                Ok(Err(e)) if e.starts_with("managed_inventory_") => return Err(e),
                Ok(Err(_)) => last = "device_query_failed".into(),
                Err(_) => last = "device_query_timeout".into(),
            }
        }
        Err(last)
    }

    // A single confirmed reappearance should trigger an inspection even if the
    // previous connectivity flag is false.
    fn queue_verified(&self, verified_ids: HashSet<String>) {
        if verified_ids.is_empty() {
            return;
        }
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.pending_devices.extend(verified_ids);
        g.status.insert("trigger".into(), json!("discovery"));
        let rev = g
            .status
            .get("revision")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            + 1;
        g.status.insert("next_check".into(), json!(now_secs()));
        g.status.insert("revision".into(), json!(rev));
        self.wake.notify_one();
    }

    // Called only after the worker has claimed the activity mutex.
    async fn process_device(&self, target: &DeviceRow, manual: Option<&str>, trigger: &str) {
        let (mut state, rule) = {
            let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            (
                Self::state_for_locked(&g, &target.id),
                Self::rule_locked(&g, &target.id),
            )
        };
        let opts = ConnectOptions {
            pairing_file: target.pairing.clone(),
            expected_udid: Some(target.udid.clone()),
            strict_target: true,
        };
        let mut attempted = false;
        let mut started = manual.is_some();
        let mut result_kind = "checked";
        let mut partial = false;
        let mut updated = 0;
        let mut full_success = None;
        if started {
            self.queue
                .renewal_start(&target.udid, &target.display_name());
        }
        let outcome: Result<(), String> = async {
            let inspection = tokio::time::timeout(
                Duration::from_secs(55),
                self.inspect_target(target, &state, &opts),
            )
            .await
            .map_err(|_| "device_query_timeout")?;
            state["last_probe"] = json!(now_secs());
            let (sock, inspection) = inspection?;
            let now = now_f64();
            observe_inspection(&mut state, &inspection["apps"], now);
            state["address"] = json!(sock.to_string());
            state["profiles_total"] = inspection["profiles_total"].clone();
            state["unparsed_profiles"] = inspection["unparsed_profiles"].clone();
            state["recheck_at"] = Value::Null;
            let current = self
                .queue
                .remember_verified_device(
                    &inspection["device"],
                    &sock.to_string(),
                    target.pairing.as_deref(),
                )
                .map_err(|_| "device_record_write_failed")?;
            if current.id != target.id {
                return Err("device_identity_mismatch".into());
            }
            self.queue.auto_jit.network_seen(&target.id);
            let (due, message) = renewal_decision(&rule, &state, now);
            let apps = state["apps"].as_array().cloned().unwrap_or_default();
            let unavailable = inspection["unparsed_profiles"].as_u64().unwrap_or(0);
            if unavailable > 0 {
                state["message"] = json!("部分描述文件无法解析，未执行签名，请检查原文件");
                schedule_recheck(&mut state, now);
                if manual.is_some() {
                    return Err("recovery_unreadable_profiles".into());
                }
                result_kind = "profile_parse_error";
                return Ok(());
            }
            let missing = crate::inventory::problems(&apps);
            state["message"] = json!(if missing > 0 {
                format!(
                    "已识别 {} 款应用，{} 款缺档或需核验。{}",
                    apps.len(),
                    missing,
                    message
                )
            } else {
                message.into()
            });
            {
                let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                self.save_device_locked(&mut g, &target.id, state.clone());
            }
            if manual.is_none() && !due {
                return Ok(());
            }
            let repair = manual.and_then(pending_repair);
            let selected = selected_apps(&rule, &apps, manual, now);
            if let Some(id) = repair {
                if !apps
                    .iter()
                    .any(|a| a["bundle"] == id && a["can_repair"] == true)
                {
                    return Err("recovery_target_changed".into());
                }
            } else if selected.is_empty() {
                partial = missing > 0;
                state["message"] = json!(if partial {
                    "存在缺档或无法核验的应用，请单独检查并补签"
                } else {
                    "无需续签"
                });
                return Ok(());
            }
            if !crate::apple::read_account(&self.data_dir)
                .is_some_and(|a| !a.password.is_empty() && a.team_id.is_some())
            {
                state["message"] = json!("请先登录 Apple 账户并保存密码");
                schedule_recheck(&mut state, now);
                if manual.is_some() {
                    return Err("account_verification_needed".into());
                }
                result_kind = "account_unavailable";
                return Ok(());
            }
            let account_retry = self.queue.retry_after();
            if now < account_retry {
                state["message"] = json!("账户请求冷却中，期满后重新检查");
                result_kind = "account_cooldown";
                if manual.is_some() {
                    return Err("cooldown".into());
                }
                return Ok(());
            }
            if now < state["retry_after"].as_f64().unwrap_or(0.) {
                return Err("cooldown".into());
            }
            // A rule can be paused while the read-only check is in flight.
            if manual.is_none() {
                let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                if Self::rule_locked(&g, &target.id) != rule {
                    return Ok(());
                }
            }
            let begin = now_secs();
            state["last_attempt"] = json!(begin);
            state["retry_after"] = json!(begin + COOLDOWN);
            state["message"] = json!(if repair.is_some() {
                "正在补签缺失的描述文件"
            } else {
                "正在续签选中的应用"
            });
            {
                let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                self.save_device_locked(&mut g, &target.id, state.clone());
                g.status.insert("last_attempt".into(), json!(begin));
                self.persist_locked(&mut g)
                    .map_err(|_| "renewal_state_write_failed")?;
            }
            attempted = true;
            if !started {
                self.queue
                    .renewal_start(&target.udid, &target.display_name());
                started = true;
            }
            let mut cb = |line: &str| self.queue.renewal_line(line);
            let work = async {
                if let Some(bid) = repair {
                    crate::repair::recover(sock, &opts, bid, &mut cb).await
                } else {
                    crate::manager::renew_device_inproc(Some(sock), &opts, Some(&selected), cb)
                        .await
                }
            };
            let result = tokio::time::timeout(Duration::from_secs(420), work)
                .await
                .map_err(|_| "worker_timeout_or_verification")?
                .map_err(|e| {
                    crate::apple::failure_code(&e)
                        .map(|c| format!("apple_{c}"))
                        .unwrap_or_else(|| safe_code(&e))
                })?;
            let after = result["apps"]
                .as_array()
                .ok_or("renewal_verification_failed")?;
            if let Some(bid) = repair {
                if !after
                    .iter()
                    .any(|a| a["bundle"] == bid && a["status"] == "valid")
                {
                    return Err("recovery_readback_failed".into());
                }
            } else if !crate::manager::verify_selection(&apps, after, &selected) {
                return Err("renewal_verification_failed".into());
            }
            // Inventory loss is never a successful all-apps result.
            let lost = apps
                .iter()
                .filter(|a| !after.iter().any(|b| a["bundle"] == b["bundle"]))
                .count();
            let remaining = lost + crate::inventory::problems(after);
            partial = remaining > 0;
            updated = if repair.is_some() { 1 } else { selected.len() };
            let now = now_f64();
            observe_inspection(&mut state, &result["apps"], now);
            state["profiles_total"] = result["profiles_total"].clone();
            state["last_completed"] = json!(now as u64);
            state["retry_after"] = json!(0);
            state["last_result"] =
                json!({"updated":updated,"incomplete":remaining,"time":now as u64});
            result_kind = if partial {
                "partial"
            } else if repair.is_some() {
                "repair_verified"
            } else {
                "renewed"
            };
            if !partial {
                state["last_success"] = json!(now as u64);
                state["last_success_source"] = json!("verified_renewal");
                full_success = Some(now as u64);
            }
            state["message"] = json!(format!(
                "已回读确认 {} 款，{} 款仍需处理",
                updated, remaining
            ));
            Ok(())
        }
        .await;
        if let Err(code) = &outcome {
            state["error_code"] = json!(code);
            state["error"] = json!(code);
            result_kind = code;
            if attempted {
                self.append_worker_failure_log(target, code, code);
            }
            if code.starts_with("device_") || code.starts_with("managed_inventory_") {
                state["online"] = json!(false);
                state["last_probe"] = json!(now_secs());
                schedule_recheck(&mut state, now_f64());
            }
            if code == "renewal_state_write_failed" {
                state["retry_after"] = json!(0);
                schedule_recheck(&mut state, now_f64());
            }
            state["message"] = json!(problem_message(code, attempted));
        }
        if started {
            let label = if manual.and_then(pending_repair).is_some() {
                "指定应用补签"
            } else if manual.is_some() {
                "手动续签"
            } else {
                "自动续签"
            };
            let ok = outcome.is_ok();
            let title = if !ok {
                format!("{label}未完成")
            } else if partial {
                format!("{label}部分完成，已确认 {updated} 款，仍有应用需处理")
            } else if updated == 0 {
                "手动续签检查完成，无需续签".to_string()
            } else {
                format!("{label}成功，已确认 {updated} 款")
            };
            let code = outcome.as_ref().err().map(String::as_str);
            let detail = if ok { None } else { state["message"].as_str() };
            self.queue.record_activity(
                &target.id,
                &target.display_name(),
                ok,
                &title,
                code,
                detail,
            );
            self.queue.renewal_finish(ok, code, detail);
            self.queue.renewal_summary(partial, &title);
        }
        log_decision(&mut state, now_secs(), trigger, result_kind);
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(t) = full_success {
            g.status.insert("last_success".into(), json!(t));
        }
        self.save_device_locked(&mut g, &target.id, state);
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
            let _ = writeln!(
                f,
                "=== {} (resident probe)",
                crate::apple::iso8601_utc(now_secs())
            );
            let _ = writeln!(f, "failure_stage: worker_verify\ndevice: {}", target.id);
            let _ = writeln!(f, "Error: {}", json!({"code": code, "message": msg}));
            let _ = writeln!(f, "result: 1");
        }
    }

    pub async fn tick_once(&self) {
        // Do not consume a user request until the whole device operation is reserved.
        let Ok(_activity) = self.queue.activity_lock.try_lock() else {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.status.insert("next_check".into(), json!(now_secs() + 5));
            g.status
                .insert("message".into(), json!("已有设备操作，完成后继续执行"));
            return;
        };
        let (revision, refresh, manual, manual_target, pending, trigger, pending_devices) = {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let rev = g
                .status
                .get("revision")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let refresh = g
                .status
                .remove("force_probe")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let manual = g
                .status
                .remove("manual_mode")
                .and_then(|v| v.as_str().map(String::from));
            let target = g
                .status
                .remove("manual_target")
                .and_then(|v| v.as_str().map(String::from));
            let pending = std::mem::take(&mut g.pending_ips);
            let pending_devices = std::mem::take(&mut g.pending_devices);
            let trigger = g
                .status
                .get("trigger")
                .and_then(Value::as_str)
                .unwrap_or("deadline")
                .to_string();
            g.retry_at = 0.;
            g.status.insert("last_check".into(), json!(now_secs()));
            g.status.insert("running".into(), json!(true));
            (
                rev,
                refresh,
                manual,
                target,
                pending,
                trigger,
                pending_devices,
            )
        };
        let devices = self.queue.devices_snapshot();
        if devices.is_empty() && (refresh || trigger == "startup") {
            self.wg_wake.notify_one();
        }
        for dev in devices {
            let event = dev
                .addresses
                .iter()
                .filter_map(|a| a.parse::<SocketAddr>().ok())
                .any(|a| pending.contains(&a.ip().to_string()));
            let targeted = manual_target.as_deref() == Some(dev.id.as_str());
            let scheduled = {
                let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                let st = Self::state_for_locked(&g, &dev.id);
                let rule = Self::rule_locked(&g, &dev.id);
                let now = now_f64();
                st["recheck_at"]
                    .as_f64()
                    .is_some_and(|t| t <= now && rule["enabled"] != false)
                    || (trigger == "deadline"
                        && st["online"] != true
                        && rule["enabled"] != false
                        && st["recheck_at"].as_f64().is_none())
                    || (trigger == "deadline"
                        && st["apps"].as_array().is_some_and(|a| {
                            !a.is_empty() && crate::inventory::problems(a) == a.len()
                        }))
                    || (st["online"] == true
                        && renewal_decision(&rule, &st, now).0
                        && now >= self.queue.retry_after())
            };
            if targeted
                || refresh
                || event
                || pending_devices.contains(&dev.id)
                || trigger == "startup"
                || scheduled
            {
                self.process_device(
                    &dev,
                    if targeted { manual.as_deref() } else { None },
                    &trigger,
                )
                .await;
            }
        }
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.status.insert("running".into(), json!(false));
        g.status.insert("last_finished".into(), json!(now_secs()));
        let count = g
            .status
            .get("run_count")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            + 1;
        g.status.insert("run_count".into(), json!(count));
        if g.status
            .get("revision")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            == revision
        {
            let next = self.next_deadline_locked(&g);
            g.status.insert("next_check".into(), json!(next));
            g.status.insert("trigger".into(), json!("deadline"));
        }
        if self.persist_locked(&mut g).is_err() {
            g.status.insert(
                "message".into(),
                json!("无法保存检查结果，请检查可用空间和目录权限"),
            );
        }
    }

    pub async fn run_wg_scan_once(&self) {
        let Ok(_activity) = self.queue.activity_lock.try_lock() else {
            tokio::time::sleep(Duration::from_secs(4)).await;
            self.wg_wake.notify_one();
            return;
        };
        {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.wg_scanning = true;
            g.wg_message = "识别 WireGuard 中的 iOS 设备".into();
        }
        let mut verified_ids = HashSet::new();
        let mut rows = enumerate_wg_candidates(self.queue.device_port()).unwrap_or_default();
        let pairings = pairing_files(&self.data_dir);
        let mut hints = {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut g.announced)
        };
        if self.queue.devices_snapshot().is_empty() {
            hints.extend(self.default_phone);
            hints.extend(self.queue.device_address().parse::<SocketAddr>().ok());
            if let Ok(addr) = fs::read_to_string(self.data_dir.join("state/phone-addr")) {
                hints.extend(addr.trim().parse::<SocketAddr>().ok());
            }
        }
        for addr in hints {
            if rows.iter().any(|row| row.address == addr.to_string()) {
                continue;
            }
            for path in &pairings {
                let opts = ConnectOptions {
                    pairing_file: Some(path.clone()),
                    strict_target: true,
                    ..Default::default()
                };
                if let Ok(Ok(dev)) = tokio::time::timeout(
                    Duration::from_secs(12),
                    crate::manager::probe_device_inproc(addr, &opts),
                )
                .await
                {
                    if let Ok(saved) =
                        self.queue
                            .remember_verified_device(&dev, &addr.to_string(), Some(path))
                    {
                        verified_ids.insert(saved.id);
                        break;
                    }
                }
            }
        }
        for row in &mut rows {
            let Ok(sock) = row.address.parse::<SocketAddr>() else {
                row.state = "unreachable".into();
                continue;
            };
            if !matches!(
                tokio::time::timeout(Duration::from_millis(800), TcpStream::connect(sock)).await,
                Ok(Ok(_))
            ) {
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
                    if dev
                        .get("udid")
                        .and_then(Value::as_str)
                        .is_some_and(|s| !s.is_empty())
                        && (model.starts_with("iPhone") || model.starts_with("iPad"))
                    {
                        let Ok(saved) =
                            self.queue
                                .remember_verified_device(&dev, &row.address, pf.as_deref())
                        else {
                            continue;
                        };
                        verified_ids.insert(saved.id);
                        row.device = Some(dev);
                        row.state = "verified".into();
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
        drop(_activity);
        self.queue_verified(verified_ids);
    }

    pub fn spawn_workers(self: &Arc<Self>) {
        // 1. 事件驱动自动续签主循环
        let me = self.clone();
        tokio::spawn(async move {
            loop {
                let wait_dur = {
                    let g = me.inner.lock().unwrap_or_else(|e| e.into_inner());
                    let next = g
                        .status
                        .get("next_check")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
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
                let _ =
                    tokio::time::timeout(Duration::from_secs(30), me_q.queue.wake.notified()).await;
            }
        });
    }
}

fn observe_inspection(state: &mut Value, apps_val: &Value, now: f64) {
    let apps = apps_val.as_array().cloned().unwrap_or_default();
    let active: Vec<_> = apps
        .iter()
        .filter(|a| !crate::inventory::blocked(a))
        .cloned()
        .collect();
    state["signature_baseline"] = signature_time(&active, now)
        .map(|b| json!(b as u64))
        .unwrap_or(Value::Null);
    state["apps"] = Value::Array(apps);
    state["last_query"] = json!(now as u64);
    state["last_seen"] = json!(now as u64);
    state["last_probe"] = json!(now as u64);
    state["online"] = json!(true);
    state["error"] = Value::Null;
    state["error_code"] = Value::Null;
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

#[cfg(test)]
mod regressions {
    use super::*;
    const NOW: f64 = 1_800_000_000.;
    fn app(b: &str, left: f64) -> Value {
        json!({"bundle":b,"created":NOW+(left-7.)*DAY,"expires_at":NOW+left*DAY,"status":"valid"})
    }
    fn elapsed() -> Value {
        json!({"enabled":true,"mode":"elapsed","days":3})
    }
    #[test]
    fn only_due_excludes_fresh_and_missing() {
        let rows = vec![
            app("old", 2.),
            app("new", 6.),
            json!({"bundle":"missing","status":"missing"}),
        ];
        assert_eq!(
            selected_apps(&elapsed(), &rows, Some("due"), NOW),
            HashSet::from(["old".to_string()])
        );
        assert_eq!(selected_apps(&elapsed(), &rows, Some("all"), NOW).len(), 2);
        assert!(selected_apps(&elapsed(), &rows, Some("repair:missing"), NOW).is_empty());
        assert_eq!(crate::inventory::problems(&rows), 1);
    }
    #[test]
    fn old_global_timestamp_cannot_override_per_app_deadlines() {
        let fresh = app("fresh", 6.);
        let old = app("old", 1.);
        let state = json!({"online":true,"last_success":NOW-DAY,"apps":[old,fresh]});
        assert!(renewal_decision(&elapsed(), &state, NOW).0);
        assert_eq!(
            selected_apps(&elapsed(), state["apps"].as_array().unwrap(), None, NOW),
            HashSet::from(["old".into()])
        );
        let replacement = json!({"online":true,"last_success":NOW-6.*DAY,"apps":[fresh]});
        assert_eq!(
            next_for(&elapsed(), &replacement, 0., NOW),
            Some(NOW + 2. * DAY)
        );
        assert!(!renewal_decision(&elapsed(), &replacement, NOW).0);
    }
    #[test]
    fn interval_and_threshold_are_bounded_by_lifetime() {
        let a = app("fresh", 7.);
        for mode in ["due", "elapsed"] {
            let t = app_deadline(&json!({"mode":mode,"days":30}), &a).unwrap();
            assert!(t > NOW && t < NOW + 7. * DAY);
        }
    }
    #[test]
    fn offline_backoff_cooldowns_and_pause() {
        for (left, wake) in [(0.1, 600.), (0.5, 1800.), (2., 7200.)] {
            let mut st = json!({"online":false,"apps":[app("a",left)]});
            schedule_recheck(&mut st, NOW);
            assert_eq!(next_for(&elapsed(), &st, 0., NOW), Some(NOW + wake));
            assert_eq!(next_for(&json!({"enabled":false}), &st, 0., NOW), None);
        }
        let mut st = json!({"online":true,"apps":[app("a",2.)]});
        assert_eq!(
            next_for(&elapsed(), &st, NOW + 1200., NOW),
            Some(NOW + 1200.)
        );
        st["retry_after"] = json!(NOW + 1600.);
        assert_eq!(
            next_for(&elapsed(), &st, NOW + 1200., NOW),
            Some(NOW + 1600.)
        );
        assert!(!renewal_decision(&elapsed(), &st, NOW).0);
    }
    #[test]
    fn avoid_duplicate_route_and_unknown_override() {
        let d = DeviceRow {
            addresses: vec!["127.0.0.1:1".into(), "127.0.0.1:2".into()],
            ..Default::default()
        };
        let st = json!({"address":"127.0.0.1:1"});
        let r = routes(&d, &st, Some("127.0.0.1:2"));
        assert_eq!(r.iter().map(|a| a.port()).collect::<Vec<_>>(), vec![2, 1]);
        assert_eq!(routes(&d, &st, Some("127.0.0.1:3")).len(), 2);
    }
    #[test]
    fn bounded_check_history_preserves_important_transitions() {
        let mut st = json!({"online":true,"apps":[]});
        for i in 0..400 {
            log_decision(&mut st, NOW as u64 + i * 3600, "deadline", "checked");
        }
        assert_eq!(st["checks"].as_array().unwrap().len(), 336);
        log_decision(&mut st, NOW as u64 + 399 * 3600 + 2, "neighbor", "partial");
        assert_eq!(st["checks"][335]["result"], "partial");
    }
    fn fixture() -> (PathBuf, Arc<PresenceScheduler>) {
        let dir = std::env::temp_dir().join(format!("ad-sc-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let q = InstallQueue::open(&dir, Arc::new(tokio::sync::Mutex::new(())));
        q.remember_verified_device(
            &json!({"udid":"D","name":"Test","model":"iPad"}),
            "127.0.0.1:1",
            None,
        )
        .unwrap();
        let s = PresenceScheduler::open(&dir.join("runtime/schedule.json"), &dir, q, None);
        (dir, s)
    }
    #[tokio::test]
    async fn manual_survives_busy_and_is_consumed_exactly_once() {
        let (dir, s) = fixture();
        s.queue_manual("now").unwrap();
        let guard = s.queue.activity_lock.lock().await;
        s.tick_once().await;
        assert_eq!(s.automation_snapshot()["manual_mode"], "all");
        drop(guard);
        s.tick_once().await;
        let live = s.automation_snapshot();
        assert!(live["manual_mode"].is_null());
        let disk: Value = serde_json::from_slice(&fs::read(&s.state_file).unwrap()).unwrap();
        assert_eq!(disk["running"], false);
        assert_eq!(disk["next_check"], live["next_check"]);
        assert!(disk["next_check"].as_u64().unwrap() > now_secs());
        assert!(disk["manual_target"].is_null());
        fs::remove_dir_all(dir).unwrap();
    }
    #[tokio::test]
    async fn verified_reconnect_targets_previously_offline_device() {
        let (dir, s) = fixture();
        let id = s.queue.default_device_id().unwrap();
        {
            let mut g = s.inner.lock().unwrap();
            s.save_device_locked(&mut g, &id, json!({"online":false,"apps":[]}));
        }
        s.queue_verified(HashSet::from([id.clone()]));
        s.tick_once().await;
        let v = s.automation_snapshot();
        assert!(v["device_states"][&id]["last_probe"].as_u64().is_some());
        assert!(v["next_check"].as_u64().unwrap() > now_secs());
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn write_failure_does_not_commit_rule_change() {
        let (dir, s) = fixture();
        let id = s.queue.default_device_id().unwrap();
        fs::write(dir.join("runtime"), b"not a directory").unwrap();
        let before = s.automation_snapshot();
        assert!(s
            .update_settings(&json!({"device_id":id,"mode":"elapsed","days":5,"enabled":false}))
            .is_err());
        assert_eq!(before, s.automation_snapshot());
        fs::remove_dir_all(dir).unwrap();
    }
}

#[cfg(test)]
mod inventory_deadlines {
    use super::*;
    #[test]
    fn missing_every_profile_keeps_a_read_only_check_and_never_selects_blindly() {
        let now = 1_800_000_000.;
        let rows = vec![json!({"status":"missing","bundle":"app","expires_at":null})];
        let state = json!({"online":true,"apps":rows});
        let rule = json!({"enabled":true,"mode":"elapsed","days":3});
        assert_eq!(next_for(&rule, &state, 0., now), Some(now + 7200.));
        assert!(!renewal_decision(&rule, &state, now).0);
        assert!(selected_apps(&rule, &rows, Some("all"), now).is_empty());
    }
    #[test]
    fn inspections_cannot_advance_full_success() {
        let mut st = json!({"online":true,"last_success":100});
        let apps = json!([{"bundle":"existing","created":500,"expires_at":900},{"bundle":"missing","status":"missing"}]);
        observe_inspection(&mut st, &apps, 800.);
        assert_eq!(st["last_success"], 100);
        assert_eq!(st["signature_baseline"], 500);
        assert_eq!(st["apps"], apps);
    }
}
