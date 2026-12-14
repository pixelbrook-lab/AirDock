//! Opt-in JIT automation. The scheduler owns no device connection while idle.
//! Configuration and shortcuts are scoped to one verified app on one paired device.
use crate::{
    apple,
    config::{atomic_write_json, generate_random_token, now_secs},
    inventory::Inventory,
    jit::{self, AutoOutcome, ExistingSession},
    phone::ConnectOptions,
    queue::InstallQueue,
    registry::{device_id_from_udid, DeviceRow},
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::sync::Notify;

const MAX_RULES: usize = 32;
const OPEN_WINDOW: u64 = 75;
const RETRIES: [u64; 3] = [2, 5, 12];
const POLL: u64 = 12;
const ACTIVE_POLL: u64 = 20;
const STORE: &str = "manager/auto-jit.json";

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Debug)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Off,
    Shortcut,
    Monitor,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
pub struct Key {
    pub device_id: String,
    pub bundle_id: String,
}
impl Key {
    pub fn new(device: &str, app: &str) -> Self {
        Self {
            device_id: device.to_owned(),
            bundle_id: app.to_owned(),
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct Rule {
    #[serde(flatten)]
    key: Key,
    team: String,
    mode: Mode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    digest: Option<String>,
    // Suppress a second attach after a service restart. Cleared when the process exits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_pid: Option<u64>,
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct Settings {
    rules: Vec<Rule>,
}

#[derive(Clone)]
pub struct Grant {
    digest: String,
    key: Key,
    revision: u64,
}

struct Slot {
    revision: u64,
    due: Option<Instant>,
    requested: Option<Instant>,
    retries: usize,
    failures: u32,
    status: &'static str,
    updated: u64,
    last_seen: Option<u64>,
    work: bool,
}
impl Slot {
    fn new(mode: Mode, revision: u64) -> Self {
        Self {
            revision,
            due: (mode == Mode::Monitor).then(Instant::now),
            requested: None,
            retries: 0,
            failures: 0,
            status: if mode == Mode::Monitor {
                "waiting"
            } else {
                "armed"
            },
            updated: now_secs(),
            last_seen: None,
            work: false,
        }
    }
    fn set(&mut self, state: &'static str) {
        self.status = state;
        self.updated = now_secs();
    }
    fn request(&mut self, now: Instant) -> bool {
        if self.requested.is_some_and(|t| t > now) {
            return false;
        }
        if self.work {
            // A shortcut arriving during a background poll inherits that poll.
            // If the app is still starting, finish() will schedule a bounded retry.
            self.requested = Some(now + Duration::from_secs(OPEN_WINDOW));
            self.retries = 0;
            return false;
        }
        self.due = Some(now);
        self.requested = Some(now + Duration::from_secs(OPEN_WINDOW));
        self.retries = 0;
        self.set("queued");
        true
    }
    fn finish(&mut self, mode: Mode, code: &'static str, pid: Option<u64>, now: Instant) {
        self.work = false;
        self.set(code);
        self.last_seen = pid;
        let connection_error = matches!(
            code,
            "offline"
                | "device_query_failed"
                | "dvt_unavailable"
                | "pid_lookup_unavailable"
                | "ddi_unavailable"
                | "debug_unavailable"
        );
        self.failures = if connection_error {
            self.failures.saturating_add(1)
        } else {
            0
        };
        let retryable = connection_error || matches!(code, "waiting" | "process_changed" | "busy");
        let until = self.requested.filter(|limit| *limit > now);
        if let Some(limit) = until {
            if code == "busy" {
                self.due = Some((now + Duration::from_secs(3)).min(limit));
                return;
            }
            if retryable && self.retries < RETRIES.len() {
                let next = now + Duration::from_secs(RETRIES[self.retries]);
                self.retries += 1;
                if next < limit {
                    self.due = Some(next);
                    return;
                }
            }
        }
        self.requested = None;
        self.retries = 0;
        let wait = match code {
            "busy" => 4,
            "process_changed" => 2,
            "app_missing"
            | "app_changed"
            | "identity_changed"
            | "developer_profile_required"
            | "inventory_error" => 180,
            _ if connection_error => (30u64 << self.failures.saturating_sub(1).min(3)).min(240),
            _ if pid.is_some() => ACTIVE_POLL,
            _ => POLL,
        };
        self.due = (mode == Mode::Monitor).then_some(now + Duration::from_secs(wait));
    }
}

struct Inner {
    settings: Settings,
    slots: HashMap<Key, Slot>,
    serial: u64,
    damaged: bool,
    save_warning: bool,
}

#[derive(Clone)]
struct Work {
    key: Key,
    team: String,
    revision: u64,
}
impl Inner {
    fn current(&self, w: &Work) -> bool {
        self.slots
            .get(&w.key)
            .is_some_and(|s| s.revision == w.revision)
    }
    fn due(&mut self, now: Instant) -> Vec<Work> {
        for slot in self.slots.values_mut() {
            if slot.requested.is_some_and(|t| t <= now) && !slot.work {
                slot.requested = None;
                slot.set("expired");
                slot.due = None;
            }
        }
        // A monitor remains scheduled even when an old shortcut request expires.
        for r in &self.settings.rules {
            if let Some(s) = self.slots.get_mut(&r.key) {
                if r.mode == Mode::Monitor && s.due.is_none() && !s.work {
                    s.due = Some(now + Duration::from_secs(POLL));
                }
            }
        }
        let selected = self
            .slots
            .iter()
            .filter(|(_, s)| !s.work && s.due.is_some_and(|d| d <= now))
            .min_by_key(|(_, s)| (s.requested.is_none(), s.due))
            .map(|(k, _)| k.device_id.clone());
        let mut out = Vec::new();
        for r in &self.settings.rules {
            let Some(slot) = self.slots.get_mut(&r.key) else {
                continue;
            };
            if Some(&r.key.device_id) != selected.as_ref()
                || slot.work
                || !slot.due.is_some_and(|t| t <= now)
            {
                continue;
            }
            slot.due = None;
            slot.work = true;
            out.push(Work {
                key: r.key.clone(),
                team: r.team.clone(),
                revision: slot.revision,
            });
        }
        out
    }
}

pub struct AutoJit {
    path: PathBuf,
    inner: Mutex<Inner>,
    wake: Notify,
}

fn hash_secret(secret: &str) -> String {
    hex::encode(Sha256::digest(secret.as_bytes()))
}
fn same_digest(expected: &str, got: &str) -> bool {
    expected.len() == 64
        && got.len() == 64
        && expected
            .bytes()
            .zip(got.bytes())
            .fold(0u8, |v, (a, b)| v | (a ^ b))
            == 0
}
fn validate_config(c: &Settings) -> bool {
    let mut seen = HashSet::new();
    c.rules.len() <= MAX_RULES
        && c.rules.iter().all(|r| {
            !r.team.is_empty()
                && !r.key.device_id.is_empty()
                && r.mode != Mode::Off
                && jit::validate_bundle_id(&r.key.bundle_id).is_ok()
                && seen.insert(r.key.clone())
                && r.digest
                    .as_ref()
                    .is_none_or(|v| v.len() == 64 && v.bytes().all(|c| c.is_ascii_hexdigit()))
        })
}
fn status_text(code: &str) -> &'static str {
    match code {
        "armed" => "等待 iPad 自动化触发",
        "queued" => "请求已受理，等待查询进程",
        "waiting" => "等待应用打开",
        "busy" => "设备操作进行中，稍后复查",
        "activating" => "正在为当前进程请求 JIT",
        "verified" => "已确认 JIT 握手，调试器已分离",
        "classic" => "已完成附加与分离，JIT 效果请在应用内确认",
        "unconfirmed" => "未能确认激活结果，已停止重复操作。请使用手动入口",
        "handled" => "此进程已处理，等待下一次启动",
        "process_changed" => "应用进程已变化，等待重新检查",
        "expired" => "触发已过期，请重新打开应用",
        "offline" => "暂时无法连接已配对设备",
        "ddi_unavailable" => "开发者镜像未就绪，请检查镜像和开发者模式",
        "dvt_unavailable" | "debug_unavailable" => "开发者服务暂时不可用，请检查设备是否解锁",
        "pid_lookup_unavailable" => "无法按应用标识查询进程，请使用手动入口",
        "developer_profile_required" => "缺少可调试的有效描述文件，请检查应用签名",
        "app_missing" => "设备上未找到已登记应用",
        "app_changed" | "inventory_error" | "identity_changed" => {
            "设备、团队或版本与登记不一致，请重新检查应用"
        }
        "cancelled" => "操作已取消",
        "storage" => "无法保存进程保护记录，未激活",
        _ => "本次检查未完成，请查看设备连接和签名",
    }
}

impl AutoJit {
    pub fn open(dir: &Path) -> Arc<Self> {
        let path = dir.join(STORE);
        let disk = match fs::read(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(Settings::default()),
            Ok(b) => serde_json::from_slice::<Settings>(&b)
                .ok()
                .filter(validate_config),
            _ => None,
        };
        let damaged = disk.is_none();
        let settings = disk.unwrap_or_default();
        let slots = settings
            .rules
            .iter()
            .enumerate()
            .map(|(i, r)| (r.key.clone(), Slot::new(r.mode, i as u64)))
            .collect();
        Arc::new(Self {
            path,
            inner: Mutex::new(Inner {
                settings,
                slots,
                serial: MAX_RULES as u64,
                damaged,
                save_warning: false,
            }),
            wake: Notify::new(),
        })
    }
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }
    pub fn snapshot(&self) -> Value {
        let g = self.lock();
        let rules = g
            .settings
            .rules
            .iter()
            .filter_map(|r| {
                let s = g.slots.get(&r.key)?;
                Some(
                    json!({"device_id":r.key.device_id,"bundle_id":r.key.bundle_id,
            "mode":r.mode,"token_configured":r.digest.is_some(),"status":s.status,
            "message":status_text(s.status),"updated":s.updated,"pending":s.requested.is_some(),
            "checking":s.work,"pid":s.last_seen,"retries":s.retries,
            "next_in":s.due.map(|t|t.saturating_duration_since(Instant::now()).as_secs())}),
                )
            })
            .collect::<Vec<_>>();
        json!({"rules":rules,"poll_seconds":POLL,"active_poll_seconds":ACTIVE_POLL,"window_seconds":OPEN_WINDOW,
        "warning":if g.damaged{Some("智能 JIT 设置损坏，自动操作已停用，请检查配置备份")}else if g.save_warning{Some("无法保存智能 JIT 设置，请检查磁盘")}else{None}})
    }
    pub fn configure(&self, key: Key, team: &str, mode: Mode) -> Result<(), String> {
        jit::validate_bundle_id(&key.bundle_id)?;
        let mut g = self.lock();
        if g.damaged {
            return Err("智能 JIT 设置无法读取，请先核对备份".into());
        }
        let mut next = g.settings.clone();
        let previous = next.rules.iter().find(|r| r.key == key).cloned();
        next.rules.retain(|r| r.key != key);
        if mode != Mode::Off {
            if next.rules.len() >= MAX_RULES {
                return Err("自动 JIT 规则已达上限".into());
            }
            let old = previous.filter(|r| r.team == team);
            next.rules.push(Rule {
                key: key.clone(),
                team: team.into(),
                mode,
                digest: old.as_ref().and_then(|r| r.digest.clone()),
                last_pid: old.and_then(|r| r.last_pid),
            });
        }
        if !validate_config(&next) {
            return Err("智能 JIT 设置无效".into());
        }
        atomic_write_json(&self.path, &next).map_err(|_| "无法保存智能 JIT 设置")?;
        g.settings = next;
        g.save_warning = false;
        g.serial = g.serial.wrapping_add(1);
        let generation = g.serial;
        g.slots.remove(&key);
        if mode != Mode::Off {
            g.slots.insert(key, Slot::new(mode, generation));
        }
        drop(g);
        self.wake.notify_one();
        Ok(())
    }
    pub fn issue(&self, key: &Key, team: &str) -> Result<String, String> {
        let token = generate_random_token()?;
        let mut g = self.lock();
        let mut next = g.settings.clone();
        let r = next
            .rules
            .iter_mut()
            .find(|r| &r.key == key && r.team == team)
            .ok_or("请先为此应用开启智能 JIT")?;
        r.digest = Some(hash_secret(&token));
        atomic_write_json(&self.path, &next).map_err(|_| "无法保存自动化令牌")?;
        g.settings = next;
        Ok(token)
    }
    pub fn authorize(&self, secret: &str) -> Option<Grant> {
        if secret.len() != 64 {
            return None;
        }
        let hash = hash_secret(secret);
        let g = self.lock();
        let r = g
            .settings
            .rules
            .iter()
            .find(|r| r.digest.as_ref().is_some_and(|d| same_digest(d, &hash)))?;
        Some(Grant {
            digest: hash,
            key: r.key.clone(),
            revision: g.slots.get(&r.key)?.revision,
        })
    }
    pub fn trigger(&self, grant: &Grant, bundle: &str) -> Result<bool, String> {
        if grant.key.bundle_id != bundle {
            return Err("令牌与应用不匹配".into());
        }
        let mut g = self.lock();
        if !g.settings.rules.iter().any(|r| {
            r.key == grant.key
                && r.digest
                    .as_ref()
                    .is_some_and(|d| same_digest(d, &grant.digest))
        }) {
            return Err("自动化令牌已失效".into());
        }
        let s = g
            .slots
            .get_mut(&grant.key)
            .filter(|s| s.revision == grant.revision)
            .ok_or("此应用已关闭或设置已变化")?;
        let queued = s.request(Instant::now());
        drop(g);
        if queued {
            self.wake.notify_one();
        }
        Ok(queued)
    }
    pub fn network_seen(&self, id: &str) {
        let mut g = self.lock();
        let mut changed = false;
        for (key, s) in &mut g.slots {
            if key.device_id == id
                && !s.work
                && s.due.is_some()
                && matches!(
                    s.status,
                    "offline" | "device_query_failed" | "dvt_unavailable"
                )
            {
                s.due = Some(Instant::now());
                changed = true;
            }
        }
        if changed {
            self.wake.notify_one();
        }
    }

    fn remember(&self, w: &Work, pid: Option<u64>) -> bool {
        let mut g = self.lock();
        if !g.current(w) {
            return false;
        }
        let mut next = g.settings.clone();
        let Some(row) = next.rules.iter_mut().find(|r| r.key == w.key) else {
            return false;
        };
        if row.last_pid == pid {
            return true;
        }
        row.last_pid = pid;
        if atomic_write_json(&self.path, &next).is_err() {
            g.save_warning = true;
            return false;
        }
        g.settings = next;
        g.save_warning = false;
        true
    }
    fn prior(&self, w: &Work, pid: u64) -> Option<&'static str> {
        let g = self.lock();
        if !g.current(w) {
            return Some("cancelled");
        }
        if g.settings
            .rules
            .iter()
            .any(|r| r.key == w.key && r.last_pid == Some(pid))
        {
            return Some(match g.slots[&w.key].status {
                s @ ("verified" | "unconfirmed" | "classic") => s,
                _ => "handled",
            });
        }
        None
    }
    fn claim(&self, w: &Work, pid: u64) -> bool {
        if self
            .lock()
            .slots
            .get(&w.key)
            .is_none_or(|s| s.requested.is_some_and(|limit| limit <= Instant::now()))
        {
            return false;
        }
        if self.prior(w, pid).is_some() || !self.remember(w, Some(pid)) {
            return false;
        }
        let mut g = self.lock();
        if !g.current(w) {
            return false;
        }
        let slot = g.slots.get_mut(&w.key).unwrap();
        slot.set("activating");
        slot.last_seen = Some(pid);
        true
    }
    pub fn manual_result(&self, device: &str, bundle: &str, pid: u64, code: &'static str) {
        let key = Key::new(device, bundle);
        let w = {
            let g = self.lock();
            let Some(r) = g.settings.rules.iter().find(|r| r.key == key) else {
                return;
            };
            Work {
                key: key.clone(),
                revision: g.slots[&key].revision,
                team: r.team.clone(),
            }
        };
        if self.remember(&w, Some(pid)) {
            self.finish(&w, code, Some(pid));
        }
    }
    fn finish(&self, w: &Work, code: &'static str, pid: Option<u64>) {
        let mut g = self.lock();
        if !g.current(w) {
            return;
        }
        let Some(r) = g.settings.rules.iter().find(|r| r.key == w.key) else {
            return;
        };
        let mode = r.mode;
        g.slots
            .get_mut(&w.key)
            .unwrap()
            .finish(mode, code, pid, Instant::now());
    }

    pub fn spawn(self: &Arc<Self>, q: Arc<InstallQueue>, ddi: PathBuf) {
        let me = self.clone();
        tokio::spawn(async move {
            loop {
                let (tasks, next) = {
                    let mut g = me.lock();
                    let tasks = g.due(Instant::now());
                    let next = g.slots.values().filter_map(|s| s.due).min();
                    (tasks, next)
                };
                if tasks.is_empty() {
                    if let Some(next) = next {
                        let _ = tokio::time::timeout_at(next.into(), me.wake.notified()).await;
                    } else {
                        me.wake.notified().await;
                    }
                    continue;
                }
                let Ok(guard) = q.activity_lock.clone().try_lock_owned() else {
                    for w in &tasks {
                        me.finish(w, "busy", None);
                    }
                    continue;
                };
                let worker = me.clone();
                let queue = q.clone();
                let path = ddi.clone();
                let work = tasks.clone();
                // Keep both locks with the worker, including across a cancelled HTTP caller.
                let rt = tokio::runtime::Handle::current();
                let result = tokio::task::spawn_blocking(move || {
                    let _guard = guard;
                    rt.block_on(worker.poll_device(&queue, &work, path))
                })
                .await;
                if result.is_err() {
                    for w in &tasks {
                        me.finish(w, "device_query_failed", None);
                    }
                }
                tokio::task::yield_now().await;
            }
        });
    }
    async fn poll_device(&self, queue: &InstallQueue, work: &[Work], ddi: PathBuf) {
        let fail = |code| {
            for w in work {
                self.finish(w, code, None);
            }
        };
        let Ok(_device_guard) = crate::device_lock::acquire() else {
            return fail("busy");
        };
        let Some(target) = queue
            .devices_snapshot()
            .into_iter()
            .find(|d| d.id == work[0].key.device_id)
        else {
            return fail("identity_changed");
        };
        if target.udid.is_empty() || target.id != device_id_from_udid(&target.udid) {
            return fail("identity_changed");
        }
        let Some(team) = apple::read_account(&queue.data_dir).and_then(|a| a.team_id) else {
            return fail("identity_changed");
        };
        let Ok(inventory) = Inventory::read(&queue.data_dir) else {
            return fail("inventory_error");
        };
        let eligible: Vec<_> = work
            .iter()
            .filter_map(|w| {
                if !self.lock().current(w) {
                    return None;
                }
                match inventory.find(&target.udid, &team, &w.key.bundle_id) {
                    Some(record) if w.team == team => Some((w, record)),
                    _ => {
                        self.finish(w, "identity_changed", None);
                        None
                    }
                }
            })
            .collect();
        if eligible.is_empty() {
            return;
        }
        let addrs = known_targets(&target);
        if addrs.is_empty() {
            return fail("offline");
        }
        if !eligible.iter().any(|(w, _)| self.lock().current(w)) {
            return;
        }
        let mut connection = match tokio::time::timeout(
            Duration::from_secs(35),
            ExistingSession::connect(addrs, Some(ddi)),
        )
        .await
        {
            Ok(Ok(session)) => session,
            other => {
                let code = match other {
                    Ok(Err(ref s)) => error_code(s),
                    _ => "offline",
                };
                for (w, _) in eligible {
                    self.finish(w, code, None);
                }
                return;
            }
        };
        for (w, record) in eligible {
            if !self.lock().current(w) {
                continue;
            }
            if self
                .lock()
                .slots
                .get(&w.key)
                .is_some_and(|s| s.requested.is_some_and(|d| d <= Instant::now()))
            {
                self.finish(w, "expired", None);
                continue;
            }
            let (code, pid, attempted) = self.poll_app(w, record, &mut connection).await;
            self.finish(w, code, pid);
            if attempted {
                let ok = code == "verified";
                let title = format!("远程 JIT · 自动 · {} · {}", record.label, status_text(code));
                queue.record_activity(
                    &target.id,
                    &target.display_name(),
                    ok,
                    &title,
                    (!ok).then_some(code),
                    (!ok).then_some(status_text(code)),
                );
            }
        }
    }

    async fn poll_app<S: Session>(
        &self,
        w: &Work,
        record: &crate::inventory::Entry,
        session: &mut S,
    ) -> (&'static str, Option<u64>, bool) {
        let id = &w.key.bundle_id;
        let pid = match tokio::time::timeout(Duration::from_secs(5), session.pid(id)).await {
            Ok(Ok(Some(pid))) => pid,
            Ok(Ok(None)) => {
                if !self.remember(w, None) {
                    return ("storage", None, false);
                }
                return ("waiting", None, false);
            }
            Ok(Err(e)) => return (error_code(&e), None, false),
            Err(_) => return ("pid_lookup_unavailable", None, false),
        };
        if let Some(s) = self.prior(w, pid) {
            return (s, Some(pid), false);
        }
        match tokio::time::timeout(Duration::from_secs(12), session.verify(record)).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => return (error_code(&e), Some(pid), false),
            Err(_) => return ("device_query_failed", Some(pid), false),
        }
        let result = session.activate(id, pid, || self.claim(w, pid)).await;
        let code = match result {
            Ok(AutoOutcome::Verified) => "verified",
            Ok(AutoOutcome::Classic) => "classic",
            Ok(AutoOutcome::Unconfirmed) => "unconfirmed",
            Err(e) => {
                return (
                    if e == "cancelled" && self.lock().save_warning {
                        "storage"
                    } else {
                        error_code(&e)
                    },
                    Some(pid),
                    false,
                )
            }
        };
        (code, Some(pid), true)
    }
}

fn error_code(e: &str) -> &'static str {
    match e {
        "ddi_unavailable" => "ddi_unavailable",
        "offline" => "offline",
        "dvt_unavailable" => "dvt_unavailable",
        "app_missing" => "app_missing",
        "app_changed" => "app_changed",
        "identity_changed" => "identity_changed",
        "pid_lookup_unavailable" | "pid_invalid" => "pid_lookup_unavailable",
        "process_changed" => "process_changed",
        "developer_profile_required" => "developer_profile_required",
        "cancelled" => "cancelled",
        "debug_unavailable" => "debug_unavailable",
        _ => "device_query_failed",
    }
}

fn known_targets(target: &DeviceRow) -> Vec<(SocketAddr, ConnectOptions)> {
    let mut seen = HashSet::new();
    target
        .addresses
        .iter()
        .filter_map(|s| s.parse::<SocketAddr>().ok())
        .filter(|addr| seen.insert(*addr))
        .take(4)
        .map(|addr| {
            (
                addr,
                ConnectOptions {
                    pairing_file: target.pairing.clone(),
                    expected_udid: Some(target.udid.clone()),
                    strict_target: true,
                },
            )
        })
        .collect()
}

trait Session {
    async fn pid(&mut self, bundle: &str) -> Result<Option<u64>, String>;
    async fn verify(&mut self, record: &crate::inventory::Entry) -> Result<(), String>;
    async fn activate(
        &mut self,
        bundle: &str,
        pid: u64,
        accept: impl FnOnce() -> bool,
    ) -> Result<AutoOutcome, String>;
}
impl Session for ExistingSession {
    async fn pid(&mut self, bundle: &str) -> Result<Option<u64>, String> {
        self.running_pid(bundle).await
    }
    async fn verify(&mut self, record: &crate::inventory::Entry) -> Result<(), String> {
        self.check_application(record).await
    }
    async fn activate(
        &mut self,
        bundle: &str,
        pid: u64,
        accept: impl FnOnce() -> bool,
    ) -> Result<AutoOutcome, String> {
        self.attach_existing(bundle, pid, accept).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inventory::Entry;
    use std::os::unix::fs::PermissionsExt;
    const B: &str = "com.example.player.TESTTEAM";
    const T: &str = "TESTTEAM";

    struct Sandbox(PathBuf);
    impl Sandbox {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("air-jit-test-{}", uuid::Uuid::new_v4()));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
        fn controller(&self) -> Arc<AutoJit> {
            AutoJit::open(&self.0)
        }
    }
    impl Drop for Sandbox {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn key() -> Key {
        Key::new("device", B)
    }
    fn work(a: &AutoJit) -> Work {
        let mut g = a.lock();
        let s = g.slots.get_mut(&key()).unwrap();
        s.due = Some(Instant::now());
        s.work = false;
        g.due(Instant::now()).pop().unwrap()
    }
    struct Fake {
        pid: Option<u64>,
        changed: bool,
        eligible: bool,
        seen: Vec<u64>,
        result: AutoOutcome,
        // Simulate an admin switching the rule off while I/O is in progress.
        disable_before_attach: Option<Arc<AutoJit>>,
    }
    impl Fake {
        fn new() -> Self {
            Self {
                pid: Some(123),
                changed: false,
                eligible: true,
                seen: vec![],
                result: AutoOutcome::Verified,
                disable_before_attach: None,
            }
        }
    }
    impl Session for Fake {
        async fn pid(&mut self, b: &str) -> Result<Option<u64>, String> {
            assert_eq!(b, B);
            Ok(self.pid)
        }
        async fn verify(&mut self, _: &Entry) -> Result<(), String> {
            if self.eligible {
                Ok(())
            } else {
                Err("developer_profile_required".into())
            }
        }
        async fn activate(
            &mut self,
            bundle: &str,
            pid: u64,
            accept: impl FnOnce() -> bool,
        ) -> Result<AutoOutcome, String> {
            assert_eq!(bundle, B);
            if self.changed {
                return Err("process_changed".into());
            }
            if let Some(a) = self.disable_before_attach.take() {
                a.configure(key(), "", Mode::Off).unwrap();
            }
            if !accept() {
                return Err("cancelled".into());
            }
            self.seen.push(pid);
            Ok(self.result)
        }
    }
    async fn tick(a: &AutoJit, f: &mut Fake) -> &'static str {
        let w = work(a);
        let (code, pid, _) = a.poll_app(&w, &Entry::default(), f).await;
        a.finish(&w, code, pid);
        code
    }
    #[test]
    fn installation_and_upgrade_are_idle_by_default() {
        let home = Sandbox::new();
        let a = home.controller();
        a.network_seen("device");
        assert!(a.lock().due(Instant::now()).is_empty());
        assert!(a.snapshot()["rules"].as_array().unwrap().is_empty());
        assert!(!a.path.exists());
        assert!(a.issue(&key(), T).is_err());
        assert!(a.authorize(&"a".repeat(64)).is_none());
        assert!(!a.path.exists());
    }
    #[test]
    fn scope_rotation_and_turning_off_invalidate_grants() {
        let home = Sandbox::new();
        let a = home.controller();
        a.configure(key(), T, Mode::Shortcut).unwrap();
        let first = a.issue(&key(), T).unwrap();
        let old = a.authorize(&first).unwrap();
        assert!(a.trigger(&old, "other").is_err());
        let token = a.issue(&key(), T).unwrap();
        assert!(a.authorize(&first).is_none());
        assert!(a.trigger(&old, B).is_err());
        let grant = a.authorize(&token).unwrap();
        assert!(a.trigger(&grant, B).unwrap());
        assert!(!a.trigger(&grant, B).unwrap());
        let w = work(&a);
        assert!(!a.trigger(&grant, B).unwrap());
        assert!(a.lock().current(&w));
        a.configure(key(), "", Mode::Off).unwrap();
        assert!(!a.lock().current(&w));
        assert!(a.trigger(&grant, B).is_err());
        assert!(a.authorize(&token).is_none());
        assert!(home.controller().snapshot()["rules"]
            .as_array()
            .unwrap()
            .is_empty());
    }
    #[test]
    fn token_never_leaks_to_state_or_plaintext_disk() {
        let home = Sandbox::new();
        let a = home.controller();
        a.configure(key(), T, Mode::Shortcut).unwrap();
        let token = a.issue(&key(), T).unwrap();
        let disk = fs::read_to_string(&a.path).unwrap();
        assert!(!disk.contains(&token));
        assert!(disk.contains(&hash_secret(&token)));
        let public = a.snapshot().to_string();
        assert!(!public.contains(&token) && !public.contains(&hash_secret(&token)));
        assert_eq!(
            fs::metadata(&a.path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let b = home.controller();
        assert!(b.authorize(&token).is_some());
        assert!(b.lock().due(Instant::now()).is_empty());
        b.configure(key(), "OTHER", Mode::Monitor).unwrap();
        assert!(b.authorize(&token).is_none());
    }
    #[test]
    fn corrupt_rules_fail_closed() {
        let home = Sandbox::new();
        let path = home.0.join(STORE);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, b"broken").unwrap();
        let a = home.controller();
        assert!(a.snapshot()["warning"].is_string());
        assert!(a.lock().due(Instant::now()).is_empty());
        assert!(a.configure(key(), T, Mode::Monitor).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"broken");
    }
    #[tokio::test]
    async fn open_once_foreground_return_no_duplicate_and_relaunch_new_pid() {
        let home = Sandbox::new();
        let a = home.controller();
        a.configure(key(), T, Mode::Monitor).unwrap();
        let mut f = Fake::new();
        f.pid = None;
        assert_eq!(tick(&a, &mut f).await, "waiting");
        f.pid = Some(42);
        assert_eq!(tick(&a, &mut f).await, "verified");
        for _ in 0..4 {
            tick(&a, &mut f).await;
        }
        assert_eq!(f.seen, vec![42]);
        let b = home.controller();
        assert_eq!(tick(&b, &mut f).await, "handled");
        f.pid = Some(43);
        assert_eq!(tick(&b, &mut f).await, "verified");
        f.pid = None;
        assert_eq!(tick(&b, &mut f).await, "waiting");
        f.pid = Some(43);
        tick(&b, &mut f).await;
        assert_eq!(f.seen, vec![42, 43, 43]);
    }
    #[tokio::test]
    async fn never_attempt_a_changed_unverified_or_disabled_target() {
        let home = Sandbox::new();
        let a = home.controller();
        a.configure(key(), T, Mode::Monitor).unwrap();
        let mut f = Fake::new();
        f.eligible = false;
        assert_eq!(tick(&a, &mut f).await, "developer_profile_required");
        f.eligible = true;
        f.changed = true;
        assert_eq!(tick(&a, &mut f).await, "process_changed");
        f.changed = false;
        f.disable_before_attach = Some(a.clone());
        assert_eq!(tick(&a, &mut f).await, "cancelled");
        assert!(f.seen.is_empty());
        assert!(a.lock().slots.is_empty());
    }
    #[tokio::test]
    async fn manual_and_automatic_triggers_cannot_double_activate() {
        let home = Sandbox::new();
        let a = home.controller();
        a.configure(key(), T, Mode::Monitor).unwrap();
        a.manual_result("device", B, 123, "verified");
        let mut f = Fake::new();
        tick(&a, &mut f).await;
        assert!(f.seen.is_empty());
    }
    #[tokio::test]
    async fn ambiguous_result_is_never_reported_as_confirmed_or_retried() {
        for (result, code) in [
            (AutoOutcome::Classic, "classic"),
            (AutoOutcome::Unconfirmed, "unconfirmed"),
        ] {
            let home = Sandbox::new();
            let a = home.controller();
            a.configure(key(), T, Mode::Monitor).unwrap();
            let mut f = Fake::new();
            f.result = result;
            assert_eq!(tick(&a, &mut f).await, code);
            assert_eq!(tick(&a, &mut f).await, code);
            assert_eq!(f.seen.len(), 1);
        }
    }
    #[tokio::test]
    async fn failed_pid_protection_write_blocks_attach() {
        let home = Sandbox::new();
        let a = home.controller();
        a.configure(key(), T, Mode::Monitor).unwrap();
        let mut f = Fake::new();
        let moved = home.0.join("moved");
        fs::rename(home.0.join("manager"), moved).unwrap();
        fs::write(home.0.join("manager"), b"blocked").unwrap();
        assert_eq!(tick(&a, &mut f).await, "storage");
        assert!(f.seen.is_empty());
    }
    #[test]
    fn retry_budget_only_covers_preflight_and_expires() {
        let mut s = Slot::new(Mode::Shortcut, 1);
        let start = Instant::now();
        s.request(start);
        for n in 0..3 {
            s.finish(Mode::Shortcut, "offline", None, start);
            assert_eq!(s.due, Some(start + Duration::from_secs(RETRIES[n])));
        }
        s.finish(Mode::Shortcut, "offline", None, start);
        assert!(s.due.is_none() && s.requested.is_none());
        assert!(s.request(start));
        s.finish(Mode::Shortcut, "busy", None, start);
        assert!(s.due.is_some());
        s.finish(
            Mode::Shortcut,
            "busy",
            None,
            start + Duration::from_secs(90),
        );
        assert!(s.due.is_none());
    }
    #[test]
    fn connection_recovery_accelerates_only_pending_or_watched_apps() {
        let home = Sandbox::new();
        let a = home.controller();
        a.configure(key(), T, Mode::Shortcut).unwrap();
        let token = a.issue(&key(), T).unwrap();
        let grant = a.authorize(&token).unwrap();
        a.network_seen("device");
        assert!(a.lock().due(Instant::now()).is_empty());
        a.trigger(&grant, B).unwrap();
        let w = work(&a);
        a.finish(&w, "offline", None);
        a.network_seen("other");
        assert!(a.lock().due(Instant::now()).is_empty());
        a.network_seen("device");
        assert_eq!(a.lock().due(Instant::now()).len(), 1);
        a.finish(&w, "verified", Some(99));
        a.network_seen("device");
        assert!(a.lock().due(Instant::now()).is_empty());
    }
    #[test]
    fn shortcut_during_active_poll_keeps_retry_window() {
        let mut slot = Slot::new(Mode::Monitor, 1);
        slot.work = true;
        let now = Instant::now();
        assert!(!slot.request(now));
        slot.finish(Mode::Monitor, "waiting", None, now);
        assert_eq!(slot.retries, 1);
        assert_eq!(slot.due, Some(now + Duration::from_secs(2)));
    }
    #[test]
    fn batch_is_per_device_and_prevents_overlapping_work() {
        let home = Sandbox::new();
        let a = home.controller();
        for (d, b) in [("A", "one"), ("A", "two"), ("B", "one")] {
            a.configure(Key::new(d, b), T, Mode::Monitor).unwrap();
        }
        let first = a.lock().due(Instant::now());
        let second = a.lock().due(Instant::now());
        assert_eq!(first.len() + second.len(), 3);
        assert!(first
            .iter()
            .all(|w| w.key.device_id == first[0].key.device_id));
        assert_ne!(first[0].key.device_id, second[0].key.device_id);
        assert!(a.lock().due(Instant::now()).is_empty());
    }
    #[test]
    fn invalid_or_empty_routes_never_fall_back_to_a_different_device() {
        let device = DeviceRow {
            udid: "exact".into(),
            addresses: vec![
                "bad".into(),
                "127.0.0.1:10001".into(),
                "127.0.0.1:10001".into(),
                "127.0.0.1:10002".into(),
            ],
            ..Default::default()
        };
        let v = known_targets(&device);
        assert_eq!(v.len(), 2);
        assert!(v
            .iter()
            .all(|(_, o)| o.strict_target && o.expected_udid.as_deref() == Some("exact")));
        assert!(known_targets(&DeviceRow::default()).is_empty());
    }
}
