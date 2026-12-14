//! 路由器本地描述文件备份的保留策略、校验与安全清理（取代 `profile_backups.py`）。
//!
//! 从不主动接触 iOS 设备；仅在无设备操作锁占用且系统时钟可靠时，按 `(device, team, bundle)` 交集放行清理。

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::config::{atomic_write_json, now_f64, now_secs};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct BatchMeta {
    #[serde(default = "default_outcome")]
    outcome: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    confirmed: Option<u64>,
    #[serde(default)]
    released: bool,
}

fn default_outcome() -> String {
    "legacy".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BackupEvent {
    time: u64,
    code: String,
    message: String,
    #[serde(flatten)]
    extra: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BackupStateFile {
    #[serde(default)]
    batches: HashMap<String, BatchMeta>,
    #[serde(default = "default_keep_count")]
    keep_count: usize,
    #[serde(default = "default_keep_days")]
    keep_days: u64,
    #[serde(default)]
    events: Vec<BackupEvent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_clock: Option<f64>,
}

fn default_keep_count() -> usize {
    3
}

fn default_keep_days() -> u64 {
    7
}

impl Default for BackupStateFile {
    fn default() -> Self {
        Self {
            batches: HashMap::new(),
            keep_count: 3,
            keep_days: 7,
            events: Vec::new(),
            last_clock: None,
        }
    }
}

#[derive(Debug, Clone)]
struct ScannedBatch {
    id: String,
    path: PathBuf,
    device: String,
    created: f64,
    scopes: Vec<(String, String, String)>,
    apps: Vec<String>,
    files: usize,
    bytes: u64,
    old: usize,
    keep: usize,
    expired: bool,
    valid: bool,
    outcome: String,
    confirmed: Option<u64>,
    failed: bool,
    released: bool,
    reason: String,
}

#[derive(Debug, Clone)]
pub struct BackupBeginToken {
    ids: HashSet<String>,
    device: String,
}

struct Inner {
    state: BackupStateFile,
    warning: Option<String>,
    clock_anchor_wall: f64,
    clock_anchor_mono: Instant,
    view_cache: Option<(Instant, Vec<ScannedBatch>)>,
}

pub struct ProfileBackups {
    root: PathBuf,
    file: PathBuf,
    lock_path: PathBuf,
    inner: Mutex<Inner>,
}

impl ProfileBackups {
    pub fn open(data_dir: &Path) -> Self {
        let root = data_dir.join("profile-backups");
        let file = data_dir.join("manager").join("profile-backups.json");
        let lock_path = data_dir.join(".device-operation.lock");
        let mut warning = None;
        let state = match fs::read_to_string(&file) {
            Ok(raw) => match serde_json::from_str::<BackupStateFile>(&raw) {
                Ok(s) => s,
                Err(_) => {
                    warning = Some("backup_state_invalid".to_string());
                    BackupStateFile::default()
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => BackupStateFile::default(),
            Err(_) => {
                warning = Some("backup_state_invalid".to_string());
                BackupStateFile::default()
            }
        };
        Self {
            root,
            file,
            lock_path,
            inner: Mutex::new(Inner {
                state,
                warning,
                clock_anchor_wall: now_f64(),
                clock_anchor_mono: Instant::now(),
                view_cache: None,
            }),
        }
    }

    pub fn begin(&self, udid: &str) -> Result<BackupBeginToken, String> {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let rows = self.scan_locked(&g.state)?;
        Ok(BackupBeginToken {
            ids: rows.into_iter().map(|r| r.id).collect(),
            device: udid.to_string(),
        })
    }

    pub fn finish(&self, token: &BackupBeginToken, ok: bool) -> Result<(), String> {
        let mut added = false;
        {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let rows = self.scan_locked(&g.state)?;
            for row in rows {
                if !token.ids.contains(&row.id) && row.device == token.device {
                    added = true;
                    g.state.batches.insert(
                        row.id,
                        BatchMeta {
                            outcome: if ok && row.valid && !row.failed {
                                "success".into()
                            } else {
                                "failed".into()
                            },
                            confirmed: None,
                            released: false,
                        },
                    );
                }
            }
            g.view_cache = None;
            if added {
                self.save_locked(&mut g.state)?;
            }
        }
        if ok && added {
            let _ = self.prune(None);
        }
        Ok(())
    }

    pub fn log_event(&self, code: &str, message: &str, detail: Option<&str>) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut extra = BTreeMap::new();
        if let Some(d) = detail {
            extra.insert("detail".into(), Value::String(d.to_string()));
        }
        g.state.events.push(BackupEvent {
            time: now_secs(),
            code: code.to_string(),
            message: message.chars().take(300).collect(),
            extra,
        });
        let _ = self.save_locked(&mut g.state);
    }

    pub fn view(&self, device_names: &HashMap<String, String>) -> Value {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        // Cache read-only presentation only. Every destructive action rescans disk.
        let cached = g
            .view_cache
            .as_ref()
            .filter(|(t, _)| t.elapsed().as_secs() < 45)
            .map(|(_, r)| r.clone());
        let mut rows = match cached.map(Ok).unwrap_or_else(|| {
            self.scan_locked(&g.state).map(|r| {
                g.view_cache = Some((Instant::now(), r.clone()));
                r
            })
        }) {
            Ok(r) => r,
            Err(_) => {
                return json!({
                    "rows": [],
                    "unavailable": true,
                    "maintenance_warning": {
                        "code": "backup_read_failed",
                        "message": "暂时无法读取备份，请检查存储"
                    }
                });
            }
        };
        let eligible = compute_candidates(&g.state, &mut rows, now_f64());
        let time_ok = is_time_ok(&g, &rows);
        let total_bytes: u64 = rows.iter().map(|r| r.bytes).sum();
        let public_rows: Vec<Value> = rows
            .iter()
            .map(|r| {
                let dname = device_names
                    .get(&r.device)
                    .cloned()
                    .unwrap_or_else(|| "已配对设备".to_string());
                json!({
                    "id": r.id,
                    "created": r.created,
                    "apps": r.apps,
                    "files": r.files,
                    "bytes": r.bytes,
                    "old": r.old,
                    "keep": r.keep,
                    "expired": r.expired,
                    "valid": r.valid,
                    "outcome": r.outcome,
                    "confirmed": r.confirmed,
                    "failed": r.failed,
                    "released": r.released,
                    "reason": r.reason,
                    "device_name": dname,
                    "eligible": eligible.contains(&r.id) && time_ok,
                })
            })
            .collect();
        let events: Vec<&BackupEvent> = g
            .state
            .events
            .iter()
            .rev()
            .take(10)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        json!({
            "keep_count": g.state.keep_count,
            "keep_days": g.state.keep_days,
            "clock_warning": !time_ok,
            "warning": g.warning,
            "rows": public_rows,
            "total_bytes": total_bytes,
            "events": events,
        })
    }

    pub fn prune(&self, selected: Option<&[String]>) -> Result<Value, String> {
        let _dev_lock = self.try_device_exclusion()?;
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.view_cache = None;
        let mut rows = self.scan_locked(&g.state)?;
        if !is_time_ok(&g, &rows) {
            return Err("backup_clock_unreliable".into());
        }
        let mut eligible = compute_candidates(&g.state, &mut rows, now_f64());
        if let Some(sel) = selected {
            let sel_set: HashSet<String> = sel.iter().cloned().collect();
            if !sel_set.is_subset(&eligible) {
                return Err("backup_protected".into());
            }
            eligible = eligible.intersection(&sel_set).cloned().collect();
        }
        let mut removed = 0usize;
        let mut freed = 0u64;
        for row in &rows {
            if !eligible.contains(&row.id) {
                continue;
            }
            let current = self.scan_locked(&g.state)?;
            if !current.iter().any(|x| x.id == row.id && x.valid) {
                return Err("backup_changed".into());
            }
            let name = row
                .path
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or("backup_invalid_name")?;
            let trash = row.path.with_file_name(format!(".deleting-{name}"));
            fs::rename(&row.path, &trash).map_err(|_| "backup_delete_incomplete".to_string())?;
            fs::remove_dir_all(&trash).map_err(|_| "backup_delete_incomplete".to_string())?;
            g.state.batches.remove(&row.id);
            removed += 1;
            freed += row.bytes;
        }
        // 重试清理遗留墓碑目录
        if self.root.is_dir() {
            if let Ok(devs) = fs::read_dir(&self.root) {
                for dev in devs.flatten() {
                    let p = dev.path();
                    if is_symlink(&p)
                        || !p.is_dir()
                        || !safe_token(dev.file_name().to_str().unwrap_or(""))
                    {
                        continue;
                    }
                    if let Ok(entries) = fs::read_dir(&p) {
                        for ent in entries.flatten() {
                            let ep = ent.path();
                            let ename = ent.file_name();
                            let s = ename.to_str().unwrap_or("");
                            if !is_symlink(&ep)
                                && ep.is_dir()
                                && s.starts_with(".deleting-")
                                && valid_batch_name(&s[".deleting-".len()..])
                            {
                                let _ = fs::remove_dir_all(&ep);
                            }
                        }
                    }
                }
            }
        }
        g.state.last_clock = Some(now_f64());
        let live: HashSet<String> = self
            .scan_locked(&g.state)?
            .into_iter()
            .map(|r| r.id)
            .collect();
        g.state.batches.retain(|k, _| live.contains(k));
        if removed > 0 {
            let mut extra = BTreeMap::new();
            extra.insert("removed".into(), json!(removed));
            extra.insert("bytes".into(), json!(freed));
            g.state.events.push(BackupEvent {
                time: now_secs(),
                code: "backup_pruned".into(),
                message: "已清理旧备份".into(),
                extra,
            });
        }
        self.save_locked(&mut g.state)?;
        Ok(json!({"removed": removed, "bytes": freed}))
    }

    pub fn action(&self, act: &str, body: &Value) -> Result<Value, String> {
        let result = self.action_inner(act, body);
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .view_cache = None;
        result
    }
    fn action_inner(&self, act: &str, body: &Value) -> Result<Value, String> {
        match act {
            "settings" => {
                let count = body
                    .get("keep_count")
                    .and_then(Value::as_u64)
                    .ok_or("次数需为 1–100，天数需为 0–365")?;
                let days = body
                    .get("keep_days")
                    .and_then(Value::as_u64)
                    .ok_or("次数需为 1–100，天数需为 0–365")?;
                if !(1..=100).contains(&count) || days > 365 {
                    return Err("次数需为 1–100，天数需为 0–365".into());
                }
                let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                g.state.keep_count = count as usize;
                g.state.keep_days = days;
                self.save_locked(&mut g.state)?;
                Ok(json!({"saved": true}))
            }
            "clock-confirm" => {
                let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                let now = now_f64();
                g.clock_anchor_wall = now;
                g.clock_anchor_mono = Instant::now();
                g.state.last_clock = Some(now);
                self.save_locked(&mut g.state)?;
                Ok(json!({"saved": true}))
            }
            "prune" => {
                let ids: Option<Vec<String>> =
                    body.get("ids").and_then(Value::as_array).map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(String::from)
                            .collect()
                    });
                self.prune(ids.as_deref())
            }
            "confirm" | "release" => {
                let id = body
                    .get("id")
                    .and_then(Value::as_str)
                    .ok_or("备份批次不存在，请刷新")?;
                let mut res = {
                    let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                    let rows = self.scan_locked(&g.state)?;
                    let row = rows
                        .into_iter()
                        .find(|r| r.id == id)
                        .ok_or("备份批次不存在，请刷新")?;
                    if !row.valid {
                        return Err("备份结构异常，请先人工排查".into());
                    }
                    let meta = g.state.batches.entry(row.id.clone()).or_default();
                    if act == "confirm" {
                        if row.failed && !row.released {
                            return Err("异常批次需先确认问题已解决".into());
                        }
                        meta.outcome = "success".into();
                        meta.confirmed = Some(now_secs());
                        self.save_locked(&mut g.state)?;
                        json!({"confirmed": true})
                    } else {
                        if !row.failed {
                            return Err("此批次没有异常保护".into());
                        }
                        meta.outcome = "released".into();
                        meta.released = true;
                        self.save_locked(&mut g.state)?;
                        json!({"released": true})
                    }
                };
                if act == "confirm" {
                    if let Ok(cleaned) = self.prune(None) {
                        res["cleanup"] = cleaned;
                    }
                }
                Ok(res)
            }
            _ => Err("未知备份操作".into()),
        }
    }

    fn try_device_exclusion(&self) -> Result<fs::File, String> {
        if let Some(parent) = self.lock_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .open(&self.lock_path)
            .map_err(|_| "backup_device_operation_active".to_string())?;
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            return Err("backup_device_operation_active".into());
        }
        Ok(file)
    }

    fn save_locked(&self, state: &mut BackupStateFile) -> Result<(), String> {
        if state.events.len() > 50 {
            let drain = state.events.len() - 50;
            state.events.drain(0..drain);
        }
        atomic_write_json(&self.file, state)
    }

    fn scan_locked(&self, state: &BackupStateFile) -> Result<Vec<ScannedBatch>, String> {
        let mut rows = Vec::new();
        if !self.root.exists() {
            return Ok(rows);
        }
        if is_symlink(&self.root) {
            return Err("backup_root_symlink".into());
        }
        let now = now_f64();
        let Ok(dev_iter) = fs::read_dir(&self.root) else {
            return Ok(rows);
        };
        for dev_ent in dev_iter.flatten() {
            let dev_path = dev_ent.path();
            let dev_name = dev_ent.file_name().to_string_lossy().into_owned();
            if is_symlink(&dev_path) || !dev_path.is_dir() || !safe_token(&dev_name) {
                continue;
            }
            let Ok(batch_iter) = fs::read_dir(&dev_path) else {
                continue;
            };
            for batch_ent in batch_iter.flatten() {
                let batch_path = batch_ent.path();
                let batch_name = batch_ent.file_name().to_string_lossy().into_owned();
                if is_symlink(&batch_path) || !batch_path.is_dir() || !valid_batch_name(&batch_name)
                {
                    continue;
                }
                let key = format!("{dev_name}/{batch_name}");
                let id = hex::encode(Sha256::digest(key.as_bytes()))[..32].to_string();
                let created = batch_name
                    .split('-')
                    .next()
                    .and_then(|s| s.parse::<u64>().ok())
                    .map(|ns| (ns as f64) / 1e9)
                    .unwrap_or(0.0);

                let mut row = ScannedBatch {
                    id: id.clone(),
                    path: batch_path.clone(),
                    device: dev_name.clone(),
                    created,
                    scopes: Vec::new(),
                    apps: Vec::new(),
                    files: 0,
                    bytes: 0,
                    old: 0,
                    keep: 0,
                    expired: false,
                    valid: false,
                    outcome: "legacy".into(),
                    confirmed: None,
                    failed: false,
                    released: false,
                    reason: String::new(),
                };

                if validate_batch_dir(&batch_path, &dev_name, now, &mut row).is_ok() {
                    row.valid = true;
                }
                if let Some(meta) = state.batches.get(&id) {
                    row.outcome = meta.outcome.clone();
                    row.confirmed = meta.confirmed;
                    row.released = meta.released;
                }
                row.failed = batch_path.join("failure.json").exists() || row.outcome == "failed";
                rows.push(row);
            }
        }
        rows.sort_by(|a, b| {
            b.created
                .partial_cmp(&a.created)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| b.id.cmp(&a.id))
        });
        Ok(rows)
    }
}

fn validate_batch_dir(
    batch: &Path,
    device_name: &str,
    now: f64,
    row: &mut ScannedBatch,
) -> Result<(), String> {
    let manifest_path = batch.join("manifest.json");
    if is_symlink(&manifest_path) {
        return Err("symlink".into());
    }
    let manifest: Value =
        serde_json::from_str(&fs::read_to_string(&manifest_path).map_err(|_| "manifest")?)
            .map_err(|_| "manifest")?;
    let udid = manifest.get("udid").and_then(Value::as_str).unwrap_or("");
    let team = manifest.get("team").and_then(Value::as_str).unwrap_or("");
    let profiles = manifest
        .get("profiles")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
        .ok_or("manifest")?;
    if udid != device_name || team.is_empty() {
        return Err("manifest".into());
    }

    let mut expected: HashSet<String> = ["manifest.json".into(), "failure.json".into()].into();
    let mut scopes: BTreeSet<(String, String, String)> = BTreeSet::new();
    let mut expiry: Vec<f64> = Vec::new();
    let mut uuids: HashSet<String> = HashSet::new();

    for p in profiles {
        let kind = p.get("kind").and_then(Value::as_str).unwrap_or("");
        let uuid = p.get("uuid").and_then(Value::as_str).unwrap_or("");
        let file = p.get("file").and_then(Value::as_str).unwrap_or("");
        let p_team = p.get("team").and_then(Value::as_str).unwrap_or("");
        let bundle = p.get("bundle").and_then(Value::as_str).unwrap_or("");
        if !matches!(kind, "old" | "keep") || !safe_token(uuid) {
            return Err("profile".into());
        }
        let expected_name = format!("{kind}-{uuid}.mobileprovision");
        if file != expected_name
            || p_team != team
            || bundle.is_empty()
            || !uuids.insert(uuid.into())
        {
            return Err("scope".into());
        }
        expected.insert(expected_name.clone());
        let fpath = batch.join(&expected_name);
        if is_symlink(&fpath) {
            return Err("symlink".into());
        }
        let raw = fs::read(&fpath).map_err(|_| "read")?;
        let parsed = crate::profile::parse(&raw).ok_or("parse_profile")?;
        if parsed.uuid != uuid
            || parsed.team_id.as_deref() != Some(team)
            || parsed.bundle_id.as_deref() != Some(bundle)
        {
            return Err("profile_scope".into());
        }
        scopes.insert((
            device_name.to_string(),
            team.to_string(),
            bundle.to_string(),
        ));
        if kind == "keep" {
            let exp_ts = parsed
                .expires
                .and_then(|d| SystemTime::from(d).duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs_f64())
                .ok_or("expiry")?;
            expiry.push(exp_ts);
            row.keep += 1;
        } else {
            row.old += 1;
        }
    }

    for ent in fs::read_dir(batch).map_err(|_| "readdir")?.flatten() {
        let ep = ent.path();
        let ename = ent.file_name().to_string_lossy().into_owned();
        if !expected.contains(&ename) || !ep.is_file() || is_symlink(&ep) {
            return Err("unexpected_file".into());
        }
        row.bytes += fs::metadata(&ep).map_err(|_| "stat")?.len();
        row.files += 1;
    }
    if row.keep == 0 || expiry.is_empty() {
        return Err("replacement_missing".into());
    }
    let max_exp = expiry.into_iter().fold(f64::NEG_INFINITY, f64::max);
    row.scopes = scopes.iter().cloned().collect();
    row.apps = scopes.iter().map(|s| s.2.clone()).collect();
    row.expired = max_exp < now;
    Ok(())
}

fn is_time_ok(g: &Inner, rows: &[ScannedBatch]) -> bool {
    let now = now_f64();
    let last = g.state.last_clock.unwrap_or(now);
    let expected_now = g.clock_anchor_wall + g.clock_anchor_mono.elapsed().as_secs_f64();
    now.is_finite()
        && (1_704_067_200.0..=4_102_444_800.0).contains(&now)
        && (now - expected_now).abs() <= 300.0
        && last <= now + 300.0
        && now - last <= 30.0 * 86400.0
        && rows.iter().all(|r| r.created <= now + 300.0)
}

fn compute_candidates(
    state: &BackupStateFile,
    rows: &mut [ScannedBatch],
    now: f64,
) -> HashSet<String> {
    let mut success: HashMap<(String, String, String), Vec<String>> = HashMap::new();
    let mut confirmed: HashMap<(String, String, String), f64> = HashMap::new();
    for r in rows.iter() {
        if !r.valid || (r.failed && !r.released) {
            continue;
        }
        if r.outcome == "success" {
            for s in &r.scopes {
                success.entry(s.clone()).or_default().push(r.id.clone());
            }
        }
        if r.confirmed.is_some() {
            for s in &r.scopes {
                let entry = confirmed.entry(s.clone()).or_insert(0.0);
                if r.created > *entry {
                    *entry = r.created;
                }
            }
        }
    }

    let mut eligible = HashSet::new();
    for r in rows.iter_mut() {
        r.reason = if r.outcome == "legacy" {
            "待确认的旧版备份".into()
        } else {
            "异常批次，受保护".into()
        };
        if !r.valid {
            r.reason = "备份不完整或结构异常，受保护".into();
            continue;
        }
        if r.failed && !r.released {
            continue;
        }
        let legacy_covered = r.outcome == "legacy"
            && !r.scopes.is_empty()
            && r.scopes
                .iter()
                .all(|s| r.created < *confirmed.get(s).unwrap_or(&0.0));
        if !matches!(r.outcome.as_str(), "success" | "released") && !legacy_covered {
            continue;
        }
        let mut decisions = Vec::new();
        for s in &r.scopes {
            let ids = success.get(s);
            let Some(ids) = ids.filter(|v| !v.is_empty()) else {
                decisions.push(false);
                continue;
            };
            if r.id == ids[0] {
                decisions.push(false);
                continue;
            }
            if r.created < *confirmed.get(s).unwrap_or(&0.0) {
                decisions.push(true);
                continue;
            }
            let outside_count = !ids.iter().take(state.keep_count).any(|x| x == &r.id);
            let outside_days = now - r.created > (state.keep_days as f64) * 86400.0;
            decisions.push(outside_count && outside_days);
        }
        if !decisions.is_empty() && decisions.iter().all(|&d| d) {
            eligible.insert(r.id.clone());
            r.reason = "可清理".into();
        } else {
            r.reason = "最近备份或保留期内".into();
        }
    }
    eligible
}

fn safe_token(s: &str) -> bool {
    !s.is_empty() && s.len() <= 80 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn valid_batch_name(s: &str) -> bool {
    let Some((a, b)) = s.split_once('-') else {
        return false;
    };
    (16..=22).contains(&a.len())
        && a.bytes().all(|c| c.is_ascii_digit())
        && !b.is_empty()
        && b.bytes().all(|c| c.is_ascii_digit())
}

fn is_symlink(p: &Path) -> bool {
    fs::symlink_metadata(p)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch_name_and_token_validation() {
        assert!(safe_token("00008130-001404CA3A91001C"));
        assert!(!safe_token("../escape"));
        assert!(valid_batch_name("1796255497000000000-123"));
        assert!(!valid_batch_name("123-456"));
    }
}
