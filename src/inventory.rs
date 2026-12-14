//! Durable, device- and team-scoped inventory. Installation history is disposable.
//! Only verified installs and live signed main applications establish ownership.
use crate::{
    app_groups,
    config::atomic_write_json,
    profile::{self, PhoneProfile},
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, HashMap},
    fs,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

pub const FILE: &str = "manager/managed-apps.json";

#[derive(Clone, Default, PartialEq, Serialize, Deserialize, Debug)]
pub struct Member {
    pub created: Option<u64>,
    pub expires_at: Option<u64>,
    #[serde(default)]
    pub high_memory: bool,
}

#[derive(Clone, Default, PartialEq, Serialize, Deserialize, Debug)]
pub struct Entry {
    pub device: String,
    pub team: String,
    pub bundle: String,
    pub label: String,
    pub version: String,
    pub build: String,
    #[serde(default)]
    pub installed_at: u64,
    pub members: BTreeMap<String, Member>,
}
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Inventory {
    pub apps: Vec<Entry>,
}
fn text(v: &Value, key: &str) -> String {
    v.get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string()
}
fn epoch(v: Option<plist::Date>) -> Option<u64> {
    SystemTime::from(v?)
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|v| v.as_secs())
}
fn summary(p: &PhoneProfile) -> Member {
    Member {
        created: epoch(p.created),
        expires_at: epoch(p.expires),
        high_memory: p.increased_memory_limit,
    }
}
pub fn attr<'a>(app: &'a plist::Value, k: &str) -> Option<&'a str> {
    app.as_dictionary()?.get(k)?.as_string()
}
pub fn entitlements(app: &plist::Value) -> Option<&plist::Dictionary> {
    app.as_dictionary()?.get("Entitlements")?.as_dictionary()
}
fn identity_matches(app: &plist::Value, team: &str, bundle: &str) -> bool {
    if attr(app, "CFBundleIdentifier") != Some(bundle)
        || attr(app, "TeamIdentifier").is_some_and(|s| !s.is_empty() && s != team)
    {
        return false;
    }
    let Some(d) = entitlements(app) else {
        return true;
    };
    let app_id = format!("{team}.{bundle}");
    !d.get("application-identifier")
        .is_some_and(|v| v.as_string() != Some(&app_id))
        && !d
            .get("com.apple.developer.team-identifier")
            .is_some_and(|v| v.as_string() != Some(team))
}
pub fn owner<'a>(bundle: &str, installed: impl Iterator<Item = &'a String>) -> Option<&'a String> {
    installed
        .filter(|id| {
            bundle == id.as_str()
                || bundle
                    .strip_prefix(id.as_str())
                    .is_some_and(|s| s.starts_with('.'))
        })
        .max_by_key(|id| id.len())
}
impl Entry {
    fn new(device: &str, team: &str, bundle: &str) -> Self {
        let mut row = Self {
            device: device.into(),
            team: team.into(),
            bundle: bundle.into(),
            label: bundle
                .strip_suffix(&format!(".{team}"))
                .unwrap_or(bundle)
                .into(),
            ..Default::default()
        };
        row.members.insert(bundle.into(), Member::default());
        if app_groups::is_hamster_member(bundle, team) && !bundle.ends_with(".HamsterKeyboard") {
            row.members
                .insert(format!("{bundle}.HamsterKeyboard"), Member::default());
        }
        row
    }
    pub fn matches_version(&self, app: &plist::Value) -> bool {
        identity_matches(app, &self.team, &self.bundle)
            && !self.version.is_empty()
            && !self.build.is_empty()
            && attr(app, "CFBundleShortVersionString") == Some(self.version.as_str())
            && attr(app, "CFBundleVersion") == Some(self.build.as_str())
    }
}
impl Inventory {
    pub fn read(dir: &Path) -> Result<Self, String> {
        match fs::read(dir.join(FILE)) {
            Ok(b) => serde_json::from_slice(&b).map_err(|_| "managed_inventory_invalid".into()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(_) => Err("managed_inventory_unavailable".into()),
        }
    }
    pub fn save(&self, dir: &Path) -> Result<(), String> {
        atomic_write_json(&dir.join(FILE), self)
            .map_err(|_| "managed_inventory_write_failed".into())
    }
    pub fn find(&self, device: &str, team: &str, bundle: &str) -> Option<&Entry> {
        self.apps
            .iter()
            .find(|r| r.device == device && r.team == team && r.bundle == bundle)
    }
    fn entry(&mut self, device: &str, team: &str, bundle: &str) -> &mut Entry {
        if let Some(i) = self
            .apps
            .iter()
            .position(|r| r.device == device && r.team == team && r.bundle == bundle)
        {
            return &mut self.apps[i];
        }
        self.apps.push(Entry::new(device, team, bundle));
        self.apps.last_mut().unwrap()
    }
    pub(crate) fn import_job(&mut self, j: &Value) {
        if j["state"] != "installed" {
            return;
        }
        let (udid, team, id) = (
            text(&j["target"], "udid"),
            text(j, "signing_team"),
            text(&j["verified_app"], "bundle_id"),
        );
        let base = text(&j["metadata"], "bundle_id");
        if udid.is_empty()
            || team.is_empty()
            || id.is_empty()
            || base.is_empty()
            || !(base == id || format!("{base}.{team}") == id)
            || j["verified_app"]["build"] != j["metadata"]["build"]
            || j["verified_app"]["version"] != j["metadata"]["version"]
        {
            return;
        }
        let when = j["finished"].as_f64().unwrap_or(0.) as u64;
        if self
            .find(&udid, &team, &id)
            .is_some_and(|r| r.installed_at >= when)
        {
            return;
        }
        let row = self.entry(&udid, &team, &id);
        let label = text(&j["metadata"], "name");
        if !label.is_empty() {
            row.label = label;
        }
        row.version = text(&j["verified_app"], "version");
        row.build = text(&j["verified_app"], "build");
        row.installed_at = when;
        if let Some(members) = j.get("signed_members").and_then(|v| v.as_object()) {
            let mut fresh = Entry::new(&udid, &team, &id).members;
            for (bid, v) in members {
                if bid == &id || bid.starts_with(&format!("{id}.")) {
                    if let Ok(s) = serde_json::from_value(v.clone()) {
                        fresh.insert(bid.clone(), s);
                    }
                }
            }
            row.members = fresh;
        }
    }
    pub fn migrate(dir: &Path, jobs: &[Value]) -> Result<(), String> {
        let mut db = Self::read(dir)?;
        let old = db.clone();
        for j in jobs {
            db.import_job(j);
        }
        if old != db {
            db.save(dir)?;
        }
        Ok(())
    }

    pub fn reconcile(
        &mut self,
        device: &str,
        team: &str,
        installed: &HashMap<String, plist::Value>,
        profiles: &[PhoneProfile],
        now: u64,
    ) -> Vec<Value> {
        if device.is_empty() || team.is_empty() {
            return vec![];
        }
        let newest = profile::latest_by_bundle(
            profiles
                .iter()
                .filter(|p| p.team_id.as_deref() == Some(team)),
        );
        let live: HashMap<&str, &PhoneProfile> = newest
            .into_iter()
            .filter_map(|p| Some((p.bundle_id.as_deref()?, p)))
            .collect();
        for (bid, p) in &live {
            if let Some(app) = installed.get(*bid) {
                if !identity_matches(app, team, bid) {
                    continue;
                }
                let entry = self.entry(device, team, bid);
                entry.version = attr(app, "CFBundleShortVersionString")
                    .unwrap_or(&entry.version)
                    .into();
                entry.build = attr(app, "CFBundleVersion").unwrap_or(&entry.build).into();
                entry.members.insert(bid.to_string(), summary(p));
            }
        }
        let mut rows = Vec::new();
        for row in self
            .apps
            .iter_mut()
            .filter(|r| r.device == device && r.team == team)
        {
            let Some(inst) = installed.get(&row.bundle) else {
                continue;
            };
            let identity = identity_matches(inst, team, &row.bundle);
            if identity {
                for (bid, p) in &live {
                    if owner(bid, installed.keys()) == Some(&row.bundle) {
                        row.members.insert(bid.to_string(), summary(p));
                    }
                }
            }
            let mut missing = Vec::new();
            let mut members = Vec::new();
            let mut unknown = false;
            for (bid, m) in &row.members {
                let absent = !live.contains_key(bid.as_str());
                if absent {
                    missing.push(bid.clone());
                } else if m
                    .created
                    .zip(m.expires_at)
                    .is_none_or(|(c, e)| c == 0 || c >= e)
                {
                    unknown = true;
                }
                members.push(json!({"bundle":bid,"created":m.created,"expires_at":m.expires_at,"missing":absent,"high_memory":m.high_memory}));
            }
            let created = row.members.values().filter_map(|p| p.created).min();
            let expires = row.members.values().filter_map(|p| p.expires_at).min();
            let status = if !identity {
                "conflict"
            } else if !missing.is_empty() {
                "missing"
            } else if unknown {
                "unknown"
            } else if expires.is_some_and(|e| e <= now) {
                "expired"
            } else {
                "valid"
            };
            let incomplete = matches!(status, "missing" | "unknown" | "conflict");
            let effective = expires.filter(|_| !incomplete);
            let expires_text = effective.map(|x| crate::apple::iso8601_utc(x));
            let high_memory = entitlements(inst)
                .and_then(|e| e.get("com.apple.developer.kernel.increased-memory-limit"))
                .and_then(|v| v.as_boolean())
                .unwrap_or(false);
            rows.push(json!({"bundle":row.bundle,"label":row.label,"created":created,
                "expires_at":effective,"last_known_expiry":expires,"expires":expires_text,
                "days":effective.map(|e|(e as i64-now as i64).div_euclid(86400)),
                "status":status,"missing_profiles":missing,"members":members,
                "can_repair":status=="missing" && row.matches_version(inst),
                "high_memory":high_memory,"entitlements_available":entitlements(inst).is_some(),
                "version":attr(inst,"CFBundleShortVersionString"),"build":attr(inst,"CFBundleVersion")}));
        }
        rows.sort_by(|a, b| a["bundle"].as_str().cmp(&b["bundle"].as_str()));
        rows
    }
}

pub fn signed_member(raw: &[u8]) -> Option<Member> {
    profile::parse(raw).map(|p| summary(&p))
}
pub fn blocked(a: &Value) -> bool {
    matches!(
        a["status"].as_str(),
        Some("missing" | "conflict" | "unknown")
    )
}
pub fn problems(apps: &[Value]) -> usize {
    apps.iter().filter(|a| blocked(a)).count()
}

#[cfg(test)]
mod tests {
    use super::*;
    const D: &str = "TEST-DEVICE";
    const T: &str = "EXAMPLETEAM";
    fn receipt(app: &str) -> Value {
        json!({"target":{"udid":D},"state":"installed","signing_team":T,"finished":123,
        "metadata":{"name":app,"bundle_id":app,"version":"1","build":"2"},
        "verified_app":{"bundle_id":format!("{app}.{T}"),"version":"1","build":"2"}})
    }
    fn device(ids: &[&str]) -> HashMap<String, plist::Value> {
        ids.iter()
            .map(|id| {
                let bid = format!("{id}.{T}");
                let mut props = plist::Dictionary::new();
                for (k, v) in [
                    ("CFBundleIdentifier", bid.as_str()),
                    ("CFBundleShortVersionString", "1"),
                    ("CFBundleVersion", "2"),
                ] {
                    props.insert(k.into(), v.into());
                }
                (bid, plist::Value::Dictionary(props))
            })
            .collect()
    }
    fn sample(id: &str, end: u64) -> PhoneProfile {
        PhoneProfile {
            uuid: id.into(),
            bundle_id: Some(id.into()),
            team_id: Some(T.into()),
            name: id.into(),
            created: Some((UNIX_EPOCH + std::time::Duration::from_secs(100)).into()),
            expires: Some((UNIX_EPOCH + std::time::Duration::from_secs(end)).into()),
            increased_memory_limit: false,
        }
    }
    #[test]
    fn three_apps_two_missing_stay_visible_and_unrelated_apps_stay_private() {
        let mut db = Inventory::default();
        for app in ["a", "b", "c"] {
            db.import_job(&receipt(app));
        }
        let mut installed = device(&["a", "b", "c", "other"]);
        let profiles = vec![sample("a.EXAMPLETEAM", 280)];
        let rows = db.reconcile(D, T, &installed, &profiles, 200);
        assert_eq!((rows.len(), problems(&rows)), (3, 2));
        assert_eq!(rows[0]["status"], "valid");
        assert_eq!(rows[1]["can_repair"], true);
        assert!(rows[1]["expires_at"].is_null());
        assert!(db
            .reconcile("elsewhere", T, &installed, &[], 200)
            .is_empty());
        assert!(db
            .reconcile(D, "another-team", &installed, &[], 200)
            .is_empty());
        installed.remove("c.EXAMPLETEAM");
        assert_eq!(db.reconcile(D, T, &installed, &[], 200).len(), 2);
        assert_eq!(db.apps.len(), 3);
        let old = db.reconcile(D, T, &installed, &[], 300);
        assert_eq!(old[0]["last_known_expiry"], 280);
        assert_eq!(old[0]["status"], "missing");
    }
    #[test]
    fn migrated_ledger_outlives_deleted_history_and_fails_closed_on_corruption() {
        let path = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        Inventory::migrate(&path, &[receipt("a")]).unwrap();
        Inventory::migrate(&path, &[]).unwrap();
        assert_eq!(Inventory::read(&path).unwrap().apps.len(), 1);
        fs::write(path.join(FILE), b"corrupt").unwrap();
        assert!(Inventory::migrate(&path, &[receipt("b")]).is_err());
        assert_eq!(fs::read(path.join(FILE)).unwrap(), b"corrupt");
        fs::remove_dir_all(path).unwrap();
    }
    #[test]
    fn reject_failed_unverified_and_changed_build() {
        let mut db = Inventory::default();
        let mut j = receipt("a");
        j["state"] = json!("failed");
        db.import_job(&j);
        j = receipt("b");
        j["verified_app"]["bundle_id"] = json!("other");
        db.import_job(&j);
        j = receipt("a");
        j["verified_app"]["build"] = json!("4");
        db.import_job(&j);
        assert!(db.apps.is_empty());
        db.import_job(&receipt("a"));
        let mut apps = device(&["a"]);
        apps.get_mut("a.EXAMPLETEAM")
            .unwrap()
            .as_dictionary_mut()
            .unwrap()
            .insert("CFBundleVersion".into(), "3".into());
        let rows = db.reconcile(D, T, &apps, &[], 500);
        assert_eq!(rows[0]["can_repair"], false);
    }
    #[test]
    fn missing_keyboard_is_visible_and_oldest_member_sets_deadline() {
        let host = app_groups::HAMSTER_BUNDLE;
        let id = format!("{host}.{T}");
        let kbd = format!("{id}.HamsterKeyboard");
        let mut db = Inventory::default();
        let apps = device(&[host]);
        let rows = db.reconcile(D, T, &apps, &[sample(&id, 400)], 101);
        assert_eq!(rows[0]["missing_profiles"], json!([kbd]));
        let rows = db.reconcile(D, T, &apps, &[sample(&id, 400), sample(&kbd, 300)], 101);
        assert_eq!(rows[0]["expires_at"], 300);
        assert_eq!(problems(&rows), 0);
    }
    #[test]
    fn longest_matching_host_owns_an_extension() {
        let ids = vec!["abc".to_string(), "abc.xyz".to_string()];
        assert_eq!(owner("abc.xyz.plugin", ids.iter()), Some(&ids[1]));
        assert!(owner("abcdef", ids.iter()).is_none());
    }
}
