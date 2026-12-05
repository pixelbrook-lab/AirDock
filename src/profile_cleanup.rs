//! Remove only superseded profiles after every replacement has been read back.
//! Private, durable backups precede the first removal. Never delete a replacement.
use std::{collections::HashSet, fs::{self, OpenOptions}, io::Write, path::{Path, PathBuf}, time::{SystemTime, UNIX_EPOCH}};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use serde_json::{json, Value};
use crate::{phone, profile};

pub trait Store {
    fn udid(&self) -> String;
    async fn profiles(&mut self) -> Result<Vec<Vec<u8>>, String>;
    async fn apps(&mut self) -> Result<HashSet<String>, String>;
    async fn remove(&mut self, uuid: &str) -> Result<(), String>;
    async fn install(&mut self, raw: Vec<u8>) -> Result<(), String>;
}
impl Store for phone::PhoneLink {
    fn udid(&self) -> String {self.hs.properties.get("UniqueDeviceID").and_then(|v|v.as_string()).unwrap_or("").into()}
    async fn profiles(&mut self) -> Result<Vec<Vec<u8>>,String> {self.misagent.copy_all().await.map_err(phone::dbg)}
    async fn apps(&mut self) -> Result<HashSet<String>,String> {phone::installed_bundle_ids(self).await}
    async fn remove(&mut self, uuid:&str) -> Result<(),String> {self.misagent.remove(uuid).await.map_err(phone::dbg)}
    async fn install(&mut self, raw:Vec<u8>) -> Result<(),String> {self.misagent.install(raw).await.map_err(phone::dbg)}
}
fn safe_id(s:&str) -> bool { !s.is_empty() && s.len()<=80 && s.bytes().all(|b|b.is_ascii_alphanumeric() || b==b'-') }
fn private_dir(path:&Path) -> Result<(),String> {
    if path.symlink_metadata().is_ok_and(|m|m.file_type().is_symlink()) {return Err("backup_symlink".into());}
    fs::create_dir_all(path).map_err(phone::dbg)?;
    fs::set_permissions(path,fs::Permissions::from_mode(0o700)).map_err(phone::dbg)
}
fn durable_file(path:&Path, bytes:&[u8]) -> Result<(),String> {
    let mut f=OpenOptions::new().write(true).create_new(true).mode(0o600).open(path).map_err(phone::dbg)?;
    f.write_all(bytes).map_err(phone::dbg)?;f.sync_all().map_err(phone::dbg)?;
    if fs::read(path).map_err(phone::dbg)?!=bytes {return Err("backup_readback_failed".into());}
    Ok(())
}

/// Replacements must be newly generated in this renewal, exact team/bundle matches,
/// future-valid and strictly newer than each candidate. Ties/unknown dates stay.
pub fn plan(before:&[Vec<u8>], replacements:&[Vec<u8>], team:&str, installed:&HashSet<String>) -> Result<Vec<Vec<u8>>,String> {
    let mut candidates=Vec::new();let mut bundles=HashSet::new();let mut ids=HashSet::new();let mut new_ids=HashSet::new();
    for raw in replacements {
        let new=profile::parse(raw).ok_or("replacement_invalid")?;
        let bundle=new.bundle_id.as_deref().ok_or("replacement_bundle_missing")?;
        let (created,expires)=new.created.zip(new.expires).ok_or("replacement_dates_missing")?;
        let (created,expires)=(SystemTime::from(created),SystemTime::from(expires));
        if !safe_id(&new.uuid) || new.team_id.as_deref()!=Some(team) || !profile::belongs_to_installed_app(bundle,installed)
            || expires<=SystemTime::now() || created>=expires || !bundles.insert(bundle.to_string())
            || !new_ids.insert(new.uuid.to_ascii_lowercase())
            || before.iter().filter_map(|b|profile::parse(b)).any(|p|p.uuid.eq_ignore_ascii_case(&new.uuid)) {
            return Err("replacement_not_new_or_wrong_scope".into());
        }
        for old_raw in before {
            let Some(old)=profile::parse(old_raw) else {continue};
            if old.team_id.as_deref()!=Some(team) || old.bundle_id.as_deref()!=Some(bundle) || old.uuid.eq_ignore_ascii_case(&new.uuid) {continue;}
            let Some((old_created,old_expires))=old.created.zip(old.expires) else {continue};
            if SystemTime::from(old_created)>=created || SystemTime::from(old_expires)>=expires {continue;}
            if !safe_id(&old.uuid) || !ids.insert(old.uuid.to_ascii_lowercase())
                || before.iter().filter_map(|b|profile::parse(b)).filter(|p|p.uuid.eq_ignore_ascii_case(&old.uuid)).count()!=1 {return Err("ambiguous_old_profile".into());}
            candidates.push(old_raw.clone());
        }
    }
    Ok(candidates)
}
fn replacements_present(actual:&[Vec<u8>], keep:&[Vec<u8>]) -> bool {
    keep.iter().all(|bytes|actual.iter().any(|raw|raw==bytes))
}
fn save_batch(root:&Path, udid:&str, team:&str, old:&[Vec<u8>], keep:&[Vec<u8>]) -> Result<PathBuf,String> {
    if !safe_id(udid) {return Err("device_identity_missing".into());}
    private_dir(root)?;let device=root.join(udid);private_dir(&device)?;
    let batch=device.join(format!("{}-{}",SystemTime::now().duration_since(UNIX_EPOCH).map_err(phone::dbg)?.as_nanos(),std::process::id()));
    fs::create_dir(&batch).map_err(phone::dbg)?;fs::set_permissions(&batch,fs::Permissions::from_mode(0o700)).map_err(phone::dbg)?;
    let mut entries=Vec::new();
    for (kind,profiles) in [("old",old),("keep",keep)] {
        for bytes in profiles {
            let p=profile::parse(bytes).ok_or("backup_profile_invalid")?;
            if !safe_id(&p.uuid) {return Err("backup_uuid_invalid".into());}
            let name=format!("{kind}-{}.mobileprovision",p.uuid);
            durable_file(&batch.join(&name),bytes)?;
            entries.push(json!({"kind":kind,"file":name,"uuid":p.uuid,"bundle":p.bundle_id,"team":p.team_id}));
        }
    }
    durable_file(&batch.join("manifest.json"),&serde_json::to_vec_pretty(&json!({"schema":1,"udid":udid,"team":team,"profiles":entries})).map_err(phone::dbg)?)?;
    fs::File::open(&batch).and_then(|f|f.sync_all()).map_err(phone::dbg)?;
    fs::File::open(&device).and_then(|f|f.sync_all()).map_err(phone::dbg)?;
    fs::File::open(root).and_then(|f|f.sync_all()).map_err(phone::dbg)?;
    let parent=root.parent().filter(|p|!p.as_os_str().is_empty()).unwrap_or_else(||Path::new("."));
    fs::File::open(parent).and_then(|f|f.sync_all()).map_err(phone::dbg)?;
    Ok(batch)
}
async fn rollback(store:&mut impl Store, attempted:&[Vec<u8>]) -> Result<(),String> {
    let mut failed=false;
    for raw in attempted {if store.install(raw.clone()).await.is_err(){failed=true;}}
    let actual=store.profiles().await?;
    if failed || !replacements_present(&actual,attempted) {return Err("rollback_incomplete".into());}
    Ok(())
}
pub async fn cleanup(store:&mut impl Store, before:&[Vec<u8>], keep:&[Vec<u8>], team:&str,
                     installed:&HashSet<String>, expected_udid:&str, root:&Path, say:&mut (dyn FnMut(&str) + Send)) -> Result<usize,String> {
    let candidates=plan(before,keep,team,installed)?;
    if candidates.is_empty() {say("No superseded profiles to clean.");return Ok(0);}
    if store.udid()!=expected_udid || expected_udid.is_empty() {return Err("cleanup_device_mismatch".into());}
    let actual=store.profiles().await?;
    if !replacements_present(&actual,keep) || !replacements_present(&actual,&candidates) || !installed.is_subset(&store.apps().await?) {
        return Err("cleanup_precheck_failed".into());
    }
    let batch=save_batch(root,expected_udid,team,&candidates,keep)?;
    say(&format!("Backed up {} old profiles; verifying replacements before cleanup...",candidates.len()));
    let mut attempted=Vec::new();
    let result=async {
        // Recheck after durable backup and immediately before any mutation.
        let mut current=store.profiles().await?;
        if store.udid()!=expected_udid || !replacements_present(&current,keep) || !replacements_present(&current,&candidates) {return Err("cleanup_recheck_failed".into());}
        for raw in &candidates {
            if store.udid()!=expected_udid || !current.iter().any(|b|b==raw) {return Err("cleanup_recheck_failed".into());}
            let old=profile::parse(raw).ok_or("cleanup_profile_invalid")?;
            attempted.push(raw.clone());
            store.remove(&old.uuid).await?;
            let after=store.profiles().await?;
            if !replacements_present(&after,keep) || after.iter().filter_map(|b|profile::parse(b)).any(|p|p.uuid.eq_ignore_ascii_case(&old.uuid)) {
                return Err("cleanup_readback_failed".into());
            }
            current=after;
        }
        if !installed.is_subset(&store.apps().await?) {return Err("cleanup_app_readback_failed".into());}
        Ok::<(),String>(())
    }.await;
    if result.is_err() {
        if attempted.is_empty() {return Err("cleanup_recheck_failed".into());}
        if store.udid()!=expected_udid {return Err("profile_cleanup_restore_required".into());}
        let recovery:Vec<_>=attempted.iter().chain(keep.iter()).cloned().collect();
        let restored=rollback(store,&recovery).await.is_ok();
        let code=if restored {"profile_cleanup_failed_restored"} else {"profile_cleanup_restore_required"};
        say(if restored {"Profile cleanup stopped; attempted removals restored from backup."} else {"Profile cleanup stopped; backup restore needs attention."});
        let _=durable_file(&batch.join("failure.json"),&serde_json::to_vec(&json!({"code":code,"detail":result.err()})).unwrap());
        return Err(code.into());
    }
    say(&format!("Cleaned {} old profiles; new signatures verified.",candidates.len()));
    Ok(candidates.len())
}

/// Operator recovery requires the paired device identity recorded in the batch.
pub async fn restore_batch(store:&mut impl Store, batch:&Path) -> Result<usize,String> {
    let manifest:Value=serde_json::from_slice(&fs::read(batch.join("manifest.json")).map_err(phone::dbg)?).map_err(phone::dbg)?;
    if manifest["udid"].as_str()!=Some(store.udid().as_str()) {return Err("restore_device_mismatch".into());}
    let mut bytes=Vec::new();
    for row in manifest["profiles"].as_array().ok_or("backup_manifest_invalid")? {
        if row["kind"]!="old" {continue;}
        let uuid=row["uuid"].as_str().ok_or("backup_manifest_invalid")?;
        if !safe_id(uuid) {return Err("backup_manifest_invalid".into());}
        let file=format!("old-{uuid}.mobileprovision");
        if row["file"]!=file {return Err("backup_manifest_invalid".into());}
        let raw=fs::read(batch.join(file)).map_err(phone::dbg)?;
        let p=profile::parse(&raw).ok_or("backup_profile_invalid")?;
        if p.uuid!=uuid || p.team_id.as_deref()!=manifest["team"].as_str() || p.bundle_id.as_deref()!=row["bundle"].as_str() {return Err("backup_manifest_mismatch".into());}
        bytes.push(raw);
    }
    rollback(store,&bytes).await?;Ok(bytes.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn raw(uuid:&str,bundle:&str,team:&str,created:u64,expires:u64)->Vec<u8> {
        let now=SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        let c=plist::Date::from(UNIX_EPOCH+std::time::Duration::from_secs(now-100000+created)).to_xml_format();
        let e=plist::Date::from(UNIX_EPOCH+std::time::Duration::from_secs(now+expires)).to_xml_format();
        format!("<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>UUID</key><string>{uuid}</string><key>Name</key><string>Test</string><key>TeamIdentifier</key><array><string>{team}</string></array><key>Entitlements</key><dict><key>application-identifier</key><string>{team}.{bundle}</string></dict><key>CreationDate</key><date>{c}</date><key>ExpirationDate</key><date>{e}</date></dict></plist>").into_bytes()
    }
    fn appset()->HashSet<String>{HashSet::from(["app.reader".into()])}
    fn root()->PathBuf {
        std::env::temp_dir().join(format!("ak-cleanup-test-{}-{}",std::process::id(),SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()))
    }
    struct Fake { rows:Vec<Vec<u8>>, removed:Vec<String>, installed:Vec<String>, backup:PathBuf, fail_remove:bool, fail_install:bool, lose_keep:bool, identity:String }
    impl Store for Fake {
        fn udid(&self)->String {self.identity.clone()}
        async fn profiles(&mut self)->Result<Vec<Vec<u8>>,String>{Ok(self.rows.clone())}
        async fn apps(&mut self)->Result<HashSet<String>,String>{Ok(appset())}
        async fn remove(&mut self,id:&str)->Result<(),String>{
            assert!(self.backup.exists(),"backup directory must precede deletion");
            assert!(fs::read_dir(self.backup.join("DEVICE")).unwrap().any(|d|d.unwrap().path().join("manifest.json").is_file()),"manifest must precede deletion");
            self.removed.push(id.into());
            self.rows.retain(|r|profile::parse(r).is_none_or(|p|p.uuid!=id && (!self.lose_keep || p.uuid!="new")));
            if self.fail_remove {Err("ambiguous transport failure after removal".into())} else {Ok(())}
        }
        async fn install(&mut self,bytes:Vec<u8>)->Result<(),String>{
            if self.fail_install {return Err("offline during restore".into());}
            let id=profile::parse(&bytes).unwrap().uuid;self.installed.push(id.clone());
            self.rows.retain(|r|profile::parse(r).is_none_or(|p|p.uuid!=id));self.rows.push(bytes);Ok(())
        }
    }
    fn fake(before:&[Vec<u8>],keep:&[Vec<u8>],backup:PathBuf)->Fake {Fake{rows:before.iter().chain(keep).cloned().collect(),removed:vec![],installed:vec![],backup,fail_remove:false,fail_install:false,lose_keep:false,identity:"DEVICE".into()}}
    #[test]
    fn exact_bundle_team_and_strict_dates_only() {
        let old=raw("old","app.reader","TEAM",10,100);
        let others=[raw("other-team","app.reader","OTHER",10,100),raw("extension","app.reader.share","TEAM",10,100),raw("other-app","app.other","TEAM",10,100),raw("tie","app.reader","TEAM",20,200),raw("newer","app.reader","TEAM",40,300),b"unknown bytes".to_vec()];
        let mut all=vec![old.clone()];all.extend(others);
        assert_eq!(plan(&all,&[raw("new","app.reader","TEAM",30,200)],"TEAM",&appset()).unwrap(),vec![old]);
    }
    #[test]
    fn reused_replacement_uuid_is_rejected() {
        let old=raw("same","app.reader","TEAM",10,100);
        assert!(plan(&[old],&[raw("same","app.reader","TEAM",30,200)],"TEAM",&appset()).is_err());
    }
    #[test]
    fn unknown_dates_and_duplicate_old_ids_are_not_deleted() {
        let old=raw("old","app.reader","TEAM",10,100);let new=raw("new","app.reader","TEAM",30,200);
        let missing=String::from_utf8(old.clone()).unwrap().replace("CreationDate","UnknownDate").into_bytes();
        assert!(plan(&[missing],std::slice::from_ref(&new),"TEAM",&appset()).unwrap().is_empty());
        assert!(plan(&[old.clone(),old],&[new],"TEAM",&appset()).is_err());
    }
    #[test]
    fn unsafe_uuid_wrong_team_and_uninstalled_bundle_are_rejected() {
        let old=raw("old","app.reader","TEAM",10,100);
        for new in [raw("../escape","app.reader","TEAM",30,200),raw("new","app.reader","OTHER",30,200),raw("new","app.other","TEAM",30,200)] {
            assert!(plan(std::slice::from_ref(&old),&[new],"TEAM",&appset()).is_err());
        }
    }
    #[test]
    fn duplicate_uuid_in_unrelated_scope_is_not_safe_to_remove() {
        let before=[raw("old","app.reader","TEAM",10,100),raw("old","app.other","OTHER",10,100)];
        assert!(plan(&before,&[raw("new","app.reader","TEAM",30,200)],"TEAM",&appset()).is_err());
    }
    #[test]
    fn extension_is_cleaned_independently_of_containing_app() {
        let main=raw("main","app.reader","TEAM",10,100);let ext=raw("ext","app.reader.share","TEAM",10,100);
        assert_eq!(plan(&[main,ext.clone()],&[raw("new-ext","app.reader.share","TEAM",30,200)],"TEAM",&appset()).unwrap(),vec![ext]);
    }
    #[tokio::test]
    async fn successful_cleanup_has_private_backups_and_restore() {
        let root=root();let old=raw("old","app.reader","TEAM",10,100);let new=raw("new","app.reader","TEAM",30,200);
        let mut store=fake(std::slice::from_ref(&old),std::slice::from_ref(&new),root.clone());
        assert_eq!(cleanup(&mut store,&[old.clone()],&[new.clone()],"TEAM",&appset(),"DEVICE",&root,&mut |_|{}).await.unwrap(),1);
        assert_eq!(store.rows,vec![new]);
        let batch=fs::read_dir(root.join("DEVICE")).unwrap().next().unwrap().unwrap().path();
        assert_eq!(fs::read(batch.join("old-old.mobileprovision")).unwrap(),old);
        assert_eq!(fs::metadata(batch.join("old-old.mobileprovision")).unwrap().permissions().mode()&0o777,0o600);
        assert_eq!(fs::metadata(&batch).unwrap().permissions().mode()&0o777,0o700);
        assert_eq!(restore_batch(&mut store,&batch).await.unwrap(),1);
        assert!(store.rows.contains(&old));fs::remove_dir_all(root).unwrap();
    }
    #[tokio::test]
    async fn missing_replacement_and_wrong_device_do_not_remove_anything() {
        let root=root();let old=raw("old","app.reader","TEAM",10,100);let new=raw("new","app.reader","TEAM",30,200);
        let mut store=fake(std::slice::from_ref(&old),&[],root.clone());
        assert!(cleanup(&mut store,std::slice::from_ref(&old),std::slice::from_ref(&new),"TEAM",&appset(),"DEVICE",&root,&mut |_|{}).await.is_err());
        store.rows.push(new.clone());
        assert!(cleanup(&mut store,&[old],&[new],"TEAM",&appset(),"OTHER-DEVICE",&root,&mut |_|{}).await.is_err());
        assert!(store.removed.is_empty());assert!(!root.exists());
    }
    #[tokio::test]
    async fn backup_write_failure_prevents_deletion() {
        let root=root();fs::write(&root,b"not a directory").unwrap();
        let old=raw("old","app.reader","TEAM",10,100);let new=raw("new","app.reader","TEAM",30,200);
        let mut store=fake(std::slice::from_ref(&old),std::slice::from_ref(&new),root.clone());
        assert!(cleanup(&mut store,&[old],&[new],"TEAM",&appset(),"DEVICE",&root,&mut |_|{}).await.is_err());
        assert!(store.removed.is_empty());fs::remove_file(root).unwrap();
    }
    #[tokio::test]
    async fn ambiguous_removal_error_restores_old_and_replacement() {
        let root=root();let old=raw("old","app.reader","TEAM",10,100);let new=raw("new","app.reader","TEAM",30,200);
        let mut store=fake(std::slice::from_ref(&old),std::slice::from_ref(&new),root.clone());store.fail_remove=true;
        assert_eq!(cleanup(&mut store,std::slice::from_ref(&old),std::slice::from_ref(&new),"TEAM",&appset(),"DEVICE",&root,&mut |_|{}).await.unwrap_err(),"profile_cleanup_failed_restored");
        assert!(store.rows.contains(&old)&&store.rows.contains(&new));fs::remove_dir_all(root).unwrap();
    }
    #[tokio::test]
    async fn lost_replacement_readback_triggers_restore() {
        let root=root();let old=raw("old","app.reader","TEAM",10,100);let new=raw("new","app.reader","TEAM",30,200);
        let mut store=fake(std::slice::from_ref(&old),std::slice::from_ref(&new),root.clone());store.lose_keep=true;
        assert!(cleanup(&mut store,std::slice::from_ref(&old),std::slice::from_ref(&new),"TEAM",&appset(),"DEVICE",&root,&mut |_|{}).await.is_err());
        assert!(store.rows.contains(&old)&&store.rows.contains(&new));
        let batch=fs::read_dir(root.join("DEVICE")).unwrap().next().unwrap().unwrap().path();store.identity="OTHER".into();
        assert!(restore_batch(&mut store,&batch).await.is_err());fs::remove_dir_all(root).unwrap();
    }
    #[tokio::test]
    async fn failed_rollback_reports_recovery_required_and_keeps_backup() {
        let root=root();let old=raw("old","app.reader","TEAM",10,100);let new=raw("new","app.reader","TEAM",30,200);
        let mut store=fake(std::slice::from_ref(&old),std::slice::from_ref(&new),root.clone());store.fail_remove=true;store.fail_install=true;
        assert_eq!(cleanup(&mut store,&[old],std::slice::from_ref(&new),"TEAM",&appset(),"DEVICE",&root,&mut |_|{}).await.unwrap_err(),"profile_cleanup_restore_required");
        assert!(store.rows.contains(&new));assert!(root.join("DEVICE").is_dir());fs::remove_dir_all(root).unwrap();
    }
}
