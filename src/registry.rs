//! 设备身份注册表与 WireGuard / 路由器候选发现（取代 `device_registry.py` + `network_devices.py`）。
//!
//! 设备唯一身份始终是经 Remote Pairing 验证过的 `udid`（对外暴露其 SHA256 前 24 位作为 `id`）；
//! IP:Port 只是可变路由，绝不作为身份；绝不读取任何 WireGuard 私钥或预共享密钥。

use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::config::{atomic_write_json, now_f64};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DeviceRow {
    pub id: String,
    pub udid: String,
    #[serde(default)]
    pub addresses: Vec<String>,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub model: String,
    #[serde(default)]
    pub os: String,
    #[serde(default)]
    pub last_seen: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pairing: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name_source: Option<String>,
    #[serde(default)]
    pub alias: String,
}

impl DeviceRow {
    pub fn display_name(&self) -> String {
        if !self.alias.trim().is_empty() {
            return self.alias.trim().to_string();
        }
        if !self.name.trim().is_empty() {
            return self.name.trim().to_string();
        }
        if !self.model.trim().is_empty() {
            return self.model.trim().to_string();
        }
        "iOS 设备".to_string()
    }

    pub fn to_public(&self, now: f64, observed_online: Option<bool>) -> Value {
        let fresh = (0.0..=300.0).contains(&(now - self.last_seen));
        let online = if fresh {
            Some(observed_online.unwrap_or(true))
        } else {
            None
        };
        json!({
            "id": self.id,
            "addresses": self.addresses,
            "name": self.display_name(),
            "model": self.model,
            "os": self.os,
            "last_seen": self.last_seen,
            "name_source": self.name_source,
            "alias": self.alias,
            "online": online,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WgCandidateRow {
    pub interface: String,
    pub wg_port: Option<u16>,
    pub ip: String,
    pub address: String,
    pub handshake: u64,
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<Value>,
}

pub fn valid_address(value: &str) -> bool {
    value.parse::<SocketAddr>().is_ok()
}

pub fn device_id_from_udid(udid: &str) -> String {
    hex::encode(Sha256::digest(udid.as_bytes()))[..24].to_string()
}

/// 从 iStoreOS / OpenWrt `ubus call luci-rpc getHostHints` 获取局域网主机友好名称（仅作展示提示）。
pub fn router_device_name(address: &str) -> Option<String> {
    let sock: SocketAddr = address.parse().ok()?;
    let host = sock.ip().to_string();
    let output = Command::new("ubus")
        .args(["call", "luci-rpc", "getHostHints"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let hints: Value = serde_json::from_slice(&output.stdout).ok()?;
    let obj = hints.as_object()?;
    for row in obj.values() {
        let matches = row
            .get("ipaddrs")
            .and_then(Value::as_array)
            .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some(host.as_str())));
        if !matches {
            continue;
        }
        let raw = row.get("name").and_then(Value::as_str)?;
        let mut name: String = raw
            .chars()
            .filter(|c| !c.is_control())
            .collect::<String>()
            .trim()
            .chars()
            .take(80)
            .collect();
        for suffix in [".lan", ".local"] {
            if name.to_ascii_lowercase().ends_with(suffix) {
                name.truncate(name.len() - suffix.len());
            }
        }
        if !name.is_empty() && name != host {
            return Some(name);
        }
    }
    None
}

/// 枚举数据目录内受控配对文件（禁止 symlink 与目录逃逸）。
pub fn pairing_files(data_dir: &Path) -> Vec<String> {
    let Ok(root) = fs::canonicalize(data_dir) else {
        return Vec::new();
    };
    let mut candidates: Vec<PathBuf> = vec![root.join("rp-pairing.plist")];
    let pairings_dir = root.join("pairings");
    if let Ok(entries) = fs::read_dir(&pairings_dir) {
        let mut extra: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("plist"))
            .collect();
        extra.sort();
        extra.truncate(16);
        candidates.extend(extra);
    }
    candidates
        .into_iter()
        .filter(|p| {
            fs::symlink_metadata(p)
                .map(|m| m.is_file() && !m.file_type().is_symlink())
                .unwrap_or(false)
        })
        .filter(|p| {
            fs::canonicalize(p)
                .map(|c| c.starts_with(&root))
                .unwrap_or(false)
        })
        .map(|p| p.to_string_lossy().into_owned())
        .collect()
}

/// 将已通过配对验证的设备信息记入设备列表（保持与旧版 `DeviceRegistry.remember` 语义一致）。
pub fn remember_device(
    rows: &mut Vec<DeviceRow>,
    default_device_id: &mut Option<String>,
    data_dir: &Path,
    device: &Value,
    address: &str,
    pairing: Option<&str>,
) -> Result<DeviceRow, String> {
    let udid = device
        .get("udid")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let model = device
        .get("model")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if udid.is_empty() || !(model.starts_with("iPhone") || model.starts_with("iPad")) {
        return Err("设备尚未通过 iOS 配对验证".into());
    }
    if let Some(p) = pairing {
        let allowed = pairing_files(data_dir);
        if !allowed.iter().any(|a| a == p) {
            return Err("配对文件不在受管理目录".into());
        }
    }
    let ident = device_id_from_udid(&udid);
    let idx = if let Some(pos) = rows.iter().position(|r| r.id == ident) {
        pos
    } else {
        if rows.len() >= 16 {
            return Err("最多保存 16 台设备".into());
        }
        rows.push(DeviceRow {
            id: ident.clone(),
            udid: udid.clone(),
            ..Default::default()
        });
        rows.len() - 1
    };

    let row = &mut rows[idx];
    let incoming_name = device
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if !incoming_name.is_empty()
        && (incoming_name != model || row.name.is_empty() || row.name == row.model)
    {
        row.name = incoming_name.clone();
    }
    if !model.is_empty() {
        row.model = model.clone();
    }
    if let Some(os) = device
        .get("os")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        row.os = os.to_string();
    }
    if !incoming_name.is_empty() && incoming_name != model {
        row.name_source = Some("device".into());
    } else if row.name.is_empty()
        || row.name == row.model
        || row.name_source.as_deref() == Some("router")
    {
        let mut hint = router_device_name(address);
        if hint.is_none() {
            for prev in &row.addresses {
                if prev != address {
                    hint = router_device_name(prev);
                    if hint.is_some() {
                        break;
                    }
                }
            }
        }
        if let Some(h) = hint {
            row.name = h;
            row.name_source = Some("router".into());
        }
    }
    if let Some(p) = pairing {
        row.pairing = Some(p.to_string());
    }
    if valid_address(address) {
        row.addresses.retain(|a| a != address);
        row.addresses.insert(0, address.to_string());
        row.addresses.truncate(8);
    }
    row.last_seen = now_f64();
    if default_device_id.is_none() {
        *default_device_id = Some(ident);
    }
    Ok(row.clone())
}

/// 写入 `state/device-choice.json` 以与 CLI 路径保持同步。
pub fn write_device_choice(data_dir: &Path, address: &str, mode: &str) -> Result<(), String> {
    atomic_write_json(
        &data_dir.join("state").join("device-choice.json"),
        &json!({"address": address, "mode": mode}),
    )
}

/// 纯解析 `wg show all allowed-ips` / `listen-port` / `latest-handshakes`（绝不读取任何密钥）。
pub fn parse_wg_rows(
    allowed: &str,
    ports: &str,
    handshakes: &str,
    service_port: u16,
) -> Vec<WgCandidateRow> {
    let mut listeners: HashMap<String, u16> = HashMap::new();
    for line in ports.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() == 2 {
            if let Ok(p) = parts[1].parse::<u16>() {
                listeners.insert(parts[0].to_string(), p);
            }
        }
    }
    let mut times: HashMap<(String, String), u64> = HashMap::new();
    for line in handshakes.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() == 3 {
            if let Ok(t) = parts[2].parse::<u64>() {
                times.insert((parts[0].to_string(), parts[1].to_string()), t);
            }
        }
    }
    let mut rows = Vec::new();
    let mut seen: HashSet<(String, String)> = HashSet::new();
    for line in allowed.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 3 {
            continue;
        }
        let iface = fields[0];
        let peer = fields[1];
        let joined = fields[2..].join("");
        for cidr in joined.split(',') {
            let Some((ip_str, prefix_str)) = cidr.split_once('/') else {
                continue;
            };
            let Ok(ip) = ip_str.parse::<IpAddr>() else {
                continue;
            };
            let Ok(prefix) = prefix_str.parse::<u8>() else {
                continue;
            };
            let max_prefix = match ip {
                IpAddr::V4(_) => 32,
                IpAddr::V6(_) => 128,
            };
            if prefix != max_prefix || ip.is_unspecified() || ip.is_multicast() {
                continue;
            }
            let ip_text = ip.to_string();
            if !seen.insert((iface.to_string(), ip_text.clone())) {
                continue;
            }
            let address = match ip {
                IpAddr::V4(_) => format!("{ip_text}:{service_port}"),
                IpAddr::V6(_) => format!("[{ip_text}]:{service_port}"),
            };
            rows.push(WgCandidateRow {
                interface: iface.to_string(),
                wg_port: listeners.get(iface).copied(),
                ip: ip_text,
                address,
                handshake: times
                    .get(&(iface.to_string(), peer.to_string()))
                    .copied()
                    .unwrap_or(0),
                state: "unchecked".into(),
                device: None,
            });
        }
    }
    rows
}

pub fn enumerate_wg_candidates(service_port: u16) -> Result<Vec<WgCandidateRow>, String> {
    let run = |args: &[&str]| -> Result<String, String> {
        let out = Command::new("/usr/bin/wg")
            .args(args)
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .or_else(|_| {
                Command::new("wg")
                    .args(args)
                    .stdin(Stdio::null())
                    .stderr(Stdio::null())
                    .output()
            })
            .map_err(|e| format!("run wg: {e}"))?;
        if !out.status.success() {
            return Err("wg exited non-zero".into());
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    };
    let allowed = run(&["show", "all", "allowed-ips"])?;
    let ports = run(&["show", "all", "listen-port"])?;
    let handshakes = run(&["show", "all", "latest-handshakes"])?;
    Ok(parse_wg_rows(&allowed, &ports, &handshakes, service_port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_wg_single_host_peers_only() {
        let allowed = "wg0 peerA 10.0.0.42/32,10.0.0.0/24\nwg0 peerB 0.0.0.0/0";
        let ports = "wg0 51820\n";
        let handshakes = "wg0 peerA 1796000000\n";
        let rows = parse_wg_rows(allowed, ports, handshakes, 49152);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].address, "10.0.0.42:49152");
        assert_eq!(rows[0].wg_port, Some(51820));
        assert_eq!(rows[0].handshake, 1796000000);
    }

    #[test]
    fn valid_address_checks_socket_addr() {
        assert!(valid_address("192.168.1.42:49152"));
        assert!(valid_address("[fd00::1]:49152"));
        assert!(!valid_address("not-an-ip"));
    }
}

#[cfg(test)]
mod freshness_tests {
    use super::DeviceRow;
    #[test]
    fn old_reachability_is_unknown_until_a_new_observation() {
        let row = DeviceRow {
            last_seen: 100.,
            ..Default::default()
        };
        assert!(row.to_public(410., Some(true))["online"].is_null());
        assert!(row.to_public(410., Some(false))["online"].is_null());
        assert_eq!(row.to_public(105., Some(true))["online"], true);
        assert_eq!(row.to_public(105., Some(false))["online"], false);
    }
}
