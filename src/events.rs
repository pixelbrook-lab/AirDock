//! 路由器事件监听模块（取代 `router_events.py`）。
//!
//! 1. 纯 Rust `AF_NETLINK` (`NETLINK_ROUTE` / `RTNLGRP_NEIGH = 4`) 监听内核 ARP/NDP 邻居上线事件；
//! 2. 可选拉起系统 `avahi-browse -p -r _remotepairing._tcp`（绝不自建 `mdns-sd` 绑定 5353）；
//! 3. 15 秒内同事件去重，避免查询自身触发自激循环。

use std::collections::HashMap;
use std::io::{BufRead, BufReader};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceEvent {
    pub ip: String,
    pub source: &'static str,
    pub available: bool,
    pub port: Option<u16>,
}

/// 解析 Linux `NETLINK_ROUTE` 邻居消息（`RTM_NEWNEIGH=28` / `RTM_DELNEIGH=29`）。
pub fn parse_neighbor_events(data: &[u8]) -> Vec<(String, bool, u16)> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + 16 <= data.len() {
        let size = u32::from_ne_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
        let typ = u16::from_ne_bytes(data[pos + 4..pos + 6].try_into().unwrap());
        if size < 16 || pos + size > data.len() {
            break;
        }
        let body = &data[pos + 16..pos + size];
        pos += (size + 3) & !3;
        if (typ != 28 && typ != 29) || body.len() < 12 {
            continue;
        }
        let family = body[0] as i32;
        let state = u16::from_ne_bytes(body[8..10].try_into().unwrap());
        let mut a = 12usize;
        while a + 4 <= body.len() {
            let len = u16::from_ne_bytes(body[a..a + 2].try_into().unwrap()) as usize;
            let kind = u16::from_ne_bytes(body[a + 2..a + 4].try_into().unwrap());
            if len < 4 || a + len > body.len() {
                break;
            }
            if kind == 1 {
                let payload = &body[a + 4..a + len];
                let ip = if family == libc::AF_INET && payload.len() == 4 {
                    let arr: [u8; 4] = payload.try_into().unwrap();
                    Some(IpAddr::V4(Ipv4Addr::from(arr)).to_string())
                } else if family == libc::AF_INET6 && payload.len() == 16 {
                    let arr: [u8; 16] = payload.try_into().unwrap();
                    Some(IpAddr::V6(Ipv6Addr::from(arr)).to_string())
                } else {
                    None
                };
                if let Some(ip) = ip {
                    // NUD_REACHABLE = 2, NUD_FAILED = 32
                    out.push((ip, typ == 28 && state == 2, state));
                }
            }
            a += (len + 3) & !3;
        }
    }
    out
}

/// 解析 `avahi-browse -p -r _remotepairing._tcp` 输出行。
pub fn parse_bonjour_line(line: &str) -> Option<(String, u16)> {
    let parts: Vec<&str> = line.trim().split(';').collect();
    if parts.len() >= 9 && parts[0] == "=" && parts[2] == "IPv4" {
        let ip: IpAddr = parts[7].parse().ok()?;
        let port: u16 = parts[8].parse().ok()?;
        if port > 0 {
            return Some((ip.to_string(), port));
        }
    }
    None
}

pub struct RouterEvents {
    neighbor_health: Mutex<&'static str>,
    bonjour_health: Mutex<&'static str>,
    received: AtomicU64,
    recent: Mutex<HashMap<(String, &'static str, bool), Instant>>,
    stopping: AtomicBool,
}

impl RouterEvents {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            neighbor_health: Mutex::new("starting"),
            bonjour_health: Mutex::new("starting"),
            received: AtomicU64::new(0),
            recent: Mutex::new(HashMap::new()),
            stopping: AtomicBool::new(false),
        })
    }

    pub fn public(&self) -> Value {
        let n = *self.neighbor_health.lock().unwrap_or_else(|e| e.into_inner());
        let b = *self.bonjour_health.lock().unwrap_or_else(|e| e.into_inner());
        json!({
            "sources": {"neighbor": n, "bonjour": b},
            "received": self.received.load(Ordering::Relaxed),
        })
    }

    pub fn stop(&self) {
        self.stopping.store(true, Ordering::SeqCst);
    }

    fn emit<F>(&self, ev: DeviceEvent, cb: &F)
    where
        F: Fn(DeviceEvent),
    {
        let key = (ev.ip.clone(), ev.source, ev.available);
        let now = Instant::now();
        {
            let mut recent = self.recent.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(prev) = recent.get(&key) {
                if now.duration_since(*prev) < Duration::from_secs(15) {
                    return;
                }
            }
            recent.insert(key, now);
            if recent.len() > 256 {
                recent.retain(|_, t| now.duration_since(*t) < Duration::from_secs(120));
            }
        }
        self.received.fetch_add(1, Ordering::Relaxed);
        cb(ev);
    }

    pub fn start<F>(self: &Arc<Self>, callback: F)
    where
        F: Fn(DeviceEvent) + Send + Sync + 'static,
    {
        let cb = Arc::new(callback);
        let me_n = self.clone();
        let cb_n = cb.clone();
        let _ = std::thread::Builder::new()
            .name("airdock-netlink".into())
            .spawn(move || me_n.neighbor_loop(&*cb_n));

        let me_b = self.clone();
        let cb_b = cb;
        let _ = std::thread::Builder::new()
            .name("airdock-bonjour".into())
            .spawn(move || me_b.bonjour_loop(&*cb_b));
    }

    fn neighbor_loop<F: Fn(DeviceEvent)>(&self, cb: &F) {
        while !self.stopping.load(Ordering::SeqCst) {
            let fd = unsafe {
                libc::socket(
                    libc::AF_NETLINK,
                    libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                    libc::NETLINK_ROUTE,
                )
            };
            if fd < 0 {
                *self.neighbor_health.lock().unwrap() = "unavailable";
                std::thread::sleep(Duration::from_secs(30));
                continue;
            }
            let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
            addr.nl_family = libc::AF_NETLINK as u16;
            addr.nl_groups = 4; // RTNLGRP_NEIGH (1 << (3 - 1))
            let bind_rc = unsafe {
                libc::bind(
                    fd,
                    &addr as *const libc::sockaddr_nl as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
                )
            };
            if bind_rc != 0 {
                unsafe { libc::close(fd) };
                *self.neighbor_health.lock().unwrap() = "unavailable";
                std::thread::sleep(Duration::from_secs(30));
                continue;
            }
            // 设置 2 秒读超时，便于响应优雅退出
            let tv = libc::timeval {
                tv_sec: 2,
                tv_usec: 0,
            };
            unsafe {
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_RCVTIMEO,
                    &tv as *const libc::timeval as *const libc::c_void,
                    std::mem::size_of::<libc::timeval>() as libc::socklen_t,
                );
            }
            *self.neighbor_health.lock().unwrap() = "listening";
            let mut buf = vec![0u8; 65536];
            while !self.stopping.load(Ordering::SeqCst) {
                let n = unsafe { libc::recv(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
                if n > 0 {
                    for (ip, reachable, state) in parse_neighbor_events(&buf[..n as usize]) {
                        if reachable {
                            self.emit(
                                DeviceEvent {
                                    ip,
                                    source: "neighbor",
                                    available: true,
                                    port: None,
                                },
                                cb,
                            );
                        } else if state == 32 {
                            self.emit(
                                DeviceEvent {
                                    ip,
                                    source: "neighbor",
                                    available: false,
                                    port: None,
                                },
                                cb,
                            );
                        }
                    }
                } else if n < 0 {
                    let err = std::io::Error::last_os_error();
                    if matches!(
                        err.kind(),
                        std::io::ErrorKind::WouldBlock
                            | std::io::ErrorKind::TimedOut
                            | std::io::ErrorKind::Interrupted
                    ) {
                        continue;
                    }
                    break;
                }
            }
            unsafe { libc::close(fd) };
            *self.neighbor_health.lock().unwrap() = "unavailable";
            if !self.stopping.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_secs(30));
            }
        }
    }

    fn bonjour_loop<F: Fn(DeviceEvent)>(&self, cb: &F) {
        while !self.stopping.load(Ordering::SeqCst) {
            let spawn = Command::new("avahi-browse")
                .args(["-p", "-r", "_remotepairing._tcp"])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn();
            if let Ok(mut child) = spawn {
                *self.bonjour_health.lock().unwrap() = "listening";
                if let Some(stdout) = child.stdout.take() {
                    let reader = BufReader::new(stdout);
                    for line in reader.lines() {
                        if self.stopping.load(Ordering::SeqCst) {
                            break;
                        }
                        if let Ok(text) = line {
                            if let Some((ip, port)) = parse_bonjour_line(&text) {
                                self.emit(
                                    DeviceEvent {
                                        ip,
                                        source: "bonjour",
                                        available: true,
                                        port: Some(port),
                                    },
                                    cb,
                                );
                            }
                        } else {
                            break;
                        }
                    }
                }
                let _ = child.kill();
                let _ = child.wait();
            }
            *self.bonjour_health.lock().unwrap() = "unavailable";
            if !self.stopping.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_secs(30));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_bonjour_ipv4_resolved_line() {
        let line = "=;br-lan;IPv4;iPad;_remotepairing._tcp;local;iPad.local;192.168.31.191;49152;";
        assert_eq!(
            parse_bonjour_line(line),
            Some(("192.168.31.191".into(), 49152))
        );
        assert_eq!(parse_bonjour_line("+;br-lan;IPv4;iPad;_remotepairing._tcp;local"), None);
    }

    #[test]
    fn parse_netlink_neighbor_ipv4_reachable() {
        // 16B nlmsghdr + 12B ndmsg + 8B RTA (len=8, kind=1, ip=192.168.31.191)
        let mut msg = Vec::new();
        msg.extend_from_slice(&36u32.to_ne_bytes()); // len
        msg.extend_from_slice(&28u16.to_ne_bytes()); // RTM_NEWNEIGH
        msg.extend_from_slice(&[0u8; 10]); // flags/seq/pid
        msg.push(libc::AF_INET as u8);
        msg.extend_from_slice(&[0u8; 3]);
        msg.extend_from_slice(&2i32.to_ne_bytes()); // ifindex
        msg.extend_from_slice(&2u16.to_ne_bytes()); // NUD_REACHABLE
        msg.extend_from_slice(&[0u8; 2]); // flags/type
        msg.extend_from_slice(&8u16.to_ne_bytes()); // rta_len
        msg.extend_from_slice(&1u16.to_ne_bytes()); // NDA_DST
        msg.extend_from_slice(&[192, 168, 31, 191]);
        let evs = parse_neighbor_events(&msg);
        assert_eq!(evs, vec![("192.168.31.191".into(), true, 2)]);
    }
}
