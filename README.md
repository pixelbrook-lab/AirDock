# AirDock

轻量级、纯 Rust 静态单二进制的 OpenWrt / iStoreOS 软路由 iOS 侧载与开发者中枢：支持无线本地签发（含 1–2 GB 大体积 IPA 与免费账号大内存权限）、无人值守自动续签、旧描述文件安全清理与回滚，以及面向 iOS 17–27（含 TXM）的远程无线 JIT 激活。

## 核心设计目标

- **极致轻量单二进制**：编译为 `x86_64-unknown-linux-musl` 静态可执行文件，无 glibc `.so` 包装、无 `mdns-sd` 内存泄漏、常驻低内存。
- **零侵入本地运行**：复用局域网与 WireGuard 隧道直连 iOS Remote Pairing（RSD），无需在 iOS 设备上长期开启回环 VPN 或额外安装调试 App 占槽位。
- **全链路大 IPA 签发**：流式二进制分片上传、NVMe 分阶段解压校验、无进展心跳超时与 `INCREASED_MEMORY_LIMIT` 自动启用。
- **原生远程 TXM JIT**：基于 `idevice` 实现 iOS 26.4+ / 27 Cryptex DDI 按需挂载与纯 Rust `brk #0xf00d` 断点握手，握手完成即 `detach`。

## 演进路线

- **阶段 0**：独立建仓、合并实机修复（App ID 缺失自动重注册 / 证书按公钥指纹匹配）、彻底移除 `mdns-sd` 与 `--altserver`。
- **阶段 1**：将调度、设备发现、Web UI 与本地 ADI 代理收编为单一静态 musl 二进制 + 极简 LuCI 壳。
- **阶段 2**：打通 `uhttpd` 同源流式上传、1–2 GB 大 IPA 全链路与 `INCREASED_MEMORY_LIMIT` 自动开启。
- **阶段 3**：集成 Cryptex / Personalized DDI 挂载与纯 Rust TXM `brk #0xf00d` 远程 JIT 引擎。

## 快速使用（OpenWrt / iStoreOS x86_64）

完整全新软路由部署步骤与三种 Anisette 认证后端（默认公共 / 自建 Docker `anisette-v3-server` / 进阶本地 KVM ADI `/opt/akadi-vm` 协议与目录契约）请查看 **[部署与本地 ADI 配置指南（docs/DEPLOYMENT.md）](docs/DEPLOYMENT.md)**。

```sh
# 1. 安装独立单二进制 IPK（零 Python 依赖，零 glibc .so，全新软路由自动初始化 0600 凭据与 uhttpd 同源流式反代）
opkg install ./luci-app-airdock_0.4.0-1_x86_64.ipk

# 2. 首次 USB 无线配对（仅需一次）
mkdir -p /opt/airdock/data && cd /opt/airdock/data && airdock pair-usb

# 3. 拉取 iOS 26.4+ / 27 Cryptex 开发者镜像（约 17.2 MiB，也可在 Web 界面一键拉取）
airdock ddi-fetch --ddi-dir /opt/airdock/data/ddi

# 4. 命令行直接触发远程 TXM JIT（或通过 Web / iPad 快捷指令 POST /api/jit/launch）
airdock jit-launch <bundle-id>
```

### iPad 快捷指令一键无感开 JIT

1. 在 AirDock 页面展开 **远程 JIT 与 iPad 快捷指令**，点击 **生成 / 重置快捷指令令牌**；
2. 在 iPad **快捷指令** 中新建指令并添加 **获取 URL 内容**：
   - URL：`http://<软路由IP>:8787/api/jit/launch`
   - 方法：`POST`
   - 请求头：`X-Jit-Token: <你的令牌>`、`Content-Type: application/json`
   - 请求体（JSON）：`{"bundle_id": "<应用 Bundle ID>"}`
3. 添加到 iPad 主屏幕即可点击图标直接唤醒应用并完成远程 TXM JIT 握手与分离（仅允许家中局域网或 WireGuard 来源 IP）。

## 合规与发行边界

- 本仓库源码采用 **MIT** 许可证公开发布。
- 任何涉及第三方专有组件或独立虚拟机运行时（例如用户自行在本机部署的本地 ADI 运行时镜像）均**不包含**在本仓库或公开发行包中，仅保留接口与文档说明。

## 致谢（Acknowledgements）

- 早期核心架构与续签思路参考了 [BartolomeoRusso9/AltKeeper](https://github.com/BartolomeoRusso9/AltKeeper)（MIT）。
- iOS 侧载与签名流程基于 [nab138/isideload](https://github.com/nab138/isideload)（MIT）与 [isideload-apple-codesign](https://crates.io/crates/isideload-apple-codesign)（MPL-2.0）。
- iOS 无线配对、RSD 隧道、AFC、Misagent、DVT、Cryptex DDI 与 DebugProxy 通信基于 [jkcoxson/idevice](https://github.com/jkcoxson/idevice)（MIT）。
- iOS 26 / 27 TXM `brk #0xf00d` 通用断点握手协议参考社区公开规范（含 StikJIT / Kernarium 公开接口文档）；本仓库独立实现，未复用任何 AGPL 代码。

完整第三方许可证声明见 [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md)。
