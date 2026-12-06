# AirDock 全新软路由部署与本地 Anisette / ADI 配置指南

本指南说明如何在**一台全新的 x86_64 OpenWrt / iStoreOS 软路由**上从零安装 AirDock，并按需选择三种 Anisette 认证后端（公共默认 / 局域网自建 Docker `anisette-v3-server` / 进阶纯本地 KVM ADI 底座）。

---

## 一、全新软路由零基础部署（5 分钟开箱即用）

### 1. 安装 IPK

从 [Releases](https://github.com/pixelbrook-lab/AirDock/releases) 下载 `luci-app-airdock_<version>_x86_64.ipk`，上传至软路由执行：

```sh
opkg install ./luci-app-airdock_0.4.0-1_x86_64.ipk
```

安装脚本会自动完成：
- 在 `/etc/airdock/credentials.json`（`0600` 权限）自动生成随机 `web_pin`（默认监听 `127.0.0.1:8787`，仅允许已登录 LuCI 的管理员通过代理访问）；
- 幂等向 `/etc/config/uhttpd` 追加同源流式上传前缀 `/airdock-stream=http://<bind>:<port>`（不破坏已有 `proxy_prefix`）；
- 启用单实例 `procd` 服务并刷新 LuCI 菜单缓存。

### 2. 首次 USB 远程配对（仅需一次）

用数据线将 iPhone / iPad 连接到软路由（或任何已装 `usbmuxd` 的 Linux 主机），解锁设备并点「信任此电脑」，执行：

```sh
mkdir -p /opt/airdock/data && chmod 700 /opt/airdock/data
cd /opt/airdock/data
airdock pair-usb
```

配对完成后生成 `/opt/airdock/data/rp-pairing.plist`，此后即可拔掉数据线，全程经 Wi-Fi 或 WireGuard 无线工作。

### 3. 登录 Apple ID 与启用远程 JIT

1. 打开路由器 LuCI 后台：**服务 → AirDock**；
2. 登录 Apple ID 并勾选保存密码（用于无人值守自动续签）；
3. 若需无线安装 1–2 GB 大 IPA（如自带大资源包的游戏/模拟器），单文件上限默认已设为 `2048 MB`，可直接拖入页面经同源 4 MiB 流式通道直传，并自动检测开启 `INCREASED_MEMORY_LIMIT`；
4. 若需在 iOS / iPadOS 26.4+ / 27 上开启远程 TXM JIT：
   - 展开页面中的 **远程 JIT 与 iPad 快捷指令**，点击 **拉取开发者镜像（约 17 MB）**（或 SSH 执行 `airdock ddi-fetch --ddi-dir /opt/airdock/data/ddi`）；
   - 点击应用旁的 **启动 JIT**，或生成独立 `X-Jit-Token` 配入 iPad 快捷指令一键无感拉起（若希望 iPad 快捷指令直连 `8787` 端口，见下文 UCI `bind` 配置）。

---

## 二、Anisette 认证后端的三种配置路径

Apple 开发者接口在登录、签发证书与下载描述文件时需要 Anisette 设备认证头（`X-Apple-I-MD` / `X-Apple-I-MD-M` / `X-Apple-I-MD-RINFO`）。AirDock 支持以下三种路径，任选其一即可：

| 方案 | 是否依赖第三方公网 | 硬件要求 | 推荐场景 |
|---|---|---|---|
| **方案 1：默认公共 Anisette v3** | 是 | 无 | 快速尝鲜、免额外部署 |
| **方案 2：自建 `anisette-v3-server`（推荐）** | **否** | 局域网 NAS / 软路由 Docker | **绝大多数用户首选**，稳定、易部署、零 KVM 门槛 |
| **方案 3：本地按需 KVM ADI（`/opt/akadi-vm`）** | **否** | x86_64 且启用 `/dev/kvm` | 纯软路由离线闭环，空闲 30 秒自动关闭虚拟机 |

### 方案 1：默认公共 Anisette v3（零配置）

装完 IPK 后不配置额外项即默认启用，由 `isideload` 自动连接公共 Anisette v3 服务。

### 方案 2：局域网自建 `anisette-v3-server`（推荐）

在局域网 NAS 或软路由 Docker 上运行官方开源镜像 `dadoum/anisette-v3-server`：

```sh
docker run -d --name anisette-v3 --restart unless-stopped \
  -p 127.0.0.1:6969:6969 \
  -v /opt/anisette-v3:/home/Alcoholic/.config/anisette-v3 \
  dadoum/anisette-v3-server
```

然后在软路由配置 AirDock 指向该地址（在 `/etc/init.d/airdock` 的 `procd_append_param env` 添加，或在命令行指定环境变量）：

```sh
AIRDOCK_ANISETTE_URL=http://<你的内网IP>:6969
```

> 若部署在同台软路由的 Docker 上，直接填 `http://127.0.0.1:6969` 即可，不暴露公网、不依赖第三方，也不需要 `/dev/kvm`。

### 方案 3：进阶纯本地按需 KVM ADI 底座（`/opt/akadi-vm`）

当检测到 `${adi_runtime}/runtime-manifest.json`（默认 `/opt/akadi-vm/runtime-manifest.json`）且宿主机存在 `/dev/kvm` 时，AirDock 会在进程内自动托管 `127.0.0.1:8791` 本地回环认证接口（详见源码 [src/adi_local.rs](../src/adi_local.rs)）：
- 仅在真正需要登录/续签/签发时按需启动单核 256 MiB **无网卡** KVM 虚拟机；
- 空闲 30 秒自动发送 `Q\n` 关闭虚拟机，平时常驻内存仅 ~12 MiB；
- Guest 完全隔离网络且不接触 Apple 密码，所有与 `gsa.apple.com` 的 HTTPS 请求均由宿主机 AirDock 校验 `apple-root.cer` 完成。

#### 3.1 只读底座与个人数据完全隔离（新软路由可给任意 Apple ID 使用）

- **`/opt/akadi-vm/`（只读通用底座）**：仅含内核、initramfs、只读基础镜像与便携 QEMU，**不含任何个人账号、密码或机码**；
- **`<data_dir>/native-adi/`（单机私有数据）**：首次在新软路由启动时，AirDock 发现该目录无 `identity.json` 与 `machine.qcow2`，会通过 `/dev/urandom` **自动随机生成全新独立的 16 字节 `identifier` 与 32 字节 `token`**，并基于只读底座通过 `qemu-img create -b` 创建全新差分盘 `machine.qcow2`。不同软路由与不同 Apple ID 之间完全独立，互不串号。

> 警告：迁移底座到新软路由时，**仅复制或安装 `/opt/akadi-vm/`**，严禁将旧机器的 `/opt/airdock/data/`（或 `/opt/altkeeper/data/`）和 `/etc/airdock/credentials.json` 复制给他人。

#### 3.2 `/opt/akadi-vm/` 目录契约（自制或复用运行时必须满足）

```text
/opt/akadi-vm/
├── runtime-manifest.json          # {"golden_filename": "base-<sha256>.qcow2", "golden_sha256": "<64-hex>"}
├── vmlinuz                        # 支持 virtio-blk / virtio-console 的 x86_64 内核
├── initramfs                      # 启动后挂载差分盘并经 /dev/virtio-ports/org.altkeeper.adi 提供行协议
├── base-<sha256>.qcow2            # 只读基础磁盘镜像（含 Wine 及用户自行合法获取的运行时文件）
├── apple-root.cer                 # Apple Root CA 证书（DER 或 PEM）
└── qemu/
    └── usr/
        ├── bin/
        │   ├── qemu-system-x86_64
        │   └── qemu-img
        └── lib/                   # 便携 QEMU 依赖库（由 AirDock 自动注入 LD_LIBRARY_PATH）
```

> 出于 MIT 开源合规边界，本仓库不分发 Apple 专有 DLL、Linux 内核或 QEMU 二进制，用户需自行构建或使用已有的合规本地底座放入 `/opt/akadi-vm/`（或通过 UCI `option adi_runtime` 指向自定义路径）。

#### 3.3 宿主机 ↔ Guest `virtio-serial` 文本行协议（端口名：`org.altkeeper.adi`）

AirDock 启动无网卡 QEMU 后通过 `stdin/stdout` 绑定 `-device virtserialport,chardev=adi,name=org.altkeeper.adi`，按换行分隔通信：

| 方向 | 命令 / 响应 | 说明 |
|---|---|---|
| Guest → Host | `READY` | Guest 启动就绪，可接收指令（超时 150 秒） |
| Host → Guest | `O` | 请求生成当前 OTP；Guest 返回 `O <mid_b64> <otp_b64>`（未注册时为空字段，宿主自动触发 `S`/`E` 注册流程） |
| Host → Guest | `S <spim_b64>` | 开始机器注册（Provisioning Start）；Guest 返回 `S 0 <cpim_b64>` |
| Host → Guest | `E <ptm_b64> <tk_b64>` | 结束机器注册并落盘差分盘；Guest 返回 `E 0` |
| Host → Guest | `R <sim_b64>` | 重同步（Resync）；Guest 返回 `R 0 <md_m_b64> <srm_b64>` |
| Host → Guest | `Q` | 宿主机空闲 30 秒或退出时发送，通知 Guest 同步磁盘并安全关机 |

#### 3.4 新软路由启用本地底座步骤

1. 将你准备好的只读 `/opt/akadi-vm/` 目录放入新软路由（或安装自己离线打包的私有底座包），确保 `/dev/kvm` 可用；
2. 安装公开主包 `opkg install ./luci-app-airdock_0.4.0-1_x86_64.ipk` 并重启服务 `/etc/init.d/airdock restart`；
3. 验证本地回环端口就绪：

```sh
wget -qO- http://127.0.0.1:8791/health
# 预期输出：{"provider":"local-windows-adi","ready":true}
```

---

## 三、常用 UCI 与环境变量配置

配置文件位于 `/etc/config/airdock`：

```text
config main 'main'
	option enabled '1'
	option bind '127.0.0.1'       # 仅本机供 LuCI 代理；若需 iPad 快捷指令直连 8787 端口，改为软路由 LAN IP（如 192.168.31.1）
	option port '8787'
	option phone ''               # 可选，留空则自动探测 LAN 与 WireGuard 设备
	option data_dir '/opt/airdock/data'
	option adi_runtime '/opt/akadi-vm'
```

修改 `bind` 或 `port` 后，若使用 LuCI 同源流式上传，请同步更新 `uhttpd.main.proxy_prefix` 并重启服务：

```sh
uci set airdock.main.bind='192.168.31.1'
uci commit airdock
/etc/init.d/airdock restart
```

常用环境变量（均支持 `AIRDOCK_*` 前缀）：
- `AIRDOCK_ANISETTE_URL`：自定义远程或局域网 `anisette-v3-server` 地址；
- `AIRDOCK_ANISETTE_MODE`：`local` / `remote`（存在 `/opt/akadi-vm/runtime-manifest.json` 时默认 `local`）；
- `AIRDOCK_DDI_DIR`：自定义开发者镜像缓存目录（默认 `<data_dir>/ddi`）；
- `AIRDOCK_DDI_BASE_URL`：自定义 Cryptex DDI 拉取镜像源 URL（默认使用 `doronz88/DeveloperDiskImage`）。
