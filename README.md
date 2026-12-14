# AirDock

[简体中文](README.md) | [English](README.en.md)

AirDock 是一个跑在 OpenWrt / iStoreOS 软路由上的轻量工具，用来给 iPhone 和 iPad 无线安装 IPA、在 7 天到期前自动续签，以及远程给模拟器或需要 JIT 的应用开启 JIT。

平时不必让电脑开机。配对设备通过家中 Wi-Fi 或 WireGuard 可达时，路由器会按应用检查签名期限。安装和续签需要可用的 Apple 账户、网络及设备连接。

## 0.4.5 智能 JIT

在「应用与自动续签 → 智能 JIT」里按应用选择模式。**默认全部关闭**，开启后可以从原应用图标进入。

- 选「路由器监测」并保存，路由器会定期检查指定应用是否出现了新进程，无需配置快捷指令。可能增加设备耗电。
- 选「iPad 触发」并保存，用页面生成的参数配置一次「打开 App 时」自动化。仅在收到触发后检查，不后台轮询 JIT。

自动模式不会重新启动应用，同一进程不会反复激活。若应用需要启动前完成激活，保留原一键启动方式。详见[智能 JIT 设置与兼容性说明](docs/DEPLOYMENT.md#smart-jit)。

## 0.4.4 升级提示

- **先检查应用清单。** 打开「服务 → AirDock → 应用与自动续签」，确认每款应用的到期时间。主程序有扩展时，页面显示最早到期的时间。
- **已安装但缺少描述文件时**，选择对应应用旁的「补签此应用」。程序会验证安装身份、版本、已有证书和权限，只写入缺失的描述文件，再从设备回读。常规续签会跳过缺档项，并明确提示仍需处理的应用。
- **从 AltKeeper 升级时保留原数据目录。** 升级前备份配置、配对和签名资料，等待正在执行的任务完成。已存档的安装记录可用于首次迁移，请先完成迁移并核对清单，再清理历史记录。

详见[升级、补签与恢复说明](docs/DEPLOYMENT.md#upgrade-044)。

## 它解决什么问题

- **自动续签，不用插线也不用开电脑**：免费 Apple ID 侧载的应用每 7 天会过期。AirDock 监听设备上线并在到期前自动重新签发描述文件，同时安全清理设备上堆积的旧描述文件。
- 单个静态 Linux 程序即可运行，路由器无需安装 Python 或额外的动态库。实际内存占用随设备数量和任务变化。
- **能稳定装 1–2 GB 的大包**：通过软路由 `uhttpd` 同源流式直传（4 MB 分片），不用把大文件塞进内存，也不会触发浏览器的跨域拦截。安装时会自动检测应用是否需要大内存权限（`com.apple.developer.kernel.increased-memory-limit`），免费账号也能自动补开。
- **远程开 JIT，省下一个免费槽位**：支持 iOS / iPadOS 17 到 27（含 iOS 26.4+ / 27 的 Cryptex 开发者镜像与 TXM `brk #0xf00d` 断点握手）。开完即自动断开调试器，iPad 上不用常驻回环 VPN，也不用额外装调试 App 去占免费账号仅有的 3 个应用名额。
- **签发方式可选，不强绑第三方服务器**：默认可以直接用公共 Anisette 服务；如果你不想受公共服务限流影响，可以接家里 Docker 自建的 `anisette-v3-server`，也可以按文档自己配软路由本地的小虚拟机底座（`/opt/akadi-vm`）。

## 仓输入法键盘与 App ID 余量

从 0.4.3 起，AirDock 支持为适配版 Hamster 的主应用和键盘关联同一个 App Group。安装前会核对两个签名，续签时会核对两份描述文件。适配版需要在两个目标的 Info.plist 中声明相同的 `HamsterAppGroupIdentifier`。

在保存 AirDock 账户的工作目录运行 `airdock app-id-quota`，可用现有登录会话查询 Apple 返回的 App ID 注册余量。会话失效或 Apple 未返回余量时，命令会提示无法查询。

## 硬件与系统要求

- 一台 x86_64 架构的 OpenWrt / iStoreOS 软路由（如果准备装 1–2 GB 的大 IPA，建议剩余磁盘空间在 4 GB 以上）。
- 一台 iPhone 或 iPad（iOS / iPadOS 17 及以上，开启了“开发者模式”，首次需要用数据线配对一次）。

## 4 步开始使用

详细的图文步骤、常见问题以及本地签发底座的从零搭建教程，请直接看 **[新手部署与本地配置指南（docs/DEPLOYMENT.md）](docs/DEPLOYMENT.md)**。

### 1. 安装 IPK

到 [Releases](https://github.com/pixelbrook-lab/AirDock/releases) 下载 `luci-app-airdock_<版本>_x86_64.ipk`，传到软路由后安装：

```sh
opkg install ./luci-app-airdock_0.4.5-1_x86_64.ipk
```

装完后，安装脚本会自动生成一个随机管理密码（存放在 `/etc/airdock/credentials.json`，仅限本机 LuCI 代理访问），并自动配好 `uhttpd` 的大文件上传路径。

### 2. 用自己电脑插一次线完成配对（不用插软路由）

苹果规定无线连接前必须插线信任一次，但**不需要把手机拿到软路由旁边**。直接把 iPhone / iPad 插在你平时用的电脑上（Windows 装好 iTunes 或 Apple Devices，macOS 自带），先在手机上点“信任此电脑”，然后在电脑终端通过 SSH 把本机 USB 服务临时借给软路由 10 秒：

```sh
# Windows 电脑（Apple 服务默认监听本机 27015 端口）：
ssh -R 27015:127.0.0.1:27015 root@<软路由IP>

# macOS 电脑（转发系统的 usbmuxd 套接字）：
ssh -R 27015:/var/run/usbmuxd root@<软路由IP>
```

连进软路由后，执行配对命令：

```sh
mkdir -p /opt/airdock/data && chmod 700 /opt/airdock/data
cd /opt/airdock/data
USBMUXD_SOCKET_ADDRESS=127.0.0.1:27015 airdock pair-usb
```

看到生成 `rp-pairing.plist` 就可以拔掉数据线、退出 SSH 了，以后全程无线连接。

### 3. 打开网页登录 Apple ID

进入软路由后台 **服务 → AirDock**，登录你的 Apple ID（勾选保存密码才能在后台自动续签）。连上设备后，页面会显示当前已侧载的应用和剩余天数；把 `.ipa` 拖进右侧就能无线签名并安装。

### 4. 按需开启远程 JIT

在页面里展开 **远程 JIT 与 iPad 快捷指令**：
1. 先点一次 **拉取开发者镜像（约 17 MB）**（命令行也可以跑 `airdock ddi-fetch --ddi-dir /opt/airdock/data/ddi`）。
2. 在应用列表里点 **启动 JIT** 即可远程打开并完成握手。
3. 想在 iPad 桌面上一点图标就自动开 JIT，点 **生成 / 重置快捷指令令牌**，按页面显示的 3 行参数填进 iPad 的“快捷指令”即可（令牌只放行局域网和 WireGuard 内网请求）。

## 仓库里不包含什么

- 本仓库全部代码以 **MIT** 协议开源，只包含 AirDock 自身源码与打包脚本。
- 仓库和发行包里**不包含**任何第三方专有文件（例如 Apple DLL、Windows 组件、Linux 内核或预打包的 `/opt/akadi-vm` 虚拟机镜像）。如果你打算用纯本地 KVM 方案，仓库在 [tools/adi-vm-builder/](tools/adi-vm-builder/) 提供了开源构建脚本，跟着 [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) 里的 SSH 命令复制粘贴就能自己生成。

## 致谢

- 早期续签思路与基础结构参考了 [BartolomeoRusso9/AltKeeper](https://github.com/BartolomeoRusso9/AltKeeper)（MIT）。
- 签名与开发者接口调用基于 [nab138/isideload](https://github.com/nab138/isideload)（MIT）与 [isideload-apple-codesign](https://crates.io/crates/isideload-apple-codesign)（MPL-2.0）。
- iOS 无线隧道、安装、描述文件、DVT、Cryptex DDI 与调试代理通信基于 [jkcoxson/idevice](https://github.com/jkcoxson/idevice)（MIT）。
- iOS 26 / 27 的 `brk #0xf00d` 断点握手参照社区公开的通用协议自行实现，未复制任何 AGPL 代码。

第三方依赖许可清单见 [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md)。
