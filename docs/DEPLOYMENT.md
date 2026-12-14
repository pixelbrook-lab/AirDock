# AirDock 新手部署与本地签发配置指南

[简体中文](DEPLOYMENT.md) | [English](DEPLOYMENT.en.md)

这份文档写给刚接触软路由侧载的新手。只要跟着顺序做，在一台全新的 x86_64 OpenWrt / iStoreOS 软路由上也能从零把 AirDock 跑起来，并且看懂几种签发验证方案该怎么选、怎么自己搭。

<a id="smart-jit"></a>

## 0.4.5 智能 JIT

升级后所有应用默认关闭。打开「服务 → AirDock → 应用与自动续签 → 智能 JIT」，为选定设备上的单款应用选择模式并保存。不会更改原有的一键启动指令，也不会自动启动或强制重启应用。

### 使用原应用图标

**路由器监测**适合不想配置 iPad 快捷指令的情况。保存后直接从原图标打开应用。等待应用启动时约每 12 秒检查一次，发现已处理的进程后约每 20 秒复查，离线时逐步延长间隔。仅查询已经选定、验证通过的应用标识。启用监测可能增加 iPad 耗电，若应用需要在启动前开启 JIT，请改用原来的一键启动方式。

**iPad 触发**适合减少后台查询。一次配置后，打开或切换回应用会发送请求。

1. 选择「iPad 触发」并保存，点「生成自动化参数」。准备一个仅在可信内网或 WireGuard 可达的路由器地址。只监听回环地址时可改用路由器监测。
2. 在 iPad 上进入「快捷指令 → 自动化 → 新建个人自动化 → App」，只选择对应的一个 App。勾选「已打开」和「立即运行」。系统版本不同，选项名称可能略有差异。
3. 添加「获取 URL 内容」，填入页面生成的 URL，方法选 POST。请求头为 `X-AirDock-Auto-Token`，值使用该应用刚刚生成的专用令牌。请求体选 JSON，添加文本字段 `bundle_id`，完整复制页面给出的值。首次访问时可能需要允许本地网络权限。
4. 不要再添加「打开 App」动作，也不要在这个自动化里使用 `/api/jit/launch`。该旧接口保留手动启动语义，可能会重启已有进程。
5. 打开原应用，稍后在 AirDock 查看结果。路由器监测模式也可配合这条自动化。切回同一个已处理的进程不会重复激活。关闭某项会撤销该项的专用令牌，重新启用后需更新这条快捷指令。

### 连接和结果

- 开发者模式、设备配对、有效的可调试签名和对应开发者镜像仍是前提。仅对当前签名团队、指定设备和应用身份验证通过的进程执行。不会凭名称猜测进程。
- 专用回调为 `POST /api/jit/auto`。令牌只绑定一个设备和应用，不能管理设置或调用启动接口。令牌只显示一次，路由器配置仅保存它的摘要。请勿公开参数，也不要将服务暴露到公网。
- HTTP 202 仅表示请求已受理或合并。同一次触发最多保留 75 秒。连接失败、应用还没完成启动等情况最多重试 3 次。设备被安装或续签占用时先等待。请求没有送达路由器时，需在网络恢复后重新打开应用，或同时开启监测。
- 页面区分已确认的 JIT 握手、普通附加与分离、等待连接以及未确认结果。普通附加与分离、未确认结果都不能证明应用内部已经使用 JIT。遇到无法确认的握手时，不反复附加同一进程。应用若只在启动早期接受激活，仍应使用旧的一键启动指令。
- 新安装 IPA 时可勾选「安装成功后开启路由器 JIT 监测」。只有安装和版本核对完成后才登记此应用。没有勾选时不会为新应用添加规则。配置位于实际数据目录的 `manager/auto-jit.json`。备份请妥善保管。

<a id="upgrade-044"></a>

## 已有安装升级到 0.4.4

1. 等安装和续签任务完成，保留旧 IPK。备份 UCI、账户、配对文件、签名密钥和实际数据目录。使用本地 ADI 时也要保留原基础磁盘和差分磁盘的路径。不要把备份上传到公开仓库。
2. 下载 x86_64 IPK 和同一版本的 SHA256SUMS，核对文件摘要后用下文命令原位升级。升级会短暂重启服务。已有配置出现同名的 `-opkg` 新模板时，请先比较差异，保留现有设备配置。
3. 用 `airdock version` 核对版本，在 LuCI 查看应用清单。保留已迁移的 `/opt/altkeeper/data`。受管应用台账位于实际数据目录的 `manager/managed-apps.json`，清空已结束任务不会删除它。首次迁移依靠成功安装记录和设备上可核验的现有签名，无法凭空还原已删除的历史或从未验证的应用。
4. 设备仍安装应用但缺少档案时，选对应的「补签此应用」。此操作会联系 Apple，可能需要按原标识重新注册 App ID。程序不自动撤销或新建签名证书，不卸载应用。身份、版本、授权或证书不符时会停止。无法验证的扩展可能需要原签名包。操作完成后核对有效期，关闭并重新打开应用检查原数据。

### 如何判断续签是否完成

- 「只续期 3 天内到期的应用」按 72 小时判断，「立即续期全部可签应用」会处理所有可核验目标。一个应用与它的扩展按同一组核验。缺档项需要单独处理。
- 自动续签使用每款应用和扩展的实际时间。账户和设备冷却期间不提前请求 Apple。探测失败时根据最近的有效期，在约 2 小时、30 分钟或 10 分钟后重查。正常情况下仍由设备事件和到期时间唤醒。
- 「最近检查记录」显示最近 30 条，按设备最多保存 14 天、336 条，相同状态会合并。超过 5 分钟没有新核验的连接状态会提示待确认。
- 传输失败时会重试分片。临时断网请保留当前页面，最后一次写入后 10 分钟内可点「继续上传」。关闭页面或重启服务后需重新上传。
- 需要回退时先停用自动任务，使用保存的旧包和对应版本的私有备份。优先保留最新配对和签名资料，避免将已过期的旧档案写回设备。

---

## 一、在新软路由上从零安装（5 分钟跑通）

### 第 1 步：装上主程序

去仓库的 [Releases](https://github.com/pixelbrook-lab/AirDock/releases) 下载 `luci-app-airdock_<版本>_x86_64.ipk`，传到软路由的 `/tmp` 目录，SSH 登录后执行：

```sh
opkg install /tmp/luci-app-airdock_0.4.5-1_x86_64.ipk
```

安装脚本会自动帮你做好三件事：
1. 在 `/etc/airdock/credentials.json` 里随机生成一个管理密码（默认只监听软路由本机 `127.0.0.1:8787`，只能通过已登录的 LuCI 后台访问，不会裸露在局域网里）。
2. 自动在 `/etc/config/uhttpd` 里加上一条大文件上传通道（`/airdock-stream`），不影响你路由器原有的其他页面。
3. 启动 `airdock` 服务并刷新 LuCI 菜单。

### 第 2 步：用你平时的电脑配对一次 iPhone / iPad（不用插软路由）

苹果系统有一个安全限制：**无线连接设备之前，必须插线信任一次**。

但**不需要把 iPhone / iPad 拿到弱电箱去插软路由的 USB 口**（绝大多数软路由本身也没装 `usbmuxd`）。直接插在你平时用的电脑上，通过 SSH 把电脑的 USB 连接临时借给软路由用几秒就行：

1. 把 iPhone / iPad 插到你的电脑上，解锁并点“信任此电脑”（Windows 电脑需已安装 iTunes 或微软商店的 Apple Devices；macOS 直接可用）。
2. 在你的电脑终端里输入下面对应系统的命令，连上软路由并做临时端口转发：

```sh
# Windows 电脑（Apple Mobile Device Service 默认监听本机 27015 端口）：
ssh -R 27015:127.0.0.1:27015 root@<软路由IP>

# macOS 电脑（转发自带的 usbmuxd）：
ssh -R 27015:/var/run/usbmuxd root@<软路由IP>

# Linux 电脑（需已运行 usbmuxd）：
ssh -R 27015:/var/run/usbmuxd root@<软路由IP>
```

3. 在刚连进去的软路由命令行里运行：

```sh
mkdir -p /opt/airdock/data
chmod 700 /opt/airdock/data
cd /opt/airdock/data
USBMUXD_SOCKET_ADDRESS=127.0.0.1:27015 airdock pair-usb
```

命令跑完会在 `/opt/airdock/data/` 里生成 `rp-pairing.plist`。之后拔掉数据线、关掉 SSH 窗口就行，平时全靠 Wi-Fi 或 WireGuard 无线连。

> 记得在 iPhone / iPad 的 **设置 → 隐私与安全性 → 开发者模式** 中把开发者模式打开（重启一次生效），否则无法安装或调试侧载应用。

### 第 3 步：进网页登录 Apple ID

刷新路由器后台，点击 **服务 → AirDock**：
1. 输入你的 Apple ID 和密码，勾选“保存密码”（这样 7 天快到期时软路由才能半夜自己帮你续签）。
2. 输入手机上收到的 6 位双重验证码，登录完成。
3. 页面确认识别到你的设备后，就可以直接把 `.ipa` 文件拖进“无线安装”区域安装，或者等待后台按规则自动续签。

---

## 二、先搞懂一件事：为什么签发需要“Anisette”？三种方案怎么选？

用白话解释：当你用 Apple ID 向苹果服务器申请签名证书和 7 天描述文件时，苹果服务器会问一句：“发请求的这台机器，像不像一台正经的苹果/iTunes 设备？”

用来生成这几串校验码（`X-Apple-I-MD`、`X-Apple-I-MD-M` 等）的小服务，社区统一叫 **Anisette**。

AirDock 给你留了三条路，按难易度从低到高排：

| 方案 | 动手难度 | 会不会受别人服务器影响 | 适合谁 |
|---|---|---|---|
| **方案 1：直接用默认公共服务** | 零配置 | 偶尔会拥挤、限流或挂掉 | 先装上试试看的新手 |
| **方案 2：家里 NAS / Docker 跑一个 `anisette-v3-server`** | 很简单（1 条命令） | **完全不受影响** | **绝大多数人最推荐** |
| **方案 3：在软路由本地手搓 `/opt/akadi-vm` 虚拟机底座** | 进阶（需要折腾 Linux） | **完全不受影响，只靠软路由单机运行** | 家里没有 NAS、软路由支持 KVM 且爱折腾的人 |

### 方案 1：什么都不改（默认）

装完 AirDock 默认就走这条路，开箱就能登录签发。如果你某天遇到登录报 503 或频繁超时，通常就是公共服务器被挤爆了，换到方案 2 或方案 3 就能根治。

### 方案 2：自己用 Docker 跑一个 `anisette-v3-server`（最省心）

只要家里有 NAS，或者软路由本身装了 Docker，跑这一条开源命令就行：

```sh
docker run -d --name anisette-v3 --restart unless-stopped \
  -p 6969:6969 \
  -v /opt/anisette-v3:/home/Alcoholic/.config/anisette-v3 \
  dadoum/anisette-v3-server
```

> 安全提示：如果 Docker 就在软路由本机上，把 `-p 6969:6969` 改成 `-p 127.0.0.1:6969:6969`，不要暴露到外网。

然后在软路由的 `/etc/init.d/airdock` 里加上环境变量指向它（或者把 `AIRDOCK_ANISETTE_URL` 设成你的内网地址）：

```sh
# 在 /etc/init.d/airdock 的 procd_open_instance daemon 下面加一行：
procd_append_param env AIRDOCK_ANISETTE_URL="http://192.168.1.10:6969"
```

保存后执行 `/etc/init.d/airdock restart` 就切换完成了。

---

## 三、进阶教程：从零看懂并亲手搭一个本地 `/opt/akadi-vm`

很多老玩家想把所有东西都留在软路由一台机器里，不依赖 Docker 也不连别人的服务器。AirDock 内置了支持这个方案的代码（[src/adi_local.rs](../src/adi_local.rs)），但**仓库不打包这个虚拟机本身**——因为里面要用到苹果 Windows 版 iTunes 里的专有库文件（DLL），还有 Linux 内核和 QEMU，这些不能放进 MIT 开源仓库分发。

下面按“原理 → 准备材料 → 一步步动手做 → 怎么测通”的顺序讲清楚，照着做一遍你就能完全搞明白。

### 1. 先用大白话搞懂它的工作原理

1. **为什么非要开个小虚拟机？**  
   生成校验码的核心算法藏在苹果 Windows 版 iTunes 附带的 `CoreADI` 等几个 DLL 文件里。软路由是精简 Linux（musl），没法直接跑 Windows DLL。
2. **这个小虚拟机长什么样？**  
   它是一台只有 **1 核 CPU、256 MB 内存、且彻底拔掉网线（`-nic none`）** 的迷你 Linux 虚拟机，里面装着 Wine 和苹果的 DLL，负责当一个“离线计算器”。
3. **平时占不占资源？安不安全？**  
   - **平时根本不开机**。只有当你真正点登录、安装或到达 7 天续签时间时，AirDock 才拉起它；算完校验码闲置 **30 秒** 后，AirDock 会发一条 `Q` 指令让它自动关机，平时内存占用是 0。
   - **你的 Apple ID 密码永远不会进虚拟机**。虚拟机里没网，只通过一根虚拟串口管道（端口名固定叫 `org.altkeeper.adi`）和外面的 AirDock 传几行纯文本；所有真正连苹果 `gsa.apple.com` 的 HTTPS 请求，都由外面的 AirDock 校验证书后发出。
4. **给新软路由或别人的 Apple ID 用会不会串号？**  
   不会。`/opt/akadi-vm` 是一个**只读的干净底座**，里面没有账号也没有机器码。换到一台新软路由后，AirDock 第一次启动时会自己随机生成一套全新的机器码存进 `/opt/airdock/data/native-adi/identity.json`，并基于只读底座派生出一块新的差分磁盘 `machine.qcow2`。不同路由器和不同 Apple ID 各自独立。

### 2. 动手前先确认软路由满足两个条件

通过 SSH 登录你的软路由，运行下面两条命令：

```sh
ls -l /dev/kvm
df -h /opt
```

1. `ls -l /dev/kvm` 必须能看到 `/dev/kvm` 设备。如果提示 `No such file or directory`，说明你的软路由没开硬件虚拟化（或不是 x86_64 架构），请回头选 **方案 2（Docker）**。
2. `/opt` 所在分区建议至少有 **2 GB** 可用空间（生成的 `/opt/akadi-vm` 只读底座约 335 MB，首次登录时系统会在 `/opt/airdock/data/native-adi/` 里自动生成约 1 GB 的差分运行盘 `machine.qcow2`）。

### 3. 照抄 SSH 命令：从零自动构建 `/opt/akadi-vm`

仓库在 [tools/adi-vm-builder/](../tools/adi-vm-builder/) 里准备好了全自动构建脚本（包含纯 C 辅助源码、注册表模板、OpenWrt 便携 QEMU 拉取器与一键组装脚本）。你不需要懂编译，只要找一台**装了 Docker 的 x86_64 Linux 机器**（你家里的 NAS、Ubuntu/Debian 电脑，或者软路由本机装了 Docker 也行），按顺序复制下面几段命令即可。

#### 第 1 步：拉取仓库并启动构建容器（耗时约 5–10 分钟）

在有 Docker 的那台机器上（SSH 登录进去后）直接复制运行：

```sh
# 1. 下载本仓库里的开源构建脚本
mkdir -p ~/airdock-vm-work && cd ~/airdock-vm-work
git clone --depth 1 https://github.com/pixelbrook-lab/AirDock.git
mkdir -p out cache

# 2. 在一次性 Debian 容器里全自动构建（不会污染你本机系统）
docker run --rm \
  -v "$PWD/AirDock:/repo:ro" \
  -v "$PWD/out:/out" \
  -v "$PWD/cache:/cache" \
  -e CACHE_DIR=/cache \
  debian:bookworm-slim \
  bash /repo/tools/adi-vm-builder/build-akadi-vm.sh /out/akadi-vm
```

> **命令说明（可选）**：
> - 如果构建过程中网络中断，直接重新执行上面这条 `docker run` 命令即可，已经下好的安装包保存在 `./cache` 里会自动复用，不用重头下载。
> - 如果你手头已经自己下好了苹果官方 Windows 版 `iCloudSetup.exe`（v7.21.0.23），可以把它放进 `./cache/iCloudSetup.exe`，脚本会自动直接读取，不用再联网下。
> - 如果你用的是原生 Debian 12 机器、不想套 Docker，也可以直接运行：`sudo CACHE_DIR="$PWD/cache" bash AirDock/tools/adi-vm-builder/build-akadi-vm.sh "$PWD/out/akadi-vm"`。

脚本总共会依次完成 7 步：编译 32 位辅助程序 → 提取官方 iCloud 组件 → 精简 Wine 调试符号 → 拉取 Alpine 内核并打包 `initramfs` → 压出只读基础盘 `base-<SHA256>.qcow2` → 拉取 OpenWrt 便携 QEMU → 生成 `runtime-manifest.json`。

看到最后打印出 **`构建完成！输出目录：/out/akadi-vm`**（总大小约 `334 MB`），就说明做好了。

#### 第 2 步：把生成的 `akadi-vm` 拷进软路由

把下面命令里的 `<软路由IP>` 换成你自己的路由器地址（例如 `192.168.1.1`）：

```sh
# 情况 A：你在 NAS 或另一台电脑上构建的，通过 SCP 传到软路由：
scp -r ~/airdock-vm-work/out/akadi-vm root@<软路由IP>:/opt/akadi-vm

# 情况 B：如果你是直接在软路由本机的 Docker 里构建的，直接移动即可：
# mv ~/airdock-vm-work/out/akadi-vm /opt/akadi-vm
```

#### 第 3 步：重启 AirDock 并确认已切换成本地模式

SSH 登录你的软路由，复制执行下面 4 行：

```sh
chmod -R a+rX /opt/akadi-vm
/etc/init.d/airdock restart
logread | grep -i airdock | tail -n 5
wget -qO- http://127.0.0.1:8791/health; echo ""
```

核对两条输出：
1. `logread` 里能看到 **`local-adi: true`**；
2. `wget` 返回 **`{"provider":"local-windows-adi","ready":true}`**。

这就大功告成了！接下来去 LuCI 网页登录或续签即可：
- **第一次使用时**，小虚拟机会花大约 **40 秒** 初始化一次本地 Wine 环境并向苹果登记这台路由器的随机机器码，请耐心等它转完。
- **以后每次自动续签或登录**，小虚拟机只需 **1–2 秒** 就能拉起算完，闲置 30 秒后自动关机，平时用 `ps` 看不到 QEMU 进程是完全正常的。
- 构建完成后，另一台电脑或 NAS 上的临时工作目录 `~/airdock-vm-work` 可以直接 `rm -rf ~/airdock-vm-work` 删掉。

### 4. 进阶参考：`/opt/akadi-vm` 里面装了什么、怎么和 AirDock 通信

如果你好奇上面的脚本到底拼出了什么，或者想自己定制，这里列出完整目录与协议规格：

```text
/opt/akadi-vm/
├── runtime-manifest.json          # 清单文件：记录基础盘文件名与 SHA-256 校验值
├── vmlinuz                        # Alpine x86_64 linux-virt 内核
├── initramfs                      # 引导包：挂载 /dev/vda 并移交控制权给根文件系统 /init
├── base-<64位SHA256>.qcow2        # 只读基础磁盘（精简 BusyBox + Wine wow64 + Apple DLL + helper）
├── apple-root.cer                 # 苹果官方根证书（AirDock 连苹果服务器时验真用）
└── qemu/
    └── usr/
        ├── bin/
        │   ├── qemu-system-x86_64 # OpenWrt musl 版虚拟机主程序
        │   └── qemu-img           # 创建差分盘的工具
        ├── lib/                   # QEMU 依赖的 musl 动态库（AirDock 启动时自动注入 LD_LIBRARY_PATH）
        └── share/qemu/            # QEMU SeaBIOS 等固件文件
```

AirDock 启动虚拟机时固定挂载 `/dev/vda`（写时复制差分盘 `machine.qcow2`）、无网卡（`-nic none`），以及一条名为 `org.altkeeper.adi` 的虚拟串口通道（虚拟机内 `/dev/vport0p1`），两边按 Tab 分隔的纯文本行协议对话（所有二进制字段用单行标准 Base64 编码）：

| 宿主机发什么 | 什么意思 | 虚拟机回什么 |
|---|---|---|
| `O` | 算一次当前校验头（OTP） | 还没注册过回 `O\t\t`；已注册则回 `O\t<mid的Base64>\t<otp的Base64>` |
| `S <spim>` | 开始新机器注册（宿主机刚从苹果拿到 `spim`） | 成功回 `S\t0\t<cpim的Base64>`；失败回 `S\t<非0错误码>\t` |
| `E <ptm> <tk>` | 结束注册（把苹果下发的 `ptm` 和 `tk` 写入差分盘保存） | 成功回 `E\t0`；失败回 `E\t<非0错误码>` |
| `R <sim>` | 苹果要求重新同步时钟/状态时触发 | 成功回 `R\t0\t<md_m的Base64>\t<srm的Base64>`；失败回 `R\t<非0错误码>\t\t` |
| `Q` | 闲置 30 秒或 AirDock 退出，准备关机 | 结束 Wine、`sync` 落盘后 `poweroff -f` 立刻关机 |

### 5. 换新软路由时怎么复用？哪些绝对不能拷给别人？

- **可以放心复用/带走的**：`/opt/akadi-vm/` 整个只读目录。拷到另一台开启了 `/dev/kvm` 的新软路由上，再装 `luci-app-airdock` IPK，新机器会自动生成新机码，给别人登录他的 Apple ID 完全没问题。
- **绝对不要拷给别人的私人文件**：
  - `/opt/airdock/data/`（或者老版本迁移过来的 `/opt/altkeeper/data/`）——里面有你的 Apple 账号密码（`account.json`）、签名私钥（`signing/`）、手机配对文件（`rp-pairing.plist`）和你的机器身份（`native-adi/`）。
  - `/etc/airdock/credentials.json`——里面有你的网页管理密码和快捷指令令牌。

---

## 四、给 iPad 配“一点图标就开 JIT”的快捷指令

默认情况下 AirDock 只监听软路由本机 `127.0.0.1:8787`（供 LuCI 代理）。如果你想用 iPad 的“快捷指令”直接连软路由开 JIT，按下面 3 步做：

1. **让 AirDock 监听软路由内网 IP**（例如你的软路由地址是 `192.168.1.1`）：
   ```sh
   uci set airdock.main.bind='192.168.1.1'
   uci commit airdock
   /etc/init.d/airdock restart
   ```
   > 顺手把 `uhttpd` 的 `/airdock-stream` 地址同步改掉（或重装一次 IPK 让脚本自动改）。
2. **生成快捷指令专用令牌**：打开 LuCI **服务 → AirDock** → 展开 **远程 JIT 与 iPad 快捷指令** → 点击 **生成 / 重置快捷指令令牌**，复制显示的令牌（只显示这一次）。
3. **在 iPad 的“快捷指令”App 里新建一条指令**：
   - 添加一个操作：**获取 URL 内容**
   - URL 填：`http://192.168.1.1:8787/api/jit/launch`
   - 方法选：`POST`
   - 展开“头部”，加两行：
     - `X-Jit-Token` → 粘贴刚才的令牌
     - `Content-Type` → `application/json`
   - 请求体选 `JSON`，加一个文本字段：`bundle_id` → 填你要开 JIT 的应用 Bundle ID（在 AirDock 页面应用列表里能看到）。
   - 点右上角分享 → **添加到主屏幕**，以后直接点这个图标就会自动唤醒应用并开好 JIT。

> 安全边界：`X-Jit-Token` 接口默认会校验来源 IP，只放行局域网和 WireGuard 私网地址，公网请求会被直接拒绝。

---

## 五、常用配置项速查

配置文件在 `/etc/config/airdock`：

```text
config main 'main'
	option enabled '1'
	option bind '127.0.0.1'
	option port '8787'
	option phone ''
	option data_dir '/opt/airdock/data'
	option adi_runtime '/opt/akadi-vm'
```

常用环境变量：
- `AIRDOCK_ANISETTE_URL`：指定自建 `anisette-v3-server` 的地址（例如 `http://192.168.1.10:6969`）。
- `AIRDOCK_DDI_DIR`：修改开发者镜像的保存目录（默认 `<data_dir>/ddi`）。
- `AIRDOCK_DDI_BASE_URL`：自定义开发者镜像的下载地址（默认从 `doronz88/DeveloperDiskImage` 拉取）。
