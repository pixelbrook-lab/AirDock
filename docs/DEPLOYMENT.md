# AirDock 新手部署与本地签发配置指南

[简体中文](DEPLOYMENT.md) | [English](DEPLOYMENT.en.md)

这份文档写给刚接触软路由侧载的新手。只要跟着顺序做，在一台全新的 x86_64 OpenWrt / iStoreOS 软路由上也能从零把 AirDock 跑起来，并且看懂几种签发验证方案该怎么选、怎么自己搭。

---

## 一、在新软路由上从零安装（5 分钟跑通）

### 第 1 步：装上主程序

去仓库的 [Releases](https://github.com/pixelbrook-lab/AirDock/releases) 下载 `luci-app-airdock_<版本>_x86_64.ipk`，传到软路由的 `/tmp` 目录，SSH 登录后执行：

```sh
opkg install /tmp/luci-app-airdock_0.4.0-1_x86_64.ipk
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

### 2. 动手前先确认软路由支持 KVM

在软路由 SSH 里运行：

```sh
ls -l /dev/kvm
```

能看到 `/dev/kvm` 存在才能继续。如果提示不存在，说明你的软路由没开硬件虚拟化（或架构不是 x86_64），请回头用上面的 **方案 2（Docker）**。

### 3. 你最终要拼出来的 `/opt/akadi-vm` 目录结构

AirDock 启动时会去读 `/opt/akadi-vm`（也可以在 `/etc/config/airdock` 里改 `adi_runtime` 路径）。整个目录里只有下面这些文件：

```text
/opt/akadi-vm/
├── runtime-manifest.json          # 清单文件：告诉 AirDock 基础盘叫什么、SHA-256 是多少
├── vmlinuz                        # 迷你虚拟机的 x86_64 Linux 内核（需支持 virtio 硬盘和串口）
├── initramfs                      # 开机引导包：挂载磁盘并启动串口问答脚本
├── base-<64位SHA256>.qcow2        # 只读基础磁盘（装了精简 Linux + Wine + Apple DLL + helper）
├── apple-root.cer                 # 苹果官方根证书（AirDock 连苹果服务器时验真用）
└── qemu/
    └── usr/
        ├── bin/
        │   ├── qemu-system-x86_64 # 虚拟机主程序
        │   └── qemu-img           # 创建差分盘的工具
        ├── lib/                   # qemu 用到的动态库（AirDock 启动时会自动填 LD_LIBRARY_PATH）
        └── share/qemu/            # QEMU BIOS 固件目录（如 bios-256k.bin、kvmvapic.bin 等）
```

### 4. 一步一步亲手制作这套底座

制作过程建议在一台普通的 Linux 电脑或虚拟机（比如 Ubuntu / Debian x86_64）上完成，最后把整文件夹拷进软路由的 `/opt/akadi-vm/`。

#### 第 1 步：准备便携版 QEMU（`qemu/` 目录）

因为很多 OpenWrt / iStoreOS 固件默认不带完整 QEMU，AirDock 直接调用 `/opt/akadi-vm/qemu/usr/bin/` 里的程序。

1. 在同为 x86_64 的 Linux 机器上（建议与目标内核相近的 Debian / Alpine / OpenWrt SDK 环境）安装 `qemu-system-x86` 和 `qemu-utils`。
2. 把 `qemu-system-x86_64`、`qemu-img` 拷进 `qemu/usr/bin/`，把 `/usr/share/qemu` 下的 BIOS 固件拷进 `qemu/usr/share/qemu/`。
3. 用 `ldd $(which qemu-system-x86_64) $(which qemu-img)` 查出它们依赖的 `.so` 动态库，全部拷进 `qemu/usr/lib/`（如果你使用静态编译的 QEMU，则只需保留空的 `qemu/usr/lib/` 目录）。

#### 第 2 步：准备基础磁盘镜像 `base.qcow2`（装 Wine 与 ADI 计算程序）

1. 先新建一块精简磁盘（比如 512 MB 的 qcow2 镜像，实际占用不到 100 MB）：
   ```sh
   qemu-img create -f qcow2 base.qcow2 512M
   ```
2. 在里面装一套极简 32 位/64 位 Linux 根文件系统（例如 Alpine 或精简 Debian），安装 `wine`。
3. 从苹果官网下载正版 **Windows 版 iTunes / iCloud 安装包**，用 `7z` 或 `msiexec` 解包提取出 Apple Application Support 里的 `CoreADI.dll`、`CoreFoundation.dll` 等依赖库，放进 Wine 运行目录。
4. 在镜像里准备一个小型 helper 程序（调用上述 DLL 里的 ADI 初始化、注册、同步与 OTP 生成函数，把状态文件持久保存在这块磁盘上），由下面的串口脚本按行调用。

#### 第 3 步：编写内核 `vmlinuz` 与开机串口脚本 `initramfs`

AirDock 拉起虚拟机时，会传入下面这组固定硬件参数（可在 [src/adi_local.rs](../src/adi_local.rs) 核对）：
- 磁盘：`-drive file=<machine.qcow2>,if=virtio,format=qcow2`（虚拟机里看到的是 `/dev/vda`）
- 串口通道：`-device virtserialport,bus=virtio-serial0.0,chardev=adi,name=org.altkeeper.adi,nr=1`（虚拟机里看到的是 `/dev/virtio-ports/org.altkeeper.adi`）
- 机器 UUID：`-uuid <device_uuid>`（宿主机为每台软路由随机生成的唯一设备 ID）
- 无网卡：`-nic none`

所以你的 `vmlinuz` 需要启用 `VIRTIO_PCI`、`VIRTIO_BLK`、`VIRTIO_CONSOLE`、`VIRTIO_NET`(可关) 与 `HW_RANDOM_VIRTIO`；`initramfs` 里的 `/init` 脚本只需要做四件事：
1. 挂载 `/proc`、`/sys`、`/dev` 以及可读写的 `/dev/vda`（差分盘，存放每台机器独有的注册状态）。
2. 打开 `/dev/virtio-ports/org.altkeeper.adi`，先往外输出一行 `READY` 告诉 AirDock “我开机好了”。
3. 死循环逐行读取串口收到的命令，调用 Wine 里的 ADI helper 处理，按下面的**纯文本行协议**写回结果（所有二进制数据都用标准 Base64 编码，不换行）：

| 宿主机发什么 | 什么意思 | 虚拟机回什么 |
|---|---|---|
| `O` | 算一次当前校验头（OTP） | 还没注册过就回 `O  `（空字段）；已注册则回 `O <mid的Base64> <otp的Base64>` |
| `S <spim>` | 开始新机器注册（宿主机刚从苹果拿到 `spim`） | 成功回 `S 0 <cpim的Base64>`；失败回 `S <非0错误码>` |
| `E <ptm> <tk>` | 结束注册（把苹果下发的 `ptm` 和 `tk` 写入差分盘保存） | 成功回 `E 0`；失败回 `E <非0错误码>` |
| `R <sim>` | 苹果要求重新同步时钟/状态时触发 | 成功回 `R 0 <md_m的Base64> <srm的Base64>`；失败回 `R <非0错误码>` |
| `Q` | 闲置 30 秒或 AirDock 退出，准备关机 | 执行 `sync` 把磁盘落盘，然后 `poweroff -f` 立刻关机 |

#### 第 4 步：算 SHA-256，写 `runtime-manifest.json`

基础盘定型关机后，算一次它的哈希并按格式重命名：

```sh
SHA=$(sha256sum base.qcow2 | awk '{print $1}')
mv base.qcow2 "base-${SHA}.qcow2"
cat > runtime-manifest.json <<EOF
{
  "schema": 1,
  "provider": "local-windows-adi",
  "golden_filename": "base-${SHA}.qcow2",
  "golden_sha256": "${SHA}",
  "public_runtime_only": true,
  "guest_memory_mib": 256,
  "requires_kvm": true
}
EOF
```

#### 第 5 步：放入苹果根证书 `apple-root.cer`

从苹果官方证书站 [Apple PKI](https://www.apple.com/certificateauthority/) 下载 **Apple Root CA**（DER 或 PEM 格式均可），保存为 `/opt/akadi-vm/apple-root.cer`。AirDock 发往 `gsa.apple.com` 的请求会用它校验证书。

#### 第 6 步：拷到软路由并验证是否通了

把整个目录传到软路由的 `/opt/akadi-vm/`，重启 AirDock：

```sh
/etc/init.d/airdock restart
```

跑两条命令检查结果：

```sh
# 1. 看启动日志里是不是已经识别到了本地模式（应出现 local-adi: true）
logread | grep -i airdock | tail -n 5

# 2. 检查本机 8791 回环接口有没有起来
wget -qO- http://127.0.0.1:8791/health
# 正常会输出：{"provider":"local-windows-adi","ready":true}
```

到这里就大功告成了。你平时 `ps` 看不到 QEMU 进程是正常的，只有在你登录或续签的那几十秒里它才会冒出来干活，干完 30 秒自己退出。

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
