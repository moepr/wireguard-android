# TXT 泛解析 + 握手超时自动重连

本文档记录 `moepr/wireguard-android` 分支中 **TXT 记录泛解析**与**握手超时自动重连**功能的设计、实现与排障过程。

## 1. 功能概述

服务端 IP 会变动的场景下，客户端通过 DNS TXT 记录发现当前服务端地址。为绕开 DNS 缓存，TXT 主机名支持**泛解析**：主机名中第一个 `*` 会在每次查询时被替换为当前 Unix 秒级时间戳，从而每次查到一个不同的名字。

当 WireGuard 握手超过 `HandshakeTimeout` 秒仍未完成（或从未握手成功），客户端会自动断开并以**新的时间戳前缀**重新解析 TXT，连接到变更后的地址。

相关文件：

| 文件 | 职责 |
| --- | --- |
| `tunnel/src/main/java/com/wireguard/config/SrvTxtResolver.java` | SRV/TXT/A/AAAA 统一解析，泛解析 `expandTxtWildcard`，公共 DNS 查询 |
| `tunnel/src/main/java/com/wireguard/config/InetEndpoint.java` | 端点解析结果缓存（60 秒）、`resetResolution()` 强制过期 |
| `tunnel/src/main/java/com/wireguard/config/Interface.java` | `HandshakeTimeout` 参数解析与序列化 |
| `tunnel/src/main/java/com/wireguard/android/backend/GoBackend.java` | 用户态后端：握手超时监视器 + 重连 |
| `tunnel/src/main/java/com/wireguard/android/backend/WgQuickBackend.java` | 内核态后端：同上，且需过滤 wg-quick 不识别的私有参数 |

## 2. 配置约定

在 `[Interface]` 段设置超时（单位：秒）：

```ini
[Interface]
Address = 10.0.0.2/32
PrivateKey = ...
HandshakeTimeout = 180        # 未设置时默认 300 秒
```

在 `[Peer]` 段用 TXT 泛解析端点：

```ini
[Peer]
PublicKey = ...
Endpoint = wg-*.txt.example.com:0
```

约定：

- **TXT**：主机名含 `.txt.`（大小写不敏感），端口写 `0`。
- **泛解析**：主机名第一个 `*` 被替换为当前 Unix 秒级时间戳，例如 `wg-*.txt.example.com` → `wg-1796111813.txt.example.com`。
- **TXT 值**：`ip:port` 或 `[ipv6]:port`，例如 `1.2.3.4:51820`。
- **SRV**：主机名含 `._tcp.` 或 `._udp.`，端口写 `0`（本次未改动）。
- **端口非 0** 的 SRV/TXT 主机名按普通域名 A/AAAA 解析。

DNS 服务器默认硬编码为 `223.5.5.5`、`8.8.8.8`、`1.1.1.1`（安卓上 dnsjava 读不到系统 DNS）。

## 3. 重连链路

```
握手超时监视器（每 ≤30 秒检查一次）
  → 判定某 peer 超时（含 lastHandshake==0 的"从未握手"）
  → 投递到独立重连线程（避免自杀）
  → resetResolution()：让端点 DNS 缓存过期（保留旧地址兜底）
  → setState(DOWN) → setState(UP)
  → toWgUserspaceString() → Peer.toWgUserspaceString()
  → InetEndpoint.getResolved() → SrvTxtResolver.resolve()
  → resolveTxt() → expandTxtWildcard() 用当前时间戳替换 *
  → 查询新名字 → 拿到新 TXT 值 → 应用新 endpoint
```

关键设计点：

1. **重连在独立线程执行**。旧实现在监视器线程里调 `setState(DOWN)`，其内部 `stopHandshakeMonitor()` 会 `shutdownNow()` 当前线程，导致 UP 阶段的 DNS 重试 `Thread.sleep` 抛中断、监视器不再重建，自愈只成功一次甚至完全失效。
2. **TXT 不主动探测**。只有握手超时才触发重连；服务端 TXT 变更后，客户端在下一个超时周期自然换前缀拿到新地址，无需额外 DNS 查询。
3. **`resetResolution()` 保留旧 `resolved`**。只把缓存时间置为 EPOCH 强制下次重解析，不清空上次成功结果；若新前缀解析失败（DNS 抖动），仍能回退到旧地址，对齐 windows 端"失败不覆盖旧端点"。
4. **默认超时 300 秒**。未设置 `HandshakeTimeout` 时使用默认值，保证不配置也有自愈能力。
5. **检测周期 ≤30 秒**。原实现周期为 `timeoutSec / 2`，超时 1800 秒时要 15 分钟才查一次，反应过慢。

## 4. 已修复的 Bug

| # | 现象 | 根因 | 修复 |
| --- | --- | --- | --- |
| 1 | 设置 `HandshakeTimeout = 180` 完全不生效 | `Interface.toWgQuickString()` 在提交 `592ab6fc` 中为规避 wg-quick 报错把该行删掉，导致 `FileConfigStore` 保存配置时丢失该参数，重载后读到空值，监视器未启动 | 恢复写入 `HandshakeTimeout`；在 `WgQuickBackend` 生成喂给 wg-quick 的临时 conf 时过滤该行（wg-quick 不识别它，属于 app 私有参数，与 `IncludedApplications` 同模式） |
| 2 | 重连只生效一次或彻底失效 | 监视器线程内 `shutdownNow()` 自杀 | 重连投递到独立 `RECONNECT_EXECUTOR` |
| 3 | 对端换 IP 后握不上手永不重连 | 判定条件 `lastHandshake > 0` 跳过了"从未握手" | 用监视器启动时间 `monitorStartMillis` 对 `lastHandshake == 0` 计时 |
| 4 | 不设置超时则无自愈 | `Optional.empty()` 直接 return，无默认值 | 默认 300 秒 |
| 5 | 泛解析新前缀解析失败时旧地址丢失 | `resetResolution()` 执行 `resolved = null` | 改为只过期缓存、保留旧结果 |
| 6 | 内核态重连失败 | `setState()` 的 snapshot 逻辑把正在重连的隧道重复 DOWN 一遍 | 内核态重连直走 `setStateInternal()` |

## 5. 测试

测试文件：

- `tunnel/src/test/java/com/wireguard/config/ConfigTest.java` — `HandshakeTimeout` 写入/重载往返
- `tunnel/src/test/java/com/wireguard/config/SrvTxtResolverTest.java` — 泛解析时间戳替换、连续查询前缀不同、ip:port 校验、`resetResolution` 保留数值端点
- `tunnel/src/test/java/com/wireguard/config/TxtWildcardReconnectTest.java` — 端到端：本地 UDP DNS 服务真实往返，验证换前缀 + TXT 变更拿到新地址

端到端测试流程：

1. 起一个本地 UDP DNS 服务，TXT 值初始为 `1.1.1.1:51820`。
2. `InetEndpoint.parse("wg-*.txt.test:0").getResolved()`，断言解析成功，且 DNS 收到的查询名把 `*` 换成了时间戳。
3. 把 TXT 值改为 `2.2.2.2:51821`。
4. `resetResolution()` 后再次 `getResolved()`，断言拿到新地址。
5. 断言两次查询名不同（时间戳前缀变化，证明绕开缓存）。

为支持该测试，`SrvTxtResolver` 的 DNS 服务器列表改为可注入（包内可见 `setDnsServers`，默认仍是公共 DNS），`runLookup` 支持 `host:port` 形式的服务器地址。`build.gradle.kts` 开启 `unitTests.isReturnDefaultValues = true`，使 `android.util.Log` 在单测中返回默认值而非抛异常。

运行结果：**18/18 单测通过**（含上述全部测试）。

## 6. 构建与验证环境

本项目 native 库（C/Go）**只能在 Linux/macOS 编译**，Windows 原生环境会因缺少 `uname`、`sys/mman.h` 等失败。验证在 WSL（Debian）完成。

关键环境（WSL）：

```bash
export JAVA_HOME=/usr/lib/jvm/java-17-openjdk-amd64
export ANDROID_HOME=/opt/android-sdk          # Linux 版 SDK：platform 36 / build-tools 36 / NDK 28 / cmake 3.22.1
export ANDROID_SDK_ROOT=$ANDROID_HOME
export GOPROXY=https://goproxy.cn,direct      # proxy.golang.org 在国内超时
export GOSUMDB=off
```

构建命令（用 Windows 侧安装的 Gradle 9.6.1 launcher，避免 WSL 系统 Gradle 版本过旧）：

```bash
java -classpath "$(ls /mnt/c/Users/lyy/scoop/apps/gradle/current/lib/gradle-launcher-*.jar | head -1)" \
  org.gradle.launcher.GradleMain :ui:assembleDebug --no-daemon \
  -Dorg.gradle.java.home=$JAVA_HOME
```

结果：**BUILD SUCCESSFUL**，产物 `ui/build/outputs/apk/debug/wireguard-android-<版本>-<日期>-debug.apk`，包含 arm64-v8a / armeabi-v7a / x86 / x86_64 四个 ABI 的 native 库。

注：Go 依赖走 `/root/go/pkg/mod` 与 `/root/.cache/go-build` 缓存；首次构建会自动下载 Go 1.24.3 并打 runtime 补丁。

## 7. root 方案兼容（Magisk / KernelSU / APatch）

内核态后端（wg-quick）依赖 root shell 与系统级模块安装。原本的实现假设 Magisk，在纯 KernelSU/APatch 环境会报"尚未获取 root 权限"、命令行工具装不上。已做如下兼容：

- `RootShell.java`
  - preamble 中的 `magisk --sqlite ...` 改为先 `command -v magisk` 探测再执行；KernelSU/APatch 没有 `magisk` 命令时不再干扰 shell 初始化。
  - `su` 定位改为 PATH + 绝对路径列表：`/data/adb/ksu/bin/su`（KernelSU）、`/data/adb/ap/bin/su`（APatch）、`/system/bin/su` 等，兼容 su 不在 PATH 的方案。
- `ToolsInstaller.java`
  - 模块检测 `willInstallAsMagiskModule()` 从"仅 `/data/adb/modules` 且无 `/cache/.disable_magisk`"放宽为"只要 `/data/adb/modules` 存在"——Magisk 与 KernelSU/APatch 共用该模块目录。
  - `module.prop` 去掉 `minMagisk`（KSU/APatch 不识别），并移除 KSU 不认识的 `auto_mount` 标记。
  - **不再依赖 /system 挂载**：KernelSU 默认不挂载模块的 `system/` 目录（需 metamodule），导致"安装命令行工具"在纯 KSU 下失效。改为把 wg/wg-quick 释放到 app 私有 `code_cache/bin`（RootShell preamble 已把该目录加入 root shell PATH），`areInstalled()`/`install()` 用 `command -v` 验证工具在 PATH 中可用即可。此方案在 Magisk / KernelSU / APatch 下一致工作，且无需重启。

## 8. 后续

- windows 端（`E:\AI_Project\windows\wireguard-windows`）的同类问题已单独修复并合入上游，见 windows 仓库 `docs/txt-wildcard-reconnect.md`。
- 若需调整默认超时或检测周期，改两个 backend 中的 `DEFAULT_HANDSHAKE_TIMEOUT_SEC` 与 `checkPeriodSec`。
