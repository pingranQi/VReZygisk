# ReZygisk

[English](../README.md)

ReZygisk 是 Zygisk Next 的一个分支，是 Zygisk 的独立实现。发行包拆分为 KernelSU 版和 APatch/Magisk 共用版，均仅支持 ARM64。

**本仓库版本仅支持 ARM64（arm64-v8a）。** 已移除 armeabi-v7a、x86、x86_64 的编译、打包、安装与注入支持；监控器仅识别 `/system/bin/app_process64`，不再注入 `app_process32` 或 32 位 Tango translator。同时完整移除 WebUI 及其资源和安装流程。模块管理由 Root 管理器完成。

代码库已经完全重写为 C 语言，带来了更干净、更易读的代码库，以及更轻量、更快速的二进制文件。同时引入了自定义链接器，以应对未来的检测。

## 为什么？

Zygisk Next 的最新版本不是开源的，其代码完全由其开发者保留。这不仅限制了我们为项目做出贡献的能力，也使得代码审计变得不可能，这是一个重大的安全隐患，因为 Zygisk Next 是一个以超级用户 (root) 权限运行的模块，可以访问整个系统。

## 优势

- 自由开源（永远）
- 仅构建和注入 ARM64
- 不再包含 WebUI 资源及解压流程

## 依赖项

| 工具 | 描述 |
|---|---|
| `Android NDK` | Android 原生开发工具包 |

### C 依赖项

| 依赖项 | 描述 |
|---|---|
| `PLTI` | Android 的简单 PLT Hook 库 |
| `CSOLoader` | Linux 自定义链接器 |

## 安装

### 1. 选择对应 Root 版本

两个发行包面向不同 Root 发行系列。KernelSU 包只包含 KernelSU 后端；APatch 包同时包含 APatch 与 Magisk 后端，并在运行时选择对应实现：

| 压缩包 | 目标 | 安装入口 |
|---|---|---|
| `ReZygisk-v*-release.zip` | KernelSU | KernelSU 应用 |
| `ReZygisk-APatch-*-release.zip` | APatch 或 Magisk | APatch 或 Magisk 应用 |

Release 会剥离 native 符号并在编译时移除 native 日志；Debug 保留诊断日志，仅用于排障。全部版本仅支持 ARM64（`arm64-v8a`）和 Android API 25+。

### 2. 刷入 ZIP

从对应 Root 管理器的模块页面刷入。KernelSU 包仅接受 KernelSU；APatch 包同时接受 APatch 和 Magisk，并在运行时选择对应后端。安装器会检查管理器类型和最低版本，不匹配会直接终止。Magisk 用户必须先关闭内置 Zygisk。

> [!WARNING]
> Magisk 用户必须关闭内置 Zygisk，避免与 ReZygisk 冲突。

### 3. 验证安装

重启后，在 Root 管理器的模块页面检查状态。应显示 Monitor 和 ReZygisk 64-bit 正常运行；不会启动 32 位 Zygote、app_process32 或 Tango translator 注入。

## 构建

使用 Android NDK r30 LTS（`30.0.16248370`）：

- `make` 或 `make ROOT_IMPL=ksu all`：构建 KernelSU Debug + Release。
- `make ROOT_IMPL=apatch all`：构建 APatch/Magisk 共用版 Debug + Release。
- `make all-flavors`：构建两种发行包。
- `make installAPatch` / `make installMagisk`：通过对应管理器 CLI 安装同一个 APatch/Magisk 包。

KernelSU 与 APatch/Magisk 分别使用 `build/ksu`、`build/apatch` 独立构建缓存。Release ZIP 使用最高压缩等级、排除文件系统元数据，并执行 ZIP 完整性检查。推送 `v*` 标签会发布两个发行包并更新独立的 `update.json` / `update-apatch.json` 通道。

## 挂载命名空间处理

DenyList 进程默认进入 daemon 构建并缓存的 clean mount namespace。daemon 在 fork 前读取目标进程的 `mountinfo`、解码转义路径、选择 Root/模块挂载并按 mount ID 倒序排序。helper 子进程随后只执行命名空间与挂载系统调用：进入目标 namespace、创建 private 副本、使用 `MNT_DETACH` 卸载目标，并返回由 FD 固定的 namespace。**不会修改 Zygote 共享挂载树。** daemon 收到 ZygoteRestart 后会关闭旧 namespace FD，并让下一个进程重新构建缓存。

Injector 在模块 pre-specialize 回调前将 DenyList 进程切换到缓存的 clean namespace。若 daemon namespace 无法打开或进入，则尝试进程级 private namespace revert。遇到精确的 Root `/product` 挂载、mountinfo 解析失败或任一 detach 失败时，中止该回退路径。两种方式都失败时恢复原始 namespace，不让进程停留在部分清理状态。成功切换或清理后会刷新 bionic 缓存的 mount-table 记录。

Injector 与 daemon 共用同一套路径边界规则，识别 Magisk（`magisk`/`worker`）、KernelSU（`KSU` 与模块 loop source）和 APatch（`APatch`/`kpatch`），同时检查模块 root 和 overlay super options。`/data/adb/modules_extra` 等同名前缀目录不会被误选。

兼容开关：
- 创建 `/data/adb/rezygisk/enable-revert`（或 `/data/adb/modules/rezygisk/enable-revert`），优先使用进程级 revert。
- 创建 `/data/adb/rezygisk/disable-revert`（或 `/data/adb/modules/rezygisk/disable-revert`），强制只使用缓存 clean namespace。
- 删除两个标记并重启 Zygote，恢复默认的缓存 namespace 策略。


## KernelSU Late load

针对 KernelSU LKM 在系统启动后才注入的场景，安装器会注册 `/data/adb/late-load.d/rezygisk.sh`。该入口复用正常的 monitor 启动脚本，因为此时 `post-fs-data` 阶段可能早已执行完毕。

Monitor 启动后先接管 init，再扫描 init 的直接子进程，找到 PID 最小的 ARM64 `app_process64` 并仅重启一次。init 随后重新拉起 Zygote，现有 fork/exec 注入路径即可捕获新的 Zygote。**Late load 激活会导致一次 Zygote / system_server 重启**。正常开机时 monitor 早于 Zygote 启动，因此扫描不到目标，不改变正常启动流程。

此入口仅安装到 KernelSU。APatch 和 Magisk 不会安装 KernelSU 专用的 late-load 阶段脚本。

## Zygisk 模块列表与日志策略

Root 管理器的模块描述会显示 64 位 daemon 上报的 Zygisk 模块 ID，并与 Monitor / 注入状态一起动态更新。

Native 日志采用 Debug / Release 分级：Debug 保留详细 logcat 诊断；Release 编译时移除全部 native 日志级别。运行状态通过模块卡片和 `/data/adb/rezygisk/state.json` 查看。

## 支持

- Discord：[PerformanC](https://discord.gg/uPveNfTuCJ)
- Telegram：[@rezygisk](https://t.me/rezygisk)

## 许可证

ReZygisk 使用 [AGPL 3.0](../LICENSE) 许可证。
