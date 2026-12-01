# ReZygisk

[English](../README.md)

ReZygisk 是 Zygisk Next 的一个分支，是 Zygisk 的独立实现，为 KernelSU、APatch 和 Magisk 提供 Zygisk API 支持。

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

### 1. 选择 ZIP

- `release`：正常使用推荐，移除应用层日志并启用优化。
- `debug`：包含详细日志且不启用优化，仅用于调试。

仅支持 `arm64-v8a`。不支持 32 位 ARM、x86 和 x86_64 设备。

### 2. 刷入 ZIP

通过 KernelSU、APatch 或 Magisk 安装 ZIP。检查安装日志，确认无错误后重启。

> [!WARNING]
> Magisk 用户必须关闭内置 Zygisk，避免与 ReZygisk 冲突。

### 3. 验证安装

重启后，在 Root 管理器的模块页面检查状态。应显示 Monitor 和 ReZygisk 64-bit 正常运行；不会启动 32 位 Zygote、app_process32 或 Tango translator 注入。

## 支持

- Discord：[PerformanC](https://discord.gg/uPveNfTuCJ)
- Telegram：[@rezygisk](https://t.me/rezygisk)

## 许可证

ReZygisk 使用 [AGPL 3.0](../LICENSE) 许可证。
