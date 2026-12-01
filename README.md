# ReZygisk

[Español(Argentina)](/READMEs/README_es-AR.md)|[Bahasa Indonesia](/READMEs/README_id-ID.md)|[Português Brasileiro](/READMEs/README_pt-BR.md)|[Українська](/READMEs/README_uk-UA.md)|[Tiếng Việt](/READMEs/README_vi-VN.md)|[فارسی](/READMEs/README_fa-IR.md)|[简体中文](/READMEs/README_zh-CN.md)

ReZygisk is a fork of Zygisk Next, a standalone implementation of Zygisk, providing Zygisk API support for KernelSU, APatch and Magisk.

This repository build is intentionally **ARM64-only**. It builds and injects only `arm64-v8a`; 32-bit ARM, x86 and x86_64 support has been removed. The monitor only selects `/system/bin/app_process64`; `app_process32` and the 32-bit Tango translator injection path are disabled. The WebUI has also been removed; module management is performed through the root manager.

The codebase has been rewritten to C entirely, bringing not only a much cleaner codebase that is easier to follow, but also lighter and faster binaries. Custom linkers have also been introduced to future-proof ReZygisk.

## Why?

The latest releases of Zygisk Next are not open-source, reserving entirely the code for its developers. Not only does that limit our ability to contribute to the project, but also impossibilities the audit of the code, which is a major security concern, as Zygisk Next is a module that runs with superuser (root) privileges, having access to the entire system.

The Zygisk Next developers are famous and trusted in the Android community, however, this doesn't mean that the code is not malicious or vulnerable. We (PerformanC) understand they have their reasons to keep the code closed-source, but we believe the contrary.

## Advantages

- FOSS (Forever)
- ARM64-only build and injection path
- No bundled WebUI assets or extraction

## Dependencies

| Tool | Description |
|---|---|
| `Android NDK r30 LTS` | Native Development Kit for Android (`30.0.16248370`) |

### C Dependencies

| Dependency | Description |
|---|---|
| `PLTI` | Simple PLT Hook for Android (pinned to upstream commit `ba339e98`) |
| `CSOLoader` | SOTA Linux custom linker (pinned to upstream commit `0d29278c`) |

## Installation

### 1. Select the right zip

- `release` is recommended for normal use; it removes app-level logging and enables optimizations.
- `debug` includes verbose logging and no optimizations; use it for debugging.

Only the ARM64 `arm64-v8a` ABI is supported. 32-bit ARM, x86 and x86_64 devices are not supported.

### 2. Flash the zip

Flash the ZIP using KernelSU, APatch or Magisk. Check the installation log for errors and reboot after installation.

> [!WARNING]
> Magisk users must disable built-in Zygisk because it conflicts with ReZygisk.

### 3. Verify the installation

After rebooting, check the module description in the root manager. The monitor and ReZygisk 64-bit status should be reported as running. No 32-bit Zygote, app_process32, or Tango translator injection is started.

## Late load

KernelSU LKM late-load is supported through `/data/adb/late-load.d/rezygisk.sh`. This entry reuses the normal monitor bootstrap because KernelSU may be injected after the `post-fs-data` stage has already passed.

When the monitor starts late, it first seizes init and then restarts the oldest ARM64 `app_process64` service that is a direct child of init. Init respawns it, allowing the existing fork/exec injection path to catch a fresh Zygote. This causes one Zygote/system_server restart during late-load activation. Normal boot is unchanged because no existing Zygote is present when the monitor starts.

The stage is installed only for KernelSU. APatch and Magisk do not receive this KernelSU-specific hook.

## Module list and logging

The root-manager module description displays the Zygisk module IDs reported by the 64-bit daemon, alongside the live monitor/injection status.

Native logging follows a debug/release split: debug builds retain detailed logcat diagnostics; release builds compile all native log levels out. The module card and `/data/adb/rezygisk/state.json` remain the runtime status surfaces.

## Support

For any question related to ReZygisk or other PerformanC projects, feel free to join any of the following channels below:

- Discord Channel: [PerformanC](https://discord.gg/uPveNfTuCJ)
- ReZygisk Telegram Channel: [@rezygisk](https://t.me/rezygisk)
- PerformanC Telegram Channel: [@performancorg](https://t.me/performancorg)
- PerformanC Signal Group: [@performanc](https://signal.group/#CjQKID3SS8N5y4lXj3VjjGxVJnzNsTIuaYZjj3i8UhipAS0gEhAedxPjT5WjbOs6FUuXptcT)

## Contribution

It is mandatory to follow PerformanC's [Contribution Guidelines](https://github.com/PerformanC/contributing).

## License

ReZygisk is licensed under [AGPL 3.0](./LICENSE). You can read more about it at [Open Source Initiative](https://opensource.org/licenses/AGPL-3.0).
