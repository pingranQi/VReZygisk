# ReZygisk

[Español(Argentina)](/READMEs/README_es-AR.md)|[Bahasa Indonesia](/READMEs/README_id-ID.md)|[Português Brasileiro](/READMEs/README_pt-BR.md)|[Українська](/READMEs/README_uk-UA.md)|[Tiếng Việt](/READMEs/README_vi-VN.md)|[فارسی](/READMEs/README_fa-IR.md)|[简体中文](/READMEs/README_zh-CN.md)

ReZygisk is a fork of Zygisk Next, a standalone implementation of Zygisk. It ships two ARM64-only archives: a KernelSU build and a shared APatch/Magisk build.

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

### 1. Select the matching flavor

Each archive targets a distinct distribution family. The KernelSU archive contains only the KernelSU backend; the APatch archive contains both APatch and Magisk backends and selects one at runtime:

| Archive | Target | Install from |
|---|---|---|
| `ReZygisk-v*-release.zip` | KernelSU | KernelSU app |
| `ReZygisk-APatch-*-release.zip` | APatch or Magisk | APatch or Magisk app |

Release builds strip native symbols and compile out native logging. Debug builds retain diagnostics and are intended only for troubleshooting. All flavors target ARM64 (`arm64-v8a`) and Android API 25+.

### 2. Flash the zip

Flash the archive from its matching root-manager app. The KernelSU archive only accepts KernelSU. The APatch archive accepts APatch or Magisk and selects the corresponding backend at runtime. The installer checks the manager type and minimum version and aborts on a mismatch. Magisk users must disable built-in Zygisk before enabling ReZygisk.

> [!WARNING]
> Magisk users must disable built-in Zygisk because it conflicts with ReZygisk.

### 3. Verify the installation

After rebooting, check the module description in the root manager. The monitor and ReZygisk 64-bit status should be reported as running. No 32-bit Zygote, app_process32, or Tango translator injection is started.

## Building

Use Android NDK r30 LTS (`30.0.16248370`):

- `make` or `make ROOT_IMPL=ksu all` — KernelSU debug + release.
- `make ROOT_IMPL=apatch all` — shared APatch/Magisk debug + release.
- `make all-flavors` — build both distribution packages.
- `make installAPatch` / `make installMagisk` — install the same APatch/Magisk archive through the selected manager CLI.

The KernelSU and APatch/Magisk builds use isolated caches under `build/ksu` and `build/apatch`. Release archives use maximum ZIP compression, exclude filesystem metadata, and are checked with `unzip -t`. Pushing a `v*` tag publishes both archives and refreshes the independent `update.json` / `update-apatch.json` channels.

## Mount namespace handling

Denylisted apps are cleaned in their own mount namespace, not by unmounting from the shared Zygote namespace. The default path creates a private namespace for the forked app, detaches root/module mounts with `MNT_DETACH` in descending mount-ID order, and refreshes bionic's cached mount-table entry.

Mount selection is shared by the injector and daemon fallback. It recognizes Magisk (`magisk`/`worker`), KernelSU (`KSU` and the module loop source), and APatch (`APatch`/`kpatch`), including module-root and overlay super-option paths. Path matching is component-aware, so sibling paths such as `/data/adb/modules_extra` are not selected.

An exact root-owned `/product` mount, a parse failure, or any incomplete detach causes a switch to the daemon's cached clean namespace. If that fallback also fails, the injector restores the original mount namespace rather than leaving a partially cleaned process. The clean namespace builder uses the same selector and private propagation.

For compatibility, create `/data/adb/rezygisk/disable-revert` (or `/data/adb/modules/rezygisk/disable-revert`) to bypass the in-place path and use the cached clean namespace directly. Remove the marker and restart Zygote to restore the default behavior.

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


## Treat Wheel runtime features

This branch integrates runtime features from [PerformanC/Treat-Wheel-Zygisk](https://github.com/PerformanC/Treat-Wheel-Zygisk) as an internal API v5 module. Maps parsing and maps hiding are excluded. See [Treat Wheel port notes](docs/TREAT_WHEEL_PORT.md) for feature scope, configuration, and compatibility limits.
