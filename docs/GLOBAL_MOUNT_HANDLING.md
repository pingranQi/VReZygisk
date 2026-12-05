# Global mount handling design

## Scope and model

ReZygisk uses per-process mount cleanup. It does **not** remove root/module mounts from the shared zygote namespace. A denylisted app receives an isolated mount-namespace copy; cleanup detaches selected mounts only from that process view. Non-target apps and the zygote retain their original mount view.

The implementation adapts design properties from the referenced projects rather than importing their source files:

- **YukiZygisk (primary reference):** broad root-mount source recognition, KSU loop-device discovery, mount-ID-descending detach order, and a cached clean mount namespace as a separate recovery path. Its kernel `task_work` and kernel mount helpers are not portable to this userspace ReZygisk loader and are not copied.
- **NyaZygisk:** root implementation coverage, including Magisk worker mounts, KSU loop-backed module mounts, and conservative handling of resource overlays.
- **VexZygisk / OnyxZygisk:** revert-only semantics in the target process rather than mutating the zygote's namespace; namespace switching remains the fallback.
- **Zygisk Next:** callback ordering: cleanup occurs before module `preAppSpecialize` callbacks so modules can still add mounts after the policy has been applied.

## Selection rules

A mount is selected when any of the following applies:

- mount root is `/adb/modules` or a descendant;
- mount target is `/data/adb` or below it;
- source is `KSU`, `magisk`, `APatch`, `kpatch`, or `worker`;
- source matches the loop device mounted at `/data/adb/modules`;
- filesystem super-options refer to `/adb/modules` or `/data/adb/`.

Mountinfo is parsed as a complete bounded snapshot. Escaped path bytes are decoded before calling `umount2`. Candidate mounts are processed by descending mount ID, preserving stacked/nested mount order. Malformed, oversized, or incomplete snapshots fail closed.

## Runtime sequence

1. Resolve the app UID/process policy through the daemon.
2. In the forked app process, snapshot `/proc/self/mountinfo`.
3. If there are no candidate mounts, leave the process in its existing namespace; do not alter Android storage propagation.
4. If an exact `/product` or `/system/fonts` candidate exists, do not detach in place; request the cached clean namespace instead.
5. Open the original namespace FD, call `unshare(CLONE_NEWNS)`, and make the copied tree recursively slave (`MS_REC | MS_SLAVE`). This blocks propagation back to the zygote while preserving inbound mount events from the master namespace, including Android storage/vold updates.
6. Detach candidates with `umount2(path, MNT_DETACH)`.
7. Re-read mountinfo. Success requires that no selected root/module mounts remain.
8. On any incomplete operation, restore the original namespace and switch to the daemon's cached clean namespace.
9. `webview_zygote` always uses the cached clean namespace because its descendants share its mount namespace.

The daemon's clean namespace builder applies the same selector and verification. It refuses to publish a partially cleaned namespace. Cached namespace FDs are invalidated on the daemon's `ZygoteRestart` event so a restarted zygote cannot inherit stale namespace state.

## Failure policy

- No global zygote unmount.
- No `MNT_FORCE`; cleanup uses `MNT_DETACH`.
- No partially processed namespace is published; only explicitly classified critical mounts may remain in the cached clean namespace.
- Parser errors, oversized snapshots, permission failures, propagation setup failures, and post-detach verification failures trigger rollback/fallback.
- If both in-place cleanup and namespace switching fail, the process remains on the safest namespace that the kernel allowed; the failure is logged rather than escalating to destructive operations.

## Verification

Host regression tests cover mountinfo parsing, malformed rows, KSU loop-source discovery, Magisk/APatch/KSU/kpatch source tags, super-option paths, escaped mount targets, critical-resource detection, and descending mount-ID order.

Device validation is still required for SELinux policy and vendor-specific mount propagation behavior. Useful diagnostics:

```sh
adb logcat -s ReZygisk
adb shell cat /proc/$(pidof zygote64)/mountinfo
adb shell cat /proc/<target-pid>/mountinfo
adb shell dmesg | grep -iE 'avc: denied|mount|setns|unshare'
```

To recover from a boot problem, disable the ReZygisk module from the root manager's safe mode or remove its module directory from recovery, then reboot.
