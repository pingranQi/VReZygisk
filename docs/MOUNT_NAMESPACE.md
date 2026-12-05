# Mount namespace isolation

## Runtime model

ReZygisk never performs root-trace unmounts in the global/init mount namespace. The daemon pins the zygote mount namespace, creates a disposable helper, enters that namespace, calls \`unshare(CLONE_NEWNS)\`, changes propagation recursively to private, and applies the cleanup plan only inside that private copy.

The clean namespace is cached as an nsfs file descriptor and is selected by the existing pre-specialization path. The injector captures the current working directory and pins the original namespace before `setns`; it restores the directory after switching and rolls back to the original namespace if restoration fails. The mounted namespace is retained separately for callers that explicitly request the original view. Both cached descriptors are closed when the monitor reports a Zygote restart. The pinned mounted descriptor is intentionally reused across app children, including a child that a module may have moved into its own namespace before requesting cleanup.

## Mount selection

The parser consumes the complete \`/proc/<zygote-pid>/mountinfo\` snapshot. It validates record structure, numeric mount IDs and device numbers, decodes mountinfo octal escapes, and rejects the entire plan if any record is malformed or truncated.

Selection combines backend-specific source names with path-based evidence:

| Backend | Source names |
|---|---|
| KernelSU | \`KSU\`, plus the loop device backing \`/data/adb/modules\` |
| APatch | \`APatch\`, \`kpatch\` |
| Magisk | \`magisk\`, \`worker\` |

All backends also select mounts whose root is \`/adb/modules\` or below, whose target is \`/data/adb/modules\` or below, or whose super options reference a module directory. Targets are detached in descending mount-ID order so stacked mounts are handled from the top down.

## Framework and provider protection

The following path trees are deliberately preserved if they are identified as root/module mounts:

- \`/product\`
- \`/system/app\`, \`/system/priv-app\`
- \`/system_ext/app\`, \`/system_ext/priv-app\`
- \`/product/app\`, \`/product/priv-app\`
- framework and permission directories under \`/system\`, \`/system_ext\`, and \`/product\`
- \`/apex\`

The protection is intentionally conservative. A mount that overlaps one of these trees is left visible in the clean namespace rather than risking a broken framework resource view. This specifically avoids detaching a \`/product\` overlay that may carry WebView or system-provider resources. It trades complete hiding of that particular mount for application stability.

All other selected mounts use \`umount2(path, MNT_DETACH)\`. A lazy detach removes the mount from the new namespace's mount tree without forcibly tearing down filesystem references already held by the process.

## Failure behavior

- Mountinfo read/parse failure: reject the whole plan.
- \`setns\`, \`unshare\`, recursive-slave propagation, or any planned detach failure: discard the helper namespace.
- Helper synchronization: bounded five-second parent wait; failed or timed-out helpers are killed and reaped.
- Failed namespace creation: do not cache a partial namespace and do not switch the target process into it. The process remains in its original mount namespace.
- Zygote restart: close both cached namespace descriptors and allow the next process to establish a fresh snapshot.

This is a fail-open policy for mount isolation: a permission or platform incompatibility can reduce hiding, but must not result in a partially cleaned namespace being applied.

## Host regression coverage

\`tests/host/test_mountinfo.c\` covers backend-specific source aliases, KernelSU loop devices, super-option paths, escaped mount paths, mount-ID ordering, critical provider preservation, prefix-boundary false positives, malformed records, and invalid backend values.

The Android NDK CI matrix builds both KernelSU and APatch/Magisk daemon flavors. Host tests do not replace device validation; verify WebView provider startup, system file picker/DocumentsUI, and the system file manager on each supported ROM/root-manager combination before a release.

## Design references

The implementation combines ideas independently adapted from:

- [NyaZygisk](https://github.com/HSSkyBoy/NyaZygisk): backend-aware root mount identification and module mount selection.
- [YukiZygisk](https://github.com/Rouyashiki/YukiZygisk): planning before fork, namespace-fd pinning, and bounded helper lifecycle.
- [VexZygisk](https://github.com/LxyaoX/VexZygisk): detach-only cleanup and conservative handling of \`/product\`.
- [OnyxZygisk](https://github.com/OnyxZygisk/OnyxZygisk): root-source aliases and a cached clean namespace model.
- [Zygisk Next](https://github.com/Dr-TSNG/ZygiskNext): the existing specialization-time namespace switching contract.

No upstream implementation file is copied into this component.
