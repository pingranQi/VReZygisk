# Revert-only mount restoration

## Behavior

Denylisted application processes now use an in-place mount restoration pass before
Zygisk module \`pre_app_specialize\` callbacks. The pass is executed in the
forked application process, not in the long-lived zygote:

1. Read \`/proc/self/mountinfo\` and build a bounded, validated restore plan.
2. Identify only root/module traces: module-store mount targets, \`/adb/modules\`
   mount roots, known root implementation sources, the exact KernelSU module
   loop source, and overlay super-options that explicitly reference a module
   directory.
3. Refuse the in-place path when a selected target is exactly \`/product\`.
4. Pin the original mount namespace, call \`unshare(CLONE_NEWNS)\`, then detach
   selected mounts with \`MNT_DETACH\` in descending mount-ID order.
5. Re-read mountinfo and verify that no selected root/module traces remain.
6. Refresh bionic's \`/proc/self/mounts\` parser buffer before the application
   can observe the inherited stale line.
7. If any step fails, attempt to re-enter the pinned original namespace and
   use the existing cached clean namespace as the compatibility fallback.

The daemon's clean-namespace builder uses the same selector and detach verifier.
It fails closed if mountinfo cannot be parsed, a \`/product\` root trace is
selected, \`unshare\` fails, or any detach/verification step fails.

## Selection boundaries

The selector intentionally does **not** treat every path under \`/data/adb/\` as
a root mount. It uses path-component boundaries for \`/data/adb/modules\` and
\`/adb/modules\`, preventing sibling paths such as \`/data/adb/modules_extra\`
from matching. Overlay super-options are matched only when a module directory
is a complete path component.

Mount targets are decoded from mountinfo octal escapes before calling
\`umount2\`. A malformed record, conflicting module-store loop sources, invalid
escaped NUL, allocation failure, or oversized mountinfo snapshot aborts the
operation and selects the fallback path.

## Lifecycle and scope

- Denylist and \`FORCE_DENYLIST_UNMOUNT\` continue to take effect during
  \`pre_app_specialize\`, before third-party module callbacks.
- Module callbacks still run after the mount operation, so their intentional
  mount changes are not overwritten.
- Non-denylisted first-started processes still seed the cached clean namespace
  for fallback compatibility.
- The process-local revert does not change the zygote's mount tree.
- \`MNT_DETACH\` is used deliberately; it detaches the mount from the process
  namespace without forcing teardown of filesystem objects still referenced
  elsewhere.

## Validation

Host regression tests cover mountinfo parsing, exact source and path matching,
loop-source discovery, escaped paths, super-options, descending mount-ID
ordering, \`/product\` protection, malformed input, and clean mount tables.

The Android CI matrix builds both KernelSU and APatch variants. Device-level
validation remains necessary for SELinux policy differences and vendor-specific
mount propagation behavior.
