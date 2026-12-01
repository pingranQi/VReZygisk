#!/system/bin/sh
# KernelSU LKM late-load entry.
# post-fs-data has already passed when KSU is injected into a live kernel.
# Reuse the normal bootstrap so both paths share the same idempotence checks.

set -eu

MODDIR=/data/adb/modules/rezygisk
if [ ! -x "$MODDIR/post-fs-data.sh" ]; then
  log -p e -t "rezygisk" "late-load: module bootstrap is missing: $MODDIR/post-fs-data.sh"
  exit 1
fi

exec /system/bin/sh "$MODDIR/post-fs-data.sh" late-load
