# shellcheck disable=SC2034
SKIPUNZIP=1

DEBUG=@DEBUG@
MIN_KSU_VERSION=@MIN_KSU_VERSION@
MIN_KSUD_VERSION=@MIN_KSUD_VERSION@
MIN_MAGISK_VERSION=@MIN_MAGISK_VERSION@
MIN_APATCH_VERSION=@MIN_APATCH_VERSION@

if [ "$BOOTMODE" ] && [ "$KSU" ]; then
  ui_print "- Installing from KernelSU app"
  ui_print "- KernelSU version: $KSU_KERNEL_VER_CODE (kernel) + $KSU_VER_CODE (ksud)"
  if ! [ "$KSU_KERNEL_VER_CODE" ] || [ "$KSU_KERNEL_VER_CODE" -lt "$MIN_KSU_VERSION" ]; then
    abort "! KernelSU version is too old; update KernelSU."
  fi
  if ! [ "$KSU_VER_CODE" ] || [ "$KSU_VER_CODE" -lt "$MIN_KSUD_VERSION" ]; then
    abort "! ksud version is too old; update KernelSU Manager."
  fi
  if [ "$(which magisk)" ]; then
    abort "! Multiple root implementations are not supported; uninstall Magisk first."
  fi
elif [ "$BOOTMODE" ] && [ "$APATCH" ]; then
  ui_print "- Installing from APatch app"
  if ! [ "$APATCH_VER_CODE" ] || [ "$APATCH_VER_CODE" -lt "$MIN_APATCH_VERSION" ]; then
    abort "! APatch version is too old; update APatch."
  fi
elif [ "$BOOTMODE" ] && [ "$MAGISK_VER_CODE" ]; then
  ui_print "- Installing from Magisk app"
  if [ "$MAGISK_VER_CODE" -lt "$MIN_MAGISK_VERSION" ]; then
    abort "! Magisk version is too old; update Magisk."
  fi
else
  abort "! Install from KernelSU, APatch or Magisk app; recovery installation is unsupported."
fi

VERSION=$(grep_prop version "${TMPDIR}/module.prop")
ui_print "- Installing ReZygisk $VERSION"

if [ "$API" -lt 25 ]; then
  abort "! Unsupported SDK: $API (minimum Android 7.1 / API 25)"
fi
ui_print "- Device SDK: $API"

# This build intentionally supports only the 64-bit ARM ABI.
if [ "$ARCH" != "arm64" ]; then
  abort "! Unsupported architecture: $ARCH; this package requires arm64-v8a."
fi

CPU_ABIS=$(getprop ro.product.cpu.abilist)
case ",$CPU_ABIS," in
  *,arm64-v8a,*) ;;
  *) abort "! Device does not advertise arm64-v8a in ro.product.cpu.abilist." ;;
esac

ui_print "- Device ABI: arm64-v8a"

ui_print "- Extracting installer verifier"
unzip -o "$ZIPFILE" 'verify.sh' -d "$TMPDIR" >&2
[ -f "$TMPDIR/verify.sh" ] || abort "! Unable to extract verify.sh"
. "$TMPDIR/verify.sh"

extract "$ZIPFILE" 'customize.sh' "$TMPDIR/.vunzip"
extract "$ZIPFILE" 'verify.sh' "$TMPDIR/.vunzip"
extract "$ZIPFILE" 'sepolicy.rule' "$TMPDIR"
extract "$ZIPFILE" 'module.prop' "$MODPATH"
extract "$ZIPFILE" 'post-fs-data.sh' "$MODPATH"
extract "$ZIPFILE" 'late-load.sh' "$TMPDIR"
extract "$ZIPFILE" 'service.sh' "$MODPATH"
extract "$ZIPFILE" 'uninstall.sh' "$MODPATH"
extract "$ZIPFILE" 'rezygisk.sh' "/data/adb/service.d/"

if [ "$KSU" ]; then
  # KernelSU LKM late-load runs after post-fs-data has already passed.
  mkdir -p /data/adb/late-load.d
  mv "$TMPDIR/late-load.sh" /data/adb/late-load.d/rezygisk.sh
  chmod 0755 /data/adb/late-load.d/rezygisk.sh
else
  # APatch and Magisk do not implement KernelSU's late-load.d stage.
  rm -f /data/adb/late-load.d/rezygisk.sh
fi

if [ "$KSU" ]; then
  ui_print "- Checking SELinux patches"
  check_sepolicy "$TMPDIR/sepolicy.rule" || abort "! Unable to apply SELinux patches."
fi

cp "$MODPATH/module.prop" "$MODPATH/module.prop.bak"
mv "$TMPDIR/sepolicy.rule" "$MODPATH"

mkdir -p "$MODPATH/bin" "$MODPATH/lib64"
extract "$ZIPFILE" 'bin/arm64-v8a/zygiskd' "$MODPATH/bin" true
mv "$MODPATH/bin/zygiskd" "$MODPATH/bin/zygiskd64"
extract "$ZIPFILE" 'lib/arm64-v8a/libzygisk.so' "$MODPATH/lib64" true
extract "$ZIPFILE" 'lib/arm64-v8a/libzygisk_ptrace.so' "$MODPATH/bin" true
mv "$MODPATH/bin/libzygisk_ptrace.so" "$MODPATH/bin/zygisk-ptrace64"

set_perm_recursive "$MODPATH/bin" 0 0 0755 0755
set_perm_recursive "$MODPATH/lib64" 0 0 0755 0644 u:object_r:system_lib_file:s0
chmod 0755 "/data/adb/service.d/rezygisk.sh"

if [ "$(getprop ro.maple.enable)" = "1" ]; then
  ui_print "- Disabling Huawei Maple compatibility mode"
  echo "ro.maple.enable=0" >> "$MODPATH/system.prop"
fi
