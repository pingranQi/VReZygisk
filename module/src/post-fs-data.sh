#!/system/bin/sh

set -e

MODDIR=${0%/*}
if [ "$ZYGISK_ENABLED" ]; then
  exit 0
fi

cd "$MODDIR"

if [ "$(which magisk)" ]; then
  for file in ../*; do
    if [ -d "$file" ] && [ -d "$file/zygisk" ] && ! [ -f "$file/disable" ]; then
      if [ -f "$file/post-fs-data.sh" ]; then
        cd "$file"
        log -p i -t "zygisk-sh" "Manually trigger post-fs-data.sh for $file"
        set +e
        sh "$(realpath ./post-fs-data.sh)"
        set -e
        cd "$MODDIR"
      fi
    fi
  done
fi

create_sys_perm() {
  mkdir -p "$1"
  chmod 555 "$1"
  chcon u:object_r:system_file:s0 "$1"
}

export TMP_PATH=/data/adb/rezygisk
rm -rf "$TMP_PATH"
create_sys_perm "$TMP_PATH"

cp "$MODDIR/module.prop.bak" "$MODDIR/module.prop"

# ARM64-only: never start a 32-bit or x86 monitor.
CPU_ABIS=$(getprop ro.product.cpu.abilist)
case ",$CPU_ABIS," in
  *,arm64-v8a,*) ;;
  *) log -p e -t "rezygisk" "arm64-v8a is unavailable; monitor not started"; exit 0 ;;
esac

"$MODDIR/bin/zygisk-ptrace64" monitor &
exit 0
