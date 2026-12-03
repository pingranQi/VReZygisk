#!/system/bin/sh

set -eu

MODDIR=${0%/*}
if [ "${ZYGISK_ENABLED:-}" ]; then
  exit 0
fi

cd "$MODDIR"

# Preserve Treat Wheel settings across module updates.
TW_CONFIG_DIR=/data/adb/treat_wheel
mkdir -p "$TW_CONFIG_DIR"
if [ ! -f "$TW_CONFIG_DIR/state" ] && [ -f "$MODDIR/treat_wheel/state" ]; then
  cp "$MODDIR/treat_wheel/state" "$TW_CONFIG_DIR/state"
fi
chmod 600 "$TW_CONFIG_DIR/state" 2>/dev/null || true


# Magisk compatibility: trigger classic Zygisk module lifecycle scripts.
if [ -n "$(which magisk 2>/dev/null || true)" ]; then
  for file in ../*; do
    if [ -d "$file" ] && [ -d "$file/zygisk" ] && [ ! -f "$file/disable" ]; then
      if [ -f "$file/post-fs-data.sh" ]; then
        cd "$file"
        log -p i -t "zygisk-sh" "Manually trigger post-fs-data.sh for $file"
        sh "$(realpath ./post-fs-data.sh)" || true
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

# Do not tear down sockets owned by a monitor surviving a KernelSU soft reboot.
# pidof catches the exec'd monitor; TracerPid catches the small pre-exec window.
have_monitor=0
init_tracer="$(awk '/^TracerPid:/{print $2; exit}' /proc/1/status 2>/dev/null || true)"
if [ -n "$init_tracer" ] && [ "$init_tracer" != "0" ]; then
  have_monitor=1
fi
if pidof zygisk-ptrace64 >/dev/null 2>&1; then
  have_monitor=1
fi

if [ "$have_monitor" = "1" ]; then
  log -p i -t "rezygisk" "Monitor already owns init; preserving the active session"
  exit 0
fi

rm -rf "$TMP_PATH"
create_sys_perm "$TMP_PATH" || {
  log -p e -t "rezygisk" "Unable to prepare $TMP_PATH"
  exit 1
}

# Clear status left by the previous boot before the monitor redraws it.
if [ -f "$MODDIR/module.prop.bak" ]; then
  cp "$MODDIR/module.prop.bak" "$MODDIR/module.prop"
fi

CPU_ABIS="$(getprop ro.product.cpu.abilist)"
case ",$CPU_ABIS," in
  *,arm64-v8a,*) ;;
  *) log -p e -t "rezygisk" "arm64-v8a is unavailable; monitor not started"; exit 0 ;;
esac

log -p i -t "rezygisk" "Starting ARM64 ptrace monitor ($*)"
"$MODDIR/bin/zygisk-ptrace64" monitor &
exit 0
