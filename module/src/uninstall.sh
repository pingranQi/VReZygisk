#!/system/bin/sh

set -e

export TMP_PATH=/data/adb/rezygisk
rm -rf "$TMP_PATH"
rm -rf /data/adb/treat_wheel

rm -f /data/adb/service.d/rezygisk.sh
rm -f /data/adb/late-load.d/rezygisk.sh

# INFO: Only removes if dir is empty
rmdir /data/adb/service.d

exit 0
