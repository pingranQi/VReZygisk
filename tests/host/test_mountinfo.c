/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include "mountinfo.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

int main(void) {
  const char sample[] =
      "18 1 254:0 / / ro,relatime shared:1 - ext4 /dev/block/dm-0 ro,seclabel\n"
      "25 18 254:1 / /system ro,relatime shared:2 - ext4 /dev/block/dm-1 ro\n"
      "30 18 7:0 / /apex/com.android.art ro,nodev shared:3 - ext4 /dev/block/loop0 ro\n"
      "40 18 7:12 / /data/adb/modules rw,relatime shared:4 - ext4 /dev/block/loop12 rw\n"
      "45 25 0:50 / /system/bin/su ro,relatime shared:5 - tmpfs KSU rw\n"
      "52 25 0:52 / /vendor/bin/tool ro,relatime shared:7 - tmpfs kpatch ro\n"
      "55 25 0:53 / /product ro,relatime shared:8 - tmpfs APatch ro\n"
      "58 25 0:54 / /system_ext/bin/m ro,relatime shared:9 - tmpfs magisk ro\n"
      "64 25 7:12 /mod_a/file /system/etc/mod_a.conf ro,relatime shared:11 - ext4 /dev/block/loop12 ro\n"
      "70 25 254:2 /adb/modules/foo/bar /system/app/Foo\\040App ro,relatime shared:12 - f2fs /dev/block/dm-2 rw\n"
      "75 25 0:60 / /system/fonts ro,relatime shared:13 - overlay overlay ro,lowerdir=/data/adb/modules/font/system/fonts:/system/fonts\n"
      "80 18 254:2 /data/adb/ksu /data/adb/ksu rw,relatime shared:14 - f2fs /dev/block/dm-2 rw\n"
      "90 18 0:70 / /storage/emulated rw,nosuid,nodev master:15 - fuse /dev/fuse rw\n";

  struct rz_mount_plan plan;
  assert(rz_mount_plan_parse(sample, sizeof(sample) - 1, &plan));
  const char *expected[] = {
      "/data/adb/ksu", "/system/fonts", "/system/app/Foo App",
      "/system/etc/mod_a.conf", "/system_ext/bin/m", "/product",
      "/vendor/bin/tool", "/system/bin/su", "/data/adb/modules"
  };
  assert(plan.count == sizeof(expected) / sizeof(expected[0]));
  assert(plan.has_critical_mount);
  assert(plan.critical_count == 2);
  assert(plan.targets[1].critical);
  assert(plan.targets[5].critical);
  for (size_t i = 0; i < plan.count; ++i)
    assert(strcmp(plan.targets[i].path, expected[i]) == 0);
  assert(plan.targets[0].mount_id == 80);
  assert(plan.targets[8].mount_id == 40);
  rz_mount_plan_destroy(&plan);

  const char clean[] =
      "18 1 254:0 / / ro,relatime shared:1 - ext4 /dev/block/dm-0 ro\n"
      "30 18 7:0 / /apex/com.android.art ro,nodev shared:3 - ext4 /dev/block/loop0 ro\n"
      "90 18 0:70 / /storage/emulated rw,nosuid,nodev master:15 - fuse /dev/fuse rw\n";
  assert(rz_mount_plan_parse(clean, sizeof(clean) - 1, &plan));
  assert(plan.count == 0);
  assert(!plan.has_critical_mount);
  rz_mount_plan_destroy(&plan);

  const char malformed[] = "not a valid mountinfo row\n";
  assert(!rz_mount_plan_parse(malformed, sizeof(malformed) - 1, &plan));

  puts("PASS: mountinfo parsing, root-source selection, ordering and escapes");
  return 0;
}
