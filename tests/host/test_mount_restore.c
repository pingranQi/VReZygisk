/* SPDX-License-Identifier: GPL-3.0-or-later */
/* /data/adb/modules/rezygisk/tests/host/test_mount_restore.c */
#include "mount_restore.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void test_root_trace_selection_and_order(void) {
  const char sample[] =
      "18 1 254:0 / / ro,relatime shared:1 - ext4 /dev/block/dm-0 ro\n"
      "25 18 254:1 / /system ro,relatime shared:2 - ext4 /dev/block/dm-1 ro\n"
      "30 18 7:0 / /apex/com.android.art ro,nodev shared:3 - ext4 /dev/block/loop0 ro\n"
      "40 18 7:12 / /data/adb/modules rw,relatime shared:4 - ext4 /dev/block/loop12 rw\n"
      "45 25 0:50 / /system/bin/su ro,relatime shared:5 - tmpfs KSU rw\n"
      "52 25 0:52 / /vendor/bin/tool ro,relatime shared:7 - tmpfs kpatch ro\n"
      "55 25 0:53 / /product/etc/conf ro,relatime shared:8 - tmpfs APatch ro\n"
      "58 25 0:54 / /system_ext/bin/m ro,relatime shared:9 - tmpfs magisk ro\n"
      "60 25 0:55 / /system/bin/worker ro,relatime shared:10 - tmpfs worker ro\n"
      "64 25 7:12 /mod_a/file /system/etc/mod_a.conf ro,relatime shared:11 - ext4 /dev/block/loop12 ro\n"
      "70 25 254:2 /adb/modules/foo/bar /system/app/Foo\\040App ro,relatime shared:12 - f2fs /dev/block/dm-2 rw\n"
      "75 25 0:60 / /system/fonts ro,relatime shared:13 - overlay overlay ro,lowerdir=/data/adb/modules/font/system/fonts:/system/fonts\n"
      "80 18 254:2 / /data/adb/modules_extra rw,relatime shared:14 - f2fs /dev/block/dm-2 rw\n"
      "81 18 254:2 /adb/modules_extra /system/etc/not-a-module ro,relatime shared:15 - ext4 /dev/block/dm-2 ro\n"
      "82 18 0:61 / /system/etc/not-a-module2 ro,relatime shared:16 - overlay overlay ro,lowerdir=/data/adb/modules_extra/x:/system/etc\n";

  struct rz_mount_restore_plan plan = {0};
  assert(rz_mount_restore_collect(sample, sizeof(sample) - 1U, &plan));
  assert(plan.count == 9U);

  const uint64_t expected_ids[] = {75, 70, 64, 60, 58, 55, 52, 45, 40};
  const char *expected_paths[] = {
      "/system/fonts",
      "/system/app/Foo App",
      "/system/etc/mod_a.conf",
      "/system/bin/worker",
      "/system_ext/bin/m",
      "/product/etc/conf",
      "/vendor/bin/tool",
      "/system/bin/su",
      "/data/adb/modules",
  };

  for (size_t i = 0; i < plan.count; ++i) {
    assert(plan.targets[i].mount_id == expected_ids[i]);
    assert(strcmp(plan.targets[i].path, expected_paths[i]) == 0);
  }

  assert(!rz_mount_restore_plan_has_product_target(&plan));
  rz_mount_restore_plan_destroy(&plan);
  assert(plan.targets == NULL);
  assert(plan.count == 0U);
}

static void test_clean_mount_table(void) {
  const char sample[] =
      "18 1 254:0 / / ro,relatime shared:1 - ext4 /dev/block/dm-0 ro\n"
      "25 18 254:1 / /system ro,relatime shared:2 - ext4 /dev/block/dm-1 ro\n"
      "30 18 7:0 / /apex/com.android.art ro,nodev shared:3 - ext4 /dev/block/loop0 ro\n"
      "90 18 0:70 / /storage/emulated rw,nosuid,nodev master:15 - fuse /dev/fuse rw\n";

  struct rz_mount_restore_plan plan = {0};
  assert(rz_mount_restore_collect(sample, sizeof(sample) - 1U, &plan));
  assert(plan.count == 0U);
  assert(!rz_mount_restore_plan_has_product_target(&plan));
  rz_mount_restore_plan_destroy(&plan);
}

static void test_product_exact_match(void) {
  const char sample[] =
      "100 1 0:50 / /product ro,relatime shared:1 - tmpfs APatch rw\n"
      "101 1 0:51 / /product_extra ro,relatime shared:2 - tmpfs APatch rw\n";

  struct rz_mount_restore_plan plan = {0};
  assert(rz_mount_restore_collect(sample, sizeof(sample) - 1U, &plan));
  assert(plan.count == 2U);
  assert(rz_mount_restore_plan_has_product_target(&plan));
  assert(strcmp(plan.targets[0].path, "/product_extra") == 0);
  assert(strcmp(plan.targets[1].path, "/product") == 0);
  rz_mount_restore_plan_destroy(&plan);
}

static void test_malformed_input_fails_closed(void) {
  const char malformed[] =
      "18 1 254:0 / / ro,relatime shared:1 - ext4 /dev/block/dm-0 ro\n"
      "not-a-valid-mountinfo-record\n";

  struct rz_mount_restore_plan plan = {0};
  assert(!rz_mount_restore_collect(malformed, sizeof(malformed) - 1U, &plan));
  assert(plan.targets == NULL);
  assert(plan.count == 0U);
}

static void test_empty_input_fails_closed(void) {
  struct rz_mount_restore_plan plan = {0};
  assert(!rz_mount_restore_collect("", 0, &plan));
  assert(plan.targets == NULL);
  assert(plan.count == 0U);
}

static void test_conflicting_loop_sources_fail_closed(void) {
  const char sample[] =
      "40 18 7:12 / /data/adb/modules rw - ext4 /dev/block/loop12 rw\n"
      "41 18 7:13 / /data/adb/modules rw - ext4 /dev/block/loop13 rw\n";

  struct rz_mount_restore_plan plan = {0};
  assert(!rz_mount_restore_collect(sample, sizeof(sample) - 1U, &plan));
  assert(plan.targets == NULL);
  assert(plan.count == 0U);
}

static void test_escaped_nul_path_fails_closed(void) {
  const char sample[] =
      "70 25 254:2 /adb/modules/foo /system/etc/foo\\000bar ro - f2fs /dev/block/dm-2 rw\n";

  struct rz_mount_restore_plan plan = {0};
  assert(!rz_mount_restore_collect(sample, sizeof(sample) - 1U, &plan));
  assert(plan.targets == NULL);
  assert(plan.count == 0U);
}

int main(void) {
  test_root_trace_selection_and_order();
  test_clean_mount_table();
  test_product_exact_match();
  test_malformed_input_fails_closed();
  test_empty_input_fails_closed();
  test_conflicting_loop_sources_fail_closed();
  test_escaped_nul_path_fails_closed();

  puts("PASS: revert-only mount restoration parser");
  return 0;
}
