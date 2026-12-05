#include "../../zygiskd/src/mountinfo.h"

#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>

static void test_kernelsu_selection_and_order(void) {
  static const char sample[] =
      "18 1 254:0 / / rw - ext4 /dev/block/dm-0 rw\n"
      "40 18 7:12 / /data/adb/modules rw - ext4 /dev/block/loop12 rw\n"
      "45 18 0:50 / /system/bin/su ro - tmpfs KSU ro\n"
      "52 18 0:52 / /vendor/etc/tool ro - tmpfs kpatch ro\n"
      "64 18 7:12 /mod_a/file /system/etc/mod_a.conf ro - ext4 /dev/block/loop12 ro\n"
      "70 18 0:70 /adb/modules/foo /system/etc/foo ro - overlay overlay rw,lowerdir=/system/etc/foo\n"
      "75 18 0:75 / /system/etc/bar ro - overlay overlay rw,lowerdir=/data/adb/modules/font/system/etc/bar\n"
      "80 18 0:80 / /product ro - tmpfs KSU ro\n"
      "85 18 0:85 / /data/adb/modules2 ro - tmpfs unrelated ro\n"
      "86 18 0:86 /adb/modulesx /system/etc/not-root ro - ext4 /dev/block/dm-1 ro\n"
      "90 18 0:90 / /system/app/DocumentsUI ro - tmpfs KSU ro\n"
      "91 18 0:91 / /system/overlay/FrameworksRes.apk ro - tmpfs KSU ro\n"
      "92 18 0:92 / /system/fonts/Roboto-Regular.ttf ro - tmpfs KSU ro\n"
      "93 18 0:93 / /system/lib64/libandroid_runtime.so ro - tmpfs KSU ro\n";
  struct rz_mount_plan plan;
  assert(rz_mount_plan_build(sample, sizeof(sample) - 1U,
                             RZ_MOUNT_ROOT_KSU, &plan) == 0);
  const char *const expected[] = {
      "/system/etc/bar",
      "/system/etc/foo",
      "/system/etc/mod_a.conf",
      "/system/bin/su",
      "/data/adb/modules"
  };
  assert(plan.count == sizeof(expected) / sizeof(expected[0]));
  for (size_t i = 0; i < plan.count; ++i)
    assert(strcmp(plan.targets[i].path, expected[i]) == 0);
  assert(plan.targets[0].mount_id == 75U);
  assert(plan.protected_count == 5U);
  rz_mount_plan_destroy(&plan);
}

static void test_root_source_aliases(void) {
  static const char sample[] =
      "1 0 8:1 / / rw - ext4 /dev/block/dm-0 rw\n"
      "20 1 0:20 / /system/bin/apatch ro - tmpfs APatch ro\n"
      "21 1 0:21 / /system/bin/kpatch ro - tmpfs kpatch ro\n"
      "22 1 0:22 / /system/bin/magisk ro - tmpfs magisk ro\n"
      "23 1 0:23 / /system/bin/worker ro - tmpfs worker ro\n";
  struct rz_mount_plan plan;

  assert(rz_mount_plan_build(sample, sizeof(sample) - 1U,
                             RZ_MOUNT_ROOT_APATCH, &plan) == 0);
  assert(plan.count == 2U);
  assert(strcmp(plan.targets[0].path, "/system/bin/kpatch") == 0);
  assert(strcmp(plan.targets[1].path, "/system/bin/apatch") == 0);
  rz_mount_plan_destroy(&plan);

  assert(rz_mount_plan_build(sample, sizeof(sample) - 1U,
                             RZ_MOUNT_ROOT_MAGISK, &plan) == 0);
  assert(plan.count == 2U);
  assert(strcmp(plan.targets[0].path, "/system/bin/worker") == 0);
  assert(strcmp(plan.targets[1].path, "/system/bin/magisk") == 0);
  rz_mount_plan_destroy(&plan);
}

static void test_escaped_paths_and_critical_provider_roots(void) {
  static const char sample[] =
      "1 0 8:1 / / rw - ext4 /dev/block/dm-0 rw\n"
      "30 1 0:30 / /system/app/Foo\\040App.apk ro - tmpfs magisk ro\n"
      "31 1 0:31 / /apex/com.android.webview ro - tmpfs magisk ro\n"
      "32 1 0:32 / /system/etc/hosts ro - tmpfs magisk ro\n";
  struct rz_mount_plan plan;
  assert(rz_mount_plan_build(sample, sizeof(sample) - 1U,
                             RZ_MOUNT_ROOT_MAGISK, &plan) == 0);
  assert(plan.count == 1U);
  assert(strcmp(plan.targets[0].path, "/system/etc/hosts") == 0);
  assert(plan.protected_count == 2U);
  rz_mount_plan_destroy(&plan);
}

static void test_bad_input_is_rejected_atomically(void) {
  static const char malformed[] =
      "1 0 8:1 / / rw - ext4 /dev/block/dm-0 rw\n"
      "not-a-valid-mountinfo-line\n";
  struct rz_mount_plan plan;
  errno = 0;
  assert(rz_mount_plan_build(malformed, sizeof(malformed) - 1U,
                             RZ_MOUNT_ROOT_KSU, &plan) == -1);
  assert(errno == EINVAL);
  assert(plan.targets == NULL);
  assert(plan.count == 0U);
}

static void test_invalid_root_kind_is_rejected(void) {
  static const char sample[] =
      "1 0 8:1 / / rw - ext4 /dev/block/dm-0 rw\n";
  struct rz_mount_plan plan;
  errno = 0;
  assert(rz_mount_plan_build(sample, sizeof(sample) - 1U,
                             (enum rz_mount_root_kind)99, &plan) == -1);
  assert(errno == EINVAL);
}

int main(void) {
  test_kernelsu_selection_and_order();
  test_root_source_aliases();
  test_escaped_paths_and_critical_provider_roots();
  test_bad_input_is_rejected_atomically();
  test_invalid_root_kind_is_rejected();
  puts("PASS: mountinfo parsing, selection, critical-path protection");
  return 0;
}
