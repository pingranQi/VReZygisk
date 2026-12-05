/* Host tests for the shared mountinfo parser and root-trace selector. */
#include <stdio.h>
#include <string.h>

#include "../../loader/src/include/root_mounts.h"

static int failures;

#define CHECK(expr, message) do { \
  if (!(expr)) { \
    fprintf(stderr, "FAIL: %s\n", message); \
    ++failures; \
  } \
} while (0)

static void test_mountinfo_parser(void) {
  char line[] =
      "41 1 0:52 /adb/modules/sample\\040module "
      "/data/adb/modules/sample\\040module rw shared:1 "
      "- overlay /dev/block/loop12 rw,lowerdir=/data/adb/modules/sample";
  struct root_mount_entry entry;
  CHECK(root_mount_parse_line(line, &entry), "parse valid mountinfo line");
  if (entry.target != NULL) {
    root_mount_unescape(entry.root);
    root_mount_unescape(entry.target);
    CHECK(strcmp(entry.root, "/adb/modules/sample module") == 0,
          "decode escaped mount root");
    CHECK(strcmp(entry.target, "/data/adb/modules/sample module") == 0,
          "decode escaped mount target");
    CHECK(strcmp(entry.source, "/dev/block/loop12") == 0,
          "parse mount source");
    CHECK(strstr(entry.super_options, "lowerdir=") != NULL,
          "parse super options");
  }

  char malformed[] = "not a mountinfo record";
  CHECK(!root_mount_parse_line(malformed, &entry), "reject malformed mountinfo");
}

static void test_path_boundaries(void) {
  CHECK(root_mount_path_at_or_under("/data/adb/modules", ROOT_MODULES_DIR),
        "exact modules path matches");
  CHECK(root_mount_path_at_or_under("/data/adb/modules/zygisk/system",
                                    ROOT_MODULES_DIR),
        "child of modules path matches");
  CHECK(!root_mount_path_at_or_under("/data/adb/modules_extra",
                                     ROOT_MODULES_DIR),
        "modules sibling must not match");
  CHECK(root_mount_path_at_or_under("/adb/modules/zygisk",
                                    ROOT_MODULES_ROOT),
        "module mount root matches");
  CHECK(!root_mount_path_at_or_under("/adb/modules_backup",
                                     ROOT_MODULES_ROOT),
        "module root sibling must not match");
}

static void test_root_source_selection(void) {
  struct root_mount_entry entry = {
    .id = 50,
    .root = "/framework",
    .target = "/system/framework",
    .source = "APatch",
    .super_options = "rw"
  };
  CHECK(root_mount_carries_trace(&entry, NULL),
        "APatch overlay on system path matches");

  entry.source = "kpatch";
  CHECK(root_mount_carries_trace(&entry, NULL),
        "kpatch overlay matches");

  entry.source = "magisk";
  CHECK(root_mount_carries_trace(&entry, NULL),
        "Magisk overlay matches");

  entry.source = "KSU";
  CHECK(root_mount_carries_trace(&entry, NULL),
        "KernelSU overlay matches");

  entry.source = "overlay";
  entry.super_options = "rw,lowerdir=/data/adb/modules/example/system";
  CHECK(root_mount_carries_trace(&entry, NULL),
        "overlay super options identify module backing");

  entry.super_options = "rw,lowerdir=/data/adb/modules_extra/example";
  entry.target = "/data/adb/modules_extra";
  CHECK(!root_mount_carries_trace(&entry, NULL),
        "module sibling in target and super options must not match");
}

static void test_loop_source(void) {
  CHECK(root_mount_is_module_loop("/data/adb/modules", "/dev/block/loop12"),
        "recognize KernelSU module loop source");
  CHECK(!root_mount_is_module_loop("/data/adb/modules_extra",
                                   "/dev/block/loop12"),
        "do not recognize sibling directory as module loop");
  struct root_mount_entry entry = {
    .id = 9,
    .root = "/",
    .target = "/mnt/overlay",
    .source = "/dev/block/loop12",
    .super_options = "rw"
  };
  CHECK(root_mount_carries_trace(&entry, "/dev/block/loop12"),
        "match mounts sharing the module loop source");
}

int main(void) {
  test_mountinfo_parser();
  test_path_boundaries();
  test_root_source_selection();
  test_loop_source();
  if (failures != 0) {
    fprintf(stderr, "%d mount test(s) failed\n", failures);
    return 1;
  }
  puts("mount selection tests passed");
  return 0;
}
