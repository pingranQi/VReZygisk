#include <errno.h>
#include <mntent.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <fcntl.h>
#include <sched.h>
#include <sys/mount.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <unistd.h>

#include "logging.h"
#include "mounts.h"
#include "root_mounts.h"

struct mount_target {
  unsigned int id;
  char *path;
};

struct mount_targets {
  struct mount_target *items;
  size_t length;
  size_t capacity;
};

static void mount_targets_free(struct mount_targets *targets) {
  for (size_t i = 0; i < targets->length; ++i) free(targets->items[i].path);
  free(targets->items);
  memset(targets, 0, sizeof(*targets));
}

static bool mount_targets_push(struct mount_targets *targets, unsigned int id,
                               const char *encoded_path) {
  if (targets->length == targets->capacity) {
    size_t capacity = targets->capacity == 0 ? 16 : targets->capacity * 2;
    if (capacity < targets->capacity ||
        capacity > SIZE_MAX / sizeof(*targets->items)) {
      errno = EOVERFLOW;
      return false;
    }
    struct mount_target *items =
        realloc(targets->items, capacity * sizeof(*targets->items));
    if (items == NULL) return false;
    targets->items = items;
    targets->capacity = capacity;
  }

  char *path = strdup(encoded_path);
  if (path == NULL) return false;
  root_mount_unescape(path);
  if (path[0] != '/') {
    free(path);
    errno = EINVAL;
    return false;
  }

  targets->items[targets->length++] = (struct mount_target){ .id = id, .path = path };
  return true;
}

static bool read_root_mount_targets(struct mount_targets *targets,
                                    bool *has_product_mount) {
  FILE *file = fopen("/proc/self/mountinfo", "re");
  if (file == NULL) {
    PLOGE("open /proc/self/mountinfo");
    return false;
  }

  char *line = NULL;
  size_t capacity = 0;
  bool ok = true;
  bool has_parsed_entry = false;
  char *ksu_loop_source = NULL;
  struct mount_targets selected = { 0 };

  /* First pass: discover the module loop source independent of mount order. */
  for (;;) {
    errno = 0;
    ssize_t length = getline(&line, &capacity, file);
    if (length < 0) {
      if (ferror(file)) {
        PLOGE("read /proc/self/mountinfo");
        ok = false;
      }
      break;
    }

    struct root_mount_entry entry;
    if (!root_mount_parse_line(line, &entry)) {
      LOGE("Malformed mountinfo record; refusing partial cleanup");
      ok = false;
      break;
    }
    has_parsed_entry = true;
    root_mount_unescape(entry.target);

    if (ksu_loop_source == NULL &&
        root_mount_is_module_loop(entry.target, entry.source)) {
      ksu_loop_source = strdup(entry.source);
      if (ksu_loop_source == NULL) {
        PLOGE("copy KernelSU loop source");
        ok = false;
        break;
      }
    }
  }

  if (!has_parsed_entry) {
    LOGE("mountinfo contained no valid records");
    ok = false;
  }

  /* Second pass: select traces after the optional KSU source is known. */
  if (ok && fseek(file, 0, SEEK_SET) != 0) {
    PLOGE("rewind /proc/self/mountinfo");
    ok = false;
  }

  while (ok) {
    errno = 0;
    ssize_t length = getline(&line, &capacity, file);
    if (length < 0) {
      if (ferror(file)) {
        PLOGE("read /proc/self/mountinfo during selection");
        ok = false;
      }
      break;
    }

    struct root_mount_entry entry;
    if (!root_mount_parse_line(line, &entry)) {
      LOGE("Malformed mountinfo record during selection");
      ok = false;
      break;
    }
    root_mount_unescape(entry.root);
    root_mount_unescape(entry.target);

    if (!root_mount_carries_trace(&entry, ksu_loop_source)) continue;

    if (strcmp(entry.target, "/product") == 0) *has_product_mount = true;
    if (!mount_targets_push(&selected, entry.id, entry.target)) {
      PLOGE("append mount target");
      ok = false;
      break;
    }
  }

  free(ksu_loop_source);
  free(line);
  fclose(file);

  if (!ok) {
    mount_targets_free(&selected);
    return false;
  }

  *targets = selected;
  return true;
}

static int compare_mount_id_descending(const void *left, const void *right) {
  const struct mount_target *a = left;
  const struct mount_target *b = right;
  if (a->id == b->id) return 0;
  return a->id > b->id ? -1 : 1;
}

bool mount_revert_mode_enabled(void) {
  static int enabled = -1;
  if (enabled != -1) return enabled == 1;

  struct stat st;
  const bool requested =
      stat("/data/adb/rezygisk/enable-revert", &st) == 0 ||
      stat("/data/adb/modules/rezygisk/enable-revert", &st) == 0;
  const bool forced_clean = mount_force_clean_namespace();
  enabled = requested && !forced_clean ? 1 : 0;
  return enabled == 1;
}

bool mount_force_clean_namespace(void) {
  static int forced = -1;
  if (forced != -1) return forced == 1;

  struct stat st;
  forced =
      stat("/data/adb/rezygisk/disable-revert", &st) == 0 ||
      stat("/data/adb/modules/rezygisk/disable-revert", &st) == 0;
  return forced == 1;
}

bool revert_root_mounts_here(void) {
  /* Never let mount propagation leak a child namespace change back to zygote. */
  if (unshare(CLONE_NEWNS) == -1) {
    PLOGE("unshare(CLONE_NEWNS)");
    return false;
  }
  if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) == -1) {
    PLOGE("make mount namespace private");
    return false;
  }

  struct mount_targets targets = { 0 };
  bool has_product_mount = false;
  if (!read_root_mount_targets(&targets, &has_product_mount)) {
    mount_targets_free(&targets);
    return false;
  }

  /* Some ROMs attach zygote resources directly at /product. Use clean-ns fallback. */
  if (has_product_mount) {
    LOGW("Refusing in-place revert because an exact /product root mount is present");
    mount_targets_free(&targets);
    return false;
  }

  if (targets.length > 1)
    qsort(targets.items, targets.length, sizeof(*targets.items),
          compare_mount_id_descending);

  bool complete = true;
  for (size_t i = 0; i < targets.length; ++i) {
    const struct mount_target *target = &targets.items[i];
    if (umount2(target->path, MNT_DETACH) == 0) {
      LOGD("Detached root mount %s (mount id %u)", target->path, target->id);
      continue;
    }
    PLOGE("detach root mount %s (mount id %u)", target->path, target->id);
    complete = false;
  }

  LOGD("Root mount revert: %zu target(s), complete=%d",
       targets.length, complete ? 1 : 0);
  mount_targets_free(&targets);
  return complete;
}

bool refresh_mount_line(void) {
  FILE *mounts = setmntent("/proc/self/mounts", "r");
  if (mounts == NULL) {
    PLOGE("open /proc/self/mounts");
    return false;
  }

  size_t lines = 0;
  while (getmntent(mounts) != NULL) ++lines;
  endmntent(mounts);

  if (lines == 0) {
    LOGE("/proc/self/mounts returned no entries");
    return false;
  }
  return true;
}
