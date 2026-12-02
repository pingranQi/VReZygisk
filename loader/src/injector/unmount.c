#include <errno.h>
#include <mntent.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>

#include "daemon.h"
#include "logging.h"
#include "module.h"
#include "unmount.h"

#define MODULE_MOUNT_DIR "/data/adb/modules"
#define MODULE_MOUNT_ROOT "/adb/modules"
#define PRODUCT_MOUNT "/product"
#define MOUNT_FIELD_SIZE 4096
#define MOUNT_TYPE_SIZE 128

struct mount_target {
  unsigned int id;
  char *path;
};

struct mount_targets {
  struct mount_target *items;
  size_t count;
  size_t capacity;
};

static void mount_targets_free(struct mount_targets *list) {
  for (size_t i = 0; i < list->count; ++i) free(list->items[i].path);
  free(list->items);
  memset(list, 0, sizeof(*list));
}

static bool mount_targets_push(struct mount_targets *list, unsigned int id, const char *path) {
  if (list->count == list->capacity) {
    size_t next = list->capacity ? list->capacity * 2 : 16;
    if (next < list->capacity || next > SIZE_MAX / sizeof(*list->items)) return false;
    struct mount_target *grown = realloc(list->items, next * sizeof(*list->items));
    if (grown == NULL) return false;
    list->items = grown;
    list->capacity = next;
  }

  char *copy = strdup(path);
  if (copy == NULL) return false;
  list->items[list->count++] = (struct mount_target){ .id = id, .path = copy };
  return true;
}

static bool path_at_or_below(const char *path, const char *prefix) {
  size_t length = strlen(prefix);
  return strncmp(path, prefix, length) == 0 &&
         (path[length] == '\0' || path[length] == '/');
}

static bool root_source_matches(uint32_t flags, const char *source) {
  if ((flags & PROCESS_ROOT_IS_APATCH) &&
      (strcmp(source, "APatch") == 0 || strcmp(source, "kpatch") == 0))
    return true;
  if ((flags & PROCESS_ROOT_IS_KSU) && strcmp(source, "KSU") == 0)
    return true;
  if ((flags & PROCESS_ROOT_IS_MAGISK) && strcmp(source, "magisk") == 0)
    return true;
  return false;
}

static int compare_mount_id_desc(const void *left, const void *right) {
  const struct mount_target *a = left;
  const struct mount_target *b = right;
  if (a->id == b->id) return 0;
  return a->id > b->id ? -1 : 1;
}

/*
 * Parse mountinfo's fixed fields on both sides of " - ". The mount id is used
 * to detach stacked mounts from top to bottom; source/root/target are not
 * inferred from path names alone.
 */
static bool parse_mount_line(char *line, unsigned int *id,
                             char *root, char *target, char *source) {
  char *separator = strstr(line, " - ");
  if (separator == NULL) return false;
  *separator = '\0';

  if (sscanf(line, "%u %*u %*u:%*u %4095s %4095s", id, root, target) != 3)
    return false;

  char fs_type[MOUNT_TYPE_SIZE];
  return sscanf(separator + 3, "%127s %4095s", fs_type, source) == 2;
}

static bool mount_has_root_trace(const char *root, const char *target,
                                 const char *source, const char *loop_source,
                                 uint32_t flags) {
  if (path_at_or_below(root, MODULE_MOUNT_ROOT) ||
      path_at_or_below(target, MODULE_MOUNT_DIR) ||
      root_source_matches(flags, source))
    return true;

  return loop_source != NULL && strcmp(source, loop_source) == 0;
}

bool revert_mode_enabled(void) {
  static int cached = -1;
  if (cached < 0) {
    struct stat st;
    bool disabled = stat(TMP_PATH "/disable-revert", &st) == 0 ||
                    stat(MODULE_MOUNT_DIR "/rezygisk/disable-revert", &st) == 0;
    cached = disabled ? 0 : 1;
  }
  return cached == 1;
}

bool revert_root_traces_here(uint32_t info_flags) {
  FILE *file = fopen("/proc/self/mountinfo", "re");
  if (file == NULL) {
    PLOGE("open /proc/self/mountinfo");
    return false;
  }

  struct mount_targets traces = { 0 };
  char *line = NULL;
  size_t line_capacity = 0;
  size_t valid_lines = 0;
  bool parsed = true;
  char loop_source[MOUNT_FIELD_SIZE] = { 0 };

  /* First pass: identify the KernelSU module loop device, if present. */
  while (getline(&line, &line_capacity, file) != -1) {
    unsigned int id = 0;
    char root[MOUNT_FIELD_SIZE] = { 0 };
    char target[MOUNT_FIELD_SIZE] = { 0 };
    char source[MOUNT_FIELD_SIZE] = { 0 };
    if (!parse_mount_line(line, &id, root, target, source)) continue;
    valid_lines++;

    if ((info_flags & PROCESS_ROOT_IS_KERNELSU) &&
        strcmp(target, MODULE_MOUNT_DIR) == 0 &&
        strncmp(source, "/dev/block/loop", strlen("/dev/block/loop")) == 0) {
      snprintf(loop_source, sizeof(loop_source), "%s", source);
      break;
    }
  }

  if (ferror(file)) parsed = false;
  if (fseeko(file, 0, SEEK_SET) != 0) parsed = false;

  /* Second pass: collect all traces before changing the mount tree. */
  if (parsed) {
    while (getline(&line, &line_capacity, file) != -1) {
      unsigned int id = 0;
      char root[MOUNT_FIELD_SIZE] = { 0 };
      char target[MOUNT_FIELD_SIZE] = { 0 };
      char source[MOUNT_FIELD_SIZE] = { 0 };
      if (!parse_mount_line(line, &id, root, target, source)) continue;

      if (!mount_has_root_trace(root, target, source,
                                loop_source[0] ? loop_source : NULL, info_flags))
        continue;

      if (!mount_targets_push(&traces, id, target)) {
        PLOGE("allocate root mount trace list");
        parsed = false;
        break;
      }
    }
  }

  if (ferror(file)) parsed = false;
  free(line);
  fclose(file);

  if (!parsed || valid_lines == 0) {
    LOGE("Could not parse the process mount table safely");
    mount_targets_free(&traces);
    return false;
  }

  /* A /product root overlay can contain zygote resources; do not detach it. */
  for (size_t i = 0; i < traces.count; ++i) {
    if (strcmp(traces.items[i].path, PRODUCT_MOUNT) == 0) {
      LOGW("Refusing in-place revert because /product is a root trace");
      mount_targets_free(&traces);
      return false;
    }
  }

  qsort(traces.items, traces.count, sizeof(*traces.items), compare_mount_id_desc);

  bool complete = true;
  for (size_t i = 0; i < traces.count; ++i) {
    if (umount2(traces.items[i].path, MNT_DETACH) == 0) {
      LOGD("Detached root mount %s (id=%u)", traces.items[i].path, traces.items[i].id);
      continue;
    }

    LOGW("detach root mount %s (id=%u) failed: %s", traces.items[i].path, traces.items[i].id, strerror(errno));
    complete = false;
  }

  mount_targets_free(&traces);
  return complete;
}

/* Refresh bionic's one-entry getmntent buffer after the namespace is clean. */
bool refresh_mount_line(void) {
  FILE *mounts = setmntent("/proc/self/mounts", "r");
  if (mounts == NULL) {
    PLOGE("open /proc/self/mounts");
    return false;
  }

  size_t count = 0;
  while (getmntent(mounts) != NULL) ++count;
  endmntent(mounts);

  if (count == 0) {
    LOGW("/proc/self/mounts returned no entries");
    return false;
  }
  return true;
}
