#include <errno.h>
#include <mntent.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <sched.h>
#include <sys/mount.h>
#include <unistd.h>

#include "logging.h"
#include "mount_revert.h"

#define MOUNT_ROOT_MODULES "/adb/modules"
#define MOUNT_TARGET_MODULES "/data/adb/modules"
#define MOUNT_LINE_MAX 65536

struct mount_target {
  unsigned int id;
  char *path;
};

struct mount_targets {
  struct mount_target *items;
  size_t count;
  size_t capacity;
};

static bool path_at_or_below(const char *path, const char *prefix) {
  size_t n = strlen(prefix);
  return strncmp(path, prefix, n) == 0 && (path[n] == '\0' || path[n] == '/');
}

/* mountinfo encodes whitespace and backslashes as octal escapes. */
static void decode_mount_field(char *value) {
  char *readp = value;
  char *writep = value;
  while (*readp) {
    if (readp[0] == '\\' && readp[1] >= '0' && readp[1] <= '7' &&
        readp[2] >= '0' && readp[2] <= '7' &&
        readp[3] >= '0' && readp[3] <= '7') {
      *writep++ = (char)(((readp[1] - '0') << 6) |
                         ((readp[2] - '0') << 3) | (readp[3] - '0'));
      readp += 4;
    } else {
      *writep++ = *readp++;
    }
  }
  *writep = '\0';
}

static bool starts_with(const char *value, const char *prefix) {
  return strncmp(value, prefix, strlen(prefix)) == 0;
}

static bool is_root_source(const char *source) {
  static const char *const names[] = {
    "magisk", "KSU", "APatch", "kpatch", "YukiSU", "YukiZygisk"
  };
  for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); ++i)
    if (strcmp(source, names[i]) == 0) return true;
  return false;
}

static bool reserve_targets(struct mount_targets *list, size_t wanted) {
  if (wanted <= list->capacity) return true;
  size_t cap = list->capacity ? list->capacity * 2 : 16;
  if (cap < wanted) cap = wanted;
  if (cap > SIZE_MAX / sizeof(*list->items)) return false;
  struct mount_target *items = realloc(list->items, cap * sizeof(*items));
  if (!items) return false;
  list->items = items;
  list->capacity = cap;
  return true;
}

static void free_targets(struct mount_targets *list) {
  for (size_t i = 0; i < list->count; ++i) free(list->items[i].path);
  free(list->items);
  memset(list, 0, sizeof(*list));
}

static bool parse_mount_line(char *line, unsigned int *id,
                             char **root, char **target, char **source) {
  char *separator = strstr(line, " - ");
  if (!separator) return false;
  *separator = '\0';

  char *save = NULL;
  char *id_text = strtok_r(line, " ", &save);
  (void)strtok_r(NULL, " ", &save); /* parent id */
  (void)strtok_r(NULL, " ", &save); /* major:minor */
  char *root_text = strtok_r(NULL, " ", &save);
  char *target_text = strtok_r(NULL, " ", &save);
  if (!id_text || !root_text || !target_text) return false;

  errno = 0;
  char *end = NULL;
  unsigned long parsed_id = strtoul(id_text, &end, 10);
  if (errno || !end || *end || parsed_id > UINT32_MAX) return false;

  char *post_save = NULL;
  (void)strtok_r(separator + 3, " ", &post_save); /* filesystem type */
  char *source_text = strtok_r(NULL, " ", &post_save);
  if (!source_text) return false;

  decode_mount_field(root_text);
  decode_mount_field(target_text);
  decode_mount_field(source_text);
  *id = (unsigned int)parsed_id;
  *root = root_text;
  *target = target_text;
  *source = source_text;
  return true;
}

static int compare_mount_id_desc(const void *left, const void *right) {
  const struct mount_target *a = left;
  const struct mount_target *b = right;
  return (a->id < b->id) - (a->id > b->id);
}

static bool refresh_mount_table_buffer(void) {
  FILE *mounts = setmntent("/proc/self/mounts", "r");
  if (!mounts) {
    PLOGE("mount revert: open /proc/self/mounts");
    return false;
  }
  size_t count = 0;
  while (getmntent(mounts) != NULL) ++count;
  endmntent(mounts);
  if (count == 0) {
    LOGW("mount revert: mount table refresh returned no entries");
    return false;
  }
  return true;
}

/*
 * Revert-only path:
 * - Run only in the already-forked app process.
 * - Isolate mount propagation before touching this process' mount tree.
 * - Select exact root/module mount signatures and detach deepest mounts first.
 * - Never perform a hard unmount or switch to a cached namespace.
 */
bool revert_root_mounts_here(void) {
  FILE *file = fopen("/proc/self/mountinfo", "re");
  if (!file) {
    PLOGE("mount revert: open /proc/self/mountinfo");
    return false;
  }

  struct mount_targets targets = { 0 };
  char *line = NULL;
  size_t line_capacity = 0;
  bool parsed_all = true;
  bool unsafe_product = false;
  char *ksu_loop_source = NULL;

  /* First pass: identify the KSU module loop source before selecting mounts. */
  while (getline(&line, &line_capacity, file) != -1) {
    char *copy = strdup(line);
    if (!copy) { parsed_all = false; break; }
    unsigned int id;
    char *root, *target, *source;
    if (parse_mount_line(copy, &id, &root, &target, &source) &&
        strcmp(target, MOUNT_TARGET_MODULES) == 0 &&
        starts_with(source, "/dev/block/loop")) {
      ksu_loop_source = strdup(source);
      free(copy);
      if (!ksu_loop_source) {
        PLOGE("mount revert: copy KSU loop source");
        parsed_all = false;
      }
      break;
    }
    free(copy);
  }

  if (ferror(file)) parsed_all = false;
  if (fseeko(file, 0, SEEK_SET) != 0) parsed_all = false;

  /* Second pass: collect a complete candidate set before changing any mount. */
  while (parsed_all && getline(&line, &line_capacity, file) != -1) {
    unsigned int id;
    char *root, *target, *source;
    if (!parse_mount_line(line, &id, &root, &target, &source)) continue;

    bool selected = path_at_or_below(root, MOUNT_ROOT_MODULES) ||
                    path_at_or_below(target, MOUNT_TARGET_MODULES) ||
                    is_root_source(source) ||
                    (ksu_loop_source && strcmp(source, ksu_loop_source) == 0);
    if (!selected) continue;

    if (strcmp(target, "/product") == 0) {
      unsafe_product = true;
      break;
    }

    if (!reserve_targets(&targets, targets.count + 1)) {
      parsed_all = false;
      break;
    }
    char *path = strdup(target);
    if (!path) {
      parsed_all = false;
      break;
    }
    targets.items[targets.count++] = (struct mount_target){ .id = id, .path = path };
  }

  if (ferror(file)) parsed_all = false;
  free(line);
  fclose(file);
  free(ksu_loop_source);

  if (!parsed_all || unsafe_product) {
    if (unsafe_product)
      LOGW("mount revert: refusing in-place cleanup because /product is a selected mount");
    else
      LOGE("mount revert: mountinfo scan incomplete; no mounts changed");
    free_targets(&targets);
    return false;
  }

  if (targets.count == 0) {
    LOGV("mount revert: no root/module mounts found");
    free_targets(&targets);
    return true;
  }

  /* unshare(CLONE_NEWNS) is per-process here; never unmount in zygote's namespace. */
  if (unshare(CLONE_NEWNS) != 0) {
    PLOGE("mount revert: unshare mount namespace");
    free_targets(&targets);
    return false;
  }
  if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) != 0) {
    PLOGE("mount revert: make namespace private");
    free_targets(&targets);
    return false;
  }

  qsort(targets.items, targets.count, sizeof(*targets.items), compare_mount_id_desc);
  bool complete = true;
  for (size_t i = 0; i < targets.count; ++i) {
    if (umount2(targets.items[i].path, MNT_DETACH) == 0) {
      LOGD("mount revert: detached %s (mount id %u)",
           targets.items[i].path, targets.items[i].id);
    } else {
      LOGW("mount revert: detach %s (mount id %u) failed: %s",
           targets.items[i].path, targets.items[i].id, strerror(errno));
      complete = false;
    }
  }

  free_targets(&targets);
  if (!refresh_mount_table_buffer()) complete = false;
  LOGI("mount revert: %s", complete ? "completed" : "partially completed");
  return complete;
}
