#include <errno.h>
#include <limits.h>
#include <mntent.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <sys/mount.h>
#include <sys/stat.h>

#include "daemon.h"
#include "logging.h"
#include "module.h"
#include "unmount.h"

#define MODULE_MOUNT_DIR "/data/adb/modules"
#define MODULE_MOUNT_ROOT "/adb/modules"
#define PRODUCT_MOUNT "/product"

struct mount_entry {
  unsigned int id;
  char *root;
  char *target;
  char *source;
};

struct mount_list {
  struct mount_entry *items;
  size_t count;
  size_t capacity;
};

static void mount_list_free(struct mount_list *list) {
  for (size_t i = 0; i < list->count; ++i) {
    free(list->items[i].root);
    free(list->items[i].target);
    free(list->items[i].source);
  }
  free(list->items);
  memset(list, 0, sizeof(*list));
}

static bool mount_list_reserve(struct mount_list *list, size_t wanted) {
  if (wanted <= list->capacity) return true;

  size_t capacity = list->capacity ? list->capacity * 2 : 16;
  if (capacity < wanted) capacity = wanted;
  if (capacity > SIZE_MAX / sizeof(*list->items)) return false;

  struct mount_entry *grown = realloc(list->items, capacity * sizeof(*list->items));
  if (grown == NULL) return false;

  list->items = grown;
  list->capacity = capacity;
  return true;
}

/* Decode procfs mountinfo's octal escapes before comparing mount paths. */
static void decode_mount_field(char *field) {
  char *readp = field;
  char *writep = field;

  while (*readp != '\0') {
    if (readp[0] == '\\' &&
        readp[1] >= '0' && readp[1] <= '7' &&
        readp[2] >= '0' && readp[2] <= '7' &&
        readp[3] >= '0' && readp[3] <= '7') {
      unsigned int value = (unsigned int)(readp[1] - '0') * 64U +
                           (unsigned int)(readp[2] - '0') * 8U +
                           (unsigned int)(readp[3] - '0');
      *writep++ = (char)value;
      readp += 4;
    } else {
      *writep++ = *readp++;
    }
  }
  *writep = '\0';
}

static bool path_at_or_below(const char *path, const char *prefix) {
  size_t length = strlen(prefix);
  return strncmp(path, prefix, length) == 0 &&
         (path[length] == '\0' || path[length] == '/');
}

/* 1 = parsed, 0 = malformed, -1 = allocation failure. */
static int parse_mount_line(char *line, struct mount_entry *entry) {
  char *separator = strstr(line, " - ");
  if (separator == NULL) return 0;
  *separator = '\0';

  char *save = NULL;
  char *field = strtok_r(line, " ", &save);
  if (field == NULL) return 0;

  char *end = NULL;
  unsigned long id = strtoul(field, &end, 10);
  if (end == field || *end != '\0' || id == 0 || id > UINT_MAX) return 0;

  /* mountinfo: id parent major:minor root mountpoint ... */
  char *root = NULL;
  char *target = NULL;
  for (unsigned int index = 1; index <= 4; ++index) {
    field = strtok_r(NULL, " ", &save);
    if (field == NULL) return 0;
    if (index == 3) root = field;
    if (index == 4) target = field;
  }

  char *post_save = NULL;
  char *fs_type = strtok_r(separator + 3, " ", &post_save);
  char *source = strtok_r(NULL, " ", &post_save);
  if (fs_type == NULL || source == NULL) return 0;
  (void)fs_type;

  entry->id = (unsigned int)id;
  entry->root = strdup(root);
  entry->target = strdup(target);
  entry->source = strdup(source);
  if (entry->root == NULL || entry->target == NULL || entry->source == NULL) {
    free(entry->root);
    free(entry->target);
    free(entry->source);
    memset(entry, 0, sizeof(*entry));
    return -1;
  }

  decode_mount_field(entry->root);
  decode_mount_field(entry->target);
  decode_mount_field(entry->source);
  return 1;
}

static bool read_mount_list(struct mount_list *list) {
  FILE *file = fopen("/proc/self/mountinfo", "re");
  if (file == NULL) {
    PLOGE("open /proc/self/mountinfo");
    return false;
  }

  char *line = NULL;
  size_t line_capacity = 0;
  bool ok = true;

  while (getline(&line, &line_capacity, file) != -1) {
    struct mount_entry entry = { 0 };
    int parsed = parse_mount_line(line, &entry);
    if (parsed <= 0) {
      LOGE("Malformed mountinfo line or allocation failure");
      ok = false;
      break;
    }

    if (!mount_list_reserve(list, list->count + 1)) {
      free(entry.root);
      free(entry.target);
      free(entry.source);
      LOGE("Failed to grow mountinfo list");
      ok = false;
      break;
    }

    list->items[list->count++] = entry;
  }

  if (ferror(file)) {
    PLOGE("read /proc/self/mountinfo");
    ok = false;
  }

  free(line);
  fclose(file);
  return ok && list->count > 0;
}

static const char *find_kernelsu_loop_source(const struct mount_list *list,
                                             uint32_t flags) {
  if ((flags & PROCESS_ROOT_IS_KSU) == 0) return NULL;

  for (size_t i = 0; i < list->count; ++i) {
    const struct mount_entry *entry = &list->items[i];
    if (strcmp(entry->target, MODULE_MOUNT_DIR) == 0 &&
        strncmp(entry->source, "/dev/block/loop", sizeof("/dev/block/loop") - 1) == 0)
      return entry->source;
  }
  return NULL;
}

static bool root_source_matches(uint32_t flags, const char *source) {
  if ((flags & PROCESS_ROOT_IS_KSU) && strcmp(source, "KSU") == 0)
    return true;
  if ((flags & PROCESS_ROOT_IS_APATCH) &&
      (strcmp(source, "APatch") == 0 || strcmp(source, "kpatch") == 0))
    return true;
  if ((flags & PROCESS_ROOT_IS_MAGISK) && strcmp(source, "magisk") == 0)
    return true;
  return false;
}

static bool is_root_trace(const struct mount_entry *entry,
                          const char *loop_source, uint32_t flags) {
  if (path_at_or_below(entry->root, MODULE_MOUNT_ROOT) ||
      path_at_or_below(entry->target, MODULE_MOUNT_DIR) ||
      root_source_matches(flags, entry->source))
    return true;

  return loop_source != NULL && strcmp(entry->source, loop_source) == 0;
}

static int compare_mount_id_desc(const void *left, const void *right) {
  const struct mount_entry *a = left;
  const struct mount_entry *b = right;
  if (a->id == b->id) return 0;
  return a->id > b->id ? -1 : 1;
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
  const uint32_t root_mask = PROCESS_ROOT_IS_KSU |
                             PROCESS_ROOT_IS_APATCH |
                             PROCESS_ROOT_IS_MAGISK;
  if ((info_flags & root_mask) == 0) {
    LOGW("Root implementation is unknown; refusing partial mount selection");
    return false;
  }

  /*
   * unshare(CLONE_NEWNS) creates a process-local mount tree. Make it recursively
   * private too: shared-subtree propagation must never reach the zygote.
   */
  if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) == -1) {
    PLOGE("make process mount tree private");
    return false;
  }

  struct mount_list all = { 0 };
  if (!read_mount_list(&all)) {
    LOGE("Could not read a complete mountinfo snapshot");
    mount_list_free(&all);
    return false;
  }

  const char *loop_source = find_kernelsu_loop_source(&all, info_flags);
  struct mount_list traces = { 0 };
  bool complete = true;

  for (size_t i = 0; i < all.count; ++i) {
    if (!is_root_trace(&all.items[i], loop_source, info_flags)) continue;

    if (!mount_list_reserve(&traces, traces.count + 1)) {
      LOGE("Failed to allocate root mount trace list");
      complete = false;
      break;
    }

    traces.items[traces.count++] = all.items[i];
    all.items[i].root = NULL;
    all.items[i].target = NULL;
    all.items[i].source = NULL;
  }

  mount_list_free(&all);
  if (!complete) {
    mount_list_free(&traces);
    return false;
  }

  /* /product may carry zygote framework/provider resources; use clean-ns fallback. */
  for (size_t i = 0; i < traces.count; ++i) {
    if (strcmp(traces.items[i].target, PRODUCT_MOUNT) == 0) {
      LOGW("Refusing in-place revert because /product is a root trace");
      mount_list_free(&traces);
      return false;
    }
  }

  if (traces.count > 1)
    qsort(traces.items, traces.count, sizeof(*traces.items), compare_mount_id_desc);

  for (size_t i = 0; i < traces.count; ++i) {
    const struct mount_entry *entry = &traces.items[i];
    if (umount2(entry->target, MNT_DETACH) == -1) {
      LOGW("Detach %s (mount id %u) failed: %s",
           entry->target, entry->id, strerror(errno));
      complete = false;
      break;
    }
    LOGD("Detached root mount %s (id=%u)", entry->target, entry->id);
  }

  mount_list_free(&traces);
  return complete;
}

/* Refill bionic's per-process static getmntent buffer from the restored view. */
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
