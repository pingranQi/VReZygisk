#include "mount_revert.h"

#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <sys/mount.h>
#include <mntent.h>
#include <unistd.h>

#include "logging.h"
#include "module.h"

#define MOUNTINFO_PATH "/proc/self/mountinfo"
#define MODULE_ROOT "/adb/modules"
#define MODULE_TARGET "/data/adb/modules"
#define ADB_TARGET_PREFIX "/data/adb/"
#define PRODUCT_TARGET "/product"

struct mount_target {
  unsigned long id;
  char *path;
};

struct mount_list {
  struct mount_target *items;
  size_t count;
  size_t capacity;
  char *ksu_loop_source;
};

/* mountinfo encodes whitespace and backslashes as octal escapes. */
static void decode_mount_field(char *value) {
  char *readp = value;
  char *writep = value;

  while (*readp != 0) {
    if ((unsigned char)readp[0] == 92 && readp[1] != 0 &&
        readp[2] != 0 && readp[3] != 0 &&
        readp[1] >= '0' && readp[1] <= '7' &&
        readp[2] >= '0' && readp[2] <= '7' &&
        readp[3] >= '0' && readp[3] <= '7') {
      unsigned int decoded = (unsigned int)(readp[1] - '0') * 64U +
                             (unsigned int)(readp[2] - '0') * 8U +
                             (unsigned int)(readp[3] - '0');
      *writep++ = (char)decoded;
      readp += 4;
    } else {
      *writep++ = *readp++;
    }
  }
  *writep = 0;
}

static char *next_token(char **cursor) {
  char *p = *cursor;
  while (*p == ' ') ++p;
  if (*p == '\0') {
    *cursor = p;
    return NULL;
  }

  char *token = p;
  while (*p != '\0' && *p != ' ') ++p;
  if (*p == ' ') *p++ = '\0';
  *cursor = p;
  return token;
}

static bool parse_mount_id(const char *text, unsigned long *out) {
  char *end = NULL;
  errno = 0;
  unsigned long value = strtoul(text, &end, 10);
  if (errno != 0 || end == text || *end != '\0') return false;
  *out = value;
  return true;
}

static bool path_is_or_below(const char *path, const char *prefix) {
  size_t n = strlen(prefix);
  return strncmp(path, prefix, n) == 0 &&
         (path[n] == '\0' || path[n] == '/');
}

static bool source_matches_root(const char *source) {
  /* Source names are strong mount provenance markers. Match the union rather
   * than trusting root-manager flags: vendor forks and mixed setups may report
   * incomplete flags while retaining the original mount source. */
  return strcmp(source, "magisk") == 0 ||
         strcmp(source, "KSU") == 0 ||
         strcmp(source, "YukiSU") == 0 ||
         strcmp(source, "APatch") == 0 ||
         strcmp(source, "kpatch") == 0 ||
         strcmp(source, "YukiZygisk") == 0;
}

static bool append_target(struct mount_list *list, unsigned long id,
                          const char *path) {
  if (list->count == list->capacity) {
    size_t next = list->capacity == 0 ? 8 : list->capacity * 2;
    if (next < list->capacity || next > SIZE_MAX / sizeof(*list->items)) {
      LOGE("mount revert: target list overflow");
      return false;
    }

    struct mount_target *items =
        realloc(list->items, next * sizeof(*list->items));
    if (items == NULL) {
      PLOGE("mount revert: allocate target list");
      return false;
    }
    list->items = items;
    list->capacity = next;
  }

  char *copy = strdup(path);
  if (copy == NULL) {
    PLOGE("mount revert: duplicate mount point");
    return false;
  }

  list->items[list->count++] = (struct mount_target){ .id = id, .path = copy };
  return true;
}

static int compare_mount_id_desc(const void *lhs, const void *rhs) {
  const struct mount_target *a = lhs;
  const struct mount_target *b = rhs;
  if (a->id < b->id) return 1;
  if (a->id > b->id) return -1;
  return 0;
}


static char *find_ksu_loop_source(void) {
  FILE *fp = fopen(MOUNTINFO_PATH, "re");
  if (fp == NULL) return NULL;

  char *line = NULL;
  size_t capacity = 0;
  char *result = NULL;
  while (getline(&line, &capacity, fp) >= 0) {
    char *separator = strstr(line, " - ");
    if (separator == NULL) continue;
    *separator = 0;

    char *cursor = line;
    (void)next_token(&cursor);
    (void)next_token(&cursor);
    (void)next_token(&cursor);
    (void)next_token(&cursor);
    char *target = next_token(&cursor);
    if (target == NULL) continue;
    decode_mount_field(target);
    if (strcmp(target, MODULE_TARGET) != 0) continue;

    char *tail = separator + 3;
    (void)next_token(&tail);
    char *source = next_token(&tail);
    if (source == NULL) continue;
    decode_mount_field(source);
    if (strncmp(source, "/dev/block/loop", sizeof("/dev/block/loop") - 1) == 0) {
      result = strdup(source);
      break;
    }
  }

  free(line);
  fclose(fp);
  return result;
}

static void free_mount_list(struct mount_list *list) {
  for (size_t i = 0; i < list->count; ++i) free(list->items[i].path);
  free(list->items);
  free(list->ksu_loop_source);
  memset(list, 0, sizeof(*list));
}

/* Parse one line without assuming optional mountinfo fields have fixed length. */
static bool parse_mount_line(char *line, uint32_t flags,
                             struct mount_list *list, bool *critical_mount) {
  char *separator = strstr(line, " - ");
  if (separator == NULL) return false;
  *separator = 0;

  char *cursor = line;
  char *id_text = next_token(&cursor);
  char *parent_text = next_token(&cursor);
  char *device = next_token(&cursor);
  char *root = next_token(&cursor);
  char *target = next_token(&cursor);
  char *mount_options = next_token(&cursor);
  (void)parent_text;
  (void)device;
  (void)mount_options;

  if (id_text == NULL || root == NULL || target == NULL) return false;

  unsigned long id = 0;
  if (!parse_mount_id(id_text, &id)) return false;

  char *tail = separator + 3;
  char *filesystem = next_token(&tail);
  char *source = next_token(&tail);
  char *super_options = next_token(&tail);
  if (filesystem == NULL || source == NULL) return false;
  (void)filesystem;

  decode_mount_field(root);
  decode_mount_field(target);
  decode_mount_field(source);

  bool module_root = path_is_or_below(root, MODULE_ROOT);
  bool module_target = path_is_or_below(target, MODULE_TARGET);
  bool adb_target = strncmp(target, ADB_TARGET_PREFIX, sizeof(ADB_TARGET_PREFIX) - 1) == 0;
  bool root_source = source_matches_root(source);
  bool super_trace = super_options != NULL &&
                     (strstr(super_options, "/adb/modules") != NULL ||
                      strstr(super_options, "/data/adb/") != NULL);

  bool ksu_loop = (flags & PROCESS_ROOT_IS_KSU) != 0 &&
                  list->ksu_loop_source != NULL &&
                  strcmp(source, list->ksu_loop_source) == 0;
  if (!module_root && !module_target && !adb_target && !root_source &&
      !super_trace && !ksu_loop) return true;

  /* A /product root overlay can carry resources required by the Zygote.
   * Revert-only has no namespace-switch fallback, so abort before detaching
   * anything rather than risk breaking WebView/framework resource lookup. */
  if (strcmp(target, PRODUCT_TARGET) == 0) {
    *critical_mount = true;
    return true;
  }

  return append_target(list, id, target);
}

bool revert_root_mounts(uint32_t process_flags) {
  struct mount_list list = {0};
  bool critical_mount = false;
  bool complete = true;

  if ((process_flags & PROCESS_ROOT_IS_KSU) != 0) {
    list.ksu_loop_source = find_ksu_loop_source();
    if (list.ksu_loop_source == NULL) {
      LOGW("mount revert: KernelSU loop source not found; matching module mount paths only");
    }
  }

  FILE *fp = fopen(MOUNTINFO_PATH, "re");
  if (fp == NULL) {
    PLOGE("mount revert: open " MOUNTINFO_PATH);
    return false;
  }

  char *line = NULL;
  size_t capacity = 0;
  for (;;) {
    errno = 0;
    ssize_t length = getline(&line, &capacity, fp);
    if (length < 0) {
      if (ferror(fp) || errno == ENOMEM) {
        PLOGE("mount revert: read " MOUNTINFO_PATH);
        complete = false;
      }
      break;
    }

    if (length > 0 && line[length - 1] == '\n') line[length - 1] = '\0';
    if (!parse_mount_line(line, process_flags, &list, &critical_mount)) {
      LOGE("mount revert: malformed mountinfo or allocation failure");
      complete = false;
      break;
    }
    if (critical_mount) break;
  }

  free(line);
  fclose(fp);

  if (critical_mount) {
    LOGW("mount revert: found a root trace mounted exactly on /product; aborting all detaches");
    free_mount_list(&list);
    return false;
  }
  if (!complete) {
    free_mount_list(&list);
    return false;
  }

  if (list.count > 1)
    qsort(list.items, list.count, sizeof(*list.items), compare_mount_id_desc);

  size_t detached = 0;
  for (size_t i = 0; i < list.count; ++i) {
    if (umount2(list.items[i].path, MNT_DETACH) == 0) {
      ++detached;
      LOGD("mount revert: detached %s (mount id %lu)",
           list.items[i].path, list.items[i].id);
      continue;
    }

    int error = errno;
    if (error == EINVAL || error == ENOENT) {
      LOGV("mount revert: already detached %s (mount id %lu)",
           list.items[i].path, list.items[i].id);
      continue;
    }

    LOGE("mount revert: detach %s (mount id %lu) failed: %s",
         list.items[i].path, list.items[i].id, strerror(error));
    complete = false;
  }

  LOGI("mount revert: detached %zu/%zu selected mount(s)",
       detached, list.count);
  free_mount_list(&list);
  return complete;
}
/* Refresh bionic's inherited getmntent() static buffer after mount changes.
 * This must run in the app process, after detach, before application code can
 * observe the stale Zygote snapshot. */
bool refresh_mount_table(void) {
  FILE *mounts = setmntent("/proc/self/mounts", "r");
  if (mounts == NULL) {
    PLOGE("mount revert: open /proc/self/mounts for refresh");
    return false;
  }

  size_t lines = 0;
  while (getmntent(mounts) != NULL) ++lines;

  endmntent(mounts);
  if (lines == 0) {
    LOGW("mount revert: refreshed mount table is empty");
    return false;
  }

  LOGV("mount revert: refreshed libc mount table (%zu entries)", lines);
  return true;
}
