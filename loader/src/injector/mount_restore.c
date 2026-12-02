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
#include "mount_restore.h"

#define MOUNTINFO_PATH "/proc/self/mountinfo"
#define MODULES_DIR "/data/adb/modules"
#define MODULES_ROOT "/adb/modules"
#define PRODUCT_MOUNT "/product"
#define MOUNT_FIELD_MAX 4096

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
  struct mount_entry *items = realloc(list->items, capacity * sizeof(*items));
  if (items == NULL) return false;
  list->items = items;
  list->capacity = capacity;
  return true;
}

/* Decode the four octal escapes required by procfs mountinfo. */
static void decode_mount_field(char *field) {
  char *readp = field;
  char *writep = field;
  while (*readp != '\0') {
    if (readp[0] == '\\' && readp[1] >= '0' && readp[1] <= '7' &&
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

static bool mount_path_at_or_under(const char *path, const char *prefix) {
  size_t len = strlen(prefix);
  return strncmp(path, prefix, len) == 0 &&
         (path[len] == '\0' || path[len] == '/');
}

/* Parse only fields needed for conservative root-trace selection. */
static int parse_mount_line(char *line, struct mount_entry *entry) {
  char *separator = strstr(line, " - ");
  if (separator == NULL) return 0;
  *separator = '\0';

  char *save = NULL;
  char *field = strtok_r(line, " ", &save);
  if (field == NULL) return 0;
  char *endp = NULL;
  unsigned long id = strtoul(field, &endp, 10);
  if (endp == field || *endp != '\0' || id == 0 || id > UINT32_MAX) return 0;

  /* mountinfo fields: id parent major:minor root mountpoint options ... */
  char *root = NULL;
  char *target = NULL;
  for (unsigned int index = 1; index <= 4; ++index) {
    field = strtok_r(NULL, " ", &save);
    if (field == NULL) return 0;
    if (index == 3) root = field;
    if (index == 4) target = field;
  }

  char *post_save = NULL;
  char *fstype = strtok_r(separator + 3, " ", &post_save);
  char *source = strtok_r(NULL, " ", &post_save);
  if (fstype == NULL || source == NULL) return 0;
  (void)fstype;

  entry->id = (unsigned int)id;
  entry->root = strdup(root);
  entry->target = strdup(target);
  entry->source = strdup(source);
  if (entry->root == NULL || entry->target == NULL || entry->source == NULL) {
    free(entry->root);
    free(entry->target);
    free(entry->source);
    memset(entry, 0, sizeof(*entry));
    return false;
  }
  decode_mount_field(entry->root);
  decode_mount_field(entry->target);
  decode_mount_field(entry->source);
  return true;
}

static bool read_mount_list(struct mount_list *list) {
  FILE *file = fopen(MOUNTINFO_PATH, "re");
  if (file == NULL) {
    PLOGE("mount restore: open %s", MOUNTINFO_PATH);
    return false;
  }

  char *line = NULL;
  size_t line_capacity = 0;
  bool ok = true;
  while (getline(&line, &line_capacity, file) != -1) {
    struct mount_entry entry = { 0 };
    int parsed = parse_mount_line(line, &entry);
    if (parsed <= 0) {
      LOGE("mount restore: malformed mountinfo line or allocation failure");
      ok = false;
      break;
    }
    if (!mount_list_reserve(list, list->count + 1)) {
      free(entry.root);
      free(entry.target);
      free(entry.source);
      ok = false;
      break;
    }
    list->items[list->count++] = entry;
  }

  if (ferror(file)) {
    PLOGE("mount restore: read %s", MOUNTINFO_PATH);
    ok = false;
  }
  free(line);
  fclose(file);
  return ok && list->count > 0;
}

static const char *find_loop_source(const struct mount_list *list) {
  for (size_t i = 0; i < list->count; ++i) {
    const struct mount_entry *entry = &list->items[i];
    if (strcmp(entry->target, MODULES_DIR) == 0 &&
        strncmp(entry->source, "/dev/block/loop", sizeof("/dev/block/loop") - 1) == 0)
      return entry->source;
  }
  return NULL;
}

static bool is_root_trace(const struct mount_entry *entry, const char *loop_source) {
  if (mount_path_at_or_under(entry->root, MODULES_ROOT) ||
      mount_path_at_or_under(entry->target, MODULES_DIR))
    return true;

  if (strcmp(entry->source, "KSU") == 0 ||
      strcmp(entry->source, "APatch") == 0 ||
      strcmp(entry->source, "kpatch") == 0 ||
      strcmp(entry->source, "magisk") == 0)
    return true;

  return loop_source != NULL && strcmp(entry->source, loop_source) == 0;
}

static int compare_mount_id_desc(const void *left, const void *right) {
  const struct mount_entry *a = left;
  const struct mount_entry *b = right;
  if (a->id == b->id) return 0;
  return a->id > b->id ? -1 : 1;
}

/*
 * Revert-only: detach root mounts from this process's private mount namespace.
 * Never perform this against the zygote namespace; the caller must run after
 * fork and before app specialization drops mount capabilities.
 */
bool restore_mounts_here(void) {
  if (unshare(CLONE_NEWNS) == -1) {
    PLOGE("mount restore: unshare(CLONE_NEWNS)");
    return false;
  }

  /*
   * The syscall creates a new namespace but does not promise util-linux's
   * --make-rprivate step. Explicitly stop shared-subtree propagation before
   * detaching anything, otherwise a vendor shared mount could affect zygote.
   */
  if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) == -1) {
    PLOGE("mount restore: make mount tree private");
    return false;
  }

  struct mount_list all = { 0 };
  if (!read_mount_list(&all)) {
    LOGE("mount restore: unable to read a complete mount table");
    mount_list_free(&all);
    return false;
  }

  const char *loop_source = find_loop_source(&all);
  struct mount_list traces = { 0 };
  bool ok = true;

  for (size_t i = 0; i < all.count; ++i) {
    if (!is_root_trace(&all.items[i], loop_source)) continue;
    if (!mount_list_reserve(&traces, traces.count + 1)) {
      ok = false;
      break;
    }
    traces.items[traces.count++] = all.items[i];
    all.items[i].root = NULL;
    all.items[i].target = NULL;
    all.items[i].source = NULL;
  }

  mount_list_free(&all);
  if (!ok) {
    LOGE("mount restore: failed to allocate trace list");
    mount_list_free(&traces);
    return false;
  }

  /* A product overlay may provide framework/provider resources; don't tear it down. */
  for (size_t i = 0; i < traces.count; ++i) {
    if (strcmp(traces.items[i].target, PRODUCT_MOUNT) == 0) {
      LOGW("mount restore: refusing in-place revert because /product is overlaid");
      mount_list_free(&traces);
      return false;
    }
  }

  qsort(traces.items, traces.count, sizeof(*traces.items), compare_mount_id_desc);
  for (size_t i = 0; i < traces.count; ++i) {
    const struct mount_entry *entry = &traces.items[i];
    if (umount2(entry->target, MNT_DETACH) == -1) {
      PLOGE("mount restore: detach %s (mount id %u)", entry->target, entry->id);
      ok = false;
      break;
    }
    LOGD("mount restore: detached %s (mount id %u)", entry->target, entry->id);
  }

  mount_list_free(&traces);
  return ok;
}

/* Refill bionic's per-process static getmntent buffer from the cleaned view. */
bool refresh_mount_line(void) {
  FILE *mounts = setmntent("/proc/self/mounts", "r");
  if (mounts == NULL) {
    PLOGE("mount restore: open /proc/self/mounts");
    return false;
  }

  size_t lines = 0;
  while (getmntent(mounts) != NULL) ++lines;
  endmntent(mounts);
  if (lines == 0) {
    LOGE("mount restore: /proc/self/mounts is empty");
    return false;
  }
  return true;
}
