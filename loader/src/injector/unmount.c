#define _GNU_SOURCE
#include <errno.h>
#include <mntent.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>

#include "module.h"
#include "logging.h"
#include "unmount.h"

#define ROOT_MODULES_DIR "/data/adb/modules"
#define ROOT_MODULES_ROOT "/adb/modules"
#define LOOP_SOURCE_PREFIX "/dev/block/loop"
#define PRODUCT_MOUNT "/product"

struct mount_entry {
  unsigned int id;
  char *root;
  char *target;
  char *source;
};

struct mount_list {
  struct mount_entry *items;
  size_t length;
  size_t capacity;
};

static bool path_at_or_below(const char *path, const char *prefix) {
  size_t n = strlen(prefix);
  return strncmp(path, prefix, n) == 0 && (path[n] == '\0' || path[n] == '/');
}

static void mount_list_free(struct mount_list *list) {
  for (size_t i = 0; i < list->length; ++i) {
    free(list->items[i].root);
    free(list->items[i].target);
    free(list->items[i].source);
  }
  free(list->items);
  memset(list, 0, sizeof(*list));
}

static bool mount_list_push(struct mount_list *list, unsigned int id,
                            const char *root, const char *target,
                            const char *source) {
  if (list->length == list->capacity) {
    size_t next = list->capacity ? list->capacity * 2 : 16;
    if (next < list->capacity || next > SIZE_MAX / sizeof(*list->items)) return false;
    struct mount_entry *p = realloc(list->items, next * sizeof(*p));
    if (!p) return false;
    list->items = p;
    list->capacity = next;
  }

  struct mount_entry entry = {
    .id = id, .root = strdup(root), .target = strdup(target), .source = strdup(source)
  };
  if (!entry.root || !entry.target || !entry.source) {
    free(entry.root); free(entry.target); free(entry.source);
    return false;
  }
  list->items[list->length++] = entry;
  return true;
}

/* Parse fixed mountinfo fields and the filesystem source; optional fields are ignored. */
static bool parse_mount_line(char *line, struct mount_list *list) {
  char *separator = strstr(line, " - ");
  if (!separator) return false;
  *separator = '\0';

  char *save = NULL;
  char *id_text = strtok_r(line, " ", &save);
  char *parent = strtok_r(NULL, " ", &save);
  char *device = strtok_r(NULL, " ", &save);
  char *root = strtok_r(NULL, " ", &save);
  char *target = strtok_r(NULL, " ", &save);
  char *mount_options = strtok_r(NULL, " ", &save);
  (void)parent; (void)device; (void)mount_options;
  if (!id_text || !root || !target) return false;

  char *end = NULL;
  unsigned long id = strtoul(id_text, &end, 10);
  if (!end || *end || id == 0 || id > UINT32_MAX) return false;

  save = NULL;
  char *fs_type = strtok_r(separator + 3, " ", &save);
  char *source = strtok_r(NULL, " ", &save);
  (void)fs_type;
  if (!source) return false;
  return mount_list_push(list, (unsigned int)id, root, target, source);
}

static bool read_mountinfo(struct mount_list *list) {
  FILE *file = fopen("/proc/self/mountinfo", "re");
  if (!file) { PLOGE("open /proc/self/mountinfo"); return false; }

  char *line = NULL;
  size_t cap = 0;
  bool ok = true;
  while (getline(&line, &cap, file) >= 0) {
    if (!parse_mount_line(line, list)) { ok = false; break; }
  }
  if (ferror(file)) ok = false;
  if (!ok) PLOGE("read or parse /proc/self/mountinfo");
  free(line);
  fclose(file);
  return ok;
}

static const char *find_ksu_loop_source(const struct mount_list *all) {
  for (size_t i = 0; i < all->length; ++i) {
    const struct mount_entry *e = &all->items[i];
    if (strcmp(e->target, ROOT_MODULES_DIR) == 0 &&
        strncmp(e->source, LOOP_SOURCE_PREFIX, sizeof(LOOP_SOURCE_PREFIX) - 1) == 0)
      return e->source;
  }
  return NULL;
}

static bool source_is_root(uint32_t flags, const char *source) {
  if ((flags & PROCESS_ROOT_IS_APATCH) &&
      (!strcmp(source, "APatch") || !strcmp(source, "kpatch"))) return true;
  if ((flags & PROCESS_ROOT_IS_KSU) && !strcmp(source, "KSU")) return true;
  if ((flags & PROCESS_ROOT_IS_MAGISK) && !strcmp(source, "magisk")) return true;
  return false;
}

static bool is_root_trace(const struct mount_entry *e, uint32_t flags,
                          const char *loop_source) {
  return path_at_or_below(e->root, ROOT_MODULES_ROOT) ||
         path_at_or_below(e->target, ROOT_MODULES_DIR) ||
         source_is_root(flags, e->source) ||
         (loop_source && !strcmp(e->source, loop_source));
}

static int compare_id_desc(const void *a, const void *b) {
  const struct mount_entry *x = a, *y = b;
  return x->id == y->id ? 0 : (x->id > y->id ? -1 : 1);
}

static bool refresh_mount_record(void) {
  FILE *f = setmntent("/proc/self/mounts", "r");
  if (!f) { PLOGE("open /proc/self/mounts"); return false; }
  size_t count = 0;
  while (getmntent(f)) ++count;
  endmntent(f);
  return count != 0;
}

static bool verify_reverted(uint32_t flags) {
  struct mount_list current = {0};
  if (!read_mountinfo(&current)) { mount_list_free(&current); return false; }
  const char *loop = (flags & PROCESS_ROOT_IS_KSU) ? find_ksu_loop_source(&current) : NULL;
  bool clean = true;
  for (size_t i = 0; i < current.length; ++i) {
    if (is_root_trace(&current.items[i], flags, loop)) {
      LOGW("mount revert: remaining trace %s (id %u)",
           current.items[i].target, current.items[i].id);
      clean = false;
    }
  }
  mount_list_free(&current);
  return clean;
}

bool revert_root_traces_here(uint32_t info_flags) {
  if (!(info_flags & (PROCESS_ROOT_IS_APATCH | PROCESS_ROOT_IS_KSU |
                      PROCESS_ROOT_IS_MAGISK))) {
    LOGW("mount revert: unknown root implementation; refusing");
    return false;
  }

  struct mount_list all = {0}, traces = {0};
  if (!read_mountinfo(&all)) { mount_list_free(&all); return false; }

  const char *loop = (info_flags & PROCESS_ROOT_IS_KSU) ? find_ksu_loop_source(&all) : NULL;
  bool collected = true;
  for (size_t i = 0; i < all.length; ++i) {
    const struct mount_entry *e = &all.items[i];
    if (is_root_trace(e, info_flags, loop) &&
        !mount_list_push(&traces, e->id, e->root, e->target, e->source)) {
      collected = false;
      break;
    }
  }
  mount_list_free(&all);
  if (!collected) {
    LOGE("mount revert: incomplete trace snapshot; no mounts changed");
    mount_list_free(&traces);
    return false;
  }
  if (!traces.length) {
    LOGD("mount revert: no root/module mounts found");
    mount_list_free(&traces);
    return true;
  }

  /* /product itself may carry a ROM resource overlay; abort the whole batch. */
  for (size_t i = 0; i < traces.length; ++i) {
    if (!strcmp(traces.items[i].target, PRODUCT_MOUNT)) {
      LOGW("mount revert: refusing batch because /product is mounted");
      mount_list_free(&traces);
      return false;
    }
  }

  qsort(traces.items, traces.length, sizeof(*traces.items), compare_id_desc);
  bool ok = true;
  size_t detached = 0;
  for (size_t i = 0; i < traces.length; ++i) {
    const struct mount_entry *e = &traces.items[i];
    if (umount2(e->target, MNT_DETACH) == 0) {
      ++detached;
      LOGD("mount revert: detached %s (id %u)", e->target, e->id);
    } else {
      PLOGE("mount revert: detach %s (id %u)", e->target, e->id);
      ok = false;
    }
  }
  mount_list_free(&traces);

  if (!refresh_mount_record()) ok = false;
  if (!verify_reverted(info_flags)) ok = false;
  LOGI("mount revert: detached %zu mount(s)%s", detached, ok ? "" : " (partial)");
  return ok;
}
