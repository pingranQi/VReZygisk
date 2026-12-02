#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

#include <mntent.h>
#include <sys/mount.h>

#include "logging.h"
#include "unmount.h"

#define MOUNT_FIELD_MAX 4096
#define MOUNT_TYPE_MAX 128
#define MODULE_TARGET "/data/adb/modules"
#define MODULE_ROOT "/adb/modules"
#define PRODUCT_MOUNT "/product"
#define LOOP_SOURCE_PREFIX "/dev/block/loop"

struct mount_entry {
  unsigned int id;
  char *root;
  char *target;
  char *source;
  char *super;
};

struct mount_table {
  struct mount_entry *items;
  size_t count;
  size_t capacity;
};

static void mount_table_free(struct mount_table *table) {
  for (size_t i = 0; i < table->count; ++i) {
    free(table->items[i].root);
    free(table->items[i].target);
    free(table->items[i].source);
    free(table->items[i].super);
  }

  free(table->items);
  memset(table, 0, sizeof(*table));
}

static bool mount_table_reserve(struct mount_table *table, size_t wanted) {
  if (wanted <= table->capacity) return true;
  if (wanted > SIZE_MAX / sizeof(*table->items)) return false;

  size_t capacity = table->capacity ? table->capacity * 2 : 16;
  if (capacity < wanted) capacity = wanted;
  if (capacity > SIZE_MAX / sizeof(*table->items)) return false;

  struct mount_entry *items = realloc(table->items, capacity * sizeof(*items));
  if (!items) return false;

  table->items = items;
  table->capacity = capacity;
  return true;
}

/* Decode the octal escapes used by mountinfo for whitespace and backslashes. */
static void decode_mount_field(char *field) {
  char *read = field;
  char *write = field;

  while (*read) {
    if (read[0] == '\\' && read[1] >= '0' && read[1] <= '7' &&
        read[2] >= '0' && read[2] <= '7' &&
        read[3] >= '0' && read[3] <= '7') {
      *write++ = (char)(((read[1] - '0') << 6) |
                        ((read[2] - '0') << 3) |
                        (read[3] - '0'));
      read += 4;
    } else {
      *write++ = *read++;
    }
  }

  *write = '\0';
}

static bool parse_mount_line(char *line, struct mount_entry *entry) {
  char *separator = strstr(line, " - ");
  if (!separator) return false;
  *separator = '\0';

  char root[MOUNT_FIELD_MAX] = { 0 };
  char target[MOUNT_FIELD_MAX] = { 0 };
  char type[MOUNT_TYPE_MAX] = { 0 };
  char source[MOUNT_FIELD_MAX] = { 0 };
  char super[MOUNT_FIELD_MAX] = { 0 };
  unsigned int id = 0;

  if (sscanf(line, "%u %*u %*u:%*u %4095s %4095s",
             &id, root, target) != 3 ||
      sscanf(separator + 3, "%127s %4095s %4095s", type, source, super) != 3) {
    return false;
  }

  /* A width-limited scan that fills a field may have truncated its value. */
  if (strlen(root) == sizeof(root) - 1 ||
      strlen(target) == sizeof(target) - 1 ||
      strlen(source) == sizeof(source) - 1 ||
      strlen(super) == sizeof(super) - 1) {
    return false;
  }

  decode_mount_field(root);
  decode_mount_field(target);
  decode_mount_field(source);
  decode_mount_field(super);

  entry->id = id;
  entry->root = strdup(root);
  entry->target = strdup(target);
  entry->source = strdup(source);
  entry->super = strdup(super);

  if (!entry->root || !entry->target || !entry->source || !entry->super) {
    free(entry->root);
    free(entry->target);
    free(entry->source);
    free(entry->super);
    memset(entry, 0, sizeof(*entry));
    return false;
  }

  return true;
}

static bool mount_table_read(struct mount_table *table) {
  FILE *file = fopen("/proc/self/mountinfo", "re");
  if (!file) {
    PLOGE("open /proc/self/mountinfo");
    return false;
  }

  char *line = NULL;
  size_t line_capacity = 0;
  bool ok = true;

  while (getline(&line, &line_capacity, file) >= 0) {
    char *newline = strchr(line, '\n');
    if (newline) *newline = '\0';

    if (!mount_table_reserve(table, table->count + 1)) {
      LOGE("mount restore: failed to grow mount table");
      ok = false;
      break;
    }

    struct mount_entry entry = { 0 };
    if (!parse_mount_line(line, &entry)) {
      LOGE("mount restore: malformed or unrepresentable mountinfo entry");
      ok = false;
      break;
    }

    table->items[table->count++] = entry;
  }

  if (ferror(file)) {
    PLOGE("read /proc/self/mountinfo");
    ok = false;
  }

  free(line);
  fclose(file);

  return ok && table->count > 0;
}

/* Prefix matching must respect path-component boundaries. */
static bool path_at_or_below(const char *path, const char *prefix) {
  size_t length = strlen(prefix);
  return strncmp(path, prefix, length) == 0 &&
         (path[length] == '\0' || path[length] == '/');
}

static bool is_root_source(const char *source) {
  return strcmp(source, "KSU") == 0 ||
         strcmp(source, "APatch") == 0 ||
         strcmp(source, "kpatch") == 0 ||
         strcmp(source, "magisk") == 0 ||
         strcmp(source, "YukiSU") == 0 ||
         strcmp(source, "YukiZygisk") == 0;
}

static bool is_loop_source(const char *source) {
  return strncmp(source, LOOP_SOURCE_PREFIX,
                 sizeof(LOOP_SOURCE_PREFIX) - 1) == 0;
}

static bool is_root_trace(const struct mount_entry *entry,
                          const char *module_loop_source) {
  return path_at_or_below(entry->root, MODULE_ROOT) ||
         path_at_or_below(entry->target, MODULE_TARGET) ||
         (module_loop_source &&
          strcmp(entry->source, module_loop_source) == 0) ||
         strncmp(entry->target, "/data/adb/", sizeof("/data/adb/") - 1) == 0 ||
         strstr(entry->super, "/adb/modules") != NULL ||
         strstr(entry->super, "/data/adb/") != NULL ||
         is_root_source(entry->source);
}

static int compare_mount_id_descending(const void *left, const void *right) {
  const struct mount_entry *a = left;
  const struct mount_entry *b = right;

  if (a->id == b->id) return 0;
  return a->id > b->id ? -1 : 1;
}

bool revert_root_traces_here(void) {
  struct mount_table table = { 0 };
  if (!mount_table_read(&table)) {
    mount_table_free(&table);
    return false;
  }

  /* KSU may expose all module mounts through one loop-device source. */
  const char *module_loop_source = NULL;
  for (size_t i = 0; i < table.count; ++i) {
    const struct mount_entry *entry = &table.items[i];
    if (strcmp(entry->target, MODULE_TARGET) == 0 &&
        is_loop_source(entry->source)) {
      module_loop_source = entry->source;
      break;
    }
  }

  size_t trace_count = 0;
  bool has_product_trace = false;

  for (size_t i = 0; i < table.count; ++i) {
    const struct mount_entry *entry = &table.items[i];
    if (!is_root_trace(entry, module_loop_source)) continue;

    ++trace_count;
    if (strcmp(entry->target, PRODUCT_MOUNT) == 0)
      has_product_trace = true;
  }

  /* /product can contain ROM/zygote resources; never detach it. */
  if (has_product_trace) {
    LOGW("mount restore: refusing cleanup because a selected trace targets /product");
    mount_table_free(&table);
    return false;
  }

  if (trace_count == 0) {
    LOGV("mount restore: no root/module mount traces found");
    mount_table_free(&table);
    return true;
  }

  /* Higher mount IDs are stacked later and must be detached first. */
  qsort(table.items, table.count, sizeof(*table.items),
        compare_mount_id_descending);

  bool complete = true;
  for (size_t i = 0; i < table.count; ++i) {
    const struct mount_entry *entry = &table.items[i];
    if (!is_root_trace(entry, module_loop_source)) continue;

    if (umount2(entry->target, MNT_DETACH) == 0) {
      LOGD("mount restore: detached %s (mount id %u)",
           entry->target, entry->id);
    } else {
      LOGW("mount restore: failed to detach %s (mount id %u): %s",
           entry->target, entry->id, strerror(errno));
      complete = false;
    }
  }

  mount_table_free(&table);
  return complete;
}

bool refresh_mount_line(void) {
  FILE *mounts = setmntent("/proc/self/mounts", "r");
  if (!mounts) {
    PLOGE("open /proc/self/mounts");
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
