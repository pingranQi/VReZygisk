#ifndef ROOT_MOUNTS_H
#define ROOT_MOUNTS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* Shared mount selection rules for injector and daemon. Keep both paths in sync. */
#define ROOT_MODULES_DIR "/data/adb/modules"
#define ROOT_MODULES_ROOT "/adb/modules"
#define ROOT_MOUNT_FIELD_MAX 4096

struct root_mount_entry {
  unsigned int id;
  char *root;
  char *target;
  char *source;
  char *super_options;
};

static inline char *root_mount_next_token(char **cursor) {
  if (cursor == NULL || *cursor == NULL) return NULL;
  char *p = *cursor;
  while (*p == ' ' || *p == '\t') p++;
  if (*p == '\0') {
    *cursor = p;
    return NULL;
  }
  char *token = p;
  while (*p != '\0' && *p != ' ' && *p != '\t' && *p != '\n' && *p != '\r') p++;
  if (*p != '\0') *p++ = '\0';
  *cursor = p;
  return token;
}

/* Parse the stable mountinfo fields around its unambiguous " - " separator. */
static inline bool root_mount_parse_line(char *line, struct root_mount_entry *out) {
  if (line == NULL || out == NULL) return false;
  memset(out, 0, sizeof(*out));

  char *separator = strstr(line, " - ");
  if (separator == NULL) return false;
  *separator = '\0';

  char *left = line;
  char *id = root_mount_next_token(&left);
  char *parent = root_mount_next_token(&left);
  char *device = root_mount_next_token(&left);
  char *root = root_mount_next_token(&left);
  char *target = root_mount_next_token(&left);
  char *mount_options = root_mount_next_token(&left);
  (void)parent;
  (void)device;
  (void)mount_options;
  if (id == NULL || root == NULL || target == NULL) return false;

  char *end = NULL;
  unsigned long parsed_id = strtoul(id, &end, 10);
  if (end == id || *end != '\0' || parsed_id > UINT32_MAX) return false;

  char *right = separator + 3;
  char *fstype = root_mount_next_token(&right);
  char *source = root_mount_next_token(&right);
  char *super_options = root_mount_next_token(&right);
  if (fstype == NULL || source == NULL || super_options == NULL) return false;

  out->id = (unsigned int)parsed_id;
  out->root = root;
  out->target = target;
  out->source = source;
  out->super_options = super_options;
  return true;
}

/* Decode the four octal escapes specified by procfs mountinfo. */
static inline void root_mount_unescape(char *path) {
  if (path == NULL) return;
  char *read = path;
  char *write = path;
  while (*read != '\0') {
    if (read[0] == '\\' && read[1] != '\0' && read[2] != '\0' &&
        read[3] != '\0' &&
        read[1] >= '0' && read[1] <= '7' &&
        read[2] >= '0' && read[2] <= '7' &&
        read[3] >= '0' && read[3] <= '7') {
      *write++ = (char)(((read[1] - '0') * 64) +
                        ((read[2] - '0') * 8) + (read[3] - '0'));
      read += 4;
    } else {
      *write++ = *read++;
    }
  }
  *write = '\0';
}

/* Match a complete path component, never a sibling with a shared prefix. */
static inline bool root_mount_path_at_or_under(const char *path, const char *prefix) {
  if (path == NULL || prefix == NULL) return false;
  const size_t length = strlen(prefix);
  if (strncmp(path, prefix, length) != 0) return false;
  return path[length] == '\0' || path[length] == '/';
}

static inline bool root_mount_source_is_root(const char *source) {
  static const char *const sources[] = {
    "magisk", "worker", "KSU", "APatch", "kpatch"
  };
  if (source == NULL) return false;
  for (size_t i = 0; i < sizeof(sources) / sizeof(sources[0]); ++i) {
    if (strcmp(source, sources[i]) == 0) return true;
  }
  return false;
}

static inline bool root_mount_options_contain_path(const char *options,
                                                        const char *path) {
  if (options == NULL || path == NULL) return false;
  const size_t length = strlen(path);
  const char *cursor = options;
  while ((cursor = strstr(cursor, path)) != NULL) {
    const char next = cursor[length];
    if (next == '\0' || next == '/' || next == ',' ||
        next == ':' || next == ' ' || next == ')')
      return true;
    ++cursor;
  }
  return false;
}

static inline bool root_mount_options_contain_trace(const char *options) {
  return root_mount_options_contain_path(options, "/adb/modules") ||
         root_mount_options_contain_path(options, "/data/adb/modules");
}

static inline bool root_mount_is_module_loop(const char *target, const char *source) {
  static const char prefix[] = "/dev/block/loop";
  return target != NULL && source != NULL &&
         strcmp(target, ROOT_MODULES_DIR) == 0 &&
         strncmp(source, prefix, sizeof(prefix) - 1) == 0;
}

static inline bool root_mount_carries_trace(const struct root_mount_entry *entry,
                                            const char *ksu_loop_source) {
  if (entry == NULL) return false;
  if (root_mount_path_at_or_under(entry->root, ROOT_MODULES_ROOT)) return true;
  if (root_mount_path_at_or_under(entry->target, ROOT_MODULES_DIR)) return true;
  if (root_mount_source_is_root(entry->source)) return true;
  if (ksu_loop_source != NULL && entry->source != NULL &&
      strcmp(entry->source, ksu_loop_source) == 0) return true;
  return root_mount_options_contain_trace(entry->super_options);
}

#endif /* ROOT_MOUNTS_H */
