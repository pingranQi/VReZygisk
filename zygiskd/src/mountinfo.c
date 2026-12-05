#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "mountinfo.h"

#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#define RZ_MOUNTINFO_MAX_BYTES (4U * 1024U * 1024U)
#define RZ_MOUNTINFO_MAX_LINE (64U * 1024U)
#define RZ_MOUNTINFO_MAX_ENTRIES 16384U

struct parsed_mount {
  uint64_t id;
  char *root;
  char *target;
  char *source;
  char *super_options;
};

struct parsed_mounts {
  struct parsed_mount *items;
  size_t count;
};

static void parsed_mounts_destroy(struct parsed_mounts *mounts) {
  if (mounts == NULL) return;
  for (size_t i = 0; i < mounts->count; ++i) {
    free(mounts->items[i].root);
    free(mounts->items[i].target);
    free(mounts->items[i].source);
    free(mounts->items[i].super_options);
  }
  free(mounts->items);
  mounts->items = NULL;
  mounts->count = 0;
}

static bool parse_u64(const char *text, uint64_t *out) {
  if (text == NULL || *text == '\0' || out == NULL) return false;
  uint64_t value = 0;
  for (const unsigned char *p = (const unsigned char *)text; *p != '\0'; ++p) {
    if (*p < '0' || *p > '9') return false;
    const uint64_t digit = (uint64_t)(*p - (unsigned char)'0');
    if (value > (UINT64_MAX - digit) / 10U) return false;
    value = value * 10U + digit;
  }
  *out = value;
  return true;
}

static bool valid_device_number(const char *text) {
  if (text == NULL) return false;
  const char *colon = strchr(text, ':');
  if (colon == NULL || colon == text || colon[1] == '\0') return false;
  for (const char *p = text; p < colon; ++p)
    if (*p < '0' || *p > '9') return false;
  for (const char *p = colon + 1; *p != '\0'; ++p)
    if (*p < '0' || *p > '9') return false;
  return true;
}

/* mountinfo escapes whitespace and backslashes as three-digit octal. */
static bool unescape_field(char *text) {
  size_t read_pos = 0;
  size_t write_pos = 0;
  while (text[read_pos] != '\0') {
    if (text[read_pos] == '\\' &&
        text[read_pos + 1] >= '0' && text[read_pos + 1] <= '7' &&
        text[read_pos + 2] >= '0' && text[read_pos + 2] <= '7' &&
        text[read_pos + 3] >= '0' && text[read_pos + 3] <= '7') {
      const unsigned int value =
          (unsigned int)(text[read_pos + 1] - '0') * 64U +
          (unsigned int)(text[read_pos + 2] - '0') * 8U +
          (unsigned int)(text[read_pos + 3] - '0');
      if (value == 0U || value > 255U) return false;
      text[write_pos++] = (char)value;
      read_pos += 4U;
      continue;
    }
    text[write_pos++] = text[read_pos++];
  }
  text[write_pos] = '\0';
  return true;
}

static bool path_is_or_below(const char *path, const char *prefix) {
  if (path == NULL || prefix == NULL) return false;
  if (strcmp(prefix, "/") == 0) return path[0] == '/';
  const size_t n = strlen(prefix);
  return strncmp(path, prefix, n) == 0 &&
         (path[n] == '\0' || path[n] == '/');
}

static bool path_overlaps(const char *path, const char *critical) {
  return path_is_or_below(path, critical) ||
         path_is_or_below(critical, path);
}

/*
 * Preserve framework/provider roots. A root overlay mounted at /product or
 * over provider directories can leave WebView and DocumentsUI resolving
 * resources through an inconsistent view after cleanup.
 */
static bool is_critical_target(const char *target) {
  static const char *const critical_paths[] = {
      "/product",
      "/system/app",
      "/system/priv-app",
      "/system/overlay",
      "/system_ext/app",
      "/system_ext/priv-app",
      "/system_ext/overlay",
      "/product/app",
      "/product/priv-app",
      "/product/overlay",
      "/vendor/overlay",
      "/odm/overlay",
      "/system/framework",
      "/system_ext/framework",
      "/product/framework",
      "/system/lib",
      "/system/lib64",
      "/system_ext/lib",
      "/system_ext/lib64",
      "/product/lib",
      "/product/lib64",
      "/vendor/lib",
      "/vendor/lib64",
      "/odm/lib",
      "/odm/lib64",
      "/system/fonts",
      "/system_ext/fonts",
      "/product/fonts",
      "/vendor/fonts",
      "/odm/fonts",
      "/system/etc/fonts",
      "/system_ext/etc/fonts",
      "/product/etc/fonts",
      "/vendor/etc/fonts",
      "/system/etc/permissions",
      "/system_ext/etc/permissions",
      "/product/etc/permissions",
      "/vendor/etc/permissions",
      "/system/etc/sysconfig",
      "/system_ext/etc/sysconfig",
      "/product/etc/sysconfig",
      "/vendor/etc/sysconfig",
      "/apex"
  };
  for (size_t i = 0; i < sizeof(critical_paths) / sizeof(critical_paths[0]); ++i) {
    if (path_overlaps(target, critical_paths[i])) return true;
  }
  return false;
}

static bool contains_module_path_option(const char *options) {
  static const char needle[] = "/data/adb/modules";
  const size_t needle_len = sizeof(needle) - 1U;
  const char *p = options;
  while ((p = strstr(p, needle)) != NULL) {
    const bool left_ok = p == options || p[-1] == '=' || p[-1] == ':' ||
                         p[-1] == ',';
    const char right = p[needle_len];
    const bool right_ok = right == '\0' || right == '/' || right == ':' ||
                          right == ',';
    if (left_ok && right_ok) return true;
    p += needle_len;
  }
  return false;
}

static bool source_matches_root(const char *source,
                                enum rz_mount_root_kind root_kind) {
  switch (root_kind) {
    case RZ_MOUNT_ROOT_KSU:
      return strcmp(source, "KSU") == 0;
    case RZ_MOUNT_ROOT_APATCH:
      return strcmp(source, "APatch") == 0 ||
             strcmp(source, "kpatch") == 0;
    case RZ_MOUNT_ROOT_MAGISK:
      return strcmp(source, "magisk") == 0 ||
             strcmp(source, "worker") == 0;
    default:
      return false;
  }
}

static bool is_loop_device_source(const char *source) {
  static const char prefix[] = "/dev/block/loop";
  const size_t n = sizeof(prefix) - 1U;
  if (strncmp(source, prefix, n) != 0 || source[n] == '\0') return false;
  for (const char *p = source + n; *p != '\0'; ++p)
    if (*p < '0' || *p > '9') return false;
  return true;
}

static bool parse_mount_line(char *line, struct parsed_mount *out) {
  char *save = NULL;
  char *id_text = strtok_r(line, " \t", &save);
  char *parent_text = strtok_r(NULL, " \t", &save);
  char *device_text = strtok_r(NULL, " \t", &save);
  char *root_text = strtok_r(NULL, " \t", &save);
  char *target_text = strtok_r(NULL, " \t", &save);
  char *mount_options = strtok_r(NULL, " \t", &save);
  if (id_text == NULL || parent_text == NULL || device_text == NULL ||
      root_text == NULL || target_text == NULL || mount_options == NULL)
    return false;

  uint64_t parent_id = 0;
  if (!parse_u64(id_text, &out->id) ||
      !parse_u64(parent_text, &parent_id) ||
      !valid_device_number(device_text))
    return false;
  (void)parent_id;

  char *separator = NULL;
  char *token = NULL;
  while ((token = strtok_r(NULL, " \t", &save)) != NULL) {
    if (strcmp(token, "-") == 0) {
      separator = token;
      break;
    }
  }
  if (separator == NULL) return false;

  char *filesystem_type = strtok_r(NULL, " \t", &save);
  char *source_text = strtok_r(NULL, " \t", &save);
  char *super_options = strtok_r(NULL, " \t", &save);
  if (filesystem_type == NULL || source_text == NULL ||
      super_options == NULL || strtok_r(NULL, " \t", &save) != NULL)
    return false;

  if (!unescape_field(root_text) || !unescape_field(target_text) ||
      !unescape_field(source_text))
    return false;
  if (root_text[0] != '/' || target_text[0] != '/' ||
      strlen(target_text) >= (size_t)PATH_MAX)
    return false;

  out->root = strdup(root_text);
  out->target = strdup(target_text);
  out->source = strdup(source_text);
  out->super_options = strdup(super_options);
  if (out->root == NULL || out->target == NULL || out->source == NULL ||
      out->super_options == NULL) {
    free(out->root);
    free(out->target);
    free(out->source);
    free(out->super_options);
    memset(out, 0, sizeof(*out));
    return false;
  }
  return true;
}

static bool parsed_mounts_append(struct parsed_mounts *mounts,
                                 struct parsed_mount *entry) {
  if (mounts->count >= RZ_MOUNTINFO_MAX_ENTRIES) {
    errno = E2BIG;
    return false;
  }
  if (mounts->count == SIZE_MAX / sizeof(*mounts->items)) {
    errno = EOVERFLOW;
    return false;
  }
  struct parsed_mount *grown =
      realloc(mounts->items, (mounts->count + 1U) * sizeof(*mounts->items));
  if (grown == NULL) return false;
  mounts->items = grown;
  mounts->items[mounts->count++] = *entry;
  memset(entry, 0, sizeof(*entry));
  return true;
}

static bool parse_mountinfo(const char *text, size_t length,
                            struct parsed_mounts *mounts) {
  if (text == NULL || length == 0U ||
      length > (size_t)RZ_MOUNTINFO_MAX_BYTES) {
    errno = EINVAL;
    return false;
  }

  size_t offset = 0;
  while (offset < length) {
    size_t end = offset;
    while (end < length && text[end] != '\n') ++end;
    size_t line_len = end - offset;
    if (line_len > 0U && text[offset + line_len - 1U] == '\r') --line_len;
    if (line_len == 0U || line_len > (size_t)RZ_MOUNTINFO_MAX_LINE) {
      errno = EINVAL;
      return false;
    }

    char *line = malloc(line_len + 1U);
    if (line == NULL) return false;
    memcpy(line, text + offset, line_len);
    line[line_len] = '\0';

    struct parsed_mount entry;
    memset(&entry, 0, sizeof(entry));
    errno = 0;
    const bool parsed = parse_mount_line(line, &entry);
    free(line);
    if (!parsed) {
      if (errno == 0) errno = EINVAL;
      return false;
    }
    if (!parsed_mounts_append(mounts, &entry)) {
      free(entry.root);
      free(entry.target);
      free(entry.source);
      free(entry.super_options);
      return false;
    }

    offset = end < length ? end + 1U : end;
  }

  if (mounts->count == 0U) {
    errno = EINVAL;
    return false;
  }
  return true;
}

static bool is_root_trace(const struct parsed_mount *entry,
                          enum rz_mount_root_kind root_kind,
                          const char *ksu_loop_source) {
  return path_is_or_below(entry->root, "/adb/modules") ||
         path_is_or_below(entry->target, "/data/adb/modules") ||
         source_matches_root(entry->source, root_kind) ||
         (ksu_loop_source != NULL &&
          strcmp(entry->source, ksu_loop_source) == 0) ||
         contains_module_path_option(entry->super_options);
}

static int compare_target_descending(const void *left, const void *right) {
  const struct rz_mount_target *a = left;
  const struct rz_mount_target *b = right;
  if (a->mount_id > b->mount_id) return -1;
  if (a->mount_id < b->mount_id) return 1;
  return 0;
}

void rz_mount_plan_destroy(struct rz_mount_plan *plan) {
  if (plan == NULL) return;
  for (size_t i = 0; i < plan->count; ++i) free(plan->targets[i].path);
  free(plan->targets);
  memset(plan, 0, sizeof(*plan));
}

int rz_mount_plan_build(const char *text, size_t length,
                        enum rz_mount_root_kind root_kind,
                        struct rz_mount_plan *plan) {
  if (plan == NULL) {
    errno = EINVAL;
    return -1;
  }
  memset(plan, 0, sizeof(*plan));
  if (root_kind != RZ_MOUNT_ROOT_KSU &&
      root_kind != RZ_MOUNT_ROOT_APATCH &&
      root_kind != RZ_MOUNT_ROOT_MAGISK) {
    errno = EINVAL;
    return -1;
  }

  struct parsed_mounts mounts;
  memset(&mounts, 0, sizeof(mounts));
  if (!parse_mountinfo(text, length, &mounts)) {
    parsed_mounts_destroy(&mounts);
    return -1;
  }

  const char *ksu_loop_source = NULL;
  if (root_kind == RZ_MOUNT_ROOT_KSU) {
    for (size_t i = 0; i < mounts.count; ++i) {
      const struct parsed_mount *entry = &mounts.items[i];
      if (strcmp(entry->target, "/data/adb/modules") == 0 &&
          is_loop_device_source(entry->source)) {
        ksu_loop_source = entry->source;
        break;
      }
    }
  }

  for (size_t i = 0; i < mounts.count; ++i) {
    const struct parsed_mount *entry = &mounts.items[i];
    if (!is_root_trace(entry, root_kind, ksu_loop_source)) continue;

    if (is_critical_target(entry->target)) {
      ++plan->protected_count;
      continue;
    }

    struct rz_mount_target *grown =
        realloc(plan->targets, (plan->count + 1U) * sizeof(*plan->targets));
    if (grown == NULL) {
      parsed_mounts_destroy(&mounts);
      rz_mount_plan_destroy(plan);
      return -1;
    }
    plan->targets = grown;
    plan->targets[plan->count].mount_id = entry->id;
    plan->targets[plan->count].path = strdup(entry->target);
    if (plan->targets[plan->count].path == NULL) {
      parsed_mounts_destroy(&mounts);
      rz_mount_plan_destroy(plan);
      return -1;
    }
    ++plan->count;
  }

  parsed_mounts_destroy(&mounts);
  if (plan->count > 1U) {
    qsort(plan->targets, plan->count, sizeof(*plan->targets),
          compare_target_descending);
  }
  return 0;
}
