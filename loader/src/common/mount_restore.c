/* SPDX-License-Identifier: GPL-3.0-or-later */
/* /data/adb/modules/rezygisk/loader/src/common/mount_restore.c */
#include "mount_restore.h"

#include <errno.h>
#include <fcntl.h>
#include <mntent.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <unistd.h>

#define RZ_MOUNTINFO_MAX_BYTES (4U * 1024U * 1024U)
#define RZ_MOUNTINFO_MAX_ENTRIES 65536U

struct mount_field {
  const char *data;
  size_t length;
};

struct parsed_mount {
  uint64_t mount_id;
  struct mount_field root;
  struct mount_field target;
  struct mount_field source;
  struct mount_field super_options;
};

static bool field_equals(struct mount_field field, const char *value) {
  const size_t length = strlen(value);
  return field.length == length &&
         memcmp(field.data, value, length) == 0;
}

static bool field_starts_with(struct mount_field field, const char *prefix) {
  const size_t length = strlen(prefix);
  return field.length >= length &&
         memcmp(field.data, prefix, length) == 0;
}

static bool parse_u64(struct mount_field field, uint64_t *value) {
  if (field.length == 0) return false;

  uint64_t parsed = 0;
  for (size_t i = 0; i < field.length; ++i) {
    const char c = field.data[i];
    if (c < '0' || c > '9') return false;

    const uint64_t digit = (uint64_t)(c - '0');
    if (parsed > (UINT64_MAX - digit) / 10U) return false;
    parsed = parsed * 10U + digit;
  }

  *value = parsed;
  return true;
}

static bool next_field(const char **cursor, const char *end,
                       struct mount_field *field) {
  while (*cursor < end && **cursor == ' ') ++*cursor;
  if (*cursor == end) return false;

  const char *start = *cursor;
  while (*cursor < end && **cursor != ' ') ++*cursor;

  field->data = start;
  field->length = (size_t)(*cursor - start);
  return field->length != 0;
}

static bool parse_mount_line(const char *line, size_t length,
                             struct parsed_mount *mount) {
  if (length != 0 && line[length - 1] == '\r') --length;
  if (length == 0) return false;

  const char *cursor = line;
  const char *end = line + length;
  struct mount_field id = {0}, ignored = {0}, root = {0}, target = {0};
  struct mount_field field = {0};

  if (!next_field(&cursor, end, &id) ||
      !next_field(&cursor, end, &ignored) ||  // parent ID
      !next_field(&cursor, end, &ignored) ||  // major:minor
      !next_field(&cursor, end, &root) ||
      !next_field(&cursor, end, &target) ||
      !next_field(&cursor, end, &ignored)) {
    return false;
  }

  uint64_t mount_id = 0;
  if (!parse_u64(id, &mount_id)) return false;

  bool separator_found = false;
  while (next_field(&cursor, end, &field)) {
    if (field_equals(field, "-")) {
      separator_found = true;
      break;
    }
  }
  if (!separator_found) return false;

  struct mount_field fs_type = {0}, source = {0}, super_options = {0};
  if (!next_field(&cursor, end, &fs_type) ||
      !next_field(&cursor, end, &source) ||
      !next_field(&cursor, end, &super_options)) {
    return false;
  }

  (void)fs_type; /* Validate the field even though selection does not use it. */
  mount->mount_id = mount_id;
  mount->root = root;
  mount->target = target;
  mount->source = source;
  mount->super_options = super_options;
  return true;
}

/* Prefix checks must respect path-component boundaries. */
static bool path_at_or_below(struct mount_field path, const char *prefix) {
  const size_t length = strlen(prefix);
  if (path.length < length ||
      memcmp(path.data, prefix, length) != 0) {
    return false;
  }

  return path.length == length || path.data[length] == '/';
}

static bool contains_module_path(struct mount_field options) {
  static const char *const paths[] = {
      "/data/adb/modules",
      "/adb/modules",
  };

  for (size_t p = 0; p < sizeof(paths) / sizeof(paths[0]); ++p) {
    const size_t path_length = strlen(paths[p]);
    if (options.length < path_length) continue;

    for (size_t i = 0; i + path_length <= options.length; ++i) {
      if (memcmp(options.data + i, paths[p], path_length) != 0) continue;

      const bool left_boundary =
          i == 0 || options.data[i - 1] == '=' ||
          options.data[i - 1] == ':' || options.data[i - 1] == ',';
      const size_t after = i + path_length;
      const bool right_boundary =
          after == options.length || options.data[after] == '/' ||
          options.data[after] == ':' || options.data[after] == ',';

      if (left_boundary && right_boundary) return true;
    }
  }

  return false;
}

static bool source_is_root_impl(struct mount_field source) {
  return field_equals(source, "KSU") ||
         field_equals(source, "APatch") ||
         field_equals(source, "kpatch") ||
         field_equals(source, "magisk") ||
         field_equals(source, "worker");
}

static bool mount_is_module_loop_source(const struct parsed_mount *mount) {
  return field_equals(mount->target, "/data/adb/modules") &&
         field_starts_with(mount->source, "/dev/block/loop");
}

static bool mount_is_root_trace(const struct parsed_mount *mount,
                                const char *loop_source) {
  if (path_at_or_below(mount->root, "/adb/modules")) return true;
  if (path_at_or_below(mount->target, "/data/adb/modules")) return true;
  if (source_is_root_impl(mount->source)) return true;

  if (loop_source != NULL &&
      mount->source.length == strlen(loop_source) &&
      memcmp(mount->source.data, loop_source, mount->source.length) == 0) {
    return true;
  }

  return contains_module_path(mount->super_options);
}

static char *unescape_mount_path(struct mount_field field) {
  char *path = malloc(field.length + 1U);
  if (path == NULL) return NULL;

  size_t output = 0;
  for (size_t i = 0; i < field.length; ++i) {
    if (field.data[i] == '\\' && i + 3U < field.length &&
        field.data[i + 1U] >= '0' && field.data[i + 1U] <= '7' &&
        field.data[i + 2U] >= '0' && field.data[i + 2U] <= '7' &&
        field.data[i + 3U] >= '0' && field.data[i + 3U] <= '7') {
      const unsigned value =
          (unsigned)(field.data[i + 1U] - '0') * 64U +
          (unsigned)(field.data[i + 2U] - '0') * 8U +
          (unsigned)(field.data[i + 3U] - '0');

      /* NUL cannot be represented in a mount path passed to umount2(). */
      if (value == 0U) {
        free(path);
        return NULL;
      }

      path[output++] = (char)value;
      i += 3U;
    } else {
      path[output++] = field.data[i];
    }
  }

  path[output] = '\0';
  if (path[0] != '/') {
    free(path);
    return NULL;
  }

  return path;
}

static int compare_target_descending(const void *left, const void *right) {
  const struct rz_mount_restore_target *a = left;
  const struct rz_mount_restore_target *b = right;

  if (a->mount_id == b->mount_id) return 0;
  return a->mount_id > b->mount_id ? -1 : 1;
}

static bool plan_append(struct rz_mount_restore_plan *plan,
                        const struct parsed_mount *mount) {
  if (plan->count >= RZ_MOUNTINFO_MAX_ENTRIES ||
      plan->count == SIZE_MAX / sizeof(*plan->targets)) {
    return false;
  }

  char *path = unescape_mount_path(mount->target);
  if (path == NULL) return false;

  struct rz_mount_restore_target *targets =
      realloc(plan->targets, (plan->count + 1U) * sizeof(*targets));
  if (targets == NULL) {
    free(path);
    return false;
  }

  plan->targets = targets;
  plan->targets[plan->count].mount_id = mount->mount_id;
  plan->targets[plan->count].path = path;
  ++plan->count;
  return true;
}

void rz_mount_restore_plan_destroy(struct rz_mount_restore_plan *plan) {
  if (plan == NULL) return;

  for (size_t i = 0; i < plan->count; ++i)
    free(plan->targets[i].path);

  free(plan->targets);
  plan->targets = NULL;
  plan->count = 0;
}

bool rz_mount_restore_plan_has_product_target(
    const struct rz_mount_restore_plan *plan) {
  if (plan == NULL) return false;

  for (size_t i = 0; i < plan->count; ++i) {
    if (strcmp(plan->targets[i].path, "/product") == 0) return true;
  }

  return false;
}

bool rz_mount_restore_collect(const char *mountinfo, size_t length,
                              struct rz_mount_restore_plan *plan) {
  if (mountinfo == NULL || plan == NULL || length == 0 ||
      length > RZ_MOUNTINFO_MAX_BYTES) {
    return false;
  }

  plan->targets = NULL;
  plan->count = 0;

  /* Pass one: identify the exact KSU module-store loop source, if present. */
  char *loop_source = NULL;
  size_t offset = 0;
  size_t lines = 0;

  while (offset < length) {
    const char *line = mountinfo + offset;
    const char *newline = memchr(line, '\n', length - offset);
    const size_t line_length =
        newline != NULL ? (size_t)(newline - line) : length - offset;
    offset += line_length + (newline != NULL ? 1U : 0U);

    if (line_length == 0) continue;

    struct parsed_mount mount = {0};
    if (!parse_mount_line(line, line_length, &mount)) goto fail;
    ++lines;

    if (mount_is_module_loop_source(&mount)) {
      char *candidate = malloc(mount.source.length + 1U);
      if (candidate == NULL) goto fail;
      memcpy(candidate, mount.source.data, mount.source.length);
      candidate[mount.source.length] = '\0';

      if (loop_source != NULL && strcmp(loop_source, candidate) != 0) {
        free(candidate);
        goto fail;
      }

      if (loop_source == NULL) loop_source = candidate;
      else free(candidate);
    }
  }

  if (lines == 0) goto fail;

  /* Pass two: select only root/module traces. */
  offset = 0;
  while (offset < length) {
    const char *line = mountinfo + offset;
    const char *newline = memchr(line, '\n', length - offset);
    const size_t line_length =
        newline != NULL ? (size_t)(newline - line) : length - offset;
    offset += line_length + (newline != NULL ? 1U : 0U);

    if (line_length == 0) continue;

    struct parsed_mount mount = {0};
    if (!parse_mount_line(line, line_length, &mount)) goto fail;
    if (mount_is_root_trace(&mount, loop_source) &&
        !plan_append(plan, &mount)) {
      goto fail;
    }
  }

  free(loop_source);
  if (plan->count > 1U) {
    qsort(plan->targets, plan->count, sizeof(*plan->targets),
          compare_target_descending);
  }
  return true;

fail:
  free(loop_source);
  rz_mount_restore_plan_destroy(plan);
  return false;
}

static bool read_mountinfo(char **contents, size_t *length) {
  *contents = NULL;
  *length = 0;

  const int fd = open("/proc/self/mountinfo", O_RDONLY | O_CLOEXEC);
  if (fd == -1) return false;

  size_t capacity = 8192U;
  char *buffer = malloc(capacity);
  if (buffer == NULL) {
    close(fd);
    return false;
  }

  bool ok = true;
  for (;;) {
    if (*length == capacity) {
      if (capacity >= RZ_MOUNTINFO_MAX_BYTES) {
        ok = false;
        break;
      }

      size_t next = capacity * 2U;
      if (next > RZ_MOUNTINFO_MAX_BYTES) next = RZ_MOUNTINFO_MAX_BYTES;
      char *grown = realloc(buffer, next);
      if (grown == NULL) {
        ok = false;
        break;
      }

      buffer = grown;
      capacity = next;
    }

    const ssize_t count = read(fd, buffer + *length, capacity - *length);
    if (count < 0) {
      if (errno == EINTR) continue;
      ok = false;
      break;
    }
    if (count == 0) break;
    *length += (size_t)count;
  }

  const int saved_errno = errno;
  close(fd);
  errno = saved_errno;

  if (!ok || *length == 0) {
    free(buffer);
    *length = 0;
    return false;
  }

  *contents = buffer;
  return true;
}

bool rz_mount_restore_collect_proc(struct rz_mount_restore_plan *plan) {
  char *mountinfo = NULL;
  size_t mountinfo_length = 0;
  if (!read_mountinfo(&mountinfo, &mountinfo_length)) return false;

  const bool parsed =
      rz_mount_restore_collect(mountinfo, mountinfo_length, plan);
  free(mountinfo);
  return parsed;
}

static bool verify_no_root_mounts_remain(void) {
  struct rz_mount_restore_plan remaining = {0};
  if (!rz_mount_restore_collect_proc(&remaining)) return false;

  const bool clean = remaining.count == 0;
  rz_mount_restore_plan_destroy(&remaining);
  return clean;
}

bool rz_mount_restore_detach_plan(
    const struct rz_mount_restore_plan *plan) {
  if (plan == NULL || rz_mount_restore_plan_has_product_target(plan))
    return false;

  for (size_t i = 0; i < plan->count; ++i) {
    if (umount2(plan->targets[i].path, MNT_DETACH) == -1)
      return false;
  }

  return verify_no_root_mounts_remain();
}

static bool refresh_mount_table_cache(void) {
  FILE *mounts = setmntent("/proc/self/mounts", "r");
  if (mounts == NULL) return false;

  size_t entries = 0;
  while (getmntent(mounts) != NULL) ++entries;
  endmntent(mounts);

  return entries != 0;
}

bool rz_mount_restore_here(void) {
  struct rz_mount_restore_plan plan = {0};
  if (!rz_mount_restore_collect_proc(&plan)) return false;

  if (rz_mount_restore_plan_has_product_target(&plan)) {
    rz_mount_restore_plan_destroy(&plan);
    return false;
  }

  if (plan.count == 0) {
    rz_mount_restore_plan_destroy(&plan);
    return refresh_mount_table_cache();
  }

  /*
   * Keep the original namespace pinned until every detach and verification
   * step succeeds. A partial revert can then be rolled back before fallback.
   */
  const int original_ns_fd =
      open("/proc/self/ns/mnt", O_RDONLY | O_CLOEXEC);
  if (original_ns_fd == -1) {
    rz_mount_restore_plan_destroy(&plan);
    return false;
  }

  /*
   * unshare(CLONE_NEWNS) gives this process a private copy. Linux converts
   * shared mounts to slave propagation in the new namespace, preventing
   * detach operations from propagating back to the zygote's namespace.
   */
  if (unshare(CLONE_NEWNS) == -1) {
    close(original_ns_fd);
    rz_mount_restore_plan_destroy(&plan);
    return false;
  }

  const bool restored = rz_mount_restore_detach_plan(&plan);
  rz_mount_restore_plan_destroy(&plan);
  const bool cache_refreshed =
      restored && refresh_mount_table_cache();

  if (!cache_refreshed) {
    /* Roll back the partial/private tree before trying the clean-ns fallback. */
    (void)setns(original_ns_fd, CLONE_NEWNS);
    close(original_ns_fd);
    return false;
  }

  close(original_ns_fd);
  return true;
}
