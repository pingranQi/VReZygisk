/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "mountinfo.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define RZ_MOUNTINFO_MAX_BYTES (4U * 1024U * 1024U)
#define RZ_MOUNTINFO_MAX_TARGETS 512U
#define RZ_MOUNTINFO_MAX_PATH 4096U

struct rz_span {
  const char *data;
  size_t size;
};

struct rz_parsed_line {
  uint64_t mount_id;
  struct rz_span root;
  struct rz_span target;
  struct rz_span source;
  struct rz_span super_options;
};

static bool span_equal(struct rz_span value, const char *text) {
  size_t n = strlen(text);
  return value.size == n && memcmp(value.data, text, n) == 0;
}

static bool span_starts_with(struct rz_span value, const char *prefix) {
  size_t n = strlen(prefix);
  return value.size >= n && memcmp(value.data, prefix, n) == 0;
}

static bool span_contains(struct rz_span value, const char *needle) {
  size_t n = strlen(needle);
  if (n == 0 || value.size < n) return false;
  for (size_t i = 0; i <= value.size - n; ++i) {
    if (memcmp(value.data + i, needle, n) == 0) return true;
  }
  return false;
}

static bool parse_u64(struct rz_span value, uint64_t *out) {
  if (value.size == 0) return false;
  uint64_t result = 0;
  for (size_t i = 0; i < value.size; ++i) {
    unsigned char c = (unsigned char)value.data[i];
    if (c < '0' || c > '9') return false;
    uint64_t digit = (uint64_t)(c - '0');
    if (result > (UINT64_MAX - digit) / 10U) return false;
    result = result * 10U + digit;
  }
  *out = result;
  return true;
}

static struct rz_span next_token(struct rz_span *rest) {
  while (rest->size && rest->data[0] == ' ') {
    ++rest->data;
    --rest->size;
  }
  size_t n = 0;
  while (n < rest->size && rest->data[n] != ' ') ++n;
  struct rz_span token = { rest->data, n };
  if (n < rest->size) {
    rest->data += n + 1;
    rest->size -= n + 1;
  } else {
    rest->data += n;
    rest->size = 0;
  }
  return token;
}

static bool parse_line(struct rz_span line, struct rz_parsed_line *out) {
  if (line.size && line.data[line.size - 1] == '\r') --line.size;
  if (!line.size) return false;

  struct rz_span rest = line;
  struct rz_span id = next_token(&rest);
  struct rz_span parent = next_token(&rest);
  struct rz_span device = next_token(&rest);
  struct rz_span root = next_token(&rest);
  struct rz_span target = next_token(&rest);
  struct rz_span mount_options = next_token(&rest);
  (void)parent;
  (void)mount_options;

  if (!id.size || !parent.size || !device.size || !root.size ||
      !target.size || target.size >= RZ_MOUNTINFO_MAX_PATH ||
      !mount_options.size) return false;

  uint64_t mount_id = 0;
  uint64_t parent_id = 0;
  if (!parse_u64(id, &mount_id) || mount_id == 0 ||
      !parse_u64(parent, &parent_id)) return false;
  (void)parent_id;

  const char *colon = memchr(device.data, ':', device.size);
  if (!colon) return false;
  struct rz_span major = { device.data, (size_t)(colon - device.data) };
  struct rz_span minor = {
    colon + 1,
    device.size - (size_t)(colon + 1 - device.data)
  };
  uint64_t major_id = 0;
  uint64_t minor_id = 0;
  if (!parse_u64(major, &major_id) || !parse_u64(minor, &minor_id))
    return false;
  (void)major_id;
  (void)minor_id;

  bool separator = false;
  while (rest.size) {
    struct rz_span token = next_token(&rest);
    if (span_equal(token, "-")) {
      separator = true;
      break;
    }
  }
  if (!separator) return false;

  struct rz_span fs_type = next_token(&rest);
  struct rz_span source = next_token(&rest);
  struct rz_span super_options = next_token(&rest);
  if (!fs_type.size || !source.size || !super_options.size) return false;

  out->mount_id = mount_id;
  out->root = root;
  out->target = target;
  out->source = source;
  out->super_options = super_options;
  return true;
}

static bool path_prefix(struct rz_span path, const char *prefix) {
  size_t n = strlen(prefix);
  if (path.size < n || memcmp(path.data, prefix, n) != 0) return false;
  return path.size == n || prefix[n - 1] == '/' || path.data[n] == '/';
}

static bool span_has_root_trace(struct rz_parsed_line *entry,
                                struct rz_span ksu_loop_source) {
  if (path_prefix(entry->root, "/adb/modules")) return true;
  if (span_equal(entry->target, "/data/adb") ||
      path_prefix(entry->target, "/data/adb/")) return true;

  if (span_equal(entry->source, "KSU") ||
      span_equal(entry->source, "magisk") ||
      span_equal(entry->source, "APatch") ||
      span_equal(entry->source, "kpatch") ||
      span_equal(entry->source, "worker")) return true;

  if (ksu_loop_source.size &&
      entry->source.size == ksu_loop_source.size &&
      memcmp(entry->source.data, ksu_loop_source.data,
             ksu_loop_source.size) == 0) return true;

  return span_contains(entry->super_options, "/adb/modules") ||
         span_contains(entry->super_options, "/data/adb/");
}

static bool decode_path(struct rz_span encoded, char **out) {
  if (!encoded.size || encoded.size >= RZ_MOUNTINFO_MAX_PATH ||
      encoded.data[0] != '/') return false;
  char *path = malloc(encoded.size + 1);
  if (!path) return false;

  size_t w = 0;
  for (size_t r = 0; r < encoded.size; ++r) {
    unsigned char c = (unsigned char)encoded.data[r];
    if (c == '\\' && r + 3 < encoded.size &&
        encoded.data[r + 1] >= '0' && encoded.data[r + 1] <= '7' &&
        encoded.data[r + 2] >= '0' && encoded.data[r + 2] <= '7' &&
        encoded.data[r + 3] >= '0' && encoded.data[r + 3] <= '7') {
      unsigned value = (unsigned)(encoded.data[r + 1] - '0') * 64U +
                       (unsigned)(encoded.data[r + 2] - '0') * 8U +
                       (unsigned)(encoded.data[r + 3] - '0');
      if (value == 0) {
        free(path);
        return false;
      }
      path[w++] = (char)value;
      r += 3;
    } else {
      path[w++] = (char)c;
    }
  }
  path[w] = '\0';
  *out = path;
  return true;
}

static int compare_targets_desc(const void *lhs, const void *rhs) {
  const struct rz_mount_target *a = lhs;
  const struct rz_mount_target *b = rhs;
  if (a->mount_id < b->mount_id) return 1;
  if (a->mount_id > b->mount_id) return -1;
  return 0;
}

void rz_mount_plan_destroy(struct rz_mount_plan *plan) {
  if (!plan) return;
  for (size_t i = 0; i < plan->count; ++i) free(plan->targets[i].path);
  free(plan->targets);
  memset(plan, 0, sizeof(*plan));
}

bool rz_mount_plan_parse(const char *data, size_t length,
                         struct rz_mount_plan *out) {
  if (!out || (!data && length)) return false;
  memset(out, 0, sizeof(*out));
  if (length > RZ_MOUNTINFO_MAX_BYTES) return false;

  struct rz_span ksu_loop_source = { 0 };
  size_t pos = 0;

  /* First pass finds the KSU loop device backing /data/adb/modules. */
  while (pos < length) {
    size_t end = pos;
    while (end < length && data[end] != '\n') ++end;
    struct rz_span line = { data + pos, end - pos };
    struct rz_parsed_line entry;
    if (!parse_line(line, &entry)) goto fail;
    if (span_equal(entry.target, "/data/adb/modules") &&
        span_starts_with(entry.source, "/dev/block/loop")) {
      ksu_loop_source = entry.source;
      break;
    }
    pos = end < length ? end + 1 : length;
  }

  pos = 0;
  while (pos < length) {
    size_t end = pos;
    while (end < length && data[end] != '\n') ++end;
    struct rz_span line = { data + pos, end - pos };
    struct rz_parsed_line entry;
    if (!parse_line(line, &entry)) goto fail;

    if (span_has_root_trace(&entry, ksu_loop_source)) {
      if (out->count >= RZ_MOUNTINFO_MAX_TARGETS) goto fail;
      struct rz_mount_target *grown =
          realloc(out->targets, (out->count + 1) * sizeof(*out->targets));
      if (!grown) goto fail;
      out->targets = grown;

      char *path = NULL;
      if (!decode_path(entry.target, &path)) goto fail;
      bool critical = span_equal(entry.target, "/product") ||
                      span_equal(entry.target, "/system/fonts");
      out->targets[out->count].mount_id = entry.mount_id;
      out->targets[out->count].path = path;
      out->targets[out->count].critical = critical;
      ++out->count;

      if (critical) {
        out->has_critical_mount = true;
        ++out->critical_count;
      }
    }

    pos = end < length ? end + 1 : length;
  }

  if (out->count > 1)
    qsort(out->targets, out->count, sizeof(*out->targets),
          compare_targets_desc);
  return true;

fail:
  rz_mount_plan_destroy(out);
  return false;
}

bool rz_mount_plan_read(const char *path, struct rz_mount_plan *out) {
  if (!path || !out) return false;
  memset(out, 0, sizeof(*out));

  int fd = open(path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return false;

  size_t capacity = 16384;
  size_t length = 0;
  char *buffer = malloc(capacity);
  if (!buffer) {
    close(fd);
    return false;
  }

  bool ok = true;
  for (;;) {
    if (length == capacity) {
      if (capacity >= RZ_MOUNTINFO_MAX_BYTES) {
        ok = false;
        break;
      }
      size_t next = capacity * 2;
      if (next > RZ_MOUNTINFO_MAX_BYTES) next = RZ_MOUNTINFO_MAX_BYTES;
      char *grown = realloc(buffer, next);
      if (!grown) {
        ok = false;
        break;
      }
      buffer = grown;
      capacity = next;
    }

    ssize_t n = read(fd, buffer + length, capacity - length);
    if (n < 0) {
      if (errno == EINTR) continue;
      ok = false;
      break;
    }
    if (n == 0) break;
    length += (size_t)n;
  }

  int saved_errno = errno;
  close(fd);
  if (ok) ok = rz_mount_plan_parse(buffer, length, out);
  free(buffer);
  errno = saved_errno;
  return ok;
}
