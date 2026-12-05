/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef REZYGISK_MOUNTINFO_H
#define REZYGISK_MOUNTINFO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct rz_mount_target {
  uint64_t mount_id;
  char *path;
  bool critical;
};

struct rz_mount_plan {
  struct rz_mount_target *targets;
  size_t count;
  bool has_critical_mount;
  size_t critical_count;
};

/* Parses a complete /proc/<pid>/mountinfo snapshot. Malformed/truncated input
 * fails closed; successful plans are sorted by descending mount ID. */
bool rz_mount_plan_parse(const char *data, size_t length,
                         struct rz_mount_plan *out);
bool rz_mount_plan_read(const char *path, struct rz_mount_plan *out);
void rz_mount_plan_destroy(struct rz_mount_plan *plan);

#endif /* REZYGISK_MOUNTINFO_H */
