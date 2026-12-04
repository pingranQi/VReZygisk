/* SPDX-License-Identifier: GPL-3.0-or-later */
/* /data/adb/modules/rezygisk/loader/src/injector/mount_restore.h */
#ifndef REZYGISK_MOUNT_RESTORE_H
#define REZYGISK_MOUNT_RESTORE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct rz_mount_restore_target {
  uint64_t mount_id;
  char *path;
};

struct rz_mount_restore_plan {
  struct rz_mount_restore_target *targets;
  size_t count;
};

/*
 * Parse mountinfo and collect only root/module mount traces.
 * The returned plan owns its paths and must be released with
 * rz_mount_restore_plan_destroy().
 */
bool rz_mount_restore_collect(const char *mountinfo, size_t length,
                              struct rz_mount_restore_plan *plan);
void rz_mount_restore_plan_destroy(struct rz_mount_restore_plan *plan);
bool rz_mount_restore_plan_has_product_target(
    const struct rz_mount_restore_plan *plan);

/*
 * Create a private copy of the current mount namespace, detach root traces
 * from that copy in descending mount-ID order, verify the result, and refresh
 * bionic's cached /proc/self/mounts line.
 *
 * false means the caller must fall back to its cached clean namespace.
 */
bool rz_mount_restore_here(void);

#endif /* REZYGISK_MOUNT_RESTORE_H */
