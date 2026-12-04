/* SPDX-License-Identifier: GPL-3.0-or-later */
/* /data/adb/modules/rezygisk/loader/src/include/mount_restore.h */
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

/* Parse mountinfo and select only root/module traces, ordered by mount ID. */
bool rz_mount_restore_collect(const char *mountinfo, size_t length,
                              struct rz_mount_restore_plan *plan);
bool rz_mount_restore_collect_proc(struct rz_mount_restore_plan *plan);
void rz_mount_restore_plan_destroy(struct rz_mount_restore_plan *plan);
bool rz_mount_restore_plan_has_product_target(
    const struct rz_mount_restore_plan *plan);

/* Detach an already-selected plan and verify no root traces remain. */
bool rz_mount_restore_detach_plan(
    const struct rz_mount_restore_plan *plan);

/* unshare a process-local mount tree, revert traces, verify and refresh libc. */
bool rz_mount_restore_here(void);

#endif /* REZYGISK_MOUNT_RESTORE_H */
