#ifndef RZ_MOUNTINFO_H
#define RZ_MOUNTINFO_H

#include <stddef.h>
#include <stdint.h>

enum rz_mount_root_kind {
  RZ_MOUNT_ROOT_KSU = 1,
  RZ_MOUNT_ROOT_APATCH = 2,
  RZ_MOUNT_ROOT_MAGISK = 3
};

struct rz_mount_target {
  uint64_t mount_id;
  char *path;
};

struct rz_mount_plan {
  struct rz_mount_target *targets;
  size_t count;
  size_t protected_count;
};

/*
 * Parse a complete /proc/<pid>/mountinfo snapshot and build a detach-only
 * plan. Any malformed/truncated record rejects the whole plan.
 * Returns 0 on success, -1 with errno set on failure.
 */
int rz_mount_plan_build(const char *text, size_t length,
                        enum rz_mount_root_kind root_kind,
                        struct rz_mount_plan *plan);

void rz_mount_plan_destroy(struct rz_mount_plan *plan);

#endif /* RZ_MOUNTINFO_H */
