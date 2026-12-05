/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include "mount.h"

#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdbool.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

#include "logging.h"
#include "mountinfo.h"

static bool restore_namespace(int namespace_fd) {
  if (setns(namespace_fd, CLONE_NEWNS) == 0) return true;
  PLOGE("mount cleanup: failed to restore original mount namespace");
  return false;
}

bool rezygisk_mount_revert_current_process(bool *fallback_required) {
  if (fallback_required) *fallback_required = false;

  struct rz_mount_plan plan;
  if (!rz_mount_plan_read("/proc/self/mountinfo", &plan)) {
    LOGW("mount cleanup: mountinfo snapshot is incomplete; using namespace fallback");
    if (fallback_required) *fallback_required = true;
    return false;
  }

  /* Do not create a new mount namespace when there is nothing to revert.
   * In particular, keep Android's storage propagation untouched for ordinary
   * apps whose mount tree contains no root/module traces. */
  if (plan.count == 0) {
    LOGD("mount cleanup: no root/module mounts found; leaving namespace unchanged");
    rz_mount_plan_destroy(&plan);
    return true;
  }

  if (plan.has_critical_mount) {
    LOGW("mount cleanup: critical /product or /system/fonts mount found; refusing in-place detach");
    rz_mount_plan_destroy(&plan);
    if (fallback_required) *fallback_required = true;
    return false;
  }

  int original_ns = open("/proc/self/ns/mnt", O_RDONLY | O_CLOEXEC);
  if (original_ns < 0) {
    PLOGE("mount cleanup: open original mount namespace");
    rz_mount_plan_destroy(&plan);
    if (fallback_required) *fallback_required = true;
    return false;
  }

  struct stat original_stat;
  if (fstat(original_ns, &original_stat) != 0) {
    PLOGE("mount cleanup: stat original mount namespace");
    close(original_ns);
    rz_mount_plan_destroy(&plan);
    if (fallback_required) *fallback_required = true;
    return false;
  }

  if (unshare(CLONE_NEWNS) != 0) {
    PLOGE("mount cleanup: unshare mount namespace");
    close(original_ns);
    rz_mount_plan_destroy(&plan);
    if (fallback_required) *fallback_required = true;
    return false;
  }

  struct stat isolated_stat;
  if (stat("/proc/self/ns/mnt", &isolated_stat) != 0) {
    PLOGE("mount cleanup: stat isolated mount namespace");
    (void)restore_namespace(original_ns);
    close(original_ns);
    rz_mount_plan_destroy(&plan);
    if (fallback_required) *fallback_required = true;
    return false;
  }
  if (isolated_stat.st_dev == original_stat.st_dev &&
      isolated_stat.st_ino == original_stat.st_ino) {
    LOGE("mount cleanup: unshare did not create a distinct mount namespace");
    (void)restore_namespace(original_ns);
    close(original_ns);
    rz_mount_plan_destroy(&plan);
    if (fallback_required) *fallback_required = true;
    return false;
  }

  /* Prevent outbound propagation while preserving inbound system mount events. */
  if (mount(NULL, "/", NULL, MS_REC | MS_SLAVE, NULL) != 0) {
    PLOGE("mount cleanup: make mount tree recursively slave");
    (void)restore_namespace(original_ns);
    close(original_ns);
    rz_mount_plan_destroy(&plan);
    if (fallback_required) *fallback_required = true;
    return false;
  }

  bool complete = true;
  for (size_t i = 0; i < plan.count; ++i) {
    if (umount2(plan.targets[i].path, MNT_DETACH) == 0) continue;
    if (errno == ENOENT) continue;

    PLOGE("mount cleanup: detach %s", plan.targets[i].path);
    complete = false;
    break;
  }
  rz_mount_plan_destroy(&plan);

  if (complete) {
    struct rz_mount_plan verify;
    if (!rz_mount_plan_read("/proc/self/mountinfo", &verify)) {
      LOGW("mount cleanup: post-detach verification failed");
      complete = false;
    } else {
      complete = verify.count == 0;
      if (!complete)
        LOGW("mount cleanup: %zu root/module mount(s) remain after detach",
             verify.count);
      rz_mount_plan_destroy(&verify);
    }
  }

  if (!complete) {
    (void)restore_namespace(original_ns);
    close(original_ns);
    if (fallback_required) *fallback_required = true;
    return false;
  }

  close(original_ns);
  LOGI("mount cleanup: detached root/module mounts in private namespace");
  return true;
}
