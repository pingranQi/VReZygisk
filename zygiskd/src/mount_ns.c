#include "utils.h"
#include "mountinfo.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define MOUNTINFO_READ_LIMIT (4U * 1024U * 1024U)
#define MOUNT_HELPER_TIMEOUT_MS 5000

static int clean_namespace_fd = -1;
static int mounted_namespace_fd = -1;

static bool read_mountinfo_file(pid_t pid, char **output, size_t *output_size) {
  char path[64];
  const int path_len = snprintf(path, sizeof(path), "/proc/%d/mountinfo", (int)pid);
  if (path_len < 0 || (size_t)path_len >= sizeof(path)) {
    errno = ENAMETOOLONG;
    return false;
  }

  int fd = open(path, O_RDONLY | O_CLOEXEC);
  if (fd == -1) return false;

  size_t capacity = 16384U;
  size_t used = 0U;
  char *buffer = malloc(capacity);
  if (buffer == NULL) {
    close(fd);
    return false;
  }

  bool ok = true;
  for (;;) {
    if (used == capacity) {
      if (capacity >= (size_t)MOUNTINFO_READ_LIMIT) {
        char probe;
        ssize_t n;
        do {
          n = read(fd, &probe, 1U);
        } while (n < 0 && errno == EINTR);
        if (n > 0) {
          errno = E2BIG;
          ok = false;
        } else if (n < 0) {
          ok = false;
        }
        break;
      }
      size_t next = capacity * 2U;
      if (next > (size_t)MOUNTINFO_READ_LIMIT)
        next = (size_t)MOUNTINFO_READ_LIMIT;
      char *grown = realloc(buffer, next);
      if (grown == NULL) {
        ok = false;
        break;
      }
      buffer = grown;
      capacity = next;
    }

    ssize_t n = read(fd, buffer + used, capacity - used);
    if (n < 0) {
      if (errno == EINTR) continue;
      ok = false;
      break;
    }
    if (n == 0) break;
    used += (size_t)n;
  }

  const int saved_errno = errno;
  close(fd);
  if (!ok || used == 0U) {
    free(buffer);
    errno = ok ? EINVAL : saved_errno;
    return false;
  }

  *output = buffer;
  *output_size = used;
  return true;
}

static int open_process_namespace(pid_t pid) {
  char path[64];
  const int n = snprintf(path, sizeof(path), "/proc/%d/ns/mnt", (int)pid);
  if (n < 0 || (size_t)n >= sizeof(path)) {
    errno = ENAMETOOLONG;
    return -1;
  }
  return open(path, O_RDONLY | O_CLOEXEC);
}

static void terminate_and_reap(pid_t child) {
  if (child <= 0) return;
  (void)kill(child, SIGKILL);
  int status = 0;
  while (waitpid(child, &status, 0) < 0 && errno == EINTR) {
  }
}

static bool write_byte(int fd, uint8_t value) {
  ssize_t n;
  do {
    n = write(fd, &value, sizeof(value));
  } while (n < 0 && errno == EINTR);
  return n == (ssize_t)sizeof(value);
}

static bool read_byte(int fd, uint8_t *value) {
  ssize_t n;
  do {
    n = read(fd, value, sizeof(*value));
  } while (n < 0 && errno == EINTR);
  return n == (ssize_t)sizeof(*value);
}

/*
 * Build in a disposable helper. The helper enters the pinned zygote namespace,
 * unshares it, makes propagation private, and only then detaches selected
 * mounts. The parent pins the resulting nsfs handle before reaping the helper.
 */
static int build_clean_namespace(int source_ns_fd,
                                 const struct rz_mount_plan *plan) {
  int sync_sockets[2] = {-1, -1};
  if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sync_sockets) != 0)
    return -1;

  const pid_t child = fork();
  if (child < 0) {
    const int saved_errno = errno;
    close(sync_sockets[0]);
    close(sync_sockets[1]);
    errno = saved_errno;
    return -1;
  }

  if (child == 0) {
    close(sync_sockets[0]);

    if (setns(source_ns_fd, CLONE_NEWNS) != 0) {
      (void)write_byte(sync_sockets[1], 0U);
      close(sync_sockets[1]);
      _exit(10);
    }
    if (unshare(CLONE_NEWNS) != 0) {
      (void)write_byte(sync_sockets[1], 0U);
      close(sync_sockets[1]);
      _exit(11);
    }
    /* Keep parent-to-child vold/storage propagation; block reverse propagation. */
    if (mount(NULL, "/", NULL, MS_REC | MS_SLAVE, NULL) != 0) {
      (void)write_byte(sync_sockets[1], 0U);
      close(sync_sockets[1]);
      _exit(12);
    }

    for (size_t i = 0; i < plan->count; ++i) {
      if (umount2(plan->targets[i].path, MNT_DETACH) != 0) {
        (void)write_byte(sync_sockets[1], 0U);
        close(sync_sockets[1]);
        _exit(13);
      }
    }

    if (!write_byte(sync_sockets[1], 1U)) {
      close(sync_sockets[1]);
      _exit(14);
    }

    uint8_t acknowledge = 0U;
    if (!read_byte(sync_sockets[1], &acknowledge) || acknowledge != 1U) {
      close(sync_sockets[1]);
      _exit(15);
    }
    close(sync_sockets[1]);
    _exit(0);
  }

  close(sync_sockets[1]);
  struct pollfd pfd = {
      .fd = sync_sockets[0],
      .events = POLLIN | POLLHUP,
      .revents = 0
  };
  int poll_result;
  do {
    poll_result = poll(&pfd, 1U, MOUNT_HELPER_TIMEOUT_MS);
  } while (poll_result < 0 && errno == EINTR);

  if (poll_result <= 0) {
    const int saved_errno = poll_result == 0 ? ETIMEDOUT : errno;
    close(sync_sockets[0]);
    terminate_and_reap(child);
    errno = saved_errno;
    return -1;
  }

  uint8_t child_ready = 0U;
  if (!read_byte(sync_sockets[0], &child_ready) || child_ready != 1U) {
    close(sync_sockets[0]);
    terminate_and_reap(child);
    errno = EIO;
    return -1;
  }

  char child_ns_path[64];
  const int path_len = snprintf(child_ns_path, sizeof(child_ns_path),
                                "/proc/%d/ns/mnt", (int)child);
  if (path_len < 0 || (size_t)path_len >= sizeof(child_ns_path)) {
    close(sync_sockets[0]);
    terminate_and_reap(child);
    errno = ENAMETOOLONG;
    return -1;
  }

  int result_fd = open(child_ns_path, O_RDONLY | O_CLOEXEC);
  if (result_fd == -1) {
    const int saved_errno = errno;
    close(sync_sockets[0]);
    terminate_and_reap(child);
    errno = saved_errno;
    return -1;
  }

  if (!write_byte(sync_sockets[0], 1U)) {
    const int saved_errno = errno == 0 ? EIO : errno;
    close(result_fd);
    close(sync_sockets[0]);
    terminate_and_reap(child);
    errno = saved_errno;
    return -1;
  }
  close(sync_sockets[0]);

  int status = 0;
  pid_t waited;
  do {
    waited = waitpid(child, &status, 0);
  } while (waited < 0 && errno == EINTR);
  if (waited != child || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
    const int saved_errno = waited < 0 ? errno : EIO;
    close(result_fd);
    errno = saved_errno;
    return -1;
  }
  return result_fd;
}

void reset_mns_fd_cache(void) {
  if (clean_namespace_fd >= 0) {
    close(clean_namespace_fd);
    clean_namespace_fd = -1;
  }
  if (mounted_namespace_fd >= 0) {
    close(mounted_namespace_fd);
    mounted_namespace_fd = -1;
  }
}

int save_mns_fd(int pid_value, enum MountNamespaceState mns_state,
                struct root_impl impl) {
  if (pid_value <= 0 ||
      (mns_state != Clean && mns_state != Mounted)) {
    errno = EINVAL;
    return -1;
  }

  const pid_t pid = (pid_t)pid_value;
  if (mns_state == Mounted) {
    if (mounted_namespace_fd >= 0) return mounted_namespace_fd;
    mounted_namespace_fd = open_process_namespace(pid);
    if (mounted_namespace_fd == -1)
      LOGE("Failed to pin zygote mount namespace: %s", strerror(errno));
    return mounted_namespace_fd;
  }

  if (clean_namespace_fd >= 0) return clean_namespace_fd;
  if (mounted_namespace_fd < 0) {
    mounted_namespace_fd = open_process_namespace(pid);
    if (mounted_namespace_fd == -1) {
      LOGE("Failed to pin source mount namespace: %s", strerror(errno));
      return -1;
    }
  }

  enum rz_mount_root_kind root_kind;
  switch (impl.impl) {
    case KernelSU:
      root_kind = RZ_MOUNT_ROOT_KSU;
      break;
    case APatch:
      root_kind = RZ_MOUNT_ROOT_APATCH;
      break;
    case Magisk:
      root_kind = RZ_MOUNT_ROOT_MAGISK;
      break;
    default:
      errno = EINVAL;
      LOGE("Refusing mount cleanup for an unknown root implementation");
      return -1;
  }

  char *mountinfo = NULL;
  size_t mountinfo_size = 0U;
  if (!read_mountinfo_file(pid, &mountinfo, &mountinfo_size)) {
    LOGE("Failed to read zygote mountinfo: %s", strerror(errno));
    return -1;
  }

  struct rz_mount_plan plan;
  memset(&plan, 0, sizeof(plan));
  if (rz_mount_plan_build(mountinfo, mountinfo_size, root_kind, &plan) != 0) {
    const int saved_errno = errno;
    free(mountinfo);
    LOGE("Refusing partial mount cleanup: invalid mountinfo (%s)",
         strerror(saved_errno));
    errno = saved_errno;
    return -1;
  }
  free(mountinfo);

  if (plan.protected_count > 0U) {
    LOGW("Preserving %zu critical framework/provider mount(s)", plan.protected_count);
  }
  LOGI("Mount namespace plan: detaching %zu root/module mount(s)",
       plan.count);

  clean_namespace_fd = build_clean_namespace(mounted_namespace_fd, &plan);
  const int saved_errno = errno;
  rz_mount_plan_destroy(&plan);
  if (clean_namespace_fd == -1) {
    LOGE("Failed to build isolated clean mount namespace: %s",
         strerror(saved_errno));
    errno = saved_errno;
    return -1;
  }

  return clean_namespace_fd;
}
