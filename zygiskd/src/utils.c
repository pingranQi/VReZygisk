#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

#include <fcntl.h>
#include <poll.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <sys/xattr.h>

#include <linux/limits.h>
#include <sched.h>
#include <unistd.h>

#include "root_impl/common.h"
#include "root_impl/kernelsu.h"

#include "utils.h"
#include "root_mounts.h"

static int clean_namespace_fd = -1;
static int mounted_namespace_fd = -1;

bool switch_mount_namespace(pid_t pid) {
  char path[PATH_MAX];
  int path_length = snprintf(path, sizeof(path), "/proc/%d/ns/mnt", pid);
  if (path_length < 0 || (size_t)path_length >= sizeof(path)) {
    LOGE("Mount namespace path is too long");
    return false;
  }

  char cwd[PATH_MAX];
  bool have_cwd = getcwd(cwd, sizeof(cwd)) != NULL;

  int nsfd = open(path, O_RDONLY | O_CLOEXEC);
  if (nsfd == -1) {
    LOGE("open %s: %s", path, strerror(errno));
    return false;
  }

  if (setns(nsfd, CLONE_NEWNS) == -1) {
    LOGE("setns %s: %s", path, strerror(errno));
    close(nsfd);
    return false;
  }
  close(nsfd);

  /* setns may leave the helper in a different cwd after mount topology changes. */
  if (have_cwd && chdir(cwd) == -1)
    LOGE("restore helper cwd to %s: %s", cwd, strerror(errno));

  return true;
}

int __system_property_get(const char *, char *);

void get_property(const char *restrict name, char *restrict output) {
  __system_property_get(name, output);
}

void set_socket_create_context(const char *restrict context) {
  FILE *sockcreate = fopen("/proc/thread-self/attr/sockcreate", "w");
  if (sockcreate == NULL) {
    LOGE("Failed to open sockcreate with %d: %s. Retrying with tid.", errno, strerror(errno));

    goto fail;
  }

  if (fwrite(context, 1, strlen(context), sockcreate) != strlen(context)) {
    LOGE("Failed to write to sockcreate with %d: %s. Retrying with tid.", errno, strerror(errno));

    fclose(sockcreate);

    goto fail;
  }

  fclose(sockcreate);

  return;

  fail:
    ;
    char path[PATH_MAX];
    snprintf(path, PATH_MAX, "/proc/self/task/%d/attr/sockcreate", gettid());

    sockcreate = fopen(path, "w");
    if (sockcreate == NULL) {
      LOGE("Failed to open tid sockcreate with %d: %s", errno, strerror(errno));

      return;
    }

    if (fwrite(context, 1, strlen(context), sockcreate) != strlen(context)) {
      LOGE("Failed to write to tid sockcreate with %d: %s", errno, strerror(errno));

      return;
    }

    fclose(sockcreate);
}

static bool get_current_attr(char *restrict output, size_t size) {
  FILE *current = fopen("/proc/self/attr/current", "r");
  if (current == NULL) {
    LOGE("fopen: %s", strerror(errno));

    return false;
  }

  size_t ret = fread(output, 1, size, current);
  if (ferror(current)) {
    LOGE("fread: %s", strerror(errno));

    fclose(current);

    return false;
  }

  output[ret] = '\0';

  fclose(current);

  return true;
}

void unix_datagram_sendto(const char *restrict path, const void *restrict buf, size_t len) {
  char current_attr[PATH_MAX];
  if (!get_current_attr(current_attr, sizeof(current_attr))) {
    LOGE("Failed to get current attribute");

    return;
  }

  set_socket_create_context(current_attr);

  struct sockaddr_un addr = {
    .sun_family = AF_UNIX
  };
  strncpy(addr.sun_path, path, sizeof(addr.sun_path) - 1);

  int socket_fd = socket(AF_UNIX, SOCK_DGRAM, 0);
  if (socket_fd == -1) {
    LOGE("socket: %s", strerror(errno));

    set_socket_create_context("u:r:zygote:s0");

    return;
  }

  if (connect(socket_fd, (struct sockaddr *)&addr, sizeof(addr)) == -1) {
    LOGE("connect: %s", strerror(errno));

    close(socket_fd);

    set_socket_create_context("u:r:zygote:s0");

    return;
  }

  if (sendto(socket_fd, buf, len, 0, (struct sockaddr *)&addr, sizeof(addr)) == -1) {
    LOGE("sendto: %s", strerror(errno));

    close(socket_fd);

    set_socket_create_context("u:r:zygote:s0");

    return;
  }

  set_socket_create_context("u:r:zygote:s0");

  close(socket_fd);
}

int chcon(const char *restrict path, const char *context) {
  return lsetxattr(path, "security.selinux", context, strlen(context) + 1, 0);
}

int unix_listener_from_path(const char *restrict path) {
  if (remove(path) == -1 && errno != ENOENT) {
    LOGE("remove: %s", strerror(errno));

    return -1;
  }

  int socket_fd = socket(AF_UNIX, SOCK_STREAM, 0);
  if (socket_fd == -1) {
    LOGE("socket: %s", strerror(errno));

    return -1;
  }

  struct sockaddr_un addr = {
    .sun_family = AF_UNIX
  };
  strncpy(addr.sun_path, path, sizeof(addr.sun_path) - 1);

  if (bind(socket_fd, (struct sockaddr *)&addr, sizeof(struct sockaddr_un)) == -1) {
    LOGE("bind: %s", strerror(errno));

    close(socket_fd);

    return -1;
  }

  if (listen(socket_fd, 2) == -1) {
    LOGE("listen: %s", strerror(errno));

    close(socket_fd);

    return -1;
  }

  if (chcon(path, "u:object_r:zygisk_file:s0") == -1)
    LOGW("chcon (non-fatal): %s", strerror(errno));

  return socket_fd;
}

ssize_t write_fd(int fd, int sendfd) {
  char cmsgbuf[CMSG_SPACE(sizeof(int))];
  char buf[1] = { 0 };

  struct iovec iov = {
    .iov_base = buf,
    .iov_len = sizeof(buf)
  };

  struct msghdr msg = {
    .msg_iov = &iov,
    .msg_iovlen = 1,
    .msg_control = cmsgbuf,
    .msg_controllen = sizeof(cmsgbuf)
  };

  struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
  cmsg->cmsg_len = CMSG_LEN(sizeof(int));
  cmsg->cmsg_level = SOL_SOCKET;
  cmsg->cmsg_type = SCM_RIGHTS;

  memcpy(CMSG_DATA(cmsg), &sendfd, sizeof(int));

  ssize_t ret = sendmsg(fd, &msg, 0);
  if (ret == -1) {
    LOGE("sendmsg: %s", strerror(errno));

    return -1;
  }

  return ret;
}

int read_fd(int fd) {
  char cmsgbuf[CMSG_SPACE(sizeof(int))];

  int cnt = 1;
  struct iovec iov = {
    .iov_base = &cnt,
    .iov_len = sizeof(cnt)
  };

  struct msghdr msg = {
    .msg_iov = &iov,
    .msg_iovlen = 1,
    .msg_control = cmsgbuf,
    .msg_controllen = sizeof(cmsgbuf)
  };

  ssize_t ret = recvmsg(fd, &msg, MSG_WAITALL);
  if (ret == -1) {
    LOGE("recvmsg: %s", strerror(errno));

    return -1;
  }

  struct cmsghdr *cmsg;
  int sendfd = -1;

  for (cmsg = CMSG_FIRSTHDR(&msg); cmsg != NULL; cmsg = CMSG_NXTHDR(&msg, cmsg)) {
    if (cmsg->cmsg_level != SOL_SOCKET || cmsg->cmsg_type != SCM_RIGHTS || cmsg->cmsg_len < CMSG_LEN(sizeof(int))) continue;

    memcpy(&sendfd, CMSG_DATA(cmsg), sizeof(int));

    break;
  }

  if (sendfd == -1) {
    LOGE("Failed to receive fd: No valid fd found in ancillary data.");

    return -1;
  }

  return sendfd;
}

#define write_func(type)                    \
  ssize_t write_## type(int fd, type val) { \
    return write(fd, &val, sizeof(type));   \
  }

#define read_func(type)                     \
  ssize_t read_## type(int fd, type *val) { \
    return read(fd, val, sizeof(type));     \
  }

write_func(size_t)
read_func(size_t)

write_func(uint32_t)
read_func(uint32_t)

write_func(uint8_t)
read_func(uint8_t)

ssize_t write_string(int fd, const char *restrict str) {
  size_t str_len = strlen(str);
  ssize_t written_bytes = write(fd, &str_len, sizeof(size_t));
  if (written_bytes != sizeof(size_t)) {
    LOGE("Failed to write string length: Not all bytes were written (%zd != %zu).", written_bytes, sizeof(size_t));

    return -1;
  }

  written_bytes = write(fd, str, str_len);
  if ((size_t)written_bytes != str_len) {
    LOGE("Failed to write string: Not all bytes were written.");

    return -1;
  }

  return written_bytes;
}

ssize_t read_string(int fd, char *restrict buf, size_t buf_size) {
  size_t str_len = 0;
  ssize_t read_bytes = read(fd, &str_len, sizeof(size_t));
  if (read_bytes != (ssize_t)sizeof(size_t)) {
    LOGE("Failed to read string length: Not all bytes were read (%zd != %zu).", read_bytes, sizeof(size_t));

    return -1;
  }

  if (str_len > buf_size - 1) {
    LOGE("Failed to read string: Buffer is too small (%zu > %zu - 1).", str_len, buf_size);

    return -1;
  }

  read_bytes = read(fd, buf, str_len);
  if (read_bytes != (ssize_t)str_len) {
    LOGE("Failed to read string: Promised bytes doesn't exist (%zd != %zu).", read_bytes, str_len);

    return -1;
  }

  if (str_len > 0) buf[str_len] = '\0';

  return read_bytes;
}

/* INFO: Cannot use restrict here as execv does not have restrict */
bool exec_command(char *restrict buf, size_t len, const char *restrict file, const char *const argv[]) {
  int link[2];
  pid_t pid;

  if (pipe(link) == -1) {
    LOGE("pipe: %s", strerror(errno));

    return false;
  }

  if ((pid = fork()) == -1) {
    LOGE("fork: %s", strerror(errno));

    close(link[0]);
    close(link[1]);

    return false;
  }

  if (pid == 0) {
    dup2(link[1], STDOUT_FILENO);
    close(link[0]);
    close(link[1]);

    /* NOTE: Sonarlint complains about a const qualifier drop here (c:S859),
               but this cast is deliberate and unavoidable.
    */
    execv(file, (char *const *)argv);

    LOGE("execv failed: %s", strerror(errno));
    _exit(1);
  } else {
    close(link[1]);

    ssize_t nbytes = read(link[0], buf, len);
    if (nbytes > 0) buf[nbytes - 1] = '\0';
    /* INFO: If something went wrong, at least we must ensure it is NULL-terminated */
    else buf[0] = '\0';

    wait(NULL);

    close(link[0]);
  }

  return true;
}

bool check_unix_socket(int fd, bool block) {
  struct pollfd pfd = {
    .fd = fd,
    .events = POLLIN,
    .revents = 0
  };

  int timeout = block ? -1 : 0;
  if (poll(&pfd, 1, timeout) == -1) {
    LOGE("poll: %s", strerror(errno));

    return false;
  }

  return pfd.revents & ~POLLIN ? false : true;
}

/* INFO: Cannot use restrict here as execv does not have restrict */
int non_blocking_execv(const char *restrict file, char *const argv[]) {
  int link[2];
  pid_t pid;

  if (pipe(link) == -1) {
    LOGE("pipe: %s", strerror(errno));

    return -1;
  }

  if ((pid = fork()) == -1) {
    LOGE("fork: %s", strerror(errno));

    close(link[0]);
    close(link[1]);

    return -1;
  }

  if (pid == 0) {
    dup2(link[1], STDOUT_FILENO);
    close(link[0]);
    close(link[1]);

    execv(file, argv);

    _exit(1);
  } else {
    close(link[1]);

    return link[0];
  }

  return -1;
}

void stringify_root_impl_name(struct root_impl impl, char *restrict output) {
  switch (impl.impl) {
    case None: {
      strcpy(output, "None");

      break;
    }
    case Multiple: {
      strcpy(output, "Multiple");

      break;
    }
    case KernelSU: {
      if (impl.variant == KOfficial) strcpy(output, "KernelSU");
      else strcpy(output, "KernelSU Next");

      break;
    }
    case APatch: {
      strcpy(output, "APatch");

      break;
    }
    case Magisk: {
      strcpy(output, "Magisk");

      break;
    }
  }
}

struct mountinfo {
  unsigned int id;
  char *root;
  char *target;
  char *source;
  char *super_options;
};

struct mountinfos {
  struct mountinfo *mounts;
  size_t length;
};

void free_mounts(struct mountinfos *restrict mounts) {
  if (mounts == NULL) return;
  for (size_t i = 0; i < mounts->length; ++i) {
    free(mounts->mounts[i].root);
    free(mounts->mounts[i].target);
    free(mounts->mounts[i].source);
    free(mounts->mounts[i].super_options);
  }
  free(mounts->mounts);
  mounts->mounts = NULL;
  mounts->length = 0;
}

bool parse_mountinfo(const char *restrict pid, struct mountinfos *restrict mounts) {
  if (pid == NULL || mounts == NULL) return false;
  memset(mounts, 0, sizeof(*mounts));

  char path[PATH_MAX];
  int path_length = snprintf(path, sizeof(path), "/proc/%s/mountinfo", pid);
  if (path_length < 0 || (size_t)path_length >= sizeof(path)) {
    LOGE("mountinfo path is too long");
    return false;
  }

  FILE *file = fopen(path, "re");
  if (file == NULL) {
    LOGE("open %s: %s", path, strerror(errno));
    return false;
  }

  char *line = NULL;
  size_t line_capacity = 0;
  bool ok = true;
  for (;;) {
    errno = 0;
    ssize_t length = getline(&line, &line_capacity, file);
    if (length < 0) {
      if (ferror(file)) {
        LOGE("read %s: %s", path, strerror(errno));
        ok = false;
      }
      break;
    }

    struct root_mount_entry parsed;
    if (!root_mount_parse_line(line, &parsed)) {
      LOGE("Malformed mountinfo record in %s", path);
      ok = false;
      break;
    }

    root_mount_unescape(parsed.root);
    root_mount_unescape(parsed.target);

    if (mounts->length == SIZE_MAX / sizeof(*mounts->mounts)) {
      LOGE("mountinfo entry count overflow");
      ok = false;
      break;
    }

    struct mountinfo *grown = realloc(
        mounts->mounts, (mounts->length + 1) * sizeof(*mounts->mounts));
    if (grown == NULL) {
      LOGE("allocate mountinfo entries: %s", strerror(errno));
      ok = false;
      break;
    }
    mounts->mounts = grown;

    struct mountinfo entry = {
      .id = parsed.id,
      .root = strdup(parsed.root),
      .target = strdup(parsed.target),
      .source = strdup(parsed.source),
      .super_options = strdup(parsed.super_options)
    };
    if (entry.root == NULL || entry.target == NULL ||
        entry.source == NULL || entry.super_options == NULL) {
      free(entry.root);
      free(entry.target);
      free(entry.source);
      free(entry.super_options);
      LOGE("copy mountinfo entry: %s", strerror(errno));
      ok = false;
      break;
    }

    mounts->mounts[mounts->length++] = entry;
  }

  free(line);
  fclose(file);

  if (!ok || mounts->length == 0) {
    if (ok) LOGE("%s contained no mount entries", path);
    free_mounts(mounts);
    return false;
  }
  return true;
}

struct mount_target {
  unsigned int id;
  char *path;
};

struct mount_target_list {
  struct mount_target *items;
  size_t length;
};

static void free_mount_targets(struct mount_target_list *targets) {
  if (targets == NULL) return;
  for (size_t i = 0; i < targets->length; ++i)
    free(targets->items[i].path);
  free(targets->items);
  targets->items = NULL;
  targets->length = 0;
}

static int compare_mount_target_id_descending(const void *left, const void *right) {
  const struct mount_target *a = left;
  const struct mount_target *b = right;
  if (a->id == b->id) return 0;
  return a->id > b->id ? -1 : 1;
}

/* Collect and allocate every target in the daemon before fork(). The helper
 * child then performs only namespace and mount syscalls, avoiding allocator,
 * stdio and logging locks inherited from a possibly multi-threaded daemon. */
static bool collect_root_mount_targets(pid_t pid, struct mount_target_list *targets) {
  if (pid <= 0 || targets == NULL) return false;
  memset(targets, 0, sizeof(*targets));

  char pid_text[32];
  int pid_length = snprintf(pid_text, sizeof(pid_text), "%d", pid);
  if (pid_length < 0 || (size_t)pid_length >= sizeof(pid_text)) return false;

  struct mountinfos mounts;
  if (!parse_mountinfo(pid_text, &mounts)) {
    LOGE("Failed to parse target mountinfo for pid %d", pid);
    return false;
  }

  const char *ksu_loop_source = NULL;
  for (size_t i = 0; i < mounts.length; ++i) {
    if (root_mount_is_module_loop(mounts.mounts[i].target,
                                  mounts.mounts[i].source)) {
      ksu_loop_source = mounts.mounts[i].source;
      break;
    }
  }

  struct mount_target *selected = calloc(mounts.length, sizeof(*selected));
  if (selected == NULL) {
    LOGE("allocate root mount target list: %s", strerror(errno));
    free_mounts(&mounts);
    return false;
  }

  size_t selected_count = 0;
  bool ok = true;
  for (size_t i = 0; i < mounts.length; ++i) {
    struct root_mount_entry candidate = {
      .id = mounts.mounts[i].id,
      .root = mounts.mounts[i].root,
      .target = mounts.mounts[i].target,
      .source = mounts.mounts[i].source,
      .super_options = mounts.mounts[i].super_options
    };
    if (!root_mount_carries_trace(&candidate, ksu_loop_source)) continue;

    char *target_path = strdup(mounts.mounts[i].target);
    if (target_path == NULL) {
      LOGE("copy root mount target: %s", strerror(errno));
      ok = false;
      break;
    }
    selected[selected_count++] = (struct mount_target){
      .id = mounts.mounts[i].id,
      .path = target_path
    };
  }

  free_mounts(&mounts);
  if (!ok) {
    for (size_t i = 0; i < selected_count; ++i) free(selected[i].path);
    free(selected);
    return false;
  }

  if (selected_count > 1)
    qsort(selected, selected_count, sizeof(*selected),
          compare_mount_target_id_descending);

  targets->items = selected;
  targets->length = selected_count;
  return true;
}

void reset_mount_namespaces(void) {
  if (clean_namespace_fd != -1) {
    close(clean_namespace_fd);
    clean_namespace_fd = -1;
  }
  if (mounted_namespace_fd != -1) {
    close(mounted_namespace_fd);
    mounted_namespace_fd = -1;
  }
}

static bool mount_helper_write_byte(int fd, uint8_t value) {
  ssize_t written;
  do {
    written = write(fd, &value, sizeof(value));
  } while (written < 0 && errno == EINTR);
  return written == (ssize_t)sizeof(value);
}

static bool mount_helper_read_byte(int fd, uint8_t *value) {
  ssize_t received;
  do {
    received = read(fd, value, sizeof(*value));
  } while (received < 0 && errno == EINTR);
  return received == (ssize_t)sizeof(*value);
}

int save_mns_fd(int pid, enum MountNamespaceState mns_state, struct root_impl impl) {
  (void)impl;

  if (mns_state == Clean && clean_namespace_fd != -1) return clean_namespace_fd;
  if (mns_state == Mounted && mounted_namespace_fd != -1) return mounted_namespace_fd;

  struct mount_target_list targets = { 0 };
  if (mns_state == Clean && !collect_root_mount_targets((pid_t)pid, &targets))
    return -1;

  char target_ns_path[PATH_MAX];
  int path_length = snprintf(target_ns_path, sizeof(target_ns_path),
                             "/proc/%d/ns/mnt", pid);
  if (path_length < 0 || (size_t)path_length >= sizeof(target_ns_path)) {
    LOGE("Target mount namespace path is too long");
    free_mount_targets(&targets);
    return -1;
  }

  int sockets[2];
  if (socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == -1) {
    LOGE("socketpair: %s", strerror(errno));
    free_mount_targets(&targets);
    return -1;
  }

  const int socket_parent = sockets[0];
  const int socket_child = sockets[1];
  const pid_t fork_pid = fork();
  if (fork_pid < 0) {
    LOGE("fork: %s", strerror(errno));
    close(socket_parent);
    close(socket_child);
    free_mount_targets(&targets);
    return -1;
  }

  if (fork_pid == 0) {
    close(socket_parent);

    /* All parsing and allocation happened before fork(). */
    const int target_ns_fd = open(target_ns_path, O_RDONLY | O_CLOEXEC);
    if (target_ns_fd < 0) goto child_failed;
    if (setns(target_ns_fd, CLONE_NEWNS) == -1) {
      close(target_ns_fd);
      goto child_failed;
    }
    close(target_ns_fd);

    if (mns_state == Clean) {
      if (unshare(CLONE_NEWNS) == -1) goto child_failed;
      if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) == -1)
        goto child_failed;

      bool complete = true;
      for (size_t i = 0; i < targets.length; ++i) {
        if (umount2(targets.items[i].path, MNT_DETACH) == -1)
          complete = false;
      }
      if (!complete) goto child_failed;
    }

    if (!mount_helper_write_byte(socket_child, 1)) {
      close(socket_child);
      _exit(1);
    }

    uint8_t parent_opened_namespace = 0;
    (void)mount_helper_read_byte(socket_child, &parent_opened_namespace);
    close(socket_child);
    _exit(0);

    child_failed:
      (void)mount_helper_write_byte(socket_child, 0);
      close(socket_child);
      _exit(1);
  }

  close(socket_child);

  uint8_t child_succeeded = 0;
  if (read_uint8_t(socket_parent, &child_succeeded) != 1 || child_succeeded != 1) {
    LOGE("Mount namespace helper failed for pid %d", pid);
    close(socket_parent);
    int child_status = 0;
    while (waitpid(fork_pid, &child_status, 0) == -1 && errno == EINTR) {}
    free_mount_targets(&targets);
    return -1;
  }

  char child_ns_path[PATH_MAX];
  int child_path_length = snprintf(child_ns_path, sizeof(child_ns_path),
                                   "/proc/%d/ns/mnt", (int)fork_pid);
  if (child_path_length < 0 || (size_t)child_path_length >= sizeof(child_ns_path)) {
    LOGE("Helper mount namespace path is too long");
    close(socket_parent);
    int child_status = 0;
    while (waitpid(fork_pid, &child_status, 0) == -1 && errno == EINTR) {}
    free_mount_targets(&targets);
    return -1;
  }

  const int ns_fd = open(child_ns_path, O_RDONLY | O_CLOEXEC);
  if (ns_fd == -1) {
    LOGE("open %s: %s", child_ns_path, strerror(errno));
    close(socket_parent);
    int child_status = 0;
    while (waitpid(fork_pid, &child_status, 0) == -1 && errno == EINTR) {}
    free_mount_targets(&targets);
    return -1;
  }

  if (write_uint8_t(socket_parent, 1) != 1) {
    LOGE("Failed to acknowledge helper namespace fd: %s", strerror(errno));
    close(ns_fd);
    close(socket_parent);
    int child_status = 0;
    while (waitpid(fork_pid, &child_status, 0) == -1 && errno == EINTR) {}
    free_mount_targets(&targets);
    return -1;
  }
  close(socket_parent);

  int child_status = 0;
  pid_t waited;
  do {
    waited = waitpid(fork_pid, &child_status, 0);
  } while (waited == -1 && errno == EINTR);

  free_mount_targets(&targets);
  if (waited != fork_pid || !WIFEXITED(child_status) ||
      WEXITSTATUS(child_status) != 0) {
    LOGE("Mount namespace helper did not exit cleanly");
    close(ns_fd);
    return -1;
  }

  if (mns_state == Clean) clean_namespace_fd = ns_fd;
  else if (mns_state == Mounted) mounted_namespace_fd = ns_fd;

  return ns_fd;
}
