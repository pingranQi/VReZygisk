#include <stdlib.h>
#include <dirent.h>
#include <limits.h>
#include <signal.h>
#include <string.h>
#include <time.h>
#include <errno.h>
#include <fcntl.h>

#include <unistd.h>
#include <sys/epoll.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>

#include "daemon.h"
#include "socket_utils.h"
#include "utils.h"

#include "monitor.h"

#define SOCKET_NAME "init_monitor"

#define STOPPED_WITH(sig, event) (WIFSTOPPED(sigchld_status) && (sigchld_status >> 8 == ((sig) | ((event) << 8))))

static bool update_status(const char *message);

/*
 * Write status files through a sibling temporary file. A direct fopen("w")
 * truncates module.prop before the new description is complete; a monitor
 * restart or power loss at that point leaves the root manager showing
 * "Unknown" and discards the previous status.
 */
static FILE *open_status_file(const char *path, char *tmp, size_t tmp_size) {
  int n = snprintf(tmp, tmp_size, "%s.tmp", path);
  if (n < 0 || (size_t)n >= tmp_size) {
    errno = ENAMETOOLONG;
    return NULL;
  }

  int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
  if (fd == -1) return NULL;

  FILE *file = fdopen(fd, "w");
  if (file == NULL) {
    int saved_errno = errno;
    close(fd);
    unlink(tmp);
    errno = saved_errno;
    return NULL;
  }
  return file;
}

static bool commit_status_file(FILE *file, const char *tmp, const char *path) {
  bool ok = fflush(file) == 0;
  if (ok && fsync(fileno(file)) == -1) ok = false;
  if (fclose(file) == EOF) ok = false;
  if (ok && rename(tmp, path) == -1) ok = false;
  if (!ok) {
    int saved_errno = errno;
    unlink(tmp);
    errno = saved_errno;
    PLOGE("failed to commit status file");
  }
  return ok;
}

const char *monitor_stop_reason = NULL;

struct environment_information {
  char *root_impl;
  char **modules;
  uint32_t modules_len;
};

static struct environment_information environment_information64;
static struct environment_information environment_information32;

enum ptracer_tracing_state {
  TRACING,
  STOPPING,
  STOPPED,
  EXITING
};

enum ptracer_tracing_state tracing_state = TRACING;

struct rezygiskd_status {
  bool supported;
  bool zygote_injected;
  bool daemon_running;
  pid_t daemon_pid;
  char *daemon_info;
  char *daemon_error_info;
};

struct rezygiskd_status status64 = {
  .supported = false,
  .zygote_injected = false,
  .daemon_running = false,
  .daemon_pid = -1,
  .daemon_info = NULL,
  .daemon_error_info = NULL
};
struct rezygiskd_status status32 = {
  .supported = false,
  .zygote_injected = false,
  .daemon_running = false,
  .daemon_pid = -1,
  .daemon_info = NULL,
  .daemon_error_info = NULL
};

int monitor_epoll_fd;
bool monitor_events_running = true;
typedef void (*monitor_event_callback_t)();

bool monitor_events_init() {
  monitor_epoll_fd = epoll_create(1);
  if (monitor_epoll_fd == -1) {
    PLOGE("epoll_create");

    return false;
  }

  return true;
}

bool monitor_events_register_event(monitor_event_callback_t event_cb, int fd, uint32_t events) {
  struct epoll_event ev = {
    .data.ptr = (void *)event_cb,
    .events = events
  };

  if (epoll_ctl(monitor_epoll_fd, EPOLL_CTL_ADD, fd, &ev) == -1) {
    PLOGE("epoll_ctl");

    return false;
  }

  return true;
}

void monitor_events_stop() {
  monitor_events_running = false;
}

void monitor_events_loop() {
  struct epoll_event events[2];
  while (monitor_events_running) {
    int nfds = epoll_wait(monitor_epoll_fd, events, 2, -1);
    if (nfds == -1 && errno != EINTR) {
      PLOGE("epoll_wait");

      monitor_events_running = false;

      break;
    }

    for (int i = 0; i < nfds; i++) {
      if (events[i].events & (EPOLLERR | EPOLLHUP)) {
        LOGE("Failed event on fd %d: %s", ((struct epoll_event *)&events[i])->data.fd, strerror(errno));

        monitor_events_running = false;

        break;
      }

      ((monitor_event_callback_t)events[i].data.ptr)();

      if (!monitor_events_running) break;
    }
  }

  if (monitor_epoll_fd >= 0) close(monitor_epoll_fd);
  monitor_epoll_fd = -1;
}

int monitor_sock_fd;

bool rezygiskd_listener_init() {
  monitor_sock_fd = socket(PF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
  if (monitor_sock_fd == -1) {
    PLOGE("socket create");

    return false;
  }

  struct sockaddr_un addr = {
    .sun_family = AF_UNIX,
    .sun_path = { 0 }
  };

  size_t sun_path_len = sprintf(addr.sun_path, "%s/%s", rezygiskd_get_path(), SOCKET_NAME);

  socklen_t socklen = sizeof(sa_family_t) + sun_path_len;
  if (bind(monitor_sock_fd, (struct sockaddr *)&addr, socklen) == -1) {
    PLOGE("bind socket");

    return false;
  }

  return true;
}

struct rzd_msg_header {
  uint8_t cmd;
  uint32_t len;
  char data[0];
} __attribute__((packed));

#define LONGEST_ROOT_IMPL_NAME sizeof("KernelSU Next")

struct rzd_info_payload {
  char impl[LONGEST_ROOT_IMPL_NAME];
  uint32_t modules_count;
  char data[0];
} __attribute__((packed));

void rezygiskd_listener_callback() {
  while (1) {
    ssize_t dlen = recv(monitor_sock_fd, NULL, 0, MSG_PEEK | MSG_TRUNC);
    if (dlen == -1) {
      if (errno == EINTR || errno == EWOULDBLOCK) break;

      PLOGE("recv socket size");

      continue;
    }

    if ((size_t)dlen < sizeof(struct rzd_msg_header)) {
      LOGE("Failed to receive header of message, datagram size: %zd", dlen);

      /* INFO: Consume the rest of the datagram to not loop */
      char tmp;
      recv(monitor_sock_fd, &tmp, sizeof(tmp), 0);

      continue;
    }

    struct rzd_msg_header *msg = malloc((size_t)dlen);
    if (msg == NULL) {
      PLOGE("malloc datagram");

      /* INFO: Consume the rest of the datagram to not loop */
      char tmp;
      recv(monitor_sock_fd, &tmp, sizeof(tmp), 0);

      continue;
    }

    ssize_t nread = recv(monitor_sock_fd, msg, (size_t)dlen, 0);
    if (nread == -1) {
      if (errno == EINTR || errno == EWOULDBLOCK) {
        free(msg);

        break;
      }

      PLOGE("recv socket");
      free(msg);

      continue;
    }

    if (nread != dlen) {
      LOGE("Failed to receive full datagram, expected %zd, got %zd", dlen, nread);

      free(msg);

      continue;
    }

    switch (msg->cmd) {
      case START: {
        if (tracing_state == STOPPING) {
          LOGI("Continue tracing init");

          tracing_state = TRACING;
        } else if (tracing_state == STOPPED) {
          LOGI("Start tracing init");

          ptrace(PTRACE_SEIZE, 1, 0, PTRACE_O_TRACEFORK);

          tracing_state = TRACING;
        }

        update_status(NULL);

        break;
      }
      case STOP: {
        if (tracing_state == TRACING) {
          LOGI("Stop tracing requested");

          tracing_state = STOPPING;
          monitor_stop_reason = "user requested";

          ptrace(PTRACE_INTERRUPT, 1, 0, 0);
          update_status(NULL);
        }

        break;
      }
      case EXIT: {
        LOGI("Prepare for exit ...");

        tracing_state = EXITING;
        monitor_stop_reason = "user requested";

        update_status(NULL);
        monitor_events_stop();

        break;
      }
      case ZYGOTE64_INJECTED:
      case ZYGOTE32_INJECTED: {
        LOGI("Received Zygote%s injected command", msg->cmd == ZYGOTE64_INJECTED ? "64" : "32");

        struct rezygiskd_status *status = msg->cmd == ZYGOTE64_INJECTED ? &status64 : &status32;
        status->zygote_injected = true;

        update_status(NULL);

        break;
      }
      case DAEMON64_SET_INFO:
      case DAEMON32_SET_INFO: {
        const char *daemon_name = (msg->cmd == DAEMON64_SET_INFO ? "ReZygiskd64" : "ReZygiskd32");

        LOGD("Received %s info", daemon_name);

        /* INFO: Don't try to parse the data if too small */
        if (msg->len != (size_t)nread - sizeof(struct rzd_msg_header) || msg->len < sizeof(struct rzd_info_payload)) {
          LOGE("truncated %s info", daemon_name);

          break;
        }

        struct environment_information *environment_information = msg->cmd == DAEMON64_SET_INFO ? &environment_information64 : &environment_information32;
        if (environment_information->root_impl) {
          LOGD("freeing old %s root impl", daemon_name);

          free((void *)environment_information->root_impl);
          environment_information->root_impl = NULL;
        }

        struct rzd_info_payload *info = (void *)msg->data;
        environment_information->root_impl = strndup(info->impl, sizeof(info->impl));
        if (environment_information->root_impl == NULL) {
          PLOGE("malloc %s root impl", daemon_name);

          break;
        }

        LOGD("%s root impl: %s", daemon_name, environment_information->root_impl);

        if (environment_information->modules) {
          LOGD("freeing old %s modules", daemon_name);

          for (size_t i = 0; i < environment_information->modules_len; i++) {
            free((void *)environment_information->modules[i]);
          }

          free((void *)environment_information->modules);
          environment_information->modules = NULL;
        }

        environment_information->modules_len = info->modules_count;
        environment_information->modules = info->modules_count > 0 ? malloc(info->modules_count * sizeof(char *)) : NULL;
        if (info->modules_count > 0 && environment_information->modules == NULL) {
          PLOGE("malloc %s modules", daemon_name);

          free((void *)environment_information->root_impl);
          environment_information->root_impl = NULL;

          break;
        }

        char *raw_modules = info->data;
        char *end = (char *)msg + nread;

        /* INFO: Retrieve the list of n NULL-terminated strings, one after the other */
        size_t i;
        for (i = 0; i < environment_information->modules_len; i++) {
          if (raw_modules >= end) {
            LOGE("Found truncated %s modules, expected %u, got %zu", daemon_name, environment_information->modules_len, i);

            goto set_info_modules_cleanup;
          }

          environment_information->modules[i] = strndup(raw_modules, (size_t)(end - raw_modules));
          if (environment_information->modules[i] == NULL) {
            PLOGE("malloc %s module name", daemon_name);

            goto set_info_modules_cleanup;
          }

          LOGD("%s module %zu: %s", daemon_name, i, environment_information->modules[i]);

          raw_modules += strlen(environment_information->modules[i]) + 1;
        }

        update_status(NULL);

        break;

        set_info_modules_cleanup:
          free((void *)environment_information->root_impl);
          environment_information->root_impl = NULL;

          for (size_t j = 0; j < i; j++) {
            free((void *)environment_information->modules[j]);
          }

          free((void *)environment_information->modules);
          environment_information->modules = NULL;

          break;
      }
      case DAEMON64_SET_ERROR_INFO:
      case DAEMON32_SET_ERROR_INFO: {
        const char *daemon_name = (msg->cmd == DAEMON64_SET_ERROR_INFO ? "ReZygiskd64" : "ReZygiskd32");

        LOGD("Received %s error info", daemon_name);

        if (msg->len != (size_t)nread - sizeof(struct rzd_msg_header) || msg->len == 0) {
          LOGE("truncated %s error info", daemon_name);

          break;
        }

        struct rezygiskd_status *status = msg->cmd == DAEMON64_SET_ERROR_INFO ? &status64 : &status32;
        if (status->daemon_error_info) {
          LOGD("freeing old %s error info", daemon_name);

          free(status->daemon_error_info);
          status->daemon_error_info = NULL;
        }

        status->daemon_error_info = strndup(msg->data, msg->len);
        if (status->daemon_error_info == NULL) {
          PLOGE("malloc %s error info", daemon_name);

          break;
        }
        LOGD("%s error info: %s", daemon_name, status->daemon_error_info);

        update_status(NULL);

        break;
      }
    }

    free(msg);
  }
}

void rezygiskd_listener_stop() {
  if (monitor_sock_fd >= 0) close(monitor_sock_fd);
  monitor_sock_fd = -1;
}

#define MAX_RETRY_COUNT 5

#define CREATE_ZYGOTE_START_COUNTER(abi)             \
  struct timespec last_zygote##abi = {               \
    .tv_sec = 0,                                     \
    .tv_nsec = 0                                     \
  };                                                 \
                                                     \
  int count_zygote ## abi = 0;                       \
  bool should_stop_inject ## abi() {                 \
    struct timespec now = {};                        \
    clock_gettime(CLOCK_MONOTONIC, &now);            \
    if (now.tv_sec - last_zygote ## abi.tv_sec < 30) \
      count_zygote ## abi++;                         \
    else                                             \
      count_zygote ## abi = 0;                       \
                                                     \
    last_zygote##abi = now;                          \
                                                     \
    return count_zygote##abi >= MAX_RETRY_COUNT;     \
  }

CREATE_ZYGOTE_START_COUNTER(64)
CREATE_ZYGOTE_START_COUNTER(32)

static bool ensure_daemon_created(bool is_64bit) {
  struct rezygiskd_status *status = is_64bit ? &status64 : &status32;
  if (status->daemon_pid != -1) {
    LOGI("ReZygiskd%s already running", is_64bit ? "64" : "32");

    return status->daemon_running;
  }

  pid_t pid = fork();
  if (pid < 0) {
    PLOGE("create ReZygiskd%s", is_64bit ? "64" : "32");

    return false;
  }

  if (pid == 0) {
    char daemon_name[PATH_MAX] = "./bin/zygiskd";
    strcat(daemon_name, is_64bit ? "64" : "32");

    execl(daemon_name, daemon_name, NULL);

    PLOGE("exec ReZygiskd%s failed", is_64bit ? "64" : "32");

    exit(1);
  }

  status->supported = true;
  status->daemon_pid = pid;
  status->daemon_running = true;

  return true;
}

#define CHECK_DAEMON_EXIT(abi)                                    \
  if (status##abi.supported && pid == status##abi.daemon_pid) {   \
    char status_str[64];                                          \
    parse_status(sigchld_status, status_str, sizeof(status_str)); \
                                                                  \
    LOGW("daemon" #abi " pid %d exited: %s", pid, status_str);    \
    status##abi.daemon_running = false;                           \
                                                                  \
    if (!status##abi.daemon_error_info) {                         \
      status##abi.daemon_error_info = strdup(status_str);         \
      if (!status##abi.daemon_error_info) {                       \
        LOGE("malloc daemon" #abi " error info failed");          \
                                                                  \
        return;                                                   \
      }                                                           \
    }                                                             \
                                                                  \
    continue;                                                     \
  }

#define APP_PROCESS_64 "/system/bin/app_process64"

#define PRE_INJECT_64                                                   \
  if (strcmp(program, APP_PROCESS_64) == 0) {                            \
    tracer = "./bin/zygisk-ptrace64";                                    \
    if (should_stop_inject64()) {                                        \
      LOGW("64-bit Zygote restarted too many times, stop injecting");    \
      tracing_state = STOPPING;                                          \
      monitor_stop_reason = "64-bit Zygote crashed";                     \
      ptrace(PTRACE_INTERRUPT, 1, 0, 0);                                 \
      break;                                                             \
    }                                                                     \
    if (!ensure_daemon_created(true)) {                                  \
      LOGW("ReZygiskd 64-bit not running, stop injecting");              \
      tracing_state = STOPPING;                                          \
      monitor_stop_reason = "ReZygiskd not running";                     \
      ptrace(PTRACE_INTERRUPT, 1, 0, 0);                                 \
      break;                                                             \
    }                                                                     \
  }

/* Read PPid from /proc/<pid>/stat. The command name is parenthesized and
 * may itself contain spaces or ')', so parse after the final ')'. */
static pid_t monitor_parent_pid(pid_t pid) {
  char path[64];
  snprintf(path, sizeof(path), "/proc/%d/stat", pid);

  FILE *fp = fopen(path, "r");
  if (fp == NULL) return 0;

  char line[4096];
  if (fgets(line, sizeof(line), fp) == NULL) {
    fclose(fp);
    return 0;
  }
  fclose(fp);

  char *right_paren = strrchr(line, ')');
  if (right_paren == NULL) return 0;

  char state = 0;
  int parent = 0;
  if (sscanf(right_paren + 1, " %c %d", &state, &parent) != 2) return 0;
  return (pid_t)parent;
}

/*
 * A monitor started after KernelSU LKM late-load cannot observe the original
 * zygote fork: init and app_process64 already exist before PTRACE_O_TRACEFORK
 * is installed. Once init is seized, respawn only the oldest ARM64 app_process
 * that is a direct init child. Normal boot finds none, while late-load gets a
 * fresh init-managed zygote whose fork is then handled by the regular path.
 */
static void respawn_stale_zygote(void) {
  DIR *proc = opendir("/proc");
  if (proc == NULL) {
    PLOGE("opendir /proc for late-load scan");
    return;
  }

  pid_t stale_zygote = 0;
  struct dirent *entry;
  while ((entry = readdir(proc)) != NULL) {
    if (entry->d_name[0] < '0' || entry->d_name[0] > '9') continue;

    char *end = NULL;
    long value = strtol(entry->d_name, &end, 10);
    if (end == entry->d_name || *end != '\0' || value <= 1 || value > INT_MAX) continue;

    pid_t pid = (pid_t)value;
    if (monitor_parent_pid(pid) != 1) continue;

    char program[PATH_MAX];
    if (get_program(pid, program, sizeof(program)) == -1) continue;
    if (strcmp(program, APP_PROCESS_64) != 0) continue;
    if (!is_arm64_process(pid)) continue;

    if (stale_zygote == 0 || pid < stale_zygote) stale_zygote = pid;
  }

  closedir(proc);
  if (stale_zygote == 0) return;

  /* Revalidate immediately before signaling to reduce PID-reuse risk. */
  char program[PATH_MAX];
  if (monitor_parent_pid(stale_zygote) != 1 ||
      get_program(stale_zygote, program, sizeof(program)) == -1 ||
      strcmp(program, APP_PROCESS_64) != 0 ||
      !is_arm64_process(stale_zygote)) {
    LOGW("late-load zygote candidate %d changed during scan; not restarting", stale_zygote);
    return;
  }

  LOGW("late-load: restarting existing ARM64 zygote pid %d so init can create an injectable instance", stale_zygote);
  if (kill(stale_zygote, SIGKILL) == -1) PLOGE("kill stale zygote %d", stale_zygote);
}


int sigchld_signal_fd;
struct signalfd_siginfo sigchld_fdsi;
int sigchld_status;

pid_t *sigchld_process;
size_t sigchld_process_count = 0;

static bool claim_init_tracer() {
  if (ptrace(PTRACE_SEIZE, 1, 0, PTRACE_O_TRACEFORK) == -1) {
    /* INFO: In cases where, for example, 2 ReZygisks were executed, the second
               process won't be able to seize init due to limitations of ptrace.
               In this case, we should just exit the second process to avoid
               conflicts. */
    if (errno == EPERM) {
      LOGW("Another process is already tracing init");

      update_status("❌ Multiple Zygisks functioning");
    } else {
      PLOGE("failed to seize init");
    }

    return false;
  }

  return true;
}

bool sigchld_listener_init() {
  sigchld_process = NULL;

  sigset_t mask;
  sigemptyset(&mask);
  sigaddset(&mask, SIGCHLD);

  if (sigprocmask(SIG_BLOCK, &mask, NULL) == -1) {
    PLOGE("set sigprocmask");

    return false;
  }

  sigchld_signal_fd = signalfd(-1, &mask, SFD_NONBLOCK | SFD_CLOEXEC);
  if (sigchld_signal_fd == -1) {
    PLOGE("create signalfd");

    return false;
  }

  return true;
}

void sigchld_listener_callback() {
  while (1) {
    ssize_t s = read(sigchld_signal_fd, &sigchld_fdsi, sizeof(sigchld_fdsi));
    if (s == -1) {
      if (errno == EAGAIN) break;

      PLOGE("read signalfd");

      continue;
    }

    if (s != sizeof(sigchld_fdsi)) {
      LOGE("read %zu != %zu", s, sizeof(sigchld_fdsi));

      continue;
    }

    if (sigchld_fdsi.ssi_signo != SIGCHLD) {
      LOGE("No sigchld received");

      continue;
    }

    int pid;
    while ((pid = waitpid(-1, &sigchld_status, __WALL | WNOHANG)) != 0) {
      if (pid == -1) {
        if (tracing_state == STOPPED && errno == ECHILD) break;
        PLOGE("waitpid");
      }

      if (pid == 1) {
        if (STOPPED_WITH(SIGTRAP, PTRACE_EVENT_FORK)) {
          long child_pid;

          ptrace(PTRACE_GETEVENTMSG, pid, 0, &child_pid);

          LOGV("Forked %ld", child_pid);
        } else if (STOPPED_WITH(SIGTRAP, PTRACE_EVENT_STOP) && tracing_state == STOPPING) {
          if (ptrace(PTRACE_DETACH, 1, 0, 0) == -1) PLOGE("failed to detach init");

          tracing_state = STOPPED;

          LOGI("Stopped tracing init");

          continue;
        }

        if (WIFSTOPPED(sigchld_status)) {
          if (WPTEVENT(sigchld_status) == 0) {
            if (WSTOPSIG(sigchld_status) != SIGSTOP && WSTOPSIG(sigchld_status) != SIGTSTP && WSTOPSIG(sigchld_status) != SIGTTIN && WSTOPSIG(sigchld_status) != SIGTTOU) {
              LOGW("Injecting signal sent to init: %s %d", sigabbrev_np(WSTOPSIG(sigchld_status)), WSTOPSIG(sigchld_status));

              ptrace(PTRACE_CONT, pid, 0, WSTOPSIG(sigchld_status));

              continue;
            } else {
              LOGW("Suppressing stop signal sent to init: %s %d", sigabbrev_np(WSTOPSIG(sigchld_status)), WSTOPSIG(sigchld_status));
            }
          }

          ptrace(PTRACE_CONT, pid, 0, 0);
        }

        continue;
      }

      CHECK_DAEMON_EXIT(64)
      CHECK_DAEMON_EXIT(32)

      pid_t state = 0;
      for (size_t i = 0; i < sigchld_process_count; i++) {
        if (sigchld_process[i] != pid) continue;

        state = sigchld_process[i];

        break;
      }

      if (state == 0) {
        LOGV("New process %d attached", pid);

        for (size_t i = 0; i < sigchld_process_count; i++) {
          if (sigchld_process[i] != 0) continue;

          sigchld_process[i] = pid;

          goto ptrace_process;
        }

        pid_t *new_sigchld_process = (pid_t *)realloc(sigchld_process, sizeof(pid_t) * (sigchld_process_count + 1));
        if (new_sigchld_process == NULL) {
          PLOGE("realloc sigchld_process");

          continue;
        }
        sigchld_process = new_sigchld_process;

        sigchld_process[sigchld_process_count] = pid;
        sigchld_process_count++;

        ptrace_process:

        ptrace(PTRACE_SETOPTIONS, pid, 0, PTRACE_O_TRACEEXEC);
        ptrace(PTRACE_CONT, pid, 0, 0);

        continue;
      } else {
        if (STOPPED_WITH(SIGTRAP, PTRACE_EVENT_EXEC)) {
          char program[PATH_MAX];
          if (get_program(pid, program, sizeof(program)) == -1) {
            LOGW("failed to get program %d", pid);

            continue;
          }

          LOGV("%d program %s", pid, program);

          const char *tracer = NULL;

          do {
            if (tracing_state != TRACING) {
              LOGD("Stopped injecting %d because status is not set to tracing", pid);

              break;
            }

            PRE_INJECT_64

            if (tracer != NULL) {
              LOGD("Stopping %d (program: %s, tracer: %s)", pid, program, tracer);

              kill(pid, SIGSTOP);
              ptrace(PTRACE_CONT, pid, 0, 0);
              waitpid(pid, &sigchld_status, __WALL);

              if (!STOPPED_WITH(SIGSTOP, 0)) {
                LOGE("Failed to stop process %d", pid);

                break;
              }

              LOGD("Detaching %d", pid);
              ptrace(PTRACE_DETACH, pid, 0, SIGSTOP);

              {
                sigchld_status = 0;
                int p = fork_dont_care();

                if (p == 0) {
                  char pid_str[32];
                  sprintf(pid_str, "%d", pid);

                  LOGI("exec tracer command: %s trace %s", tracer, pid_str);

                  /* Reset cached mount namespaces on every Zygote restart after a successful injection. */
                  if (strcmp(program, APP_PROCESS_64) == 0 && status64.zygote_injected) {
                    execl(tracer, basename(tracer), "trace", pid_str, "--restart", NULL);
                  } else {
                    execl(tracer, basename(tracer), "trace", pid_str, NULL);
                  }

                  PLOGE("exec");

                  kill(pid, SIGKILL);
                  exit(1);
                } else if (p == -1) {
                  PLOGE("fork");

                  kill(pid, SIGKILL);
                }
              }
            }
          } while (false);
        } else {
          char status_str[64];
          parse_status(sigchld_status, status_str, sizeof(status_str));

          LOGW("process %d received unknown sigchld_status %s", pid, status_str);
        }

        for (size_t i = 0; i < sigchld_process_count; i++) {
          if (sigchld_process[i] != pid) continue;

          sigchld_process[i] = 0;

          break;
        }

        if (WIFSTOPPED(sigchld_status)) {
          LOGV("detach process %d", pid);

          ptrace(PTRACE_DETACH, pid, 0, 0);
        }
      }
    }
  }
}

void sigchld_listener_stop() {
  if (sigchld_signal_fd >= 0) close(sigchld_signal_fd);
  sigchld_signal_fd = -1;

  if (sigchld_process != NULL) free(sigchld_process);
  sigchld_process = NULL;
  sigchld_process_count = 0;
}

static char pre_section[1024];
static char post_section[1024];

/*
 * Preserve module.prop syntax when copying property lines. append_text()
 * intentionally replaces control characters with spaces for UI text, but
 * doing that here collapses every property into one line and makes root
 * managers parse the remaining keys as part of description.
 */
static void append_prop_text(char *dst, size_t cap, const char *src) {
  size_t used = strlen(dst);
  if (used >= cap - 1) return;

  size_t remaining = cap - used - 1;
  size_t len = strnlen(src, remaining);
  memcpy(dst + used, src, len);
  dst[used + len] = '\0';
}

static void append_text(char *dst, size_t cap, const char *src) {
  size_t used = strlen(dst);
  if (used >= cap - 1) return;

  while (*src != '\0' && used < cap - 1) {
    unsigned char c = (unsigned char)*src++;
    dst[used++] = (c < 0x20 || c == 0x7f) ? ' ' : (char)c;
  }
  dst[used] = '\0';
}

/* Module IDs are received from the daemon and shown on the root-manager card. */
static void build_module_text(char *dst, size_t cap) {
  dst[0] = '\0';
  if (environment_information64.modules == NULL || environment_information64.modules_len == 0) return;

  append_text(dst, cap, "Modules: ");
  bool first = true;
  for (uint32_t i = 0; i < environment_information64.modules_len; i++) {
    const char *name = environment_information64.modules[i];
    if (name == NULL || name[0] == '\0') continue;

    if (!first) append_text(dst, cap, ", ");
    append_text(dst, cap, name);
    first = false;
  }

  if (first) dst[0] = '\0';
  else append_text(dst, cap, " · ");
}

#define WRITE_STATUS_ABI(suffix)                                                     \
  if (status ## suffix.supported) {                                                  \
    append_text(status_text, sizeof(status_text), ", ReZygisk " # suffix "-bit: ");                            \
                                                                                     \
    if (tracing_state != TRACING) append_text(status_text, sizeof(status_text), "❌");                         \
    else if (status ## suffix.zygote_injected && status ## suffix.daemon_running)    \
      append_text(status_text, sizeof(status_text), "✅");                                                     \
    else append_text(status_text, sizeof(status_text), "⚠️");                                                  \
                                                                                     \
    if (!status ## suffix.daemon_running) {                                          \
      if (status ## suffix.daemon_error_info) {                                      \
        append_text(status_text, sizeof(status_text), "(ReZygiskd: ");                                         \
        append_text(status_text, sizeof(status_text), status ## suffix.daemon_error_info);                     \
        append_text(status_text, sizeof(status_text), ")");                                                    \
      } else {                                                                       \
        append_text(status_text, sizeof(status_text), "(ReZygiskd: not running)");                             \
      }                                                                              \
    }                                                                                \
  }

static bool update_status(const char *message) {
  char module_text[1024];
  build_module_text(module_text, sizeof(module_text));

  char prop_tmp[PATH_MAX];
  FILE *prop = open_status_file("/data/adb/modules/rezygisk/module.prop", prop_tmp, sizeof(prop_tmp));
  if (prop == NULL) {
    PLOGE("failed to open prop");

    return false;
  }

  if (message) {
    fprintf(prop, "%s[%s] %s%s", pre_section, message, module_text, post_section);
    return commit_status_file(prop, prop_tmp, "/data/adb/modules/rezygisk/module.prop");
  }

  char status_text[256] = "Monitor: ";
  switch (tracing_state) {
    case TRACING: {
      append_text(status_text, sizeof(status_text), "✅");

      break;
    }
    case STOPPING: [[fallthrough]];
    case STOPPED: {
      append_text(status_text, sizeof(status_text), "⛔");

      break;
    }
    case EXITING: {
      append_text(status_text, sizeof(status_text), "❌");

      break;
    }
  }

  WRITE_STATUS_ABI(64)
  WRITE_STATUS_ABI(32)

  fprintf(prop, "%s[%s] %s%s", pre_section, status_text, module_text, post_section);
  if (!commit_status_file(prop, prop_tmp, "/data/adb/modules/rezygisk/module.prop")) return false;

  if (environment_information64.root_impl || environment_information32.root_impl) {
    char json_tmp[PATH_MAX];
    FILE *json = open_status_file("/data/adb/rezygisk/state.json", json_tmp, sizeof(json_tmp));
    if (json == NULL) {
      PLOGE("failed to open state.json");

      return false;
    }

    fprintf(json, "{\n");
    fprintf(json, "  \"root\": \"%s\",\n", environment_information64.root_impl ? environment_information64.root_impl : environment_information32.root_impl);

    fprintf(json, "  \"monitor\": {\n");
    fprintf(json, "    \"state\": \"%d\"", tracing_state);
    if (monitor_stop_reason) fprintf(json, ",\n    \"reason\": \"%s\",\n", monitor_stop_reason);
    else fprintf(json, "\n");

    if (status64.supported || status32.supported)
      fprintf(json, "  },\n");
    else
      fprintf(json, "  }\n");


    if (status64.supported || status32.supported) {
      fprintf(json, "  \"rezygiskd\": {\n");
      if (status64.supported) {
        fprintf(json, "    \"64\": {\n");
        fprintf(json, "      \"state\": %d,\n", status64.daemon_running);
        if (status64.daemon_error_info) fprintf(json, "      \"reason\": \"%s\",\n", status64.daemon_error_info);
        fprintf(json, "      \"modules\": [");

        if (environment_information64.modules) for (uint32_t i = 0; i < environment_information64.modules_len; i++) {
          if (i > 0) fprintf(json, ", ");
          fprintf(json, "\"%s\"", environment_information64.modules[i]);
        }

        fprintf(json, "]\n");
        fprintf(json, "    }");
        if (status32.supported) fprintf(json, ",\n");
        else fprintf(json, "\n");
      }

      if (status32.supported) {
        fprintf(json, "    \"32\": {\n");
        fprintf(json, "      \"state\": %d,\n", status32.daemon_running);
        if (status32.daemon_error_info) fprintf(json, "      \"reason\": \"%s\",\n", status32.daemon_error_info);
        fprintf(json, "      \"modules\": [");

        if (environment_information32.modules) for (uint32_t i = 0; i < environment_information32.modules_len; i++) {
          if (i > 0) fprintf(json, ", ");
          fprintf(json, "\"%s\"", environment_information32.modules[i]);
        }

        fprintf(json, "]\n");
        fprintf(json, "    }\n");
      }

      fprintf(json, "  },\n");

      fprintf(json, "  \"zygote\": {\n");
      if (status64.supported) {
        fprintf(json, "    \"64\": %d", status64.zygote_injected);
        if (status32.supported && status32.zygote_injected) fprintf(json, ",\n");
        else fprintf(json, "\n");
      }
      if (status32.supported && status32.zygote_injected) {
        fprintf(json, "    \"32\": %d\n", status32.zygote_injected);
      }
      fprintf(json, "  }\n");
    }

    fprintf(json, "}\n");

    if (!commit_status_file(json, json_tmp, "/data/adb/rezygisk/state.json")) return false;
  } else {
    if (remove("/data/adb/rezygisk/state.json") == -1) {
      PLOGE("failed to remove state.json");
    }
  }

  LOGI("status updated: %s", status_text);

  return true;
}

static bool prepare_environment() {
  /* Always parse the immutable installer snapshot, never the live file.
   * The live description already contains monitor status and would otherwise
   * be decorated again every time the monitor process restarts. */
  FILE *orig_prop = fopen("/data/adb/modules/rezygisk/module.prop.bak", "r");
  if (orig_prop == NULL) {
    PLOGE("failed to open orig prop");

    return false;
  }

  bool after_description = false;

  char line[1024];
  while (fgets(line, sizeof(line), orig_prop) != NULL) {
    if (strncmp(line, "description=", strlen("description=")) == 0) {
      append_prop_text(pre_section, sizeof(pre_section), "description=");
      append_prop_text(post_section, sizeof(post_section), line + strlen("description="));
      after_description = true;

      continue;
    }

    if (after_description) append_prop_text(post_section, sizeof(post_section), line);
    else append_prop_text(pre_section, sizeof(pre_section), line);
  }

  fclose(orig_prop);

  return true;
}

void init_monitor() {
  LOGI("ReZygisk %s", ZKSU_VERSION);

  if (!prepare_environment()) exit(1);

  if (!claim_init_tracer()) exit(1);

  /* On normal boot this is a no-op. In KernelSU late-load it refreshes the
   * pre-existing zygote after init tracing is active. */
  respawn_stale_zygote();

  monitor_events_init();

  if (!rezygiskd_listener_init()) {
    LOGE("failed to create socket");

    close(monitor_epoll_fd);

    exit(1);
  }

  monitor_events_register_event(rezygiskd_listener_callback, monitor_sock_fd, EPOLLIN | EPOLLET);

  if (sigchld_listener_init() == false) {
    LOGE("failed to create signalfd");

    rezygiskd_listener_stop();
    close(monitor_epoll_fd);

    exit(1);
  }

  monitor_events_register_event(sigchld_listener_callback, sigchld_signal_fd, EPOLLIN | EPOLLET);

  monitor_events_loop();

  /* INFO: Once it stops the loop, we cannot access the epool data, so we
             either manually call the stops or save to a structure. */
  rezygiskd_listener_stop();
  sigchld_listener_stop();

  if (status64.daemon_info) free(status64.daemon_info);
  if (status64.daemon_error_info) free(status64.daemon_error_info);
  if (status32.daemon_info) free(status32.daemon_info);
  if (status32.daemon_error_info) free(status32.daemon_error_info);

  if (environment_information64.root_impl) free((void *)environment_information64.root_impl);
  if (environment_information64.modules) {
    for (uint32_t i = 0; i < environment_information64.modules_len; i++) {
      free((void *)environment_information64.modules[i]);
    }
    free((void *)environment_information64.modules);
  }

  if (environment_information32.root_impl) free((void *)environment_information32.root_impl);
  if (environment_information32.modules) {
    for (uint32_t i = 0; i < environment_information32.modules_len; i++) {
      free((void *)environment_information32.modules[i]);
    }
    free((void *)environment_information32.modules);
  }

  LOGI("Terminating ReZygisk monitor");
}

int send_control_command(enum rezygiskd_command cmd) {
  int sockfd = socket(PF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  if (sockfd == -1) return -1;

  struct sockaddr_un addr = {
    .sun_family = AF_UNIX,
    .sun_path = { 0 }
  };

  size_t sun_path_len = snprintf(addr.sun_path, sizeof(addr.sun_path), "%s/%s", rezygiskd_get_path(), SOCKET_NAME);

  socklen_t socklen = sizeof(sa_family_t) + sun_path_len;

  struct rzd_msg_header msg = {
    .cmd = cmd,
    .len = 0
  };
  ssize_t nsend = sendto(sockfd, (void *)&msg, sizeof(msg), 0, (struct sockaddr *)&addr, socklen);

  close(sockfd);

  return nsend != sizeof(struct rzd_msg_header) ? -1 : 0;
}
