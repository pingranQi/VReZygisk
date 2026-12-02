#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <fcntl.h>
#include <sched.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "logging.h"
#include "module.h"
#include "mount_restore.h"

#define MAX_MOUNT_ENTRIES 4096

struct mount_entry {
  uint64_t id;
  char *root;
  char *target;
  char *source;
  char *super_options;
};

static void free_mount_entries(struct mount_entry *entries, size_t count) {
  for (size_t i = 0; i < count; ++i) {
    free(entries[i].root);
    free(entries[i].target);
    free(entries[i].source);
    free(entries[i].super_options);
  }
  free(entries);
}

static char *decode_mount_field(const char *value) {
  size_t length = strlen(value);
  char *decoded = malloc(length + 1);
  if (!decoded) return NULL;

  size_t out = 0;
  for (size_t i = 0; i < length; ++i) {
    if (value[i] == '\\' && i + 3 < length &&
        value[i + 1] >= '0' && value[i + 1] <= '7' &&
        value[i + 2] >= '0' && value[i + 2] <= '7' &&
        value[i + 3] >= '0' && value[i + 3] <= '7') {
      unsigned int byte = (unsigned int)(value[i + 1] - '0') * 64u +
                          (unsigned int)(value[i + 2] - '0') * 8u +
                          (unsigned int)(value[i + 3] - '0');
      decoded[out++] = (char)byte;
      i += 3;
    } else {
      decoded[out++] = value[i];
    }
  }
  decoded[out] = '\0';
  return decoded;
}

static bool path_prefix(const char *path, const char *prefix) {
  size_t path_length = strlen(path);
  size_t prefix_length = strlen(prefix);
  return path_length >= prefix_length &&
         memcmp(path, prefix, prefix_length) == 0 &&
         (path_length == prefix_length || path[prefix_length] == '/');
}

static bool contains_root_path(const char *value) {
  return strstr(value, "/data/adb/") != NULL ||
         strstr(value, "/adb/modules") != NULL;
}

static bool parse_mount_line(char *line, struct mount_entry *entry) {
  char *separator = strstr(line, " - ");
  if (!separator) return false;
  *separator = '\0';

  char *save = NULL;
  char *token = strtok_r(line, " ", &save);
  if (!token) return false;
  char *end = NULL;
  errno = 0;
  unsigned long long id = strtoull(token, &end, 10);
  if (errno || !end || *end != '\0' || id == 0) return false;

  /* mountinfo fields: id parent major:minor root mountpoint options ... */
  for (int field = 1; field < 4; ++field) {
    token = strtok_r(NULL, " ", &save);
    if (!token) return false;
  }
  char *root = token;
  token = strtok_r(NULL, " ", &save);
  if (!token) return false;
  char *target = token;

  char *right_save = NULL;
  char *right = separator + 3;
  token = strtok_r(right, " ", &right_save); /* filesystem type */
  if (!token) return false;
  token = strtok_r(NULL, " ", &right_save); /* mount source */
  if (!token) return false;
  char *source = token;
  token = strtok_r(NULL, " \n", &right_save); /* super options */
  if (!token) return false;

  entry->id = (uint64_t)id;
  entry->root = decode_mount_field(root);
  entry->target = decode_mount_field(target);
  entry->source = decode_mount_field(source);
  entry->super_options = decode_mount_field(token);
  if (!entry->root || !entry->target || !entry->source || !entry->super_options) {
    free(entry->root);
    free(entry->target);
    free(entry->source);
    free(entry->super_options);
    memset(entry, 0, sizeof(*entry));
    return false;
  }
  return true;
}

static bool ensure_private_app_namespace(void) {
  struct stat self_ns;
  struct stat parent_ns;
  char parent_path[64];
  pid_t parent = getppid();
  bool shares_parent_namespace = true;

  if (parent > 1 &&
      stat("/proc/self/ns/mnt", &self_ns) == 0 &&
      snprintf(parent_path, sizeof(parent_path), "/proc/%d/ns/mnt", parent) > 0 &&
      stat(parent_path, &parent_ns) == 0) {
    shares_parent_namespace =
        self_ns.st_dev == parent_ns.st_dev && self_ns.st_ino == parent_ns.st_ino;
  }

  /* Never detach mounts from the live Zygote namespace. */
  if (shares_parent_namespace && unshare(CLONE_NEWNS) == -1) {
    PLOGE("mount restore: unshare(CLONE_NEWNS)");
    return false;
  }

  /* Prevent detached mounts from propagating back through shared peers. */
  if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) == -1) {
    PLOGE("mount restore: make namespace private");
    return false;
  }
  return true;
}

static int compare_mount_id_desc(const void *lhs, const void *rhs) {
  const struct mount_entry *a = lhs;
  const struct mount_entry *b = rhs;
  if (a->id < b->id) return 1;
  if (a->id > b->id) return -1;
  return 0;
}

static bool is_selected_mount(const struct mount_entry *entry,
                              const char *source_name,
                              bool is_magisk,
                              bool is_ksu,
                              const char *ksu_loop_source) {
  if (strcmp(entry->source, source_name) == 0) return true;
  if (is_magisk && strcmp(entry->source, "worker") == 0) return true;
  if (strcmp(entry->source, "YukiZygisk") == 0) return true;
  if (is_ksu && strcmp(entry->source, "YukiSU") == 0) return true;
  if (ksu_loop_source && strcmp(entry->source, ksu_loop_source) == 0) return true;

  if (path_prefix(entry->root, "/adb/modules")) return true;
  if (strncmp(entry->target, "/data/adb/", 10) == 0) return true;
  if (contains_root_path(entry->super_options)) return true;
  return false;
}

bool restore_mounts_only(uint32_t info_flags) {
  const char *source_name = NULL;
  bool is_magisk = false;
  bool is_ksu = false;

  if (info_flags & PROCESS_ROOT_IS_APATCH) {
    source_name = "APatch";
  } else if (info_flags & PROCESS_ROOT_IS_KSU) {
    source_name = "KSU";
    is_ksu = true;
  } else if (info_flags & PROCESS_ROOT_IS_MAGISK) {
    source_name = "magisk";
    is_magisk = true;
  } else {
    LOGW("mount restore: root implementation is unknown; leaving mounts unchanged");
    return false;
  }

  FILE *file = fopen("/proc/self/mountinfo", "r");
  if (!file) {
    PLOGE("mount restore: open /proc/self/mountinfo");
    return false;
  }

  struct mount_entry *entries = NULL;
  size_t count = 0;
  size_t capacity = 0;
  char *line = NULL;
  size_t line_capacity = 0;
  bool parsed = true;

  while (getline(&line, &line_capacity, file) >= 0) {
    struct mount_entry entry = {0};
    if (!parse_mount_line(line, &entry)) {
      LOGE("mount restore: malformed mountinfo entry; refusing partial cleanup");
      parsed = false;
      break;
    }

    if (count == MAX_MOUNT_ENTRIES) {
      LOGE("mount restore: mountinfo entry limit exceeded");
      free(entry.root);
      free(entry.target);
      free(entry.source);
      free(entry.super_options);
      parsed = false;
      break;
    }

    if (count == capacity) {
      size_t next = capacity ? capacity * 2 : 64;
      struct mount_entry *grown = realloc(entries, next * sizeof(*entries));
      if (!grown) {
        PLOGE("mount restore: allocate mount table");
        free(entry.root);
        free(entry.target);
        free(entry.source);
        free(entry.super_options);
        parsed = false;
        break;
      }
      entries = grown;
      capacity = next;
    }
    entries[count++] = entry;
  }

  if (ferror(file)) {
    PLOGE("mount restore: read mountinfo");
    parsed = false;
  }
  free(line);
  fclose(file);

  if (!parsed) {
    free_mount_entries(entries, count);
    return false;
  }

  char *ksu_loop_source = NULL;
  if (is_ksu) {
    for (size_t i = 0; i < count; ++i) {
      if (strcmp(entries[i].target, "/data/adb/modules") == 0 &&
          strncmp(entries[i].source, "/dev/block/loop", 15) == 0) {
        ksu_loop_source = entries[i].source;
        break;
      }
    }
  }

  size_t selected = 0;
  for (size_t i = 0; i < count; ++i) {
    if (is_selected_mount(&entries[i], source_name, is_magisk, is_ksu, ksu_loop_source)) {
      if (selected != i) {
        struct mount_entry swap = entries[selected];
        entries[selected] = entries[i];
        entries[i] = swap;
      }
      ++selected;
    }
  }

  if (selected == 0) {
    LOGD("mount restore: no root/module mounts found");
    free_mount_entries(entries, count);
    return true;
  }

  if (!ensure_private_app_namespace()) {
    LOGW("mount restore: namespace isolation failed; refusing to unmount");
    free_mount_entries(entries, count);
    return false;
  }

  if (selected > 1)
    qsort(entries, selected, sizeof(*entries), compare_mount_id_desc);

  size_t detached = 0;
  bool complete = true;
  for (size_t i = 0; i < selected; ++i) {
    if (umount2(entries[i].target, MNT_DETACH) == 0) {
      ++detached;
      continue;
    }

    if (errno == EINVAL || errno == ENOENT) continue;
    LOGW("mount restore: umount2(%s) failed: %s",
         entries[i].target, strerror(errno));
    complete = false;
  }

  LOGD("mount restore: detached %zu/%zu selected mount(s) in current namespace",
       detached, selected);
  free_mount_entries(entries, count);
  return complete;
}
