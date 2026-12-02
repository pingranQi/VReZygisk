#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <fcntl.h>
#include <sched.h>
#include <sys/mount.h>
#include <sys/types.h>
#include <unistd.h>

#include "logging.h"
#include "module.h"
#include "mount_restore.h"

/*
 * Revert-only mount handling:
 * - run in the forked app process, never in the shared zygote;
 * - create a private copy of its mount tree;
 * - detach root/module mounts from that copy only;
 * - never switch to a cached namespace or touch the host namespace.
 *
 * mountinfo fields are octal-escaped by procfs; decode them before syscalls.
 */
struct mount_record {
  int id;
  char *root;
  char *target;
  char *source;
};

struct mount_list {
  struct mount_record *items;
  size_t count;
  size_t capacity;
};

static void free_mount_list(struct mount_list *list) {
  for (size_t i = 0; i < list->count; ++i) {
    free(list->items[i].root);
    free(list->items[i].target);
    free(list->items[i].source);
  }
  free(list->items);
  memset(list, 0, sizeof(*list));
}

static char *decode_mount_field(const char *field) {
  size_t len = strlen(field);
  char *decoded = malloc(len + 1);
  if (!decoded) return NULL;

  size_t out = 0;
  for (size_t i = 0; i < len; ++i) {
    if (field[i] == '\\' && i + 3 < len &&
        field[i + 1] >= '0' && field[i + 1] <= '7' &&
        field[i + 2] >= '0' && field[i + 2] <= '7' &&
        field[i + 3] >= '0' && field[i + 3] <= '7') {
      unsigned int value = (unsigned int)(field[i + 1] - '0') * 64u +
                           (unsigned int)(field[i + 2] - '0') * 8u +
                           (unsigned int)(field[i + 3] - '0');
      decoded[out++] = (char)value;
      i += 3;
    } else {
      decoded[out++] = field[i];
    }
  }
  decoded[out] = '\0';
  return decoded;
}

static bool path_prefix(const char *path, const char *prefix) {
  size_t n = strlen(prefix);
  return strncmp(path, prefix, n) == 0 && (path[n] == '\0' || path[n] == '/');
}

static bool append_mount(struct mount_list *list, int id, const char *root,
                         const char *target, const char *source) {
  if (list->count == list->capacity) {
    size_t next = list->capacity ? list->capacity * 2 : 8;
    if (next < list->capacity || next > SIZE_MAX / sizeof(*list->items)) {
      errno = EOVERFLOW;
      return false;
    }
    struct mount_record *items = realloc(list->items, next * sizeof(*items));
    if (!items) return false;
    list->items = items;
    list->capacity = next;
  }

  struct mount_record item = {
    .id = id,
    .root = strdup(root),
    .target = strdup(target),
    .source = strdup(source)
  };
  if (!item.root || !item.target || !item.source) {
    free(item.root);
    free(item.target);
    free(item.source);
    return false;
  }
  list->items[list->count++] = item;
  return true;
}

static bool parse_mountinfo_line(char *line, int *id, char **root,
                                 char **target, char **source) {
  char *fields[128];
  size_t count = 0;
  char *save = NULL;
  for (char *token = strtok_r(line, " \t\r\n", &save);
       token && count < sizeof(fields) / sizeof(fields[0]);
       token = strtok_r(NULL, " \t\r\n", &save)) {
    fields[count++] = token;
  }

  size_t separator = 0;
  while (separator < count && strcmp(fields[separator], "-") != 0) separator++;
  if (separator < 6 || separator + 2 >= count) return false;

  char *end = NULL;
  long mount_id = strtol(fields[0], &end, 10);
  if (!end || *end || mount_id <= 0 || mount_id > INT32_MAX) return false;

  *id = (int)mount_id;
  *root = fields[3];
  *target = fields[4];
  *source = fields[separator + 2];
  return true;
}

static bool collect_root_mounts(uint32_t info_flags, struct mount_list *list) {
  const char *root_source = NULL;
  bool is_ksu = false;

  if (info_flags & PROCESS_ROOT_IS_APATCH) root_source = "APatch";
  else if (info_flags & PROCESS_ROOT_IS_KSU) {
    root_source = "KSU";
    is_ksu = true;
  } else if (info_flags & PROCESS_ROOT_IS_MAGISK) root_source = "magisk";
  else {
    LOGW("Mount restore skipped: root implementation is unknown");
    return false;
  }

  FILE *file = fopen("/proc/self/mountinfo", "r");
  if (!file) {
    PLOGE("open /proc/self/mountinfo");
    return false;
  }

  char *line = NULL;
  size_t capacity = 0;
  char *ksu_loop_source = NULL;
  bool complete = true;

  if (is_ksu) {
    while (getline(&line, &capacity, file) != -1) {
      int id = 0;
      char *root = NULL, *target = NULL, *source = NULL;
      if (!parse_mountinfo_line(line, &id, &root, &target, &source)) continue;
      char *decoded_target = decode_mount_field(target);
      char *decoded_source = decode_mount_field(source);
      if (decoded_target && decoded_source &&
          strcmp(decoded_target, "/data/adb/modules") == 0 &&
          strncmp(decoded_source, "/dev/block/loop", 15) == 0) {
        ksu_loop_source = decoded_source;
        decoded_source = NULL;
        free(decoded_target);
        break;
      }
      free(decoded_target);
      free(decoded_source);
    }
    rewind(file);
  }

  while (getline(&line, &capacity, file) != -1) {
    int id = 0;
    char *root = NULL, *target = NULL, *source = NULL;
    if (!parse_mountinfo_line(line, &id, &root, &target, &source)) {
      LOGE("Mount restore: malformed /proc/self/mountinfo row; aborting safely");
      complete = false;
      break;
    }

    char *decoded_root = decode_mount_field(root);
    char *decoded_target = decode_mount_field(target);
    char *decoded_source = decode_mount_field(source);
    if (!decoded_root || !decoded_target || !decoded_source) {
      free(decoded_root);
      free(decoded_target);
      free(decoded_source);
      complete = false;
      break;
    }

    bool selected = path_prefix(decoded_root, "/adb/modules") ||
                    path_prefix(decoded_target, "/data/adb/modules") ||
                    strcmp(decoded_source, root_source) == 0 ||
                    (ksu_loop_source && strcmp(decoded_source, ksu_loop_source) == 0);

    if (selected && !append_mount(list, id, decoded_root, decoded_target, decoded_source)) {
      PLOGE("allocate mount restore entry");
      complete = false;
    }

    free(decoded_root);
    free(decoded_target);
    free(decoded_source);
    if (!complete) break;
  }

  free(ksu_loop_source);
  free(line);
  fclose(file);
  return complete;
}

static int compare_mount_id_desc(const void *left, const void *right) {
  const struct mount_record *a = left;
  const struct mount_record *b = right;
  return (a->id < b->id) - (a->id > b->id);
}

bool revert_root_mounts(uint32_t info_flags) {
  struct mount_list list = {0};
  if (!collect_root_mounts(info_flags, &list)) {
    free_mount_list(&list);
    return false;
  }

  if (list.count == 0) {
    LOGD("Mount restore: no root/module mounts found");
    free_mount_list(&list);
    return true;
  }

  /* Newest mount IDs first; stacked mounts may share a target path. */
  qsort(list.items, list.count, sizeof(*list.items), compare_mount_id_desc);

  if (unshare(CLONE_NEWNS) == -1) {
    PLOGE("unshare(CLONE_NEWNS) for app-private mount tree");
    free_mount_list(&list);
    return false;
  }

  if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) == -1) {
    PLOGE("make app mount tree private");
    free_mount_list(&list);
    return false;
  }

  size_t restored = 0;
  bool complete = true;
  for (size_t i = 0; i < list.count; ++i) {
    const char *target = list.items[i].target;
    if (umount2(target, MNT_DETACH) == 0) {
      restored++;
      LOGV("Mount restore detached id=%d target=%s source=%s",
           list.items[i].id, target, list.items[i].source);
      continue;
    }

    /* A previous stacked detach may already have removed this mountpoint. */
    if (errno == EINVAL || errno == ENOENT) continue;

    PLOGE("Mount restore failed id=%d target=%s source=%s",
          list.items[i].id, target, list.items[i].source);
    complete = false;
  }

  LOGI("Mount restore detached %zu/%zu selected mount(s)%s",
       restored, list.count, complete ? "" : " (partial)");
  free_mount_list(&list);
  return complete;
}
