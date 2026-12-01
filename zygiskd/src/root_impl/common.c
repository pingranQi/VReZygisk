#include "common.h"

#include <string.h>
#include <errno.h>

#include <sys/stat.h>
#include <dirent.h>
#include <unistd.h>

#include "../utils.h"

#if defined(ROOT_IMPL_KSU)
#include "kernelsu.h"
#elif defined(ROOT_IMPL_APATCH)
#include "apatch.h"
#include "magisk.h"
#else
#error "A supported ROOT_IMPL_* backend must be selected at compile time"
#endif

static struct root_impl impl;

void root_impls_setup(void) {
  struct root_impl_state state = { 0 };

#if defined(ROOT_IMPL_KSU)
  ksu_get_existence(&state);
  if (state.state == Supported) {
    impl.impl = KernelSU;
    impl.variant = state.variant;
  } else {
    impl.impl = None;
  }
#elif defined(ROOT_IMPL_APATCH)
  apatch_get_existence(&state);
  if (state.state == Supported) {
    impl.impl = APatch;
  } else if (state.state == Inexistent) {
    /* APatch archive also supports Magisk; prefer APatch when both are present. */
    memset(&state, 0, sizeof(state));
    magisk_get_existence(&state);
    impl.impl = state.state == Supported ? Magisk : None;
  } else {
    impl.impl = None;
  }
#endif

  switch (impl.impl) {
    case None: LOGE("The selected root implementation is not available or is too old."); break;
    case KernelSU: LOGI("KernelSU root implementation selected."); break;
    case APatch: LOGI("APatch root implementation selected."); break;
    case Magisk: LOGI("Magisk root implementation selected."); break;
    case Multiple: LOGE("Multiple root implementations are not supported in a flavor build."); break;
  }
}

void get_impl(struct root_impl *uimpl) { *uimpl = impl; }

bool uid_granted_root(uid_t uid) {
#if defined(ROOT_IMPL_KSU)
  return impl.impl == KernelSU && ksu_uid_granted_root(uid);
#elif defined(ROOT_IMPL_APATCH)
  if (impl.impl == APatch) return apatch_uid_granted_root(uid);
  if (impl.impl == Magisk) return magisk_uid_granted_root(uid);
  return false;
#endif
}

bool uid_should_umount(uid_t uid, const char *const process) {
#if defined(ROOT_IMPL_KSU)
  (void)process;
  return impl.impl == KernelSU && ksu_uid_should_umount(uid);
#elif defined(ROOT_IMPL_APATCH)
  if (impl.impl == APatch) return apatch_uid_should_umount(uid, process);
  if (impl.impl == Magisk) {
    (void)uid;
    return magisk_uid_should_umount(process);
  }
  return false;
#endif
}

uid_t uid_from_pkg(const char *restrict pkg) {
  DIR *dir = opendir("/data/user");
  if (!dir) {
    LOGE("Failed to opendir /data/user: %s", strerror(errno));
    return 0;
  }

  struct dirent *entry;
  struct stat st = { 0 };
  bool found = false;
  while ((entry = readdir(dir)) != NULL) {
    if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) continue;
    char stat_path[PATH_MAX];
    snprintf(stat_path, sizeof(stat_path), "/data/user_de/%s/%s", entry->d_name, pkg);
    if (stat(stat_path, &st) == 0) {
      found = true;
      break;
    }
    if (errno != ENOENT) LOGE("Failed to stat manager path %s: %s", stat_path, strerror(errno));
  }
  closedir(dir);
  return found ? APP_ID(st.st_uid) : 0;
}

bool uid_is_manager(uid_t uid) {
#if defined(ROOT_IMPL_KSU)
  return impl.impl == KernelSU && ksu_uid_is_manager(uid);
#elif defined(ROOT_IMPL_APATCH)
  if (impl.impl == APatch) return apatch_uid_is_manager(uid);
  if (impl.impl == Magisk) return magisk_uid_is_manager(uid);
  return false;
#endif
}

void root_impl_cleanup(void) {
#if defined(ROOT_IMPL_KSU)
  if (impl.impl == KernelSU) ksu_cleanup();
#endif
}
