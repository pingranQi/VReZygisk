/*
 * /data/adb/modules/rezygisk/loader/src/common/resource_lifecycle.h
 *
 * Generic single-owner resource lifecycle. No syscalls or mapping mutation.
 * Callbacks must not re-enter the same resource object.
 */
#ifndef REZYGISK_RESOURCE_LIFECYCLE_H
#define REZYGISK_RESOURCE_LIFECYCLE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdatomic.h>

typedef int (*resource_release_fn)(void *context, void *handle);
typedef int (*resource_protect_fn)(void *context, void *handle,
                                   int protection, int *previous);

enum resource_state {
  RESOURCE_EMPTY = 0,
  RESOURCE_OWNED,
  RESOURCE_RELEASING,
  RESOURCE_RESTORE_FAILED,
  RESOURCE_RELEASE_FAILED
};

enum resource_result {
  RESOURCE_OK = 0,
  RESOURCE_INVALID = -1,
  RESOURCE_BUSY = -2,
  RESOURCE_NOT_OWNED = -3,
  RESOURCE_ALREADY_PROTECTED = -4,
  RESOURCE_NOT_PROTECTED = -5,
  RESOURCE_CALLBACK_FAILED = -6,
  RESOURCE_RESTORE_REQUIRED = -7
};

struct resource_owner {
  atomic_flag lock;
  void *handle;
  size_t size;
  void *context;
  resource_release_fn release;
  resource_protect_fn protect;
  enum resource_state state;
  int last_error;
  int original_protection;
  bool protection_changed;
};

static inline void resource_owner_lock(struct resource_owner *owner) {
  while (atomic_flag_test_and_set_explicit(&owner->lock, memory_order_acquire)) {
  }
}

static inline void resource_owner_unlock(struct resource_owner *owner) {
  atomic_flag_clear_explicit(&owner->lock, memory_order_release);
}

static inline void resource_owner_init(struct resource_owner *owner) {
  if (owner == NULL) return;
  atomic_flag_clear(&owner->lock);
  owner->handle = NULL;
  owner->size = 0;
  owner->context = NULL;
  owner->release = NULL;
  owner->protect = NULL;
  owner->state = RESOURCE_EMPTY;
  owner->last_error = 0;
  owner->original_protection = 0;
  owner->protection_changed = false;
}

/* Ownership transfers only when this function returns RESOURCE_OK. */
static inline int resource_owner_adopt(struct resource_owner *owner,
                                       void *handle, size_t size,
                                       void *context,
                                       resource_release_fn release,
                                       resource_protect_fn protect) {
  if (owner == NULL || handle == NULL || size == 0 || release == NULL)
    return RESOURCE_INVALID;
  resource_owner_lock(owner);
  if (owner->state != RESOURCE_EMPTY) {
    resource_owner_unlock(owner);
    return RESOURCE_BUSY;
  }
  owner->handle = handle;
  owner->size = size;
  owner->context = context;
  owner->release = release;
  owner->protect = protect;
  owner->last_error = 0;
  owner->protection_changed = false;
  owner->state = RESOURCE_OWNED;
  resource_owner_unlock(owner);
  return RESOURCE_OK;
}

/* Records original protection only after the callback reports success. */
static inline int resource_owner_change_protection(
    struct resource_owner *owner, int requested) {
  if (owner == NULL) return RESOURCE_INVALID;
  resource_owner_lock(owner);
  if (owner->state != RESOURCE_OWNED || owner->protect == NULL) {
    resource_owner_unlock(owner);
    return RESOURCE_NOT_OWNED;
  }
  if (owner->protection_changed) {
    resource_owner_unlock(owner);
    return RESOURCE_ALREADY_PROTECTED;
  }
  int previous = 0;
  const int rc = owner->protect(owner->context, owner->handle,
                               requested, &previous);
  if (rc != 0) {
    owner->last_error = rc;
    resource_owner_unlock(owner);
    return RESOURCE_CALLBACK_FAILED;
  }
  owner->original_protection = previous;
  owner->protection_changed = true;
  owner->last_error = 0;
  resource_owner_unlock(owner);
  return RESOURCE_OK;
}

/* Failed restoration is sticky and keeps ownership for explicit retry. */
static inline int resource_owner_restore_protection(
    struct resource_owner *owner) {
  if (owner == NULL) return RESOURCE_INVALID;
  resource_owner_lock(owner);
  if (owner->state != RESOURCE_OWNED &&
      owner->state != RESOURCE_RESTORE_FAILED) {
    resource_owner_unlock(owner);
    return RESOURCE_NOT_OWNED;
  }
  if (!owner->protection_changed) {
    resource_owner_unlock(owner);
    return RESOURCE_NOT_PROTECTED;
  }
  int ignored = 0;
  const int rc = owner->protect(owner->context, owner->handle,
                               owner->original_protection, &ignored);
  if (rc != 0) {
    owner->last_error = rc;
    owner->state = RESOURCE_RESTORE_FAILED;
    resource_owner_unlock(owner);
    return RESOURCE_CALLBACK_FAILED;
  }
  owner->protection_changed = false;
  owner->last_error = 0;
  owner->state = RESOURCE_OWNED;
  resource_owner_unlock(owner);
  return RESOURCE_OK;
}

/* A failed release retains the handle and can be retried; success is final. */
static inline int resource_owner_release(struct resource_owner *owner) {
  if (owner == NULL) return RESOURCE_INVALID;
  resource_owner_lock(owner);
  if (owner->state == RESOURCE_EMPTY) {
    resource_owner_unlock(owner);
    return RESOURCE_NOT_OWNED;
  }
  if (owner->state == RESOURCE_RELEASING) {
    resource_owner_unlock(owner);
    return RESOURCE_BUSY;
  }
  if (owner->protection_changed) {
    resource_owner_unlock(owner);
    return RESOURCE_RESTORE_REQUIRED;
  }
  if (owner->state != RESOURCE_OWNED &&
      owner->state != RESOURCE_RELEASE_FAILED) {
    resource_owner_unlock(owner);
    return RESOURCE_NOT_OWNED;
  }
  owner->state = RESOURCE_RELEASING;
  const int rc = owner->release(owner->context, owner->handle);
  if (rc != 0) {
    owner->last_error = rc;
    owner->state = RESOURCE_RELEASE_FAILED;
    resource_owner_unlock(owner);
    return RESOURCE_CALLBACK_FAILED;
  }
  owner->handle = NULL;
  owner->size = 0;
  owner->context = NULL;
  owner->release = NULL;
  owner->protect = NULL;
  owner->last_error = 0;
  owner->state = RESOURCE_EMPTY;
  resource_owner_unlock(owner);
  return RESOURCE_OK;
}

#endif /* REZYGISK_RESOURCE_LIFECYCLE_H */
