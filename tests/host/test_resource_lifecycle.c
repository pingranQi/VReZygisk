/*
 * /data/adb/modules/rezygisk/tests/host/test_resource_lifecycle.c
 * Deterministic callback-backed lifecycle tests; no mmap/mprotect syscalls.
 */
#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#include <stdint.h>

#include "../../loader/src/common/resource_lifecycle.h"

struct fake_resource {
  int release_calls;
  int protect_calls;
  int fail_release;
  int fail_protect_call;
  int current_protection;
};

static int fake_release(void *context, void *handle) {
  struct fake_resource *fake = context;
  assert(handle == fake);
  ++fake->release_calls;
  return fake->fail_release ? -71 : 0;
}

static int fake_protect(void *context, void *handle, int requested,
                        int *previous) {
  struct fake_resource *fake = context;
  assert(handle == fake);
  ++fake->protect_calls;
  if (fake->fail_protect_call == fake->protect_calls) return -72;
  *previous = fake->current_protection;
  fake->current_protection = requested;
  return 0;
}

static void setup(struct resource_owner *owner, struct fake_resource *fake) {
  resource_owner_init(owner);
  fake->current_protection = 5;
  assert(resource_owner_adopt(owner, fake, 4096, fake, fake_release,
                              fake_protect) == RESOURCE_OK);
}

static void test_unique_ownership_and_duplicate_release(void) {
  struct resource_owner owner;
  struct fake_resource fake = {0};
  setup(&owner, &fake);
  assert(resource_owner_adopt(&owner, &fake, 4096, &fake, fake_release,
                              fake_protect) == RESOURCE_BUSY);
  assert(resource_owner_release(&owner) == RESOURCE_OK);
  assert(fake.release_calls == 1);
  assert(owner.state == RESOURCE_EMPTY && owner.handle == NULL);
  assert(resource_owner_release(&owner) == RESOURCE_NOT_OWNED);
  assert(fake.release_calls == 1);
}

static void test_invalid_adopt_does_not_transfer_ownership(void) {
  struct resource_owner owner;
  struct fake_resource fake = {0};
  resource_owner_init(&owner);
  assert(resource_owner_adopt(&owner, &fake, 0, &fake, fake_release,
                              fake_protect) == RESOURCE_INVALID);
  assert(owner.state == RESOURCE_EMPTY && fake.release_calls == 0);
  /* Caller still owns a resource when adoption fails. */
  assert(fake_release(&fake, &fake) == 0);
  assert(fake.release_calls == 1);
}

static void test_initialization_failure_rolls_back_partial_state(void) {
  struct resource_owner owner;
  struct fake_resource fake = {0};
  setup(&owner, &fake); /* first stage succeeded */
  const int later_stage_error = -73;
  if (later_stage_error != 0)
    assert(resource_owner_release(&owner) == RESOURCE_OK);
  assert(owner.state == RESOURCE_EMPTY && fake.release_calls == 1);
}

static void test_release_failure_is_recorded_and_retryable(void) {
  struct resource_owner owner;
  struct fake_resource fake = {.fail_release = 1};
  setup(&owner, &fake);
  assert(resource_owner_release(&owner) == RESOURCE_CALLBACK_FAILED);
  assert(owner.state == RESOURCE_RELEASE_FAILED);
  assert(owner.last_error == -71 && owner.handle == &fake);
  fake.fail_release = 0;
  assert(resource_owner_release(&owner) == RESOURCE_OK);
  assert(fake.release_calls == 2 && owner.state == RESOURCE_EMPTY);
}

static void test_restore_failure_blocks_release_until_recovered(void) {
  struct resource_owner owner;
  struct fake_resource fake = {.fail_protect_call = 2};
  setup(&owner, &fake);
  assert(resource_owner_change_protection(&owner, 7) == RESOURCE_OK);
  assert(fake.current_protection == 7 && owner.original_protection == 5);
  assert(resource_owner_change_protection(&owner, 9) ==
         RESOURCE_ALREADY_PROTECTED);
  assert(resource_owner_release(&owner) == RESOURCE_RESTORE_REQUIRED);

  /* First call changes protection; second call (restore) fails. */
  assert(resource_owner_restore_protection(&owner) ==
         RESOURCE_CALLBACK_FAILED);
  assert(owner.state == RESOURCE_RESTORE_FAILED);
  assert(owner.last_error == -72 && owner.protection_changed);
  assert(resource_owner_release(&owner) == RESOURCE_RESTORE_REQUIRED);

  fake.fail_protect_call = 0;
  assert(resource_owner_restore_protection(&owner) == RESOURCE_OK);
  assert(fake.current_protection == 5 && !owner.protection_changed);
  assert(resource_owner_release(&owner) == RESOURCE_OK);
}

static void test_protection_change_failure_does_not_claim_change(void) {
  struct resource_owner owner;
  struct fake_resource fake = {.fail_protect_call = 1};
  setup(&owner, &fake);
  assert(resource_owner_change_protection(&owner, 8) ==
         RESOURCE_CALLBACK_FAILED);
  assert(owner.last_error == -72 && !owner.protection_changed);
  assert(resource_owner_release(&owner) == RESOURCE_OK);
}

struct release_thread_arg { struct resource_owner *owner; int result; };
static void *release_thread(void *opaque) {
  struct release_thread_arg *arg = opaque;
  arg->result = resource_owner_release(arg->owner);
  return NULL;
}

static void test_concurrent_release_has_one_winner(void) {
  enum { THREADS = 24 };
  struct resource_owner owner;
  struct fake_resource fake = {0};
  pthread_t threads[THREADS];
  struct release_thread_arg args[THREADS];
  setup(&owner, &fake);
  for (int i = 0; i < THREADS; ++i) {
    args[i].owner = &owner;
    args[i].result = 999;
    assert(pthread_create(&threads[i], NULL, release_thread, &args[i]) == 0);
  }
  for (int i = 0; i < THREADS; ++i)
    assert(pthread_join(threads[i], NULL) == 0);

  assert(fake.release_calls == 1);
  int winners = 0;
  for (int i = 0; i < THREADS; ++i) {
    assert(args[i].result == RESOURCE_OK ||
           args[i].result == RESOURCE_NOT_OWNED);
    if (args[i].result == RESOURCE_OK) ++winners;
  }
  assert(winners == 1 && owner.state == RESOURCE_EMPTY);
}

int main(void) {
  test_unique_ownership_and_duplicate_release();
  test_invalid_adopt_does_not_transfer_ownership();
  test_initialization_failure_rolls_back_partial_state();
  test_release_failure_is_recorded_and_retryable();
  test_restore_failure_blocks_release_until_recovered();
  test_protection_change_failure_does_not_claim_change();
  test_concurrent_release_has_one_winner();
  puts("resource lifecycle host tests: PASS");
  return 0;
}
