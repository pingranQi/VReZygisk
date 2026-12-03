/*
 * Host regression tests for loader/src/injector/alloc.c.
 * The __real_* symbols below stand in for the linker-provided Bionic symbols.
 */
#include <assert.h>
#include <malloc.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void __wrap_free(void *ptr);
void *__wrap_realloc(void *ptr, size_t size);

static bool fail_next_realloc;
static size_t realloc_calls;
static size_t last_realloc_size;
static size_t free_calls;

void __real_free(void *ptr) {
  ++free_calls;
  if (ptr != NULL) {
    const size_t usable = malloc_usable_size(ptr);
    const unsigned char *bytes = (const unsigned char *)ptr;
    for (size_t i = 0; i < usable; ++i) assert(bytes[i] == 0);
  }
  free(ptr);
}

void *__real_realloc(void *ptr, size_t size) {
  ++realloc_calls;
  last_realloc_size = size;

  if (fail_next_realloc) {
    fail_next_realloc = false;
    return NULL;
  }

  /* Match the host C library's realloc(ptr, 0) behavior. */
  return realloc(ptr, size);
}

static void test_free_wipes_entire_usable_extent(void) {
  unsigned char *ptr = malloc(37);
  assert(ptr != NULL);
  memset(ptr, 0xD3, 37);
  size_t before = free_calls;
  __wrap_free(ptr);
  assert(free_calls == before + 1);
}

static void test_free_null_is_noop(void) {
  size_t before = free_calls;
  __wrap_free(NULL);
  assert(free_calls == before);
}

static void test_realloc_null_pointer(void) {
  void *ptr = __wrap_realloc(NULL, 64);
  assert(ptr != NULL);
  assert(realloc_calls == 1);
  assert(last_realloc_size == 64);
  __wrap_free(ptr);
}

static void test_realloc_failure_preserves_original(void) {
  unsigned char *ptr = malloc(32);
  assert(ptr != NULL);
  memset(ptr, 0xA5, 32);

  fail_next_realloc = true;
  unsigned char *result = __wrap_realloc(ptr, 128);
  assert(result == NULL);

  /* realloc failure must leave the original object alive and unchanged. */
  for (size_t i = 0; i < 32; ++i) assert(ptr[i] == 0xA5);

  __wrap_free(ptr);
}

static void test_realloc_growth_preserves_requested_bytes(void) {
  unsigned char *ptr = malloc(24);
  assert(ptr != NULL);
  for (size_t i = 0; i < 24; ++i) ptr[i] = (unsigned char)(i + 1);

  unsigned char *grown = __wrap_realloc(ptr, 4096);
  assert(grown != NULL);
  for (size_t i = 0; i < 24; ++i)
    assert(grown[i] == (unsigned char)(i + 1));

  __wrap_free(grown);
}

static void test_realloc_zero_is_delegated(void) {
  void *ptr = malloc(16);
  assert(ptr != NULL);

  size_t calls_before = realloc_calls;
  (void)__wrap_realloc(ptr, 0);
  assert(realloc_calls == calls_before + 1);
  assert(last_realloc_size == 0);
}

int main(void) {
  test_free_wipes_entire_usable_extent();
  test_free_null_is_noop();
  test_realloc_null_pointer();
  test_realloc_failure_preserves_original();
  test_realloc_growth_preserves_requested_bytes();
  test_realloc_zero_is_delegated();
  puts("alloc wrapper host tests: PASS");
  return 0;
}
