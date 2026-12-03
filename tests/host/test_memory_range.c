/*
 * /data/adb/modules/rezygisk/tests/host/test_memory_range.c
 * Host tests for overflow-safe, ordinary memory-range arithmetic.
 */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stddef.h>

#include "../../loader/src/common/memory_range.h"

static void test_validity(void) {
  assert(memory_range_valid(0x1000, 1));
  assert(memory_range_valid(UINTPTR_MAX - 1, 1));
  assert(!memory_range_valid(0x1000, 0));
  assert(!memory_range_valid(UINTPTR_MAX, 1));
  assert(!memory_range_valid(UINTPTR_MAX - 3, 8));
}

static void test_page_span(void) {
  uintptr_t start = 0;
  size_t length = 0;

  assert(memory_range_page_span(0x1234, 1, 0x1000, &start, &length));
  assert(start == 0x1000 && length == 0x1000);

  assert(memory_range_page_span(0x1fff, 2, 0x1000, &start, &length));
  assert(start == 0x1000 && length == 0x2000);

  assert(memory_range_page_span(0x2000, 0x1000, 0x1000, &start, &length));
  assert(start == 0x2000 && length == 0x1000);

  assert(memory_range_page_span(0x2001, 0x1000, 0x1000, &start, &length));
  assert(start == 0x2000 && length == 0x2000);
}

static void test_reject_invalid_inputs(void) {
  uintptr_t start = 0x55;
  size_t length = 0x66;

  assert(!memory_range_page_span(0x1000, 1, 0, &start, &length));
  assert(!memory_range_page_span(0x1000, 1, 3, &start, &length));
  assert(!memory_range_page_span(0x1000, 0, 0x1000, &start, &length));
  assert(!memory_range_page_span(UINTPTR_MAX, 1, 0x1000, &start, &length));
  assert(!memory_range_page_span(UINTPTR_MAX - 1, 1, 0x1000, &start, &length));
  assert(start == 0x55 && length == 0x66); /* failure leaves outputs untouched */
  assert(!memory_range_page_span(0x1000, 1, 0x1000, NULL, &length));
  assert(!memory_range_page_span(0x1000, 1, 0x1000, &start, NULL));
}

/*
 * Deterministic property-style coverage. A fixed LCG seed makes failures
 * reproducible in CI without introducing a fuzzing runtime dependency.
 */
static uint32_t next_random(uint32_t *state) {
  *state = (*state * UINT32_C(1664525)) + UINT32_C(1013904223);
  return *state;
}

static void test_page_span_properties(void) {
  uint32_t state = UINT32_C(0x6d2b79f5);
  const uintptr_t safe_limit = UINTPTR_MAX - (uintptr_t)0x200000;

  for (size_t i = 0; i < 100000; ++i) {
    const size_t page_shift = (size_t)(next_random(&state) % 16U);
    const size_t page_size = (size_t)1U << page_shift;
    const uintptr_t start =
        (uintptr_t)(next_random(&state) % UINT32_C(0x1fffff));
    const size_t length =
        (size_t)(next_random(&state) % UINT32_C(0x10000)) + 1U;

    if (start > safe_limit || length > (size_t)(safe_limit - start))
      continue;

    uintptr_t page_start = 0;
    size_t page_length = 0;
    assert(memory_range_page_span(start, length, page_size,
                                  &page_start, &page_length));
    assert((page_start & (uintptr_t)(page_size - 1U)) == 0);
    assert((page_length & (page_size - 1U)) == 0);
    assert(page_start <= start);
    assert(page_length >= (size_t)(start - page_start) + length);
    assert(page_length - page_size <
           (size_t)(start - page_start) + length);
  }
}

int main(void) {
  test_validity();
  test_page_span();
  test_reject_invalid_inputs();
  test_page_span_properties();
  puts("memory range host tests: PASS");
  return 0;
}
