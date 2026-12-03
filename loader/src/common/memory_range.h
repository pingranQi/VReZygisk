/*
 * /data/adb/modules/rezygisk/loader/src/common/memory_range.h
 *
 * Checked arithmetic helpers for ordinary memory-range calculations.
 * These helpers do not inspect or alter process mappings.
 */
#ifndef REZYGISK_MEMORY_RANGE_H
#define REZYGISK_MEMORY_RANGE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Validate a non-empty half-open address range [start, start + length). */
static inline bool memory_range_valid(uintptr_t start, size_t length) {
  if (length == 0 || (uintmax_t)length > (uintmax_t)UINTPTR_MAX)
    return false;
  return start <= UINTPTR_MAX - (uintptr_t)length;
}

/*
 * Return the smallest page-aligned half-open range covering the input.
 * page_size must be a non-zero power of two. Output pointers are mandatory.
 */
static inline bool memory_range_page_span(uintptr_t start, size_t length,
                                          size_t page_size,
                                          uintptr_t *page_start,
                                          size_t *page_length) {
  if (page_start == NULL || page_length == NULL ||
      !memory_range_valid(start, length) ||
      page_size == 0 || (page_size & (page_size - 1)) != 0 ||
      (uintmax_t)page_size > (uintmax_t)UINTPTR_MAX)
    return false;

  const uintptr_t page_mask = (uintptr_t)page_size - 1;
  const uintptr_t offset = start & page_mask;
  const uintptr_t aligned_start = start - offset;

  if (length > SIZE_MAX - (size_t)offset)
    return false;

  size_t span = length + (size_t)offset;
  const size_t remainder = span & (page_size - 1);
  if (remainder != 0) {
    const size_t padding = page_size - remainder;
    if (span > SIZE_MAX - padding)
      return false;
    span += padding;
  }

  if ((uintmax_t)span > (uintmax_t)UINTPTR_MAX ||
      aligned_start > UINTPTR_MAX - (uintptr_t)span)
    return false;

  *page_start = aligned_start;
  *page_length = span;
  return true;
}

#endif /* REZYGISK_MEMORY_RANGE_H */
