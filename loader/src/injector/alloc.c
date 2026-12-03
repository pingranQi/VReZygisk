/*
 * Wipe freed allocations before returning them to Bionic.
 *
 * realloc is deliberately delegated to the platform allocator: without
 * tracking the caller-requested old object size, malloc_usable_size() is not
 * a valid substitute for that size when copying during a moving realloc.
 * Delegation also preserves Bionic's realloc(ptr, 0) and failure semantics.
 */

#include <malloc.h>
#include <stddef.h>
#include <stdlib.h>

void __real_free(void *ptr);
void *__real_realloc(void *ptr, size_t size);

/*
 * Volatile stores make the wipe observable to the compiler. The caller must
 * pass a live allocation and a length no larger than malloc_usable_size().
 */
static void secure_clear(void *ptr, size_t size) {
  volatile unsigned char *cursor = (volatile unsigned char *)ptr;
  while (size != 0) {
    *cursor++ = 0;
    --size;
  }
}

void __wrap_free(void *ptr) {
  if (ptr == NULL) return;

  const size_t usable = malloc_usable_size(ptr);
  if (usable != 0) secure_clear(ptr, usable);

  __real_free(ptr);
}

void *__wrap_realloc(void *ptr, size_t new_size) {
  /*
   * Do not emulate realloc with malloc/memcpy/free. The wrapper does not know
   * the original requested object size, so copying the allocator's usable
   * size can copy padding bytes and violate realloc's object-size contract.
   * Bionic guarantees the required old-allocation preservation on failure.
   */
  return __real_realloc(ptr, new_size);
}
