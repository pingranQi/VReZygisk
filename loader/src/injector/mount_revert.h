#ifndef MOUNT_REVERT_H
#define MOUNT_REVERT_H

#include <stdbool.h>
#include <stdint.h>

/* Detach selected root/module mounts from the caller's already-private mount ns. */
bool revert_root_mounts(uint32_t process_flags);

#endif /* MOUNT_REVERT_H */
