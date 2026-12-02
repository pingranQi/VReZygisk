#ifndef MOUNT_RESTORE_H
#define MOUNT_RESTORE_H

#include <stdbool.h>
#include <stdint.h>

/* Restore root/module mounts in the app's private mount namespace only. */
bool restore_mounts_only(uint32_t info_flags);

#endif /* MOUNT_RESTORE_H */
