#ifndef MOUNT_RESTORE_H
#define MOUNT_RESTORE_H

#include <stdbool.h>

/* Call only in the forked app process, before dropping mount capabilities. */
bool restore_mounts_here(void);

/* Refresh bionic's cached mount-table line after a successful restore. */
bool refresh_mount_line(void);

#endif /* MOUNT_RESTORE_H */
