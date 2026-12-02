#ifndef REZYGISK_MOUNT_REVERT_H
#define REZYGISK_MOUNT_REVERT_H

#include <stdbool.h>

/* Create a private mount namespace and lazily detach only recognized root mounts. */
bool revert_root_mounts_here(void);

#endif
