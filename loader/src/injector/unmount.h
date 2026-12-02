#ifndef REZYGISK_UNMOUNT_H
#define REZYGISK_UNMOUNT_H

#include <stdbool.h>
#include <stdint.h>

/* Revert only in a private per-process mount namespace. */
bool revert_mode_enabled(void);
bool revert_root_traces_here(uint32_t info_flags);
bool refresh_mount_line(void);

#endif /* REZYGISK_UNMOUNT_H */
