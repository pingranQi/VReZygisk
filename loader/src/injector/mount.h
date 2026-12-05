/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef REZYGISK_MOUNT_H
#define REZYGISK_MOUNT_H

#include <stdbool.h>

/* Revert root/module mounts in a private copy of the current process namespace.
 * On unsafe mounts or any incomplete operation, fallback_required is set and
 * the caller may switch to the daemon's cached clean namespace. */
bool rezygisk_mount_revert_current_process(bool *fallback_required);

#endif /* REZYGISK_MOUNT_H */
