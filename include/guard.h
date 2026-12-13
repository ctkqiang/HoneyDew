/* SPDX-License-Identifier: MIT */
#ifndef HONEYDEW_GUARD_H
#define HONEYDEW_GUARD_H

#include "config.h"

int guard_init(const honeydew_config_t *config);
int guard_is_ignored(const char *ip_address);
int guard_acquire(const char *ip_address, int limit);
void guard_release(const char *ip_address);
void guard_shutdown(void);

#endif
