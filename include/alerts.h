/* SPDX-License-Identifier: MIT */
#ifndef HONEYDEW_ALERTS_H
#define HONEYDEW_ALERTS_H

#include "audit.h"
#include "config.h"

int alerts_init(const honeydew_config_t *config);
void alerts_publish(const audit_record_t *record);
void alerts_shutdown(void);

#endif
