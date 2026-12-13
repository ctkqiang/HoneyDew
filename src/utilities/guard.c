/* SPDX-License-Identifier: MIT */
#include "../include/guard.h"

#include "../include/logger.h"
#include "../include/platform.h"

#include <stdlib.h>
#include <string.h>

#define GUARD_MAX_NETWORKS 32
#define GUARD_MAX_SOURCES 1024

typedef struct {
  int family;
  unsigned char address[16];
  int prefix;
} guard_network_t;

typedef struct {
  char address[64];
  int count;
} guard_source_t;

static struct {
  guard_network_t networks[GUARD_MAX_NETWORKS];
  int network_count;
  guard_source_t sources[GUARD_MAX_SOURCES];
  int source_count;
  hd_mutex_t mutex;
  int initialized;
} g_guard;

static int parse_cidr(const char *text, guard_network_t *network) {
  char buffer[128];
  snprintf(buffer, sizeof(buffer), "%s", text);

  char *slash = strchr(buffer, '/');
  int prefix = -1;
  if (slash) {
    *slash = '\0';
    prefix = atoi(slash + 1);
  }

  memset(network, 0, sizeof(*network));
  if (inet_pton(AF_INET, buffer, network->address) == 1) {
    network->family = AF_INET;
    if (prefix < 0) {
      prefix = 32;
    }
  } else if (inet_pton(AF_INET6, buffer, network->address) == 1) {
    network->family = AF_INET6;
    if (prefix < 0) {
      prefix = 128;
    }
  } else {
    return -1;
  }

  if (prefix < 0 || prefix > (network->family == AF_INET ? 32 : 128)) {
    return -1;
  }
  network->prefix = prefix;
  return 0;
}

static int network_contains(const guard_network_t *network, const char *ip) {
  unsigned char address[16];
  if (inet_pton(network->family, ip, address) != 1) {
    return 0;
  }
  int bits = network->prefix;
  int full_bytes = bits / 8;
  int remaining = bits % 8;
  if (full_bytes && memcmp(network->address, address, (size_t)full_bytes) != 0) {
    return 0;
  }
  if (remaining) {
    unsigned char mask = (unsigned char)(0xFF << (8 - remaining));
    if ((network->address[full_bytes] & mask) != (address[full_bytes] & mask)) {
      return 0;
    }
  }
  return 1;
}

int guard_init(const honeydew_config_t *config) {
  memset(&g_guard, 0, sizeof(g_guard));
  if (config) {
    for (int i = 0; i < config->allowlist_count && i < GUARD_MAX_NETWORKS; i++) {
      guard_network_t network;
      if (parse_cidr(config->allowlist[i], &network) == 0) {
        g_guard.networks[g_guard.network_count++] = network;
      } else {
        UTILITIES_LOG_WARN("invalid allowlist entry ignored: %s",
                           config->allowlist[i]);
      }
    }
  }
  if (hd_mutex_init(&g_guard.mutex) != 0) {
    return -1;
  }
  g_guard.initialized = 1;
  return 0;
}

int guard_is_ignored(const char *ip_address) {
  if (!g_guard.initialized || !ip_address) {
    return 0;
  }
  for (int i = 0; i < g_guard.network_count; i++) {
    if (network_contains(&g_guard.networks[i], ip_address)) {
      return 1;
    }
  }
  return 0;
}

int guard_acquire(const char *ip_address, int limit) {
  if (!g_guard.initialized || !ip_address || limit <= 0) {
    return 1;
  }

  hd_mutex_lock(&g_guard.mutex);
  for (int i = 0; i < g_guard.source_count; i++) {
    if (strcmp(g_guard.sources[i].address, ip_address) == 0) {
      if (g_guard.sources[i].count >= limit) {
        hd_mutex_unlock(&g_guard.mutex);
        return 0;
      }
      g_guard.sources[i].count++;
      hd_mutex_unlock(&g_guard.mutex);
      return 1;
    }
  }

  int slot = -1;
  if (g_guard.source_count < GUARD_MAX_SOURCES) {
    slot = g_guard.source_count++;
  } else {
    for (int i = 0; i < g_guard.source_count; i++) {
      if (g_guard.sources[i].count == 0) {
        slot = i;
        break;
      }
    }
  }
  if (slot < 0) {
    hd_mutex_unlock(&g_guard.mutex);
    return 0;
  }
  snprintf(g_guard.sources[slot].address,
           sizeof(g_guard.sources[slot].address), "%s", ip_address);
  g_guard.sources[slot].count = 1;
  hd_mutex_unlock(&g_guard.mutex);
  return 1;
}

void guard_release(const char *ip_address) {
  if (!g_guard.initialized || !ip_address) {
    return;
  }
  hd_mutex_lock(&g_guard.mutex);
  for (int i = 0; i < g_guard.source_count; i++) {
    if (strcmp(g_guard.sources[i].address, ip_address) == 0) {
      if (g_guard.sources[i].count > 0) {
        g_guard.sources[i].count--;
      }
      break;
    }
  }
  hd_mutex_unlock(&g_guard.mutex);
}

void guard_shutdown(void) {
  /* Keep the mutex allocated: detached handlers may still release a source
     counter during shutdown. The process is about to exit. */
  g_guard.initialized = 0;
}
