/*
 * T800 custom lwIP hooks.
 *
 * Injected into the stock lwIP component via ESP_IDF_LWIP_HOOK_FILENAME
 * (see "Customized lwIP hooks" in the ESP-IDF programming guide), so the
 * packet filter no longer needs a forked copy of lwIP.
 *
 * This header is included from inside lwIP compilation units: keep it
 * minimal and free of application includes.
 */
#pragma once

#include "lwip/pbuf.h"

#ifdef __cplusplus
extern "C" {
#endif

struct netif;

/* Return non-zero if the packet was consumed (filter dropped and freed it). */
int t800_lwip_ip4_input_hook(struct pbuf *p, struct netif *inp);

#define LWIP_HOOK_IP4_INPUT(pbuf, input_netif) \
    t800_lwip_ip4_input_hook((pbuf), (input_netif))

#ifdef __cplusplus
}
#endif
