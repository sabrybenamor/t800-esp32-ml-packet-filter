#include "t800_lwip_hooks.h"
#include "packet_filter.h"

#include "lwip/pbuf.h"

int t800_lwip_ip4_input_hook(struct pbuf *p, struct netif *inp)
{
    (void)inp;

    if (!packet_filter_should_accept(p->payload, p->len, p->tot_len)) {
        pbuf_free(p);
        return 1;
    }

    return 0;
}
