#include "packet_filter.h"

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include "esp_log.h"
#include "esp_timer.h"

#include "t800_policy.h"
#include "t800_mlp_tflite.h"

static const char *TAG = "PACKET_FILTER";

/*
 * 0 = classify and log, but always accept.
 * 1 = really drop packets predicted as attack.
 */
#define T800_ENFORCE_DROP 0

#define T800_LOG_EVERY_N_TCP_PACKETS 10

#define IPV4_PROTO_ICMP 1
#define IPV4_PROTO_TCP  6
#define IPV4_PROTO_UDP  17

#define TCP_FLAG_FIN 0x01
#define TCP_FLAG_SYN 0x02
#define TCP_FLAG_RST 0x04
#define TCP_FLAG_PSH 0x08
#define TCP_FLAG_ACK 0x10
#define TCP_FLAG_URG 0x20
#define TCP_FLAG_ECE 0x40
#define TCP_FLAG_CWR 0x80

#define CIC_MAX_FLOWS 16
#define CIC_FLOW_TIMEOUT_MS 5000U

typedef struct {
    bool used;

    uint32_t src_ip;
    uint32_t dst_ip;
    uint8_t proto;

    uint32_t first_seen_ms;
    uint32_t last_seen_ms;

    uint32_t packet_count;
    uint32_t total_len;

    uint32_t ack_count;
    uint32_t syn_count;
    uint32_t fin_count;
    uint32_t urg_count;
    uint32_t rst_count;
} cic_flow_state_t;

static cic_flow_state_t g_cic_flows[CIC_MAX_FLOWS];

static uint16_t read_be16_ptr(const void *p)
{
    const uint8_t *b = (const uint8_t *)p;
    return ((uint16_t)b[0] << 8) | (uint16_t)b[1];
}

static uint32_t ipv4_addr_to_u32(const uint8_t *addr)
{
    return ((uint32_t)addr[0] << 24) |
           ((uint32_t)addr[1] << 16) |
           ((uint32_t)addr[2] << 8)  |
           ((uint32_t)addr[3]);
}

static void format_ipv4_from_bytes(const uint8_t *addr, char *out, size_t out_size)
{
    snprintf(out,
             out_size,
             "%u.%u.%u.%u",
             addr[0],
             addr[1],
             addr[2],
             addr[3]);
}

static void format_tcp_flags(uint8_t flags, char *out, size_t out_size)
{
    out[0] = '\0';

    if (flags & TCP_FLAG_SYN) {
        strlcat(out, "SYN|", out_size);
    }

    if (flags & TCP_FLAG_ACK) {
        strlcat(out, "ACK|", out_size);
    }

    if (flags & TCP_FLAG_PSH) {
        strlcat(out, "PSH|", out_size);
    }

    if (flags & TCP_FLAG_FIN) {
        strlcat(out, "FIN|", out_size);
    }

    if (flags & TCP_FLAG_RST) {
        strlcat(out, "RST|", out_size);
    }

    if (flags & TCP_FLAG_URG) {
        strlcat(out, "URG|", out_size);
    }

    if (flags & TCP_FLAG_ECE) {
        strlcat(out, "ECE|", out_size);
    }

    if (flags & TCP_FLAG_CWR) {
        strlcat(out, "CWR|", out_size);
    }

    size_t len = strlen(out);

    if (len > 0 && out[len - 1] == '|') {
        out[len - 1] = '\0';
    }

    if (out[0] == '\0') {
        strlcat(out, "NONE", out_size);
    }
}

static uint16_t parse_tcp_mss_option(const uint8_t *tcp_options, uint8_t options_len)
{
    uint8_t i = 0;

    while (i < options_len) {
        uint8_t kind = tcp_options[i];

        if (kind == 0) {
            break;
        }

        if (kind == 1) {
            i++;
            continue;
        }

        if ((uint8_t)(i + 1) >= options_len) {
            break;
        }

        uint8_t opt_len = tcp_options[i + 1];

        if (opt_len < 2) {
            break;
        }

        if ((uint8_t)(i + opt_len) > options_len) {
            break;
        }

        if (kind == 2 && opt_len == 4) {
            return read_be16_ptr(&tcp_options[i + 2]);
        }

        i += opt_len;
    }

    return 0;
}

static cic_flow_state_t *cic_get_or_create_flow(uint32_t src_ip,
                                                uint32_t dst_ip,
                                                uint8_t proto,
                                                uint32_t now_ms)
{
    int free_index = -1;
    int oldest_index = 0;
    uint32_t oldest_time = UINT32_MAX;

    for (int i = 0; i < CIC_MAX_FLOWS; i++) {
        cic_flow_state_t *s = &g_cic_flows[i];

        if (!s->used) {
            if (free_index < 0) {
                free_index = i;
            }
            continue;
        }

        bool expired = (uint32_t)(now_ms - s->last_seen_ms) > CIC_FLOW_TIMEOUT_MS;

        if (expired) {
            memset(s, 0, sizeof(*s));
            free_index = i;
            break;
        }

        if (s->src_ip == src_ip &&
            s->dst_ip == dst_ip &&
            s->proto == proto) {
            return s;
        }

        if (s->last_seen_ms < oldest_time) {
            oldest_time = s->last_seen_ms;
            oldest_index = i;
        }
    }

    int index = (free_index >= 0) ? free_index : oldest_index;
    cic_flow_state_t *s = &g_cic_flows[index];

    memset(s, 0, sizeof(*s));

    s->used = true;
    s->src_ip = src_ip;
    s->dst_ip = dst_ip;
    s->proto = proto;
    s->first_seen_ms = now_ms;
    s->last_seen_ms = now_ms;

    return s;
}

static void cic_update_flow(cic_flow_state_t *s,
                            uint32_t now_ms,
                            uint16_t packet_len,
                            uint8_t tcp_flags)
{
    if (s == NULL) {
        return;
    }

    s->packet_count++;
    s->total_len += packet_len;

    if (tcp_flags & TCP_FLAG_ACK) {
        s->ack_count++;
    }

    if (tcp_flags & TCP_FLAG_SYN) {
        s->syn_count++;
    }

    if (tcp_flags & TCP_FLAG_FIN) {
        s->fin_count++;
    }

    if (tcp_flags & TCP_FLAG_URG) {
        s->urg_count++;
    }

    if (tcp_flags & TCP_FLAG_RST) {
        s->rst_count++;
    }

    s->last_seen_ms = now_ms;
}

bool packet_filter_should_accept(const void *payload,
                                 uint16_t len,
                                 uint16_t tot_len)
{
    if (payload == NULL) {
        return true;
    }

    const uint8_t *packet = (const uint8_t *)payload;

    if (len < 20) {
        ESP_LOGW(TAG,
                 "Packet too short for IPv4 header: len=%u tot_len=%u",
                 len,
                 tot_len);
        return true;
    }

    uint8_t version_ihl = packet[0];
    uint8_t version = (version_ihl >> 4) & 0x0F;
    uint8_t ihl_words = version_ihl & 0x0F;
    uint8_t ip_header_len = (uint8_t)(ihl_words * 4);

    if (version != 4) {
        ESP_LOGW(TAG, "Non-IPv4 packet received: version=%u", version);
        return true;
    }

    if (ip_header_len < 20 || len < ip_header_len) {
        ESP_LOGW(TAG,
                 "Invalid IPv4 header length: ihl=%u len=%u",
                 ip_header_len,
                 len);
        return true;
    }

    uint16_t ip_total_length = read_be16_ptr(&packet[2]);
    uint8_t ip_ttl = packet[8];
    uint8_t ip_protocol = packet[9];

    const uint8_t *src_ip_bytes = &packet[12];
    const uint8_t *dst_ip_bytes = &packet[16];

    char src_ip[16];
    char dst_ip[16];

    format_ipv4_from_bytes(src_ip_bytes, src_ip, sizeof(src_ip));
    format_ipv4_from_bytes(dst_ip_bytes, dst_ip, sizeof(dst_ip));

    if (ip_protocol != IPV4_PROTO_TCP) {
        if (ip_protocol == IPV4_PROTO_UDP) {
            if (len >= ip_header_len + 8) {
                const uint8_t *udp = packet + ip_header_len;
                uint16_t udp_src_port = read_be16_ptr(&udp[0]);
                uint16_t udp_dst_port = read_be16_ptr(&udp[2]);

                ESP_LOGI(TAG,
                         "ACCEPT IPv4 UDP: %s:%u -> %s:%u ip_len=%u pbuf_len=%u",
                         src_ip,
                         udp_src_port,
                         dst_ip,
                         udp_dst_port,
                         ip_total_length,
                         tot_len);
            }

            return true;
        }

        if (ip_protocol == IPV4_PROTO_ICMP) {
            ESP_LOGI(TAG,
                     "ACCEPT IPv4 ICMP: %s -> %s ip_len=%u pbuf_len=%u",
                     src_ip,
                     dst_ip,
                     ip_total_length,
                     tot_len);
            return true;
        }

        ESP_LOGI(TAG,
                 "ACCEPT IPv4 OTHER: %s -> %s proto=%u ip_len=%u pbuf_len=%u",
                 src_ip,
                 dst_ip,
                 ip_protocol,
                 ip_total_length,
                 tot_len);

        return true;
    }

    if (len < ip_header_len + 20) {
        ESP_LOGW(TAG,
                 "TCP packet too short: len=%u ihl=%u",
                 len,
                 ip_header_len);
        return true;
    }

    const uint8_t *tcp = packet + ip_header_len;

    uint16_t tcp_srcport = read_be16_ptr(&tcp[0]);
    uint16_t tcp_dstport = read_be16_ptr(&tcp[2]);

    uint8_t tcp_data_offset_words = (tcp[12] >> 4) & 0x0F;
    uint8_t tcp_hdr_len = (uint8_t)(tcp_data_offset_words * 4);

    if (tcp_hdr_len < 20) {
        ESP_LOGW(TAG,
                 "Invalid TCP header length: tcp_hlen=%u",
                 tcp_hdr_len);
        return true;
    }

    if (len < ip_header_len + tcp_hdr_len) {
        ESP_LOGW(TAG,
                 "TCP packet truncated in first pbuf: len=%u required=%u",
                 len,
                 (uint16_t)(ip_header_len + tcp_hdr_len));
        return true;
    }

    uint8_t tcp_flags = tcp[13];

    uint8_t tcp_flags_fin   = (tcp_flags & TCP_FLAG_FIN) ? 1U : 0U;
    uint8_t tcp_flags_syn   = (tcp_flags & TCP_FLAG_SYN) ? 1U : 0U;
    uint8_t tcp_flags_reset = (tcp_flags & TCP_FLAG_RST) ? 1U : 0U;
    uint8_t tcp_flags_push  = (tcp_flags & TCP_FLAG_PSH) ? 1U : 0U;
    uint8_t tcp_flags_ack   = (tcp_flags & TCP_FLAG_ACK) ? 1U : 0U;
    uint8_t tcp_flags_urg   = (tcp_flags & TCP_FLAG_URG) ? 1U : 0U;

    uint16_t tcp_window_size = read_be16_ptr(&tcp[14]);

    uint16_t tcp_len = 0;

    if (ip_total_length >= (uint16_t)(ip_header_len + tcp_hdr_len)) {
        tcp_len = (uint16_t)(ip_total_length - ip_header_len - tcp_hdr_len);
    }

    uint16_t tcp_options_mss_val = 0;

    if (tcp_hdr_len > 20) {
        const uint8_t *tcp_options = tcp + 20;
        uint8_t tcp_options_len = (uint8_t)(tcp_hdr_len - 20);

        tcp_options_mss_val = parse_tcp_mss_option(tcp_options, tcp_options_len);
    }

    /*
     * ESP32/lwIP packet MLP feature vector.
     *
     * Feature order:
     * 0  ip_len
     * 1  ip_ttl
     * 2  ip_proto
     * 3  tcp_srcport
     * 4  tcp_dstport
     * 5  tcp_flags_syn
     * 6  tcp_flags_ack
     * 7  tcp_flags_fin
     * 8  tcp_flags_rst
     * 9  tcp_flags_psh
     * 10 tcp_flags_urg
     * 11 tcp_window_size
     * 12 tcp_len
     * 13 udp_srcport
     * 14 udp_dstport
     * 15 udp_len
     * 16 icmp_type
     * 17 icmp_code
     * 18 inter_arrival_time
     * 19 pkt_count_1s
     * 20 byte_count_1s
     * 21 tcp_count_1s
     * 22 udp_count_1s
     * 23 icmp_count_1s
     * 24 syn_count_1s
     * 25 rst_count_1s
     * 26 unique_dst_ports_1s
     */
    float features[T800_FEATURE_COUNT] = {0};

    uint32_t now_ms = (uint32_t)(esp_timer_get_time() / 1000ULL);

    uint32_t src_ip_u32 = ipv4_addr_to_u32(src_ip_bytes);
    uint32_t dst_ip_u32 = ipv4_addr_to_u32(dst_ip_bytes);

    cic_flow_state_t *flow = cic_get_or_create_flow(
        src_ip_u32,
        dst_ip_u32,
        ip_protocol,
        now_ms
    );

    uint32_t previous_last_seen_ms = flow ? flow->last_seen_ms : now_ms;

    cic_update_flow(
        flow,
        now_ms,
        ip_total_length,
        tcp_flags
    );

    uint32_t iat_ms = 0;

    if (flow != NULL) {
        iat_ms = (uint32_t)(now_ms - previous_last_seen_ms);
    }

    features[0]  = (float)ip_total_length;
    features[1]  = (float)ip_ttl;
    features[2]  = (float)ip_protocol;

    features[3]  = (float)tcp_srcport;
    features[4]  = (float)tcp_dstport;
    features[5]  = (float)tcp_flags_syn;
    features[6]  = (float)tcp_flags_ack;
    features[7]  = (float)tcp_flags_fin;
    features[8]  = (float)tcp_flags_reset;
    features[9]  = (float)tcp_flags_push;
    features[10] = (float)tcp_flags_urg;
    features[11] = (float)tcp_window_size;
    features[12] = (float)tcp_len;

    features[13] = 0.0f;
    features[14] = 0.0f;
    features[15] = 0.0f;

    features[16] = 0.0f;
    features[17] = 0.0f;

    features[18] = (float)iat_ms;

    /*
     * Temporary approximation:
     * these are cumulative flow counters, not strict rolling 1-second counters.
     */
    features[19] = flow ? (float)flow->packet_count : 1.0f;
    features[20] = flow ? (float)flow->total_len : (float)ip_total_length;
    features[21] = flow ? (float)flow->packet_count : 1.0f;
    features[22] = 0.0f;
    features[23] = 0.0f;
    features[24] = flow ? (float)flow->syn_count : (float)tcp_flags_syn;
    features[25] = flow ? (float)flow->rst_count : (float)tcp_flags_reset;
    features[26] = (tcp_dstport > 0) ? 1.0f : 0.0f;

    bool ml_accept = t800_policy_accept_packet(features);

#if T800_ENFORCE_DROP
    bool final_accept = ml_accept;
#else
    bool final_accept = true;
#endif

    char flags_text[64];
    format_tcp_flags(tcp_flags, flags_text, sizeof(flags_text));

    static uint32_t tcp_counter = 0;
    tcp_counter++;

    if ((tcp_counter % T800_LOG_EVERY_N_TCP_PACKETS) == 0U) {
        ESP_LOGI(TAG,
                 "T800 TCP #%lu model=%s final=%s %s:%u -> %s:%u flags=%s ttl=%u ip_len=%u tcp_len=%u tcp_hlen=%u win=%u mss=%u pkt_count=%.0f syn_count=%.0f byte_count=%.0f iat=%.0f p_attack=%.6f",
                 (unsigned long)tcp_counter,
                 ml_accept ? "ACCEPT" : "DROP",
                 final_accept ? "ACCEPT" : "DROP",
                 src_ip,
                 tcp_srcport,
                 dst_ip,
                 tcp_dstport,
                 flags_text,
                 ip_ttl,
                 ip_total_length,
                 tcp_len,
                 tcp_hdr_len,
                 tcp_window_size,
                 tcp_options_mss_val,
                 features[19],
                 features[24],
                 features[20],
                 features[18],
                 t800_mlp_tflite_get_last_attack_score());
    }

    return final_accept;
}
