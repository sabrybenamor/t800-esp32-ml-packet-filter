#ifndef ESP32_FEATURE_NORMALIZATION_H
#define ESP32_FEATURE_NORMALIZATION_H

#define ESP32_FEATURE_COUNT 27

static const char* esp32_feature_names[ESP32_FEATURE_COUNT] = {
    "ip_len",
    "ip_ttl",
    "ip_proto",
    "tcp_srcport",
    "tcp_dstport",
    "tcp_flags_syn",
    "tcp_flags_ack",
    "tcp_flags_fin",
    "tcp_flags_rst",
    "tcp_flags_psh",
    "tcp_flags_urg",
    "tcp_window_size",
    "tcp_len",
    "udp_srcport",
    "udp_dstport",
    "udp_len",
    "icmp_type",
    "icmp_code",
    "inter_arrival_time",
    "pkt_count_1s",
    "byte_count_1s",
    "tcp_count_1s",
    "udp_count_1s",
    "icmp_count_1s",
    "syn_count_1s",
    "rst_count_1s",
    "unique_dst_ports_1s"
};

static const float esp32_feature_min[ESP32_FEATURE_COUNT] = {
    0.0f,      /* ip_len */
    0.0f,      /* ip_ttl */
    0.0f,      /* ip_proto */
    0.0f,      /* tcp_srcport */
    0.0f,      /* tcp_dstport */
    0.0f,      /* tcp_flags_syn */
    0.0f,      /* tcp_flags_ack */
    0.0f,      /* tcp_flags_fin */
    0.0f,      /* tcp_flags_rst */
    0.0f,      /* tcp_flags_psh */
    0.0f,      /* tcp_flags_urg */
    0.0f,      /* tcp_window_size */
    0.0f,      /* tcp_len */
    0.0f,      /* udp_srcport */
    0.0f,      /* udp_dstport */
    0.0f,      /* udp_len */
    0.0f,      /* icmp_type */
    0.0f,      /* icmp_code */
    0.0f,      /* inter_arrival_time */
    0.0f,      /* pkt_count_1s */
    0.0f,      /* byte_count_1s */
    0.0f,      /* tcp_count_1s */
    0.0f,      /* udp_count_1s */
    0.0f,      /* icmp_count_1s */
    0.0f,      /* syn_count_1s */
    0.0f,      /* rst_count_1s */
    0.0f       /* unique_dst_ports_1s */
};

static const float esp32_feature_max[ESP32_FEATURE_COUNT] = {
    65535.0f,       /* ip_len */
    255.0f,         /* ip_ttl */
    255.0f,         /* ip_proto */
    65535.0f,       /* tcp_srcport */
    65535.0f,       /* tcp_dstport */
    1.0f,           /* tcp_flags_syn */
    1.0f,           /* tcp_flags_ack */
    1.0f,           /* tcp_flags_fin */
    1.0f,           /* tcp_flags_rst */
    1.0f,           /* tcp_flags_psh */
    1.0f,           /* tcp_flags_urg */
    65535.0f,       /* tcp_window_size */
    65535.0f,       /* tcp_len */
    65535.0f,       /* udp_srcport */
    65535.0f,       /* udp_dstport */
    65535.0f,       /* udp_len */
    255.0f,         /* icmp_type */
    255.0f,         /* icmp_code */
    10000.0f,       /* inter_arrival_time ms */
    1000.0f,        /* pkt_count_1s */
    1000000.0f,     /* byte_count_1s */
    1000.0f,        /* tcp_count_1s */
    1000.0f,        /* udp_count_1s */
    1000.0f,        /* icmp_count_1s */
    1000.0f,        /* syn_count_1s */
    1000.0f,        /* rst_count_1s */
    1000.0f         /* unique_dst_ports_1s */
};

#endif
