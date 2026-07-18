#pragma once

#include <stdbool.h>
#include <stdint.h>

bool packet_filter_should_accept(const void *payload,
                                 uint16_t len,
                                 uint16_t tot_len);
