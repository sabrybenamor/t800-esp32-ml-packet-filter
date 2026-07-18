#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "esp32_feature_normalization.h"

#ifdef __cplusplus
extern "C" {
#endif

#define T800_FEATURE_COUNT ESP32_FEATURE_COUNT

typedef enum {
    T800_POLICY_DT12 = 0,
    T800_POLICY_LR_TFLITE = 1,
    T800_POLICY_SVM_TFLITE = 2,
    T800_POLICY_MLP_TFLITE = 3
} t800_policy_type_t;

void t800_policy_init(t800_policy_type_t policy);
bool t800_policy_accept_packet(const float raw_features[T800_FEATURE_COUNT]);

#ifdef __cplusplus
}
#endif
