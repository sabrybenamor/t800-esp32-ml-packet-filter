#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "t800_policy.h"

#ifdef __cplusplus
extern "C" {
#endif

bool t800_mlp_tflite_init(void);

bool t800_mlp_tflite_predict(const float raw_features[T800_FEATURE_COUNT],
                             int *predicted_class,
                             float *attack_score);

uint32_t t800_mlp_tflite_get_inference_count(void);
float t800_mlp_tflite_get_last_attack_score(void);
float t800_mlp_tflite_get_last_bonafide_score(void);

#ifdef __cplusplus
}
#endif
