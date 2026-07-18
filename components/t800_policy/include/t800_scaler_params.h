#pragma once

#include "t800_policy.h"

#ifdef __cplusplus
extern "C" {
#endif

void t800_apply_standard_scaler(const float raw[T800_FEATURE_COUNT],
                                float scaled[T800_FEATURE_COUNT]);

#ifdef __cplusplus
}
#endif
