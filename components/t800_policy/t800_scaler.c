#include "t800_policy.h"
#include "esp32_feature_normalization.h"

void t800_apply_standard_scaler(const float raw[T800_FEATURE_COUNT],
                                float scaled[T800_FEATURE_COUNT])
{
    for (int i = 0; i < T800_FEATURE_COUNT; i++) {

        float min_v = esp32_feature_min[i];
        float max_v = esp32_feature_max[i];

        float range = max_v - min_v;

        if (range <= 0.0f) {
            scaled[i] = 0.0f;
        } else {
            scaled[i] = (raw[i] - min_v) / range;
        }

        if (scaled[i] < 0.0f) {
            scaled[i] = 0.0f;
        }

        if (scaled[i] > 1.0f) {
            scaled[i] = 1.0f;
        }
    }
}
