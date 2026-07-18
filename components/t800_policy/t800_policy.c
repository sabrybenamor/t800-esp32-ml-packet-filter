#include "t800_policy.h"
#include "t800_dt12_policy.h"
#include "t800_mlp_tflite.h"

#include "esp_log.h"

static const char *TAG = "T800_POLICY";

static t800_policy_type_t g_policy = T800_POLICY_DT12;

void t800_policy_init(t800_policy_type_t policy)
{
    g_policy = policy;

    if (g_policy == T800_POLICY_MLP_TFLITE) {
        if (!t800_mlp_tflite_init()) {
            ESP_LOGE(TAG, "Failed to initialize MLP TFLite. Falling back to DT-12.");
            g_policy = T800_POLICY_DT12;
        } else {
            ESP_LOGI(TAG, "T800 policy initialized: Packet MLP int8 TFLite");
        }
    } else if (g_policy == T800_POLICY_DT12) {
        ESP_LOGI(TAG, "T800 policy initialized: DT-12");
    } else {
        ESP_LOGW(TAG, "Unsupported policy selected. Falling back to DT-12.");
        g_policy = T800_POLICY_DT12;
    }
}

bool t800_policy_accept_packet(const float raw_features[T800_FEATURE_COUNT])
{
    int predicted_class = 0;
    float attack_score = 0.0f;

    if (g_policy == T800_POLICY_DT12) {
        predicted_class = t800_dt12_predict(raw_features);
    } else if (g_policy == T800_POLICY_MLP_TFLITE) {
        bool ok = t800_mlp_tflite_predict(
            raw_features,
            &predicted_class,
            &attack_score
        );

        if (!ok) {
            ESP_LOGE(TAG, "Packet MLP inference failed. Accepting packet.");
            predicted_class = 0;
        }
    } else {
        predicted_class = 0;
    }

    return predicted_class == 0;
}
