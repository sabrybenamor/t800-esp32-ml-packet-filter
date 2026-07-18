#include "t800_mlp_tflite.h"

#include <cmath>
#include <cstdio>
#include <cstring>
#include <cstdint>

#include "esp_log.h"

#include "packet_mlp_esp32_lwip_int8_model.h"
#include "esp32_feature_normalization.h"

#include "tensorflow/lite/micro/micro_interpreter.h"
#include "tensorflow/lite/micro/micro_mutable_op_resolver.h"
#include "tensorflow/lite/schema/schema_generated.h"

static const char *TAG = "T800_MLP_TFLM";

namespace {

constexpr int kTensorArenaSize = 32 * 1024;
alignas(16) static uint8_t tensor_arena[kTensorArenaSize];

static const tflite::Model *model = nullptr;
static tflite::MicroInterpreter *interpreter = nullptr;
static TfLiteTensor *input = nullptr;
static TfLiteTensor *output = nullptr;

static bool initialized = false;
static uint32_t inference_count = 0;
static float last_p_bonafide = 0.0f;
static float last_p_attack = 0.0f;

}  // namespace

extern "C" void t800_apply_standard_scaler(
    const float raw[T800_FEATURE_COUNT],
    float scaled[T800_FEATURE_COUNT]
);

bool t800_mlp_tflite_init(void)
{
    if (initialized) {
        return true;
    }

    model = tflite::GetModel(packet_mlp_esp32_lwip_int8_model);

    if (model->version() != TFLITE_SCHEMA_VERSION) {
        ESP_LOGE(TAG,
                 "Model schema version %d != supported %d",
                 model->version(),
                 TFLITE_SCHEMA_VERSION);
        return false;
    }

    static tflite::MicroMutableOpResolver<8> resolver;

    resolver.AddFullyConnected();
    resolver.AddRelu();
    resolver.AddLogistic();
    resolver.AddReshape();

    resolver.AddAdd();
    resolver.AddMul();
    resolver.AddSub();
    resolver.AddDiv();

    static tflite::MicroInterpreter static_interpreter(
        model,
        resolver,
        tensor_arena,
        kTensorArenaSize
    );

    interpreter = &static_interpreter;

    TfLiteStatus allocate_status = interpreter->AllocateTensors();

    if (allocate_status != kTfLiteOk) {
        ESP_LOGE(TAG, "AllocateTensors() failed. Increase tensor arena.");
        return false;
    }

    input = interpreter->input(0);
    output = interpreter->output(0);

    if (input == nullptr || output == nullptr) {
        ESP_LOGE(TAG, "Input or output tensor is null");
        return false;
    }

    ESP_LOGI(TAG, "Input type=%d dims=%d", input->type, input->dims->size);

    for (int i = 0; i < input->dims->size; i++) {
        ESP_LOGI(TAG, "input dim[%d]=%d", i, input->dims->data[i]);
    }

    ESP_LOGI(TAG, "Output type=%d dims=%d", output->type, output->dims->size);

    for (int i = 0; i < output->dims->size; i++) {
        ESP_LOGI(TAG, "output dim[%d]=%d", i, output->dims->data[i]);
    }

    if (input->type != kTfLiteInt8) {
        ESP_LOGE(TAG, "Expected int8 input tensor, got type=%d", input->type);
        return false;
    }

    if (output->type != kTfLiteInt8) {
        ESP_LOGE(TAG, "Expected int8 output tensor, got type=%d", output->type);
        return false;
    }

    if (input->dims->size < 2 || input->dims->data[1] != T800_FEATURE_COUNT) {
        ESP_LOGE(TAG,
                 "Unexpected input feature count. Model expects dim[1]=%d, firmware has %d",
                 input->dims->data[1],
                 T800_FEATURE_COUNT);
        return false;
    }

    if (output->dims->size < 2 || output->dims->data[1] != 1) {
        ESP_LOGE(TAG,
                 "Unexpected output shape. Expected output dim[1]=1, got %d",
                 output->dims->data[1]);
        return false;
    }

    if (input->params.scale <= 0.0f) {
        ESP_LOGE(TAG, "Invalid input quantization scale: %f", input->params.scale);
        return false;
    }

    if (output->params.scale <= 0.0f) {
        ESP_LOGE(TAG, "Invalid output quantization scale: %f", output->params.scale);
        return false;
    }

    initialized = true;

    ESP_LOGI(TAG,
             "Packet MLP int8 initialized. Tensor arena=%d bytes, input_scale=%f input_zp=%d output_scale=%f output_zp=%d",
             kTensorArenaSize,
             input->params.scale,
             input->params.zero_point,
             output->params.scale,
             output->params.zero_point);

    return true;
}

bool t800_mlp_tflite_predict(const float raw_features[T800_FEATURE_COUNT],
                             int *predicted_class,
                             float *attack_score)
{
    if (!initialized) {
        if (!t800_mlp_tflite_init()) {
            return false;
        }
    }

    if (input == nullptr || output == nullptr) {
        return false;
    }

    if (input->type != kTfLiteInt8) {
        ESP_LOGE(TAG, "Expected int8 input tensor, got type=%d", input->type);
        return false;
    }

    if (output->type != kTfLiteInt8) {
        ESP_LOGE(TAG, "Expected int8 output tensor, got type=%d", output->type);
        return false;
    }

    float scaled[T800_FEATURE_COUNT];

    t800_apply_standard_scaler(raw_features, scaled);

    if (inference_count < 5U) {
        ESP_LOGI(TAG,
                 "DBG raw[0..6]=%.3f %.3f %.3f %.3f %.3f %.3f %.3f",
                 raw_features[0],
                 raw_features[1],
                 raw_features[2],
                 raw_features[3],
                 raw_features[4],
                 raw_features[5],
                 raw_features[6]);

        ESP_LOGI(TAG,
                 "DBG scaled[0..6]=%.6f %.6f %.6f %.6f %.6f %.6f %.6f",
                 scaled[0],
                 scaled[1],
                 scaled[2],
                 scaled[3],
                 scaled[4],
                 scaled[5],
                 scaled[6]);
    }

    const float input_scale = input->params.scale;
    const int input_zero_point = input->params.zero_point;

    for (int i = 0; i < T800_FEATURE_COUNT; i++) {
        int q = (int)roundf((scaled[i] / input_scale) + input_zero_point);

        if (q < -128) {
            q = -128;
        }

        if (q > 127) {
            q = 127;
        }

        input->data.int8[i] = (int8_t)q;
    }

    if (inference_count < 5U) {
        ESP_LOGI(TAG,
                 "DBG q[0..6]=%d %d %d %d %d %d %d",
                 input->data.int8[0],
                 input->data.int8[1],
                 input->data.int8[2],
                 input->data.int8[3],
                 input->data.int8[4],
                 input->data.int8[5],
                 input->data.int8[6]);
    }

    TfLiteStatus invoke_status = interpreter->Invoke();

    if (invoke_status != kTfLiteOk) {
        ESP_LOGE(TAG, "Interpreter Invoke() failed");
        return false;
    }

    const float output_scale = output->params.scale;
    const int output_zero_point = output->params.zero_point;

    int8_t y_q = output->data.int8[0];

    float p_attack =
        output_scale *
        ((float)y_q - (float)output_zero_point);

    if (inference_count < 5U) {
        ESP_LOGI(TAG,
                 "DBG y_q=%d p_attack_raw=%.6f",
                 y_q,
                 p_attack);
    }

    inference_count++;

    if (p_attack < 0.0f) {
        p_attack = 0.0f;
    }

    if (p_attack > 1.0f) {
        p_attack = 1.0f;
    }

    float p_bonafide = 1.0f - p_attack;

    last_p_bonafide = p_bonafide;
    last_p_attack = p_attack;

    if ((inference_count % 50U) == 0U) {
        ESP_LOGI(TAG,
                 "INFERENCE #%lu p_bonafide=%.6f p_attack=%.6f",
                 (unsigned long)inference_count,
                 p_bonafide,
                 p_attack);
    }

    int cls = (p_attack > 0.5f) ? 1 : 0;

    if (predicted_class != nullptr) {
        *predicted_class = cls;
    }

    if (attack_score != nullptr) {
        *attack_score = p_attack;
    }

    return true;
}

uint32_t t800_mlp_tflite_get_inference_count(void)
{
    return inference_count;
}

float t800_mlp_tflite_get_last_attack_score(void)
{
    return last_p_attack;
}

float t800_mlp_tflite_get_last_bonafide_score(void)
{
    return last_p_bonafide;
}
