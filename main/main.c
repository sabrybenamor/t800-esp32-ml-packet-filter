#include "esp_log.h"

#include "wifi_app.h"
#include "tcp_server.h"
#include "t800_policy.h"

static const char *TAG = "MAIN";

void app_main(void)
{
    ESP_LOGI(TAG, "Starting ESP32 Packet Filter with T800 DT-12 policy");

    /*
     * Initialize the T800 packet-filter policy.
     *
     * Current phase:
     *   DT-12 = C if/else decision tree exported from notebook.
     *
     * This must be initialized before Wi-Fi traffic starts reaching lwIP.
     */
    t800_policy_init(T800_POLICY_MLP_TFLITE);

    ESP_LOGI(TAG, "T800 policy initialized: DT-12");

    if (wifi_app_start() != ESP_OK) {
        ESP_LOGE(TAG, "Wi-Fi startup failed. TCP server will not start.");
        return;
    }

    tcp_server_start();

    ESP_LOGI(TAG, "ESP32 Packet Filter with T800 DT-12 is running");
}
