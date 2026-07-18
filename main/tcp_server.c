#include "tcp_server.h"

#include <errno.h>
#include <string.h>

#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "lwip/sockets.h"

static const char *TAG = "TCP_SERVER";

static void tcp_server_task(void *arg)
{
    int listen_sock = -1;
    int client_sock = -1;

    struct sockaddr_in server_addr = {
        .sin_family = AF_INET,
        .sin_addr.s_addr = htonl(INADDR_ANY),
        .sin_port = htons(CONFIG_TCP_SERVER_PORT),
    };

    listen_sock = socket(AF_INET, SOCK_STREAM, IPPROTO_IP);
    if (listen_sock < 0) {
        ESP_LOGE(TAG, "Failed to create socket. errno=%d", errno);
        vTaskDelete(NULL);
        return;
    }

    int opt = 1;
    setsockopt(listen_sock, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    if (bind(listen_sock, (struct sockaddr *)&server_addr, sizeof(server_addr)) != 0) {
        ESP_LOGE(TAG, "Socket bind failed. errno=%d", errno);
        close(listen_sock);
        vTaskDelete(NULL);
        return;
    }

    if (listen(listen_sock, 4) != 0) {
        ESP_LOGE(TAG, "Socket listen failed. errno=%d", errno);
        close(listen_sock);
        vTaskDelete(NULL);
        return;
    }

    ESP_LOGI(TAG, "TCP server listening on port %d", CONFIG_TCP_SERVER_PORT);

    while (1) {
        struct sockaddr_in client_addr;
        socklen_t client_addr_len = sizeof(client_addr);

        client_sock = accept(
            listen_sock,
            (struct sockaddr *)&client_addr,
            &client_addr_len);

        if (client_sock < 0) {
            ESP_LOGE(TAG, "Accept failed. errno=%d", errno);
            continue;
        }

        ESP_LOGI(TAG, "Client connected");

        char rx_buffer[256];

        while (1) {
            int len = recv(client_sock, rx_buffer, sizeof(rx_buffer) - 1, 0);

            if (len < 0) {
                ESP_LOGE(TAG, "recv failed. errno=%d", errno);
                break;
            }

            if (len == 0) {
                ESP_LOGI(TAG, "Client disconnected");
                break;
            }

            rx_buffer[len] = '\0';
            ESP_LOGI(TAG, "Received %d bytes: %s", len, rx_buffer);

            const char *reply = "ESP32 TCP server received your message\n";
            send(client_sock, reply, strlen(reply), 0);
        }

        close(client_sock);
        client_sock = -1;
    }
}

void tcp_server_start(void)
{
    xTaskCreate(
        tcp_server_task,
        "tcp_server_task",
        4096,
        NULL,
        5,
        NULL);
}
