#pragma once

#include "tailhttp.h"

#include <pthread.h>
#include <stdatomic.h>

typedef struct {
    char ip[64];
    int count;
} tailhttp_ip_conn_t;

struct tailhttp_conn {
    int fd;
    char peer_ip[64];
    uint16_t peer_port;
    char local_ip[64];
    uint16_t local_port;
    int64_t accept_ms;
    int64_t header_deadline_ms;
    uint8_t *rx_buf;
    size_t rx_len;
    size_t rx_pos;
    size_t rx_cap;
    int64_t content_length;
    bool chunked;
    bool response_sent;
    bool keep_alive;
    bool body_complete;
    bool send_failed;
    bool is_head;
    tailhttp_server_t *srv;
};

struct tailhttp_server {
    char bind_addr[64];
    uint16_t port;
    int listen_fd;
    int wake_pipe[2];
    tailhttp_handler_cb on_request;
    tailhttp_is_streaming_cb is_streaming;
    void *userdata;
    int header_timeout_ms;
    int max_conns_per_ip;
    pthread_t accept_thread;
    bool started;
    atomic_bool running;
    atomic_int active_conns;
    pthread_mutex_t conn_mu;
    tailhttp_ip_conn_t ip_conns[64];
};
