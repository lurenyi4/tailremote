#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "tailhttp/tailhttp.h"
#include "tailhttp/tailhttp_internal.h"
#include "transfer_pacer.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
            exit(1);                                                             \
        }                                                                        \
    } while (0)

static uint64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000ULL);
}

static size_t drain_fd(int fd, char *buf, size_t cap) {
    size_t total = 0;
    while (total < cap) {
        ssize_t n = recv(fd, buf + total, cap - total, MSG_DONTWAIT);
        if (n <= 0) break;
        total += (size_t)n;
    }
    return total;
}

static void test_suppressed_second_response_after_bytes(void) {
    int sv[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

    tailhttp_conn_t conn;
    memset(&conn, 0, sizeof(conn));
    conn.fd = sv[0];
    conn.keep_alive = true;
    conn.body_complete = true;

    CHECK(tailhttp_send_bytes(&conn, 200, "text/plain", "hello", 5, NULL) == 0);
    CHECK(conn.response_sent == true);

    /* Any subsequent response attempt must be suppressed without writing bytes. */
    CHECK(tailhttp_send_error(&conn, 404, "Not found", NULL, false) == -1);
    CHECK(tailhttp_send_bytes(&conn, 500, "text/plain", "boom", 4, NULL) == -1);
    CHECK(tailhttp_send_json(&conn, 200, "{}", 2, NULL) == -1);

    char wire[4096];
    size_t got = drain_fd(sv[1], wire, sizeof(wire) - 1);
    wire[got] = '\0';
    CHECK(strstr(wire, "HTTP/1.1 200 OK\r\n") == wire);
    CHECK(strstr(wire, "hello") != NULL);
    CHECK(strstr(wire, "404") == NULL);
    CHECK(strstr(wire, "500") == NULL);
    CHECK(strstr(wire, "boom") == NULL);

    close(sv[0]);
    close(sv[1]);
}

static void test_suppressed_second_response_after_send_failed(void) {
    int sv[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

    tailhttp_conn_t conn;
    memset(&conn, 0, sizeof(conn));
    conn.fd = sv[0];
    conn.keep_alive = true;
    conn.body_complete = true;
    conn.response_sent = true;
    conn.send_failed = true;

    CHECK(tailhttp_send_error(&conn, 404, "Not found", NULL, false) == -1);
    CHECK(tailhttp_send_bytes(&conn, 200, "text/plain", "ok", 2, NULL) == -1);

    char wire[256];
    CHECK(drain_fd(sv[1], wire, sizeof(wire)) == 0);

    close(sv[0]);
    close(sv[1]);
}

static void test_final_slice_pacing_accounting(void) {
    char tmpl[] = "/tmp/tailhttp-pace-test-XXXXXX";
    int ffd = mkstemp(tmpl);
    CHECK(ffd >= 0);

    const size_t file_sz = 256u * 1024u;
    uint8_t *zeros = (uint8_t *)calloc(1, file_sz);
    CHECK(zeros != NULL);
    size_t off = 0;
    while (off < file_sz) {
        ssize_t w = write(ffd, zeros + off, file_sz - off);
        CHECK(w > 0);
        off += (size_t)w;
    }
    free(zeros);
    close(ffd);

    int sv[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    int rcvbuf = 2 * 1024 * 1024;
    setsockopt(sv[0], SOL_SOCKET, SO_SNDBUF, &rcvbuf, sizeof(rcvbuf));
    setsockopt(sv[1], SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));

    tailhttp_pacer_session_started();
    tailhttp_pacer_note_congestion();
    CHECK(tailhttp_pacer_current_cap_bps() == TR_PACER_INITIAL_BYTES_PER_SEC);

    /* Two back-to-back 256 KiB files (512 KiB total) at 2 MiB/s => ~250ms nominal,
       minus up to 20ms initial burst => >= 200ms when final slices are paced. */
    uint64_t t0 = now_ms();
    for (int i = 0; i < 2; ++i) {
        tailhttp_conn_t conn;
        memset(&conn, 0, sizeof(conn));
        conn.fd = sv[0];
        conn.keep_alive = true;
        conn.body_complete = true;
        CHECK(tailhttp_send_file(&conn, tmpl, "application/octet-stream", NULL) == 0);
        char discard[65536];
        while (drain_fd(sv[1], discard, sizeof(discard)) > 0) {}
    }
    uint64_t elapsed_ms = now_ms() - t0;

    tailhttp_pacer_session_ended();
    unlink(tmpl);
    close(sv[0]);
    close(sv[1]);

    CHECK(elapsed_ms >= 200);
    printf("test_tailhttp_guards: OK (paced 512 KiB elapsed=%llums)\n",
           (unsigned long long)elapsed_ms);
}

typedef struct {
    const char *file_path;
} head_test_ctx_t;

static void head_test_handler(tailhttp_conn_t *conn, const tailhttp_req_t *req, void *userdata) {
    head_test_ctx_t *ctx = (head_test_ctx_t *)userdata;
    if (strcmp(req->path, "/bytes") == 0) {
        tailhttp_send_bytes(conn, 200, "text/plain", "PAYLOAD_BYTES_12345", 19, NULL);
        return;
    }
    if (strcmp(req->path, "/file") == 0) {
        tailhttp_send_file(conn, ctx->file_path, "application/octet-stream", NULL);
        return;
    }
    if (strcmp(req->path, "/no-content") == 0) {
        tailhttp_send_json(conn, 204, "{}", 2, NULL);
        return;
    }
    if (strcmp(req->path, "/early-hints") == 0) {
        CHECK(tailhttp_send_bytes(conn, 103, NULL, NULL, 0,
                                  "Link: </app.js>; rel=preload\r\n") == 0);
        CHECK(tailhttp_send_bytes(conn, 200, "text/plain", "FINAL_BODY", 10, NULL) == 0);
        return;
    }
    tailhttp_send_error(conn, 404, "Not found", NULL, false);
}

static size_t read_until_eof(int fd, char *buf, size_t cap) {
    size_t total = 0;
    while (total < cap) {
        ssize_t n = recv(fd, buf + total, cap - total, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        total += (size_t)n;
    }
    return total;
}

static void assert_pipelined_head_get(uint16_t port, const char *path,
                                      const char *expected_cl, const char *expected_body) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(fd >= 0);
    struct timeval tv = { .tv_sec = 5, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);

    char req[512];
    int rlen = snprintf(req, sizeof(req),
                        "HEAD %s HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n\r\n"
                        "GET %s HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nConnection: close\r\n\r\n",
                        path, (unsigned)port, path, (unsigned)port);
    CHECK(rlen > 0 && (size_t)rlen < sizeof(req));
    CHECK(send(fd, req, (size_t)rlen, 0) == rlen);

    char wire[8192];
    size_t got = read_until_eof(fd, wire, sizeof(wire) - 1);
    wire[got] = '\0';
    close(fd);

    /* First response must be 200 OK with exact Content-Length and Connection: keep-alive. */
    CHECK(strncmp(wire, "HTTP/1.1 200 OK\r\n", 17) == 0);
    char *sep1 = strstr(wire, "\r\n\r\n");
    CHECK(sep1 != NULL);
    *sep1 = '\0';
    CHECK(strstr(wire, expected_cl) != NULL);
    CHECK(strstr(wire, "Connection: keep-alive") != NULL);

    /* Immediately after HEAD \r\n\r\n must be the second response status line (no HEAD body). */
    char *resp2 = sep1 + 4;
    CHECK(strncmp(resp2, "HTTP/1.1 200 OK\r\n", 17) == 0);
    char *sep2 = strstr(resp2, "\r\n\r\n");
    CHECK(sep2 != NULL);
    char *body2 = sep2 + 4;
    CHECK(strcmp(body2, expected_body) == 0);
}

static void assert_pipelined_204_get(uint16_t port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(fd >= 0);
    struct timeval tv = { .tv_sec = 5, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);

    char req[512];
    int rlen = snprintf(req, sizeof(req),
                        "GET /no-content HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n\r\n"
                        "GET /bytes HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nConnection: close\r\n\r\n",
                        (unsigned)port, (unsigned)port);
    CHECK(rlen > 0 && (size_t)rlen < sizeof(req));
    CHECK(send(fd, req, (size_t)rlen, 0) == rlen);

    char wire[8192];
    size_t got = read_until_eof(fd, wire, sizeof(wire) - 1);
    wire[got] = '\0';
    close(fd);

    CHECK(strncmp(wire, "HTTP/1.1 204 No Content\r\n", 25) == 0);
    char *sep1 = strstr(wire, "\r\n\r\n");
    CHECK(sep1 != NULL);
    *sep1 = '\0';
    CHECK(strstr(wire, "Content-Length:") == NULL);
    CHECK(strstr(wire, "Connection: keep-alive") != NULL);

    /* Immediately after 204 \r\n\r\n must be the second response status line (no "{}" body). */
    char *resp2 = sep1 + 4;
    CHECK(strncmp(resp2, "HTTP/1.1 200 OK\r\n", 17) == 0);
    char *sep2 = strstr(resp2, "\r\n\r\n");
    CHECK(sep2 != NULL);
    CHECK(strcmp(sep2 + 4, "PAYLOAD_BYTES_12345") == 0);
}

static void assert_pipelined_103_200_get(uint16_t port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(fd >= 0);
    struct timeval tv = { .tv_sec = 5, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);

    char req[512];
    int rlen = snprintf(req, sizeof(req),
                        "GET /early-hints HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n\r\n"
                        "GET /bytes HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nConnection: close\r\n\r\n",
                        (unsigned)port, (unsigned)port);
    CHECK(rlen > 0 && (size_t)rlen < sizeof(req));
    CHECK(send(fd, req, (size_t)rlen, 0) == rlen);

    char wire[8192];
    size_t got = read_until_eof(fd, wire, sizeof(wire) - 1);
    wire[got] = '\0';
    close(fd);

    CHECK(strncmp(wire, "HTTP/1.1 103 Early Hints\r\n", 26) == 0);
    char *sep1 = strstr(wire, "\r\n\r\n");
    CHECK(sep1 != NULL);
    *sep1 = '\0';
    CHECK(strstr(wire, "Link: </app.js>; rel=preload") != NULL);
    CHECK(strstr(wire, "Content-Length:") == NULL);
    CHECK(strstr(wire, "Connection:") == NULL);

    char *resp2 = sep1 + 4;
    CHECK(strncmp(resp2, "HTTP/1.1 200 OK\r\n", 17) == 0);
    char *sep2 = strstr(resp2, "\r\n\r\n");
    CHECK(sep2 != NULL);
    *sep2 = '\0';
    CHECK(strstr(resp2, "Content-Length: 10\r\n") != NULL);
    CHECK(strstr(resp2, "Connection: keep-alive") != NULL);

    char *body2 = sep2 + 4;
    CHECK(strncmp(body2, "FINAL_BODY", 10) == 0);

    char *resp3 = body2 + 10;
    CHECK(strncmp(resp3, "HTTP/1.1 200 OK\r\n", 17) == 0);
    char *sep3 = strstr(resp3, "\r\n\r\n");
    CHECK(sep3 != NULL);
    CHECK(strcmp(sep3 + 4, "PAYLOAD_BYTES_12345") == 0);
}

static void assert_stop_during_partial_pipelined_request(tailhttp_server_t *srv, uint16_t port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(fd >= 0);
    struct timeval tv = { .tv_sec = 5, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);

    char req[256];
    int rlen = snprintf(req, sizeof(req),
                        "GET /bytes HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n\r\nG",
                        (unsigned)port);
    CHECK(rlen > 0 && (size_t)rlen < sizeof(req));
    CHECK(send(fd, req, (size_t)rlen, 0) == rlen);

    /* Wait until the first response arrives so the worker is blocked reading the partial "G". */
    char resp[1024];
    size_t got = 0;
    while (got < sizeof(resp) - 1) {
        ssize_t n = recv(fd, resp + got, sizeof(resp) - 1 - got, 0);
        CHECK(n > 0);
        got += (size_t)n;
        resp[got] = '\0';
        if (strstr(resp, "PAYLOAD_BYTES_12345") != NULL) break;
    }

    uint64_t t0 = now_ms();
    tailhttp_stop(srv);
    uint64_t elapsed_ms = now_ms() - t0;
    close(fd);

    CHECK(elapsed_ms < 500);
}

static void test_pipelined_head_and_get(void) {
    char tmpl[] = "/tmp/tailhttp-head-test-XXXXXX";
    int ffd = mkstemp(tmpl);
    CHECK(ffd >= 0);
    const char *file_body = "SENDFILE_BODY_0123456789_ABCDEF";
    size_t flen = strlen(file_body);
    CHECK(write(ffd, file_body, flen) == (ssize_t)flen);
    close(ffd);

    head_test_ctx_t ctx = { .file_path = tmpl };
    tailhttp_config_t cfg = {
        .bind_addr = "127.0.0.1",
        .port = 0,
        .on_request = head_test_handler,
        .is_streaming = NULL,
        .userdata = &ctx,
    };
    tailhttp_server_t *srv = tailhttp_create(&cfg);
    CHECK(srv != NULL);
    CHECK(tailhttp_start(srv) == 0);
    uint16_t port = tailhttp_port(srv);
    CHECK(port > 0);

    assert_pipelined_head_get(port, "/bytes", "Content-Length: 19\r\n", "PAYLOAD_BYTES_12345");
    assert_pipelined_head_get(port, "/file", "Content-Length: 31\r\n", file_body);
    assert_pipelined_204_get(port);
    assert_pipelined_103_200_get(port);
    assert_stop_during_partial_pipelined_request(srv, port);

    tailhttp_destroy(srv);
    unlink(tmpl);
}

static void test_security_framing_and_limits(void) {
    /* 1. tailhttp_origin_matches fails CLOSED on missing/empty Origin */
    CHECK(!tailhttp_origin_matches(NULL, "http://127.0.0.1:7442"));
    CHECK(!tailhttp_origin_matches("", "http://127.0.0.1:7442"));
    CHECK(!tailhttp_origin_matches("http://evil.example", "http://127.0.0.1:7442"));
    CHECK(tailhttp_origin_matches("http://127.0.0.1:7442", "http://127.0.0.1:7442"));
    CHECK(tailhttp_origin_matches("HTTP://127.0.0.1:7442", "http://127.0.0.1:7442"));

    /* 2. Strict CRLF, duplicate Host/Origin, excessive chunked trailers, Slowloris, per-IP cap */
    char tmpl[] = "/tmp/tailhttp-sec-XXXXXX";
    int ffd = mkstemp(tmpl);
    CHECK(ffd >= 0);
    close(ffd);
    head_test_ctx_t ctx = { .file_path = tmpl };
    tailhttp_config_t cfg = {
        .bind_addr = "127.0.0.1",
        .port = 0,
        .on_request = head_test_handler,
        .is_streaming = NULL,
        .userdata = &ctx,
        .header_timeout_ms = 250,
    };
    tailhttp_server_t *srv = tailhttp_create(&cfg);
    CHECK(srv != NULL && tailhttp_start(srv) == 0);
    uint16_t port = tailhttp_port(srv);
    CHECK(port > 0);

    /* Bare LF rejected with 400 */
    {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        CHECK(fd >= 0);
        struct sockaddr_in addr = { .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
        CHECK(connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
        const char *bad = "GET /bytes HTTP/1.1\nHost: 127.0.0.1\r\n\r\n";
        CHECK(send(fd, bad, strlen(bad), 0) == (ssize_t)strlen(bad));
        char wire[1024];
        size_t got = read_until_eof(fd, wire, sizeof(wire) - 1);
        wire[got] = '\0';
        close(fd);
        CHECK(strncmp(wire, "HTTP/1.1 400 ", 13) == 0);
    }

    /* Duplicate Host and duplicate Origin rejected with 400 */
    const char *dup_reqs[2] = {
        "GET /bytes HTTP/1.1\r\nHost: 127.0.0.1\r\nHost: evil.example\r\nConnection: close\r\n\r\n",
        "POST /bytes HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://127.0.0.1\r\nOrigin: http://evil.example\r\nConnection: close\r\n\r\n"
    };
    for (int i = 0; i < 2; ++i) {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        CHECK(fd >= 0);
        struct sockaddr_in addr = { .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
        CHECK(connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
        CHECK(send(fd, dup_reqs[i], strlen(dup_reqs[i]), 0) == (ssize_t)strlen(dup_reqs[i]));
        char wire[1024];
        size_t got = read_until_eof(fd, wire, sizeof(wire) - 1);
        wire[got] = '\0';
        close(fd);
        CHECK(strncmp(wire, "HTTP/1.1 400 ", 13) == 0);
    }

    /* Excessive chunked trailers (>16 lines) rejected with 431 */
    {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        CHECK(fd >= 0);
        struct sockaddr_in addr = { .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
        CHECK(connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
        char req[2048];
        int n = snprintf(req, sizeof(req),
                         "POST /bytes HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n");
        for (int i = 0; i < 20; ++i) {
            n += snprintf(req + n, sizeof(req) - (size_t)n, "X-T-%d: val\r\n", i);
        }
        n += snprintf(req + n, sizeof(req) - (size_t)n, "\r\n");
        CHECK(send(fd, req, (size_t)n, 0) == n);
        char wire[1024];
        size_t got = read_until_eof(fd, wire, sizeof(wire) - 1);
        wire[got] = '\0';
        close(fd);
        CHECK(strncmp(wire, "HTTP/1.1 431 ", 13) == 0);
    }

    /* Slowloris trickling 1 byte every 60ms is cut off at wall-clock header deadline (~250ms) */
    {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        CHECK(fd >= 0);
        struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        struct sockaddr_in addr = { .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
        CHECK(connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
        const char *trickle = "GET /bytes HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Slow: aaaaaaaaaaaaaaaa";
        uint64_t t0 = now_ms();
        bool dropped = false;
        for (size_t i = 0; i < strlen(trickle); ++i) {
            ssize_t w = send(fd, trickle + i, 1, MSG_NOSIGNAL);
            if (w <= 0) { dropped = true; break; }
            char b;
            ssize_t r = recv(fd, &b, 1, MSG_DONTWAIT);
            if (r == 0) { dropped = true; break; }
            usleep(60000);
            if (now_ms() - t0 > 1500) break;
        }
        if (!dropped) {
            char b;
            if (recv(fd, &b, 1, 0) <= 0) dropped = true;
        }
        uint64_t elapsed = now_ms() - t0;
        close(fd);
        CHECK(dropped && elapsed < 1200);
    }

    /* Per-IP active connection cap (default 16): hold 16 sockets, 17th is dropped; release 1 -> 200 */
    {
        int held[16];
        for (int i = 0; i < 16; ++i) held[i] = -1;
        /* Use a fresh server with longer header timeout so 16 idle sockets stay open cleanly. */
        tailhttp_config_t cap_cfg = {
            .bind_addr = "127.0.0.1",
            .port = 0,
            .on_request = head_test_handler,
            .userdata = &ctx,
            .header_timeout_ms = 5000,
        };
        tailhttp_server_t *cap_srv = tailhttp_create(&cap_cfg);
        CHECK(cap_srv != NULL && tailhttp_start(cap_srv) == 0);
        uint16_t cap_port = tailhttp_port(cap_srv);
        struct sockaddr_in addr = { .sin_family = AF_INET, .sin_port = htons(cap_port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
        for (int i = 0; i < 16; ++i) {
            held[i] = socket(AF_INET, SOCK_STREAM, 0);
            CHECK(held[i] >= 0 && connect(held[i], (struct sockaddr *)&addr, sizeof(addr)) == 0);
            /* Send partial request so worker is actively occupying slot */
            CHECK(send(held[i], "G", 1, 0) == 1);
        }
        usleep(50000);

        int extra = socket(AF_INET, SOCK_STREAM, 0);
        CHECK(extra >= 0 && connect(extra, (struct sockaddr *)&addr, sizeof(addr)) == 0);
        struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };
        setsockopt(extra, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        const char *req = "GET /bytes HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
        (void)send(extra, req, strlen(req), MSG_NOSIGNAL);
        char wire[256];
        size_t got = read_until_eof(extra, wire, sizeof(wire) - 1);
        close(extra);
        CHECK(got == 0); /* 17th connection closed without response */

        close(held[0]);
        held[0] = -1;
        usleep(50000);

        int ok_fd = socket(AF_INET, SOCK_STREAM, 0);
        CHECK(ok_fd >= 0 && connect(ok_fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
        setsockopt(ok_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        CHECK(send(ok_fd, req, strlen(req), 0) == (ssize_t)strlen(req));
        got = read_until_eof(ok_fd, wire, sizeof(wire) - 1);
        wire[got] = '\0';
        close(ok_fd);
        CHECK(strncmp(wire, "HTTP/1.1 200 OK\r\n", 17) == 0);

        for (int i = 1; i < 16; ++i) close(held[i]);
        tailhttp_stop(cap_srv);
        tailhttp_destroy(cap_srv);
    }

    tailhttp_stop(srv);
    tailhttp_destroy(srv);
    unlink(tmpl);
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    test_suppressed_second_response_after_bytes();
    test_suppressed_second_response_after_send_failed();
    test_final_slice_pacing_accounting();
    test_pipelined_head_and_get();
    test_security_framing_and_limits();
    return 0;
}
