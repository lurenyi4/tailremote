#include "tr_host_internal.h"
#include "tr_settings.h"
#include "transfer/tr_transfer_internal.h"
#include "tr_tailscale_proxy_peer.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#define TR_AUTH_MAX_FAILS            5
#define TR_AUTH_GLOBAL_MAX_FAILS     20
#define TR_AUTH_WINDOW_MS            60000ULL
#define TR_AUTH_MAX_LOCKOUT_MS       3600000ULL
#define TR_AUTH_DECAY_MS             3600000ULL

static const char kRedirectSecHeaders[] =
    "Location: /\r\n"
    "Cache-Control: no-store\r\n"
    "Referrer-Policy: no-referrer\r\n"
    "X-Frame-Options: DENY\r\n"
    "Content-Security-Policy: " TAILHTTP_STRICT_CSP "\r\n";

static bool is_loopback_ip(const char *ip) {
    return ip && (strcmp(ip, "127.0.0.1") == 0 || strcmp(ip, "::1") == 0 ||
                  strcmp(ip, "::ffff:127.0.0.1") == 0);
}

static const char *strip_v4_mapped(const char *ip) {
    if (ip && strncasecmp(ip, "::ffff:", 7) == 0) return ip + 7;
    return ip;
}

static bool extract_xff_last_ip(const tailhttp_req_t *req, char *out, size_t cap) {
    if (!req || !out || cap == 0) return false;
    const char *xff = tailhttp_header(req, "X-Forwarded-For");
    if (!xff || !xff[0]) return false;
    const char *last = strrchr(xff, ',');
    const char *p = last ? last + 1 : xff;
    while (*p == ' ' || *p == '\t') p++;
    snprintf(out, cap, "%s", p);
    size_t l = strlen(out);
    while (l > 0 && (out[l - 1] == ' ' || out[l - 1] == '\t')) out[--l] = '\0';
    return out[0] != '\0';
}

void tr_host_get_caller_ip(const tr_host_t *host, const tailhttp_req_t *req, bool is_direct_req,
                           char *out, size_t cap) {
    if (!is_direct_req && !host->cfg.direct_mode) {
        if (extract_xff_last_ip(req, out, cap)) {
            return;
        }
    }
    snprintf(out, cap, "%s", req->peer_ip);
}

bool tr_host_is_local_request(const tr_host_t *host, const tailhttp_req_t *req, bool is_direct_req) {
    if (!host || !req || is_direct_req || host->cfg.direct_mode) return false;
    if (!is_loopback_ip(req->peer_ip)) return false;
    if (tailhttp_header(req, "X-Forwarded-For") != NULL) return false;
    const char *host_hdr = tailhttp_header(req, "Host");
    if (!host_hdr || !host_hdr[0]) return false;
    uint16_t bound_port = host->http ? tailhttp_port(host->http) : host->cfg.port;
    char expected_host[64];
    snprintf(expected_host, sizeof(expected_host), "127.0.0.1:%u", (unsigned)bound_port);
    if (strcmp(host_hdr, expected_host) != 0) return false;
    const char *local_hdr = tailhttp_header(req, TR_LOCAL_KEY_HEADER);
    if (!local_hdr || !local_hdr[0] || !host->local_key[0]) return false;
    return tailhttp_const_time_eq(local_hdr, host->local_key);
}

static bool is_tailnet_ip(const char *ip) {
    if (!ip || !ip[0]) return false;
    const char *norm = strip_v4_mapped(ip);
    struct in_addr v4;
    if (inet_pton(AF_INET, norm, &v4) == 1) {
        uint32_t addr = ntohl(v4.s_addr);
        return (addr & 0xFFC00000u) == 0x64400000u;
    }
    struct in6_addr v6;
    if (inet_pton(AF_INET6, ip, &v6) == 1) {
        return v6.s6_addr[0] == 0xfd && v6.s6_addr[1] == 0x7a &&
               v6.s6_addr[2] == 0x11 && v6.s6_addr[3] == 0x5c &&
               v6.s6_addr[4] == 0xa1 && v6.s6_addr[5] == 0xe0;
    }
    return false;
}

static bool ip_equal_canonical(const char *a, const char *b) {
    if (!a || !a[0] || !b || !b[0]) return false;
    const char *na = strip_v4_mapped(a);
    const char *nb = strip_v4_mapped(b);
    struct in_addr a4, b4;
    if (inet_pton(AF_INET, na, &a4) == 1 && inet_pton(AF_INET, nb, &b4) == 1) {
        return a4.s_addr == b4.s_addr;
    }
    struct in6_addr a6, b6;
    if (inet_pton(AF_INET6, a, &a6) == 1 && inet_pton(AF_INET6, b, &b6) == 1) {
        return memcmp(&a6, &b6, sizeof(a6)) == 0;
    }
    return false;
}

static bool is_known_tailnet_caller_locked(const tr_host_t *host, const char *caller_ip) {
    if (!host || !is_tailnet_ip(caller_ip)) return false;
    if (ip_equal_canonical(caller_ip, host->ts.ipv4) ||
        ip_equal_canonical(caller_ip, host->ts.ipv6)) {
        return true;
    }
    for (size_t i = 0; i < host->ts.peer_count; ++i) {
        const tr_ts_peer_t *p = &host->ts.peers[i];
        if (p->mullvad_exit_node) continue;
        if (ip_equal_canonical(caller_ip, p->ipv4) ||
            ip_equal_canonical(caller_ip, p->ipv6)) {
            return true;
        }
    }
    return false;
}

static bool is_valid_mdns_local_host(const char *h) {
    if (!h) return false;
    size_t len = strlen(h);
    if (len <= 6 || len > 69) return false;
    if (strcasecmp(h + len - 6, ".local") != 0) return false;
    size_t label_len = len - 6;
    if (label_len == 0 || label_len > 63) return false;
    if (h[0] == '-' || h[label_len - 1] == '-') return false;
    for (size_t i = 0; i < label_len; ++i) {
        unsigned char c = (unsigned char)h[i];
        if (!(isalnum(c) || c == '-')) return false;
    }
    return true;
}

static bool is_allowed_direct_host(const tr_host_t *host, const tailhttp_req_t *req,
                                   const char *host_hdr) {
    if (!host || !host_hdr || !host_hdr[0]) return false;
    size_t len = strlen(host_hdr);
    if (len >= 128) return false;
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)host_hdr[i];
        if (c <= 0x20 || c >= 0x7F || c == '/' || c == '\\' || c == '@' || c == '?' || c == '#') {
            return false;
        }
    }

    uint16_t bound_port = host->cfg.direct_mode
        ? (host->http ? tailhttp_port(host->http) : host->cfg.port)
        : (host->direct_http ? tailhttp_port(host->direct_http) : host->direct_port);

    char hpart[128] = {0};
    const char *port_str = NULL;
    if (host_hdr[0] == '[') {
        const char *rb = strchr(host_hdr + 1, ']');
        if (!rb) return false;
        size_t hlen = (size_t)(rb - (host_hdr + 1));
        if (hlen == 0 || hlen >= sizeof(hpart)) return false;
        memcpy(hpart, host_hdr + 1, hlen);
        hpart[hlen] = '\0';
        if (rb[1] == ':') {
            port_str = rb + 2;
        } else if (rb[1] != '\0') {
            return false;
        }
    } else {
        const char *colon = strchr(host_hdr, ':');
        if (colon) {
            if (strchr(colon + 1, ':') != NULL) return false;
            size_t hlen = (size_t)(colon - host_hdr);
            if (hlen == 0 || hlen >= sizeof(hpart)) return false;
            memcpy(hpart, host_hdr, hlen);
            hpart[hlen] = '\0';
            port_str = colon + 1;
        } else {
            snprintf(hpart, sizeof(hpart), "%s", host_hdr);
        }
    }

    if (port_str) {
        if (!port_str[0] || port_str[0] < '0' || port_str[0] > '9') return false;
        char *end = NULL;
        errno = 0;
        long p = strtol(port_str, &end, 10);
        if (errno != 0 || !end || *end != '\0' || p <= 0 || p > 65535) return false;
        if (bound_port != 0 && (uint16_t)p != bound_port) return false;
    } else {
        if (bound_port != 0 && bound_port != 80) return false;
    }

    if (strcmp(hpart, "127.0.0.1") == 0 || strcmp(hpart, "::1") == 0 ||
        strcasecmp(hpart, "localhost") == 0) {
        return true;
    }
    if (req && req->local_ip[0] && ip_equal_canonical(hpart, req->local_ip)) {
        return true;
    }
    if (is_valid_mdns_local_host(hpart)) {
        return true;
    }
    struct in_addr a4;
    if (inet_pton(AF_INET, hpart, &a4) == 1) {
        char ips[16][64];
        size_t n = tr_tailscale_local_ipv4s(ips, 16);
        for (size_t i = 0; i < n; ++i) {
            if (ip_equal_canonical(hpart, ips[i])) return true;
        }
    }
    return false;
}

static uint64_t auth_backoff_ms(int lockouts) {
    if (lockouts <= 1) return TR_AUTH_WINDOW_MS;
    int shift = lockouts - 1;
    if (shift > 6) shift = 6;
    uint64_t ms = TR_AUTH_WINDOW_MS << shift;
    return ms > TR_AUTH_MAX_LOCKOUT_MS ? TR_AUTH_MAX_LOCKOUT_MS : ms;
}

static int auth_rate_limit_retry_after(tr_host_t *host, const char *ip) {
    uint64_t now = tr_host_now_ms();
    int retry_after = 0;
    pthread_mutex_lock(&host->mu);

    if (host->auth_global_lockout_until_ms > now) {
        uint64_t rem = host->auth_global_lockout_until_ms - now;
        int gr = (int)((rem + 999ULL) / 1000ULL);
        if (gr < 1) gr = 1;
        if (gr > retry_after) retry_after = gr;
    } else if (host->auth_global_lockout_until_ms > 0 &&
               now - host->auth_global_lockout_until_ms >= TR_AUTH_DECAY_MS) {
        host->auth_global_fails = 0;
        host->auth_global_lockouts = 0;
        host->auth_global_window_ms = 0;
        host->auth_global_lockout_until_ms = 0;
    }

    bool found = false;
    int active_locked = 0;
    uint64_t min_locked_rem = UINT64_MAX;
    for (int i = 0; i < TR_MAX_AUTH_TRACK; ++i) {
        auth_fail_entry_t *e = &host->auth_fails[i];
        if (!e->ip[0]) continue;
        if (e->lockout_until_ms > now) {
            active_locked++;
            uint64_t rem = e->lockout_until_ms - now;
            if (rem < min_locked_rem) min_locked_rem = rem;
        }
        if (strcmp(e->ip, ip) == 0) {
            found = true;
            if (e->lockout_until_ms > now) {
                uint64_t rem = e->lockout_until_ms - now;
                int ir = (int)((rem + 999ULL) / 1000ULL);
                if (ir < 1) ir = 1;
                if (ir > retry_after) retry_after = ir;
            } else if (e->lockout_until_ms > 0) {
                if (now - e->lockout_until_ms >= TR_AUTH_DECAY_MS) {
                    memset(e, 0, sizeof(*e));
                } else {
                    e->fails = 0;
                    e->lockout_until_ms = 0;
                    e->window_start_ms = 0;
                }
            } else if (e->window_start_ms > 0 && now - e->window_start_ms >= TR_AUTH_WINDOW_MS) {
                if (e->lockouts == 0 || now - e->window_start_ms >= TR_AUTH_DECAY_MS) {
                    memset(e, 0, sizeof(*e));
                } else {
                    e->fails = 0;
                    e->window_start_ms = 0;
                }
            }
        }
    }

    if (!found && active_locked >= TR_MAX_AUTH_TRACK) {
        int sr = (min_locked_rem < UINT64_MAX) ? (int)((min_locked_rem + 999ULL) / 1000ULL) : 60;
        if (sr < 1) sr = 1;
        if (sr > retry_after) retry_after = sr;
    }

    pthread_mutex_unlock(&host->mu);
    return retry_after;
}

#define TR_CLEAR_AUTH_COOKIE_HDR "Set-Cookie: tr_auth=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0\r\n"

static void auth_send_rate_limited(tailhttp_conn_t *conn, int retry_after, bool clear_cookie) {
    if (retry_after < 1) retry_after = 1;
    char extra[160];
    snprintf(extra, sizeof(extra), "Retry-After: %d\r\n%s",
             retry_after, clear_cookie ? TR_CLEAR_AUTH_COOKIE_HDR : "");
    static const char body[] =
        "{\"error\":\"Too many failed attempts. Try again later.\",\"authRequired\":true}";
    tailhttp_send_json(conn, 429, body, sizeof(body) - 1, extra);
}

static void auth_record_failure(tr_host_t *host, const char *ip) {
    uint64_t now = tr_host_now_ms();
    pthread_mutex_lock(&host->mu);

    if (host->auth_global_lockout_until_ms <= now) {
        if (host->auth_global_lockout_until_ms > 0 &&
            now - host->auth_global_lockout_until_ms >= TR_AUTH_DECAY_MS) {
            host->auth_global_lockouts = 0;
        }
        if (host->auth_global_window_ms == 0 || now - host->auth_global_window_ms >= TR_AUTH_WINDOW_MS) {
            host->auth_global_fails = 1;
            host->auth_global_window_ms = now;
        } else {
            host->auth_global_fails++;
        }
        if (host->auth_global_fails >= TR_AUTH_GLOBAL_MAX_FAILS) {
            host->auth_global_lockouts++;
            host->auth_global_lockout_until_ms = now + auth_backoff_ms(host->auth_global_lockouts);
            host->auth_global_fails = 0;
        }
    }

    int slot = -1;
    int free_slot = -1;
    int oldest_unlocked = -1;
    uint64_t oldest_ms = UINT64_MAX;
    for (int i = 0; i < TR_MAX_AUTH_TRACK; ++i) {
        auth_fail_entry_t *cur = &host->auth_fails[i];
        if (cur->ip[0] && strcmp(cur->ip, ip) == 0) {
            slot = i;
            break;
        }
        if (!cur->ip[0]) {
            if (free_slot < 0) free_slot = i;
            continue;
        }
        if (cur->lockout_until_ms > now) {
            /* Never evict an actively locked-out IP. */
            continue;
        }
        bool expired = (cur->lockout_until_ms > 0)
            ? (now - cur->lockout_until_ms >= TR_AUTH_DECAY_MS)
            : (cur->lockouts == 0
                ? (now - cur->window_start_ms >= TR_AUTH_WINDOW_MS)
                : (now - cur->window_start_ms >= TR_AUTH_DECAY_MS));
        if (expired && free_slot < 0) {
            free_slot = i;
            continue;
        }
        uint64_t ts = cur->lockout_until_ms > 0 ? cur->lockout_until_ms : cur->window_start_ms;
        if (ts < oldest_ms) {
            oldest_ms = ts;
            oldest_unlocked = i;
        }
    }
    if (slot < 0) {
        slot = free_slot >= 0 ? free_slot : oldest_unlocked;
    }
    if (slot < 0) {
        /* All 64 slots are actively locked out: refuse eviction and engage global lockout. */
        if (host->auth_global_lockout_until_ms <= now) {
            host->auth_global_lockouts++;
            host->auth_global_lockout_until_ms = now + auth_backoff_ms(host->auth_global_lockouts);
        }
        pthread_mutex_unlock(&host->mu);
        return;
    }

    auth_fail_entry_t *e = &host->auth_fails[slot];
    if (!e->ip[0] || strcmp(e->ip, ip) != 0) {
        memset(e, 0, sizeof(*e));
        snprintf(e->ip, sizeof(e->ip), "%s", ip);
        e->fails = 1;
        e->window_start_ms = now;
    } else {
        if (e->lockout_until_ms > 0 && now >= e->lockout_until_ms) {
            if (now - e->lockout_until_ms >= TR_AUTH_DECAY_MS) {
                e->lockouts = 0;
            }
            e->lockout_until_ms = 0;
            e->fails = 0;
            e->window_start_ms = 0;
        }
        if (e->window_start_ms == 0 || now - e->window_start_ms >= TR_AUTH_WINDOW_MS) {
            e->fails = 1;
            e->window_start_ms = now;
        } else {
            e->fails++;
        }
        if (e->fails >= TR_AUTH_MAX_FAILS) {
            e->lockouts++;
            e->lockout_until_ms = now + auth_backoff_ms(e->lockouts);
            e->fails = 0;
        }
    }
    pthread_mutex_unlock(&host->mu);
}

static void auth_clear_failures(tr_host_t *host, const char *ip) {
    pthread_mutex_lock(&host->mu);
    for (int i = 0; i < TR_MAX_AUTH_TRACK; ++i) {
        if (host->auth_fails[i].ip[0] && strcmp(host->auth_fails[i].ip, ip) == 0) {
            memset(&host->auth_fails[i], 0, sizeof(host->auth_fails[i]));
            break;
        }
    }
    pthread_mutex_unlock(&host->mu);
}

static void auth_clear_all_failures_locked(tr_host_t *host) {
    memset(host->auth_fails, 0, sizeof(host->auth_fails));
    host->auth_global_fails = 0;
    host->auth_global_lockouts = 0;
    host->auth_global_window_ms = 0;
    host->auth_global_lockout_until_ms = 0;
}

static void direct_clear_all_cookies_locked(tr_host_t *host) {
    volatile unsigned char *p = (volatile unsigned char *)host->direct_cookies;
    for (size_t i = 0; i < sizeof(host->direct_cookies); ++i) p[i] = 0;
}

static bool direct_issue_session_cookie(tr_host_t *host, char out[TR_DIRECT_COOKIE_HEX_LEN + 1]) {
    if (!host || !out) return false;
    if (!tr_host_generate_random_hex(out, TR_DIRECT_COOKIE_BYTES)) {
        out[0] = '\0';
        return false;
    }
    uint64_t now = tr_host_now_ms();
    pthread_mutex_lock(&host->mu);
    int slot = -1;
    int lru = 0;
    uint64_t lru_ts = UINT64_MAX;
    for (int i = 0; i < TR_MAX_DIRECT_SESSIONS; ++i) {
        if (!host->direct_cookies[i].active) {
            slot = i;
            break;
        }
        if (host->direct_cookies[i].last_seen_ms < lru_ts) {
            lru_ts = host->direct_cookies[i].last_seen_ms;
            lru = i;
        }
    }
    if (slot < 0) slot = lru;
    direct_session_cookie_t *dst = &host->direct_cookies[slot];
    dst->active = true;
    snprintf(dst->cookie, sizeof(dst->cookie), "%s", out);
    dst->created_ms = now;
    dst->last_seen_ms = now;
    pthread_mutex_unlock(&host->mu);
    return true;
}

static bool direct_validate_session_cookie(tr_host_t *host, const char *candidate, uint64_t *gen_out) {
    if (!host || !candidate || strlen(candidate) != TR_DIRECT_COOKIE_HEX_LEN) return false;
    for (size_t i = 0; i < TR_DIRECT_COOKIE_HEX_LEN; ++i) {
        unsigned char c = (unsigned char)candidate[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    uint64_t now = tr_host_now_ms();
    bool matched = false;
    pthread_mutex_lock(&host->mu);
    for (int i = 0; i < TR_MAX_DIRECT_SESSIONS; ++i) {
        direct_session_cookie_t *e = &host->direct_cookies[i];
        if (!e->active) continue;
        if (tailhttp_const_time_eq(e->cookie, candidate)) {
            e->last_seen_ms = now;
            if (gen_out) *gen_out = host->direct_auth_gen;
            matched = true;
            break;
        }
    }
    pthread_mutex_unlock(&host->mu);
    return matched;
}

static bool host_is_streaming(const tailhttp_req_t *req, void *userdata) {
    (void)userdata;
    return strcmp(req->method, "POST") == 0 && strcmp(req->path, "/api/files/upload") == 0;
}

static void host_on_direct_request(tailhttp_conn_t *conn, const tailhttp_req_t *req, void *userdata);

tailhttp_server_t *tr_host_start_direct_listener(tr_host_t *host, uint16_t port) {
    tailhttp_config_t dcfg;
    memset(&dcfg, 0, sizeof(dcfg));
    dcfg.bind_addr = "0.0.0.0";
    dcfg.port = port;
    dcfg.on_request = host_on_direct_request;
    dcfg.is_streaming = host_is_streaming;
    dcfg.userdata = host;
    tailhttp_server_t *srv = tailhttp_create(&dcfg);
    if (srv && tailhttp_start(srv) == 0) {
        return srv;
    }
    if (srv) tailhttp_destroy(srv);
    return NULL;
}

static void handle_direct_control(tr_host_t *host, tailhttp_conn_t *conn, const tailhttp_req_t *req) {
    tr_jv_t *body = tr_json_parse(req->body ? req->body : "", req->body_len);
    const tr_jv_t *en_val = tr_jv_get(body, "enabled");
    const tr_jv_t *port_val = tr_jv_get(body, "port");
    bool want_rotate = tr_jv_bool(tr_jv_get(body, "rotate"), false) ||
                       tr_jv_bool(tr_jv_get(body, "rotateToken"), false);
    bool has_enabled = (en_val != NULL);
    bool want_enabled = has_enabled ? tr_jv_bool(en_val, false) : false;
    bool has_port = (port_val != NULL);
    uint16_t main_port = host->http ? tailhttp_port(host->http) : host->cfg.port;
    uint16_t parsed_port = 0;
    bool port_ok = !has_port || tr_settings_parse_direct_port_jv(port_val, main_port, &parsed_port);
    tr_json_free(body);

    if (!port_ok) {
        tailhttp_send_error(conn, 400,
                            "Port must be between 1024 and 65535 (excluding 7443 and 17581).",
                            NULL, false);
        return;
    }

    pthread_mutex_lock(&host->direct_ctrl_mu);

    pthread_mutex_lock(&host->mu);
    bool direct_mode = host->cfg.direct_mode;
    bool was_enabled = (host->direct_http != NULL);
    uint16_t prev_port = host->direct_port ? host->direct_port : TR_DIRECT_DEFAULT_PORT;
    char cand_tok[65];
    snprintf(cand_tok, sizeof(cand_tok), "%s", host->direct_token);
    pthread_mutex_unlock(&host->mu);

    if (want_rotate) {
        if (tr_host_generate_direct_token(cand_tok, sizeof(cand_tok)) != 0) {
            pthread_mutex_unlock(&host->direct_ctrl_mu);
            tailhttp_send_error(conn, 500, "Failed to generate Direct Network token.", NULL, false);
            return;
        }
    }

    uint16_t target_port = has_port ? parsed_port : prev_port;
    bool port_changed = has_port && (target_port != prev_port);
    bool next_enabled = direct_mode ? true : (has_enabled ? want_enabled : was_enabled);
    bool need_start = !direct_mode && next_enabled && (!was_enabled || port_changed);

    tailhttp_server_t *new_srv = NULL;
    if (need_start) {
        new_srv = tr_host_start_direct_listener(host, target_port);
        if (!new_srv) {
            pthread_mutex_lock(&host->mu);
            snprintf(host->direct_error, sizeof(host->direct_error),
                     "Failed to bind Direct Network port %u.", (unsigned)target_port);
            pthread_mutex_unlock(&host->mu);
            pthread_mutex_unlock(&host->direct_ctrl_mu);
            char emsg[128];
            snprintf(emsg, sizeof(emsg), "Failed to bind Direct Network port %u.", (unsigned)target_port);
            tailhttp_send_error(conn, 500, emsg, NULL, false);
            return;
        }
        target_port = tailhttp_port(new_srv);
    }

    if (!direct_mode) {
        tr_direct_settings_t ds;
        memset(&ds, 0, sizeof(ds));
        ds.enabled = next_enabled;
        ds.port = target_port;
        snprintf(ds.token, sizeof(ds.token), "%s", cand_tok);
        if (!tr_settings_save_direct(&ds)) {
            if (new_srv) {
                tailhttp_stop(new_srv);
                tailhttp_destroy(new_srv);
            }
            pthread_mutex_unlock(&host->direct_ctrl_mu);
            tailhttp_send_error(conn, 500, "Failed to persist Direct Network settings.", NULL, false);
            return;
        }
    }

    tailhttp_server_t *to_stop = NULL;
    tr_session_t *to_close[TR_MAX_SESSIONS];
    int close_count = 0;
    bool need_wake = false;

    pthread_mutex_lock(&host->mu);
    snprintf(host->direct_token, sizeof(host->direct_token), "%s", cand_tok);
    if (!direct_mode) {
        if (new_srv) {
            to_stop = host->direct_http;
            host->direct_http = new_srv;
        } else if (!next_enabled && host->direct_http) {
            to_stop = host->direct_http;
            host->direct_http = NULL;
        }
        host->direct_port = target_port;
        host->direct_want_enabled = next_enabled;
        host->direct_error[0] = '\0';
    }
    if (want_rotate || port_changed || (has_enabled && !want_enabled)) {
        auth_clear_all_failures_locked(host);
        direct_clear_all_cookies_locked(host);
        host->direct_auth_gen++;
        for (int i = 0; i < TR_MAX_SESSIONS; ++i) {
            tr_session_t *s = host->sessions[i];
            if (s && s->direct) {
                tr_host_detach_session_locked(host, s);
                to_close[close_count++] = s;
            }
        }
        if (close_count > 0) {
            tr_host_refresh_idle_inhibit_locked(host);
            need_wake = tr_host_update_idle_state_locked(host);
        }
    }
    bool enabled = direct_mode || (host->direct_http != NULL);
    uint16_t port = direct_mode
                        ? (host->http ? tailhttp_port(host->http) : host->cfg.port)
                        : (host->direct_port ? host->direct_port : TR_DIRECT_DEFAULT_PORT);
    pthread_mutex_unlock(&host->mu);

    pthread_mutex_unlock(&host->direct_ctrl_mu);

    tr_host_sync_direct_mdns(host);

    if (close_count > 0) {
        tr_host_sync_sleep_inhibit(host);
    }
    for (int i = 0; i < close_count; ++i) {
        tr_host_teardown_session_resources(to_close[i]);
    }
    if (need_wake) tr_host_wake_reaper(host);
    if (to_stop) {
        tailhttp_stop(to_stop);
        tailhttp_destroy(to_stop);
    }

    tr_jb_t jb;
    tr_jb_init(&jb, 192);
    tr_jb_obj_begin(&jb);
    tr_jb_kv_bool(&jb, "enabled", enabled);
    tr_jb_kv_uint(&jb, "port", port);
    tr_jb_kv_str(&jb, "token", cand_tok);
    tr_jb_obj_end(&jb);
    size_t jlen = 0;
    char *json = tr_jb_take(&jb, &jlen);
    tailhttp_send_json(conn, 200, json, jlen, NULL);
    free(json);
}

static void host_handle_request(tr_host_t *host, tailhttp_conn_t *conn,
                                const tailhttp_req_t *req, bool is_direct_req) {
    /* Reject public Tailscale Funnel requests */
    if (tailhttp_header(req, "Tailscale-Funnel-Request") != NULL) {
        tailhttp_send_error(conn, 403, "Private connection required.", NULL, false);
        return;
    }

    const char *host_hdr = tailhttp_header(req, "Host");
    if (!host_hdr || !host_hdr[0]) {
        tailhttp_send_error(conn, 403, "Host header required.", NULL, false);
        return;
    }

    /* Block browser cross-site / cross-origin API requests */
    if (strncmp(req->path, "/api/", 5) == 0) {
        for (size_t i = 0; i < req->header_count; ++i) {
            if (strcasecmp(req->headers[i].name, "Sec-Fetch-Site") == 0) {
                const char *sfs = req->headers[i].value;
                if (strcasecmp(sfs, "cross-site") == 0 || strcasecmp(sfs, "cross-origin") == 0) {
                    tailhttp_send_error(conn, 403, "Cross-origin API requests are forbidden.", NULL, false);
                    return;
                }
            }
        }
    }

    bool local = tr_host_is_local_request(host, req, is_direct_req);
    char expected_origin[320];
    expected_origin[0] = '\0';

    if (is_direct_req) {
        if (!is_allowed_direct_host(host, req, host_hdr)) {
            tailhttp_send_error(conn, 403, "Unknown host.", NULL, false);
            return;
        }
        snprintf(expected_origin, sizeof(expected_origin), "http://%s", host_hdr);
    } else if (local) {
        uint16_t bound_port = host->http ? tailhttp_port(host->http) : host->cfg.port;
        snprintf(expected_origin, sizeof(expected_origin), "http://127.0.0.1:%u",
                 (unsigned)bound_port);
    } else {
        char caller_ip[64] = {0};
        uint16_t bound_port = host->http ? tailhttp_port(host->http) : host->cfg.port;
        if (!is_loopback_ip(req->peer_ip) ||
            !tr_tailscale_is_trusted_loopback_proxy(req->peer_ip, req->peer_port, bound_port) ||
            !extract_xff_last_ip(req, caller_ip, sizeof(caller_ip))) {
            tailhttp_send_error(conn, 403, "Private connection required.", NULL, false);
            return;
        }
        bool allowed = false;
        pthread_mutex_lock(&host->mu);
        if (strncmp(host->ts.url, "https://", 8) == 0 && host->ts.url[8] != '\0') {
            const char *ts_authority = host->ts.url + 8;
            if (strcmp(host_hdr, ts_authority) == 0 &&
                is_known_tailnet_caller_locked(host, caller_ip)) {
                snprintf(expected_origin, sizeof(expected_origin), "%s", host->ts.url);
                allowed = true;
            }
        }
        pthread_mutex_unlock(&host->mu);
        if (!allowed) {
            tailhttp_send_error(conn, 403, "Unknown host.", NULL, false);
            return;
        }
    }

    /* Enforce Origin match on state-changing API requests (fails closed when Origin is absent) */
    if (strcmp(req->method, "POST") == 0 || strcmp(req->method, "DELETE") == 0 ||
        strcmp(req->method, "PUT") == 0 || strcmp(req->method, "PATCH") == 0) {
        const char *origin = tailhttp_header(req, "Origin");
        if (!tailhttp_origin_matches(origin, expected_origin)) {
            tailhttp_send_error(conn, 403, "Open this action from TailRemote.", NULL, false);
            return;
        }
    }

    /* Direct Network authentication */
    uint64_t direct_auth_gen = 0;
    bool direct_cookie_auth = false;
    bool clear_stale_cookie = false;
    if (is_direct_req) {
        if (strcmp(req->method, "GET") == 0 &&
            (strncmp(req->path, "/T/", 3) == 0 || strncmp(req->path, "/t/", 3) == 0)) {
            const char *ptok = req->path + 3;
            if (ptok[0] && strchr(ptok, '/') == NULL) {
                int retry_after = auth_rate_limit_retry_after(host, req->peer_ip);
                if (retry_after > 0) {
                    auth_send_rate_limited(conn, retry_after, false);
                    return;
                }
                char cur_tok[65] = {0};
                pthread_mutex_lock(&host->mu);
                snprintf(cur_tok, sizeof(cur_tok), "%s", host->direct_token);
                pthread_mutex_unlock(&host->mu);
                if (tr_host_direct_token_matches(ptok, cur_tok)) {
                    auth_clear_failures(host, req->peer_ip);
                    char session_cookie[TR_DIRECT_COOKIE_HEX_LEN + 1];
                    if (!direct_issue_session_cookie(host, session_cookie)) {
                        tailhttp_send_error(conn, 500, "Failed to create session.", NULL, false);
                        return;
                    }
                    char hdr[1024];
                    snprintf(hdr, sizeof(hdr),
                             "%s"
                             "Set-Cookie: tr_auth=%s; HttpOnly; SameSite=Lax; Path=/; Max-Age=31536000\r\n",
                             kRedirectSecHeaders, session_cookie);
                    tailhttp_send_bytes(conn, 302, "text/plain", "", 0, hdr);
                    return;
                }
                auth_record_failure(host, req->peer_ip);
                tailhttp_send_bytes(conn, 302, "text/plain", "", 0, kRedirectSecHeaders);
                return;
            }
        }

        char qtok[128] = {0};
        if (strcmp(req->method, "GET") == 0 && strncmp(req->path, "/api/", 5) != 0 &&
            tailhttp_query_param(req, "token", qtok, sizeof(qtok)) && qtok[0]) {
            int retry_after = auth_rate_limit_retry_after(host, req->peer_ip);
            if (retry_after > 0) {
                auth_send_rate_limited(conn, retry_after, false);
                return;
            }
            char cur_tok[65] = {0};
            pthread_mutex_lock(&host->mu);
            snprintf(cur_tok, sizeof(cur_tok), "%s", host->direct_token);
            pthread_mutex_unlock(&host->mu);
            if (tr_host_direct_token_matches(qtok, cur_tok)) {
                auth_clear_failures(host, req->peer_ip);
                char session_cookie[TR_DIRECT_COOKIE_HEX_LEN + 1];
                if (!direct_issue_session_cookie(host, session_cookie)) {
                    tailhttp_send_error(conn, 500, "Failed to create session.", NULL, false);
                    return;
                }
                char hdr[1024];
                snprintf(hdr, sizeof(hdr),
                         "%s"
                         "Set-Cookie: tr_auth=%s; HttpOnly; SameSite=Lax; Path=/; Max-Age=31536000\r\n",
                         kRedirectSecHeaders, session_cookie);
                tailhttp_send_bytes(conn, 302, "text/plain", "", 0, hdr);
                return;
            }
            auth_record_failure(host, req->peer_ip);
            tailhttp_send_bytes(conn, 302, "text/plain", "", 0, kRedirectSecHeaders);
            return;
        }

        if (strcmp(req->method, "POST") == 0 && strcmp(req->path, "/api/auth") == 0) {
            int retry_after = auth_rate_limit_retry_after(host, req->peer_ip);
            if (retry_after > 0) {
                auth_send_rate_limited(conn, retry_after, false);
                return;
            }
            tr_jv_t *body = tr_json_parse(req->body ? req->body : "", req->body_len);
            const char *tok = tr_jv_str(tr_jv_get(body, "token"), "");
            char cur_tok[65] = {0};
            pthread_mutex_lock(&host->mu);
            snprintf(cur_tok, sizeof(cur_tok), "%s", host->direct_token);
            pthread_mutex_unlock(&host->mu);
            bool valid = tr_host_direct_token_matches(tok, cur_tok);
            tr_json_free(body);
            if (!valid) {
                auth_record_failure(host, req->peer_ip);
                tailhttp_send_error(conn, 401, "Invalid access token.", NULL, true);
                return;
            }
            auth_clear_failures(host, req->peer_ip);
            char session_cookie[TR_DIRECT_COOKIE_HEX_LEN + 1];
            if (!direct_issue_session_cookie(host, session_cookie)) {
                tailhttp_send_error(conn, 500, "Failed to create session.", NULL, false);
                return;
            }
            char cookie_hdr[256];
            snprintf(cookie_hdr, sizeof(cookie_hdr),
                     "Set-Cookie: tr_auth=%s; HttpOnly; SameSite=Strict; Path=/; Max-Age=31536000\r\n",
                     session_cookie);
            tailhttp_send_json(conn, 200, "{}", 2, cookie_hdr);
            return;
        }

        char cookie_val[128] = {0};
        if (tailhttp_cookie(req, "tr_auth", cookie_val, sizeof(cookie_val))) {
            int retry_after = auth_rate_limit_retry_after(host, req->peer_ip);
            if (retry_after > 0) {
                auth_send_rate_limited(conn, retry_after, false);
                return;
            }
            uint64_t gen = 0;
            if (direct_validate_session_cookie(host, cookie_val, &gen)) {
                direct_cookie_auth = true;
                direct_auth_gen = gen;
            } else {
                auth_record_failure(host, req->peer_ip);
                retry_after = auth_rate_limit_retry_after(host, req->peer_ip);
                if (retry_after > 0) {
                    auth_send_rate_limited(conn, retry_after, true);
                    return;
                }
                clear_stale_cookie = true;
            }
        }

        if (strncmp(req->path, "/api/", 5) == 0 && !direct_cookie_auth) {
            if (clear_stale_cookie) {
                static const char unauth[] = "{\"error\":\"Authentication required.\",\"authRequired\":true}";
                tailhttp_send_json(conn, 401, unauth, sizeof(unauth) - 1, TR_CLEAR_AUTH_COOKIE_HDR);
            } else {
                tailhttp_send_error(conn, 401, "Authentication required.", NULL, true);
            }
            return;
        }
    }

    if (strcmp(req->method, "POST") == 0 && strcmp(req->path, "/api/unlock") == 0) {
        if (is_direct_req || host->cfg.direct_mode) {
            tailhttp_send_error(conn, 403, "Remote unlock is disabled in Direct Network mode.",
                                "unlock-direct-disabled", false);
            return;
        }
        tr_host_handle_unlock(host, conn, req);
        return;
    }

    /* API Routes */
    if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/api/device") == 0) {
        tr_host_handle_device(host, conn, req, is_direct_req);
        return;
    }

    if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/api/status") == 0) {
        tr_host_handle_status(host, conn, req, is_direct_req);
        return;
    }

    if ((strcmp(req->method, "GET") == 0 || strcmp(req->method, "POST") == 0) &&
        strcmp(req->path, "/api/peers") == 0) {
        if (is_direct_req) {
            tailhttp_send_error(conn, 403, "Tailnet access required.", NULL, false);
            return;
        }
        tr_host_handle_peers(host, conn, req, local);
        return;
    }

    if (strcmp(req->method, "POST") == 0 && strcmp(req->path, "/api/update/install") == 0) {
        tr_host_handle_update_install(host, conn);
        return;
    }

    if (strcmp(req->method, "POST") == 0 && strcmp(req->path, "/api/wake") == 0) {
        tr_host_handle_wake(host, conn, req, is_direct_req, local);
        return;
    }

    if (strcmp(req->method, "POST") == 0 && strcmp(req->path, "/api/direct") == 0) {
        if (!local || is_direct_req) {
            tailhttp_send_error(conn, 403, "Local access required.", NULL, false);
            return;
        }
        handle_direct_control(host, conn, req);
        return;
    }

    if ((strcmp(req->method, "GET") == 0 || strcmp(req->method, "POST") == 0) &&
        strcmp(req->path, "/api/control-state") == 0) {
        tr_host_handle_control_state(host, conn, req, is_direct_req);
        return;
    }

    if (strcmp(req->method, "POST") == 0 && strcmp(req->path, "/api/offer") == 0) {
        tr_host_handle_offer(host, conn, req, is_direct_req, direct_auth_gen);
        return;
    }

    if (strncmp(req->path, "/api/sessions/", 14) == 0) {
        tr_host_handle_session_routes(host, conn, req, is_direct_req);
        return;
    }

    if (strcmp(req->path, "/api/displays") == 0 || strncmp(req->path, "/api/displays/", 14) == 0) {
        tr_host_handle_displays(host, conn, req);
        return;
    }

    if (strcmp(req->path, "/api/drop-target") == 0) {
        if (strcmp(req->method, "POST") != 0) {
            tailhttp_send_error_headers(conn, 405, "Method not allowed.", NULL, false, "Allow: POST\r\n");
            return;
        }
        tr_host_handle_drop_target(host, conn, req);
        return;
    }

    if (strcmp(req->path, "/api/clipboard") == 0) {
        bool writing = strcmp(req->method, "POST") == 0;
        if (writing) tr_transfer_clipboard_begin(host->transfer);
        tr_host_handle_clipboard(host, conn, req);
        if (writing) tr_transfer_clipboard_suppress(host->transfer);
        return;
    }

    if (strcmp(req->method, "POST") == 0 && strcmp(req->path, "/api/files/upload") == 0) {
        tr_host_handle_upload(host, conn, req);
        return;
    }

    if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/api/files/download") == 0) {
        tr_transfer_download(host->transfer, conn, req);
        return;
    }

    if (strncmp(req->path, "/api/", 5) == 0) {
        tailhttp_send_error(conn, 404, "Endpoint not implemented", NULL, false);
        return;
    }

    if (strcmp(req->method, "GET") != 0 && strcmp(req->method, "HEAD") != 0) {
        tailhttp_send_error_headers(conn, 405, "Method not allowed.", NULL, false, "Allow: GET, HEAD\r\n");
        return;
    }

    /* SPA entry points & static web/ assets */
    if (strcmp(req->path, "/") == 0 || strcmp(req->path, "/index.html") == 0 ||
        strncmp(req->path, "/display/", 9) == 0) {
        bool allow_inline = !is_direct_req || direct_cookie_auth;
        const char *extra = clear_stale_cookie
            ? "Cache-Control: no-store\r\n" TR_CLEAR_AUTH_COOKIE_HDR
            : NULL;
        tr_host_handle_index_html(host, conn, req, is_direct_req, allow_inline, extra);
        return;
    }

    tailhttp_serve_static(conn, host->web_dir, req->path);
}

static void host_on_request(tailhttp_conn_t *conn, const tailhttp_req_t *req, void *userdata) {
    tr_host_t *host = (tr_host_t *)userdata;
    host_handle_request(host, conn, req, host->cfg.direct_mode);
}

static void host_on_direct_request(tailhttp_conn_t *conn, const tailhttp_req_t *req, void *userdata) {
    tr_host_t *host = (tr_host_t *)userdata;
    host_handle_request(host, conn, req, true);
}

int tr_host_start_http(tr_host_t *host) {
    tailhttp_config_t hcfg;
    memset(&hcfg, 0, sizeof(hcfg));
    hcfg.bind_addr = host->cfg.direct_mode ? "0.0.0.0" : "127.0.0.1";
    hcfg.port = host->cfg.port;
    hcfg.on_request = host_on_request;
    hcfg.is_streaming = host_is_streaming;
    hcfg.userdata = host;
    if (!host->cfg.direct_mode) {
        /* Loopback listener receives multiplexed connections from local tailscaled proxy. */
        hcfg.max_conns_per_ip = 48;
    }

    host->http = tailhttp_create(&hcfg);
    if (!host->http || tailhttp_start(host->http) != 0) {
        return -1;
    }
    return 0;
}
