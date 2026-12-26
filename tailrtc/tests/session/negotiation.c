#include "support.h"

typedef struct peer_udp6_ctx_s {
    tailrtc_sock_t sock;
    struct sockaddr_in6 server_addr;
} peer_udp6_ctx_t;

static int peer_dtls6_send(void *vctx, const uint8_t *buf, size_t len)
{
    peer_udp6_ctx_t *p = (peer_udp6_ctx_t *)vctx;
    ssize_t n = tailrtc_sendto(p->sock, buf, len, 0,
                               (const struct sockaddr *)&p->server_addr,
                               sizeof(p->server_addr));
    return (n < 0) ? -1 : (int)n;
}

static tailrtc_sock_t make_loopback_udp6_sock(uint16_t *out_port)
{
    tailrtc_sock_t s = socket(AF_INET6, SOCK_DGRAM, 0);
    CHECK(tailrtc_sock_is_valid(s));
    test_set_nonblock(s);

    struct sockaddr_in6 addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin6_family = AF_INET6;
    addr.sin6_addr = in6addr_loopback;
    addr.sin6_port = 0;
    CHECK(bind(s, (struct sockaddr *)&addr, sizeof(addr)) == 0);

    socklen_t alen = sizeof(addr);
    CHECK(getsockname(s, (struct sockaddr *)&addr, &alen) == 0);
    *out_port = ntohs(addr.sin6_port);
    return s;
}

void run_ipv6_loopback_session_scenario(void)
{
    session_cb_state_t cb_state;
    memset(&cb_state, 0, sizeof(cb_state));
    atomic_init(&cb_state.connected_count, 0);
    atomic_init(&cb_state.disconnected_count, 0);
    atomic_init(&cb_state.keyframe_req_count, 0);
    atomic_init(&cb_state.destroy_cb_done, 0);
    atomic_init(&cb_state.rtc_handle, NULL);

    tailrtc_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.user_data = &cb_state;
    cfg.on_connected = on_connected_cb;
    cfg.on_disconnected = on_disconnected_cb;
    cfg.max_bitrate_bps = 10000000u;
    cfg.mtu = 1200u;
    cfg.tailscale_only = 0;

    tailrtc_t *rtc = tailrtc_create(&cfg);
    CHECK(rtc != NULL);

    uint16_t server_port = tailrtc_local_port(rtc);
    CHECK(server_port > 0);

    uint16_t peer_port = 0;
    tailrtc_sock_t peer_sock = make_loopback_udp6_sock(&peer_port);

    tailrtc_dtls_t *peer_dtls = tailrtc_dtls_create();
    CHECK(peer_dtls != NULL);

    const char *peer_ufrag = "v6ufrag1";
    const char *peer_pwd = "v6password12345678901234";
    char offer_sdp[2048];
    int olen = snprintf(
        offer_sdp, sizeof(offer_sdp),
        "v=0\r\n"
        "o=- 3001 2 IN IP6 ::1\r\n"
        "s=-\r\n"
        "t=0 0\r\n"
        "a=group:BUNDLE 0\r\n"
        "m=video 9 UDP/TLS/RTP/SAVPF 104\r\n"
        "c=IN IP6 ::1\r\n"
        "a=candidate:1 1 udp 2122260223 ::1 %u typ host generation 0\r\n"
        "a=ice-ufrag:%s\r\n"
        "a=ice-pwd:%s\r\n"
        "a=fingerprint:sha-256 %s\r\n"
        "a=setup:active\r\n"
        "a=mid:0\r\n"
        "a=recvonly\r\n"
        "a=rtcp-mux\r\n"
        "a=rtpmap:104 H264/90000\r\n"
        "a=fmtp:104 level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=640032\r\n",
        (unsigned)peer_port, peer_ufrag, peer_pwd, tailrtc_dtls_fingerprint(peer_dtls));
    CHECK(olen > 0 && (size_t)olen < sizeof(offer_sdp));

    const char *host_ips[] = {"::1"};
    char answer_sdp[4096];
    CHECK(tailrtc_handle_offer(rtc, offer_sdp, host_ips, 1, answer_sdp, sizeof(answer_sdp)) == 0);
    CHECK(strstr(answer_sdp, "c=IN IP6 ::1\r\n") != NULL);
    CHECK(strstr(answer_sdp, " ::1 ") != NULL);

    char srv_ufrag[64], srv_pwd[128], srv_fp[128];
    CHECK(parse_answer_field(answer_sdp, "a=ice-ufrag:", srv_ufrag, sizeof(srv_ufrag)) == 0);
    CHECK(parse_answer_field(answer_sdp, "a=ice-pwd:", srv_pwd, sizeof(srv_pwd)) == 0);
    CHECK(parse_answer_field(answer_sdp, "a=fingerprint:sha-256 ", srv_fp, sizeof(srv_fp)) == 0);

    peer_udp6_ctx_t pctx;
    memset(&pctx, 0, sizeof(pctx));
    pctx.sock = peer_sock;
    pctx.server_addr.sin6_family = AF_INET6;
    pctx.server_addr.sin6_addr = in6addr_loopback;
    pctx.server_addr.sin6_port = htons(server_port);

    CHECK(tailrtc_dtls_start(peer_dtls, 0, srv_fp, peer_dtls6_send, &pctx) == 0);

    const uint8_t tx_id[12] = {0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xAB, 0xAC};
    uint8_t stun_req[256];
    int slen = tailrtc_stun_build_binding_request(
        srv_ufrag, peer_ufrag, srv_pwd, 0x33445566778899AAULL, tx_id, stun_req, sizeof(stun_req));
    CHECK(slen > 20);
    CHECK(tailrtc_sendto(peer_sock, stun_req, (size_t)slen, 0,
                 (const struct sockaddr *)&pctx.server_addr, sizeof(pctx.server_addr)) == slen);

    tailrtc_srtp_keys_t peer_keys;
    memset(&peer_keys, 0, sizeof(peer_keys));
    int saw_ipv6_stun_resp = 0;
    int peer_dtls_done = 0;
    int dtls_kicked = 0;
    uint64_t deadline = tailrtc_now_ms() + 5000ULL;

    while (tailrtc_now_ms() < deadline &&
           !(saw_ipv6_stun_resp && peer_dtls_done && atomic_load(&cb_state.connected_count) == 1)) {
        tailrtc_stats_t st;
        tailrtc_get_stats(rtc, &st);
        if (st.ice_connected && !dtls_kicked) {
            CHECK(tailrtc_dtls_tick(peer_dtls, &peer_keys) >= 0);
            dtls_kicked = 1;
        }
        if (test_poll_read(peer_sock, 10)) {
            uint8_t rx[2048];
            for (;;) {
                ssize_t n = tailrtc_recvfrom(peer_sock, rx, sizeof(rx), 0, NULL, NULL);
                if (n <= 0) break;
                tailrtc_pkt_kind_t k = tailrtc_demux_packet(rx, (size_t)n);
                if (k == TAILRTC_PKT_STUN && n >= 44 && rx[0] == 0x01u && rx[1] == 0x01u &&
                    memcmp(rx + 8, tx_id, 12) == 0) {
                    /* Verify IPv6 XOR-MAPPED-ADDRESS (family 0x02) for [::1]:peer_port */
                    CHECK(rx[20] == 0x00u && rx[21] == 0x20u);
                    CHECK(rx[22] == 0x00u && rx[23] == 20u);
                    CHECK(rx[24] == 0x00u && rx[25] == 0x02u);
                    uint16_t xport = (uint16_t)(((uint16_t)rx[26] << 8) | rx[27]);
                    CHECK((uint16_t)(xport ^ 0x2112u) == peer_port);
                    uint8_t mask[16] = {0x21u, 0x12u, 0xA4u, 0x42u};
                    memcpy(mask + 4u, tx_id, 12u);
                    uint8_t dec[16];
                    for (size_t i = 0; i < 16u; i++) {
                        dec[i] = (uint8_t)(rx[28u + i] ^ mask[i]);
                    }
                    CHECK(memcmp(dec, in6addr_loopback.s6_addr, 16u) == 0);
                    saw_ipv6_stun_resp = 1;
                } else if (k == TAILRTC_PKT_DTLS && !peer_dtls_done) {
                    int r = tailrtc_dtls_feed_packet(peer_dtls, rx, (size_t)n, &peer_keys);
                    CHECK(r >= 0);
                    if (r == 1) peer_dtls_done = 1;
                }
            }
        }
        if (dtls_kicked && !peer_dtls_done) {
            int r = tailrtc_dtls_tick(peer_dtls, &peer_keys);
            CHECK(r >= 0);
            if (r == 1) peer_dtls_done = 1;
        }
    }

    CHECK(saw_ipv6_stun_resp == 1);
    CHECK(peer_dtls_done == 1);
    CHECK(atomic_load(&cb_state.connected_count) == 1);

    /* Send an H.264 IDR frame over IPv6 and verify peer receives & SRTP-unprotects it */
    tailrtc_srtp_t *peer_srtp = tailrtc_srtp_create(&peer_keys);
    CHECK(peer_srtp != NULL);

    uint8_t sps[8] = {0x67, 0x64, 0x00, 0x32, 0xAC, 0xD9, 0x40, 0x50};
    uint8_t pps[4] = {0x68, 0xEB, 0xEC, 0xB2};
    uint8_t avcc[4 + 64];
    avcc[0] = 0; avcc[1] = 0; avcc[2] = 0; avcc[3] = 64;
    avcc[4] = 0x65;
    memset(avcc + 5, 0xCD, 63);
    tailrtc_video_frame_t vf = {0};
    vf.codec = TAILRTC_CODEC_H264;
    vf.data = avcc;
    vf.len = sizeof(avcc);
    vf.is_avcc = 1;
    vf.rtp_timestamp_90khz = 90000;
    vf.is_keyframe = 1;
    vf.sps = sps;
    vf.sps_len = sizeof(sps);
    vf.pps = pps;
    vf.pps_len = sizeof(pps);
    CHECK(tailrtc_send_video_frame_ex(rtc, &vf) == 2);

    int rtp_received = 0;
    deadline = tailrtc_now_ms() + 2000ULL;
    while (tailrtc_now_ms() < deadline && rtp_received < 2) {
        if (test_poll_read(peer_sock, 10)) {
            uint8_t rx[2048];
            for (;;) {
                ssize_t n = tailrtc_recvfrom(peer_sock, rx, sizeof(rx), 0, NULL, NULL);
                if (n <= 0) break;
                if (tailrtc_demux_packet(rx, (size_t)n) == TAILRTC_PKT_RTP) {
                    int rlen = (int)n;
                    CHECK(tailrtc_srtp_unprotect_rtp(peer_srtp, rx, &rlen) == 0);
                    CHECK(rlen > 12);
                    rtp_received++;
                }
            }
        }
    }
    CHECK(rtp_received == 2);

    tailrtc_destroy(rtc);
    tailrtc_srtp_destroy(peer_srtp);
    tailrtc_dtls_destroy(peer_dtls);
    tailrtc_sock_close(peer_sock);
}

void run_tailscale_only_rejection_scenario(void)
{
    session_cb_state_t cb_state;
    memset(&cb_state, 0, sizeof(cb_state));
    atomic_init(&cb_state.connected_count, 0);
    atomic_init(&cb_state.disconnected_count, 0);

    tailrtc_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.user_data = &cb_state;
    cfg.on_connected = on_connected_cb;
    cfg.on_disconnected = on_disconnected_cb;
    cfg.tailscale_only = 1;

    tailrtc_t *rtc = tailrtc_create(&cfg);
    CHECK(rtc != NULL);

    uint16_t server_port = tailrtc_local_port(rtc);
    CHECK(server_port > 0);

    uint16_t peer4_port = 0;
    tailrtc_sock_t peer4_sock = make_loopback_udp_sock(&peer4_port);
    uint16_t peer6_port = 0;
    tailrtc_sock_t peer6_sock = make_loopback_udp6_sock(&peer6_port);

    tailrtc_dtls_t *peer_dtls = tailrtc_dtls_create();
    CHECK(peer_dtls != NULL);

    const char *peer_ufrag = "lanufrag";
    const char *peer_pwd = "lanpassword1234567890123";
    char offer_sdp[2048];
    int olen = snprintf(
        offer_sdp, sizeof(offer_sdp),
        "v=0\r\n"
        "o=- 4001 2 IN IP4 127.0.0.1\r\n"
        "s=-\r\n"
        "t=0 0\r\n"
        "a=group:BUNDLE 0\r\n"
        "m=video 9 UDP/TLS/RTP/SAVPF 104\r\n"
        "c=IN IP4 127.0.0.1\r\n"
        "a=candidate:1 1 udp 2122260223 127.0.0.1 %u typ host generation 0\r\n"
        "a=candidate:2 1 udp 2122259967 ::1 %u typ host generation 0\r\n"
        "a=candidate:3 1 udp 2122259711 192.168.1.50 55555 typ host generation 0\r\n"
        "a=candidate:4 1 udp 2122259455 fd00::1 55556 typ host generation 0\r\n"
        "a=ice-ufrag:%s\r\n"
        "a=ice-pwd:%s\r\n"
        "a=fingerprint:sha-256 %s\r\n"
        "a=setup:active\r\n"
        "a=mid:0\r\n"
        "a=recvonly\r\n"
        "a=rtcp-mux\r\n"
        "a=rtpmap:104 H264/90000\r\n"
        "a=fmtp:104 level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=640032\r\n",
        (unsigned)peer4_port, (unsigned)peer6_port, peer_ufrag, peer_pwd, tailrtc_dtls_fingerprint(peer_dtls));
    CHECK(olen > 0 && (size_t)olen < sizeof(offer_sdp));

    const char *host_ips[] = {"100.64.0.1", "fd7a:115c:a1e0::1"};
    char answer_sdp[4096];
    CHECK(tailrtc_handle_offer(rtc, offer_sdp, host_ips, 2, answer_sdp, sizeof(answer_sdp)) == 0);

    char srv_ufrag[64], srv_pwd[128];
    CHECK(parse_answer_field(answer_sdp, "a=ice-ufrag:", srv_ufrag, sizeof(srv_ufrag)) == 0);
    CHECK(parse_answer_field(answer_sdp, "a=ice-pwd:", srv_pwd, sizeof(srv_pwd)) == 0);

    /* Wait 120 ms (> 2x 50 ms STUN check interval) and verify no outbound STUN check hits 127.0.0.1 or ::1 */
    test_usleep(120000);
    uint8_t rx[2048];
    CHECK(tailrtc_recvfrom(peer4_sock, rx, sizeof(rx), 0, NULL, NULL) < 0);
    CHECK(tailrtc_recvfrom(peer6_sock, rx, sizeof(rx), 0, NULL, NULL) < 0);

    /* Send valid authenticated STUN Binding Requests from 127.0.0.1 and ::1 -> MUST be dropped */
    const uint8_t tx4[12] = {1, 3, 5, 7, 9, 11, 13, 15, 17, 19, 21, 23};
    const uint8_t tx6[12] = {2, 4, 6, 8, 10, 12, 14, 16, 18, 20, 22, 24};
    uint8_t req4[256], req6[256];
    int len4 = tailrtc_stun_build_binding_request(srv_ufrag, peer_ufrag, srv_pwd, 1ULL, tx4, req4, sizeof(req4));
    int len6 = tailrtc_stun_build_binding_request(srv_ufrag, peer_ufrag, srv_pwd, 2ULL, tx6, req6, sizeof(req6));
    CHECK(len4 > 20 && len6 > 20);

    struct sockaddr_in srv4;
    memset(&srv4, 0, sizeof(srv4));
    srv4.sin_family = AF_INET;
    srv4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    srv4.sin_port = htons(server_port);
    CHECK(tailrtc_sendto(peer4_sock, req4, (size_t)len4, 0, (const struct sockaddr *)&srv4, sizeof(srv4)) == len4);

    struct sockaddr_in6 srv6;
    memset(&srv6, 0, sizeof(srv6));
    srv6.sin6_family = AF_INET6;
    srv6.sin6_addr = in6addr_loopback;
    srv6.sin6_port = htons(server_port);
    CHECK(tailrtc_sendto(peer6_sock, req6, (size_t)len6, 0, (const struct sockaddr *)&srv6, sizeof(srv6)) == len6);

    test_usleep(120000);
    CHECK(tailrtc_recvfrom(peer4_sock, rx, sizeof(rx), 0, NULL, NULL) < 0);
    CHECK(tailrtc_recvfrom(peer6_sock, rx, sizeof(rx), 0, NULL, NULL) < 0);

    tailrtc_stats_t st;
    tailrtc_get_stats(rtc, &st);
    CHECK(st.ice_connected == 0);
    CHECK(st.dtls_connected == 0);
    CHECK(st.connected == 0);
    CHECK(atomic_load(&cb_state.connected_count) == 0);

    tailrtc_destroy(rtc);
    tailrtc_dtls_destroy(peer_dtls);
    tailrtc_sock_close(peer4_sock);
    tailrtc_sock_close(peer6_sock);
}

void run_h265_main10_negotiation_scenario(void)
{
    const char *host_ips[] = {"127.0.0.1"};
    char answer_sdp[4096];
    tailrtc_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));

    const char *dual_offer =
        "v=0\r\n"
        "o=- 6001 2 IN IP4 127.0.0.1\r\n"
        "s=-\r\n"
        "t=0 0\r\n"
        "a=group:BUNDLE 0\r\n"
        "m=video 9 UDP/TLS/RTP/SAVPF 114 115 116 117 104\r\n"
        "c=IN IP4 127.0.0.1\r\n"
        "a=ice-ufrag:m10ufrag\r\n"
        "a=ice-pwd:m10password1234567890123\r\n"
        "a=fingerprint:sha-256 11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00\r\n"
        "a=setup:active\r\n"
        "a=mid:0\r\n"
        "a=recvonly\r\n"
        "a=rtcp-mux\r\n"
        "a=rtpmap:114 H265/90000\r\n"
        "a=fmtp:114 level-id=120;profile-id=1;tier-flag=0;tx-mode=SRST\r\n"
        "a=rtpmap:115 rtx/90000\r\n"
        "a=fmtp:115 apt=114\r\n"
        "a=rtpmap:116 H265/90000\r\n"
        "a=fmtp:116 level-id=120;profile-id=2;tier-flag=0;tx-mode=SRST\r\n"
        "a=rtpmap:117 rtx/90000\r\n"
        "a=fmtp:117 apt=116\r\n"
        "a=rtpmap:104 H264/90000\r\n"
        "a=fmtp:104 packetization-mode=1;profile-level-id=640032\r\n";

    tailrtc_t *rtc_dual = tailrtc_create(&cfg);
    CHECK(rtc_dual != NULL);
    tailrtc_set_preferred_codec(rtc_dual, "H265");
    tailrtc_set_prefer_h265_main10(rtc_dual, 1);
    CHECK(tailrtc_handle_offer(rtc_dual, dual_offer, host_ips, 1, answer_sdp, sizeof(answer_sdp)) == 0);
    tailrtc_stats_t st;
    tailrtc_get_stats(rtc_dual, &st);
    CHECK(st.negotiated_h265_profile_id == 2);
    CHECK(strstr(answer_sdp, "profile-id=2") != NULL);
    tailrtc_destroy(rtc_dual);

    const char *main_only_offer =
        "v=0\r\n"
        "o=- 6002 2 IN IP4 127.0.0.1\r\n"
        "s=-\r\n"
        "t=0 0\r\n"
        "a=group:BUNDLE 0\r\n"
        "m=video 9 UDP/TLS/RTP/SAVPF 114 104\r\n"
        "c=IN IP4 127.0.0.1\r\n"
        "a=ice-ufrag:m08ufrag\r\n"
        "a=ice-pwd:m08password1234567890123\r\n"
        "a=fingerprint:sha-256 11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00\r\n"
        "a=setup:active\r\n"
        "a=mid:0\r\n"
        "a=recvonly\r\n"
        "a=rtcp-mux\r\n"
        "a=rtpmap:114 H265/90000\r\n"
        "a=fmtp:114 level-id=120;profile-id=1;tier-flag=0;tx-mode=SRST\r\n"
        "a=rtpmap:104 H264/90000\r\n"
        "a=fmtp:104 packetization-mode=1;profile-level-id=640032\r\n";

    tailrtc_t *rtc_main = tailrtc_create(&cfg);
    CHECK(rtc_main != NULL);
    tailrtc_set_preferred_codec(rtc_main, "H265");
    tailrtc_set_prefer_h265_main10(rtc_main, 1);
    CHECK(tailrtc_handle_offer(rtc_main, main_only_offer, host_ips, 1, answer_sdp, sizeof(answer_sdp)) == 0);
    tailrtc_get_stats(rtc_main, &st);
    CHECK(st.negotiated_h265_profile_id == 1);
    CHECK(strstr(answer_sdp, "profile-id=1") != NULL);
    tailrtc_destroy(rtc_main);
}

void run_ipv4_only_socket_candidate_filter_scenario(void)
{
    const char *dual_ips[] = {"100.64.0.10", "fd7a:115c:a1e0::10"};
    const char *v6_only_ips[] = {"fd7a:115c:a1e0::10"};
    char answer_sdp[4096];
    tailrtc_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));

    const char *offer =
        "v=0\r\n"
        "o=- 6003 2 IN IP4 127.0.0.1\r\n"
        "s=-\r\n"
        "t=0 0\r\n"
        "a=group:BUNDLE 0\r\n"
        "m=video 9 UDP/TLS/RTP/SAVPF 104\r\n"
        "c=IN IP4 127.0.0.1\r\n"
        "a=ice-ufrag:candufrag\r\n"
        "a=ice-pwd:candpassword123456789012\r\n"
        "a=fingerprint:sha-256 11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00\r\n"
        "a=setup:active\r\n"
        "a=mid:0\r\n"
        "a=recvonly\r\n"
        "a=rtcp-mux\r\n"
        "a=rtpmap:104 H264/90000\r\n"
        "a=fmtp:104 packetization-mode=1;profile-level-id=640032\r\n";

    /* Dual-stack socket emits both IPv4 and IPv6 candidates with IPv4 first. */
    tailrtc_t *rtc_dual = tailrtc_create(&cfg);
    CHECK(rtc_dual != NULL);
    if (rtc_dual->is_dual_stack) {
        CHECK(tailrtc_handle_offer(rtc_dual, offer, dual_ips, 2, answer_sdp, sizeof(answer_sdp)) == 0);
        const char *c4 = strstr(answer_sdp, "c=IN IP4 100.64.0.10");
        const char *cand4 = strstr(answer_sdp, "100.64.0.10 ");
        const char *cand6 = strstr(answer_sdp, "fd7a:115c:a1e0::10 ");
        CHECK(c4 != NULL && cand4 != NULL && cand6 != NULL);
        CHECK(cand4 < cand6);
    }
    tailrtc_destroy(rtc_dual);

    /* IPv4-only fallback socket strips IPv6 candidates from the answer. */
    tailrtc_t *rtc_v4 = tailrtc_create(&cfg);
    CHECK(rtc_v4 != NULL);
    rtc_v4->is_dual_stack = 0;
    CHECK(tailrtc_handle_offer(rtc_v4, offer, dual_ips, 2, answer_sdp, sizeof(answer_sdp)) == 0);
    CHECK(strstr(answer_sdp, "100.64.0.10 ") != NULL);
    CHECK(strstr(answer_sdp, "fd7a:115c:a1e0::10") == NULL);
    tailrtc_destroy(rtc_v4);

    /* IPv4-only fallback socket fails cleanly when given only IPv6 candidates. */
    tailrtc_t *rtc_v6_fail = tailrtc_create(&cfg);
    CHECK(rtc_v6_fail != NULL);
    rtc_v6_fail->is_dual_stack = 0;
    CHECK(tailrtc_handle_offer(rtc_v6_fail, offer, v6_only_ips, 1, answer_sdp, sizeof(answer_sdp)) != 0);
    tailrtc_destroy(rtc_v6_fail);
}

static int build_stun_use_candidate_pkt(const char *remote_ufrag,
                                        const char *local_ufrag,
                                        const char *remote_pwd,
                                        uint64_t tie_breaker,
                                        const uint8_t tx_id[12],
                                        uint8_t *out,
                                        size_t cap)
{
    char uname[256];
    size_t rlen = strlen(remote_ufrag);
    size_t llen = strlen(local_ufrag);
    CHECK(rlen + 1u + llen < sizeof(uname));
    memcpy(uname, remote_ufrag, rlen);
    uname[rlen] = ':';
    memcpy(uname + rlen + 1u, local_ufrag, llen);
    size_t ulen = rlen + 1u + llen;
    size_t upad = (ulen + 3u) & ~3u;

    size_t mi_off = 20u + 4u + upad + 8u + 12u + 4u;
    size_t total = mi_off + 24u + 8u;
    CHECK(total <= cap);

    memset(out, 0, total);
    tailrtc_wr_be16(out + 0, 0x0001u);
    tailrtc_wr_be16(out + 2, (uint16_t)(mi_off - 20u + 24u));
    tailrtc_wr_be32(out + 4, 0x2112A442u);
    memcpy(out + 8, tx_id, 12u);

    size_t pos = 20u;
    tailrtc_wr_be16(out + pos, 0x0006u);
    tailrtc_wr_be16(out + pos + 2u, (uint16_t)ulen);
    memcpy(out + pos + 4u, uname, ulen);
    pos += 4u + upad;

    tailrtc_wr_be16(out + pos, 0x0024u);
    tailrtc_wr_be16(out + pos + 2u, 4u);
    tailrtc_wr_be32(out + pos + 4u, 0x6E0001FFu);
    pos += 8u;

    tailrtc_wr_be16(out + pos, 0x802Au);
    tailrtc_wr_be16(out + pos + 2u, 8u);
    tailrtc_wr_be32(out + pos + 4u, (uint32_t)(tie_breaker >> 32));
    tailrtc_wr_be32(out + pos + 8u, (uint32_t)(tie_breaker & 0xFFFFFFFFu));
    pos += 12u;

    tailrtc_wr_be16(out + pos, 0x0025u);
    tailrtc_wr_be16(out + pos + 2u, 0u);
    pos += 4u;

    uint8_t mi[20];
    CHECK(tailrtc_hmac_sha1((const uint8_t *)remote_pwd, strlen(remote_pwd), out, pos, mi) == 0);
    tailrtc_wr_be16(out + pos, 0x0008u);
    tailrtc_wr_be16(out + pos + 2u, 20u);
    memcpy(out + pos + 4u, mi, 20u);
    pos += 24u;

    tailrtc_wr_be16(out + 2u, (uint16_t)(total - 20u));
    uint32_t fp = tailrtc_crc32(out, pos) ^ 0x5354554Eu;
    tailrtc_wr_be16(out + pos, 0x8028u);
    tailrtc_wr_be16(out + pos + 2u, 4u);
    tailrtc_wr_be32(out + pos + 4u, fp);
    return (int)total;
}

static struct sockaddr_storage make_test_ss(const char *ip, uint16_t port)
{
    struct sockaddr_storage ss;
    memset(&ss, 0, sizeof(ss));
    struct in_addr a4;
    struct in6_addr a6;
    if (inet_pton(AF_INET, ip, &a4) == 1) {
        struct sockaddr_in *s4 = (struct sockaddr_in *)&ss;
        s4->sin_family = AF_INET;
        s4->sin_addr = a4;
        s4->sin_port = htons(port);
    } else {
        CHECK(inet_pton(AF_INET6, ip, &a6) == 1);
        struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&ss;
        s6->sin6_family = AF_INET6;
        s6->sin6_addr = a6;
        s6->sin6_port = htons(port);
    }
    return ss;
}

void run_allowed_peer_ip_scenario(void)
{
    /* Part 1: Normalization unit checks (IPv4 <-> ::ffff:a.b.c.d, IPv6, clear, invalid fail-closed) */
    {
        tailrtc_config_t cfg;
        memset(&cfg, 0, sizeof(cfg));
        tailrtc_t *rtc = tailrtc_create(&cfg);
        CHECK(rtc != NULL);

        struct sockaddr_storage v4_ok = make_test_ss("100.64.1.2", 40000);
        struct sockaddr_storage v4_mapped_ok = make_test_ss("::ffff:100.64.1.2", 40001);
        struct sockaddr_storage v4_other = make_test_ss("100.64.1.3", 40000);
        struct sockaddr_storage v4_mapped_other = make_test_ss("::ffff:100.64.1.3", 40000);
        struct sockaddr_storage v6_ok = make_test_ss("fd7a:115c:a1e0::2", 40000);
        struct sockaddr_storage v6_other = make_test_ss("fd7a:115c:a1e0::3", 40000);

        tailrtc_set_allowed_peer_ip(rtc, "100.64.1.2");
        CHECK(tailrtc_is_allowed_peer_sockaddr(rtc, &v4_ok) == 1);
        CHECK(tailrtc_is_allowed_peer_sockaddr(rtc, &v4_mapped_ok) == 1);
        CHECK(tailrtc_is_allowed_peer_sockaddr(rtc, &v4_other) == 0);
        CHECK(tailrtc_is_allowed_peer_sockaddr(rtc, &v4_mapped_other) == 0);
        CHECK(tailrtc_is_allowed_peer_sockaddr(rtc, &v6_ok) == 0);

        tailrtc_set_allowed_peer_ip(rtc, "::ffff:100.64.1.2");
        CHECK(tailrtc_is_allowed_peer_sockaddr(rtc, &v4_ok) == 1);
        CHECK(tailrtc_is_allowed_peer_sockaddr(rtc, &v4_mapped_ok) == 1);
        CHECK(tailrtc_is_allowed_peer_sockaddr(rtc, &v4_other) == 0);

        tailrtc_set_allowed_peer_ip(rtc, "fd7a:115c:a1e0:0:0:0:0:2");
        CHECK(tailrtc_is_allowed_peer_sockaddr(rtc, &v6_ok) == 1);
        CHECK(tailrtc_is_allowed_peer_sockaddr(rtc, &v6_other) == 0);
        CHECK(tailrtc_is_allowed_peer_sockaddr(rtc, &v4_ok) == 0);

        tailrtc_set_allowed_peer_ip(rtc, "not-a-valid-ip");
        CHECK(tailrtc_is_allowed_peer_sockaddr(rtc, &v4_ok) == 0);
        CHECK(tailrtc_is_allowed_peer_sockaddr(rtc, &v6_ok) == 0);

        tailrtc_set_allowed_peer_ip(rtc, "");
        CHECK(tailrtc_is_allowed_peer_sockaddr(rtc, &v4_ok) == 1);
        CHECK(tailrtc_is_allowed_peer_sockaddr(rtc, &v6_ok) == 1);

        tailrtc_set_allowed_peer_ip(rtc, "100.64.1.2");
        tailrtc_set_allowed_peer_ip(rtc, NULL);
        CHECK(tailrtc_is_allowed_peer_sockaddr(rtc, &v6_other) == 1);

        tailrtc_destroy(rtc);
    }

    /* Part 2: Live session with allowed_peer_ip="::ffff:127.0.0.1":
     * - Drops packets from ::1 (disallowed IP)
     * - Accepts ICE+DTLS+SRTP from 127.0.0.1:p1 (v4-mapped normalized match)
     * - Blocks post-DTLS migration to ::1 (different IP)
     * - Allows post-DTLS port migration to 127.0.0.1:p2 (same IP) after return-routability */
    {
        session_cb_state_t cb_state;
        memset(&cb_state, 0, sizeof(cb_state));
        atomic_init(&cb_state.connected_count, 0);
        atomic_init(&cb_state.disconnected_count, 0);

        tailrtc_config_t cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.user_data = &cb_state;
        cfg.on_connected = on_connected_cb;
        cfg.on_disconnected = on_disconnected_cb;
        cfg.tailscale_only = 0;

        tailrtc_t *rtc = tailrtc_create(&cfg);
        CHECK(rtc != NULL);
        tailrtc_set_allowed_peer_ip(rtc, "::ffff:127.0.0.1");

        uint16_t server_port = tailrtc_local_port(rtc);
        uint16_t peer1_port = 0, peer2_port = 0, peer6_port = 0;
        tailrtc_sock_t peer1_sock = make_loopback_udp_sock(&peer1_port);
        tailrtc_sock_t peer2_sock = make_loopback_udp_sock(&peer2_port);
        tailrtc_sock_t peer6_sock = make_loopback_udp6_sock(&peer6_port);

        tailrtc_dtls_t *peer_dtls = tailrtc_dtls_create();
        CHECK(peer_dtls != NULL);

        const char *peer_ufrag = "pinufrag";
        const char *peer_pwd = "pinpassword1234567890123";
        char offer_sdp[2048];
        int olen = snprintf(
            offer_sdp, sizeof(offer_sdp),
            "v=0\r\n"
            "o=- 7001 2 IN IP4 127.0.0.1\r\n"
            "s=-\r\n"
            "t=0 0\r\n"
            "a=group:BUNDLE 0\r\n"
            "m=video 9 UDP/TLS/RTP/SAVPF 104\r\n"
            "c=IN IP4 127.0.0.1\r\n"
            "a=candidate:1 1 udp 2122260223 ::1 %u typ host generation 0\r\n"
            "a=candidate:2 1 udp 2122259967 127.0.0.1 %u typ host generation 0\r\n"
            "a=ice-ufrag:%s\r\n"
            "a=ice-pwd:%s\r\n"
            "a=fingerprint:sha-256 %s\r\n"
            "a=setup:active\r\n"
            "a=mid:0\r\n"
            "a=recvonly\r\n"
            "a=rtcp-mux\r\n"
            "a=rtpmap:104 H264/90000\r\n"
            "a=fmtp:104 level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=640032\r\n",
            (unsigned)peer6_port, (unsigned)peer1_port, peer_ufrag, peer_pwd,
            tailrtc_dtls_fingerprint(peer_dtls));
        CHECK(olen > 0 && (size_t)olen < sizeof(offer_sdp));

        const char *host_ips[] = {"127.0.0.1", "::1"};
        char answer_sdp[4096];
        CHECK(tailrtc_handle_offer(rtc, offer_sdp, host_ips, 2, answer_sdp, sizeof(answer_sdp)) == 0);
        CHECK(rtc->remote_candidate_count == 1u);

        char srv_ufrag[64], srv_pwd[128], srv_fp[128];
        CHECK(parse_answer_field(answer_sdp, "a=ice-ufrag:", srv_ufrag, sizeof(srv_ufrag)) == 0);
        CHECK(parse_answer_field(answer_sdp, "a=ice-pwd:", srv_pwd, sizeof(srv_pwd)) == 0);
        CHECK(parse_answer_field(answer_sdp, "a=fingerprint:sha-256 ", srv_fp, sizeof(srv_fp)) == 0);

        /* Authenticated STUN from ::1 MUST be dropped (does not match allowed_peer_ip 127.0.0.1) */
        if (rtc->is_dual_stack) {
            const uint8_t tx6[12] = {0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6A, 0x6B, 0x6C};
            uint8_t req6[256];
            int len6 = build_stun_use_candidate_pkt(srv_ufrag, peer_ufrag, srv_pwd, 11ULL, tx6, req6, sizeof(req6));
            struct sockaddr_in6 srv6;
            memset(&srv6, 0, sizeof(srv6));
            srv6.sin6_family = AF_INET6;
            srv6.sin6_addr = in6addr_loopback;
            srv6.sin6_port = htons(server_port);
            CHECK(tailrtc_sendto(peer6_sock, req6, (size_t)len6, 0,
                                 (const struct sockaddr *)&srv6, sizeof(srv6)) == len6);
            test_usleep(80000);
            uint8_t rx_tmp[256];
            CHECK(tailrtc_recvfrom(peer6_sock, rx_tmp, sizeof(rx_tmp), 0, NULL, NULL) < 0);
            tailrtc_stats_t st0;
            tailrtc_get_stats(rtc, &st0);
            CHECK(st0.ice_connected == 0);
        }

        /* Establish ICE + DTLS from allowed IP 127.0.0.1:peer1_port */
        peer_udp_ctx_t pctx;
        tailrtc_srtp_keys_t peer_keys;
        const uint8_t tx4[12] = {0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4A, 0x4B, 0x4C};
        establish_peer_ice_dtls(rtc, &cb_state, peer_dtls, &pctx, peer1_sock, server_port,
                                srv_ufrag, srv_pwd, srv_fp, peer_ufrag, 22ULL, tx4, &peer_keys);

        /* Attempt post-DTLS migration to ::1 (different IP) -> MUST be rejected */
        if (rtc->is_dual_stack) {
            const uint8_t tx_mig6[12] = {0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7A, 0x7B, 0x7C};
            uint8_t req6[256];
            int len6 = build_stun_use_candidate_pkt(srv_ufrag, peer_ufrag, srv_pwd, 33ULL, tx_mig6, req6, sizeof(req6));
            struct sockaddr_in6 srv6;
            memset(&srv6, 0, sizeof(srv6));
            srv6.sin6_family = AF_INET6;
            srv6.sin6_addr = in6addr_loopback;
            srv6.sin6_port = htons(server_port);
            CHECK(tailrtc_sendto(peer6_sock, req6, (size_t)len6, 0,
                                 (const struct sockaddr *)&srv6, sizeof(srv6)) == len6);
            test_usleep(60000);
            uint8_t rx_tmp[256];
            CHECK(tailrtc_recvfrom(peer6_sock, rx_tmp, sizeof(rx_tmp), 0, NULL, NULL) < 0);
        }

        /* Post-DTLS port migration on SAME IP (127.0.0.1:peer2_port) -> MUST pass after return-routability */
        const uint8_t tx_mig4[12] = {0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8A, 0x8B, 0x8C};
        uint8_t req2[256];
        int len2 = build_stun_use_candidate_pkt(srv_ufrag, peer_ufrag, srv_pwd, 44ULL, tx_mig4, req2, sizeof(req2));
        CHECK(tailrtc_sendto(peer2_sock, req2, (size_t)len2, 0,
                             (const struct sockaddr *)&pctx.server_addr, sizeof(pctx.server_addr)) == len2);

        int replied_check = 0;
        uint64_t deadline = tailrtc_now_ms() + 2000ULL;
        while (tailrtc_now_ms() < deadline && !replied_check) {
            if (!test_poll_read(peer2_sock, 10)) continue;
            uint8_t rx[2048];
            for (;;) {
                struct sockaddr_storage from;
                socklen_t flen = sizeof(from);
                ssize_t n = tailrtc_recvfrom(peer2_sock, rx, sizeof(rx), 0, (struct sockaddr *)&from, &flen);
                if (n <= 0) break;
                if (tailrtc_demux_packet(rx, (size_t)n) == TAILRTC_PKT_STUN && n >= 20 &&
                    rx[0] == 0x00u && rx[1] == 0x01u) {
                    uint8_t resp[128];
                    int is_req = 0, use_c = 0, is_resp = 0, m_idx = -1, err = 0;
                    int rlen = tailrtc_stun_handle_packet(
                        rx, (size_t)n, (const struct sockaddr *)&from,
                        peer_ufrag, peer_pwd, srv_ufrag, srv_pwd,
                        NULL, 0, resp, sizeof(resp),
                        &is_req, &use_c, &is_resp, &m_idx, &err);
                    CHECK(rlen > 0 && is_req == 1);
                    CHECK(tailrtc_sendto(peer2_sock, resp, (size_t)rlen, 0,
                                         (const struct sockaddr *)&pctx.server_addr, sizeof(pctx.server_addr)) == rlen);
                    replied_check = 1;
                    break;
                }
            }
        }
        CHECK(replied_check == 1);
        test_usleep(30000);

        /* Verify SRTP video now arrives on peer2_sock (migrated port on same IP) */
        tailrtc_srtp_t *peer_srtp = tailrtc_srtp_create(&peer_keys);
        CHECK(peer_srtp != NULL);
        uint8_t sps[8] = {0x67, 0x64, 0x00, 0x32, 0xAC, 0xD9, 0x40, 0x50};
        uint8_t pps[4] = {0x68, 0xEB, 0xEC, 0xB2};
        uint8_t avcc[4 + 64];
        avcc[0] = 0; avcc[1] = 0; avcc[2] = 0; avcc[3] = 64;
        avcc[4] = 0x65;
        memset(avcc + 5, 0xEF, 63);
        tailrtc_video_frame_t vf = {0};
        vf.codec = TAILRTC_CODEC_H264;
        vf.data = avcc;
        vf.len = sizeof(avcc);
        vf.is_avcc = 1;
        vf.rtp_timestamp_90khz = 90000;
        vf.is_keyframe = 1;
        vf.sps = sps;
        vf.sps_len = sizeof(sps);
        vf.pps = pps;
        vf.pps_len = sizeof(pps);
        CHECK(tailrtc_send_video_frame_ex(rtc, &vf) == 2);

        int rtp_on_peer2 = 0;
        deadline = tailrtc_now_ms() + 2000ULL;
        while (tailrtc_now_ms() < deadline && rtp_on_peer2 < 2) {
            if (!test_poll_read(peer2_sock, 10)) continue;
            uint8_t rx[2048];
            for (;;) {
                ssize_t n = tailrtc_recvfrom(peer2_sock, rx, sizeof(rx), 0, NULL, NULL);
                if (n <= 0) break;
                if (tailrtc_demux_packet(rx, (size_t)n) == TAILRTC_PKT_RTP) {
                    int rlen = (int)n;
                    CHECK(tailrtc_srtp_unprotect_rtp(peer_srtp, rx, &rlen) == 0);
                    rtp_on_peer2++;
                }
            }
        }
        CHECK(rtp_on_peer2 == 2);

        tailrtc_destroy(rtc);
        tailrtc_srtp_destroy(peer_srtp);
        tailrtc_dtls_destroy(peer_dtls);
        tailrtc_sock_close(peer1_sock);
        tailrtc_sock_close(peer2_sock);
        tailrtc_sock_close(peer6_sock);
    }
}

void run_local_bind_and_pktinfo_scenario(void)
{
    /* Part 1: Specific IP rebinding updates local_port, binds non-wildcard IP, and emits updated port in SDP */
    {
        tailrtc_config_t cfg;
        memset(&cfg, 0, sizeof(cfg));
        tailrtc_t *rtc = tailrtc_create(&cfg);
        CHECK(rtc != NULL);

        tailrtc_ip_addr_t ip4;
        CHECK(tailrtc_parse_ip_addr("127.0.0.1", &ip4) == 0);
        CHECK(tailrtc_rebind_socket_to_ip(rtc, &ip4) == 0);
        CHECK(rtc->bound_specific_ip == 1);
        CHECK(rtc->is_dual_stack == 0 && rtc->is_ipv6_only == 0);
        uint16_t bound_port = tailrtc_local_port(rtc);
        CHECK(bound_port > 0);

        struct sockaddr_in actual;
        socklen_t alen = sizeof(actual);
        CHECK(getsockname(rtc->sock, (struct sockaddr *)&actual, &alen) == 0);
        CHECK(actual.sin_family == AF_INET);
        CHECK(actual.sin_addr.s_addr == htonl(INADDR_LOOPBACK));
        CHECK(ntohs(actual.sin_port) == bound_port);

        const char *offer =
            "v=0\r\n"
            "o=- 8001 2 IN IP4 127.0.0.1\r\n"
            "s=-\r\n"
            "t=0 0\r\n"
            "a=group:BUNDLE 0\r\n"
            "m=video 9 UDP/TLS/RTP/SAVPF 104\r\n"
            "c=IN IP4 127.0.0.1\r\n"
            "a=ice-ufrag:bindufrg\r\n"
            "a=ice-pwd:bindpassword123456789012\r\n"
            "a=fingerprint:sha-256 11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00\r\n"
            "a=setup:active\r\n"
            "a=mid:0\r\n"
            "a=recvonly\r\n"
            "a=rtcp-mux\r\n"
            "a=rtpmap:104 H264/90000\r\n"
            "a=fmtp:104 packetization-mode=1;profile-level-id=640032\r\n";

        const char *host_ips[] = {"127.0.0.1", "::1"};
        char answer_sdp[4096];
        CHECK(tailrtc_handle_offer(rtc, offer, host_ips, 2, answer_sdp, sizeof(answer_sdp)) == 0);
        char expected_cand[64];
        snprintf(expected_cand, sizeof(expected_cand), " 127.0.0.1 %u typ host", (unsigned)bound_port);
        CHECK(strstr(answer_sdp, expected_cand) != NULL);
        CHECK(strstr(answer_sdp, " ::1 ") == NULL);
        tailrtc_destroy(rtc);
    }

    /* Part 2: IPv6-only specific rebind ([::1]) works end-to-end with IPV6_V6ONLY=1 */
    {
        session_cb_state_t cb_state;
        memset(&cb_state, 0, sizeof(cb_state));
        atomic_init(&cb_state.connected_count, 0);
        atomic_init(&cb_state.disconnected_count, 0);

        tailrtc_config_t cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.user_data = &cb_state;
        cfg.on_connected = on_connected_cb;
        cfg.on_disconnected = on_disconnected_cb;

        tailrtc_t *rtc = tailrtc_create(&cfg);
        CHECK(rtc != NULL);
        if (rtc->is_dual_stack) {
            tailrtc_ip_addr_t ip6;
            CHECK(tailrtc_parse_ip_addr("::1", &ip6) == 0);
            CHECK(tailrtc_rebind_socket_to_ip(rtc, &ip6) == 0);
            CHECK(rtc->bound_specific_ip == 1 && rtc->is_dual_stack == 0 && rtc->is_ipv6_only == 1);
            uint16_t bound_port = tailrtc_local_port(rtc);
            CHECK(bound_port > 0);

            uint16_t peer6_port = 0;
            tailrtc_sock_t peer6_sock = make_loopback_udp6_sock(&peer6_port);
            tailrtc_dtls_t *peer_dtls = tailrtc_dtls_create();
            CHECK(peer_dtls != NULL);

            const char *peer_ufrag = "v6binduf";
            const char *peer_pwd = "v6bindpassword1234567890";
            char offer_sdp[2048];
            int olen = snprintf(
                offer_sdp, sizeof(offer_sdp),
                "v=0\r\n"
                "o=- 8002 2 IN IP6 ::1\r\n"
                "s=-\r\n"
                "t=0 0\r\n"
                "a=group:BUNDLE 0\r\n"
                "m=video 9 UDP/TLS/RTP/SAVPF 104\r\n"
                "c=IN IP6 ::1\r\n"
                "a=candidate:1 1 udp 2122260223 ::1 %u typ host generation 0\r\n"
                "a=ice-ufrag:%s\r\n"
                "a=ice-pwd:%s\r\n"
                "a=fingerprint:sha-256 %s\r\n"
                "a=setup:active\r\n"
                "a=mid:0\r\n"
                "a=recvonly\r\n"
                "a=rtcp-mux\r\n"
                "a=rtpmap:104 H264/90000\r\n"
                "a=fmtp:104 level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=640032\r\n",
                (unsigned)peer6_port, peer_ufrag, peer_pwd, tailrtc_dtls_fingerprint(peer_dtls));
            CHECK(olen > 0 && (size_t)olen < sizeof(offer_sdp));

            const char *host_ips[] = {"127.0.0.1", "::1"};
            char answer_sdp[4096];
            CHECK(tailrtc_handle_offer(rtc, offer_sdp, host_ips, 2, answer_sdp, sizeof(answer_sdp)) == 0);
            CHECK(strstr(answer_sdp, " ::1 ") != NULL);
            CHECK(strstr(answer_sdp, " 127.0.0.1 ") == NULL);

            char srv_ufrag[64], srv_pwd[128], srv_fp[128];
            CHECK(parse_answer_field(answer_sdp, "a=ice-ufrag:", srv_ufrag, sizeof(srv_ufrag)) == 0);
            CHECK(parse_answer_field(answer_sdp, "a=ice-pwd:", srv_pwd, sizeof(srv_pwd)) == 0);
            CHECK(parse_answer_field(answer_sdp, "a=fingerprint:sha-256 ", srv_fp, sizeof(srv_fp)) == 0);

            peer_udp6_ctx_t pctx;
            memset(&pctx, 0, sizeof(pctx));
            pctx.sock = peer6_sock;
            pctx.server_addr.sin6_family = AF_INET6;
            pctx.server_addr.sin6_addr = in6addr_loopback;
            pctx.server_addr.sin6_port = htons(bound_port);

            const uint8_t tx[12] = {0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9A, 0x9B, 0x9C};
            uint8_t req[256];
            int rlen = tailrtc_stun_build_binding_request(srv_ufrag, peer_ufrag, srv_pwd, 55ULL, tx, req, sizeof(req));
            CHECK(tailrtc_sendto(peer6_sock, req, (size_t)rlen, 0,
                                 (const struct sockaddr *)&pctx.server_addr, sizeof(pctx.server_addr)) == rlen);
            uint64_t deadline = tailrtc_now_ms() + 2000ULL;
            int ice_ok = 0;
            while (tailrtc_now_ms() < deadline) {
                tailrtc_stats_t st;
                tailrtc_get_stats(rtc, &st);
                if (st.ice_connected) { ice_ok = 1; break; }
                test_usleep(5000);
            }
            CHECK(ice_ok == 1);

            tailrtc_dtls_destroy(peer_dtls);
            tailrtc_sock_close(peer6_sock);
        }
        tailrtc_destroy(rtc);
    }

    /* Part 3: Dual-stack IP_PKTINFO / IPV6_RECVPKTINFO local destination IP filtering */
    {
        session_cb_state_t cb_state;
        memset(&cb_state, 0, sizeof(cb_state));
        atomic_init(&cb_state.connected_count, 0);
        atomic_init(&cb_state.disconnected_count, 0);

        tailrtc_config_t cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.user_data = &cb_state;
        cfg.on_connected = on_connected_cb;
        cfg.on_disconnected = on_disconnected_cb;

        tailrtc_t *rtc = tailrtc_create(&cfg);
        CHECK(rtc != NULL);
        if (rtc->is_dual_stack) {
            /* Restrict local destination IP to 127.0.0.1 ONLY on a dual-stack wildcard socket:
             * packets sent to [::1]:port must be DROPPED; packets sent to 127.0.0.1:port must SUCCEED. */
            tailrtc_ip_addr_t allow_v4;
            CHECK(tailrtc_parse_ip_addr("127.0.0.1", &allow_v4) == 0);
            CHECK(tailrtc_enable_local_dest_ip_filter(rtc, &allow_v4, 1u) == 0);

            uint16_t server_port = tailrtc_local_port(rtc);
            uint16_t peer4_port = 0, peer6_port = 0;
            tailrtc_sock_t peer4_sock = make_loopback_udp_sock(&peer4_port);
            tailrtc_sock_t peer6_sock = make_loopback_udp6_sock(&peer6_port);
            tailrtc_dtls_t *peer_dtls = tailrtc_dtls_create();
            CHECK(peer_dtls != NULL);

            const char *peer_ufrag = "pktufrag";
            const char *peer_pwd = "pktpassword1234567890123";
            char offer_sdp[2048];
            int olen = snprintf(
                offer_sdp, sizeof(offer_sdp),
                "v=0\r\n"
                "o=- 8003 2 IN IP4 127.0.0.1\r\n"
                "s=-\r\n"
                "t=0 0\r\n"
                "a=group:BUNDLE 0\r\n"
                "m=video 9 UDP/TLS/RTP/SAVPF 104\r\n"
                "c=IN IP4 127.0.0.1\r\n"
                "a=ice-ufrag:%s\r\n"
                "a=ice-pwd:%s\r\n"
                "a=fingerprint:sha-256 %s\r\n"
                "a=setup:active\r\n"
                "a=mid:0\r\n"
                "a=recvonly\r\n"
                "a=rtcp-mux\r\n"
                "a=rtpmap:104 H264/90000\r\n"
                "a=fmtp:104 level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=640032\r\n",
                peer_ufrag, peer_pwd, tailrtc_dtls_fingerprint(peer_dtls));
            CHECK(olen > 0 && (size_t)olen < sizeof(offer_sdp));

            const char *host_ips[] = {"127.0.0.1", "::1"};
            char answer_sdp[4096];
            CHECK(tailrtc_handle_offer(rtc, offer_sdp, host_ips, 2, answer_sdp, sizeof(answer_sdp)) == 0);

            char srv_ufrag[64], srv_pwd[128], srv_fp[128];
            CHECK(parse_answer_field(answer_sdp, "a=ice-ufrag:", srv_ufrag, sizeof(srv_ufrag)) == 0);
            CHECK(parse_answer_field(answer_sdp, "a=ice-pwd:", srv_pwd, sizeof(srv_pwd)) == 0);
            CHECK(parse_answer_field(answer_sdp, "a=fingerprint:sha-256 ", srv_fp, sizeof(srv_fp)) == 0);

            /* Packet to disallowed local dest IP ::1 MUST be dropped */
            const uint8_t tx6[12] = {0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xAB, 0xAC};
            uint8_t req6[256];
            int len6 = tailrtc_stun_build_binding_request(srv_ufrag, peer_ufrag, srv_pwd, 66ULL, tx6, req6, sizeof(req6));
            struct sockaddr_in6 srv6;
            memset(&srv6, 0, sizeof(srv6));
            srv6.sin6_family = AF_INET6;
            srv6.sin6_addr = in6addr_loopback;
            srv6.sin6_port = htons(server_port);
            CHECK(tailrtc_sendto(peer6_sock, req6, (size_t)len6, 0,
                                 (const struct sockaddr *)&srv6, sizeof(srv6)) == len6);
            test_usleep(80000);
            uint8_t rx_tmp[256];
            CHECK(tailrtc_recvfrom(peer6_sock, rx_tmp, sizeof(rx_tmp), 0, NULL, NULL) < 0);
            tailrtc_stats_t st;
            tailrtc_get_stats(rtc, &st);
            CHECK(st.ice_connected == 0);

            /* Packet to allowed local dest IP 127.0.0.1 MUST succeed (verifies IP_PKTINFO / v4-mapped) */
            peer_udp_ctx_t pctx;
            tailrtc_srtp_keys_t peer_keys;
            const uint8_t tx4[12] = {0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7, 0xB8, 0xB9, 0xBA, 0xBB, 0xBC};
            establish_peer_ice_dtls(rtc, &cb_state, peer_dtls, &pctx, peer4_sock, server_port,
                                    srv_ufrag, srv_pwd, srv_fp, peer_ufrag, 77ULL, tx4, &peer_keys);

            tailrtc_dtls_destroy(peer_dtls);
            tailrtc_sock_close(peer4_sock);
            tailrtc_sock_close(peer6_sock);
        }
        tailrtc_destroy(rtc);
    }

    /* Part 3b: Dual-stack IPV6_RECVPKTINFO filtering (allow ::1 ONLY; drop 127.0.0.1) */
    {
        tailrtc_config_t cfg;
        memset(&cfg, 0, sizeof(cfg));
        tailrtc_t *rtc = tailrtc_create(&cfg);
        CHECK(rtc != NULL);
        if (rtc->is_dual_stack) {
            tailrtc_ip_addr_t allow_v6;
            CHECK(tailrtc_parse_ip_addr("::1", &allow_v6) == 0);
            CHECK(tailrtc_enable_local_dest_ip_filter(rtc, &allow_v6, 1u) == 0);

            uint16_t server_port = tailrtc_local_port(rtc);
            uint16_t peer4_port = 0, peer6_port = 0;
            tailrtc_sock_t peer4_sock = make_loopback_udp_sock(&peer4_port);
            tailrtc_sock_t peer6_sock = make_loopback_udp6_sock(&peer6_port);
            tailrtc_dtls_t *peer_dtls = tailrtc_dtls_create();
            CHECK(peer_dtls != NULL);

            const char *peer_ufrag = "pk6ufrag";
            const char *peer_pwd = "pk6password1234567890123";
            char offer_sdp[2048];
            int olen = snprintf(
                offer_sdp, sizeof(offer_sdp),
                "v=0\r\n"
                "o=- 8005 2 IN IP6 ::1\r\n"
                "s=-\r\n"
                "t=0 0\r\n"
                "a=group:BUNDLE 0\r\n"
                "m=video 9 UDP/TLS/RTP/SAVPF 104\r\n"
                "c=IN IP6 ::1\r\n"
                "a=ice-ufrag:%s\r\n"
                "a=ice-pwd:%s\r\n"
                "a=fingerprint:sha-256 %s\r\n"
                "a=setup:active\r\n"
                "a=mid:0\r\n"
                "a=recvonly\r\n"
                "a=rtcp-mux\r\n"
                "a=rtpmap:104 H264/90000\r\n"
                "a=fmtp:104 level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=640032\r\n",
                peer_ufrag, peer_pwd, tailrtc_dtls_fingerprint(peer_dtls));
            CHECK(olen > 0 && (size_t)olen < sizeof(offer_sdp));

            const char *host_ips[] = {"127.0.0.1", "::1"};
            char answer_sdp[4096];
            CHECK(tailrtc_handle_offer(rtc, offer_sdp, host_ips, 2, answer_sdp, sizeof(answer_sdp)) == 0);

            char srv_ufrag[64], srv_pwd[128];
            CHECK(parse_answer_field(answer_sdp, "a=ice-ufrag:", srv_ufrag, sizeof(srv_ufrag)) == 0);
            CHECK(parse_answer_field(answer_sdp, "a=ice-pwd:", srv_pwd, sizeof(srv_pwd)) == 0);

            /* Packet to disallowed local dest IP 127.0.0.1 MUST be dropped */
            const uint8_t tx4[12] = {0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7, 0xC8, 0xC9, 0xCA, 0xCB, 0xCC};
            uint8_t req4[256];
            int len4 = tailrtc_stun_build_binding_request(srv_ufrag, peer_ufrag, srv_pwd, 88ULL, tx4, req4, sizeof(req4));
            struct sockaddr_in srv4;
            memset(&srv4, 0, sizeof(srv4));
            srv4.sin_family = AF_INET;
            srv4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            srv4.sin_port = htons(server_port);
            CHECK(tailrtc_sendto(peer4_sock, req4, (size_t)len4, 0,
                                 (const struct sockaddr *)&srv4, sizeof(srv4)) == len4);
            test_usleep(80000);
            uint8_t rx_tmp[256];
            CHECK(tailrtc_recvfrom(peer4_sock, rx_tmp, sizeof(rx_tmp), 0, NULL, NULL) < 0);
            tailrtc_stats_t st;
            tailrtc_get_stats(rtc, &st);
            CHECK(st.ice_connected == 0);

            /* Packet to allowed local dest IP ::1 MUST pass ICE */
            const uint8_t tx6[12] = {0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7, 0xD8, 0xD9, 0xDA, 0xDB, 0xDC};
            uint8_t req6[256];
            int len6 = tailrtc_stun_build_binding_request(srv_ufrag, peer_ufrag, srv_pwd, 99ULL, tx6, req6, sizeof(req6));
            struct sockaddr_in6 srv6;
            memset(&srv6, 0, sizeof(srv6));
            srv6.sin6_family = AF_INET6;
            srv6.sin6_addr = in6addr_loopback;
            srv6.sin6_port = htons(server_port);
            CHECK(tailrtc_sendto(peer6_sock, req6, (size_t)len6, 0,
                                 (const struct sockaddr *)&srv6, sizeof(srv6)) == len6);
            uint64_t deadline = tailrtc_now_ms() + 2000ULL;
            int ice_ok = 0;
            while (tailrtc_now_ms() < deadline) {
                tailrtc_get_stats(rtc, &st);
                if (st.ice_connected) { ice_ok = 1; break; }
                test_usleep(5000);
            }
            CHECK(ice_ok == 1);

            tailrtc_dtls_destroy(peer_dtls);
            tailrtc_sock_close(peer4_sock);
            tailrtc_sock_close(peer6_sock);
        }
        tailrtc_destroy(rtc);
    }

    /* Part 4: tailscale_only=1 + dual-stack Tailscale host_ips + IPv4 allowed_peer_ip narrows SDP & enables filter */
    {
        tailrtc_config_t cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.tailscale_only = 1;
        tailrtc_t *rtc = tailrtc_create(&cfg);
        CHECK(rtc != NULL);
        tailrtc_set_allowed_peer_ip(rtc, "100.64.0.42");

        const char *offer =
            "v=0\r\n"
            "o=- 8004 2 IN IP4 100.64.0.42\r\n"
            "s=-\r\n"
            "t=0 0\r\n"
            "a=group:BUNDLE 0\r\n"
            "m=video 9 UDP/TLS/RTP/SAVPF 104\r\n"
            "c=IN IP4 100.64.0.42\r\n"
            "a=ice-ufrag:tsonlyuf\r\n"
            "a=ice-pwd:tsonlypassword1234567890\r\n"
            "a=fingerprint:sha-256 11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00\r\n"
            "a=setup:active\r\n"
            "a=mid:0\r\n"
            "a=recvonly\r\n"
            "a=rtcp-mux\r\n"
            "a=rtpmap:104 H264/90000\r\n"
            "a=fmtp:104 packetization-mode=1;profile-level-id=640032\r\n";

        const char *host_ips[] = {"100.64.0.1", "fd7a:115c:a1e0::1", "192.168.1.50"};
        char answer_sdp[4096];
        CHECK(tailrtc_handle_offer(rtc, offer, host_ips, 3, answer_sdp, sizeof(answer_sdp)) == 0);
        CHECK(rtc->bound_specific_ip == 1 || rtc->verify_local_dest_ip == 1);
        CHECK(strstr(answer_sdp, " 100.64.0.1 ") != NULL);
        CHECK(strstr(answer_sdp, "fd7a:115c:a1e0::1") == NULL);
        CHECK(strstr(answer_sdp, "192.168.1.50") == NULL);
        tailrtc_destroy(rtc);
    }
}
