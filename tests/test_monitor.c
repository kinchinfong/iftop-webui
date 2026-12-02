#include "monitor.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static struct monitor *fixture(enum link_kind kind) {
    struct monitor *m = calloc(1, sizeof(*m));
    assert(m);
    monitor_init(m, 10);
    assert(monitor_add_interface(m, "br-main"));
    m->interfaces[0].kind = kind;
    m->interfaces[0].present = m->interfaces[0].running = true;
    const unsigned char router[] = {2, 0, 0, 0, 0, 1};
    memcpy(m->interfaces[0].mac, router, 6);
    monitor_add_route(m, 0, "192.168.1.0", 24);
    monitor_add_route(m, 0, "fd00::", 64);
    ip_parse(&m->local_ips[m->local_count++], "192.168.1.1");
    return m;
}

static size_t packet(unsigned char *p, bool ipv6, bool download, bool vlan) {
    memset(p, 0, 128);
    const unsigned char router[] = {2, 0, 0, 0, 0, 1};
    const unsigned char client[] = {2, 0, 0, 0, 0, 2};
    memcpy(p, download ? client : router, 6);
    memcpy(p + 6, download ? router : client, 6);
    size_t n = vlan ? 18 : 14;
    p[12] = vlan ? 0x81 : (ipv6 ? 0x86 : 0x08);
    p[13] = vlan ? 0x00 : (ipv6 ? 0xdd : 0x00);
    if (vlan) { p[16] = ipv6 ? 0x86 : 0x08; p[17] = ipv6 ? 0xdd : 0; }
    struct ip_address src, dst;
    ip_parse(&src, download ? (ipv6 ? "2001:db8::1" : "8.8.8.8") : (ipv6 ? "fd00::2" : "192.168.1.2"));
    ip_parse(&dst, download ? (ipv6 ? "fd00::2" : "192.168.1.2") : (ipv6 ? "2001:db8::1" : "8.8.8.8"));
    p[n] = ipv6 ? 0x60 : 0x45;
    if (ipv6) {
        p[n + 5] = 60;
        memcpy(p + n + 8, src.bytes, 16); memcpy(p + n + 24, dst.bytes, 16);
    } else {
        p[n + 3] = 100;
        memcpy(p + n + 12, src.bytes, 4); memcpy(p + n + 16, dst.bytes, 4);
    }
    return n + (ipv6 ? 40 : 20);
}

static void test_mac_merges_ipv4_ipv6_and_directions(void) {
    struct monitor *m = fixture(LINK_ETHERNET);
    unsigned char p[128];
    size_t n = packet(p, false, false, false);
    monitor_packet(m, 0, p, n, 114, false);
    n = packet(p, true, true, true);
    monitor_packet(m, 0, p, n, 118, true);
    assert(m->client_count == 1);
    monitor_sample(m, 12);
    assert(m->clients[0].history.current.up == 400);
    assert(m->clients[0].history.current.down == 400);
    assert(m->clients[0].address_count == 2);
    struct ip_address ip; ip_parse(&ip, "192.168.1.2");
    monitor_metadata(m, 0, &ip, NULL, "laptop");
    monitor_neighbor(m, 0, &ip, m->clients[0].mac);
    assert(!strcmp(m->clients[0].hostname, "laptop"));
    free(m);
}

static void test_rejects_wan_multicast_local_and_truncation(void) {
    struct monitor *m = fixture(LINK_ETHERNET);
    unsigned char p[128]; size_t n = packet(p, false, false, false);
    for (size_t i = 0; i < n; i++) monitor_packet(m, 0, p, i, 114, false);
    assert(m->client_count == 0);
    p[26] = 8; p[27] = 8; p[28] = 8; p[29] = 8;
    monitor_packet(m, 0, p, n, 114, false);
    assert(m->client_count == 0);
    n = packet(p, false, false, false); p[6] = 1;
    monitor_packet(m, 0, p, n, 114, false);
    assert(m->client_count == 0);
    n = packet(p, false, false, false); p[29] = 1;
    monitor_packet(m, 0, p, n, 114, false);
    assert(m->client_count == 0);
    n = packet(p, false, false, false); p[14] = 0x4f;
    monitor_packet(m, 0, p, n, 114, false);
    assert(m->client_count == 0);
    free(m);
}

static void test_counters_and_window(void) {
    struct monitor *m = fixture(LINK_ETHERNET);
    monitor_counters(m, 0, 1000, 2000, true);
    monitor_sample(m, 11);
    monitor_counters(m, 0, 1500, 3000, true);
    monitor_sample(m, 13);
    assert(m->interfaces[0].history.current.up == 4000);
    assert(m->interfaces[0].history.current.down == 2000);
    monitor_counters(m, 0, 1, 1, true);
    monitor_sample(m, 14);
    assert(m->interfaces[0].history.current.up == 0);
    assert(m->interfaces[0].history.peak.up == 4000);
    for (int i = 0; i < 300; i++) monitor_sample(m, 15 + i);
    assert(m->interfaces[0].history.peak.up == 0);
    size_t length; char *json = monitor_json(m, m->sequence - 1, true, &length);
    assert(json && strlen(json) == length);
    assert(strstr(json, "\"history_start\":302"));
    free(json); free(m);
}

static void test_tunnel_routes_and_late_mac_merge(void) {
    struct monitor *m = fixture(LINK_IP);
    unsigned char p[128]; size_t n = packet(p, false, false, false);
    monitor_packet(m, 0, p + 14, n - 14, 100, false);
    assert(m->client_count == 1);
    struct ip_address ip; ip_parse(&ip, "192.168.1.2");
    unsigned char mac[] = {2, 0, 0, 0, 0, 2};
    monitor_metadata(m, 0, &ip, mac, "phone\"\\\n");
    monitor_neighbor(m, 0, &ip, mac);
    assert(m->client_count == 1 && m->clients[0].has_mac);
    monitor_sample(m, 11);
    assert(m->clients[0].history.current.up == 800);
    size_t length; char *json = monitor_json(m, 0, false, &length);
    assert(json && strstr(json, "phone\\\"\\\\\\n"));
    free(json); free(m);
}

static void test_window_expires_after_a_long_pause(void) {
    struct monitor *m = fixture(LINK_ETHERNET);
    monitor_counters(m, 0, 0, 0, true); monitor_sample(m, 11);
    monitor_counters(m, 0, 1000, 1000, true); monitor_sample(m, 12);
    assert(m->interfaces[0].history.peak.up == 8000);
    monitor_sample(m, 1000);
    assert(m->interfaces[0].history.peak.up == 0);
    size_t length; char *json = monitor_json(m, 2, true, &length);
    assert(json && strstr(json, "\"reset\":true"));
    free(json); free(m);
}

static void test_wireguard_peer_merges_both_families(void) {
    struct monitor *m = fixture(LINK_IP);
    const unsigned char public_key[32] = {42};
    struct ip_address network;
    ip_parse(&network, "192.168.1.0"); monitor_peer(m, 0, &network, 24, public_key);
    ip_parse(&network, "fd00::"); monitor_peer(m, 0, &network, 64, public_key);
    unsigned char p[128]; size_t n = packet(p, false, false, false);
    monitor_packet(m, 0, p + 14, n - 14, 100, false);
    n = packet(p, true, false, false);
    monitor_packet(m, 0, p + 14, n - 14, 100, false);
    assert(m->client_count == 1 && m->clients[0].address_count == 2);
    assert(!strncmp(m->clients[0].key, "wg:", 3));
    free(m);
}

static void test_merging_existing_clients_resets_history(void) {
    struct monitor *m = fixture(LINK_IP);
    unsigned char mac[] = {2, 0, 0, 0, 0, 2};
    struct ip_address ip; ip_parse(&ip, "192.168.1.2");
    monitor_metadata(m, 0, &ip, mac, "dual-stack");
    unsigned char p[128]; size_t n = packet(p, false, false, false);
    monitor_packet(m, 0, p + 14, n - 14, 100, false);
    n = packet(p, true, false, false);
    monitor_packet(m, 0, p + 14, n - 14, 100, false);
    assert(m->client_count == 2);
    monitor_sample(m, 11);
    ip_parse(&ip, "fd00::2"); monitor_metadata(m, 0, &ip, mac, NULL);
    monitor_neighbor(m, 0, &ip, mac);
    assert(m->client_count == 1);
    size_t length; char *json = monitor_json(m, 1, true, &length);
    assert(json && strstr(json, "\"reset\":true"));
    assert(m->clients[0].history.peak.up == 1600);
    assert(strstr(json, "\"history\":[[1600.00,0.00]]"));
    free(json); free(m);
}

static void test_late_wireguard_peer_preserves_ip_histories(void) {
    struct monitor *m = fixture(LINK_IP);
    unsigned char p[128]; size_t n = packet(p, false, false, false);
    monitor_packet(m, 0, p + 14, n - 14, 100, false);
    n = packet(p, true, false, false);
    monitor_packet(m, 0, p + 14, n - 14, 100, false);
    monitor_sample(m, 11);
    assert(m->client_count == 2);
    const unsigned char key[32] = {42}; struct ip_address network;
    ip_parse(&network, "192.168.1.0"); monitor_peer(m, 0, &network, 24, key);
    ip_parse(&network, "fd00::"); monitor_peer(m, 0, &network, 64, key);
    n = packet(p, false, false, false); monitor_packet(m, 0, p + 14, n - 14, 100, false);
    n = packet(p, true, false, false); monitor_packet(m, 0, p + 14, n - 14, 100, false);
    assert(m->client_count == 1 && !strncmp(m->clients[0].key, "wg:", 3));
    assert(m->clients[0].history.points[0].up == 1600);
    assert(m->clients[0].pending_up == 200);
    free(m);
}

static void test_unicode_hostname_survives_json(void) {
    struct monitor *m = fixture(LINK_ETHERNET);
    struct ip_address ip; ip_parse(&ip, "192.168.1.2");
    const unsigned char mac[6] = {2, 0, 0, 0, 0, 2};
    monitor_metadata(m, 0, &ip, mac, "\u5ba2\u5385\u7535\u89c6"); monitor_neighbor(m, 0, &ip, mac);
    size_t length; char *json = monitor_json(m, 0, false, &length);
    assert(json && strstr(json, "\u5ba2\u5385\u7535\u89c6")); free(json);
    monitor_metadata(m, 0, &ip, mac, "bad\xff"); monitor_neighbor(m, 0, &ip, mac);
    json = monitor_json(m, 0, false, &length);
    assert(json && strstr(json, "bad\\u00ff")); free(json); free(m);
}

int main(void) {
    test_mac_merges_ipv4_ipv6_and_directions();
    test_rejects_wan_multicast_local_and_truncation();
    test_counters_and_window();
    test_tunnel_routes_and_late_mac_merge();
    test_window_expires_after_a_long_pause();
    test_wireguard_peer_merges_both_families();
    test_merging_existing_clients_resets_history();
    test_late_wireguard_peer_preserves_ip_histories();
    test_unicode_hostname_survives_json();
    puts("core: 9 tests passed");
}
