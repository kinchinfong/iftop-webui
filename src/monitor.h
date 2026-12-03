#ifndef IFTOP_MONITOR_H
#define IFTOP_MONITOR_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <net/if.h>
#include <netinet/in.h>

#define HISTORY 300
#define MAX_INTERFACES 32
#define MAX_CLIENTS 2048
#define CLIENT_HASH 8192
#define MAX_METADATA 16384
#define MAX_ROUTES 1024
#define MAX_LOCAL_IPS 256
#define MAX_ADDRESSES 16

struct ip_address { int family; unsigned char bytes[16]; };
struct rate { double up, down; };
struct history { struct rate points[HISTORY], current, peak; };
enum link_kind { LINK_NONE, LINK_ETHERNET, LINK_IP };
struct interface {
    char name[IFNAMSIZ];
    unsigned index;
    enum link_kind kind;
    unsigned char mac[6];
    bool present, running, baseline, counter_seen;
    uint64_t rx, tx, pending_up, pending_down, drops;
    char error[160];
    struct history history;
};
struct client {
    bool used;
    char key[96], hostname[128];
    unsigned char mac[6];
    bool has_mac;
    uint32_t interfaces;
    struct ip_address addresses[MAX_ADDRESSES];
    size_t address_count;
    double last_seen;
    uint64_t pending_up, pending_down;
    struct history history;
};
struct metadata {
    bool used, has_mac;
    int interface;
    struct ip_address ip;
    unsigned char mac[6];
    char hostname[128];
};
struct route { unsigned interface, prefix; struct ip_address network; char peer_key[68]; };
struct monitor {
    struct interface interfaces[MAX_INTERFACES];
    size_t interface_count, client_count;
    struct client clients[MAX_CLIENTS];
    unsigned client_hash[CLIENT_HASH];
    struct metadata metadata[MAX_METADATA];
    struct route routes[MAX_ROUTES];
    size_t route_count;
    struct ip_address local_ips[MAX_LOCAL_IPS];
    size_t local_count;
    uint64_t sequence, discontinuity, client_limit_hits;
    double last_sample, now, interval, started;
    double sample_times[HISTORY];
};

bool ip_parse(struct ip_address *ip, const char *text);
const char *ip_format(const struct ip_address *ip, char text[INET6_ADDRSTRLEN]);
bool mac_parse(const char *text, unsigned char mac[6]);
void monitor_init(struct monitor *m, double now);
bool monitor_add_interface(struct monitor *m, const char *name);
void monitor_add_route(struct monitor *m, unsigned iface, const char *network, unsigned prefix);
void monitor_peer(struct monitor *m, unsigned iface, const struct ip_address *network, unsigned prefix, const unsigned char public_key[32]);
void monitor_metadata(struct monitor *m, int iface, const struct ip_address *ip,
                      const unsigned char *mac, const char *hostname);
void monitor_neighbor(struct monitor *m, unsigned iface, const struct ip_address *ip,
                      const unsigned char *mac);
void monitor_counters(struct monitor *m, unsigned iface, uint64_t rx, uint64_t tx, bool valid);
void monitor_packet(struct monitor *m, unsigned iface, const unsigned char *data,
                    size_t length, size_t wire_length, bool outgoing);
void monitor_sample(struct monitor *m, double now);
bool monitor_history_reset(const struct monitor *m, uint64_t since, bool incremental);
char *monitor_json(const struct monitor *m, uint64_t since, bool incremental, size_t *length);

struct capture {
    int fd;
    void *ring;
    size_t ring_length;
    unsigned frame, frame_count, frame_size;
};
struct linux_runtime { struct capture captures[MAX_INTERFACES]; double last_refresh; };
bool netlink_send(int fd, const void *data, size_t length, double deadline);
ssize_t netlink_receive(int fd, void *data, size_t length, double deadline);
void linux_wireguard(struct monitor *m, double deadline);
void linux_init(struct linux_runtime *runtime);
void linux_refresh(struct linux_runtime *runtime, struct monitor *m, double now);
void linux_counters(struct linux_runtime *runtime, struct monitor *m);
bool linux_reset_drops(struct linux_runtime *runtime, struct monitor *m);
void linux_capture(struct linux_runtime *runtime, struct monitor *m, unsigned iface, short events);
void linux_close(struct linux_runtime *runtime);
double monotonic_seconds(void);

#define HTTP_CONNECTIONS 32
struct http_payload;
struct http_connection {
    int fd;
    double deadline;
    char request[4096];
    size_t received, sent, response_length;
    char header[1024];
    size_t header_length;
    const unsigned char *response;
    struct http_payload *payload;
};
struct http_server {
    int fd;
    size_t queued_bytes;
    struct http_payload *snapshot;
    uint64_t snapshot_sequence, snapshot_discontinuity;
    double snapshot_deadline;
    struct http_connection connections[HTTP_CONNECTIONS];
};
int http_open(struct http_server *server, const char *bind_address, unsigned port);
void http_accept(struct http_server *server, double now);
void http_step(struct http_server *server, unsigned slot, short events, struct monitor *m, struct linux_runtime *runtime);
void http_expire(struct http_server *server, double now);
void http_close(struct http_server *server);

#endif
