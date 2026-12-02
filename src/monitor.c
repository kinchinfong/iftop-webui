#include "monitor.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

bool ip_parse(struct ip_address *ip, const char *text) {
    memset(ip, 0, sizeof(*ip));
    ip->family = strchr(text, ':') ? AF_INET6 : AF_INET;
    return inet_pton(ip->family, text, ip->bytes) == 1;
}

const char *ip_format(const struct ip_address *ip, char text[INET6_ADDRSTRLEN]) {
    if (!inet_ntop(ip->family, ip->bytes, text, INET6_ADDRSTRLEN)) text[0] = '\0';
    return text;
}

bool mac_parse(const char *text, unsigned char mac[6]) {
    if (strlen(text) != 17) return false;
    for (unsigned i = 0; i < 6; i++) {
        unsigned n;
        if (!isxdigit((unsigned char)text[i * 3]) || !isxdigit((unsigned char)text[i * 3 + 1]) ||
            (i < 5 && text[i * 3 + 2] != ':') || sscanf(text + i * 3, "%2x", &n) != 1) return false;
        mac[i] = (unsigned char)n;
    }
    return true;
}

static bool usable_mac(const unsigned char *mac) {
    static const unsigned char zero[6];
    return mac && !(mac[0] & 1) && memcmp(mac, zero, 6);
}

static bool ip_equal(const struct ip_address *a, const struct ip_address *b) {
    return a->family == b->family && !memcmp(a->bytes, b->bytes, a->family == AF_INET ? 4 : 16);
}

static uint32_t hash_bytes(const void *data, size_t n) {
    const unsigned char *p = data;
    uint32_t h = 2166136261u;
    while (n--) h = (h ^ *p++) * 16777619u;
    return h;
}

void monitor_init(struct monitor *m, double now) {
    memset(m, 0, sizeof(*m));
    m->now = m->last_sample = m->started = now;
    m->interval = 1;
}

bool monitor_add_interface(struct monitor *m, const char *name) {
    size_t n = strlen(name);
    if (!n || n >= IFNAMSIZ || m->interface_count == MAX_INTERFACES) return false;
    for (size_t i = 0; i < n; i++)
        if (!(isalnum((unsigned char)name[i]) || strchr("_.-:@", name[i]))) return false;
    for (size_t i = 0; i < m->interface_count; i++)
        if (!strcmp(name, m->interfaces[i].name)) return false;
    snprintf(m->interfaces[m->interface_count++].name, IFNAMSIZ, "%s", name);
    return true;
}

void monitor_add_route(struct monitor *m, unsigned iface, const char *network, unsigned prefix) {
    struct ip_address ip;
    if (iface >= m->interface_count || !ip_parse(&ip, network) || prefix == 0 ||
        prefix > (ip.family == AF_INET ? 32u : 128u) || m->route_count == MAX_ROUTES) return;
    struct route *r = &m->routes[m->route_count++];
    memset(r, 0, sizeof(*r));
    r->interface = iface; r->prefix = prefix; r->network = ip;
}

void monitor_peer(struct monitor *m, unsigned iface, const struct ip_address *network,
                  unsigned prefix, const unsigned char public_key[32]) {
    if (iface >= m->interface_count || m->route_count == MAX_ROUTES ||
        (network->family != AF_INET && network->family != AF_INET6) ||
        prefix > (network->family == AF_INET ? 32u : 128u)) return;
    struct route *r = &m->routes[m->route_count++];
    memset(r, 0, sizeof(*r)); r->interface = iface; r->network = *network; r->prefix = prefix;
    memcpy(r->peer_key, "wg:", 3);
    for (unsigned j = 0; j < 32; j++) snprintf(r->peer_key + 3 + j * 2, 3, "%02x", public_key[j]);
}

static bool prefix_match(const struct route *r, unsigned iface, const struct ip_address *ip) {
    if (r->interface != iface || r->network.family != ip->family) return false;
    unsigned full = r->prefix / 8, bits = r->prefix % 8;
    return !memcmp(ip->bytes, r->network.bytes, full) &&
           (!bits || !((ip->bytes[full] ^ r->network.bytes[full]) & (0xffu << (8 - bits))));
}

static bool direct_client(const struct monitor *m, unsigned iface, const struct ip_address *ip) {
    static const unsigned char zero[16];
    if (ip->family == AF_INET) {
        if (!ip->bytes[0] || ip->bytes[0] == 127 || ip->bytes[0] >= 224) return false;
    } else if (ip->bytes[0] == 0xff || !memcmp(ip->bytes, zero, 16)) return false;
    for (size_t i = 0; i < m->local_count; i++)
        if (ip_equal(ip, &m->local_ips[i])) return false;
    for (size_t i = 0; i < m->route_count; i++) {
        const struct route *r = &m->routes[i];
        if (!r->prefix || !prefix_match(r, iface, ip)) continue;
        if (ip->family == AF_INET && r->prefix <= 30) {
            uint32_t host; memcpy(&host, ip->bytes, 4); host = ntohl(host);
            uint32_t mask = UINT32_MAX >> r->prefix;
            if (!(host & mask) || (host & mask) == mask) continue;
        }
        return true;
    }
    return false;
}

static struct metadata *metadata_find(struct monitor *m, int iface, const struct ip_address *ip, bool create) {
    unsigned slot = (hash_bytes(ip->bytes, ip->family == AF_INET ? 4 : 16) ^ (uint32_t)iface) % MAX_METADATA;
    for (unsigned n = 0; n < MAX_METADATA; n++, slot = (slot + 1) % MAX_METADATA) {
        struct metadata *a = &m->metadata[slot];
        if (!a->used) {
            if (!create) return NULL;
            a->used = true; a->interface = iface; a->ip = *ip;
            return a;
        }
        if (a->interface == iface && ip_equal(ip, &a->ip)) return a;
    }
    return NULL;
}

void monitor_metadata(struct monitor *m, int iface, const struct ip_address *ip,
                      const unsigned char *mac, const char *hostname) {
    struct metadata *a = metadata_find(m, iface, ip, true);
    if (!a) return;
    if (usable_mac(mac)) { a->has_mac = true; memcpy(a->mac, mac, 6); }
    if (hostname && *hostname && strcmp(hostname, "*")) snprintf(a->hostname, sizeof(a->hostname), "%s", hostname);
}

static void client_key(char key[96], unsigned iface, const struct ip_address *ip, const unsigned char *mac) {
    if (usable_mac(mac))
        snprintf(key, 96, "mac:%02x:%02x:%02x:%02x:%02x:%02x", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    else {
        char text[INET6_ADDRSTRLEN];
        snprintf(key, 96, "ip:%u:%s", iface, ip_format(ip, text));
    }
}

static struct client *client_find(struct monitor *m, const char *key) {
    unsigned slot = hash_bytes(key, strlen(key)) % CLIENT_HASH;
    for (unsigned n = 0; n < CLIENT_HASH; n++, slot = (slot + 1) % CLIENT_HASH) {
        unsigned index = m->client_hash[slot];
        if (!index) return NULL;
        if (!strcmp(m->clients[index - 1].key, key)) return &m->clients[index - 1];
    }
    return NULL;
}

static void client_index(struct monitor *m, unsigned index) {
    const char *key = m->clients[index].key;
    unsigned slot = hash_bytes(key, strlen(key)) % CLIENT_HASH;
    while (m->client_hash[slot]) slot = (slot + 1) % CLIENT_HASH;
    m->client_hash[slot] = index + 1;
}

static void rebuild_index(struct monitor *m) {
    memset(m->client_hash, 0, sizeof(m->client_hash));
    for (unsigned i = 0; i < MAX_CLIENTS; i++) if (m->clients[i].used) client_index(m, i);
}

static void client_address(struct client *c, const struct ip_address *ip) {
    for (size_t i = 0; i < c->address_count; i++) if (ip_equal(ip, &c->addresses[i])) return;
    if (c->address_count == MAX_ADDRESSES) return;
    if (ip->family == AF_INET && c->address_count && c->addresses[0].family != AF_INET) {
        c->addresses[c->address_count++] = c->addresses[0]; c->addresses[0] = *ip;
    } else c->addresses[c->address_count++] = *ip;
}

static void merge_clients(struct monitor *m, struct client *to, struct client *from) {
    to->pending_up += from->pending_up; to->pending_down += from->pending_down;
    to->interfaces |= from->interfaces;
    if (from->last_seen > to->last_seen) to->last_seen = from->last_seen;
    for (size_t i = 0; i < from->address_count; i++) client_address(to, &from->addresses[i]);
    to->history.peak = (struct rate){0};
    for (unsigned i = 0; i < HISTORY; i++) {
        to->history.points[i].up += from->history.points[i].up;
        to->history.points[i].down += from->history.points[i].down;
        if (to->history.points[i].up > to->history.peak.up) to->history.peak.up = to->history.points[i].up;
        if (to->history.points[i].down > to->history.peak.down) to->history.peak.down = to->history.points[i].down;
    }
    m->discontinuity = m->sequence + 1;
    to->history.current.up += from->history.current.up;
    to->history.current.down += from->history.current.down;
    if (!to->hostname[0]) snprintf(to->hostname, sizeof(to->hostname), "%s", from->hostname);
    memset(from, 0, sizeof(*from)); m->client_count--; rebuild_index(m);
}

static struct client *observe(struct monitor *m, unsigned iface, const struct ip_address *ip,
                              const unsigned char *observed_mac) {
    struct metadata *specific = metadata_find(m, (int)iface, ip, false);
    struct metadata *general = metadata_find(m, -1, ip, false);
    const unsigned char *mac = observed_mac;
    if (!usable_mac(mac)) {
        if (specific && specific->has_mac) mac = specific->mac;
        else if (general && general->has_mac) mac = general->mac;
    }
    char key[96]; client_key(key, iface, ip, mac);
    if (!usable_mac(mac)) {
        const struct route *peer = NULL;
        for (size_t j = 0; j < m->route_count; j++) {
            const struct route *r = &m->routes[j];
            if (r->peer_key[0] && prefix_match(r, iface, ip) && (!peer || r->prefix > peer->prefix)) peer = r;
        }
        if (peer) snprintf(key, sizeof(key), "%s", peer->peer_key);
    }
    struct client *c = client_find(m, key);
    if (strncmp(key, "ip:", 3)) {
        char ip_key[96]; client_key(ip_key, iface, ip, NULL);
        struct client *old = client_find(m, ip_key);
        if (old && c && old != c) merge_clients(m, c, old);
        else if (old && !c) {
            c = old; snprintf(c->key, sizeof(c->key), "%s", key); rebuild_index(m);
        }
    }
    if (!c) {
        if (m->client_count == MAX_CLIENTS) { m->client_limit_hits++; return NULL; }
        unsigned i;
        for (i = 0; i < MAX_CLIENTS; i++) if (!m->clients[i].used) break;
        c = &m->clients[i]; memset(c, 0, sizeof(*c)); c->used = true;
        snprintf(c->key, sizeof(c->key), "%s", key); client_index(m, i); m->client_count++;
    }
    if (usable_mac(mac)) { c->has_mac = true; memcpy(c->mac, mac, 6); }
    if (specific && specific->hostname[0]) snprintf(c->hostname, sizeof(c->hostname), "%s", specific->hostname);
    else if (general && general->hostname[0]) snprintf(c->hostname, sizeof(c->hostname), "%s", general->hostname);
    c->interfaces |= UINT32_C(1) << iface;
    c->last_seen = m->now;
    client_address(c, ip);
    return c;
}

void monitor_neighbor(struct monitor *m, unsigned iface, const struct ip_address *ip, const unsigned char *mac) {
    if (iface >= m->interface_count) return;
    monitor_metadata(m, (int)iface, ip, mac, NULL);
    if (m->interfaces[iface].kind != LINK_NONE && direct_client(m, iface, ip) &&
        (!usable_mac(mac) || memcmp(mac, m->interfaces[iface].mac, 6))) observe(m, iface, ip, mac);
}

void monitor_counters(struct monitor *m, unsigned iface, uint64_t rx, uint64_t tx, bool valid) {
    if (iface >= m->interface_count) return;
    struct interface *i = &m->interfaces[iface];
    if (!valid) { i->baseline = false; i->pending_up = i->pending_down = 0; return; }
    if (i->baseline) {
        if (rx >= i->rx) i->pending_down += rx - i->rx;
        if (tx >= i->tx) i->pending_up += tx - i->tx;
    }
    i->rx = rx; i->tx = tx; i->baseline = true;
}

static unsigned be16(const unsigned char *p) { return ((unsigned)p[0] << 8) | p[1]; }

void monitor_packet(struct monitor *m, unsigned iface, const unsigned char *data,
                    size_t length, size_t wire_length, bool outgoing) {
    if (iface >= m->interface_count) return;
    const struct interface *i = &m->interfaces[iface];
    size_t offset = 0;
    unsigned protocol = 0;
    if (i->kind == LINK_NONE) return;
    if (i->kind == LINK_ETHERNET) {
        if (length < 14) return;
        offset = 14; protocol = be16(data + 12);
        for (unsigned tags = 0; protocol == 0x8100 || protocol == 0x88a8; tags++) {
            if (tags == 2 || length < offset + 4) return;
            protocol = be16(data + offset + 2); offset += 4;
        }
        if (protocol != 0x0800 && protocol != 0x86dd) return;
    }
    if (length <= offset || wire_length < offset) return;
    const unsigned char *p = data + offset;
    size_t available = length - offset, bytes;
    struct ip_address src = {0}, dst = {0};
    if ((p[0] >> 4) == 4 && (!protocol || protocol == 0x0800)) {
        size_t header = (p[0] & 15u) * 4u;
        if (available < 20 || header < 20 || available < header) return;
        bytes = be16(p + 2);
        if (bytes < header) return;
        src.family = dst.family = AF_INET;
        memcpy(src.bytes, p + 12, 4); memcpy(dst.bytes, p + 16, 4);
    } else if ((p[0] >> 4) == 6 && (!protocol || protocol == 0x86dd)) {
        if (available < 40) return;
        bytes = 40 + be16(p + 4);
        if (bytes == 40 && wire_length - offset > 40) bytes = wire_length - offset;
        src.family = dst.family = AF_INET6;
        memcpy(src.bytes, p + 8, 16); memcpy(dst.bytes, p + 24, 16);
    } else return;
    if (bytes > wire_length - offset) return;
    const unsigned char *src_mac = i->kind == LINK_ETHERNET ? data + 6 : NULL;
    const unsigned char *dst_mac = i->kind == LINK_ETHERNET ? data : NULL;
    bool upload = i->kind == LINK_ETHERNET ? usable_mac(src_mac) && memcmp(src_mac, i->mac, 6) : !outgoing;
    bool download = i->kind == LINK_ETHERNET ? usable_mac(dst_mac) && memcmp(dst_mac, i->mac, 6) : outgoing;
    if (upload && direct_client(m, iface, &src)) {
        struct client *c = observe(m, iface, &src, src_mac);
        if (c) c->pending_up += bytes;
    }
    if (download && direct_client(m, iface, &dst)) {
        struct client *c = observe(m, iface, &dst, dst_mac);
        if (c) c->pending_down += bytes;
    }
}

static void history_push(struct history *h, unsigned slot, unsigned count, uint64_t up, uint64_t down, double elapsed, const bool expired[HISTORY]) {
    h->current.up = (double)up * 8 / elapsed; h->current.down = (double)down * 8 / elapsed;
    h->points[slot] = h->current;
    h->peak = (struct rate){0};
    for (unsigned i = 0; i < count; i++) {
        if (i != slot && expired[i]) h->points[i] = (struct rate){0};
        if (h->points[i].up > h->peak.up) h->peak.up = h->points[i].up;
        if (h->points[i].down > h->peak.down) h->peak.down = h->points[i].down;
    }
}

void monitor_sample(struct monitor *m, double now) {
    if (now <= m->last_sample) return;
    m->now = now; m->interval = now - m->last_sample; m->last_sample = now;
    if (m->interval > 2) m->discontinuity = m->sequence + 1;
    unsigned slot = (unsigned)(m->sequence % HISTORY);
    unsigned count = m->sequence >= HISTORY ? HISTORY : (unsigned)m->sequence + 1;
    bool expired[HISTORY];
    for (unsigned j = 0; j < HISTORY; j++) expired[j] = m->sample_times[j] <= now - HISTORY;
    m->sample_times[slot] = now;
    for (size_t j = 0; j < m->interface_count; j++) {
        struct interface *i = &m->interfaces[j];
        history_push(&i->history, slot, count, i->pending_up, i->pending_down, m->interval, expired);
        i->pending_up = i->pending_down = 0;
    }
    bool removed = false;
    for (unsigned j = 0; j < MAX_CLIENTS; j++) {
        struct client *c = &m->clients[j];
        if (!c->used) continue;
        if (now - c->last_seen > HISTORY && !c->pending_up && !c->pending_down) {
            memset(c, 0, sizeof(*c)); m->client_count--; removed = true; continue;
        }
        history_push(&c->history, slot, count, c->pending_up, c->pending_down, m->interval, expired);
        c->pending_up = c->pending_down = 0;
    }
    if (removed) rebuild_index(m);
    m->sequence++;
}

struct json_buffer { char *data; size_t length, capacity; bool failed; };

static void append(struct json_buffer *b, const char *format, ...) {
    if (b->failed) return;
    va_list args, copy;
    va_start(args, format); va_copy(copy, args);
    size_t available = b->capacity - b->length;
    int n = vsnprintf(b->data ? b->data + b->length : NULL, available, format, copy); va_end(copy);
    if (n < 0 || (size_t)n > 32u * 1024u * 1024u - b->length) { b->failed = true; va_end(args); return; }
    size_t need = b->length + (size_t)n + 1;
    if (need > b->capacity) {
        size_t capacity = b->capacity ? b->capacity * 2 : 4096;
        if (capacity < need) capacity = need;
        if (capacity > 32u * 1024u * 1024u + 1) capacity = 32u * 1024u * 1024u + 1;
        char *data = realloc(b->data, capacity);
        if (!data) { b->failed = true; va_end(args); return; }
        b->data = data; b->capacity = capacity;
        vsnprintf(b->data + b->length, b->capacity - b->length, format, args);
    }
    b->length += (size_t)n; va_end(args);
}

static void quoted(struct json_buffer *b, const char *text) {
    append(b, "\"");
    for (const unsigned char *p = (const unsigned char *)text; *p; p++) {
        if (*p == '"' || *p == '\\') append(b, "\\%c", *p);
        else if (*p == '\n') append(b, "\\n");
        else if (*p == '\r') append(b, "\\r");
        else if (*p == '\t') append(b, "\\t");
        else if (*p >= 128) {
            unsigned n = *p >= 0xc2 && *p <= 0xdf ? 2 : *p >= 0xe0 && *p <= 0xef ? 3 : *p >= 0xf0 && *p <= 0xf4 ? 4 : 0;
            bool valid = n != 0;
            for (unsigned j = 1; j < n && valid; j++) valid = (p[j] & 0xc0) == 0x80;
            if (valid && ((*p == 0xe0 && p[1] < 0xa0) || (*p == 0xed && p[1] >= 0xa0) ||
                          (*p == 0xf0 && p[1] < 0x90) || (*p == 0xf4 && p[1] >= 0x90))) valid = false;
            if (valid) { append(b, "%.*s", (int)n, p); p += n - 1; }
            else append(b, "\\u%04x", *p);
        } else if (*p < 32 || *p == 127) append(b, "\\u%04x", *p);
        else append(b, "%c", *p);
    }
    append(b, "\"");
}

static void history_json(struct json_buffer *b, const struct history *h, uint64_t start, uint64_t end) {
    append(b, ",\"up\":%.2f,\"down\":%.2f,\"peak_up\":%.2f,\"peak_down\":%.2f,\"history\":[",
           h->current.up, h->current.down, h->peak.up, h->peak.down);
    for (uint64_t s = start; s < end; s++) {
        struct rate p = h->points[s % HISTORY];
        append(b, "%s[%.2f,%.2f]", s == start ? "" : ",", p.up, p.down);
    }
    append(b, "]}");
}

bool monitor_history_reset(const struct monitor *m, uint64_t since, bool incremental) {
    uint64_t start = m->sequence > HISTORY ? m->sequence - HISTORY : 0;
    return !incremental || since > m->sequence || since < start || since < m->discontinuity;
}

char *monitor_json(const struct monitor *m, uint64_t since, bool incremental, size_t *length) {
    struct json_buffer b = {0};
    uint64_t start = m->sequence > HISTORY ? m->sequence - HISTORY : 0;
    bool reset = monitor_history_reset(m, since, incremental);
    if (!reset) start = since;
    append(&b, "{\"started\":%.9f,\"sequence\":%" PRIu64 ",\"history_start\":%" PRIu64 ",\"reset\":%s,\"interval\":%.3f,\"window\":300,\"client_limit_hits\":%" PRIu64 ",\"interfaces\":[",
           m->started, m->sequence, start, reset ? "true" : "false", m->interval, m->client_limit_hits);
    for (size_t j = 0; j < m->interface_count; j++) {
        const struct interface *i = &m->interfaces[j];
        append(&b, "%s{\"id\":", j ? "," : ""); quoted(&b, i->name);
        append(&b, ",\"name\":"); quoted(&b, i->name);
        append(&b, ",\"status\":\"%s\",\"clients_supported\":%s,\"drops\":%" PRIu64 ",\"error\":",
               !i->present ? "missing" : i->running ? "up" : "down", i->kind == LINK_NONE ? "false" : "true", i->drops);
        quoted(&b, i->error); history_json(&b, &i->history, start, m->sequence);
    }
    append(&b, "],\"clients\":[");
    bool comma = false;
    for (unsigned j = 0; j < MAX_CLIENTS; j++) {
        const struct client *c = &m->clients[j];
        if (!c->used) continue;
        append(&b, "%s{\"id\":", comma ? "," : ""); comma = true; quoted(&b, c->key);
        char text[INET6_ADDRSTRLEN];
        append(&b, ",\"name\":"); quoted(&b, c->hostname[0] ? c->hostname : ip_format(&c->addresses[0], text));
        append(&b, ",\"mac\":"); quoted(&b, c->has_mac ? c->key + 4 : "");
        append(&b, ",\"interfaces\":["); bool interface_comma = false;
        for (unsigned k = 0; k < m->interface_count; k++) if (c->interfaces & (UINT32_C(1) << k)) {
            append(&b, "%s", interface_comma ? "," : ""); interface_comma = true; quoted(&b, m->interfaces[k].name);
        }
        append(&b, "],\"addresses\":[");
        for (size_t k = 0; k < c->address_count; k++) {
            append(&b, "%s", k ? "," : ""); quoted(&b, ip_format(&c->addresses[k], text));
        }
        append(&b, "]"); history_json(&b, &c->history, start, m->sequence);
    }
    append(&b, "]}");
    if (b.failed) { free(b.data); return NULL; }
    char *data = realloc(b.data, b.length + 1);
    if (!data) { free(b.data); return NULL; }
    *length = b.length; return data;
}

