#include "monitor.h"

#include <errno.h>
#include <linux/genetlink.h>
#include <linux/netlink.h>
#include <linux/wireguard.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

static bool attribute_valid(const struct nlattr *a, size_t remaining) {
    return remaining >= NLA_HDRLEN && a->nla_len >= NLA_HDRLEN && a->nla_len <= remaining;
}

static const struct nlattr *attribute_next(const struct nlattr *a, size_t *remaining) {
    size_t size = NLA_ALIGN(a->nla_len);
    if (size > *remaining) { *remaining = 0; return a; }
    *remaining -= size;
    return (const void *)((const unsigned char *)a + size);
}

static const void *attribute_data(const struct nlattr *a) { return (const unsigned char *)a + NLA_HDRLEN; }

static void allowed_ips(struct monitor *m, unsigned iface, const struct nlattr *ips, const unsigned char key[32]) {
    size_t remaining = ips->nla_len - NLA_HDRLEN;
    for (const struct nlattr *entry = attribute_data(ips); attribute_valid(entry, remaining); entry = attribute_next(entry, &remaining)) {
        struct ip_address network = {0}; unsigned prefix = 255; size_t bytes = 0;
        size_t length = entry->nla_len - NLA_HDRLEN;
        for (const struct nlattr *a = attribute_data(entry); attribute_valid(a, length); a = attribute_next(a, &length)) {
            unsigned type = a->nla_type & NLA_TYPE_MASK;
            size_t n = a->nla_len - NLA_HDRLEN;
            if (type == WGALLOWEDIP_A_FAMILY && n == 2) {
                uint16_t family; memcpy(&family, attribute_data(a), 2); network.family = family;
            } else if (type == WGALLOWEDIP_A_IPADDR && (n == 4 || n == 16)) {
                memcpy(network.bytes, attribute_data(a), n); bytes = n;
            } else if (type == WGALLOWEDIP_A_CIDR_MASK && n == 1) prefix = *(const unsigned char *)attribute_data(a);
        }
        if ((network.family == AF_INET && bytes == 4) || (network.family == AF_INET6 && bytes == 16))
            monitor_peer(m, iface, &network, prefix, key);
    }
}

static void wireguard_message(struct monitor *m, unsigned iface, const struct nlmsghdr *header) {
    if (header->nlmsg_len < NLMSG_LENGTH(GENL_HDRLEN)) return;
    const struct genlmsghdr *generic = NLMSG_DATA(header);
    size_t remaining = header->nlmsg_len - NLMSG_LENGTH(GENL_HDRLEN);
    const struct nlattr *first = (const void *)((const unsigned char *)generic + GENL_HDRLEN);
    for (const struct nlattr *device = first; attribute_valid(device, remaining); device = attribute_next(device, &remaining)) {
        if ((device->nla_type & NLA_TYPE_MASK) != WGDEVICE_A_PEERS) continue;
        size_t peer_length = device->nla_len - NLA_HDRLEN;
        for (const struct nlattr *peer = attribute_data(device); attribute_valid(peer, peer_length); peer = attribute_next(peer, &peer_length)) {
            const unsigned char *key = NULL; const struct nlattr *ips = NULL;
            size_t length = peer->nla_len - NLA_HDRLEN;
            for (const struct nlattr *a = attribute_data(peer); attribute_valid(a, length); a = attribute_next(a, &length)) {
                unsigned type = a->nla_type & NLA_TYPE_MASK;
                if (type == WGPEER_A_PUBLIC_KEY && a->nla_len == NLA_HDRLEN + 32) key = attribute_data(a);
                else if (type == WGPEER_A_ALLOWEDIPS) ips = a;
            }
            if (key && ips) allowed_ips(m, iface, ips, key);
        }
    }
}

static bool generic_send(int fd, uint16_t family, uint8_t command, uint16_t type,
                         const void *data, size_t length, bool dump) {
    _Alignas(8) unsigned char buffer[256] = {0};
    if (length > sizeof(buffer) - NLMSG_HDRLEN - GENL_HDRLEN - NLA_HDRLEN) return false;
    struct nlmsghdr *header = (void *)buffer;
    header->nlmsg_len = (uint32_t)(NLMSG_HDRLEN + GENL_HDRLEN + NLA_ALIGN(NLA_HDRLEN + length));
    header->nlmsg_type = family; header->nlmsg_flags = NLM_F_REQUEST | (dump ? NLM_F_DUMP : 0); header->nlmsg_seq = 1;
    struct genlmsghdr *generic = NLMSG_DATA(header); generic->cmd = command; generic->version = 1;
    struct nlattr *a = (void *)((unsigned char *)generic + GENL_HDRLEN);
    a->nla_type = type; a->nla_len = (uint16_t)(NLA_HDRLEN + length);
    memcpy((unsigned char *)a + NLA_HDRLEN, data, length);
    struct sockaddr_nl kernel = { .nl_family = AF_NETLINK };
    return sendto(fd, buffer, header->nlmsg_len, 0, (struct sockaddr *)&kernel, sizeof(kernel)) >= 0;
}

static uint16_t generic_receive(int fd, struct monitor *m, unsigned iface, bool lookup) {
    _Alignas(8) unsigned char buffer[65536];
    uint16_t family = 0;
    double deadline = monotonic_seconds() + 1;
    while (monotonic_seconds() < deadline) {
        ssize_t n = recv(fd, buffer, sizeof(buffer), 0);
        if (n < 0) { if (errno == EINTR) continue; break; }
        if (!n) break;
        int remaining = (int)n;
        for (struct nlmsghdr *h = (void *)buffer; NLMSG_OK(h, remaining); h = NLMSG_NEXT(h, remaining)) {
            if (h->nlmsg_type == NLMSG_DONE || h->nlmsg_type == NLMSG_ERROR) return family;
            if (lookup && h->nlmsg_len >= NLMSG_LENGTH(GENL_HDRLEN)) {
                struct genlmsghdr *generic = NLMSG_DATA(h);
                size_t length = h->nlmsg_len - NLMSG_LENGTH(GENL_HDRLEN);
                for (const struct nlattr *a = (const void *)((unsigned char *)generic + GENL_HDRLEN); attribute_valid(a, length); a = attribute_next(a, &length))
                    if ((a->nla_type & NLA_TYPE_MASK) == CTRL_ATTR_FAMILY_ID && a->nla_len == NLA_HDRLEN + 2)
                        memcpy(&family, attribute_data(a), 2);
            } else if (!lookup) wireguard_message(m, iface, h);
            if (!(h->nlmsg_flags & NLM_F_MULTI)) return family;
        }
    }
    return family;
}

void linux_wireguard(struct monitor *m) {
    bool needed = false;
    for (unsigned j = 0; j < m->interface_count; j++) if (m->interfaces[j].kind == LINK_IP && m->interfaces[j].present) needed = true;
    if (!needed) return;
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_GENERIC);
    if (fd < 0) return;
    struct timeval timeout = { .tv_usec = 250000 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    uint16_t family = 0;
    if (generic_send(fd, GENL_ID_CTRL, CTRL_CMD_GETFAMILY, CTRL_ATTR_FAMILY_NAME,
                     WG_GENL_NAME, sizeof(WG_GENL_NAME), false)) family = generic_receive(fd, m, 0, true);
    if (family) for (unsigned j = 0; j < m->interface_count; j++) {
        const struct interface *i = &m->interfaces[j];
        if (i->kind == LINK_IP && i->present && generic_send(fd, family, WG_CMD_GET_DEVICE, WGDEVICE_A_IFINDEX,
                                                          &i->index, sizeof(i->index), true)) generic_receive(fd, m, j, false);
    }
    close(fd);
}
