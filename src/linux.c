#include "monitor.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <linux/filter.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if_arp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static int interface_slot(const struct monitor *m, unsigned index) {
    for (unsigned i = 0; i < m->interface_count; i++)
        if (m->interfaces[i].index == index && index) return (int)i;
    return -1;
}

double monotonic_seconds(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

void linux_init(struct linux_runtime *runtime) {
    memset(runtime, 0, sizeof(*runtime));
    for (unsigned i = 0; i < MAX_INTERFACES; i++) runtime->captures[i].fd = -1;
    runtime->last_refresh = -10;
}

static void capture_close(struct capture *c) {
    if (c->ring && c->ring != MAP_FAILED) munmap(c->ring, c->ring_length);
    if (c->fd >= 0) close(c->fd);
    memset(c, 0, sizeof(*c)); c->fd = -1;
}

static bool capture_open(struct capture *c, struct interface *i) {
    int type = i->kind == LINK_ETHERNET ? SOCK_RAW : SOCK_DGRAM;
    c->fd = socket(AF_PACKET, type | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (c->fd < 0) goto fail;
    int version = TPACKET_V2;
    if (setsockopt(c->fd, SOL_PACKET, PACKET_VERSION, &version, sizeof(version)) < 0) goto fail;
    struct sock_filter ethernet_filter[] = {
        BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 12),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ETH_P_IP, 4, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ETH_P_IPV6, 3, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ETH_P_8021Q, 2, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ETH_P_8021AD, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, 0), BPF_STMT(BPF_RET | BPF_K, 128)
    };
    struct sock_filter ip_filter[] = { BPF_STMT(BPF_RET | BPF_K, 128) };
    struct sock_fprog program = {
        .len = (unsigned short)(i->kind == LINK_ETHERNET ? sizeof(ethernet_filter) / sizeof(ethernet_filter[0]) : 1),
        .filter = i->kind == LINK_ETHERNET ? ethernet_filter : ip_filter
    };
    if (setsockopt(c->fd, SOL_SOCKET, SO_ATTACH_FILTER, &program, sizeof(program)) < 0) goto fail;
    struct tpacket_req req = { .tp_block_size = 65536, .tp_block_nr = 4, .tp_frame_size = 256, .tp_frame_nr = 1024 };
    if (setsockopt(c->fd, SOL_PACKET, PACKET_RX_RING, &req, sizeof(req)) < 0) goto fail;
    c->ring_length = (size_t)req.tp_block_size * req.tp_block_nr;
    c->ring = mmap(NULL, c->ring_length, PROT_READ | PROT_WRITE, MAP_SHARED, c->fd, 0);
    if (c->ring == MAP_FAILED) goto fail;
    c->frame_size = req.tp_frame_size; c->frame_count = req.tp_frame_nr;
    struct sockaddr_ll address = { .sll_family = AF_PACKET, .sll_protocol = htons(ETH_P_ALL), .sll_ifindex = (int)i->index };
    if (bind(c->fd, (struct sockaddr *)&address, sizeof(address)) < 0) goto fail;
    i->error[0] = '\0';
    return true;
fail: {
    int saved = errno;
    capture_close(c);
    snprintf(i->error, sizeof(i->error), "capture: %s%s", strerror(saved), saved == EPERM || saved == EACCES ? " (root/CAP_NET_RAW required)" : "");
    return false;
}}

void linux_capture(struct linux_runtime *runtime, struct monitor *m, unsigned iface, short events) {
    struct capture *c = &runtime->captures[iface];
    if (c->fd < 0 || !c->ring) return;
    if (events & (POLLERR | POLLHUP | POLLNVAL)) {
        capture_close(c); runtime->last_refresh = -10;
        snprintf(m->interfaces[iface].error, sizeof(m->interfaces[iface].error), "capture interrupted; retrying");
        return;
    }
    if (!(events & POLLIN)) return;
    /* A bounded batch keeps HTTP and the one-second sampler responsive under load. */
    for (unsigned batch = 0; batch < 4096; batch++) {
        struct tpacket2_hdr *h = (void *)((unsigned char *)c->ring + (size_t)c->frame * c->frame_size);
        if (!(__atomic_load_n(&h->tp_status, __ATOMIC_ACQUIRE) & TP_STATUS_USER)) break;
        struct sockaddr_ll *address = (void *)((unsigned char *)h + TPACKET_ALIGN(sizeof(*h)));
        if (h->tp_mac <= c->frame_size && h->tp_snaplen <= c->frame_size - h->tp_mac &&
            address->sll_pkttype != PACKET_OTHERHOST)
            monitor_packet(m, iface, (unsigned char *)h + h->tp_mac, h->tp_snaplen, h->tp_len,
                           address->sll_pkttype == PACKET_OUTGOING);
        __atomic_store_n(&h->tp_status, TP_STATUS_KERNEL, __ATOMIC_RELEASE);
        c->frame = (c->frame + 1) % c->frame_count;
    }
}

static bool netlink_dump(struct monitor *m, unsigned short type,
                         void (*callback)(struct monitor *, struct nlmsghdr *), double deadline);

static void counter_message(struct monitor *m, struct nlmsghdr *header) {
    if (header->nlmsg_type != RTM_NEWLINK || header->nlmsg_len < NLMSG_LENGTH(sizeof(struct ifinfomsg))) return;
    struct ifinfomsg *link = NLMSG_DATA(header);
    char name[IFNAMSIZ] = "";
    struct rtnl_link_stats64 stats = {0}; bool has_stats = false;
    int length = IFLA_PAYLOAD(header);
    for (struct rtattr *a = IFLA_RTA(link); RTA_OK(a, length); a = RTA_NEXT(a, length)) {
        if (a->rta_type == IFLA_IFNAME && RTA_PAYLOAD(a) > 0 && RTA_PAYLOAD(a) <= IFNAMSIZ)
            memcpy(name, RTA_DATA(a), RTA_PAYLOAD(a));
        if (a->rta_type == IFLA_STATS64 && RTA_PAYLOAD(a) >= offsetof(struct rtnl_link_stats64, tx_bytes) + sizeof(stats.tx_bytes)) {
            size_t n = RTA_PAYLOAD(a); if (n > sizeof(stats)) n = sizeof(stats);
            memcpy(&stats, RTA_DATA(a), n); has_stats = true;
        }
    }
    name[IFNAMSIZ - 1] = '\0';
    for (unsigned j = 0; j < m->interface_count; j++) {
        struct interface *i = &m->interfaces[j];
        if (strcmp(i->name, name)) continue;
        if (i->index != (unsigned)link->ifi_index) i->baseline = false;
        i->index = (unsigned)link->ifi_index; i->present = i->counter_seen = true;
        i->running = (link->ifi_flags & IFF_UP) != 0;
        monitor_counters(m, j, stats.rx_bytes, stats.tx_bytes, has_stats);
        break;
    }
}

void linux_counters(struct linux_runtime *runtime, struct monitor *m) {
    unsigned previous[MAX_INTERFACES]; bool running[MAX_INTERFACES];
    for (unsigned j = 0; j < m->interface_count; j++) {
        previous[j] = m->interfaces[j].index; running[j] = m->interfaces[j].running;
        m->interfaces[j].counter_seen = false;
    }
    bool complete = netlink_dump(m, RTM_GETLINK, counter_message, monotonic_seconds() + .25);
    for (unsigned j = 0; j < m->interface_count; j++) {
        struct interface *i = &m->interfaces[j];
        if (!i->counter_seen) {
            monitor_counters(m, j, 0, 0, false);
            if (complete) { i->present = i->running = false; i->index = 0; }
        }
        if (previous[j] != i->index || running[j] != i->running) {
            capture_close(&runtime->captures[j]); runtime->last_refresh = -10;
        }
        if (runtime->captures[j].fd >= 0) {
            struct tpacket_stats stats; socklen_t length = sizeof(stats);
            if (!getsockopt(runtime->captures[j].fd, SOL_PACKET, PACKET_STATISTICS, &stats, &length)) i->drops += stats.tp_drops;
        }
    }
}

bool linux_reset_drops(struct linux_runtime *runtime, struct monitor *m) {
    for (unsigned j = 0; j < m->interface_count; j++) {
        if (runtime->captures[j].fd < 0) continue;
        struct tpacket_stats stats; socklen_t length = sizeof(stats);
        if (getsockopt(runtime->captures[j].fd, SOL_PACKET, PACKET_STATISTICS, &stats, &length) < 0) return false;
        m->interfaces[j].drops += stats.tp_drops;
    }
    for (unsigned j = 0; j < m->interface_count; j++) m->interfaces[j].drops = 0;
    return true;
}

static bool duid_mac(const char *duid, unsigned char mac[6]) {
    char hex[128]; size_t n = 0;
    for (const char *p = duid; *p && n + 1 < sizeof(hex); p++) if (*p != ':' && *p != '-') hex[n++] = *p;
    hex[n] = '\0';
    if (!((n == 20 && !strncmp(hex, "00030001", 8)) || (n == 28 && !strncmp(hex, "00010001", 8)))) return false;
    char text[18];
    for (unsigned j = 0; j < 6; j++) {
        text[j * 3] = hex[n - 12 + j * 2]; text[j * 3 + 1] = hex[n - 11 + j * 2];
        text[j * 3 + 2] = j < 5 ? ':' : '\0';
    }
    return mac_parse(text, mac);
}

static FILE *metadata_file(const char *path, double deadline) {
    if (monotonic_seconds() >= deadline) return NULL;
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOCTTY);
    if (fd < 0) return NULL;
    struct stat info;
    if (fstat(fd, &info) < 0 || !S_ISREG(info.st_mode) || info.st_size > 4 * 1024 * 1024) {
        close(fd); return NULL;
    }
    FILE *file = fdopen(fd, "r");
    if (!file) close(fd);
    return file;
}

static void read_leases(struct monitor *m, const char *path, double deadline) {
    FILE *f = metadata_file(path, deadline);
    if (!f) return;
    char line[1024];
    for (unsigned lines = 0; lines < 32768 && monotonic_seconds() < deadline && fgets(line, sizeof(line), f); lines++) {
        unsigned long long expiry;
        char id[128], address[64], name[128], clientid[256] = "";
        int fields = sscanf(line, "%llu %127s %63s %127s %255s", &expiry, id, address, name, clientid);
        struct ip_address ip; unsigned char mac[6];
        if (fields < 4 || (expiry && expiry < (unsigned long long)time(NULL)) || !ip_parse(&ip, address)) continue;
        bool known = mac_parse(id, mac) || (fields == 5 && duid_mac(clientid, mac));
        monitor_metadata(m, -1, &ip, known ? mac : NULL, name);
    }
    fclose(f);
}

static void read_hosts(struct monitor *m, const char *path, double deadline) {
    FILE *f = metadata_file(path, deadline);
    if (!f) return;
    char line[1024], address[64], hostname[128];
    for (unsigned lines = 0; lines < 32768 && monotonic_seconds() < deadline && fgets(line, sizeof(line), f); lines++) {
        char *comment = strchr(line, '#'); if (comment) *comment = '\0';
        struct ip_address ip;
        if (sscanf(line, "%63s %127s", address, hostname) == 2 && ip_parse(&ip, address))
            monitor_metadata(m, -1, &ip, NULL, hostname);
    }
    fclose(f);
}

static void host_metadata(struct monitor *m, double deadline) {
    read_hosts(m, "/etc/hosts", deadline);
    DIR *directory = opendir("/tmp/hosts");
    if (directory) {
        struct dirent *entry;
        unsigned files = 0;
        while (files < 256 && monotonic_seconds() < deadline && (entry = readdir(directory))) {
            if (entry->d_name[0] == '.') continue;
            char path[512]; snprintf(path, sizeof(path), "/tmp/hosts/%s", entry->d_name);
            read_hosts(m, path, deadline); files++;
        }
        closedir(directory);
    }
    read_leases(m, "/tmp/dhcp.leases", deadline);
    read_leases(m, "/var/dhcp.leases", deadline);
}

static void route_message(struct monitor *m, struct nlmsghdr *header) {
    if (header->nlmsg_type != RTM_NEWROUTE || header->nlmsg_len < NLMSG_LENGTH(sizeof(struct rtmsg))) return;
    struct rtmsg *r = NLMSG_DATA(header);
    if ((r->rtm_family != AF_INET && r->rtm_family != AF_INET6) || r->rtm_type != RTN_UNICAST || !r->rtm_dst_len) return;
    unsigned index = 0; bool gateway = false, destination = false;
    struct ip_address ip = { .family = r->rtm_family };
    int length = RTM_PAYLOAD(header);
    for (struct rtattr *a = RTM_RTA(r); RTA_OK(a, length); a = RTA_NEXT(a, length)) {
        if (a->rta_type == RTA_OIF && RTA_PAYLOAD(a) >= sizeof(index)) memcpy(&index, RTA_DATA(a), sizeof(index));
        if (a->rta_type == RTA_GATEWAY || a->rta_type == RTA_MULTIPATH) gateway = true;
        if (a->rta_type == RTA_DST && RTA_PAYLOAD(a) >= (ip.family == AF_INET ? 4u : 16u)) {
            memcpy(ip.bytes, RTA_DATA(a), ip.family == AF_INET ? 4 : 16); destination = true;
        }
    }
    int slot = interface_slot(m, index);
    if (slot >= 0 && !gateway && destination) {
        char text[INET6_ADDRSTRLEN]; monitor_add_route(m, (unsigned)slot, ip_format(&ip, text), r->rtm_dst_len);
    }
}

static void neighbor_message(struct monitor *m, struct nlmsghdr *header) {
    if (header->nlmsg_type != RTM_NEWNEIGH || header->nlmsg_len < NLMSG_LENGTH(sizeof(struct ndmsg))) return;
    struct ndmsg *n = NLMSG_DATA(header);
    int slot = interface_slot(m, (unsigned)n->ndm_ifindex);
    if (slot < 0 || (n->ndm_family != AF_INET && n->ndm_family != AF_INET6) ||
        !(n->ndm_state & (NUD_REACHABLE | NUD_STALE | NUD_DELAY | NUD_PROBE | NUD_PERMANENT | NUD_NOARP))) return;
    struct ip_address ip = { .family = n->ndm_family };
    unsigned char mac[6]; bool has_mac = false, has_ip = false;
    int length = (int)header->nlmsg_len - (int)NLMSG_LENGTH(sizeof(*n));
    for (struct rtattr *a = (void *)((unsigned char *)n + NLMSG_ALIGN(sizeof(*n))); RTA_OK(a, length); a = RTA_NEXT(a, length)) {
        if (a->rta_type == NDA_DST && RTA_PAYLOAD(a) >= (ip.family == AF_INET ? 4u : 16u)) {
            memcpy(ip.bytes, RTA_DATA(a), ip.family == AF_INET ? 4 : 16); has_ip = true;
        }
        if (a->rta_type == NDA_LLADDR && RTA_PAYLOAD(a) == 6) { memcpy(mac, RTA_DATA(a), 6); has_mac = true; }
    }
    if (has_ip) monitor_neighbor(m, (unsigned)slot, &ip, has_mac ? mac : NULL);
}

static bool netlink_wait(int fd, short events, double deadline) {
    for (;;) {
        double remaining = deadline - monotonic_seconds();
        if (remaining <= 0) { errno = ETIMEDOUT; return false; }
        struct pollfd descriptor = {.fd=fd, .events=events};
        int ready = poll(&descriptor, 1, (int)(remaining * 1000) + 1);
        if (ready > 0) {
            if (descriptor.revents & events) return true;
            errno = EIO; return false;
        }
        if (!ready) { errno = ETIMEDOUT; return false; }
        if (errno != EINTR) return false;
    }
}

bool netlink_send(int fd, const void *data, size_t length, double deadline) {
    struct sockaddr_nl kernel = {.nl_family=AF_NETLINK};
    while (monotonic_seconds() < deadline) {
        ssize_t n = sendto(fd, data, length, MSG_DONTWAIT, (struct sockaddr *)&kernel, sizeof(kernel));
        if (n >= 0) { if ((size_t)n == length) return true; errno = EIO; return false; }
        if (errno == EINTR) continue;
        if ((errno != EAGAIN && errno != EWOULDBLOCK) || !netlink_wait(fd, POLLOUT, deadline)) return false;
    }
    errno = ETIMEDOUT; return false;
}

ssize_t netlink_receive(int fd, void *data, size_t length, double deadline) {
    while (monotonic_seconds() < deadline) {
        ssize_t n = recv(fd, data, length, MSG_DONTWAIT | MSG_TRUNC);
        if (n >= 0) { if ((size_t)n <= length) return n; errno = EMSGSIZE; return -1; }
        if (errno == EINTR) continue;
        if ((errno != EAGAIN && errno != EWOULDBLOCK) || !netlink_wait(fd, POLLIN, deadline)) return -1;
    }
    errno = ETIMEDOUT; return -1;
}

static bool netlink_dump(struct monitor *m, unsigned short type, void (*callback)(struct monitor *, struct nlmsghdr *), double deadline) {
    if (monotonic_seconds() >= deadline) return false;
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (fd < 0) return false;
    struct { struct nlmsghdr header; struct ifinfomsg message; } request = {
        .header = { .nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg)), .nlmsg_type = type,
                    .nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP, .nlmsg_seq = 1 },
        .message = { .ifi_family = AF_UNSPEC }
    };
    if (!netlink_send(fd, &request, request.header.nlmsg_len, deadline)) { close(fd); return false; }
    _Alignas(8) char buffer[65536];
    while (monotonic_seconds() < deadline) {
        ssize_t received = netlink_receive(fd, buffer, sizeof(buffer), deadline);
        if (received <= 0) break;
        int remaining = (int)received;
        for (struct nlmsghdr *h = (void *)buffer; NLMSG_OK(h, remaining); h = NLMSG_NEXT(h, remaining)) {
            if (h->nlmsg_type == NLMSG_DONE) { close(fd); return !(h->nlmsg_flags & NLM_F_DUMP_INTR); }
            if (h->nlmsg_type == NLMSG_ERROR) { close(fd); return false; }
            callback(m, h);
        }
    }
    close(fd); return false;
}

static void address_message(struct monitor *m, struct nlmsghdr *header) {
    if (header->nlmsg_type != RTM_NEWADDR || header->nlmsg_len < NLMSG_LENGTH(sizeof(struct ifaddrmsg))) return;
    struct ifaddrmsg *address = NLMSG_DATA(header);
    if (address->ifa_family != AF_INET && address->ifa_family != AF_INET6) return;
    struct ip_address ip = {.family=address->ifa_family};
    size_t bytes = ip.family == AF_INET ? 4 : 16;
    bool found = false, local = false;
    int length = IFA_PAYLOAD(header);
    for (struct rtattr *a = IFA_RTA(address); RTA_OK(a, length); a = RTA_NEXT(a, length)) {
        if (RTA_PAYLOAD(a) < bytes) continue;
        if (a->rta_type == IFA_LOCAL || (a->rta_type == IFA_ADDRESS && !local)) {
            memcpy(ip.bytes, RTA_DATA(a), bytes); found = true;
            if (a->rta_type == IFA_LOCAL) local = true;
        }
    }
    if (!found) return;
    if (m->local_count < MAX_LOCAL_IPS) m->local_ips[m->local_count++] = ip;
    int slot = interface_slot(m, address->ifa_index);
    if (slot >= 0) {
        char text[INET6_ADDRSTRLEN];
        monitor_add_route(m, (unsigned)slot, ip_format(&ip, text), address->ifa_prefixlen);
    }
}

void linux_refresh(struct linux_runtime *runtime, struct monitor *m, double now) {
    if (now - runtime->last_refresh < 10) return;
    runtime->last_refresh = now; m->now = now;
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    for (unsigned j = 0; j < m->interface_count; j++) {
        struct interface *i = &m->interfaces[j];
        unsigned index = if_nametoindex(i->name);
        if (index != i->index) { capture_close(&runtime->captures[j]); i->baseline = false; i->pending_up = i->pending_down = 0; }
        i->index = index; i->present = index != 0; i->running = false;
        if (!index) { snprintf(i->error, sizeof(i->error), "interface not present; retrying"); continue; }
        struct ifreq request = {0}; snprintf(request.ifr_name, IFNAMSIZ, "%s", i->name);
        if (fd >= 0 && !ioctl(fd, SIOCGIFFLAGS, &request)) i->running = (request.ifr_flags & IFF_UP) != 0;
        if (fd >= 0 && !ioctl(fd, SIOCGIFHWADDR, &request)) {
            int type = request.ifr_hwaddr.sa_family;
            i->kind = type == ARPHRD_ETHER ? LINK_ETHERNET :
                      (type == ARPHRD_NONE || type == ARPHRD_RAWIP || type == ARPHRD_TUNNEL || type == ARPHRD_TUNNEL6 || type == ARPHRD_SIT) ? LINK_IP : LINK_NONE;
            memcpy(i->mac, request.ifr_hwaddr.sa_data, 6);
        }
        if (!i->running) {
            capture_close(&runtime->captures[j]);
            snprintf(i->error, sizeof(i->error), "interface is down");
        } else if (i->kind != LINK_NONE && runtime->captures[j].fd < 0) capture_open(&runtime->captures[j], i);
        else if (i->kind == LINK_NONE) i->error[0] = '\0';
    }
    if (fd >= 0) close(fd);
    m->route_count = m->local_count = 0;
    memset(m->metadata, 0, sizeof(m->metadata));
    double deadline = monotonic_seconds() + .25;
    netlink_dump(m, RTM_GETADDR, address_message, deadline);
    netlink_dump(m, RTM_GETROUTE, route_message, deadline);
    linux_wireguard(m, deadline);
    host_metadata(m, deadline);
    netlink_dump(m, RTM_GETNEIGH, neighbor_message, deadline);
}

void linux_close(struct linux_runtime *runtime) {
    for (unsigned i = 0; i < MAX_INTERFACES; i++) capture_close(&runtime->captures[i]);
}
