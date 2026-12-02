#include "../src/linux.c"
#include "../src/wireguard.c"
#include <assert.h>
#include <signal.h>
#include <sys/wait.h>
#include <sys/stat.h>

static void test_fifo_does_not_block(void) {
    char path[] = "build/iftop-hosts-XXXXXX";
    int fd = mkstemp(path); assert(fd >= 0); close(fd); unlink(path);
    assert(!mkfifo(path, 0600));
    pid_t child = fork(); assert(child >= 0);
    if (!child) {
        alarm(1);
        struct monitor *m = calloc(1, sizeof(*m)); assert(m);
        read_hosts(m, path, monotonic_seconds() + .1);
        free(m); _exit(0);
    }
    int status; assert(waitpid(child, &status, 0) == child); unlink(path);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

static void test_regular_metadata_and_limits(void) {
    char path[] = "build/iftop-metadata-XXXXXX";
    int fd = mkstemp(path); assert(fd >= 0);
    const char text[] = "192.0.2.2 test-host\n";
    assert(write(fd, text, sizeof(text) - 1) == (ssize_t)sizeof(text) - 1);
    struct monitor *m = malloc(sizeof(*m)); assert(m); monitor_init(m, 1);
    assert(monitor_add_interface(m, "br-main")); m->interfaces[0].kind = LINK_ETHERNET;
    monitor_add_route(m, 0, "192.0.2.0", 24);
    struct ip_address ip; assert(ip_parse(&ip, "192.0.2.2"));
    const unsigned char mac[6] = {2,0,0,0,0,2};
    read_hosts(m, path, monotonic_seconds() + .1); monitor_neighbor(m, 0, &ip, mac);
    assert(m->client_count == 1 && !strcmp(m->clients[0].hostname, "test-host"));
    assert(!metadata_file(path, monotonic_seconds() - 1));
    assert(!metadata_file("/dev/zero", monotonic_seconds() + .1));
    assert(!ftruncate(fd, 5 * 1024 * 1024));
    assert(!metadata_file(path, monotonic_seconds() + .1));
    close(fd); unlink(path); free(m);
}

static void test_netlink_io_deadline_and_truncation(void) {
    int sockets[2]; assert(!socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0, sockets));
    char buffer[4]; double start = monotonic_seconds(); errno = 0;
    assert(netlink_receive(sockets[0], buffer, sizeof(buffer), start + .03) == -1 && errno == ETIMEDOUT);
    assert(monotonic_seconds() - start < .25);
    assert(send(sockets[1], "oversize", 8, 0) == 8);
    errno = 0;
    assert(netlink_receive(sockets[0], buffer, sizeof(buffer), monotonic_seconds() + .1) == -1 && errno == EMSGSIZE);
    errno = 0;
    assert(!netlink_send(sockets[0], buffer, sizeof(buffer), monotonic_seconds() - 1) && errno == ETIMEDOUT);
    close(sockets[0]); close(sockets[1]);
}

static void test_address_dump_prefers_local_address(void) {
    struct monitor *m = malloc(sizeof(*m)); assert(m); monitor_init(m, 1);
    assert(monitor_add_interface(m, "wg0")); m->interfaces[0].index = 7;
    _Alignas(8) unsigned char buffer[128] = {0};
    struct nlmsghdr *header = (void *)buffer;
    header->nlmsg_type = RTM_NEWADDR; header->nlmsg_len = NLMSG_LENGTH(sizeof(struct ifaddrmsg));
    struct ifaddrmsg *address = NLMSG_DATA(header);
    address->ifa_family = AF_INET; address->ifa_index = 7; address->ifa_prefixlen = 24;
    const char *ips[] = {"192.0.2.2", "192.0.2.1"};
    for (unsigned j = 0; j < 2; j++) {
        struct rtattr *a = (void *)(buffer + NLMSG_ALIGN(header->nlmsg_len));
        a->rta_type = j ? IFA_LOCAL : IFA_ADDRESS; a->rta_len = RTA_LENGTH(4);
        assert(inet_pton(AF_INET, ips[j], RTA_DATA(a)) == 1);
        header->nlmsg_len = NLMSG_ALIGN(header->nlmsg_len) + RTA_ALIGN(a->rta_len);
    }
    address_message(m, header);
    struct ip_address local; assert(ip_parse(&local, "192.0.2.1"));
    assert(m->local_count == 1 && !memcmp(&m->local_ips[0], &local, sizeof(local)));
    assert(m->route_count == 1 && m->routes[0].prefix == 24);
    header->nlmsg_len = NLMSG_LENGTH(sizeof(struct ifaddrmsg)) - 1;
    address_message(m, header); assert(m->local_count == 1);
    free(m);
}

int main(void) {
    test_fifo_does_not_block();
    test_regular_metadata_and_limits();
    test_netlink_io_deadline_and_truncation();
    test_address_dump_prefers_local_address();
    puts("linux: 4 metadata/deadline/address tests passed");
}
