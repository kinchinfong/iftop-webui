#include "monitor.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <getopt.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile sig_atomic_t stopping;
static void stop(int signal_number) { (void)signal_number; stopping = 1; }

static void usage(FILE *stream, const char *program) {
    fprintf(stream, "Usage: %s -i <netdev[,netdev...]> [-b <ip>] [-p <port>]\n"
        "  -i  Interfaces to monitor (required, at most 32)\n"
        "  -b  HTTP listen address (default 0.0.0.0)\n"
        "  -p  HTTP listen port (default 6620)\n"
        "  -h  Show this help\n\n"
        "Example: %s -i pppoe-wan,br-main,br-media,wg0\n"
        "Client capture requires root or CAP_NET_RAW. HTTP has no authentication.\n", program, program);
}

int main(int argc, char **argv) {
    struct monitor *m = calloc(1, sizeof(*m));
    if (!m) { perror("allocate monitor"); return 1; }
    monitor_init(m, monotonic_seconds());
    const char *bind_address = "0.0.0.0", *interfaces = NULL;
    unsigned port = 6620; int option;
    while ((option = getopt(argc, argv, "hi:b:p:")) != -1) {
        switch (option) {
        case 'h': usage(stdout, argv[0]); free(m); return 0;
        case 'i': if (interfaces) goto invalid; interfaces = optarg; break;
        case 'b': bind_address = optarg; break;
        case 'p': {
            char *end; errno = 0;
            unsigned long n = strtoul(optarg, &end, 10);
            if (!isdigit((unsigned char)*optarg) || errno || *end || !n || n > 65535) goto invalid;
            port = (unsigned)n; break;
        }
        default: goto invalid;
        }
    }
    if (!interfaces || optind != argc) goto invalid;
    struct in6_addr parsed;
    if (inet_pton(AF_INET, bind_address, &parsed) != 1 && inet_pton(AF_INET6, bind_address, &parsed) != 1) goto invalid;
    char *list = strdup(interfaces);
    if (!list) { perror("allocate interface list"); free(m); return 1; }
    char *name = list;
    for (;;) {
        char *comma = strchr(name, ','); if (comma) *comma = '\0';
        if (!monitor_add_interface(m, name)) { free(list); goto invalid; }
        if (!comma) break;
        name = comma + 1;
    }
    free(list);
    struct http_server server;
    if (http_open(&server, bind_address, port) < 0) { perror("HTTP listen"); free(m); return 1; }
    struct linux_runtime runtime; linux_init(&runtime);
    linux_refresh(&runtime, m, monotonic_seconds()); linux_counters(&runtime, m);
    struct sigaction action = { .sa_handler = stop };
    sigemptyset(&action.sa_mask); sigaction(SIGINT, &action, NULL); sigaction(SIGTERM, &action, NULL);
    fprintf(stderr, "iftop-webui: http://%s%s%s:%u/ (%zu interfaces)\n", strchr(bind_address, ':') ? "[" : "", bind_address,
            strchr(bind_address, ':') ? "]" : "", port, m->interface_count);
    for (size_t j = 0; j < m->interface_count; j++) if (m->interfaces[j].error[0])
        fprintf(stderr, "%s: %s\n", m->interfaces[j].name, m->interfaces[j].error);
    m->last_sample = monotonic_seconds();
    double next_sample = m->last_sample + 1;
    int result = 0;
    while (!stopping) {
        struct pollfd descriptors[1 + MAX_INTERFACES + HTTP_CONNECTIONS] = {{0}};
        descriptors[0] = (struct pollfd){ .fd = server.fd, .events = POLLIN };
        for (unsigned j = 0; j < MAX_INTERFACES; j++)
            descriptors[1 + j] = (struct pollfd){ .fd = runtime.captures[j].fd, .events = POLLIN };
        for (unsigned j = 0; j < HTTP_CONNECTIONS; j++)
            descriptors[1 + MAX_INTERFACES + j] = (struct pollfd){ .fd = server.connections[j].fd,
                .events = server.connections[j].header_length ? POLLOUT : POLLIN };
        double now = monotonic_seconds();
        int timeout = next_sample > now ? (int)((next_sample - now) * 1000) + 1 : 0;
        int ready = poll(descriptors, 1 + MAX_INTERFACES + HTTP_CONNECTIONS, timeout);
        if (ready < 0) { if (errno == EINTR) continue; perror("poll"); result = 1; break; }
        now = monotonic_seconds(); m->now = now;
        for (unsigned j = 0; j < m->interface_count; j++)
            if (descriptors[1 + j].revents) linux_capture(&runtime, m, j, descriptors[1 + j].revents);
        now = monotonic_seconds();
        if (now >= next_sample) {
            linux_counters(&runtime, m); monitor_sample(m, now); next_sample = now + 1;
            linux_refresh(&runtime, m, now);
        }
        if (descriptors[0].revents & POLLIN) http_accept(&server, now);
        for (unsigned j = 0; j < HTTP_CONNECTIONS; j++)
            if (descriptors[1 + MAX_INTERFACES + j].revents) http_step(&server, j, descriptors[1 + MAX_INTERFACES + j].revents, m, &runtime);
        http_expire(&server, monotonic_seconds());
    }
    http_close(&server); linux_close(&runtime); free(m); return result;
invalid:
    usage(stderr, argv[0]); free(m); return 2;
}
