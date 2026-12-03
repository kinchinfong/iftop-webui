#include "monitor.h"
#include "assets.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>

#define MAX_QUEUED_BYTES (32u * 1024u * 1024u)

struct http_payload { unsigned references; size_t length; char *data; };

static void payload_release(struct http_server *server, struct http_payload *payload) {
    if (payload && !--payload->references) {
        server->queued_bytes -= payload->length;
        free(payload->data); free(payload);
    }
}

static void snapshot_clear(struct http_server *server) {
    payload_release(server, server->snapshot); server->snapshot = NULL;
}

static void connection_close(struct http_server *server, struct http_connection *c) {
    if (c->fd >= 0) close(c->fd);
    payload_release(server, c->payload);
    memset(c, 0, sizeof(*c)); c->fd = -1;
}

int http_open(struct http_server *server, const char *bind_address, unsigned port) {
    memset(server, 0, sizeof(*server)); server->fd = -1;
    for (unsigned j = 0; j < HTTP_CONNECTIONS; j++) server->connections[j].fd = -1;
    struct sockaddr_storage storage = {0}; socklen_t length;
    struct sockaddr_in *v4 = (void *)&storage;
    struct sockaddr_in6 *v6 = (void *)&storage;
    int family;
    if (inet_pton(AF_INET, bind_address, &v4->sin_addr) == 1) {
        family = AF_INET; v4->sin_family = AF_INET; v4->sin_port = htons((uint16_t)port); length = sizeof(*v4);
    } else if (inet_pton(AF_INET6, bind_address, &v6->sin6_addr) == 1) {
        family = AF_INET6; v6->sin6_family = AF_INET6; v6->sin6_port = htons((uint16_t)port); length = sizeof(*v6);
    } else { errno = EINVAL; return -1; }
    server->fd = socket(family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (server->fd < 0) return -1;
    int one = 1;
    setsockopt(server->fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (family == AF_INET6) setsockopt(server->fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one));
    if (bind(server->fd, (struct sockaddr *)&storage, length) < 0 || listen(server->fd, HTTP_CONNECTIONS) < 0) {
        int saved = errno; close(server->fd); server->fd = -1; errno = saved; return -1;
    }
    return 0;
}

void http_accept(struct http_server *server, double now) {
    for (unsigned n = 0; n < HTTP_CONNECTIONS; n++) {
        int fd = accept4(server->fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (fd < 0) break;
        unsigned j;
        for (j = 0; j < HTTP_CONNECTIONS; j++) if (server->connections[j].fd < 0) break;
        if (j == HTTP_CONNECTIONS) { close(fd); continue; }
        int send_buffer = 64 * 1024;
        if (setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &send_buffer, sizeof(send_buffer)) < 0) { close(fd); continue; }
        server->connections[j].fd = fd; server->connections[j].deadline = now + 5;
    }
}

static void respond(struct http_server *server, struct http_connection *c, unsigned status,
                    const char *reason, const char *type, const void *body, size_t body_length) {
    int n = snprintf(c->header, sizeof(c->header),
        "HTTP/1.1 %u %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\n"
        "Connection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n"
        "Referrer-Policy: no-referrer\r\n"
        "Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; "
        "img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'\r\n"
        "%s\r\n", status, reason, type, body_length, status == 405 ? "Allow: GET\r\n" : "");
    if (n < 0 || (size_t)n >= sizeof(c->header)) { connection_close(server, c); return; }
    c->header_length = (size_t)n; c->response = body; c->response_length = body_length;
}

static void error_response(struct http_server *server, struct http_connection *c, unsigned status, const char *reason) {
    respond(server, c, status, reason, "text/plain; charset=utf-8", reason, strlen(reason));
}

static void request_response(struct http_server *server, struct http_connection *c, struct monitor *m, struct linux_runtime *runtime) {
    char *end = strstr(c->request, "\r\n");
    if (!end) { error_response(server, c, 400, "Bad Request"); return; }
    *end = '\0';
    char method[8], path[256], version[16]; int consumed = 0;
    if (sscanf(c->request, "%7s %255s %15s%n", method, path, version, &consumed) != 3 ||
        c->request[consumed] || (strcmp(version, "HTTP/1.1") && strcmp(version, "HTTP/1.0"))) {
        error_response(server, c, 400, "Bad Request"); return;
    }
    bool reset_drops = !strcmp(method, "POST") && !strcmp(path, "/api/drops/reset");
    if (strcmp(method, "GET") && !reset_drops) { error_response(server, c, 405, "Method Not Allowed"); return; }
    if (reset_drops) {
        /* A custom header prevents cross-origin forms from clearing counters. */
        const char *header = strcasestr(end + 1, "\nX-Requested-With: iftop-webui\r\n");
        const char *body = strstr(end + 1, "\r\n\r\n");
        if (!header || !body || header >= body) { error_response(server, c, 403, "Forbidden"); return; }
        if (!linux_reset_drops(runtime, m)) { error_response(server, c, 500, "Internal Server Error"); return; }
        snapshot_clear(server);
        strcpy(path, "/api/stats");
    }
    if (!strcmp(path, "/")) respond(server, c, 200, "OK", "text/html; charset=utf-8", index_html, sizeof(index_html));
    else if (!strcmp(path, "/style.css")) respond(server, c, 200, "OK", "text/css; charset=utf-8", style_css, sizeof(style_css));
    else if (!strcmp(path, "/app.js")) respond(server, c, 200, "OK", "application/javascript; charset=utf-8", app_js, sizeof(app_js));
    else if (!strcmp(path, "/api/stats") || !strncmp(path, "/api/stats?since=", 17)) {
        bool incremental = path[10] != '\0'; uint64_t since = 0;
        if (incremental) {
            const char *number = path + 17;
            if (!*number) { error_response(server, c, 400, "Bad Request"); return; }
            for (const char *p = number; *p; p++) {
                if (!isdigit((unsigned char)*p) || since > (UINT64_MAX - (unsigned)(*p - '0')) / 10) {
                    error_response(server, c, 400, "Bad Request"); return;
                }
                since = since * 10 + (unsigned)(*p - '0');
            }
        }
        if (server->snapshot && (server->snapshot_sequence != m->sequence ||
            server->snapshot_discontinuity != m->discontinuity || m->now >= server->snapshot_deadline)) snapshot_clear(server);
        bool full = monitor_history_reset(m, since, incremental);
        struct http_payload *payload = full ? server->snapshot : NULL;
        if (payload) payload->references++;
        else {
            if (server->queued_bytes > MAX_QUEUED_BYTES / 2) { error_response(server, c, 503, "Service Unavailable"); return; }
            size_t length; char *json = monitor_json(m, since, incremental, &length);
            if (!json) { error_response(server, c, 503, "Service Unavailable"); return; }
            if (length > MAX_QUEUED_BYTES - server->queued_bytes) {
                free(json); error_response(server, c, 503, "Service Unavailable"); return;
            }
            payload = malloc(sizeof(*payload));
            if (!payload) { free(json); error_response(server, c, 503, "Service Unavailable"); return; }
            *payload = (struct http_payload){.references=1, .length=length, .data=json};
            server->queued_bytes += length;
            if (full) {
                server->snapshot = payload; payload->references++;
                server->snapshot_sequence = m->sequence; server->snapshot_discontinuity = m->discontinuity;
                server->snapshot_deadline = m->now + 1;
            }
        }
        c->payload = payload;
        respond(server, c, 200, "OK", "application/json; charset=utf-8", payload->data, payload->length);
    } else if (!strncmp(path, "/api/stats?", 11)) error_response(server, c, 400, "Bad Request");
    else error_response(server, c, 404, "Not Found");
}

void http_step(struct http_server *server, unsigned slot, short events, struct monitor *m, struct linux_runtime *runtime) {
    struct http_connection *c = &server->connections[slot];
    if (c->fd < 0) return;
    if (events & (POLLERR | POLLNVAL)) { connection_close(server, c); return; }
    if (!c->header_length && (events & POLLIN)) {
        for (;;) {
            ssize_t n = recv(c->fd, c->request + c->received, sizeof(c->request) - 1 - c->received, 0);
            if (!n) { connection_close(server, c); return; }
            if (n < 0) {
                if (errno == EINTR) continue;
                if (errno != EAGAIN && errno != EWOULDBLOCK) connection_close(server, c);
                break;
            }
            c->received += (size_t)n; c->request[c->received] = '\0';
            if (memchr(c->request, '\0', c->received)) { error_response(server, c, 400, "Bad Request"); break; }
            if (strstr(c->request, "\r\n\r\n")) { request_response(server, c, m, runtime); break; }
            if (c->received == sizeof(c->request) - 1) { error_response(server, c, 431, "Request Header Fields Too Large"); break; }
        }
    }
    if (c->fd >= 0 && c->header_length && (events & (POLLIN | POLLOUT))) {
        size_t header_sent = c->sent < c->header_length ? c->sent : c->header_length;
        size_t body_sent = c->sent - header_sent;
        struct iovec parts[2] = {
            {.iov_base=c->header + header_sent, .iov_len=c->header_length - header_sent},
            {.iov_base=c->response ? (void *)(c->response + body_sent) : NULL, .iov_len=c->response_length - body_sent}
        };
        struct msghdr message = {.msg_iov=parts, .msg_iovlen=2};
        ssize_t n = sendmsg(c->fd, &message, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (n > 0) c->sent += (size_t)n;
        else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) { connection_close(server, c); return; }
        if (c->sent == c->header_length + c->response_length) connection_close(server, c);
    }
    if (c->fd >= 0 && (events & POLLHUP)) connection_close(server, c);
}

void http_expire(struct http_server *server, double now) {
    if (server->snapshot && now >= server->snapshot_deadline) snapshot_clear(server);
    for (unsigned j = 0; j < HTTP_CONNECTIONS; j++)
        if (server->connections[j].fd >= 0 && now >= server->connections[j].deadline) connection_close(server, &server->connections[j]);
}

void http_close(struct http_server *server) {
    for (unsigned j = 0; j < HTTP_CONNECTIONS; j++) connection_close(server, &server->connections[j]);
    snapshot_clear(server);
    if (server->fd >= 0) close(server->fd);
}
