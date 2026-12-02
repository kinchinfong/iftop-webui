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
#include <unistd.h>

#define MAX_QUEUED_BYTES (32u * 1024u * 1024u)

static void connection_close(struct http_server *server, struct http_connection *c) {
    if (c->fd >= 0) close(c->fd);
    if (c->response) { server->queued_bytes -= c->response_length; free(c->response); }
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
        server->connections[j].fd = fd; server->connections[j].deadline = now + 5;
    }
}

static void respond(struct http_server *server, struct http_connection *c, unsigned status,
                    const char *reason, const char *type, const void *body, size_t body_length) {
    char header[1024];
    int n = snprintf(header, sizeof(header),
        "HTTP/1.1 %u %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\n"
        "Connection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n"
        "Referrer-Policy: no-referrer\r\n"
        "Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; "
        "img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'\r\n"
        "%s\r\n", status, reason, type, body_length, status == 405 ? "Allow: GET\r\n" : "");
    if (n < 0 || (size_t)n >= sizeof(header) || body_length > MAX_QUEUED_BYTES - (size_t)n ||
        server->queued_bytes > MAX_QUEUED_BYTES - (size_t)n - body_length) { connection_close(server, c); return; }
    size_t length = (size_t)n + body_length;
    c->response = malloc(length);
    if (!c->response) { connection_close(server, c); return; }
    memcpy(c->response, header, (size_t)n); memcpy(c->response + n, body, body_length);
    c->response_length = length; server->queued_bytes += length;
}

static void error_response(struct http_server *server, struct http_connection *c, unsigned status, const char *reason) {
    respond(server, c, status, reason, "text/plain; charset=utf-8", reason, strlen(reason));
}

static void request_response(struct http_server *server, struct http_connection *c, const struct monitor *m) {
    char *end = strstr(c->request, "\r\n");
    if (!end) { error_response(server, c, 400, "Bad Request"); return; }
    *end = '\0';
    char method[8], path[256], version[16]; int consumed = 0;
    if (sscanf(c->request, "%7s %255s %15s%n", method, path, version, &consumed) != 3 ||
        c->request[consumed] || (strcmp(version, "HTTP/1.1") && strcmp(version, "HTTP/1.0"))) {
        error_response(server, c, 400, "Bad Request"); return;
    }
    if (strcmp(method, "GET")) { error_response(server, c, 405, "Method Not Allowed"); return; }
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
        if (server->queued_bytes > MAX_QUEUED_BYTES / 2) { error_response(server, c, 503, "Service Unavailable"); return; }
        size_t length; char *json = monitor_json(m, since, incremental, &length);
        if (!json) error_response(server, c, 503, "Service Unavailable");
        else { respond(server, c, 200, "OK", "application/json; charset=utf-8", json, length); free(json); }
    } else if (!strncmp(path, "/api/stats?", 11)) error_response(server, c, 400, "Bad Request");
    else error_response(server, c, 404, "Not Found");
}

void http_step(struct http_server *server, unsigned slot, short events, const struct monitor *m) {
    struct http_connection *c = &server->connections[slot];
    if (c->fd < 0) return;
    if (events & (POLLERR | POLLNVAL)) { connection_close(server, c); return; }
    if (!c->response && (events & POLLIN)) {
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
            if (strstr(c->request, "\r\n\r\n")) { request_response(server, c, m); break; }
            if (c->received == sizeof(c->request) - 1) { error_response(server, c, 431, "Request Header Fields Too Large"); break; }
        }
    }
    if (c->fd >= 0 && c->response && (events & (POLLIN | POLLOUT))) {
        ssize_t n = send(c->fd, c->response + c->sent, c->response_length - c->sent, MSG_NOSIGNAL);
        if (n > 0) c->sent += (size_t)n;
        else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) { connection_close(server, c); return; }
        if (c->sent == c->response_length) connection_close(server, c);
    }
    if (c->fd >= 0 && (events & POLLHUP)) connection_close(server, c);
}

void http_expire(struct http_server *server, double now) {
    for (unsigned j = 0; j < HTTP_CONNECTIONS; j++)
        if (server->connections[j].fd >= 0 && now >= server->connections[j].deadline) connection_close(server, &server->connections[j]);
}

void http_close(struct http_server *server) {
    for (unsigned j = 0; j < HTTP_CONNECTIONS; j++) connection_close(server, &server->connections[j]);
    if (server->fd >= 0) close(server->fd);
}
