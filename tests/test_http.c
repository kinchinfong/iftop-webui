#include "../src/http.c"
#include <assert.h>
#include <malloc.h>

static void initialize(struct http_server *server) {
    memset(server, 0, sizeof(*server)); server->fd = -1;
    for (unsigned i = 0; i < HTTP_CONNECTIONS; i++) server->connections[i].fd = -1;
}

static void test_static_body_is_not_copied(void) {
    struct http_server server; initialize(&server);
    static const char body[] = "test response";
    respond(&server, &server.connections[0], 200, "OK", "text/plain", body, sizeof(body) - 1);
    assert((const void *)server.connections[0].response == body);
    http_close(&server);
}

static void test_full_snapshot_is_shared(void) {
    struct monitor *m = calloc(1, sizeof(*m)); assert(m); monitor_init(m, 1);
    assert(monitor_add_interface(m, "br-main")); monitor_sample(m, 2);
    struct http_server server; initialize(&server);
    for (unsigned i = 0; i < 2; i++) {
        snprintf(server.connections[i].request, sizeof(server.connections[i].request), "GET /api/stats HTTP/1.1\r\n\r\n");
        request_response(&server, &server.connections[i], m, NULL);
    }
    assert(server.connections[0].response == server.connections[1].response);
    assert(server.queued_bytes == server.connections[0].response_length);
    http_close(&server); assert(!server.queued_bytes); free(m);
}

static void test_cache_eviction_keeps_inflight_body_alive(void) {
    struct monitor *m = malloc(sizeof(*m)); assert(m); monitor_init(m, 1);
    assert(monitor_add_interface(m, "br-main")); monitor_sample(m, 2);
    struct http_server server; initialize(&server);
    snprintf(server.connections[0].request, sizeof(server.connections[0].request), "GET /api/stats HTTP/1.1\r\n\r\n");
    request_response(&server, &server.connections[0], m, NULL);
    const unsigned char *old = server.connections[0].response;
    size_t old_length = server.connections[0].response_length;
    monitor_sample(m, 3);
    snprintf(server.connections[1].request, sizeof(server.connections[1].request), "GET /api/stats HTTP/1.1\r\n\r\n");
    request_response(&server, &server.connections[1], m, NULL);
    assert(old != server.connections[1].response && strstr((const char *)old, "\"sequence\":1"));
    assert(server.queued_bytes == old_length + server.connections[1].response_length);
    connection_close(&server, &server.connections[0]); connection_close(&server, &server.connections[1]);
    http_expire(&server, 5); assert(!server.queued_bytes);
    http_close(&server); free(m);
}

static void test_partial_header_and_body_writes(void) {
    struct http_server server; initialize(&server);
    int sockets[2]; assert(!socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sockets));
    int send_buffer = 1024; assert(!setsockopt(sockets[0], SOL_SOCKET, SO_SNDBUF, &send_buffer, sizeof(send_buffer)));
    server.connections[0].fd = sockets[0];
    unsigned char body[65536], received[sizeof(body) + 1024];
    for (size_t i = 0; i < sizeof(body); i++) body[i] = (unsigned char)(i % 251);
    respond(&server, &server.connections[0], 200, "OK", "application/octet-stream", body, sizeof(body));
    size_t total = server.connections[0].header_length + sizeof(body), count = 0;
    for (unsigned iterations = 0; iterations < 1000 && (server.connections[0].fd >= 0 || count < total); iterations++) {
        http_step(&server, 0, POLLOUT, NULL, NULL);
        ssize_t n;
        while ((n = recv(sockets[1], received + count, sizeof(received) - count, 0)) > 0) count += (size_t)n;
        assert(count <= total);
    }
    assert(count == total && server.connections[0].fd == -1);
    assert(!memcmp(received, "HTTP/1.1 200 OK\r\n", 17));
    assert(!memcmp(received + total - sizeof(body), body, sizeof(body)));
    close(sockets[1]); http_close(&server);
}

static void test_snapshot_allocation_is_compact(void) {
    struct monitor *m = malloc(sizeof(*m)); assert(m); monitor_init(m, 1);
    assert(monitor_add_interface(m, "br-main")); m->sequence = HISTORY; m->client_count = 128;
    for (unsigned j = 0; j < m->client_count; j++) {
        struct client *c = &m->clients[j]; c->used = true; c->interfaces = 1;
        snprintf(c->key, sizeof(c->key), "client-%u", j);
        snprintf(c->hostname, sizeof(c->hostname), "client-%u", j);
        assert(ip_parse(&c->addresses[c->address_count++], "192.0.2.2"));
    }
    size_t length; char *json = monitor_json(m, 0, false, &length); assert(json);
    assert(malloc_usable_size(json) <= length + 4096);
    free(json); free(m);
}

static void test_drop_reset_clears_counts_and_cached_snapshot(void) {
    struct monitor *m = malloc(sizeof(*m)); assert(m); monitor_init(m, 1);
    struct linux_runtime runtime; linux_init(&runtime);
    assert(monitor_add_interface(m, "br-main")); assert(monitor_add_interface(m, "wg0"));
    m->interfaces[0].drops = 1279462; m->interfaces[1].drops = 42;
    monitor_counters(m, 0, 100, 100, true); monitor_counters(m, 0, 200, 300, true); monitor_sample(m, 2);
    snprintf(m->interfaces[1].error, sizeof(m->interfaces[1].error), "capture interrupted; retrying");
    struct http_server server; initialize(&server);
    snprintf(server.connections[0].request, sizeof(server.connections[0].request), "GET /api/stats HTTP/1.1\r\n\r\n");
    request_response(&server, &server.connections[0], m, &runtime);
    assert(strstr((const char *)server.connections[0].response, "\"drops\":1279462"));
    snprintf(server.connections[1].request, sizeof(server.connections[1].request),
             "POST /api/drops/reset HTTP/1.1\r\nX-Requested-With: iftop-webui\r\n\r\n");
    request_response(&server, &server.connections[1], m, &runtime);
    assert(strstr(server.connections[1].header, "200 OK"));
    assert(!m->interfaces[0].drops && !m->interfaces[1].drops);
    assert(m->sequence == 1 && m->interfaces[0].history.current.up == 1600);
    assert(strstr((const char *)server.connections[1].response, "capture interrupted; retrying"));
    assert(!strstr((const char *)server.connections[1].response, "\"drops\":1279462"));
    snprintf(server.connections[2].request, sizeof(server.connections[2].request), "GET /api/stats HTTP/1.1\r\n\r\n");
    request_response(&server, &server.connections[2], m, &runtime);
    assert(!strstr((const char *)server.connections[2].response, "\"drops\":1279462"));
    assert(strstr((const char *)server.connections[0].response, "\"drops\":1279462"));
    http_close(&server); assert(!server.queued_bytes); free(m);
}

static void test_drop_reset_requires_post_and_request_header(void) {
    const char *requests[] = {
        "GET /api/drops/reset HTTP/1.1\r\n\r\n",
        "POST /api/drops/reset HTTP/1.1\r\n\r\n",
        "POST /api/drops/reset HTTP/1.1\r\nContent-Type: text/plain\r\n\r\nX-Requested-With: iftop-webui\r\n",
        "POST /api/drops/reset HTTP/1.1\r\nX-Requested-With: wrong\r\n\r\n"
    };
    struct monitor *m = malloc(sizeof(*m)); assert(m); monitor_init(m, 1);
    assert(monitor_add_interface(m, "br-main")); m->interfaces[0].drops = 123;
    struct http_server server; initialize(&server);
    for (unsigned j = 0; j < sizeof(requests) / sizeof(requests[0]); j++) {
        snprintf(server.connections[j].request, sizeof(server.connections[j].request), "%s", requests[j]);
        request_response(&server, &server.connections[j], m, NULL);
        assert(strstr(server.connections[j].header, j ? "403 Forbidden" : "404 Not Found"));
        assert(m->interfaces[0].drops == 123);
    }
    http_close(&server); free(m);
}

static void test_drop_reset_reports_kernel_read_failure(void) {
    struct monitor *m = malloc(sizeof(*m)); assert(m); monitor_init(m, 1);
    assert(monitor_add_interface(m, "br-main")); m->interfaces[0].drops = 123;
    struct linux_runtime runtime; linux_init(&runtime);
    runtime.captures[0].fd = socket(AF_UNIX, SOCK_DGRAM, 0); assert(runtime.captures[0].fd >= 0);
    struct http_server server; initialize(&server);
    snprintf(server.connections[0].request, sizeof(server.connections[0].request),
             "POST /api/drops/reset HTTP/1.1\r\nX-Requested-With: iftop-webui\r\n\r\n");
    request_response(&server, &server.connections[0], m, &runtime);
    assert(strstr(server.connections[0].header, "500 Internal Server Error"));
    assert(m->interfaces[0].drops == 123);
    linux_close(&runtime); http_close(&server); free(m);
}

int main(void) {
    test_static_body_is_not_copied();
    test_full_snapshot_is_shared();
    test_cache_eviction_keeps_inflight_body_alive();
    test_partial_header_and_body_writes();
    test_snapshot_allocation_is_compact();
    test_drop_reset_clears_counts_and_cached_snapshot();
    test_drop_reset_requires_post_and_request_header();
    test_drop_reset_reports_kernel_read_failure();
    puts("http: 8 body-sharing/cache/partial-write/allocation/drop-reset tests passed");
}
