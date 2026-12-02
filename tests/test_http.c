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
        request_response(&server, &server.connections[i], m);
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
    request_response(&server, &server.connections[0], m);
    const unsigned char *old = server.connections[0].response;
    size_t old_length = server.connections[0].response_length;
    monitor_sample(m, 3);
    snprintf(server.connections[1].request, sizeof(server.connections[1].request), "GET /api/stats HTTP/1.1\r\n\r\n");
    request_response(&server, &server.connections[1], m);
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
        http_step(&server, 0, POLLOUT, NULL);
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

int main(void) {
    test_static_body_is_not_copied();
    test_full_snapshot_is_shared();
    test_cache_eviction_keeps_inflight_body_alive();
    test_partial_header_and_body_writes();
    test_snapshot_allocation_is_compact();
    puts("http: 5 body-sharing/cache/partial-write/allocation tests passed");
}
