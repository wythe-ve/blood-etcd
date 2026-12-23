/* Only the interop test package links these observers. The real resolver
   worker, transport, OpenSSL certificate checks and shutdown stay in use. */
#define _GNU_SOURCE
#include <netdb.h>
#include <openssl/ssl.h>
#include <stdatomic.h>
#include <string.h>
#include <time.h>

static atomic_int stalled;
static atomic_int shutdown_calls;

int etcd_tls_test_stalled_lookups(void) { return atomic_load(&stalled); }
int etcd_tls_test_shutdown_calls(void) { return atomic_load(&shutdown_calls); }

static int lookup(const char *host, const char *service, const struct addrinfo *hints,
                  struct addrinfo **result) {
    if (strcmp(host, "stalled.etcd.test") == 0) {
        struct timespec delay = { .tv_sec = 1, .tv_nsec = 200000000 };
        atomic_fetch_add(&stalled, 1);
        nanosleep(&delay, NULL);
        return EAI_AGAIN;
    }
    if (strcmp(host, "api.etcd.test") == 0) {
        struct addrinfo numeric = *hints;
        numeric.ai_flags |= AI_NUMERICHOST;
        return getaddrinfo("127.0.0.1", service, &numeric, result);
    }
    return getaddrinfo(host, service, hints, result);
}

static int observe_shutdown(SSL *ssl) {
    atomic_fetch_add(&shutdown_calls, 1);
    return SSL_shutdown(ssl);
}

/* Scope interception to this translation unit, not the Blood host runtime. */
#define getaddrinfo lookup
#define SSL_shutdown observe_shutdown
#include "etcd_tls.c"
