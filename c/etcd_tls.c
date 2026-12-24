#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <poll.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

typedef struct etcd_tls_conn {
    SSL *ssl;
    int fd;
    bool needs_abort;
} etcd_tls_conn_t;

static int64_t monotonic_ms_now(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return -1;
    }
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int64_t deadline_after(int64_t timeout_ms) {
    int64_t now = monotonic_ms_now();
    if (now < 0) {
        return -1;
    }
    if (timeout_ms <= 0) {
        timeout_ms = 5000;
    }
    return timeout_ms > INT64_MAX - now ? INT64_MAX : now + timeout_ms;
}

static int64_t deadline_remaining(int64_t deadline_ms) {
    int64_t now = monotonic_ms_now();
    if (now < 0 || deadline_ms < 0) {
        return -1;
    }
    return now < deadline_ms ? deadline_ms - now : 0;
}

static int poll_fd_until(int fd, short events, int64_t deadline_ms) {
    for (;;) {
        int64_t rem = deadline_remaining(deadline_ms);
        if (rem <= 0) {
            return (int)rem;
        }
        struct pollfd pfd = { .fd = fd, .events = events };
        int rc = poll(&pfd, 1, rem > INT_MAX ? INT_MAX : (int)rem);
        if (rc < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (rc > 0) {
            rem = deadline_remaining(deadline_ms);
            return rem > 0 ? 1 : (int)rem;
        }
    }
}

// DNS SNI is an ASCII hostname (internationalized names use A-labels), not a
// wildcard, URL, or DNS search expression. IP literals are handled separately.
static bool valid_dns_name(const char *host) {
    size_t label = 0;
    char prev = '\0';
    for (size_t i = 0; host[i] != '\0'; ++i) {
        char c = host[i];
        if (i == 253) {
            return false;
        }
        if (c == '.') {
            if (label == 0 || prev == '-') {
                return false;
            }
            label = 0;
        } else {
            if (++label > 63 || !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                    (c >= '0' && c <= '9') || (c == '-' && label > 1))) {
                return false;
            }
        }
        prev = c;
    }
    return label != 0 && prev != '-';
}

static struct addrinfo *lookup_tcp(const char *host, uint16_t port, bool numeric) {
    char service[6];
    snprintf(service, sizeof(service), "%u", (unsigned)port);
    struct addrinfo hints = {
        .ai_flags = AI_NUMERICSERV | (numeric ? AI_NUMERICHOST : 0),
        .ai_family = AF_UNSPEC,
        .ai_socktype = SOCK_STREAM,
        .ai_protocol = IPPROTO_TCP,
    };
    struct addrinfo *result = NULL;
    return getaddrinfo(host, service, &hints, &result) == 0 ? result : NULL;
}

// getaddrinfo can block inside NSS even after the caller's deadline. Each
// detached worker owns its copy of the request and completes its own cleanup;
// the process-wide cap keeps stalled workers from piling up on retries.
enum { DNS_TIMEOUT_MS = 2000, MAX_RESOLVER_JOBS = 4 };
static atomic_uint resolver_jobs;

typedef struct {
    _Atomic(struct addrinfo *) result;
    atomic_uint refs;
    int done;
    uint16_t port;
    char host[];
} resolve_job_t;

static void resolver_release(resolve_job_t *job) {
    if (atomic_fetch_sub(&job->refs, 1) == 1) {
        struct addrinfo *result = atomic_load(&job->result);
        if (result) {
            freeaddrinfo(result);
        }
        close(job->done);
        free(job);
        atomic_fetch_sub(&resolver_jobs, 1);
    }
}

static void *resolver_worker(void *arg) {
    resolve_job_t *job = arg;
    atomic_store(&job->result, lookup_tcp(job->host, job->port, false));
    uint64_t ready = 1;
    while (write(job->done, &ready, sizeof(ready)) < 0 && errno == EINTR) {
    }
    resolver_release(job);
    return NULL;
}

static struct addrinfo *resolve_tcp(const char *host, uint16_t port, bool numeric, int64_t deadline_ms) {
    if (deadline_remaining(deadline_ms) <= 0) {
        return NULL;
    }
    if (numeric) {
        return lookup_tcp(host, port, true);
    }
    int64_t dns_deadline = deadline_after(DNS_TIMEOUT_MS);
    if (deadline_ms < dns_deadline) {
        dns_deadline = deadline_ms;
    }

    unsigned jobs = atomic_load(&resolver_jobs);
    do {
        if (jobs >= MAX_RESOLVER_JOBS) {
            return NULL;
        }
    } while (!atomic_compare_exchange_weak(&resolver_jobs, &jobs, jobs + 1));

    size_t host_size = strlen(host) + 1;
    resolve_job_t *job = malloc(sizeof(*job) + host_size);
    int done = job ? eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK) : -1;
    if (done < 0) {
        free(job);
        atomic_fetch_sub(&resolver_jobs, 1);
        return NULL;
    }
    atomic_init(&job->result, NULL);
    atomic_init(&job->refs, 1);
    job->done = done;
    job->port = port;
    memcpy(job->host, host, host_size);

    pthread_attr_t attr;
    if (pthread_attr_init(&attr) != 0) {
        resolver_release(job);
        return NULL;
    }
    int rc = pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    if (rc == 0) {
        pthread_t thread;
        atomic_store(&job->refs, 2);
        rc = pthread_create(&thread, &attr, resolver_worker, job);
        if (rc != 0) {
            resolver_release(job);
        }
    }
    pthread_attr_destroy(&attr);

    struct addrinfo *result = NULL;
    if (rc == 0 && poll_fd_until(done, POLLIN, dns_deadline) > 0) {
        result = atomic_exchange(&job->result, NULL);
    }
    resolver_release(job);
    return result;
}

static int connect_tcp_nonblock(const char *host, uint16_t port, bool numeric, int64_t deadline_ms) {
    struct addrinfo *res = resolve_tcp(host, port, numeric, deadline_ms);
    if (!res) {
        return -1;
    }

    int fd = -1;
    for (const struct addrinfo *ai = res; ai && deadline_remaining(deadline_ms) > 0; ai = ai->ai_next) {
        int s = socket(ai->ai_family, ai->ai_socktype | SOCK_NONBLOCK | SOCK_CLOEXEC, ai->ai_protocol);
        if (s < 0) {
            continue;
        }
        int one = 1;
        setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

        if (connect(s, ai->ai_addr, ai->ai_addrlen) == 0) {
            fd = s;
            break;
        }
        if (errno == EINPROGRESS && poll_fd_until(s, POLLOUT, deadline_ms) > 0) {
            int so_err = 0;
            socklen_t slen = sizeof(so_err);
            if (getsockopt(s, SOL_SOCKET, SO_ERROR, &so_err, &slen) == 0 && so_err == 0) {
                fd = s;
                break;
            }
        }
        close(s);
    }
    freeaddrinfo(res);
    return fd;
}

static int reject_password(char *buf, int size, int rwflag, void *userdata) {
    (void)buf;
    (void)size;
    (void)rwflag;
    (void)userdata;
    // Negative means no password is available, not an empty password.
    return -1;
}

static SSL *new_tls_client(const char *ca_path, const char *cert_path, const char *key_path, int64_t *status) {
    *status = -3;
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) {
        return NULL;
    }

    SSL *ssl = NULL;
    if (SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) != 1) {
        goto done;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    // Never call OpenSSL's default PEM UI: loading a key must not consume application input.
    SSL_CTX_set_default_passwd_cb(ctx, reject_password);

    *status = -4;
    if (SSL_CTX_load_verify_locations(ctx, ca_path, NULL) != 1) {
        goto done;
    }
    *status = -5;
    if (SSL_CTX_use_certificate_chain_file(ctx, cert_path) != 1) {
        goto done;
    }
    *status = -6;
    if (SSL_CTX_use_PrivateKey_file(ctx, key_path, SSL_FILETYPE_PEM) != 1) {
        goto done;
    }
    *status = -7;
    if (SSL_CTX_check_private_key(ctx) != 1) {
        goto done;
    }

    static const unsigned char alpn_h2[] = { 2, 'h', '2' };
    *status = -8;
    if (SSL_CTX_set_alpn_protos(ctx, alpn_h2, sizeof(alpn_h2)) != 0) {
        goto done;
    }
    *status = -9;
    ssl = SSL_new(ctx);
done:
    SSL_CTX_free(ctx);
    return ssl;
}

static bool set_peer_identity(SSL *ssl, const char *host, bool numeric) {
    X509_VERIFY_PARAM *param = SSL_get0_param(ssl);
    if (numeric) {
        return X509_VERIFY_PARAM_set1_ip_asc(param, host) == 1;
    }
    X509_VERIFY_PARAM_set_hostflags(param,
        X509_CHECK_FLAG_NEVER_CHECK_SUBJECT | X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
    return SSL_set_tlsext_host_name(ssl, host) == 1 &&
        X509_VERIFY_PARAM_set1_host(param, host, 0) == 1;
}

// OpenSSL's default socket BIO can deliver SIGPIPE when the peer closes.
// All TLS output (including alerts during reads and shutdown) must use send
// with MSG_NOSIGNAL. Leave the application's signal disposition untouched.
static int socket_write(BIO *bio, const char *data, int size) {
    int fd = (int)(intptr_t)BIO_get_data(bio);
    BIO_clear_retry_flags(bio);
    int n = (int)send(fd, data, (size_t)size, MSG_NOSIGNAL);
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
        BIO_set_retry_write(bio);
    }
    return n;
}

static long socket_ctrl(BIO *bio, int cmd, long arg, void *ptr) {
    (void)bio;
    (void)arg;
    (void)ptr;
    return cmd == BIO_CTRL_FLUSH; // No output buffering.
}

static pthread_once_t write_once = PTHREAD_ONCE_INIT;
static BIO_METHOD *write_method;

static void init_write_method(void) {
    int index = BIO_get_new_index();
    if (index < 0) {
        return;
    }
    BIO_METHOD *method = BIO_meth_new(index | BIO_TYPE_SOURCE_SINK, "etcd socket writer");
    if (method && BIO_meth_set_write(method, socket_write) && BIO_meth_set_ctrl(method, socket_ctrl)) {
        write_method = method;
    } else {
        BIO_meth_free(method);
    }
}

static bool attach_socket(SSL *ssl, int fd) {
    pthread_once(&write_once, init_write_method);
    if (!write_method) {
        return false;
    }
    BIO *out = BIO_new(write_method);
    if (!out) {
        return false;
    }
    BIO *in = BIO_new_socket(fd, BIO_NOCLOSE);
    if (!in) {
        BIO_free(out);
        return false;
    }
    BIO_set_data(out, (void *)(intptr_t)fd);
    BIO_set_init(out, 1);
    SSL_set_bio(ssl, in, out);
    return true;
}

static bool tls_wants_io(int error) {
    return error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE;
}

static int tls_wait_io(int fd, int error, int64_t deadline_ms) {
    return poll_fd_until(fd, error == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT, deadline_ms);
}

etcd_tls_conn_t *etcd_tls_connect(
    const char *host,
    uint16_t port,
    const char *ca_path,
    const char *cert_path,
    const char *key_path,
    int64_t timeout_ms,
    int64_t *status
) {
    struct in_addr v4;
    struct in6_addr v6;
    bool numeric = inet_pton(AF_INET, host, &v4) == 1 || inet_pton(AF_INET6, host, &v6) == 1;
    if (!numeric && !valid_dns_name(host)) {
        *status = -1;
        return NULL;
    }

    int64_t deadline = deadline_after(timeout_ms);
    SSL *ssl = new_tls_client(ca_path, cert_path, key_path, status);
    if (!ssl) {
        return NULL;
    }
    int fd = -1;
    *status = -10;
    if (!set_peer_identity(ssl, host, numeric)) {
        goto fail;
    }
    *status = -2;
    fd = connect_tcp_nonblock(host, port, numeric, deadline);
    if (fd < 0) {
        goto fail;
    }
    *status = -11;
    if (!attach_socket(ssl, fd)) {
        goto fail;
    }

    for (;;) {
        *status = -12;
        if (deadline_remaining(deadline) <= 0) {
            goto fail;
        }
        ERR_clear_error();
        int rc = SSL_connect(ssl);
        if (rc == 1) {
            break;
        }
        int error = SSL_get_error(ssl, rc);
        if (!tls_wants_io(error)) {
            *status = SSL_get_verify_result(ssl) == X509_V_OK ? -13 : -16;
            goto fail;
        }
        if (tls_wait_io(fd, error, deadline) <= 0) {
            goto fail;
        }
    }
    if (deadline_remaining(deadline) <= 0) {
        goto fail;
    }

    const unsigned char *alpn = NULL;
    unsigned int alpn_len = 0;
    SSL_get0_alpn_selected(ssl, &alpn, &alpn_len);
    *status = -15;
    if (alpn_len != 2 || alpn[0] != 'h' || alpn[1] != '2') {
        goto fail;
    }

    *status = -14;
    etcd_tls_conn_t *conn = malloc(sizeof(*conn));
    if (!conn) {
        goto fail;
    }
    *conn = (etcd_tls_conn_t){ .ssl = ssl, .fd = fd };
    *status = 0;
    return conn;

fail:
    SSL_free(ssl);
    if (fd >= 0) {
        close(fd);
    }
    return NULL;
}

static int64_t fail_io(etcd_tls_conn_t *conn, int64_t code) {
    // In particular, SSL_write after WANT_* must be retried with the same
    // buffer; returning to the caller abandons that write and poisons the stream.
    conn->needs_abort = true;
    return code;
}

int64_t etcd_tls_write(etcd_tls_conn_t *conn, const uint8_t *buf, size_t len, int64_t timeout_ms) {
    if (conn->needs_abort) {
        return -3;
    }
    int64_t deadline = deadline_after(timeout_ms);
    size_t sent = 0;
    while (sent < len) {
        int64_t rem = deadline_remaining(deadline);
        if (rem <= 0) {
            return fail_io(conn, rem == 0 ? -2 : -3);
        }
        int chunk = (len - sent) > 65536 ? 65536 : (int)(len - sent);
        ERR_clear_error();
        int rc = SSL_write(conn->ssl, buf + sent, chunk);
        if (rc > 0) {
            sent += (size_t)rc;
            continue;
        }
        int error = SSL_get_error(conn->ssl, rc);
        if (!tls_wants_io(error)) {
            return fail_io(conn, -3);
        }
        int ready = tls_wait_io(conn->fd, error, deadline);
        if (ready <= 0) {
            return fail_io(conn, ready == 0 ? -2 : -3);
        }
    }
    return (int64_t)sent;
}

int64_t etcd_tls_read(etcd_tls_conn_t *conn, uint8_t *buf, size_t cap, int64_t timeout_ms) {
    if (cap == 0) {
        return -1;
    }
    if (conn->needs_abort) {
        return -3;
    }
    int64_t deadline = deadline_after(timeout_ms);
    int chunk = cap > 65536 ? 65536 : (int)cap;
    for (;;) {
        int64_t rem = deadline_remaining(deadline);
        if (rem <= 0) {
            return fail_io(conn, rem == 0 ? -2 : -3);
        }
        ERR_clear_error();
        int rc = SSL_read(conn->ssl, buf, chunk);
        if (rc > 0) {
            return (int64_t)rc;
        }
        int error = SSL_get_error(conn->ssl, rc);
        if (error == SSL_ERROR_ZERO_RETURN) {
            return 0;
        }
        if (!tls_wants_io(error)) {
            return fail_io(conn, -3);
        }
        int ready = tls_wait_io(conn->fd, error, deadline);
        if (ready <= 0) {
            return fail_io(conn, ready == 0 ? -2 : -3);
        }
    }
}

void etcd_tls_abort(etcd_tls_conn_t *conn) {
    SSL_free(conn->ssl);
    close(conn->fd);
    free(conn);
}

void etcd_tls_close(etcd_tls_conn_t *conn) {
    if (!conn->needs_abort) {
        // Best-effort close_notify; do not wait for a peer on the nonblocking socket.
        ERR_clear_error();
        SSL_shutdown(conn->ssl);
    }
    etcd_tls_abort(conn);
}
