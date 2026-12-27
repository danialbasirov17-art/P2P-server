#include "p2p.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <openssl/evp.h>
#include <sys/epoll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include <limits.h>

int p2p_valid_name(const char *name) {
    size_t i;
    if (name == NULL || name[0] == '\0' || name[0] == '.') return 0;
    for (i = 0; name[i] != '\0'; ++i) {
        unsigned char c = (unsigned char)name[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'))
            return 0;
        if (i >= 255) return 0;
    }
    return 1;
}

int p2p_parse_u64(const char *text, uint64_t *out) {
    char *end = NULL;
    unsigned long long value;
    if (text == NULL || *text == '\0' || *text == '-') return -1;
    errno = 0;
    value = strtoull(text, &end, 10);
    if (errno != 0 || end == text || *end != '\0') return -1;
    *out = (uint64_t)value;
    return 0;
}

int p2p_parse_port(const char *text, uint16_t *out) {
    uint64_t value;
    if (p2p_parse_u64(text, &value) != 0 || value == 0 || value > 65535)
        return -1;
    *out = (uint16_t)value;
    return 0;
}

void p2p_hex(const unsigned char *src, size_t len, char *dst) {
    static const char digits[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < len; ++i) {
        dst[i * 2] = digits[src[i] >> 4];
        dst[i * 2 + 1] = digits[src[i] & 15U];
    }
    dst[len * 2] = '\0';
}

static int wait_fd_epoll(int fd, uint32_t events, int timeout_ms) {
    int epfd, rc;
    struct epoll_event ev, ready;
    epfd = epoll_create1(EPOLL_CLOEXEC);
    if (epfd < 0) return -1;
    memset(&ev, 0, sizeof(ev)); ev.events = events; ev.data.fd = fd;
    if (epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &ev) != 0) { close(epfd); return -1; }
    do { rc = epoll_wait(epfd, &ready, 1, timeout_ms); } while (rc < 0 && errno == EINTR);
    close(epfd);
    if (rc == 0) { errno = ETIMEDOUT; return -1; }
    if (rc < 0 || (ready.events & (EPOLLERR | EPOLLHUP))) return -1;
    return 0;
}

static int hash_stream(FILE *file, uint64_t offset, size_t limit,
                       int bounded, char hex[P2P_HASH_HEX + 1]) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned char buf[65536];
    unsigned int digest_len = 0;
    size_t n;
    size_t total = 0;
    int rc = -1;
    if (ctx == NULL || EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) != 1) goto done;
    if (fseeko(file, (off_t)offset, SEEK_SET) != 0) goto done;
    while (!bounded || total < limit) {
        size_t want = sizeof(buf);
        if (bounded && want > limit - total) want = limit - total;
        n = fread(buf, 1, want, file);
        if (n > 0) {
            if (EVP_DigestUpdate(ctx, buf, n) != 1) goto done;
            total += n;
        }
        if (n < want) {
            if (ferror(file)) goto done;
            if (bounded && total != limit) goto done;
            break;
        }
    }
    if (EVP_DigestFinal_ex(ctx, digest, &digest_len) != 1 || digest_len != 32)
        goto done;
    p2p_hex(digest, digest_len, hex);
    rc = 0;
done:
    EVP_MD_CTX_free(ctx);
    return rc;
}

int p2p_sha256_file(const char *path, char hex[P2P_HASH_HEX + 1]) {
    FILE *file = fopen(path, "rb");
    int rc;
    if (file == NULL) return -1;
    rc = hash_stream(file, 0, 0, 0, hex);
    if (fclose(file) != 0) rc = -1;
    return rc;
}

int p2p_sha256_range(const char *path, uint64_t offset, size_t length,
                     char hex[P2P_HASH_HEX + 1]) {
    FILE *file = fopen(path, "rb");
    int rc;
    if (file == NULL) return -1;
    rc = hash_stream(file, offset, length, 1, hex);
    if (fclose(file) != 0) rc = -1;
    return rc;
}

int p2p_send_all(int fd, const void *buffer, size_t length) {
    const unsigned char *p = buffer;
    size_t sent = 0;
    while (sent < length) {
        ssize_t n = send(fd, p + sent, length - sent, MSG_NOSIGNAL);
        if (n > 0) sent += (size_t)n;
        else if (n < 0 && errno == EINTR) continue;
        else return -1;
    }
    return 0;
}

int p2p_recv_line(int fd, char *buf, size_t cap) {
    size_t used = 0;
    while (used + 1 < cap) {
        char c;
        ssize_t n = recv(fd, &c, 1, 0);
        if (n == 1) {
            if (c == '\n') { buf[used] = '\0'; return (int)used; }
            if (c != '\r') buf[used++] = c;
        } else if (n < 0 && errno == EINTR) continue;
        else return -1;
    }
    errno = EMSGSIZE;
    return -1;
}

int p2p_connect(const char *host, uint16_t port, int timeout_ms) {
    struct addrinfo hints;
    struct addrinfo *result = NULL, *it;
    char service[6];
    int fd = -1;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    (void)snprintf(service, sizeof(service), "%u", (unsigned)port);
    if (getaddrinfo(host, service, &hints, &result) != 0) return -1;
    for (it = result; it != NULL; it = it->ai_next) {
        struct timeval tv;
        int flags, connected = 0;
        fd = socket(it->ai_family, it->ai_socktype, it->ai_protocol);
        if (fd < 0) continue;
        tv.tv_sec = timeout_ms / 1000;
        tv.tv_usec = (timeout_ms % 1000) * 1000;
        (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        flags = fcntl(fd, F_GETFL, 0);
        if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) { close(fd); fd = -1; continue; }
        if (connect(fd, it->ai_addr, it->ai_addrlen) == 0) connected = 1;
        else if (errno == EINPROGRESS) {
            int rc, error = 0; socklen_t error_len = sizeof(error);
            rc = wait_fd_epoll(fd, EPOLLOUT, timeout_ms);
            if (rc == 0 && getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &error_len) == 0 && error == 0)
                connected = 1;
        }
        if (connected) break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(result);
    return fd;
}

int p2p_set_nonblock(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return -1;
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

int p2p_listen(uint16_t port, int backlog) {
    int fd, one = 1;
    struct sockaddr_in addr;
    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) != 0) {
        close(fd); return -1;
    }
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(port);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        listen(fd, backlog) != 0 || p2p_set_nonblock(fd) != 0) {
        close(fd); return -1;
    }
    return fd;
}

SSL_CTX *p2p_tls_server_context(const char *cert, const char *key) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (ctx == NULL) return NULL;
    if (SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) != 1 ||
        SSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION) != 1 ||
        SSL_CTX_use_certificate_chain_file(ctx, cert) != 1 ||
        SSL_CTX_use_PrivateKey_file(ctx, key, SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(ctx) != 1) {
        SSL_CTX_free(ctx); return NULL;
    }
    SSL_CTX_set_options(ctx, SSL_OP_NO_COMPRESSION | SSL_OP_NO_RENEGOTIATION);
    return ctx;
}

SSL_CTX *p2p_tls_client_context(const char *ca_file) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (ctx == NULL) return NULL;
    if (SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) != 1 ||
        SSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION) != 1 ||
        SSL_CTX_load_verify_locations(ctx, ca_file, NULL) != 1) {
        SSL_CTX_free(ctx); return NULL;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    SSL_CTX_set_options(ctx, SSL_OP_NO_COMPRESSION | SSL_OP_NO_RENEGOTIATION);
    return ctx;
}

SSL *p2p_tls_server_session(SSL_CTX *ctx, int fd) {
    SSL *ssl = SSL_new(ctx);
    if (ssl == NULL) return NULL;
    if (SSL_set_fd(ssl, fd) != 1) { SSL_free(ssl); return NULL; }
    SSL_set_accept_state(ssl);
    return ssl;
}

SSL *p2p_tls_client_session(SSL_CTX *ctx, int fd, const char *host) {
    SSL *ssl = SSL_new(ctx);
    unsigned char address[16];
    int is_ip;
    if (ssl == NULL) return NULL;
    if (SSL_set_fd(ssl, fd) != 1) { SSL_free(ssl); return NULL; }
    is_ip=inet_pton(AF_INET, host, address) == 1 || inet_pton(AF_INET6, host, address) == 1;
    if (!is_ip && SSL_set_tlsext_host_name(ssl, host) != 1) { SSL_free(ssl); return NULL; }
    if (is_ip) {
        if (X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl), host) != 1) { SSL_free(ssl); return NULL; }
    } else if (SSL_set1_host(ssl, host) != 1) { SSL_free(ssl); return NULL; }
    SSL_set_connect_state(ssl);
    return ssl;
}

int p2p_tls_handshake(SSL *ssl, int server_side, int *want_event) {
    int rc = server_side ? SSL_accept(ssl) : SSL_connect(ssl);
    int err;
    if (rc == 1) return 1;
    err = SSL_get_error(ssl, rc);
    if (err == SSL_ERROR_WANT_READ) { *want_event = 1; return 0; }
    if (err == SSL_ERROR_WANT_WRITE) { *want_event = 2; return 0; }
    return -1;
}

int p2p_tls_wait(SSL *ssl, int want_event, int timeout_ms) {
    int fd = SSL_get_fd(ssl);
    if (fd < 0) return -1;
    return wait_fd_epoll(fd, want_event == 2 ? EPOLLOUT : EPOLLIN, timeout_ms);
}

ssize_t p2p_tls_read(SSL *ssl, void *buf, size_t cap, int *want_event) {
    int rc, err;
    if (cap > INT_MAX) cap = INT_MAX;
    rc = SSL_read(ssl, buf, (int)cap);
    if (rc > 0) return rc;
    err = SSL_get_error(ssl, rc);
    if (err == SSL_ERROR_WANT_READ) { *want_event = 1; return -2; }
    if (err == SSL_ERROR_WANT_WRITE) { *want_event = 2; return -2; }
    if (err == SSL_ERROR_ZERO_RETURN) return 0;
    return -1;
}

ssize_t p2p_tls_write(SSL *ssl, const void *buf, size_t len, int *want_event) {
    int rc, err;
    if (len > INT_MAX) len = INT_MAX;
    rc = SSL_write(ssl, buf, (int)len);
    if (rc > 0) return rc;
    err = SSL_get_error(ssl, rc);
    if (err == SSL_ERROR_WANT_READ) { *want_event = 1; return -2; }
    if (err == SSL_ERROR_WANT_WRITE) { *want_event = 2; return -2; }
    if (err == SSL_ERROR_ZERO_RETURN) return 0;
    return -1;
}

int p2p_tls_client_connect(const char *host, uint16_t port, int timeout_ms,
                           SSL_CTX *ctx, SSL **ssl_out) {
    int fd = p2p_connect(host, port, timeout_ms), want = 0, rc;
    SSL *ssl;
    if (fd < 0) return -1;
    ssl = p2p_tls_client_session(ctx, fd, host);
    if (ssl == NULL) { close(fd); return -1; }
    do {
        rc = p2p_tls_handshake(ssl, 0, &want);
        if (rc == 0 && p2p_tls_wait(ssl, want, timeout_ms) != 0) rc = -1;
    } while (rc == 0);
    if (rc != 1) { SSL_free(ssl); close(fd); return -1; }
    *ssl_out = ssl;
    return fd;
}

int p2p_tls_send_all(SSL *ssl, const void *buffer, size_t length) {
    const unsigned char *p = buffer;
    size_t sent = 0;
    int want = 0;
    while (sent < length) {
        ssize_t n = p2p_tls_write(ssl, p + sent, length - sent, &want);
        if (n > 0) sent += (size_t)n;
        else if (n == -2) { if (p2p_tls_wait(ssl, want, 10000) != 0) return -1; }
        else return -1;
    }
    return 0;
}

int p2p_tls_recv_line(SSL *ssl, char *buf, size_t cap) {
    size_t used = 0;
    int want = 0;
    while (used + 1 < cap) {
        char c;
        ssize_t n = p2p_tls_read(ssl, &c, 1, &want);
        if (n == 1) {
            if (c == '\n') { buf[used] = '\0'; return (int)used; }
            if (c != '\r') buf[used++] = c;
        } else if (n == -2) { if (p2p_tls_wait(ssl, want, 10000) != 0) return -1; }
        else return -1;
    }
    errno = EMSGSIZE;
    return -1;
}
