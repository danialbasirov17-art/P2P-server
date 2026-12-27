#ifndef P2P_H
#define P2P_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <openssl/ssl.h>

#define P2P_DEFAULT_TRACKER_PORT 9000
#define P2P_DEFAULT_CHUNK_SIZE 16384U
#define P2P_MAX_LINE 4096U
#define P2P_MAX_PEERS 128U
#define P2P_MAX_FILES 1024U
#define P2P_HASH_HEX 64U

int p2p_valid_name(const char *name);
int p2p_parse_u64(const char *text, uint64_t *out);
int p2p_parse_port(const char *text, uint16_t *out);
int p2p_sha256_file(const char *path, char hex[P2P_HASH_HEX + 1]);
int p2p_sha256_range(const char *path, uint64_t offset, size_t length,
                     char hex[P2P_HASH_HEX + 1]);
int p2p_send_all(int fd, const void *buf, size_t len);
int p2p_recv_line(int fd, char *buf, size_t cap);
int p2p_connect(const char *host, uint16_t port, int timeout_ms);
int p2p_listen(uint16_t port, int backlog);
int p2p_set_nonblock(int fd);
void p2p_hex(const unsigned char *src, size_t len, char *dst);
SSL_CTX *p2p_tls_server_context(const char *cert, const char *key);
SSL_CTX *p2p_tls_client_context(const char *ca_file);
SSL *p2p_tls_server_session(SSL_CTX *ctx, int fd);
SSL *p2p_tls_client_session(SSL_CTX *ctx, int fd, const char *host);
int p2p_tls_handshake(SSL *ssl, int server_side, int *want_event);
ssize_t p2p_tls_read(SSL *ssl, void *buf, size_t cap, int *want_event);
ssize_t p2p_tls_write(SSL *ssl, const void *buf, size_t len, int *want_event);
int p2p_tls_wait(SSL *ssl, int want_event, int timeout_ms);
int p2p_tls_client_connect(const char *host, uint16_t port, int timeout_ms,
                           SSL_CTX *ctx, SSL **ssl_out);
int p2p_tls_send_all(SSL *ssl, const void *buf, size_t len);
int p2p_tls_recv_line(SSL *ssl, char *buf, size_t cap);

int tracker_run(uint16_t port, const char *cert, const char *key);
int peer_run(const char *tracker_host, uint16_t tracker_port,
             uint16_t listen_port, const char *share_dir,
             uint32_t chunk_size, const char *cert, const char *key,
             const char *ca_file);
int peer_download(const char *tracker_host, uint16_t tracker_port,
                  uint16_t listen_port, const char *share_dir,
                  const char *name, uint32_t chunk_size, const char *cert,
                  const char *key, const char *ca_file);

#endif
