#include "p2p.h"

#include <arpa/inet.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define HASH_A "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
#define HASH_B "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

static pid_t tracker_pid = -1;
static uint16_t tracker_port;
static SSL_CTX *client_ctx;

static void cleanup(void) {
    if (tracker_pid > 0) {
        (void)kill(tracker_pid, SIGTERM);
        while (waitpid(tracker_pid, NULL, 0) < 0 && errno == EINTR) {}
        tracker_pid = -1;
    }
    SSL_CTX_free(client_ctx);
    client_ctx = NULL;
}

/* Ask the OS for an unused local port for this isolated tracker process. */
static int choose_port(uint16_t *port) {
    struct sockaddr_in addr;
    socklen_t len = sizeof(addr);
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        getsockname(fd, (struct sockaddr *)&addr, &len) != 0) {
        close(fd);
        return -1;
    }
    *port = ntohs(addr.sin_port);
    close(fd);
    return 0;
}

static int start_tracker(const char *cert, const char *key) {
    char port_text[6];
    struct timespec delay = {0, 100000000L};
    int attempt;
    if (choose_port(&tracker_port) != 0) return -1;
    (void)snprintf(port_text, sizeof(port_text), "%u", (unsigned)tracker_port);
    tracker_pid = fork();
    if (tracker_pid < 0) return -1;
    if (tracker_pid == 0) {
        execl("./build/p2p", "p2p", "tracker", "--port", port_text,
              "--cert", cert, "--key", key, (char *)NULL);
        perror("exec tracker");
        _exit(127);
    }
    for (attempt = 0; attempt < 50; ++attempt) {
        SSL *ssl = NULL;
        int status;
        int fd = p2p_tls_client_connect("127.0.0.1", tracker_port, 500, client_ctx, &ssl);
        if (fd >= 0) {
            SSL_free(ssl);
            close(fd);
            return 0;
        }
        if (waitpid(tracker_pid, &status, WNOHANG) == tracker_pid) {
            tracker_pid = -1;
            fprintf(stderr, "tracker exited before becoming ready\n");
            return -1;
        }
        (void)nanosleep(&delay, NULL);
    }
    fprintf(stderr, "tracker did not become ready\n");
    return -1;
}

static int expect_line(SSL *ssl, const char *expected) {
    char actual[P2P_MAX_LINE + 1];
    if (p2p_tls_recv_line(ssl, actual, sizeof(actual)) < 0) {
        fprintf(stderr, "  failed to read response\n");
        return -1;
    }
    if (strcmp(actual, expected) != 0) {
        fprintf(stderr, "  expected [%s], received [%s]\n", expected, actual);
        return -1;
    }
    return 0;
}

/* Each exchange uses only the public tracker protocol. */
static int exchange(const char *command, const char *const *lines, size_t count) {
    SSL *ssl = NULL;
    size_t i;
    int rc = -1;
    int fd = p2p_tls_client_connect("127.0.0.1", tracker_port, 3000, client_ctx, &ssl);
    if (fd < 0) {
        fprintf(stderr, "  connection failed\n");
        return -1;
    }
    if (p2p_tls_send_all(ssl, command, strlen(command)) != 0) goto done;
    for (i = 0; i < count; ++i)
        if (expect_line(ssl, lines[i]) != 0) goto done;
    rc = 0;
done:
    SSL_free(ssl);
    close(fd);
    return rc;
}

static int unknown_file(void) {
    const char *lines[] = {"NOFILE"};
    return exchange("GET missing.bin\n", lines, 1);
}

static int incomplete_commands(void) {
    const char *syntax[] = {"ERR syntax"};
    const char *command[] = {"ERR command"};
    if (exchange("GET\n", syntax, 1) != 0 ||
        exchange("ANNOUNCE sample.bin\n", syntax, 1) != 0) return -1;
    return exchange("UNKNOWN\n", command, 1);
}

static int announce_and_get(void) {
    const char *ok[] = {"OK"};
    const char *file[] = {"FILE 123 " HASH_A " 1 16384", "127.0.0.1 6881"};
    if (exchange("ANNOUNCE sample.bin 123 " HASH_A " 6881 16384\n", ok, 1) != 0) return -1;
    return exchange("GET sample.bin\n", file, 2);
}

static int duplicate_and_second_peer(void) {
    const char *ok[] = {"OK"};
    const char *one[] = {"FILE 123 " HASH_A " 1 16384", "127.0.0.1 6881"};
    const char *two[] = {"FILE 123 " HASH_A " 2 16384", "127.0.0.1 6881", "127.0.0.1 6882"};
    if (exchange("ANNOUNCE duplicate.bin 123 " HASH_A " 6881 16384\n", ok, 1) != 0 ||
        exchange("ANNOUNCE duplicate.bin 123 " HASH_A " 6881 16384\n", ok, 1) != 0 ||
        exchange("GET duplicate.bin\n", one, 2) != 0 ||
        exchange("ANNOUNCE duplicate.bin 123 " HASH_A " 6882 16384\n", ok, 1) != 0) return -1;
    return exchange("GET duplicate.bin\n", two, 3);
}

static int conflicting_metadata(void) {
    const char *ok[] = {"OK"};
    const char *conflict[] = {"ERR conflict"};
    const char *unchanged[] = {"FILE 123 " HASH_A " 1 16384", "127.0.0.1 6881"};
    if (exchange("ANNOUNCE conflict.bin 123 " HASH_A " 6881 16384\n", ok, 1) != 0 ||
        exchange("ANNOUNCE conflict.bin 124 " HASH_A " 6883 16384\n", conflict, 1) != 0 ||
        exchange("ANNOUNCE conflict.bin 123 " HASH_B " 6883 16384\n", conflict, 1) != 0 ||
        exchange("ANNOUNCE conflict.bin 123 " HASH_A " 6883 8192\n", conflict, 1) != 0) return -1;
    return exchange("GET conflict.bin\n", unchanged, 2);
}

static int independent_empty_file(void) {
    const char *ok[] = {"OK"};
    const char *file[] = {"FILE 0 " HASH_B " 1 8192", "127.0.0.1 7000"};
    if (exchange("ANNOUNCE empty.bin 0 " HASH_B " 7000 8192\n", ok, 1) != 0) return -1;
    return exchange("GET empty.bin\n", file, 2);
}

static int multiple_commands_on_connection(void) {
    SSL *ssl = NULL;
    const char *ok[] = {"OK"};
    const char *commands = "GET missing.bin\nGET pipeline.bin\n";
    int rc = -1;
    if (exchange("ANNOUNCE pipeline.bin 0 " HASH_B " 7000 8192\n", ok, 1) != 0) return -1;
    int fd = p2p_tls_client_connect("127.0.0.1", tracker_port, 3000, client_ctx, &ssl);
    if (fd < 0) return -1;
    if (p2p_tls_send_all(ssl, commands, strlen(commands)) == 0 &&
        expect_line(ssl, "NOFILE") == 0 &&
        expect_line(ssl, "FILE 0 " HASH_B " 1 8192") == 0 &&
        expect_line(ssl, "127.0.0.1 7000") == 0) rc = 0;
    SSL_free(ssl);
    close(fd);
    return rc;
}

int main(int argc, char **argv) {
    struct test_case { const char *name; int (*run)(void); };
    const struct test_case cases[] = {
        {"unknown file", unknown_file},
        {"incomplete and unknown commands", incomplete_commands},
        {"announce and get", announce_and_get},
        {"duplicate and second peer", duplicate_and_second_peer},
        {"conflicting metadata", conflicting_metadata},
        {"independent empty file", independent_empty_file},
        {"multiple commands on one connection", multiple_commands_on_connection}
    };
    size_t i;
    int failures = 0;
    if (argc != 4) {
        fprintf(stderr, "Usage: %s CERT KEY CA\n", argv[0]);
        return 2;
    }
    (void)signal(SIGPIPE, SIG_IGN);
    if (atexit(cleanup) != 0) return 1;
    client_ctx = p2p_tls_client_context(argv[3]);
    if (!client_ctx) { fprintf(stderr, "cannot load CA\n"); return 1; }
    if (start_tracker(argv[1], argv[2]) != 0) return 1;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        int result = cases[i].run();
        printf("[%s] %s\n", result == 0 ? "PASS" : "FAIL", cases[i].name);
        if (result != 0) ++failures;
    }
    printf("%zu cases, %d failed\n", sizeof(cases) / sizeof(cases[0]), failures);
    return failures ? 1 : 0;
}
