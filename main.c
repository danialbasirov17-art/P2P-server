#include "p2p.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void usage(FILE *out) {
    fprintf(out,
        "Usage:\n"
        "  p2p tracker [--port PORT] [--cert FILE --key FILE]\n"
        "  p2p seed --tracker HOST [--tracker-port PORT] --port PORT --dir DIR [--chunk BYTES] [--cert FILE --key FILE --ca FILE]\n"
        "  p2p download --tracker HOST [--tracker-port PORT] --port PORT --dir DIR [--chunk BYTES] [--cert FILE --key FILE --ca FILE] NAME\n"
        "\nTracker and peer listeners use nonblocking epoll sockets and TLS.\n");
}

static int number(const char *s, unsigned long max, unsigned long *out) {
    char *end = NULL;
    unsigned long n;
    if (!s || !*s || *s == '-') return -1;
    errno = 0;
    n = strtoul(s, &end, 10);
    if (errno || end == s || *end || n == 0 || n > max) return -1;
    *out = n;
    return 0;
}

int main(int argc, char **argv) {
    const char *mode;
    const char *host = "127.0.0.1", *dir = ".", *name = NULL;
    const char *cert="cert.pem",*key="key.pem",*ca="ca.pem";
    unsigned long tracker_port = P2P_DEFAULT_TRACKER_PORT;
    unsigned long port = 6881, chunk = P2P_DEFAULT_CHUNK_SIZE, parsed;
    int i;
    if (argc < 2) { usage(stderr); return 2; }
    mode = argv[1];
    if (strcmp(mode, "tracker") == 0) {
        for (i = 2; i < argc; ++i) {
            if (strcmp(argv[i], "--port") == 0 && i + 1 < argc && number(argv[++i],65535,&parsed)==0) port=parsed;
            else if (strcmp(argv[i], "--cert") == 0 && i + 1 < argc) cert=argv[++i];
            else if (strcmp(argv[i], "--key") == 0 && i + 1 < argc) key=argv[++i];
            else { usage(stderr); return 2; }
        }
        return tracker_run((uint16_t)port,cert,key);
    }
    for (i = 2; i < argc; ++i) {
        if (strcmp(argv[i], "--tracker") == 0 && i + 1 < argc) host = argv[++i];
        else if (strcmp(argv[i], "--tracker-port") == 0 && i + 1 < argc && number(argv[++i],65535,&parsed)==0) tracker_port=parsed;
        else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc && number(argv[++i],65535,&parsed)==0) port=parsed;
        else if (strcmp(argv[i], "--dir") == 0 && i + 1 < argc) dir=argv[++i];
        else if (strcmp(argv[i], "--chunk") == 0 && i + 1 < argc && number(argv[++i],1048576,&parsed)==0) chunk=parsed;
        else if (strcmp(argv[i], "--cert") == 0 && i + 1 < argc) cert=argv[++i];
        else if (strcmp(argv[i], "--key") == 0 && i + 1 < argc) key=argv[++i];
        else if (strcmp(argv[i], "--ca") == 0 && i + 1 < argc) ca=argv[++i];
        else if (argv[i][0] != '-' && name == NULL) name=argv[i];
        else { usage(stderr); return 2; }
    }
    if (strcmp(mode,"seed")==0 && name==NULL)
        return peer_run(host,(uint16_t)tracker_port,(uint16_t)port,dir,(uint32_t)chunk,cert,key,ca);
    if (strcmp(mode,"download")==0 && name!=NULL)
        return peer_download(host,(uint16_t)tracker_port,(uint16_t)port,dir,name,(uint32_t)chunk,cert,key,ca);
    usage(stderr);
    return 2;
}
