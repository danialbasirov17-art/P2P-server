#include "p2p.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <signal.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>

#define TRACKER_EVENTS 128
#define TRACKER_PEERS 128
#define OUT_CAP 65536

typedef struct {
    char ip[INET_ADDRSTRLEN];
    uint16_t port;
    int active;
} Peer;

typedef struct {
    char name[256];
    char hash[P2P_HASH_HEX + 1];
    uint64_t size;
    uint32_t chunk;
    Peer peers[TRACKER_PEERS];
    int used;
} SharedFile;

typedef struct {
    int fd;
    SSL *ssl;
    int tls_ready;
    int tls_pending;
    int tls_want;
    char input[P2P_MAX_LINE + 1];
    size_t input_len;
    char output[OUT_CAP];
    size_t output_len;
    size_t output_pos;
    int close_after_write;
} Client;

static SharedFile files[P2P_MAX_FILES];
static size_t file_count;

// ищет файл в таблице по имени
static SharedFile *find_file(const char *name) {
    size_t i;
    for (i = 0; i < file_count; ++i)
        if (files[i].used && strcmp(files[i].name, name) == 0) return &files[i];
    return NULL;
}

// дописывает текст в выходной буфер
static void response(Client *c, const char *text) {
    size_t n = strlen(text);
    if (c->output_len + n >= sizeof(c->output)) {
        c->close_after_write = 1;
        return;
    }
    memcpy(c->output + c->output_len, text, n);
    c->output_len += n;
}

// основная проверка и изменение таблицы
static void handle_announce(Client *c, const char *name, const char *size_s, const char *hash, const char *port_s, const char *chunk_s, const char *ip) {
    uint64_t size, chunk64;
    uint16_t port;
    SharedFile *f;
    size_t i;
    if (!p2p_valid_name(name) || strlen(hash) != P2P_HASH_HEX || p2p_parse_u64(size_s, &size) != 0 || p2p_parse_port(port_s, &port) != 0 ||
        p2p_parse_u64(chunk_s, &chunk64) != 0 || chunk64 == 0 || chunk64 > 1048576) {   // проверка имени файла
        response(c, "ERR invalid\n"); return;
    }
    for (i = 0; i < P2P_HASH_HEX; ++i) // проверка, что хеш состоит из 16-чных символов
        if (!((hash[i] >= '0' && hash[i] <= '9') || (hash[i] >= 'a' && hash[i] <= 'f') || (hash[i] >= 'A' && hash[i] <= 'F'))) {
            response(c, "ERR invalid\n"); return;
        }
    f = find_file(name);
    if (f != NULL && (f->size != size || strcasecmp(f->hash, hash) != 0 || f->chunk != (uint32_t)chunk64)) { // сравнение хеша, размера куска
        response(c, "ERR conflict\n"); return;
    }
    if (f == NULL) { // добавление записи, если файл новый
        if (file_count >= P2P_MAX_FILES) { 
            response(c, "ERR full\n");
            return;
        }
        f = &files[file_count++];
        memset(f, 0, sizeof(*f));
        (void)snprintf(f->name, sizeof(f->name), "%s", name);
        (void)snprintf(f->hash, sizeof(f->hash), "%s", hash);
        f->size = size;
        f->chunk = (uint32_t)chunk64;
        f->used = 1;
    }
    for (i = 0; i < TRACKER_PEERS; ++i) { // найти пира с таким (ip, port)
        if (f->peers[i].active && f->peers[i].port == port && strcmp(f->peers[i].ip, ip) == 0) break;
    }
    if (i == TRACKER_PEERS) {
        for (i = 0; i < TRACKER_PEERS && f->peers[i].active; ++i) {}
    }
    if (i == TRACKER_PEERS) { // нет слотов 
        response(c, "ERR full\n");
        return;
    }
    f->peers[i].active = 1; // занять первый свободный слот
    f->peers[i].port = port;
    (void)snprintf(f->peers[i].ip, sizeof(f->peers[i].ip), "%s", ip);
    response(c, "OK\n");
}

// проверка имени и поиск файла по нему
static void handle_get(Client *c, const char *name) {
    SharedFile *f;
    char line[256];
    size_t i, count = 0;
    if (!p2p_valid_name(name)) { // проверка имени 
        response(c, "ERR invalid\n");
        return; 
    }
    f = find_file(name); // найти файл
    if (f == NULL) { 
        response(c, "NOFILE\n"); 
        return;
    }
    for (i = 0; i < TRACKER_PEERS; ++i) 
        if (f->peers[i].active)
            ++count; // число активных пиров
    (void)snprintf(line, sizeof(line), "FILE %llu %s %zu %u\n", (unsigned long long)f->size, f->hash, count, f->chunk);
    response(c, line);
    for (i = 0; i < TRACKER_PEERS; ++i) {
        if (!f->peers[i].active) continue;
        (void)snprintf(line, sizeof(line), "%s %u\n", f->peers[i].ip, (unsigned)f->peers[i].port);
        response(c, line);
    }
}

// работа со строкой и диспетчеризование команды
static void process_line(Client *c, const char *ip) {
    char copy[P2P_MAX_LINE + 1];
    char *save = NULL, *cmd, *a, *b, *extra;
    memcpy(copy, c->input, c->input_len + 1);
    cmd = strtok_r(copy, " \t", &save);
    if (cmd == NULL) return;
    if (strcmp(cmd, "ANNOUNCE") == 0) { // нужно 5 аргументов 
        char *hash, *port, *chunk;
        a = strtok_r(NULL, " \t", &save);
        b = strtok_r(NULL, " \t", &save);
        hash = strtok_r(NULL, " \t", &save);
        port = strtok_r(NULL, " \t", &save);
        chunk = strtok_r(NULL, " \t", &save);
        extra = strtok_r(NULL, " \t", &save);
        if (!a || !b || !hash || !port || !chunk || extra)
            response(c, "ERR syntax\n");
        else
            handle_announce(c, a, b, hash, port, chunk, ip);
    } else if (strcmp(cmd, "GET") == 0) { // нужен ровно 1 аргумент
        a = strtok_r(NULL, " \t", &save);
        extra = strtok_r(NULL, " \t", &save);
        if (!a || extra) 
            response(c, "ERR syntax\n");
        else handle_get(c, a);
    } else {
        response(c, "ERR command\n");
    }
}

// управление подпиской в epoll
static void modify_interest(int epfd, Client *c) {
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.data.ptr = c;
    ev.events = EPOLLRDHUP;
    if (!c->tls_ready) ev.events |= c->tls_want == 2 ? EPOLLOUT : EPOLLIN; // пока handshake не завершён, ждём то, чего просит OpenSSL
    else if (c->tls_pending != 0) ev.events |= c->tls_want == 2 ? EPOLLOUT : EPOLLIN; // если есть неоконченная TLS-операция
    else if (c->output_pos < c->output_len) ev.events |= EPOLLOUT; // если есть непереданный ответ
    else ev.events |= EPOLLIN;
    (void)epoll_ctl(epfd, EPOLL_CTL_MOD, c->fd, &ev);
}

int tracker_run(uint16_t port, const char *cert, const char *key) {
    int listen_fd = p2p_listen(port, 256); // создание слушающего сокета
    int epfd;
    SSL_CTX *tls_ctx = p2p_tls_server_context(cert, key); // создание TLS-контекста сервера
    struct epoll_event ev, ready[TRACKER_EVENTS];
    if (listen_fd < 0) { 
        perror("listen");
        SSL_CTX_free(tls_ctx);
        return 1;
    }
    if (tls_ctx == NULL) { 
        fprintf(stderr,"cannot load TLS certificate/key\n");
        close(listen_fd); 
        return 1;
    }
    epfd = epoll_create1(EPOLL_CLOEXEC); // создание epoll-инстанса
    if (epfd < 0) { 
        perror("epoll_create1");
        close(listen_fd);
        SSL_CTX_free(tls_ctx); 
        return 1;
    }
    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN;
    ev.data.fd = listen_fd;
    if (epoll_ctl(epfd, EPOLL_CTL_ADD, listen_fd, &ev) != 0) {
        perror("epoll_ctl");
        close(epfd); 
        close(listen_fd); 
        SSL_CTX_free(tls_ctx); 
        return 1;
    }
    (void)signal(SIGPIPE, SIG_IGN);  // игнор сигнала
    fprintf(stderr, "tracker listening on 0.0.0.0:%u (epoll)\n", (unsigned)port);
    for (;;) {
        int n = epoll_wait(epfd, ready, TRACKER_EVENTS, -1), k;
        if (n < 0) { if (errno == EINTR) continue; perror("epoll_wait"); break; }
        for (k = 0; k < n; ++k) {
            if (ready[k].data.fd == listen_fd) { // если событие на слушающем сокете
                for (;;) {
                    struct sockaddr_in addr; socklen_t alen = sizeof(addr);
                    int fd = accept4(listen_fd, (struct sockaddr *)&addr, &alen, SOCK_NONBLOCK | SOCK_CLOEXEC); // принятие соединений
                    Client *c;
                    if (fd < 0) { 
                        if (errno == EINTR) continue; 
                        break;
                    }
                    c = calloc(1, sizeof(*c)); // создание клиента
                    if (!c) { 
                        close(fd);
                        continue;
                    }
                    c->ssl = p2p_tls_server_session(tls_ctx, fd); // создание TLS-сессии
                    if (c->ssl == NULL) { 
                        close(fd);
                        free(c);
                        continue;
                    }
                    c->tls_want = 1;
                    c->fd = fd;
                    memset(&ev, 0, sizeof(ev)); 
                    ev.events = EPOLLIN | EPOLLRDHUP; 
                    ev.data.ptr = c;
                    if (epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &ev) != 0) { 
                        SSL_free(c->ssl);
                        close(fd); 
                        free(c);
                    }
                }
                continue;
            }
            {
                Client *c = ready[k].data.ptr;
                int dead = 0;
                if (c == NULL) continue;
                if (ready[k].events & (EPOLLERR | EPOLLHUP | EPOLLRDHUP)) dead = 1;
                if (!dead && !c->tls_ready) { // handshake не закончен
                    int hs=p2p_tls_handshake(c->ssl,1,&c->tls_want);
                    if (hs<0) dead=1;
                    else if (hs==1){
                        c->tls_ready=1;
                        c->tls_want=0;
                    }
                    if (!dead&&!c->tls_ready){ // если всё ещё не готов
                        modify_interest(epfd,c);
                        continue;
                    }
                }
                if (!dead && (ready[k].events & EPOLLIN) &&
                    (c->tls_pending != 2 || c->tls_want == 1)) {
                    for (;;) {
                        char buf[1024]; 
                        ssize_t got = p2p_tls_read(c->ssl, buf, sizeof(buf), &c->tls_want);
                        size_t j;
                        if(got==-2){
                            c->tls_pending=1;
                            break;
                        }
                        if(got>0) c->tls_pending=0;
                        if (got == 0) { 
                            dead = 1; 
                            break;
                        }
                        if (got < 0) { 
                            dead=1; 
                            break; 
                        }
                        for (j=0; j<(size_t)got; ++j) {
                            if (buf[j] == '\n') {
                                struct sockaddr_in peer; 
                                socklen_t plen=sizeof(peer); 
                                char ip[INET_ADDRSTRLEN]="0.0.0.0";
                                c->input[c->input_len]='\0';
                                if (getpeername(c->fd,(struct sockaddr*)&peer,&plen)==0) 
                                    (void)inet_ntop(AF_INET,&peer.sin_addr,ip,sizeof(ip));
                                process_line(c,ip); 
                                c->input_len=0;
                            } else if (buf[j] != '\r') {
                                if (c->input_len >= P2P_MAX_LINE) { 
                                    response(c,"ERR line_too_long\n");
                                    c->close_after_write=1; 
                                    break;
                                }
                                c->input[c->input_len++]=buf[j];
                            }
                        }
                        if (c->output_len > c->output_pos) break;
                    }
                }
                if (!dead && (ready[k].events & EPOLLOUT) && (c->output_pos < c->output_len || (c->tls_pending==2 && c->tls_want==2))) {
                    while (c->output_pos < c->output_len) {
                        ssize_t sent=p2p_tls_write(c->ssl,c->output+c->output_pos,c->output_len-c->output_pos,&c->tls_want);
                        if(sent==-2){
                            c->tls_pending=2;
                            break;
                        }
                        if(sent>0) c->tls_pending=0;
                        if (sent>0) c->output_pos+=(size_t)sent;
                        else { 
                            dead=1;
                            break; 
                        }
                    }
                    if (c->output_pos==c->output_len) {
                        c->output_pos=c->output_len=0;
                        if (c->close_after_write) dead=1;
                    }
                }
                if (dead) { 
                    (void)epoll_ctl(epfd,EPOLL_CTL_DEL,c->fd,NULL);
                    SSL_free(c->ssl); 
                    close(c->fd); 
                    free(c);
                }
                else modify_interest(epfd,c);
            }
        }
    }
    close(epfd); 
    close(listen_fd); 
    SSL_CTX_free(tls_ctx); 
    return 1;
}
