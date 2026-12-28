#include "p2p.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/epoll.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <signal.h>
#include <limits.h>
#include <unistd.h>

#define PEER_EVENTS 256
#define PIECE_HEADER 160
#define PEER_OUT 65536

static uint32_t serving_chunk_size = P2P_DEFAULT_CHUNK_SIZE;

static int write_file_all(int fd, const unsigned char *buf, size_t length) {
    size_t done = 0;
    while (done < length) {
        ssize_t n = write(fd, buf + done, length - done);
        if (n > 0) done += (size_t)n;
        else if (n < 0 && errno == EINTR) continue;
        else return -1;
    }
    return 0;
}

typedef struct {
    int fd;
    SSL *ssl;
    int tls_ready;
    int tls_pending;
    int tls_want;
    char input[P2P_MAX_LINE + 1];
    size_t input_len;
    int file_fd;
    uint64_t remaining;
    unsigned char output[PEER_OUT];
    size_t output_len;
    size_t output_pos;
} PeerClient;

static int join_path(char *dst, size_t cap, const char *dir, const char *name) {
    int n = snprintf(dst, cap, "%s/%s", dir, name);
    return n < 0 || (size_t)n >= cap ? -1 : 0;
}

static void update_peer_interest(int epfd, PeerClient *client) {
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.data.ptr = client;
    ev.events = EPOLLRDHUP;
    if (!client->tls_ready) ev.events|=client->tls_want==2?EPOLLOUT:EPOLLIN;
    else if(client->tls_pending!=0)ev.events|=client->tls_want==2?EPOLLOUT:EPOLLIN;
    else if (client->output_pos < client->output_len || client->remaining > 0)
        ev.events |= EPOLLOUT;
    else ev.events |= EPOLLIN;
    (void)epoll_ctl(epfd, EPOLL_CTL_MOD, client->fd, &ev);
}

static int prepare_piece(PeerClient *client, const char *share_dir) {
    char line[P2P_MAX_LINE + 1], *save = NULL, *cmd, *name, *number, *extra;
    char path[4096], header[PIECE_HEADER];
    uint64_t index, offset;
    struct stat st;
    size_t amount;
    char hash[P2P_HASH_HEX + 1];
    memcpy(line, client->input, client->input_len);
    line[client->input_len] = '\0';
    cmd = strtok_r(line, " \t", &save);
    name = strtok_r(NULL, " \t", &save);
    number = strtok_r(NULL, " \t", &save);
    extra = strtok_r(NULL, " \t", &save);
    if (!cmd || strcmp(cmd,"PIECE") != 0 || !name || !number || extra || !p2p_valid_name(name) || p2p_parse_u64(number,&index)!=0 ||
        join_path(path,sizeof(path),share_dir,name)!=0) goto error;
    client->file_fd = open(path,O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
    if (client->file_fd < 0 || fstat(client->file_fd,&st)!=0 || !S_ISREG(st.st_mode)) goto error;
    if ((uint64_t)index > (UINT64_MAX / serving_chunk_size)) goto error;
    offset=index*(uint64_t)serving_chunk_size;
    if (offset >= (uint64_t)st.st_size && !(offset==0 && st.st_size==0)) goto error;
    amount=(size_t)((uint64_t)st.st_size-offset);
    if (amount>serving_chunk_size) amount=serving_chunk_size;
    if (p2p_sha256_range(path,offset,amount,hash)!=0) goto error;
    (void)snprintf(header,sizeof(header),"DATA %zu %s\n",amount,hash);
    client->output_len=strlen(header);
    memcpy(client->output,header,client->output_len);
    client->output_pos=0;
    if (lseek(client->file_fd,(off_t)offset,SEEK_SET)<0) goto error;
    client->remaining=amount;
    return 0;
error:
    if (client->file_fd>=0) { close(client->file_fd); client->file_fd=-1; }
    client->output_len=(size_t)snprintf((char*)client->output,sizeof(client->output),"ERR invalid_or_unavailable\n");
    client->output_pos=0;
    client->remaining=0;
    return -1;
}

static void close_peer_client(int epfd, PeerClient *client) {
    (void)epoll_ctl(epfd,EPOLL_CTL_DEL,client->fd,NULL);
    if (client->file_fd>=0) close(client->file_fd);
    SSL_free(client->ssl);
    close(client->fd);
    free(client);
}

// цикл как у трекера
static int peer_server(const char *share_dir, uint16_t port, SSL_CTX *tls_ctx) {
    int listener=p2p_listen(port,512), epfd;
    struct epoll_event ev, events[PEER_EVENTS];
    if (listener<0) { 
        perror("peer listen"); 
        return -1; 
    }
    epfd=epoll_create1(EPOLL_CLOEXEC);
    if (epfd<0) { 
        perror("epoll_create1"); 
        close(listener); 
        return -1; 
    }
    memset(&ev,0,sizeof(ev)); 
    ev.events=EPOLLIN; 
    ev.data.fd=listener;
    if (epoll_ctl(epfd,EPOLL_CTL_ADD,listener,&ev)!=0) { 
        perror("epoll_ctl"); 
        close(epfd); 
        close(listener); 
        return -1; 
    }
    (void)signal(SIGPIPE,SIG_IGN);
    fprintf(stderr,"peer listening on 0.0.0.0:%u (epoll)\n",(unsigned)port);
    for (;;) {
        int n=epoll_wait(epfd,events,PEER_EVENTS,-1),i;
        if (n<0) { 
            if(errno==EINTR) continue; 
            perror("epoll_wait"); 
            break; 
        }
        for (i=0; i<n;++i) {
            if(events[i].data.fd==listener) {
                for(;;) {
                    int fd=accept4(listener,NULL,NULL,SOCK_NONBLOCK|SOCK_CLOEXEC);
                    PeerClient *c;
                    if(fd<0) {
                        if(errno==EINTR) continue;
                        break;
                    }
                    c=calloc(1,sizeof(*c)); 
                    if(!c){
                        close(fd);
                        continue;
                    }
                    c->ssl=p2p_tls_server_session(tls_ctx,fd);
                    if(c->ssl==NULL){
                        close(fd);
                        free(c);
                        continue;
                    }
                    c->tls_want=1;
                    c->fd=fd;
                    c->file_fd=-1;
                    memset(&ev,0,sizeof(ev)); 
                    ev.events=EPOLLIN|EPOLLRDHUP;
                    ev.data.ptr=c;
                    if(epoll_ctl(epfd,EPOLL_CTL_ADD,fd,&ev)!=0){
                        close(fd);
                        free(c);
                    }
                }
                continue;
            }
            {
                PeerClient *c=events[i].data.ptr; 
                int dead=0;
                if(events[i].events&(EPOLLERR|EPOLLHUP|EPOLLRDHUP)) dead=1;
                if(!dead&&!c->tls_ready){
                    int hs=p2p_tls_handshake(c->ssl,1,&c->tls_want);
                    if(hs<0) dead=1;
                    else if(hs==1){
                        c->tls_ready=1;
                        c->tls_want=0;
                    }
                    if(!dead && !c->tls_ready){
                        update_peer_interest(epfd,c);
                        continue;
                    }}
                if(!dead && (events[i].events&EPOLLIN) && (c->tls_pending!=2||c->tls_want==1)) {
                    for(;;) {
                        char b[1024];
                        ssize_t got=p2p_tls_read(c->ssl,b,sizeof(b),&c->tls_want);
                        size_t j;
                        if(got==-2){
                            c->tls_pending=1;
                            break;
                        }
                        if(got>0) c->tls_pending=0;
                        if(got==0){
                            dead=1;
                            break;
                        }
                        if(got<0){
                            dead=1;
                            break;
                        }
                        for(j=0; j<(size_t)got; ++j) {
                            if(b[j]=='\n') { 
                                (void)prepare_piece(c,share_dir);
                                c->input_len=0; 
                                break;
                            }
                            if(b[j]!='\r') { 
                                if(c->input_len>=P2P_MAX_LINE){
                                    dead=1;
                                    break;
                                } c->input[c->input_len++]=b[j];
                            }
                        }
                        if(c->output_len>c->output_pos || c->remaining>0) break;
                    }
                }
                if(!dead && (events[i].events&EPOLLOUT) && (c->output_pos<c->output_len || (c->tls_pending==2 && c->tls_want==2))) {
                    while(c->output_pos<c->output_len) {
                        ssize_t sent=p2p_tls_write(c->ssl,c->output+c->output_pos,c->output_len-c->output_pos,&c->tls_want);
                        if(sent==-2){
                            c->tls_pending=2;
                            break;
                        }
                        if(sent>0) c->tls_pending=0;
                        if(sent>0) c->output_pos+=(size_t)sent;
                        else {
                            dead=1;
                            break;
                        }
                    }
                    if (c->output_pos==c->output_len)
                        c->output_pos=c->output_len=0;
                    if(!dead && c->remaining>0 && c->output_len==0) {
                        size_t want=c->remaining>sizeof(c->output)?sizeof(c->output):(size_t)c->remaining;
                        ssize_t got=read(c->file_fd,c->output,want);
                        if(got<0 && errno==EINTR)continue;
                        if(got<=0)dead=1;
                        else {
                            c->output_len=(size_t)got;
                            c->output_pos=0;
                            c->remaining-=(uint64_t)got;
                        }
                    }
                    if(!dead && c->remaining==0 && c->output_len==0) { 
                        close(c->file_fd);
                        c->file_fd=-1;
                    }
                }
                if(dead)
                    close_peer_client(epfd,c);
                else update_peer_interest(epfd,c);
            }
        }
    }
    close(epfd);
    close(listener);
    return -1;
}

// анонс 
static int tracker_announce(const char *host,uint16_t port,const char *name, const char *path,uint16_t peer_port,uint32_t chunk, SSL_CTX *client_ctx) {
    struct stat st;
    char hash[P2P_HASH_HEX+1], line[P2P_MAX_LINE+1], reply[P2P_MAX_LINE+1];
    int fd,n;
    SSL *ssl=NULL;
    if (stat(path,&st)!=0 || !S_ISREG(st.st_mode) || p2p_sha256_file(path,hash)!=0) return -1;
    fd=p2p_tls_client_connect(host,port,5000,client_ctx,&ssl);
    if (fd<0) return -1;
    n=snprintf(line,sizeof(line),"ANNOUNCE %s %llu %s %u %u\n",name, (unsigned long long)st.st_size,hash, (unsigned)peer_port, (unsigned)chunk);
    if(n<0 || (size_t)n>=sizeof(line) || p2p_tls_send_all(ssl,line,(size_t)n)!=0 || p2p_tls_recv_line(ssl,reply,sizeof(reply))<0){
        SSL_free(ssl);
        close(fd);
        return -1;
    }
    SSL_free(ssl); 
    close(fd);
    return strcmp(reply,"OK")==0?0:-1;
}

// запуск сидера
int peer_run(const char *tracker_host,uint16_t tracker_port,uint16_t listen_port, const char *share_dir,uint32_t chunk_size,const char *cert, const char *key,
const char *ca_file) {  
    DIR *dir=opendir(share_dir);
    struct dirent *entry;
    int count=0;
    SSL_CTX *server_ctx, *client_ctx;
    if (chunk_size==0 || chunk_size>1048576U) { // проверка размера чанка
        fprintf(stderr,"invalid chunk size\n");
        if (dir) 
            closedir(dir);
        return 2;
    }
    if(!dir) {
        perror("share directory");
        return 1;
    }
    server_ctx=p2p_tls_server_context(cert,key); // создать серверный TLS-контекст
    client_ctx=p2p_tls_client_context(ca_file); // создать клиентский TLS-контекст
    if (!server_ctx || !client_ctx) {
        fprintf(stderr,"cannot initialize TLS; check certificate, key and CA files\n");
        if(dir) 
            closedir(dir);
        SSL_CTX_free(server_ctx);
        SSL_CTX_free(client_ctx);
        return 1;
    }
    serving_chunk_size=chunk_size;
    while((entry=readdir(dir))!=NULL) {
        char path[4096];
        struct stat st;
        if (!p2p_valid_name(entry->d_name) || join_path(path,sizeof(path),share_dir,entry->d_name)!=0) continue;
        if (lstat(path,&st)!=0 || !S_ISREG(st.st_mode)) continue;
        if (tracker_announce(tracker_host,tracker_port,entry->d_name,path,listen_port,chunk_size,client_ctx)==0) {
            fprintf(stderr,"announced %s (%llu bytes)\n",entry->d_name,(unsigned long long)st.st_size);
            ++count;
        } else fprintf(stderr,"could not announce %s\n",entry->d_name);
    }
    closedir(dir);
    if (count==0) fprintf(stderr,"warning: no files announced; serving directory anyway\n");
    if (peer_server(share_dir,listen_port,server_ctx)!=0){
        SSL_CTX_free(server_ctx);
        SSL_CTX_free(client_ctx);
        return 1;
    }
    SSL_CTX_free(server_ctx);
    SSL_CTX_free(client_ctx);
    return 0;
}

static int request_piece(const char *host,uint16_t port,const char *name,uint64_t index, uint32_t chunk,int out_fd,uint64_t expected_size,const char *part_path,
                         SSL_CTX *client_ctx) {
    int fd;
    char req[512], line[P2P_MAX_LINE+1], hash[P2P_HASH_HEX+1], actual[P2P_HASH_HEX+1];
    char *save=NULL, *kind, *len_s, *hash_s;
    uint64_t length, offset=index*(uint64_t)chunk, expected_length;
    size_t left;
    { SSL *ssl=NULL;
    fd=p2p_tls_client_connect(host,port,10000,client_ctx,&ssl);
      if(fd<0) return -1;
    (void)snprintf(req,sizeof(req),"PIECE %s %llu\n",name,(unsigned long long)index);
    if(p2p_tls_send_all(ssl,req,strlen(req))!=0 || p2p_tls_recv_line(ssl,line,sizeof(line))<0){
        SSL_free(ssl);
        close(fd);
        return -1;
    }
    kind=strtok_r(line," ",&save);
    len_s=strtok_r(NULL," ",&save);
    hash_s=strtok_r(NULL," ",&save);
    if (!kind || strcmp(kind,"DATA")!=0 || !len_s || !hash_s || strlen(hash_s)!=P2P_HASH_HEX || p2p_parse_u64(len_s,&length)!=0){
        SSL_free(ssl);
        close(fd);
        return -1;
    }
    if(offset>expected_size){
        SSL_free(ssl);
        close(fd);
        return -1;
    }
    expected_length=expected_size-offset;
    if(expected_length>chunk)expected_length=chunk;
    if(length!=expected_length){
        SSL_free(ssl);
        close(fd);
        return -1;
    }
    memcpy(hash,hash_s,P2P_HASH_HEX+1);
      left=(size_t)length;
    if (lseek(out_fd,(off_t)offset,SEEK_SET)<0){
        SSL_free(ssl);
        close(fd);
        return -1;
    }
    while(left>0){
        unsigned char buf[65536];
        size_t want=left>sizeof(buf)?sizeof(buf):left;
        int wanted=0;
        ssize_t got=p2p_tls_read(ssl,buf,want,&wanted);
        if(got==-2){
            if(p2p_tls_wait(ssl,wanted,10000)==0)
                continue;
            SSL_free(ssl);
            close(fd);
            return -1;
        }
        if(got<=0){
            SSL_free(ssl);
            close(fd);
            return -1;
        }
        if(write_file_all(out_fd,buf,(size_t)got)!=0){
            SSL_free(ssl);
            close(fd);
            return -1;
        }
        left-=(size_t)got;
    }
    SSL_free(ssl);
    close(fd);
    }
    if(p2p_sha256_range(part_path,offset,(size_t)length,actual)!=0 || strcasecmp(actual,hash)!=0) return -1;
    return 0;
}

int peer_download(const char *tracker_host,uint16_t tracker_port,uint16_t listen_port, const char *share_dir,const char *name,uint32_t chunk_size, const char *cert,
const char *key,const char *ca_file) {
    char line[P2P_MAX_LINE+1], reply[P2P_MAX_LINE+1], target[4096], part[4096]={0};
    char *save=NULL,*word,*size_s,*hash,*count_s,*chunk_s;
    uint64_t size,count64,chunks,idx,chunk64;
    uint16_t peers[P2P_MAX_PEERS];
    char ips[P2P_MAX_PEERS][INET_ADDRSTRLEN];
    size_t peer_count=0,i;
    int fd=-1,part_fd=-1,rc=1;
    SSL *ssl=NULL;
    SSL_CTX *client_ctx=NULL,*server_ctx=NULL;
    char expected_hash[P2P_HASH_HEX+1],actual_hash[P2P_HASH_HEX+1];
    if(!p2p_valid_name(name) || chunk_size==0 || chunk_size>1048576U){
        fprintf(stderr,"invalid file name or chunk size\n");
        return 2;
    }
    client_ctx=p2p_tls_client_context(ca_file);
    if(!client_ctx){
        fprintf(stderr,"cannot load CA certificate\n");
        goto done;
    }
    if(listen_port!=0){
        server_ctx=p2p_tls_server_context(cert,key);
        if(!server_ctx){
            fprintf(stderr,"cannot load TLS certificate/key\n");
            goto done;
        }}
    fd=p2p_tls_client_connect(tracker_host,tracker_port,5000,client_ctx,&ssl);
    if(fd<0){
        perror("tracker TLS connect");
        goto done;
    }
    (void)snprintf(line,sizeof(line),"GET %s\n",name);
    if(p2p_tls_send_all(ssl,line,strlen(line))!=0 || p2p_tls_recv_line(ssl,reply,sizeof(reply))<0)
        goto done;
    if(strcmp(reply,"NOFILE")==0){
        fprintf(stderr,"tracker: NOFILE\n");
        goto done;
    }
    word=strtok_r(reply," ",&save);
    size_s=strtok_r(NULL," ",&save);
    hash=strtok_r(NULL," ",&save);
    count_s=strtok_r(NULL," ",&save);
    chunk_s=strtok_r(NULL," ",&save);
    if(!word || strcmp(word,"FILE")!=0 || !size_s || !hash || !count_s || !chunk_s || p2p_parse_u64(size_s,&size)!=0 || p2p_parse_u64(count_s,&count64)!=0 ||
       count64>P2P_MAX_PEERS || strlen(hash)!=P2P_HASH_HEX || p2p_parse_u64(chunk_s,&chunk64)!=0 || chunk64==0 || chunk64>1048576){
        fprintf(stderr,"bad tracker response\n");
        goto done;
    }
    memcpy(expected_hash,hash,sizeof(expected_hash));
    chunk_size=(uint32_t)chunk64;
    serving_chunk_size=chunk_size;
    for(i=0;i<(size_t)count64;++i){
        char *ip,*port_s;uint16_t p;
        if(p2p_tls_recv_line(ssl,line,sizeof(line))<0) goto done;
        save=NULL;
        ip=strtok_r(line," ",&save);
        port_s=strtok_r(NULL," ",&save);
        if(!ip||!port_s || p2p_parse_port(port_s,&p)!=0 || peer_count>=P2P_MAX_PEERS || strlen(ip)>=INET_ADDRSTRLEN) goto done;
        (void)snprintf(ips[peer_count],sizeof(ips[peer_count]),"%s",ip);
        peers[peer_count++]=p;
    }
    SSL_free(ssl);
    ssl=NULL;
    close(fd);
    fd=-1;
    if (size>(uint64_t)INT64_MAX){
        fprintf(stderr,"file is too large for this platform\n");
        goto done;
    }
    if(peer_count==0&&size!=0){
        fprintf(stderr,"no active peers\n");
        goto done;
    }
    if(join_path(target,sizeof(target),share_dir,name)!=0 || snprintf(part,sizeof(part),"%s/.%s.part",share_dir,name)>=(int)sizeof(part)) goto done;
    part_fd=open(part,O_CREAT|O_TRUNC|O_RDWR|O_CLOEXEC,0600);
    if(part_fd<0){
        perror("open part");
        goto done;
    }
    if(ftruncate(part_fd,(off_t)size)!=0){
        perror("ftruncate");
        goto done;
    }
    chunks=size==0?0:(size+(uint64_t)chunk_size-1)/(uint64_t)chunk_size;
    for(idx=0;idx<chunks;++idx){
        int ok=0;
        size_t k,round;
        for(round=0;round<3&&!ok;++round)
            for(k=0;k<peer_count&&!ok;++k){
                size_t which=(size_t)((idx+(uint64_t)k+round)%peer_count);
            if(request_piece(ips[which],peers[which],name,idx,chunk_size,part_fd,size,part,client_ctx)==0){
                ok=1;
                break;
            }}
        if(!ok){
            fprintf(stderr,"failed to download piece %llu\n",(unsigned long long)idx);
            goto done;
        }
        fprintf(stderr,"downloaded piece %llu/%llu\n",(unsigned long long)(idx+1),(unsigned long long)chunks);
    }
    if(fsync(part_fd)!=0){
        perror("fsync");
        goto done;
    }
    if(close(part_fd)!=0){
        part_fd=-1;
        goto done;
    }
    part_fd=-1;
    if(p2p_sha256_file(part,actual_hash)!=0 || strcasecmp(expected_hash,actual_hash)!=0){
        fprintf(stderr,"SHA-256 mismatch; discarded %s\n",name);
        goto done;
    }
    if(rename(part,target)!=0){
        perror("rename");
        goto done;
    }
    fprintf(stderr,"download complete: %s (TLS and SHA-256 verified)\n",target);
    if(listen_port!=0){
        if(tracker_announce(tracker_host,tracker_port,name,target,listen_port,chunk_size,client_ctx)!=0)
            fprintf(stderr,"warning: downloaded file was not announced\n");
        else fprintf(stderr,"announced verified file; seeding on port %u\n",(unsigned)listen_port);
        rc=peer_server(share_dir,listen_port,server_ctx)==0?0:1;
    }else rc=0;
done:
    if(ssl) SSL_free(ssl);
    if(fd>=0) close(fd);
    if(part_fd>=0) close(part_fd);
    if(rc!=0&&part[0]) unlink(part);
    SSL_CTX_free(client_ctx);
    SSL_CTX_free(server_ctx);
    return rc;
}
