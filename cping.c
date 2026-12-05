// cping - minimal Cisco-style ping. Single C file, no deps.
// usage: ./cping <host> [count] [timeout_ms] [interval_ms]
// IPv4 + IPv6 via unprivileged DGRAM ICMP sockets (macOS, Linux).
// IPv4: userspace checksum (macOS kernel won't fill DGRAM-ICMP; Linux fills it, harmless).
// IPv6: kernel computes the checksum on both.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>

#define PKT 64
#ifndef IPPROTO_ICMP6
#define IPPROTO_ICMP6 58
#endif

struct icmp { unsigned char type, code; unsigned short cksum, id, seq; };

// RFC 1071 checksum. memcpy avoids unaligned short loads (UB on strict-alignment
// hosts) while staying host-endian, so the result matches the wire format.
static unsigned short csum(const unsigned char *p, int n) {
    unsigned long s = 0;
    unsigned short w;
    while (n > 1) { memcpy(&w, p, 2); s += w; p += 2; n -= 2; }
    if (n) s += *p;
    s = (s >> 16) + (s & 0xffff);
    s = (s >> 16) + (s & 0xffff);
    return (unsigned short)~s;
}

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: %s host [count] [timeout_ms] [interval_ms]\n", argv[0]); return 1; }
    const char *host = argv[1];
    int count    = argc > 2 ? atoi(argv[2]) : 5;
    int tmo      = argc > 3 ? atoi(argv[3]) : 2000;
    int interval = argc > 4 ? atoi(argv[4]) : 1000;
    if (count < 1) count = 1;

    struct addrinfo hints = { .ai_family = AF_UNSPEC, .ai_socktype = SOCK_DGRAM }, *res;
    if (getaddrinfo(host, NULL, &hints, &res) || !res) {
        fprintf(stderr, "cping: cannot resolve %s\n", host); return 1;
    }
    int v6 = res->ai_family == AF_INET6;
    int proto = v6 ? IPPROTO_ICMP6 : IPPROTO_ICMP;
    unsigned char type_req = v6 ? 128 : 8, type_rep = v6 ? 129 : 0;

    int fd = socket(res->ai_family, SOCK_DGRAM, proto);
    if (fd < 0) { perror("cping: socket"); freeaddrinfo(res); return 1; }
    struct timeval tv = { tmo / 1000, (tmo % 1000) * 1000 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);

    unsigned char pkt[PKT];
    struct icmp *h = (struct icmp *)pkt;
    h->type = type_req; h->code = 0; h->cksum = 0; // kernel computes checksum
    h->id = htons(getpid() & 0xffff);
    memset(pkt + sizeof(*h), 'A', PKT - sizeof(*h));

    printf("Sending %d, %d-byte ICMP%s Echos to %s, timeout is %d seconds:\n",
           count, PKT, v6 ? "v6" : "", host, tmo / 1000);

    int sent = 0, ok = 0;
    double mn = 1e18, mx = 0, sum = 0;

    for (int i = 0; i < count; i++) {
        if (i > 0 && interval > 0) usleep(interval * 1000);
        h->seq = htons(i + 1);
        h->cksum = 0; // cksum field must read as 0 while summing, or the prior value corrupts it
        if (!v6) h->cksum = csum(pkt, PKT); // kernel won't fill IPv4 DGRAM checksum
        struct timeval t0, t1;
        gettimeofday(&t0, NULL);
        if (sendto(fd, pkt, PKT, 0, res->ai_addr, res->ai_addrlen) < 0) {
            perror("cping: sendto"); printf("."); fflush(stdout); continue;
        }
        sent++;
        // On loopback the kernel echoes our own echo request back to this socket;
        // skip those self-echoes so we match the real echo reply. Only loopback
        // delivers the request back, so normal targets never hit this.
        int got = 0;
        for (int attempt = 0; attempt < 8 && !got; attempt++) {
            unsigned char buf[1024];
            ssize_t n = recvfrom(fd, buf, sizeof buf, 0, NULL, NULL);
            if (n < 0) break; // SO_RCVTIMEO expired or error
            gettimeofday(&t1, NULL);
            // macOS DGRAM ICMP sockets deliver the full IP packet; skip the IP header.
            size_t off = 0;
            if (n >= 20 && (buf[0] & 0xf0) == 0x40) off = (buf[0] & 0x0f) * 4; // IPv4
            else if (n >= 40 && (buf[0] & 0xf0) == 0x60) off = 40;             // IPv6
            if (n < (ssize_t)(off + sizeof(struct icmp))) continue;
            struct icmp *rp = (struct icmp *)(buf + off);
            // An echoed echo request coming back to us: not the reply we want.
            if (rp->type == type_req) continue;
            got = (rp->type == type_rep && ntohs(rp->seq) == i + 1);
        }
        if (got) {
            double rtt = (t1.tv_sec - t0.tv_sec) * 1000.0 + (t1.tv_usec - t0.tv_usec) / 1000.0;
            if (rtt < mn) mn = rtt;
            if (rtt > mx) mx = rtt;
            sum += rtt; ok++;
            printf("!");
        } else {
            printf(".");
        }
        fflush(stdout);
    }

    printf("\n");
    if (sent) {
        printf("Success rate is %d percent (%d/%d), round-trip min/avg/max = ",
               ok * 100 / sent, ok, sent);
        if (ok) printf("%.1f/%.1f/%.1f ms\n", mn, sum / ok, mx);
        else    printf("0/0/0 ms\n");
    }
    freeaddrinfo(res);
    close(fd);
    return ok == sent && sent ? 0 : 1;
}
