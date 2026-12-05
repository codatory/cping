// cping - minimal Cisco-style ping. Single C file, no deps.
// usage: ./cping [-4|-6] <host> [count] [timeout_ms] [interval_ms]
// IPv4 + IPv6 via unprivileged DGRAM ICMP sockets (macOS, Linux).
// -4/-6 force the address family; by default the first resolved address wins.
// IPv4: userspace checksum (macOS kernel won't fill DGRAM-ICMP; Linux fills it, harmless).
// IPv6: kernel computes the checksum on both.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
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

static volatile sig_atomic_t got_sigint;

static void on_sigint(int sig) { (void)sig; got_sigint = 1; }

static void sleep_ms(int ms) {
    while (ms > 0) {
        unsigned long remaining = (unsigned long)ms * 1000;
        while (usleep(remaining)) {
            if (errno == EINTR && !got_sigint) continue;
            return;
        }
        if (got_sigint) return;
        ms = 0;
    }
}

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

// Copies the first sizeof(*dst) bytes of p into dst without an unaligned load.
static void icmp_copy(void *dst, const unsigned char *p, size_t n) {
    struct icmp tmp;
    memcpy(&tmp, p, n);
    *(struct icmp *)dst = tmp;
}
static void print_stats(int sent, int ok, double mn, double sum, double mx) {
    if (!sent) return;
    printf("Success rate is %d percent (%d/%d), round-trip min/avg/max = ",
           ok * 100 / sent, ok, sent);
    if (ok) printf("%.1f/%.1f/%.1f ms\n", mn, sum / ok, mx);
    else    printf("0/0/0 ms\n");
}

int main(int argc, char **argv) {
    // Parse flags (-4/-6) anywhere before the host; host then takes the next
    // non-flag arg, and count/timeout/interval follow it positionally.
    int force_v4 = 0, force_v6 = 0;
    int host_idx = -1;
    for (int a = 1; a < argc; a++) {
        if (!strcmp(argv[a], "-4")) { force_v4 = 1; continue; }
        if (!strcmp(argv[a], "-6")) { force_v6 = 1; continue; }
        if (argv[a][0] == '-' && !strcmp(argv[a], "--")) continue;
        if (argv[a][0] == '-') {
            fprintf(stderr, "cping: unknown option %s\n", argv[a]); return 1;
        }
        host_idx = a;
        break;
    }
    if (force_v4 && force_v6) { fprintf(stderr, "cping: -4 and -6 are mutually exclusive\n"); return 1; }
    if (host_idx < 0) {
        fprintf(stderr, "usage: %s [-4|-6] host [count] [timeout_ms] [interval_ms]\n", argv[0]); return 1;
    }
    const char *host = argv[host_idx];
    int rest = argc - host_idx - 1;
    int count    = rest > 0 ? atoi(argv[host_idx + 1]) : 5;
    int tmo      = rest > 1 ? atoi(argv[host_idx + 2]) : 2000;
    int interval = rest > 2 ? atoi(argv[host_idx + 3]) : 1000;
    if (count < 1) count = 1;
    if (tmo < 1 || interval < 0) {
        fprintf(stderr, "cping: timeout must be > 0 ms and interval >= 0 ms\n");
        return 1;
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_sigint;
    sigaction(SIGINT, &sa, NULL);

    int af = force_v4 ? AF_INET : force_v6 ? AF_INET6 : AF_UNSPEC;
    struct addrinfo hints = { .ai_family = af, .ai_socktype = SOCK_DGRAM }, *res;
    if (getaddrinfo(host, NULL, &hints, &res) || !res) {
        fprintf(stderr, "cping: cannot resolve %s\n", host); return 1;
    }
    int v6 = res->ai_family == AF_INET6;
    int proto = v6 ? IPPROTO_ICMP6 : IPPROTO_ICMP;
    unsigned char type_req = v6 ? 128 : 8, type_rep = v6 ? 129 : 0;

    int fd = socket(res->ai_family, SOCK_DGRAM, proto);
    if (fd < 0) { perror("cping: socket"); freeaddrinfo(res); return 1; }
    struct timeval tv = { tmo / 1000, (tmo % 1000) * 1000 };
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv) < 0) {
        perror("cping: setsockopt"); close(fd); freeaddrinfo(res); return 1;
    }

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
        if (got_sigint) break;
        if (i > 0 && interval > 0) sleep_ms(interval);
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
            struct icmp rp;
            icmp_copy(&rp, buf + off, sizeof rp); // unaligned-safe load
            // An echoed echo request coming back to us: not the reply we want.
            if (rp.type == type_req) continue;
            got = (rp.type == type_rep && ntohs(rp.seq) == i + 1);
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
    print_stats(sent, ok, mn, sum, mx);
    freeaddrinfo(res);
    close(fd);
    return ok == sent && sent ? 0 : 1;
}
