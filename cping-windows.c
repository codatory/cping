// cping-windows.c - Windows port of cping via the iphlpapi ICMP APIs.
// The Unix build (cping.c) uses unprivileged DGRAM ICMP sockets; Windows has
// no equivalent, so this file uses the same APIs ping.exe uses instead.
// Different enough that it stays a separate file rather than #ifdef soup.
// usage: cping-windows.exe <host> [count] [timeout_ms] [interval_ms]
// Build: cc -o cping-windows.exe cping-windows.c -liphlpapi -lws2_32
// ICMPv6 (Icmp6*) requires Windows Vista or later.

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
// ICMP API declarations (IcmpSendEcho, Icmp6SendEcho2, ...) live in icmpapi.h,
// which iphlpapi.h does not include; it needs the types iphlpapi.h defines.
#include <icmpapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PKT 64
#define REPLY 1024
#define ICMP6_ECHO_REPLY 129

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s host [count] [timeout_ms] [interval_ms]\n", argv[0]);
        return 1;
    }
    const char *host = argv[1];
    int count    = argc > 2 ? atoi(argv[2]) : 5;
    int tmo      = argc > 3 ? atoi(argv[3]) : 2000;
    int interval = argc > 4 ? atoi(argv[4]) : 1000;
    if (count < 1) count = 1;

    // getaddrinfo needs Winsock initialized first.
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        fprintf(stderr, "cping: WSAStartup failed\n");
        return 1;
    }

    struct addrinfo hints = { .ai_family = AF_UNSPEC, .ai_socktype = SOCK_DGRAM }, *res;
    if (getaddrinfo(host, NULL, &hints, &res) || !res) {
        fprintf(stderr, "cping: cannot resolve %s\n", host);
        WSACleanup();
        return 1;
    }
    int v6 = res->ai_family == AF_INET6;
    unsigned char pkt[PKT];
    memset(pkt, 'A', PKT);

    printf("Sending %d, %d-byte ICMP%s Echoes to %s, timeout is %d seconds:\n",
           count, PKT, v6 ? "v6" : "", host, tmo / 1000);

    int sent = 0, ok = 0;
    double mn = 1e18, mx = 0, sum = 0;

    if (v6) {
        HANDLE h = Icmp6CreateFile();
        if (h == INVALID_HANDLE_VALUE) {
            fprintf(stderr, "cping: Icmp6CreateFile failed (%lu)\n", GetLastError());
            freeaddrinfo(res);
            WSACleanup();
            return 1;
        }
        struct sockaddr_in6 src;
        memset(&src, 0, sizeof src); // zeroed: stack picks the source address
        for (int i = 0; i < count; i++) {
            if (i > 0 && interval > 0) Sleep(interval);
            unsigned char reply[REPLY];
            memset(reply, 0, sizeof reply);
            // Icmp6SendEcho2 is synchronous when Event is NULL: it returns the
            // number of replies stored in the buffer. The buffer holds one
            // ICMPV6_ECHO_REPLY struct (address, status, round-trip time)
            // followed by the echoed message body. The API fills the ICMPv6
            // header (type 128, id, checksum); we supply payload only.
            DWORD n = Icmp6SendEcho2(h, NULL, NULL, NULL,
                    &src,
                    (struct sockaddr_in6 *)res->ai_addr,
                    pkt, (WORD)PKT, NULL,
                    (LPVOID)reply, (DWORD)sizeof reply, (DWORD)tmo);
            if (n > 0) sent++;
            PICMPV6_ECHO_REPLY rep = (PICMPV6_ECHO_REPLY)reply;
            // Success is reported by Status; the API already matched the reply
            // to this request, so no type/seq check is needed on the body.
            int got = n > 0 && rep->Status == IP_SUCCESS;
            if (got) {
                double rtt = (double)rep->RoundTripTime;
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
        IcmpCloseHandle(h);
        freeaddrinfo(res);
        WSACleanup();
        return ok == sent && sent ? 0 : 1;
    }

    HANDLE h = IcmpCreateFile();
    if (h == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "cping: IcmpCreateFile failed (%lu)\n", GetLastError());
        freeaddrinfo(res);
        WSACleanup();
        return 1;
    }
    DWORD addr = ((struct sockaddr_in *)res->ai_addr)->sin_addr.S_un.S_addr;
    for (int i = 0; i < count; i++) {
        if (i > 0 && interval > 0) Sleep(interval);
        // One buffer for the whole ICMP_ECHO_REPLY: the API writes the reply
        // struct, then copies the echoed payload into rep->Data.
        unsigned char reply[REPLY];
        memset(reply, 0, sizeof reply);
        PICMP_ECHO_REPLY rep = (PICMP_ECHO_REPLY)reply;
        rep->Data = (PCHAR)rep + sizeof(ICMP_ECHO_REPLY);
        rep->DataSize = PKT;
        IP_OPTION_INFORMATION opts = { 128, 0, 0, 0, NULL }; // ttl, tos, flags, optsize
        DWORD n = IcmpSendEcho(h, addr, (PCHAR)pkt, PKT, &opts, reply, sizeof reply, tmo);
        if (n > 0) sent++;
        // Success is reported by Status; the API already matched the reply to
        // this request, so no type/seq check on the echoed payload is needed.
        int got = n > 0 && rep->Status == IP_SUCCESS;
        if (got) {
            double rtt = (double)rep->RoundTripTime;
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
    IcmpCloseHandle(h);
    freeaddrinfo(res);
    WSACleanup();
    return ok == sent && sent ? 0 : 1;
}