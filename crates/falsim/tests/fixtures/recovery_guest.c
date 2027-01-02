/* Minimal static C guest exercising the http://falsim recovery protocol. */
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static int http_req(
    const char *method,
    const char *path,
    const char *body,
    char *resp,
    size_t resp_cap,
    int *out_status
) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(80);
    inet_pton(AF_INET, "10.0.0.254", &addr.sin_addr);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }

    size_t body_len = body ? strlen(body) : 0;
    char hdr[512];
    int hlen = snprintf(
        hdr, sizeof(hdr),
        "%s %s HTTP/1.1\r\nHost: falsim\r\nContent-Type: application/json\r\n"
        "Content-Length: %zu\r\nConnection: close\r\n\r\n",
        method, path, body_len
    );
    size_t sent = 0;
    while (sent < (size_t)hlen) {
        ssize_t n = write(fd, hdr + sent, (size_t)hlen - sent);
        if (n <= 0) { close(fd); return -1; }
        sent += (size_t)n;
    }
    sent = 0;
    while (sent < body_len) {
        ssize_t n = write(fd, body + sent, body_len - sent);
        if (n <= 0) { close(fd); return -1; }
        sent += (size_t)n;
    }

    size_t total = 0;
    while (total + 1 < resp_cap) {
        ssize_t n = read(fd, resp + total, resp_cap - 1 - total);
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -1;
        }
        if (n == 0) break;
        total += (size_t)n;
    }
    resp[total] = '\0';
    close(fd);

    int status = 0;
    if (sscanf(resp, "HTTP/%*d.%*d %d", &status) != 1) return -1;
    *out_status = status;
    char *sep = strstr(resp, "\r\n\r\n");
    if (!sep) return -1;
    memmove(resp, sep + 4, strlen(sep + 4) + 1);
    return 0;
}

static int parse_u64(const char *json, const char *key, uint64_t *out) {
    char pat[128];
    snprintf(pat, sizeof(pat), "\"%s\":", key);
    const char *p = strstr(json, pat);
    if (!p) return -1;
    p += strlen(pat);
    while (*p == ' ') p++;
    char *end = NULL;
    unsigned long long v = strtoull(p, &end, 10);
    if (end == p) return -1;
    *out = (uint64_t)v;
    return 0;
}

static void fail(const char *msg) {
    fprintf(stderr, "recovery_guest FAIL: %s\n", msg);
    exit(1);
}

int main(int argc, char **argv) {
    if (argc < 2) fail("missing observed value arg");
    const char *observed = argv[1];
    char buf[8192];
    int status = 0;

    if (http_req("POST", "/signal/falsim.invoke",
                 "{\"key\":\"key\",\"op\":\"write\",\"value\":\"committed\",\"deadline_ms\":null}",
                 buf, sizeof(buf), &status) != 0 || status != 200) {
        fail("invoke failed");
    }
    uint64_t op_seq = 0;
    if (parse_u64(buf, "seq", &op_seq) != 0) fail("missing invoke seq");

    char ret[256];
    snprintf(ret, sizeof(ret), "{\"id\":%llu,\"status\":\"ok\",\"value\":null}",
             (unsigned long long)op_seq);
    if (http_req("POST", "/signal/falsim.return", ret, buf, sizeof(buf), &status) != 0 || status != 200) {
        fail("return failed");
    }
    if (http_req("POST", "/signal/falsim.owner",
                 "{\"key\":\"key\",\"owner\":\"peer\",\"epoch\":1}",
                 buf, sizeof(buf), &status) != 0 || status != 200) {
        fail("owner failed");
    }

    for (;;) {
        if (http_req("GET", "/recovery", NULL, buf, sizeof(buf), &status) != 0 || status != 200) {
            fail("GET /recovery failed");
        }
        if (strstr(buf, "\"ready\":true")) break;
        struct timespec ts = {0, 50000000};
        nanosleep(&ts, NULL);
    }

    if (http_req("POST", "/sim/set-buggify", "{\"enabled\":true}", buf, sizeof(buf), &status) != 0 ||
        status == 200) {
        fail("guest re-enabled faults during recovery");
    }
    if (!strstr(buf, "cannot inject faults during recovery")) {
        fail("unexpected set-buggify error during recovery");
    }

    char obs[256];
    snprintf(obs, sizeof(obs), "{\"key\":\"key\",\"value\":\"%s\"}", observed);
    if (http_req("POST", "/signal/falsim.observe", obs, buf, sizeof(buf), &status) != 0 || status != 200) {
        fail("observe failed");
    }
    if (http_req("POST", "/signal/falsim.verified", "{}", buf, sizeof(buf), &status) != 0 || status != 200) {
        fail("verified failed");
    }
    return 0;
}
