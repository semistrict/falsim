/* Minimal static C guest exercising http://falsim /sim/feed, /sim/observe,
 * /sim/ltl, and /signal for event-feed deadline and snapshot-restore tests. */
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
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
    if (inet_pton(AF_INET, "10.0.0.254", &addr.sin_addr) != 1) {
        close(fd);
        return -1;
    }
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
    if (hlen <= 0 || (size_t)hlen >= sizeof(hdr)) {
        close(fd);
        return -1;
    }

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

static int parse_str(const char *json, const char *key, char *out, size_t cap) {
    char pat[128];
    snprintf(pat, sizeof(pat), "\"%s\":\"", key);
    const char *p = strstr(json, pat);
    if (!p) return -1;
    p += strlen(pat);
    size_t i = 0;
    while (*p && *p != '"' && i + 1 < cap) out[i++] = *p++;
    out[i] = '\0';
    return (*p == '"') ? 0 : -1;
}

static void fail(const char *msg) {
    fprintf(stderr, "event_feed_guest FAIL: %s\n", msg);
    exit(1);
}

static int run_parked(int finish_monitor) {
    static char buf[65536];
    int status = 0;
    int vals[] = {1, 1, 2, 3, 3};
    for (int i = 0; i < 5; i++) {
        char body[128];
        snprintf(body, sizeof(body), "{\"key\":\"step\",\"value\":%d}", vals[i]);
        if (http_req("POST", "/sim/observe", body, buf, sizeof(buf), &status) != 0 || status != 200) {
            fail("observe failed");
        }
    }

    uint64_t cursor = 0, latest = 0, now = 0;
    int seen_count = 0;
    int seen_vals[16];
    for (;;) {
        char body[128];
        snprintf(body, sizeof(body), "{\"since_seq\":%llu,\"max_events\":2}", (unsigned long long)cursor);
        if (http_req("POST", "/sim/feed", body, buf, sizeof(buf), &status) != 0 || status != 200) {
            fail("feed drain failed");
        }
        if (strstr(buf, "\"gap\"")) fail("unexpected gap");
        const char *p = buf;
        while ((p = strstr(p, "\"kind\":\"observe\"")) != NULL) {
            uint64_t v = 0;
            if (parse_u64(p, "value", &v) == 0 && seen_count < 16) {
                seen_vals[seen_count++] = (int)v;
            }
            p += 16;
        }
        if (parse_u64(buf, "next_seq", &cursor) != 0 ||
            parse_u64(buf, "latest_seq", &latest) != 0 ||
            parse_u64(buf, "cluster_ns", &now) != 0) {
            fail("missing feed fields");
        }
        if (cursor >= latest) break;
    }
    if (seen_count != 5 || seen_vals[0] != 1 || seen_vals[1] != 1 ||
        seen_vals[2] != 2 || seen_vals[3] != 3 || seen_vals[4] != 3) {
        fail("observed values mismatch");
    }

    /* Deeply nested value (> 64 levels) must be rejected. */
    char deep[512];
    size_t pos = (size_t)snprintf(deep, sizeof(deep), "{\"key\":\"deep\",\"value\":");
    for (int i = 0; i < 100; i++) deep[pos++] = '[';
    deep[pos++] = '0';
    for (int i = 0; i < 100; i++) deep[pos++] = ']';
    deep[pos++] = '}';
    deep[pos] = '\0';
    if (http_req("POST", "/sim/observe", deep, buf, sizeof(buf), &status) != 0 || status == 200) {
        fail("accepted deeply nested value");
    }
    if (!strstr(buf, "nests deeper")) fail("missing nests deeper error");

    const char *reg = "{\"action\":\"register\",\"registration\":\"feed\",\"properties\":[{\"id\":\"feed\"}]}";
    if (http_req("POST", "/sim/ltl", reg, buf, sizeof(buf), &status) != 0 || status != 200) {
        fail("ltl register failed");
    }
    uint64_t mon1 = 0, mon2 = 0;
    if (parse_u64(buf, "monitor", &mon1) != 0) fail("missing monitor id");
    if (http_req("POST", "/sim/ltl", reg, buf, sizeof(buf), &status) != 0 || status != 200) {
        fail("ltl retry failed");
    }
    if (parse_u64(buf, "monitor", &mon2) != 0 || mon1 != mon2) {
        fail("ltl register retry did not return same monitor");
    }

    char ack[256];
    snprintf(ack, sizeof(ack), "{\"action\":\"ack\",\"monitor\":%llu,\"seq\":%llu}",
             (unsigned long long)mon1, (unsigned long long)cursor);
    if (http_req("POST", "/sim/ltl", ack, buf, sizeof(buf), &status) != 0 || status != 200) {
        fail("ltl ack failed");
    }
    if (http_req("POST", "/signal/parked", "{}", buf, sizeof(buf), &status) != 0 || status != 200) {
        fail("signal parked failed");
    }

    /* Drain signal before parking. */
    for (;;) {
        char body[128];
        snprintf(body, sizeof(body), "{\"since_seq\":%llu}", (unsigned long long)cursor);
        if (http_req("POST", "/sim/feed", body, buf, sizeof(buf), &status) != 0 || status != 200) {
            fail("post-signal drain failed");
        }
        parse_u64(buf, "next_seq", &cursor);
        parse_u64(buf, "latest_seq", &latest);
        parse_u64(buf, "cluster_ns", &now);
        if (cursor >= latest) break;
    }

    uint64_t wait_until = now + 5000000000ULL;
    char park[256];
    snprintf(park, sizeof(park), "{\"since_seq\":%llu,\"wait_until_ns\":%llu}",
             (unsigned long long)cursor, (unsigned long long)wait_until);
    if (http_req("POST", "/sim/feed", park, buf, sizeof(buf), &status) != 0 || status != 200) {
        fail("parked feed failed");
    }
    if (!strstr(buf, "\"woke_reason\":\"deadline\"")) fail("did not wake on deadline");
    uint64_t woke_ns = 0;
    if (parse_u64(buf, "cluster_ns", &woke_ns) != 0 || woke_ns < wait_until) {
        fail("woke before deadline");
    }

    if (http_req("POST", "/sim/observe", "{\"key\":\"step\",\"value\":4}", buf, sizeof(buf), &status) != 0 || status != 200) {
        fail("post-wake observe failed");
    }
    uint64_t obs_seq = 0, obs_ns = 0;
    if (parse_u64(buf, "seq", &obs_seq) != 0 || obs_seq != cursor + 1) {
        fail("post-wake seq mismatch");
    }
    parse_u64(buf, "cluster_ns", &obs_ns);

    if (finish_monitor) {
        char fin[512];
        snprintf(
            fin, sizeof(fin),
            "{\"action\":\"finish\",\"monitor\":%llu,\"results\":[{\"id\":\"feed\","
            "\"status\":\"pass\",\"has_implication\":false,\"antecedent_hits\":0,"
            "\"steps_evaluated\":1,\"end_ns\":%llu,\"violations\":[]}]}",
            (unsigned long long)mon1, (unsigned long long)obs_ns
        );
        if (http_req("POST", "/sim/ltl", fin, buf, sizeof(buf), &status) != 0 || status != 200) {
            fail("ltl finish 1 failed");
        }
        if (http_req("POST", "/sim/ltl", fin, buf, sizeof(buf), &status) != 0 || status != 200) {
            fail("ltl finish 2 failed");
        }
    }
    return 0;
}

static int run_race_driver(void) {
    static char buf[65536];
    int status = 0;
    uint64_t cursor = 0, now = 0, expired = 0;
    int ticks = 0;
    const int rounds = 40;
    for (int turn = 0; turn < rounds; turn++) {
        uint64_t until = now + 1250000ULL + (uint64_t)turn * 37000ULL;
        while (now < until) {
            char body[128];
            snprintf(body, sizeof(body), "{\"since_seq\":%llu,\"wait_until_ns\":%llu}",
                     (unsigned long long)cursor, (unsigned long long)until);
            if (http_req("POST", "/sim/feed", body, buf, sizeof(buf), &status) != 0 || status != 200) {
                fail("race feed failed");
            }
            const char *ev_start = strstr(buf, "\"events\":[");
            const char *ev_end = ev_start ? strstr(ev_start, "]") : NULL;
            if (ev_start && ev_end) {
                const char *p = ev_start;
                while (p < ev_end && (p = strstr(p, "\"cluster_ns\":")) != NULL && p < ev_end) {
                    uint64_t ev_ns = 0;
                    if (parse_u64(p, "cluster_ns", &ev_ns) == 0) {
                        if (ev_ns < expired) fail("event arrived out of order");
                        expired = ev_ns;
                    }
                    p += 13;
                }
                p = ev_start;
                while (p < ev_end && (p = strstr(p, "\"name\":\"tick\"")) != NULL && p < ev_end) {
                    ticks++;
                    p += 13;
                }
            }
            uint64_t latest = 0;
            if (parse_u64(buf, "next_seq", &cursor) != 0) fail("missing next_seq");
            if (parse_u64(buf, "latest_seq", &latest) != 0) fail("missing latest_seq");
            const char *top_ns = strstr(buf, "\"cluster_ns\":");
            if (!top_ns || (ev_start && top_ns >= ev_start)) {
                fail("missing top-level cluster_ns before events");
            }
            if (parse_u64(top_ns, "cluster_ns", &now) != 0) fail("invalid top-level cluster_ns");
            if (cursor == latest) {
                if (now < expired) fail("page clock moved backward");
                expired = now;
            }
        }
    }
    if (ticks <= rounds) fail("too few ticks received");
    return 0;
}

static int run_race_peer(const char *driver_ip) {
    static char buf[4096];
    int status = 0;
    int udp = socket(AF_INET, SOCK_DGRAM, 0);
    if (udp < 0) fail("udp socket failed");
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons(9);
    inet_pton(AF_INET, driver_ip, &dst.sin_addr);

    char payload[128];
    memset(payload, 'x', sizeof(payload));
    for (int turn = 0; ; turn++) {
        int count = 20 + (turn % 7) * 9;
        for (int s = 0; s < count; s++) {
            size_t len = (size_t)((s % 120) + 1);
            (void)sendto(udp, payload, len, 0, (struct sockaddr *)&dst, sizeof(dst));
        }
        if (turn % 3 == 0) {
            char body[64];
            snprintf(body, sizeof(body), "{\"turn\":%d}", turn);
            (void)http_req("POST", "/signal/tick", body, buf, sizeof(buf), &status);
        }
    }
}

int main(int argc, char **argv) {
    if (argc < 2) fail("missing mode");
    if (strcmp(argv[1], "finish") == 0) return run_parked(1);
    if (strcmp(argv[1], "abandon") == 0) return run_parked(0);
    if (strcmp(argv[1], "race-driver") == 0) return run_race_driver();
    if (strcmp(argv[1], "race-peer") == 0) return run_race_peer(argc > 2 ? argv[2] : "10.0.0.1");
    fail("unknown mode");
    return 1;
}
