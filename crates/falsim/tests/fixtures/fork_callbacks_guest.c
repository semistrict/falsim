/* Exercise disposable whole-cluster callback forks from inside a service VM. */
#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static void fail(const char *msg) {
    fprintf(stderr, "fork_callbacks_guest: %s\n", msg);
    exit(1);
}

static int http_post(
    const char *path,
    const char *body,
    char *resp,
    size_t resp_cap,
    int *status_out
) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(80);
    inet_pton(AF_INET, "10.0.0.254", &addr.sin_addr);

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(fd);
        return -1;
    }

    size_t body_len = body ? strlen(body) : 0;
    char req[4096];
    int req_len = snprintf(
        req, sizeof(req),
        "POST %s HTTP/1.1\r\nHost: falsim\r\nContent-Type: application/json\r\n"
        "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
        path, body_len, body ? body : ""
    );
    if (req_len < 0 || (size_t)req_len >= sizeof(req)) {
        close(fd);
        return -1;
    }

    size_t sent = 0;
    while (sent < (size_t)req_len) {
        ssize_t n = write(fd, req + sent, (size_t)req_len - sent);
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -1;
        }
        sent += (size_t)n;
    }

    static char raw[65536];
    size_t total = 0;
    while (total + 1 < sizeof(raw)) {
        ssize_t n = read(fd, raw + total, sizeof(raw) - 1 - total);
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -1;
        }
        if (n == 0) break;
        total += (size_t)n;
    }
    raw[total] = '\0';
    close(fd);

    int status = 0;
    if (sscanf(raw, "HTTP/%*d.%*d %d", &status) != 1) return -1;
    *status_out = status;

    const char *sep = strstr(raw, "\r\n\r\n");
    const char *b = sep ? sep + 4 : "";
    size_t blen = strlen(b);
    if (blen >= resp_cap) blen = resp_cap - 1;
    memcpy(resp, b, blen);
    resp[blen] = '\0';
    return 0;
}

static int parse_u64(const char *json, const char *key, uint64_t *out) {
    char needle[128];
    snprintf(needle, sizeof(needle), "\"%s\":", key);
    const char *p = strstr(json, needle);
    if (!p) return -1;
    p += strlen(needle);
    while (*p == ' ' || *p == '\t') p++;
    if (*p < '0' || *p > '9') return -1;
    char *end = NULL;
    *out = strtoull(p, &end, 10);
    return (end && end != p) ? 0 : -1;
}

static int count_active_partitions(const char *status_json) {
    const char *p = strstr(status_json, "\"active_partitions\":[");
    if (!p) fail("missing active_partitions in status");
    p += strlen("\"active_partitions\":[");
    int count = 0;
    int depth = 1;
    while (*p && depth > 0) {
        if (*p == '[') {
            if (depth == 1) count++;
            depth++;
        } else if (*p == ']') {
            depth--;
        }
        p++;
    }
    return count;
}

static void run_trial(int delay_secs, char *result_out, size_t result_cap) {
    static char buf[32768];
    int status = 0;

    if (access("/tmp/child", F_OK) == 0) fail("/tmp/child already exists in child");
    int fd = open("/tmp/child", O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (fd < 0) fail("failed to create /tmp/child");
    close(fd);

    if (http_post("/sim/status", "{}", buf, sizeof(buf), &status) != 0 || status != 200) {
        fail("child initial status failed");
    }
    if (count_active_partitions(buf) != 0) fail("child saw unexpected initial partitions");

    if (http_post(
            "/sim/partition",
            "{\"a\":[\"svc\"],\"b\":[\"peer\"],\"symmetric\":true}",
            buf,
            sizeof(buf),
            &status
        ) != 0 || status != 200) {
        fail("child partition failed");
    }
    if (delay_secs > 0) {
        sleep((unsigned int)delay_secs);
    }
    if (http_post("/sim/status", "{}", buf, sizeof(buf), &status) != 0 || status != 200) {
        fail("child post-partition status failed");
    }
    int parts = count_active_partitions(buf);
    if (parts != 2) fail("child expected 2 active partition entries");
    snprintf(result_out, result_cap, "[%d,%d]", delay_secs, parts);
}

static void return_fork_result(const char *result) {
    char req[256];
    char resp[4096];
    int status = 0;
    snprintf(req, sizeof(req), "{\"result\":\"%s\"}", result);
    (void)http_post("/fork", req, resp, sizeof(resp), &status);
}

int main(void) {
    static char buf[32768];
    int status = 0;

    if (http_post("/sim/status", "{}", buf, sizeof(buf), &status) != 0 || status != 200) {
        fail("initial status failed");
    }
    uint64_t before_ns = 0;
    if (parse_u64(buf, "cluster_ns", &before_ns) != 0) fail("missing initial cluster_ns");

    /* 1. Fan out 2 sibling callbacks where index 0 sleeps 2s and index 1 sleeps 0s. */
    if (http_post("/fork", "{\"callbacks\":2}", buf, sizeof(buf), &status) != 0 || status != 200) {
        fail("first callback fork failed");
    }
    uint64_t idx = 0;
    if (parse_u64(buf, "index", &idx) == 0) {
        char res[64];
        run_trial(idx == 0 ? 2 : 0, res, sizeof(res));
        return_fork_result(res);
        return 0;
    }

    const char *want_first = "[{\"result\":\"[2,2]\"},{\"result\":\"[0,2]\"}]";
    if (!strstr(buf, want_first)) {
        fprintf(stderr, "unexpected first fork response: %s\n", buf);
        fail("ordered sibling results mismatch");
    }

    /* Verify parent isolation: clock, partitions, and /tmp/child. */
    if (http_post("/sim/status", "{}", buf, sizeof(buf), &status) != 0 || status != 200) {
        fail("post-fork status failed");
    }
    uint64_t after_ns = 0;
    if (parse_u64(buf, "cluster_ns", &after_ns) != 0) fail("missing post-fork cluster_ns");
    if (after_ns < before_ns || (after_ns - before_ns) >= 1000000000ULL) {
        fail("parent virtual clock jumped across callback fork");
    }
    if (count_active_partitions(buf) != 0) fail("child partition leaked to parent");
    if (access("/tmp/child", F_OK) == 0) fail("/tmp/child leaked to parent");

    /* 2. Fan out 2 callbacks where index 0 exits early (engine GuestError) and index 1 succeeds. */
    if (http_post("/fork", "{\"callbacks\":2}", buf, sizeof(buf), &status) != 0 || status != 200) {
        fail("second callback fork failed");
    }
    if (parse_u64(buf, "index", &idx) == 0) {
        if (idx == 0) {
            return 0;
        }
        char res[64];
        run_trial(0, res, sizeof(res));
        return_fork_result(res);
        return 0;
    }
    const char *err_pos = strstr(buf, "\"error\":\"fork child stopped before returning a result\"");
    const char *ok_pos = strstr(buf, "{\"result\":\"[0,2]\"}");
    if (!err_pos || !ok_pos || err_pos >= ok_pos) {
        fprintf(stderr, "unexpected second fork response: %s\n", buf);
        fail("error+success callback results mismatch");
    }

    /* 3. Nested callback fork (depth 2). */
    if (http_post("/fork", "{\"callbacks\":1}", buf, sizeof(buf), &status) != 0 || status != 200) {
        fail("outer nested fork failed");
    }
    if (parse_u64(buf, "index", &idx) == 0) {
        if (http_post("/fork", "{\"callbacks\":1}", buf, sizeof(buf), &status) != 0 || status != 200) {
            fail("inner nested fork failed");
        }
        if (parse_u64(buf, "index", &idx) == 0) {
            char res[64];
            run_trial(0, res, sizeof(res));
            return_fork_result(res);
            return 0;
        }
        if (!strstr(buf, "{\"result\":\"[0,2]\"}")) {
            fprintf(stderr, "unexpected inner nested fork response: %s\n", buf);
            fail("inner nested fork mismatch");
        }
        return_fork_result("[0,2]");
        return 0;
    }
    if (!strstr(buf, "{\"result\":\"[0,2]\"}")) {
        fprintf(stderr, "unexpected outer nested fork response: %s\n", buf);
        fail("outer nested fork mismatch");
    }

    /* Verify parent still clean and report final values. */
    if (http_post("/sim/status", "{}", buf, sizeof(buf), &status) != 0 || status != 200) {
        fail("final status failed");
    }
    if (count_active_partitions(buf) != 0) fail("final active_partitions not empty");
    if (access("/tmp/child", F_OK) == 0) fail("final /tmp/child leaked");

    if (http_post("/sim/report", "{\"data\":[[2,2],[0,2]]}", buf, sizeof(buf), &status) != 0
        || status != 200) {
        fail("sim report failed");
    }
    return 0;
}
