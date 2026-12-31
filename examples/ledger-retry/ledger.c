// A process-local retry cache for a batch of account credits.
#include <arpa/inet.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/random.h>
#include <unistd.h>

static unsigned slots[8];
static unsigned salt;
static unsigned balance;

static void credit(unsigned id, unsigned amount, unsigned slot) {
    slots[slot] = id;
    balance += amount;
}

static void apply(unsigned id, unsigned amount) {
    unsigned slot = ((id ^ salt) * 2654435761u) >> 29;
    if (slots[slot] != id)
        credit(id, amount, slot);
}

int main(void) {
    if (getrandom(&salt, sizeof salt, 0) != sizeof salt)
        return 2;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(5050)};
    if (bind(fd, (struct sockaddr *)&addr, sizeof addr))
        return 3;
    for (;;) {
        char buf[64] = {0};
        socklen_t len = sizeof addr;
        if (recvfrom(fd, buf, sizeof buf - 1, 0, (struct sockaddr *)&addr, &len) < 0)
            return 4;
        unsigned id, amount;
        if (sscanf(buf, "%u %u", &id, &amount) == 2)
            apply(id, amount);
        if (buf[0] == '?')
            snprintf(buf, sizeof buf, "%u", balance);
        else
            snprintf(buf, sizeof buf, "ok");
        if (sendto(fd, buf, strlen(buf), 0, (struct sockaddr *)&addr, len) < 0)
            return 5;
    }
}
