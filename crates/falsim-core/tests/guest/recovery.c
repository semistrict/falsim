// Exercise real syscall effects, recovery and guest signals in one recording.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

static int request(const char *path)
{
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	struct sockaddr_in addr = { .sin_family = AF_INET, .sin_port = htons(80) };
	char reply[2048];
	size_t n = 0;
	assert(fd >= 0 && inet_pton(AF_INET, "10.0.0.254", &addr.sin_addr) == 1);
	assert(connect(fd, (void *)&addr, sizeof(addr)) == 0);
	assert(dprintf(fd, "GET /%s HTTP/1.1\r\nHost: falsim\r\nConnection: close\r\n\r\n", path) > 0);
	while (n < sizeof(reply) - 1) {
		ssize_t got = read(fd, reply + n, sizeof(reply) - 1 - n);
		assert(got >= 0);
		if (!got)
			break;
		n += got;
	}
	close(fd);
	reply[n] = 0;
	assert(strstr(reply, "200 OK"));
	return strstr(reply, "\"ready\":true") != NULL;
}

int main(void)
{
	struct stat st;
	int fd = open("/tmp/wal", O_CREAT | O_RDWR, 0600);
	int dir = open("/tmp", O_DIRECTORY | O_RDONLY);
	assert(fd >= 0 && dir >= 0);
	assert(pwrite(fd, "abcd", 4, 0) == 2);
	assert(fstat(fd, &st) == 0 && st.st_size == 2);
	assert(pwrite(fd, "cd", 2, 2) == 2);
	int rules = open("/proc/falsim-io", O_WRONLY);
	const char invalid[] = "fsync EIO 0 1000000 * *;openat short=2 1 1000000 * *";
	assert(rules >= 0);
	assert(write(rules, invalid, sizeof(invalid) - 1) == -1 && errno == EINVAL);
	close(rules);
	assert(fdatasync(fd) == -1 && errno == ENOSPC);
	assert(fdatasync(fd) == 0);
	assert(fsync(fd) == -1 && errno == EIO);
	assert(fsync(fd) == 0);
	assert(fsync(dir) == -1 && errno == ENOSPC);
	assert(ftruncate(fd, 1) == -1 && errno == EIO);
	assert(fstat(fd, &st) == 0 && st.st_size == 4);
	assert(syscall(SYS_renameat2, AT_FDCWD, "/tmp/wal", AT_FDCWD, "/tmp/new", 0) == -1 && errno == EIO);
	assert(unlinkat(dir, "wal", 0) == -1 && errno == EIO);
	assert(openat(dir, "wal", O_RDONLY) == -1 && errno == EMFILE);
	request("signal/written");
	while (!request("recovery"))
		usleep(20000);
	assert(ftruncate(fd, 1) == 0);
	assert(unlinkat(dir, "wal", 0) == 0);
	request("signal/falsim.verified");
	return 0;
}
