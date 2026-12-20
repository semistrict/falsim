/* SPDX-License-Identifier: MIT */
/*
 * The Falsum SDK for C and C++: assertions and test marks a program writes
 * to /dev/falsum, which `falsum check` judges on every run it tries.
 * Outside Falsum there is no /dev/falsum and every call does nothing, so
 * the calls can stay in production code. sdk/README.md says what each
 * one means.
 *
 *	#include "falsum.h"
 *
 *	FALSUM_ALWAYS(balance == expected, "balance-conserved",
 *		      "balance=%ld expected=%ld", balance, expected);
 *	FALSUM_SOMETIMES(others > 0, "deposits-concurrent");
 *	FALSUM_UNREACHABLE("pay-after-close", "account %d", id);
 *	falsum_point();
 *
 * An id is a string literal without spaces. The message, a printf format
 * and its arguments, is optional and formatted only when written. Each
 * call site writes a pass or a hit once, and a failure or a miss once,
 * per process, since every write costs the VM an exit.
 */
#ifndef FALSUM_SDK_H
#define FALSUM_SDK_H

#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#define FALSUM_DEVICE "/dev/falsum"
/* The device keeps a write of up to 4096 bytes as one mark. */
#define FALSUM_LINE_MAX 4000
/* What every line starts with: the SDK's word and the protocol version. */
#define FALSUM_PREFIX "falsum-sdk 1 "
/* An fd not opened yet, as opposed to -1, not there. */
#define FALSUM_UNOPENED (-2)

/* /dev/falsum, opened once per program; -1 outside Falsum. */
static inline int falsum_fd(void)
{
	static int fd = FALSUM_UNOPENED;
	int seen = __atomic_load_n(&fd, __ATOMIC_ACQUIRE);

	if (seen != FALSUM_UNOPENED)
		return seen;
	int opened = open(FALSUM_DEVICE, O_WRONLY | O_CLOEXEC);
	int expected = FALSUM_UNOPENED;

	if (!__atomic_compare_exchange_n(&fd, &expected, opened, 0, __ATOMIC_ACQ_REL,
					 __ATOMIC_ACQUIRE)) {
		/* Another thread opened it first. */
		if (opened >= 0)
			close(opened);
		return expected;
	}
	return opened;
}

/*
 * Writes one line in a single write: the prefix, `words`, and the message
 * `fmt` formats, if it is not empty, with its newlines made spaces.
 */
static inline void falsum_say(const char *words, const char *fmt, ...)
{
	int fd = falsum_fd();

	if (fd < 0)
		return;
	char line[FALSUM_LINE_MAX];
	int n = snprintf(line, sizeof line - 1, FALSUM_PREFIX "%s", words);

	if (n < 0)
		return;
	if (n > (int)sizeof line - 2)
		n = sizeof line - 2;

	/* The message, after a space. */
	if (fmt[0] != '\0' && n < (int)sizeof line - 3) {
		va_list ap;
		int start = n + 1;

		line[n] = ' ';
		va_start(ap, fmt);
		int m = vsnprintf(line + start, sizeof line - 1 - start, fmt, ap);
		va_end(ap);
		if (m > 0) {
			n = start + m;
			if (n > (int)sizeof line - 2)
				n = sizeof line - 2;
			for (char *c = line + start; c < line + n; c++) {
				if (*c == '\n')
					*c = ' ';
			}
		}
	}
	line[n++] = '\n';
	(void)!write(fd, line, n);
}

/* Whether this is the first time `bit` is set in `sent`. */
static inline int falsum_first(int *sent, int bit)
{
	return !(__atomic_fetch_or(sent, bit, __ATOMIC_RELAXED) & bit);
}

#define FALSUM_SENT_PASS 1
#define FALSUM_SENT_FAIL 2

/* `cond` holds every time the program gets here. */
#define FALSUM_ALWAYS(cond, id, ...)                                                   \
	do {                                                                           \
		static int falsum_sent_;                                               \
		if (cond) {                                                            \
			if (falsum_first(&falsum_sent_, FALSUM_SENT_PASS))             \
				falsum_say("always pass " id, "");                     \
		} else if (falsum_first(&falsum_sent_, FALSUM_SENT_FAIL)) {            \
			falsum_say("always fail " id, "" __VA_ARGS__);                 \
		}                                                                      \
	} while (0)

/* Some run should make `cond` true here. */
#define FALSUM_SOMETIMES(cond, id)                                                     \
	do {                                                                           \
		static int falsum_sent_;                                               \
		if (cond) {                                                            \
			if (falsum_first(&falsum_sent_, FALSUM_SENT_PASS))             \
				falsum_say("sometimes hit " id, "");                   \
		} else if (falsum_first(&falsum_sent_, FALSUM_SENT_FAIL)) {            \
			falsum_say("sometimes miss " id, "");                          \
		}                                                                      \
	} while (0)

/* No run should get here. */
#define FALSUM_UNREACHABLE(id, ...)                                                    \
	do {                                                                           \
		static int falsum_sent_;                                               \
		if (falsum_first(&falsum_sent_, FALSUM_SENT_FAIL))                     \
			falsum_say("unreachable " id, "" __VA_ARGS__);                 \
	} while (0)

/*
 * A schedule point: an exit where `falsum check` can switch to another
 * thread or hold this one up, with nothing written to the run's trace. Put
 * one where a switch matters but the code makes no system call, such as
 * between an atomic load and the store computed from it.
 */
static inline void falsum_point(void)
{
	int fd = falsum_fd();

	if (fd >= 0)
		(void)!write(fd, "", 0);
}

/* How a test ended. */
enum falsum_result { FALSUM_PASS, FALSUM_FAIL, FALSUM_SKIP };

/* A test named `name`, which may have spaces, starts. */
static inline void falsum_test_begin(const char *name)
{
	falsum_say("test-begin", "%s", name);
}

/* The test named `name` ended as `result` says. */
static inline void falsum_test_end(const char *name, enum falsum_result result)
{
	const char *words = "test-end fail";

	switch (result) {
	case FALSUM_PASS:
		words = "test-end pass";
		break;
	case FALSUM_SKIP:
		words = "test-end skip";
		break;
	case FALSUM_FAIL:
		break;
	}
	falsum_say(words, "%s", name);
}

#endif
