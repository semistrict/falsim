/* SPDX-License-Identifier: MIT */
/*
 * The Falsim SDK for C and C++: assertions and test marks a program writes
 * to /dev/falsim, which `falsim check` judges on every run it tries.
 * Outside Falsim there is no /dev/falsim and every call does nothing, so
 * the calls can stay in production code. sdk/README.md says what each
 * one means.
 *
 *	#include "falsim.h"
 *
 *	FALSIM_ALWAYS(balance == expected, "balance-conserved",
 *		      "balance=%ld expected=%ld", balance, expected);
 *	FALSIM_SOMETIMES(others > 0, "deposits-concurrent");
 *	FALSIM_UNREACHABLE("pay-after-close", "account %d", id);
 *	falsim_point();
 *
 * An id is a string literal without spaces. The message, a printf format
 * and its arguments, is optional and formatted only when written. Each
 * call site writes a pass or a hit once, and a failure or a miss once,
 * per process, since every write costs the VM an exit.
 */
#ifndef FALSIM_SDK_H
#define FALSIM_SDK_H

#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#define FALSIM_DEVICE "/dev/falsim"
/* The device keeps a write of up to 4096 bytes as one mark. */
#define FALSIM_LINE_MAX 4000
/* What every line starts with: the SDK's word and the protocol version. */
#define FALSIM_PREFIX "falsim-sdk 1 "
/* An fd not opened yet, as opposed to -1, not there. */
#define FALSIM_UNOPENED (-2)

/* /dev/falsim, opened once per program; -1 outside Falsim. */
static inline int falsim_fd(void)
{
	static int fd = FALSIM_UNOPENED;
	int seen = __atomic_load_n(&fd, __ATOMIC_ACQUIRE);

	if (seen != FALSIM_UNOPENED)
		return seen;
	int opened = open(FALSIM_DEVICE, O_WRONLY | O_CLOEXEC);
	int expected = FALSIM_UNOPENED;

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
static inline void falsim_say(const char *words, const char *fmt, ...)
{
	int fd = falsim_fd();

	if (fd < 0)
		return;
	char line[FALSIM_LINE_MAX];
	int n = snprintf(line, sizeof line - 1, FALSIM_PREFIX "%s", words);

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
static inline int falsim_first(int *sent, int bit)
{
	return !(__atomic_fetch_or(sent, bit, __ATOMIC_RELAXED) & bit);
}

#define FALSIM_SENT_PASS 1
#define FALSIM_SENT_FAIL 2

/* `cond` holds every time the program gets here. */
#define FALSIM_ALWAYS(cond, id, ...)                                                   \
	do {                                                                           \
		static int falsim_sent_;                                               \
		if (cond) {                                                            \
			if (falsim_first(&falsim_sent_, FALSIM_SENT_PASS))             \
				falsim_say("always pass " id, "");                     \
		} else if (falsim_first(&falsim_sent_, FALSIM_SENT_FAIL)) {            \
			falsim_say("always fail " id, "" __VA_ARGS__);                 \
		}                                                                      \
	} while (0)

/* Some run should make `cond` true here. */
#define FALSIM_SOMETIMES(cond, id)                                                     \
	do {                                                                           \
		static int falsim_sent_;                                               \
		if (cond) {                                                            \
			if (falsim_first(&falsim_sent_, FALSIM_SENT_PASS))             \
				falsim_say("sometimes hit " id, "");                   \
		} else if (falsim_first(&falsim_sent_, FALSIM_SENT_FAIL)) {            \
			falsim_say("sometimes miss " id, "");                          \
		}                                                                      \
	} while (0)

/* No run should get here. */
#define FALSIM_UNREACHABLE(id, ...)                                                    \
	do {                                                                           \
		static int falsim_sent_;                                               \
		if (falsim_first(&falsim_sent_, FALSIM_SENT_FAIL))                     \
			falsim_say("unreachable " id, "" __VA_ARGS__);                 \
	} while (0)

/*
 * A schedule point: an exit where `falsim check` can switch to another
 * thread or hold this one up, with nothing written to the run's trace. Put
 * one where a switch matters but the code makes no system call, such as
 * between an atomic load and the store computed from it.
 */
static inline void falsim_point(void)
{
	int fd = falsim_fd();

	if (fd >= 0)
		(void)!write(fd, "", 0);
}

/* How a test ended. */
enum falsim_result { FALSIM_PASS, FALSIM_FAIL, FALSIM_SKIP };

/* A test named `name`, which may have spaces, starts. */
static inline void falsim_test_begin(const char *name)
{
	falsim_say("test-begin", "%s", name);
}

/* The test named `name` ended as `result` says. */
static inline void falsim_test_end(const char *name, enum falsim_result result)
{
	const char *words = "test-end fail";

	switch (result) {
	case FALSIM_PASS:
		words = "test-end pass";
		break;
	case FALSIM_SKIP:
		words = "test-end skip";
		break;
	case FALSIM_FAIL:
		break;
	}
	falsim_say(words, "%s", name);
}

#endif
