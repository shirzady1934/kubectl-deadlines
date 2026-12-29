// SPDX-License-Identifier: GPL-3.0-or-later
//
// Host test of http1.h, built and run by internal/probe's TestHTTP1Line.
// Prints each failing case and exits 1 when any fails.

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef uint8_t __u8;
typedef uint32_t __u32;
#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif
#define barrier_var(var) asm volatile("" : "+r"(var))

#include "http1.h"

struct tc {
	const char *name;
	const char *b;
	int n; /* -1: strlen(b) */
	bool want;
};

int main(void)
{
	static char long_target[HTTP1_LINE + 64];
	memcpy(long_target, "GET /", 5);
	memset(long_target + 5, 'a', HTTP1_LINE);
	strcpy(long_target + 5 + HTTP1_LINE, " HTTP/1.1\r\n");
	static char at_end[HTTP1_LINE + 1];
	/* a line that ends exactly at the last byte read */
	memcpy(at_end, "GET /", 5);
	memset(at_end + 5, 'b', HTTP1_LINE - 5 - 11);
	memcpy(at_end + HTTP1_LINE - 11, " HTTP/1.1\r\n", 11);

	struct tc cases[] = {
		{"GET", "GET / HTTP/1.1\r\nHost: a\r\n\r\n", -1, true},
		{"POST with query, 1.0", "POST /a?b=c&d=%20 HTTP/1.0\r\n", -1, true},
		{"8-letter method", "PROPFIND /x HTTP/1.1\r\n", -1, true},
		{"15-letter method", "ABCDEFGHIJKLMNO / HTTP/1.1\r\n", -1, true},
		{"16-letter method", "ABCDEFGHIJKLMNOP / HTTP/1.1\r\n", -1, false},
		{"absolute target", "GET http://a.b/c HTTP/1.1\r\n", -1, true},
		{"CONNECT authority", "CONNECT a.b:443 HTTP/1.1\r\n", -1, true},
		{"OPTIONS *", "OPTIONS * HTTP/1.1\r\n", -1, true},
		{"line ends at the last byte read", at_end, HTTP1_LINE, true},
		{"exactly the line", "GET /x HTTP/1.1\r\n", -1, true},
		{"empty target", "GET HTTP/1.1\r\n", -1, false},
		{"two spaces, empty target", "GET  HTTP/1.1\r\n", -1, false},
		{"2-letter method", "GE / HTTP/1.1\r\n", -1, false},
		{"lowercase method", "get / HTTP/1.1\r\n", -1, false},
		{"HTTP/2 preface", "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", -1, false},
		{"HTTP/1.2", "GET / HTTP/1.2\r\n", -1, false},
		{"Redis inline", "SET key value\r\n", -1, false},
		{"no CR", "GET / HTTP/1.1\n", -1, false},
		{"CR without LF", "GET / HTTP/1.1\rX", -1, false},
		{"cut after CR", "GET / HTTP/1.1\r", -1, false},
		{"cut in the version", "GET / HTTP/1.", -1, false},
		{"control byte in target", "GET /\x01 HTTP/1.1\r\n", -1, false},
		{"DEL in target", "GET /\x7f HTTP/1.1\r\n", -1, false},
		{"tab in target", "GET /\t HTTP/1.1\r\n", -1, false},
		{"longer than the bytes read", long_target, -1, false},
		{"empty", "", 0, false},
		{"TLS application data", "\x17\x03\x03\x00\x20GET / HTTP/1.1\r\n", 23, false},
		{"HTTP/2 HEADERS frame", "\x00\x00\x10\x01\x04\x00\x00\x00\x01GET / HTTP/1.1\r\n", 25, false},
		{"masked WebSocket frame", "A\x85GET / HTTP/1.1\r\n", -1, false},
		{"PostgreSQL query", "Q\x00\x00\x00\x0dselect 1\x00", 14, false},
		{"response, not request", "HTTP/1.1 200 OK\r\n", -1, false},
	};
	bool failed = false;
	for (unsigned i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		struct tc *c = &cases[i];
		/* the bytes past n are zero */
		static __u8 buf[HTTP1_LINE];
		memset(buf, 0, sizeof(buf));
		__u32 n = c->n < 0 ? strlen(c->b) : (__u32)c->n;
		if (n > HTTP1_LINE)
			n = HTTP1_LINE;
		memcpy(buf, c->b, n);
		bool got = is_http1_request_line(buf, n);
		if (got != c->want) {
			printf("FAIL %s: got %d, want %d\n", c->name, got, c->want);
			failed = true;
		}
	}
	return failed;
}
