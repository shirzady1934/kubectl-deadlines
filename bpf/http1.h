// SPDX-License-Identifier: GPL-3.0-or-later
//
// The HTTP/1.x request-line and status-line checks for adopted connections
// (probe.bpf.c, redecide and confirm_reply). Pure C over a buffer, so
// http1_test.c runs them on the host.

#ifndef KD_HTTP1_H
#define KD_HTTP1_H

/* The bytes read for the check; a power of two, for the mask. */
#define HTTP1_LINE 512
#define HTTP1_LINE_MASK (HTTP1_LINE - 1)

/* b[off & HTTP1_LINE_MASK]. barrier_var keeps the compiler from dropping the
 * mask where it can prove it redundant: the verifier needs it to bound the read. */
static __always_inline __u8 line_at(const __u8 *b, __u32 off)
{
	barrier_var(off);
	return b[off & HTTP1_LINE_MASK];
}

/* The offset of the first control byte in b[0, n), the request line's CR, or
 * HTTP1_LINE when there is none. */
static __always_inline __u32 http1_line_end(const __u8 *b, __u32 n)
{
	for (__u32 i = 0; i < HTTP1_LINE; i++) {
		if (i >= n)
			break;
		__u8 c = line_at(b, i);
		if (c < ' ' || c == 0x7f)
			return i;
	}
	return HTTP1_LINE;
}

/*
 * Whether b[0, n), whose first control byte is at cr, starts with an HTTP/1.x
 * request line: a method token of 3 to 15 capital letters, a space, a target
 * with no control bytes, then " HTTP/1.0" or " HTTP/1.1" and CRLF, all within
 * the bytes read. Safe for any cr: every read is masked.
 */
static __always_inline bool http1_line_ok(const __u8 *b, __u32 n, __u32 cr)
{
	static const char ver[8] = " HTTP/1.";
	if (cr >= HTTP1_LINE)
		return false; /* no line end within the bytes read */
	/* The method: up to 15 capital letters, then a space. */
	__u32 sp = 0;
	for (int k = 0; k <= 15; k++) {
		if (k >= cr)
			return false;
		__u8 c = line_at(b, k);
		if (c == ' ') {
			sp = k;
			break;
		}
		if (c < 'A' || c > 'Z')
			return false;
	}
	/* a method of 3 or more, at least one target byte, " HTTP/1.x", CRLF */
	if (sp < 3 || cr < sp + 11 || cr + 1 >= n || line_at(b, cr) != '\r' || line_at(b, cr + 1) != '\n')
		return false;
	for (int k = 0; k < 8; k++)
		if (line_at(b, cr - 9 + k) != ver[k])
			return false;
	__u8 minor = line_at(b, cr - 1);
	return minor == '0' || minor == '1';
}

/* Whether b[0, n) starts with an HTTP/1.x request line (http1_line_ok). */
static __always_inline bool is_http1_request_line(const __u8 *b, __u32 n)
{
	return http1_line_ok(b, n, http1_line_end(b, n));
}

/* The bytes of a status line's start that http1_status checks. */
#define HTTP1_STATUS 12

/*
 * Whether b[0, n) starts an HTTP/1.x status line: "HTTP/1.0 " or "HTTP/1.1 "
 * and a 3-digit status code, as far as the n bytes go. 1: it does (at least
 * "HTTP/1.x" read); 0: it does not; -1: fewer than 8 bytes, which match so far.
 */
static __always_inline int http1_status(const __u8 *b, __u32 n)
{
	static const char ver[7] = "HTTP/1.";
	for (__u32 k = 0; k < 7; k++) {
		if (k >= n)
			return -1;
		if (b[k] != ver[k])
			return 0;
	}
	if (n < 8)
		return -1;
	if (b[7] != '0' && b[7] != '1')
		return 0;
	if (n > 8 && b[8] != ' ')
		return 0;
	for (__u32 k = 9; k < HTTP1_STATUS; k++)
		if (k < n && (b[k] < '0' || b[k] > '9'))
			return 0;
	return 1;
}

#endif
