// SPDX-License-Identifier: GPL-3.0-or-later
//
// The HTTP/1.x request-line check for adopted connections (probe.bpf.c,
// redecide). Pure C over a buffer, so http1_test.c runs it on the host.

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

/*
 * Whether b[0, n) starts with an HTTP/1.x request line: a method token of
 * 3 to 15 capital letters, a space, a target with no control bytes, then
 * " HTTP/1.0" or " HTTP/1.1" and CRLF, all within the bytes read.
 */
static __always_inline bool is_http1_request_line(const __u8 *b, __u32 n)
{
	static const char ver[8] = " HTTP/1.";
	/* The first control byte: the line's CR. Nothing else is live across
	 * this loop, which keeps the verifier's states to one per iteration. */
	__u32 cr = HTTP1_LINE;
	for (__u32 i = 0; i < HTTP1_LINE; i++) {
		if (i >= n)
			break;
		__u8 c = line_at(b, i);
		if (c < ' ' || c == 0x7f) {
			cr = i;
			break;
		}
	}
	if (cr == HTTP1_LINE)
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

#endif
