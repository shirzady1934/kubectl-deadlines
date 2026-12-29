// SPDX-License-Identifier: GPL-3.0-or-later
//
// kubectl-deadlines probe. Tracks request/response exchanges on the TCP
// sockets of a node's pods, and records:
//   - completed request latencies (server and client side),
//   - client abandonments (the caller closes while its request is outstanding),
//   - server-side "caller left" requests and how the callee reacted.
// See docs/design.md, "Measurement". Kernel fields are read only by direct
// BTF access, never bpf_probe_read_kernel, so the programs load under
// lockdown=confidentiality.

#include "types.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "http1.h"

char LICENSE[] SEC("license") = "GPL";

#define NBUCKETS 434
#define GATHER 2048
#define GATHER_MASK (GATHER - 1)
#define HIST_PER_KIND 8192
/* skst.claim: who reports the socket's open request (0 = storage not set up). */
#define CLAIM_FREE 0x80000000
#define CLAIM_SETTLING 0x80000001
#define CLAIM_WALK 0x80000002
#define CLAIM_RESPONSE 0x80000003
#define POOL_GAP_NS 1000000 /* a first send later than this after the dial: a pooled connection */
/*
 * Goodbye then close: a close within the goodbye floor of the last request
 * start, or a request of at most GOODBYE_BYTES closed within GOODBYE_SMALL_NS
 * (PostgreSQL Terminate and MySQL COM_QUIT are 5 bytes, Redis QUIT 14, a TLS
 * close_notify 24 to 31; a client process that exits after sending one can
 * take milliseconds to close).
 */
#define GOODBYE_BYTES 32
/* Linux's default ip_local_port_range starts here. */
#define EPHEMERAL_MIN 32768
#define GOODBYE_SMALL_NS 50000000
/*
 * An adopted connection is decided as HTTP/1.x at a request line seen where a
 * request starts (docs/design.md, "Role"). After this many request starts that
 * are not one it stays unknown: an HTTP/1.x connection's first ones after
 * adoption can be body bytes, anything else never matches.
 */
#define LINE_MISSES_MAX 8

/* ---------------------------------------------------------------- */
/* Shared definitions (mirrored in internal/wire). */

enum role { ROLE_NONE = 0, ROLE_SERVER = 1, ROLE_CLIENT = 2 };
enum state { ST_IDLE = 0, ST_REQ = 1, ST_RESP = 2 };
enum proto {
	P_UNDECIDED = 0,
	P_PLAIN = 1,
	P_TLS = 2,
	P_TLS_WAIT_SH = 3, /* h2 offered: waiting for the ServerHello */
	P_NOTCOV_H2 = 4,
	P_NOTCOV_H2_ENC = 5,  /* h2 offered, TLS 1.3: selection encrypted */
	P_NOTCOV_H2_UNSEEN = 6,
	P_NOTCOV_MESH = 7,
	P_UNKNOWN = 8,
	P_NOTCOV_TLS_UNPARSED = 9, /* ClientHello too large or long to find its ALPN */
};

enum hist_kind {
	H_SERVER_DONE = 0,
	H_CLIENT_DONE = 1,
	H_CLIENT_ABANDON = 2,
	H_SERVER_CENSORED = 3,
	H_TIME_TO_STOP = 4,
	H_TIME_TO_RESPOND = 5,
};

enum event_type {
	EV_CLIENT_ABANDON = 1,
	EV_CLIENT_FAILURE = 2,
	EV_CALLER_LEFT = 3,   /* settled server-side caller-left request */
	EV_OPEN_LEFT = 4,     /* caller-left request still open at the end */
	EV_OPEN_INFLIGHT = 5, /* server request still in REQ at the end */
};

enum failure_kind { F_RESET = 1, F_PEER_FIN = 2, F_CONNECT = 3 };
enum reaction { RX_NONE = 0, RX_RESPOND = 1, RX_STOP = 2 };
enum pending { PEND_NONE = 0, PEND_RESET = 1, PEND_FIN = 2 };

/* Socket flags. */
#define SF_ADOPTED 0x0001
#define SF_ADOPT_WAIT 0x0002
#define SF_CLOSED_BY_US 0x0004
#define SF_IGNORED 0x0008
#define SF_HOP 0x0010
#define SF_COUNTED 0x0020 /* counted in the live-storage counter */
#define SF_RESET_SEEN 0x0040
#define SF_SKIP_REQ 0x0080 /* the current exchange is not measured */
#define SF_SAW_CLIENT 0x0200 /* server: a client byte has arrived */
#define SF_GATHER 0x0400

/* Coverage counters (indexes into struct cov). */
enum cov_idx {
	C_SOCK_SERVER, C_SOCK_CLIENT, C_ADOPTED, C_UNTRACKED, C_IGNORED, C_HOP,
	C_PROTO_PLAIN, C_PROTO_TLS, C_NOTCOV_H2, C_NOTCOV_H2_ENC, C_NOTCOV_H2_UNSEEN,
	C_NOTCOV_MESH, C_PROTO_UNKNOWN, C_GREETINGS, C_GOODBYE, C_HALFCLOSE,
	C_REQUESTS, C_ABANDONS, C_FAILURES, C_CALLER_LEFT, C_HIST_OVERFLOW,
	C_RB_DROPS, C_GATHER_FULL, C_TLS_SKIPPED, C_TLS_SINGLE, C_UNDECIDED,
	C_PEEK_FAIL, C_NOTCOV_TLS_UNPARSED, C_ADOPTED_HTTP1, C_MAX,
};

struct cov {
	__u64 c[C_MAX];
};

struct run_cfg {
	__u64 count_start_ns; /* monotonic */
	__u64 goodbye_floor_ns;
	__u64 ended;
	__u64 ended_ns; /* monotonic time the end flag was set */
	__u64 max_storages;
};

struct hist_key {
	__u64 cg;    /* container cgroup id */
	__u8 addr[16];
	__u16 port;  /* server: local port; client: peer port */
	__u8 kind;
	__u8 unknown; /* protocol unknown */
	__u32 pad;
};

struct hist {
	__u32 b[NBUCKETS];
	__u32 pad;
};

struct event {
	__u8 type;
	__u8 kind;
	__u8 role;
	__u8 unknown;
	__u16 port;
	__u16 pad;
	__u64 cg;
	__u8 addr[16];
	__u64 t;   /* event time (monotonic) */
	__u64 d;   /* abandonment duration / age at caller-left */
	__u64 r;   /* reaction delay (time to respond / time to stop) */
	__u64 start;
};

struct skst {
	__u64 cg;
	__u64 req_start;
	__u64 connect_start;
	__u64 t_left;
	__u64 react_t;
	__u8 addr[16];
	__u32 nreq;
	__u32 claim;
	__u16 lport;
	__u16 rport;
	__u16 flags;
	__u16 gathered;
	__u8 role;
	__u8 state;
	__u8 proto;
	__u8 pending;
	__u8 reaction;
	__u8 tls_skip;
	__u16 req_bytes; /* bytes of the current request so far, saturating */
	__u64 est_t; /* client: when the connection was established */
	/*
	 * Bytes of their own, not flags bits: they are written in process
	 * context while softirq on another CPU rewrites flags.
	 */
	__u8 line_misses; /* adopted, unknown: request starts that were not a request line */
	__u8 req_read; /* server: the application has read from the current request */
	__u8 reply_wait; /* decided by redecide(), waiting for a status line */
	__u8 reply_peeked; /* the current reply's first send or read has been peeked */
	__u8 pad[4];
};

/* Twice the logical capacity, so a masked offset plus a masked length is
 * provably inside the value. */
struct gather {
	__u8 b[GATHER * 2];
	/* tls_hello's result so far and the ALPN list's bounds, in memory. */
	__u32 alpn_p, alpn_end;
	int res;
};

struct line {
	__u8 b[HTTP1_LINE];
	__u32 n;   /* the bytes read, and */
	__u32 end; /* the line end, through memory (request_line_in) */
};

struct listen_key {
	__u64 cg;
	__u32 port;
	__u32 pad;
};

/* ---------------------------------------------------------------- */
/* Maps. */

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct run_cfg);
} cfg SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, __u64); /* cgroup id */
	__type(value, __u8);
} tracked SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, struct listen_key);
	__type(value, __u8);
} listening SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_SK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct skst);
} socks SEC(".maps");

/* Marks sockets that could not be tracked, so each is counted once. */
struct {
	__uint(type, BPF_MAP_TYPE_SK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, __u8);
} untracked_socks SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, __u64); /* socket address */
	__type(value, struct gather);
} gathers SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct gather);
} zero_gather SEC(".maps");

/*
 * The bytes read for a request line, per CPU: slot LINE_SEND for the send
 * program, LINE_RECV for the receive program. A program does not run again on
 * a CPU while it is preempted there (the trampoline counts that as a recursion
 * miss and skips it), but the other one can, so each has its own slot.
 */
#define LINE_SEND 0
#define LINE_RECV 1
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 2);
	__type(key, __u32);
	__type(value, struct line);
} lines SEC(".maps");

struct recv_ctx {
	__u64 buf; /* user buffer of the first segment */
	__u64 len; /* that segment's length */
	__u64 sk;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, __u64); /* pid_tgid */
	__type(value, struct recv_ctx);
} recvs SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	/* 8192 keys per kind (counted in hist_keys), plus room for the
	 * per-container "other peers" keys. */
	__uint(max_entries, HIST_PER_KIND * 6 + 8192);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct hist_key);
	__type(value, struct hist);
} hists SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 6);
	__type(key, __u32);
	__type(value, __u64);
} hist_keys SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct hist);
} zero_hist SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, __u64); /* cgroup id */
	__type(value, struct cov);
} covs SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct cov);
} zero_cov SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} live_storages SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24);
} events SEC(".maps");

/* Keep the types for bpf2go. */
const struct event *unused_event __attribute__((unused));
const struct hist_key *unused_hist_key __attribute__((unused));
const struct skst *unused_skst __attribute__((unused));
const struct listen_key *unused_listen_key __attribute__((unused));

/* ---------------------------------------------------------------- */
/* Helpers. */

static __always_inline struct run_cfg *get_cfg(void)
{
	__u32 z = 0;
	return bpf_map_lookup_elem(&cfg, &z);
}

static __always_inline void cov_inc(__u64 cg, int idx)
{
	if (idx < 0 || idx >= C_MAX)
		return;
	struct cov *c = bpf_map_lookup_elem(&covs, &cg);
	if (!c) {
		__u32 z = 0;
		struct cov *zc = bpf_map_lookup_elem(&zero_cov, &z);
		if (!zc)
			return;
		bpf_map_update_elem(&covs, &cg, zc, BPF_NOEXIST);
		c = bpf_map_lookup_elem(&covs, &cg);
		if (!c)
			return;
	}
	__sync_fetch_and_add(&c->c[idx], 1);
}

static __always_inline __u32 fls64(__u64 v)
{
	__u32 n = 0;
	if (v >= (1ULL << 32)) { n += 32; v >>= 32; }
	if (v >= (1ULL << 16)) { n += 16; v >>= 16; }
	if (v >= (1ULL << 8)) { n += 8; v >>= 8; }
	if (v >= (1ULL << 4)) { n += 4; v >>= 4; }
	if (v >= (1ULL << 2)) { n += 2; v >>= 2; }
	if (v >= (1ULL << 1)) { n += 1; v >>= 1; }
	return n + (__u32)v;
}

/* Mirrors internal/hist.Bucket. */
static __always_inline __u32 bucket_of(__u64 ns)
{
	__u64 us = ns / 1000;
	if (us == 0)
		return 0;
	__u32 e = fls64(us) - 1;
	if (e >= 27)
		return NBUCKETS - 1;
	__u64 sub = ((us - (1ULL << e)) << 4) >> e;
	return 1 + e * 16 + (__u32)sub;
}

/* Keys and events of sockets whose protocol is not decided as measured, or is
 * decided from a request line and not yet confirmed by a reply (reply_wait),
 * carry the "protocol unknown" bit: they count toward coverage only. */
static __always_inline bool unknown_proto(struct skst *st)
{
	return (st->proto != P_PLAIN && st->proto != P_TLS) || st->reply_wait;
}

static __always_inline void hist_add(struct skst *st, __u8 kind, __u64 ns)
{
	struct hist_key k = {};
	k.cg = st->cg;
	__builtin_memcpy(k.addr, st->addr, 16);
	k.port = st->role == ROLE_SERVER ? st->lport : st->rport;
	k.kind = kind;
	k.unknown = unknown_proto(st);
	struct hist *h = bpf_map_lookup_elem(&hists, &k);
	if (!h) {
		__u32 z = 0;
		struct hist *zh = bpf_map_lookup_elem(&zero_hist, &z);
		__u32 ki = kind;
		__u64 *nkeys = bpf_map_lookup_elem(&hist_keys, &ki);
		if (!zh || !nkeys)
			return;
		if (*nkeys < HIST_PER_KIND) {
			if (bpf_map_update_elem(&hists, &k, zh, BPF_NOEXIST) == 0)
				__sync_fetch_and_add(nkeys, 1);
			/* Also found when another CPU created it first (-EEXIST). */
			h = bpf_map_lookup_elem(&hists, &k);
		}
		if (!h) {
			/* This kind is full: fold into the container's "other peers" key. */
			__builtin_memset(k.addr, 0xff, 16);
			h = bpf_map_lookup_elem(&hists, &k);
			if (!h) {
				bpf_map_update_elem(&hists, &k, zh, BPF_NOEXIST);
				h = bpf_map_lookup_elem(&hists, &k);
			}
			cov_inc(st->cg, C_HIST_OVERFLOW);
		}
		if (!h)
			return;
	}
	__u32 b = bucket_of(ns);
	if (b >= NBUCKETS)
		b = NBUCKETS - 1;
	__sync_fetch_and_add(&h->b[b], 1);
}

static __always_inline void emit(struct skst *st, __u8 type, __u8 kind, __u64 t, __u64 d, __u64 r)
{
	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		cov_inc(st->cg, C_RB_DROPS);
		return;
	}
	e->type = type;
	e->kind = kind;
	e->role = st->role;
	e->unknown = unknown_proto(st);
	e->port = st->role == ROLE_SERVER ? st->lport : st->rport;
	e->pad = 0;
	e->cg = st->cg;
	__builtin_memcpy(e->addr, st->addr, 16);
	e->t = t;
	e->d = d;
	e->r = r;
	e->start = st->req_start;
	bpf_ringbuf_submit(e, 0);
}

static __always_inline bool proto_measured(struct skst *st)
{
	return st->proto == P_PLAIN || st->proto == P_TLS || st->proto == P_UNKNOWN;
}

static __always_inline __u64 cgroup_of(struct sock *sk)
{
	struct cgroup *cg = sk->sk_cgrp_data.cgroup;
	if (!cg)
		return 0;
	struct kernfs_node *kn = cg->kn;
	if (!kn)
		return 0;
	return kn->id;
}

static __always_inline void read_addrs(struct sock *sk, __u8 peer[16], __u8 local[16])
{
	__u16 fam = sk->__sk_common.skc_family;
	if (fam == AF_INET) {
		__u32 d = sk->__sk_common.skc_daddr;
		__u32 l = sk->__sk_common.skc_rcv_saddr;
		__builtin_memset(peer, 0, 16);
		__builtin_memset(local, 0, 16);
		peer[10] = peer[11] = 0xff;
		local[10] = local[11] = 0xff;
		__builtin_memcpy(&peer[12], &d, 4);
		__builtin_memcpy(&local[12], &l, 4);
	} else {
		__builtin_memcpy(peer, sk->__sk_common.skc_v6_daddr.in6_u.u6_addr8, 16);
		__builtin_memcpy(local, sk->__sk_common.skc_v6_rcv_saddr.in6_u.u6_addr8, 16);
	}
}

static __always_inline bool is_loopback(const __u8 a[16])
{
	/* ::ffff:127.x.x.x or ::1 */
	bool v4 = a[10] == 0xff && a[11] == 0xff;
	for (int i = 0; i < 10; i++)
		if (a[i])
			v4 = false;
	if (v4)
		return a[12] == 127;
	for (int i = 0; i < 15; i++)
		if (a[i])
			return false;
	return a[15] == 1;
}

static __always_inline bool is_istio_hop_peer(const __u8 a[16])
{
	/* 127.0.0.6 (or ::6 with IPv6): Istio's inbound passthrough source. */
	bool v4 = a[10] == 0xff && a[11] == 0xff;
	if (v4)
		return a[12] == 127 && a[13] == 0 && a[14] == 0 && a[15] == 6;
	for (int i = 0; i < 15; i++)
		if (a[i])
			return false;
	return a[15] == 6;
}

static __always_inline bool addr_eq(const __u8 a[16], const __u8 b[16])
{
	for (int i = 0; i < 16; i++)
		if (a[i] != b[i])
			return false;
	return true;
}

/* Counts a socket that cannot be tracked, once per socket. */
static __always_inline void count_untracked(struct sock *sk, __u64 cg)
{
	if (bpf_sk_storage_get(&untracked_socks, sk, NULL, 0))
		return;
	bpf_sk_storage_get(&untracked_socks, sk, NULL, BPF_SK_STORAGE_GET_F_CREATE);
	cov_inc(cg, C_UNTRACKED);
}

static __always_inline void set_proto(struct skst *st, __u8 p)
{
	st->proto = p;
	switch (p) {
	case P_PLAIN: cov_inc(st->cg, C_PROTO_PLAIN); break;
	case P_TLS: cov_inc(st->cg, C_PROTO_TLS); st->tls_skip = 2; break;
	case P_NOTCOV_H2: cov_inc(st->cg, C_NOTCOV_H2); break;
	case P_NOTCOV_H2_ENC: cov_inc(st->cg, C_NOTCOV_H2_ENC); break;
	case P_NOTCOV_H2_UNSEEN: cov_inc(st->cg, C_NOTCOV_H2_UNSEEN); break;
	case P_NOTCOV_MESH: cov_inc(st->cg, C_NOTCOV_MESH); break;
	case P_NOTCOV_TLS_UNPARSED: cov_inc(st->cg, C_NOTCOV_TLS_UNPARSED); break;
	case P_UNKNOWN: cov_inc(st->cg, C_PROTO_UNKNOWN); break;
	}
}

/*
 * Returns the socket's state, creating it for sockets of tracked cgroups.
 * role is ROLE_NONE when the role must be decided (adopted connection).
 */
static __always_inline struct skst *get_st(struct sock *sk, bool create, __u8 role, bool adopted)
{
	struct skst *st = bpf_sk_storage_get(&socks, sk, NULL, 0);
	if (st || !create)
		return st;
	__u64 cg = cgroup_of(sk);
	if (!cg || !bpf_map_lookup_elem(&tracked, &cg))
		return NULL;
	struct run_cfg *c = get_cfg();
	__u32 z = 0;
	__u64 *live = bpf_map_lookup_elem(&live_storages, &z);
	if (!c || !live)
		return NULL;
	if (c->max_storages && *live >= c->max_storages) {
		count_untracked(sk, cg);
		return NULL;
	}
	st = bpf_sk_storage_get(&socks, sk, NULL, BPF_SK_STORAGE_GET_F_CREATE);
	if (!st) {
		/* Lost a creation race, or the allocation failed. */
		st = bpf_sk_storage_get(&socks, sk, NULL, 0);
		if (!st)
			count_untracked(sk, cg);
		return st;
	}
	/* Only the context that initialises the storage counts it. */
	if (__sync_val_compare_and_swap(&st->claim, 0, CLAIM_FREE) != 0)
		return st;
	st->cg = cg;
	st->lport = sk->__sk_common.skc_num;
	st->rport = __builtin_bswap16(sk->__sk_common.skc_dport);
	__u8 local[16];
	read_addrs(sk, st->addr, local);
	st->flags = SF_COUNTED;
	__sync_fetch_and_add(live, 1);
	bool adopt = role == ROLE_NONE;
	if (adopt) {
		struct listen_key lk = { .cg = cg, .port = st->lport };
		role = bpf_map_lookup_elem(&listening, &lk) ? ROLE_SERVER : ROLE_CLIENT;
		/*
		 * A listener the probe has not seen (undeclared, opened before
		 * it, no new connection yet: an Istio sidecar's 15006): a fixed
		 * local port facing an ephemeral peer port is the server end.
		 */
		if (role == ROLE_CLIENT && st->lport < EPHEMERAL_MIN && st->rport >= EPHEMERAL_MIN)
			role = ROLE_SERVER;
		st->flags |= SF_ADOPTED | SF_ADOPT_WAIT;
		cov_inc(cg, C_ADOPTED);
	}
	st->role = role;
	if (is_loopback(st->addr) || is_istio_hop_peer(st->addr)) {
		if (is_istio_hop_peer(st->addr) && role == ROLE_SERVER) {
			st->flags |= SF_HOP;
			cov_inc(cg, C_HOP);
		} else {
			st->flags |= SF_IGNORED;
			cov_inc(cg, C_IGNORED);
		}
	} else if (role == ROLE_CLIENT && is_istio_hop_peer(local)) {
		/* The Istio proxy's upstream socket to its own application
		 * (bound to 127.0.0.6): the other end of the same-pod hop. */
		st->flags |= SF_IGNORED;
		cov_inc(cg, C_IGNORED);
	} else if (addr_eq(st->addr, local)) {
		if (role == ROLE_SERVER) {
			st->flags |= SF_HOP;
			cov_inc(cg, C_HOP);
		} else {
			st->flags |= SF_IGNORED;
			cov_inc(cg, C_IGNORED);
		}
	}
	cov_inc(cg, role == ROLE_SERVER ? C_SOCK_SERVER : C_SOCK_CLIENT);
	/*
	 * An adopted connection is seen from the middle of its stream, where an
	 * HTTP/2 frame or a TLS record would pass the first-bytes check as
	 * plaintext: it is unknown (coverage only) until redecide() sees an
	 * HTTP/1.x request line where a request starts.
	 */
	if (adopt)
		set_proto(st, P_UNKNOWN);
	return st;
}

static __always_inline bool counting(struct run_cfg *c, __u64 t)
{
	return c && !c->ended && t >= c->count_start_ns;
}

/* ---------------------------------------------------------------- */
/* Protocol detection. */

static const char h2_preface[24] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";



/* g->b[off & GATHER_MASK]. barrier_var keeps the compiler from dropping the
 * mask where it proves it redundant (an offset below a capped end): 5.15's
 * verifier loses that cap and rejects the read as unbounded. */
static __always_inline __u8 gather_byte(struct gather *g, __u32 off)
{
	barrier_var(off);
	return g->b[off & GATHER_MASK];
}

static __always_inline __u32 rd16(struct gather *g, __u32 off)
{
	return ((__u32)gather_byte(g, off) << 8) | gather_byte(g, off + 1);
}

/*
 * Result bits of parsing a gathered hello. ClientHello: CH_H2 offers h2 or
 * istio-h2, CH_MESH offers a mesh tunnel ALPN, CH_ALPN its ALPN list was read
 * in full. ServerHello: CH_H2 selected h2, CH_TLS13 TLS 1.3. Both: CH_WAIT
 * more bytes are needed, CH_TRUNC the message was only partly scanned (larger
 * than the gather buffer, or more extensions than the scan bound).
 */
#define CH_H2 1
#define CH_MESH 2
#define CH_TLS13 64
#define CH_DONE 4
#define CH_WAIT 8
#define CH_TRUNC 16
#define CH_ALPN 32

/* Scans the ClientHello's ALPN list in g->b[p, end). Every read is masked. */
static __always_inline int alpn_scan(struct gather *g, __u32 p, __u32 end)
{
	int res = 0;
	/* protocol_name_list: u16 length, then (u8 len, bytes)* */
	if (p + 2 > end)
		return CH_TRUNC;
	__u32 lend = p + 2 + rd16(g, p);
	p += 2;
	if (lend > end) {
		lend = end;
		res |= CH_TRUNC;
	}
	/* 8 names: real clients offer at most 3 or 4. */
	for (int i = 0; i < 8; i++) {
		if (p >= lend || p >= GATHER)
			break;
		__u32 l = gather_byte(g, p);
		__u32 s = p + 1;
		if (l == 2 && gather_byte(g, s) == 'h' && gather_byte(g, s + 1) == '2')
			res |= CH_H2;
		if (l == 8 && gather_byte(g, s) == 'i' && gather_byte(g, s + 6) == 'h' &&
		    gather_byte(g, s + 7) == '2')
			res |= CH_H2; /* istio-h2 */
		if (l == 19 && gather_byte(g, s) == 't' && gather_byte(g, s + 10) == 'l' &&
		    gather_byte(g, s + 11) == '5' && gather_byte(g, s + 12) == 'd')
			res |= CH_MESH; /* transport.l5d.io/v1 */
		p = s + l;
	}
	if (p < lend)
		res |= CH_TRUNC;
	else if (!(res & CH_TRUNC))
		res |= CH_ALPN;
	return res;
}

/*
 * Parses the first handshake message of a gathered TLS stream. msg_type 1
 * (ClientHello) or 2 (ServerHello). For a ClientHello returns CH_* bits;
 * for a ServerHello returns 1 = selected h2, 2 = TLS 1.3, 4 = done.
 */
static __always_inline int tls_hello(struct gather *g, __u32 have, __u32 want)
{
	if (!g)
		return CH_DONE;
	if (have < 9)
		return CH_WAIT;
	if (g->b[0] != 0x16 || g->b[5] != want)
		return CH_DONE; /* not what we look for */
	int res = CH_DONE;
	__u32 end = 5 + rd16(g, 3);
	if (end > have) {
		if (have < GATHER)
			return CH_WAIT; /* wait for the whole record */
		end = have; /* larger than the buffer: scan what is there */
		res |= CH_TRUNC;
	}
	if (end > GATHER)
		end = GATHER;
	__u32 p = 9 + 2 + 32; /* header, version, random */
	if (p >= end)
		return res;
	p += 1 + gather_byte(g, p); /* session id */
	if (want == 1) {
		if (p + 2 > end)
			return res;
		p += 2 + rd16(g, p); /* cipher suites */
		if (p + 1 > end)
			return res;
		p += 1 + gather_byte(g, p); /* compression */
	} else {
		p += 2 + 1; /* cipher suite, compression */
	}
	if (p + 2 > end)
		return res;
	__u32 xend = p + 2 + rd16(g, p);
	p += 2;
	if (xend > end)
		xend = end;
	/*
	 * The result bits and where the ALPN list is are kept in the map value,
	 * which the verifier does not track, not in registers: there each bit
	 * found split the verifier's states at every extension, and the scan of
	 * the list was verified once per extension it could be at (over 900k
	 * instructions). In registers only the offsets stay. Like g->b, this
	 * assumes one gatherer per socket at a time.
	 */
	volatile int *r = &g->res;
	volatile __u32 *alpn_end = &g->alpn_end;
	*r = res;
	*alpn_end = 0; /* 0: no ALPN extension (an end is at least 4) */
	for (int i = 0; i < 32; i++) {
		if (p + 4 > xend || p >= GATHER)
			break;
		__u32 type = rd16(g, p);
		__u32 len = rd16(g, p + 2);
		__u32 body = p + 4;
		if (type == 0x0010) {
			if (want == 1) {
				/* remember the first ALPN list (a second one is
				 * invalid TLS); it is scanned after the loop */
				if (!*alpn_end) {
					__u32 aend = body + len;
					g->alpn_p = body;
					*alpn_end = aend < xend ? aend : xend;
				}
			} else {
				/* selected protocol: list of one */
				__u32 l = gather_byte(g, body + 2);
				if (l == 2 && gather_byte(g, body + 3) == 'h' &&
				    gather_byte(g, body + 4) == '2')
					*r |= CH_H2;
				if (l == 8 && gather_byte(g, body + 3) == 'i')
					*r |= CH_H2;
			}
		} else if (type == 0x002b && want == 2) {
			if (rd16(g, body) == 0x0304)
				*r |= CH_TLS13;
		}
		p = body + len;
	}
	if (p + 4 <= xend)
		*r |= CH_TRUNC; /* more extensions than scanned */
	if (want == 1 && *alpn_end)
		*r |= alpn_scan(g, *(volatile __u32 *)&g->alpn_p, *alpn_end);
	return *r;
}

/*
 * Appends user bytes to the socket's gather buffer and tries to decide the
 * protocol. dir_client: the bytes are client → server.
 */
static __always_inline void gather_and_decide(struct sock *sk, struct skst *st, void *ubuf, __u64 len,
					      bool dir_client)
{
	if (st->proto != P_UNDECIDED && st->proto != P_TLS_WAIT_SH)
		return;
	bool want_sh = st->proto == P_TLS_WAIT_SH;
	if (want_sh == dir_client)
		return; /* not the direction we wait for */
	__u64 key = (__u64)sk;
	struct gather *g = bpf_map_lookup_elem(&gathers, &key);
	if (!g) {
		__u32 z = 0;
		struct gather *zg = bpf_map_lookup_elem(&zero_gather, &z);
		if (!zg)
			return;
		if (bpf_map_update_elem(&gathers, &key, zg, BPF_NOEXIST) < 0) {
			cov_inc(st->cg, C_GATHER_FULL);
			set_proto(st, want_sh ? P_NOTCOV_H2_UNSEEN : P_UNKNOWN);
			return;
		}
		g = bpf_map_lookup_elem(&gathers, &key);
		if (!g)
			return;
		st->gathered = 0;
		st->flags |= SF_GATHER;
	}
	__u32 off = st->gathered & GATHER_MASK;
	__u32 room = GATHER - off;
	__u32 sz = len < room ? (__u32)len : room;
	/*
	 * Two tests with a barrier between: merged, the compiler tests sz - 1 in
	 * another register, and verifiers before 6.12 do not carry that bound
	 * back to the size the read is given.
	 */
	bool nonempty = sz >= 1;
	barrier_var(sz);
	if (nonempty && sz <= GATHER) {
		if (bpf_probe_read_user(&g->b[off], sz, ubuf) < 0) {
			cov_inc(st->cg, C_PEEK_FAIL);
			set_proto(st, want_sh ? P_NOTCOV_H2_UNSEEN : P_UNKNOWN);
			goto done;
		}
		st->gathered = off + sz;
	}
	__u32 have = st->gathered;
	if (!want_sh) {
		if (have >= 1 && g->b[0] != 0x16) {
			/* Plaintext, unless it is (so far) the HTTP/2 preface. */
			bool pre = true;
			for (int i = 0; i < 24; i++)
				if (i < have && g->b[i] != h2_preface[i])
					pre = false;
			if (pre && have < 24)
				return;
			set_proto(st, pre ? P_NOTCOV_H2 : P_PLAIN);
			goto done;
		}
		int r = tls_hello(g, have, 1);
		if (r & CH_WAIT)
			return;
		if (r & CH_MESH)
			set_proto(st, P_NOTCOV_MESH);
		else if (r & CH_H2) {
			st->proto = P_TLS_WAIT_SH;
			st->gathered = 0;
			return; /* the server's choice decides */
		} else if ((r & CH_TRUNC) && !(r & CH_ALPN))
			set_proto(st, P_NOTCOV_TLS_UNPARSED); /* its ALPN offer was not read */
		else
			set_proto(st, P_TLS);
	} else {
		int r = tls_hello(g, have, 2);
		if (r & CH_WAIT)
			return;
		if (r & CH_TLS13)
			set_proto(st, P_NOTCOV_H2_ENC);
		else if (r & CH_H2)
			set_proto(st, P_NOTCOV_H2);
		else {
			set_proto(st, P_TLS);
			/*
			 * The client decides on the ServerHello it reads, after its
			 * first exchange (the ClientHello) has already ended: one
			 * handshake exchange is left to skip, not two.
			 */
			if (st->state != ST_REQ)
				st->tls_skip = 1;
		}
	}
done:
	bpf_map_delete_elem(&gathers, &key);
	st->flags &= ~SF_GATHER;
}

/*
 * Decides an adopted, unknown connection as HTTP/1.x when the bytes where a
 * request starts (ubuf, len) are a request line. Nothing else a client sends
 * starts with one: a TLS record's first byte is 0x14 to 0x18; an HTTP/2
 * frame's is the top byte of its length ("GET" as a length is 4.7 MB, and the
 * line would have to run on through its type, flags and stream id); a client's
 * WebSocket frames are masked, so their second byte is 0x80 or more. A send or
 * a read can still start inside a frame, where plaintext HTTP/1.1 carried in
 * HTTP/2 frames (an h2c tunnel) matches: the decision waits for the reply's
 * status line (confirm_reply).
 */
/*
 * The request-line check, with the bytes read and the line end passed through
 * the map value: the verifier does not track values in map memory. Each exit
 * from the scan teaches it something different (where the line ends, that n is
 * past it), so without this the rest of the check is verified once per byte
 * the scan can stop at: over 70% of the send and receive programs' limit of 1M
 * instructions. Every read in the check is masked, so any value is safe. Not
 * global functions, which verify once each: 6.6 and 6.12 rejected the
 * programs that called them.
 */
static __always_inline bool request_line_in(struct line *l, __u32 n)
{
	l->n = n;
	l->end = http1_line_end(l->b, n);
	return http1_line_ok(l->b, *(volatile __u32 *)&l->n, *(volatile __u32 *)&l->end);
}

static __always_inline void redecide(struct skst *st, __u32 slot, void *ubuf, __u64 len)
{
	struct line *l = bpf_map_lookup_elem(&lines, &slot);
	if (!l)
		return;
	__u32 n = len < HTTP1_LINE ? (__u32)len : HTTP1_LINE;
	if (n < 1 || n > HTTP1_LINE)
		return;
	if (bpf_probe_read_user(l->b, n, ubuf) < 0) {
		cov_inc(st->cg, C_PEEK_FAIL);
		st->line_misses++;
		return;
	}
	if (request_line_in(l, n)) {
		/* not set_proto: proto_unknown already counts the socket */
		st->proto = P_PLAIN;
		st->reply_wait = 1;
	} else {
		st->line_misses++;
	}
}

static __always_inline bool redecidable(struct skst *st)
{
	return (st->flags & SF_ADOPTED) && !(st->flags & SF_IGNORED) && st->proto == P_UNKNOWN &&
	       st->line_misses < LINE_MISSES_MAX;
}

/*
 * Confirms a connection redecide() decided when its reply (ubuf, len: the
 * server's first send of it, or the client's first read) starts with a status
 * line. Any other reply makes it unknown for good; one too short to tell
 * leaves it waiting for the next reply.
 */
static __always_inline void confirm_reply(struct skst *st, __u32 slot, void *ubuf, __u64 len)
{
	struct line *l = bpf_map_lookup_elem(&lines, &slot);
	if (!l)
		return;
	__u32 n = len < HTTP1_STATUS ? (__u32)len : HTTP1_STATUS;
	if (n < 1 || n > HTTP1_STATUS) /* bounds n for the verifier */
		return;
	if (bpf_probe_read_user(l->b, n, ubuf) < 0) {
		cov_inc(st->cg, C_PEEK_FAIL);
		return;
	}
	int status = http1_status(l->b, n);
	if (status < 0)
		return;
	st->reply_wait = 0;
	if (status) {
		cov_inc(st->cg, C_ADOPTED_HTTP1);
	} else {
		st->proto = P_UNKNOWN;
		st->line_misses = LINE_MISSES_MAX; /* not redecidable again */
	}
}

/*
 * Whether ITER_IOVEC iterators are peeked, set by the loader. On some kernels
 * (6.6 and 6.12 among them) the verifier types msg_iter's iovec pointer as the
 * user pointer that shares its union and will not follow it; the loader then
 * loads the probe again with this false, and those sockets stay "unknown".
 */
const volatile bool peek_iovec = true;

/* First user buffer of an iterator, for ITER_UBUF and ITER_IOVEC only. */
static __always_inline void *iter_buf(struct msghdr *msg, __u64 *len)
{
	__u8 t = msg->msg_iter.iter_type;
	void *base = NULL;
	*len = 0;
	if (bpf_core_enum_value_exists(enum iter_type, ITER_UBUF) &&
	    t == bpf_core_enum_value(enum iter_type, ITER_UBUF)) {
		if (bpf_core_field_exists(msg->msg_iter.ubuf)) {
			base = msg->msg_iter.ubuf;
			*len = msg->msg_iter.count;
		}
		return base;
	}
	if (!peek_iovec || t != bpf_core_enum_value(enum iter_type, ITER_IOVEC))
		return NULL;
	const struct iovec *iov;
	if (bpf_core_field_exists(msg->msg_iter.__iov)) {
		iov = msg->msg_iter.__iov;
	} else {
		struct msghdr___old *old = (void *)msg;
		iov = old->msg_iter.iov;
	}
	if (!iov)
		return NULL;
	base = iov->iov_base;
	*len = iov->iov_len;
	return base;
}

/* ---------------------------------------------------------------- */
/* Request state machine. */

static __always_inline void add_req_bytes(struct skst *st, __u64 n)
{
	__u64 t = (__u64)st->req_bytes + n;
	st->req_bytes = t > 0xffff ? 0xffff : t;
}

/* A close of the current request that is a goodbye, not an abandonment. */
static __always_inline bool goodbye(struct run_cfg *c, struct skst *st, __u64 now)
{
	__u64 floor = c->goodbye_floor_ns ? c->goodbye_floor_ns : 1000000;
	__u64 d = now - st->req_start;
	return d < floor || (st->req_bytes <= GOODBYE_BYTES && d < GOODBYE_SMALL_NS);
}

static __always_inline void request_start(struct run_cfg *c, struct skst *st, __u64 now)
{
	st->state = ST_REQ;
	st->req_start = now;
	st->req_bytes = 0;
	st->nreq++;
	st->flags &= ~SF_SKIP_REQ;
	st->req_read = 0;
	st->reply_peeked = 0;
	/*
	 * An undecided protocol does not skip the request: it is held, and
	 * judged when its outcome is known (the server decides when the
	 * application reads the request, after it has started).
	 */
	if (st->tls_skip > 0 || (st->flags & SF_ADOPT_WAIT) || !counting(c, now))
		st->flags |= SF_SKIP_REQ;
}

static __always_inline void response_start(struct skst *st, __u64 now, bool server)
{
	if (st->state != ST_REQ)
		return;
	/*
	 * After the session end the request stays in REQ for the end walk to
	 * censor: a completion counted now would be in the final totals but in
	 * no delta, and read as a lost line.
	 */
	struct run_cfg *c = get_cfg();
	if (c && c->ended)
		return;
	st->state = ST_RESP;
	if (st->tls_skip > 0) {
		st->tls_skip--;
		cov_inc(st->cg, C_TLS_SKIPPED);
		return;
	}
	if (st->flags & SF_ADOPT_WAIT) {
		st->flags &= ~SF_ADOPT_WAIT;
		return;
	}
	if (st->flags & SF_SKIP_REQ)
		return;
	if (st->proto == P_UNDECIDED || st->proto == P_TLS_WAIT_SH) {
		cov_inc(st->cg, C_UNDECIDED); /* held back: never decided */
		return;
	}
	if (!proto_measured(st))
		return;
	if (server && (st->flags & SF_HOP))
		return; /* the hop is used for caller-left settlement only */
	/*
	 * An in-flight request is claimed either here or by the end walk.
	 * state is already ST_RESP, so a walk that claims after this releases
	 * sees it and reports nothing.
	 */
	if (__sync_val_compare_and_swap(&st->claim, CLAIM_FREE, CLAIM_RESPONSE) != CLAIM_FREE)
		return;
	hist_add(st, server ? H_SERVER_DONE : H_CLIENT_DONE, now - st->req_start);
	cov_inc(st->cg, C_REQUESTS);
	__sync_val_compare_and_swap(&st->claim, CLAIM_RESPONSE, CLAIM_FREE);
}

/* Settles a pending caller-left request (server side). */
static __always_inline void settle_left(struct skst *st, __u8 reaction, __u64 now)
{
	struct run_cfg *c = get_cfg();
	if (!c || c->ended)
		return; /* the end walk reports it */
	if (__sync_val_compare_and_swap(&st->claim, CLAIM_FREE, CLAIM_SETTLING) != CLAIM_FREE)
		return;
	if (st->proto == P_UNDECIDED || st->proto == P_TLS_WAIT_SH)
		set_proto(st, P_UNKNOWN); /* the application never read the request */
	if (!proto_measured(st) || st->tls_skip > 0) {
		/*
		 * Decided after the caller left: as not covered (HTTP/2), or as TLS,
		 * in which case the held exchange was the handshake, which neither
		 * side counts.
		 */
		if (st->tls_skip > 0) {
			st->tls_skip--;
			cov_inc(st->cg, C_TLS_SKIPPED);
		}
		st->pending = PEND_NONE;
		st->state = ST_IDLE;
		__sync_val_compare_and_swap(&st->claim, CLAIM_SETTLING, CLAIM_FREE);
		return;
	}
	__u64 age = st->t_left - st->req_start;
	__u64 r = now > st->t_left ? now - st->t_left : 0;
	if (!(st->flags & SF_HOP))
		hist_add(st, H_SERVER_CENSORED, age);
	hist_add(st, reaction == RX_RESPOND ? H_TIME_TO_RESPOND : H_TIME_TO_STOP, r);
	emit(st, EV_CALLER_LEFT, reaction, st->t_left, age, r);
	cov_inc(st->cg, C_CALLER_LEFT);
	st->pending = PEND_NONE;
	st->reaction = reaction;
	st->state = ST_IDLE;
	__sync_val_compare_and_swap(&st->claim, CLAIM_SETTLING, CLAIM_FREE);
}

static __always_inline bool req_measured(struct run_cfg *c, struct skst *st)
{
	return st->state == ST_REQ && !(st->flags & SF_SKIP_REQ) && st->tls_skip == 0 && proto_measured(st) &&
	       !(st->flags & SF_IGNORED) && c && !c->ended;
}

/*
 * A server request whose caller can be seen leaving: also while the protocol
 * is undecided, since a callee that has not yet read the request (a full
 * accept queue or worker pool) is the case that matters most. It is decided
 * at settlement.
 */
static __always_inline bool req_candidate(struct run_cfg *c, struct skst *st)
{
	bool undecided = st->proto == P_UNDECIDED || st->proto == P_TLS_WAIT_SH;
	return st->state == ST_REQ && !(st->flags & SF_SKIP_REQ) && st->tls_skip == 0 &&
	       (proto_measured(st) || undecided) && !(st->flags & SF_IGNORED) && c && !c->ended;
}

/* Data arrived (new bytes beyond rcv_nxt). */
static __always_inline void on_data(struct sock *sk, struct skst *st, __u64 now, __u32 n)
{
	struct run_cfg *c = get_cfg();
	if (st->flags & SF_IGNORED)
		return;
	if (st->role == ROLE_SERVER) {
		st->flags |= SF_SAW_CLIENT;
		if (st->pending != PEND_NONE)
			return;
		if (st->state == ST_IDLE || st->state == ST_RESP)
			request_start(c, st, now);
		if (st->state == ST_REQ)
			add_req_bytes(st, n);
	} else if (st->role == ROLE_CLIENT) {
		if (st->state == ST_REQ)
			response_start(st, now, false);
		/* data in IDLE: a server greeting */
	}
}

static __always_inline void on_send(struct skst *st, __u64 now, long ret)
{
	struct run_cfg *c = get_cfg();
	if (st->flags & SF_IGNORED)
		return;
	if (st->role == ROLE_CLIENT) {
		if (ret <= 0)
			return;
		if (st->state == ST_IDLE || st->state == ST_RESP) {
			request_start(c, st, now);
			add_req_bytes(st, ret);
			/*
			 * The first request is timed from the dial only when it was
			 * sent right after it: a connection dialled for a request that
			 * another connection then served waits in the pool.
			 */
			if (st->nreq == 1 && st->est_t && now - st->est_t > POOL_GAP_NS)
				st->connect_start = 0;
		} else if (st->state == ST_REQ) {
			add_req_bytes(st, ret);
		}
		return;
	}
	/* server */
	if (st->pending == PEND_RESET) {
		if (ret == -EPIPE || ret == -ECONNRESET || ret > 0)
			settle_left(st, RX_RESPOND, now);
		return;
	}
	if (ret <= 0)
		return;
	if (st->pending == PEND_FIN) {
		if (st->reaction == RX_NONE) {
			st->reaction = RX_RESPOND;
			st->react_t = now;
		}
		return; /* decided at → CLOSE */
	}
	if (!(st->flags & SF_SAW_CLIENT)) {
		cov_inc(st->cg, C_GREETINGS);
		return;
	}
	if (st->state == ST_REQ)
		response_start(st, now, true);
}

/* A peer FIN (ESTABLISHED → CLOSE_WAIT) or a received reset. */
static __always_inline void on_peer_left(struct skst *st, __u64 now, __u8 how)
{
	struct run_cfg *c = get_cfg();
	if (st->flags & SF_IGNORED)
		return;
	if (st->role == ROLE_CLIENT) {
		if (how == PEND_RESET && (st->flags & SF_CLOSED_BY_US))
			return;
		if (req_measured(c, st)) {
			emit(st, EV_CLIENT_FAILURE, how == PEND_RESET ? F_RESET : F_PEER_FIN, now,
			     now - st->req_start, 0);
			cov_inc(st->cg, C_FAILURES);
		}
		/* The request has ended: the application's later close is no abandonment. */
		if (st->state == ST_REQ)
			st->state = ST_IDLE;
		return;
	}
	if (how == PEND_RESET)
		st->flags |= SF_RESET_SEEN;
	if (st->pending != PEND_NONE)
		return;
	if (!req_candidate(c, st))
		return;
	if (how == PEND_FIN && goodbye(c, st, now)) {
		cov_inc(st->cg, C_GOODBYE);
		return;
	}
	st->pending = how;
	st->t_left = now;
	st->reaction = RX_NONE;
}

/* ---------------------------------------------------------------- */
/* Hooks. */

/* The new bytes of a segment beyond rcv_nxt (0: none). */
static __always_inline __u32 new_data(struct sock *sk, struct sk_buff *skb, bool syn_data)
{
	__u32 seq = 0, end_seq = 0;
	__u8 flags;
	/* TCP_SKB_CB(skb): seq @0, end_seq @4, tcp_flags @12 (direct loads). */
	seq = *(__u32 *)&skb->cb[0];
	end_seq = *(__u32 *)&skb->cb[4];
	flags = *(__u8 *)&skb->cb[12];
	if (syn_data)
		return (__s32)(end_seq - seq - 1) > 0 ? end_seq - seq - 1 : 0;
	__u32 len = end_seq - ((flags & TCPHDR_FIN) ? 1 : 0);
	struct tcp_sock *tp = bpf_skc_to_tcp_sock(sk);
	if (!tp)
		return 0;
	return (__s32)(len - tp->rcv_nxt) > 0 ? len - tp->rcv_nxt : 0;
}

SEC("tp_btf/inet_sock_set_state")
int BPF_PROG(on_set_state, const struct sock *csk, const int oldstate, const int newstate)
{
	struct sock *sk = (struct sock *)csk;
	__u64 now = bpf_ktime_get_ns();
	if (newstate == TCP_LISTEN) {
		__u64 cg = cgroup_of(sk);
		if (cg && bpf_map_lookup_elem(&tracked, &cg)) {
			struct listen_key lk = { .cg = cg, .port = sk->__sk_common.skc_num };
			__u8 one = 1;
			bpf_map_update_elem(&listening, &lk, &one, BPF_ANY);
		}
		return 0;
	}
	if (oldstate == TCP_CLOSE && newstate == TCP_SYN_SENT) {
		struct skst *st = get_st(sk, true, ROLE_CLIENT, false);
		if (st)
			st->connect_start = now;
		return 0;
	}
	if (newstate == TCP_ESTABLISHED && (oldstate == TCP_SYN_RECV || oldstate == TCP_SYN_SENT)) {
		bool server = oldstate == TCP_SYN_RECV;
		struct skst *st = get_st(sk, true, server ? ROLE_SERVER : ROLE_CLIENT, false);
		if (st && !server)
			st->est_t = now;
		if (st && server) {
			__u64 cg = st->cg;
			struct listen_key lk = { .cg = cg, .port = st->lport };
			__u8 one = 1;
			bpf_map_update_elem(&listening, &lk, &one, BPF_ANY);
		}
		return 0;
	}
	struct skst *st = get_st(sk, false, ROLE_NONE, false);
	if (!st)
		return 0;
	if (newstate == TCP_CLOSE_WAIT) {
		on_peer_left(st, now, PEND_FIN);
		return 0;
	}
	if (newstate == TCP_CLOSE) {
		if (oldstate == TCP_SYN_SENT && st->role == ROLE_CLIENT) {
			struct run_cfg *c = get_cfg();
			if (counting(c, now) && !(st->flags & SF_IGNORED))
				emit(st, EV_CLIENT_FAILURE, F_CONNECT, now, now - st->connect_start, 0);
			return 0;
		}
		if (st->role == ROLE_SERVER && st->pending == PEND_FIN) {
			if (st->reaction == RX_RESPOND) {
				if (st->flags & SF_RESET_SEEN) {
					settle_left(st, RX_RESPOND, st->react_t);
				} else {
					/* half-close: a normal completed request */
					st->pending = PEND_NONE;
					st->state = ST_REQ;
					response_start(st, st->react_t, true);
					cov_inc(st->cg, C_HALFCLOSE);
				}
			}
		}
		/* TLS connections that closed within their skipped handshake exchanges. */
		if (st->proto == P_TLS && st->nreq <= 2 && !(st->flags & SF_ADOPTED))
			cov_inc(st->cg, C_TLS_SINGLE);
	}
	return 0;
}

SEC("fentry/tcp_rcv_established")
int BPF_PROG(on_rcv_established, struct sock *sk, struct sk_buff *skb)
{
	struct skst *st = get_st(sk, true, ROLE_NONE, true);
	if (!st)
		return 0;
	__u32 n = new_data(sk, skb, false);
	if (!n)
		return 0;
	on_data(sk, st, bpf_ktime_get_ns(), n);
	return 0;
}

SEC("fentry/tcp_rcv_state_process")
int BPF_PROG(on_rcv_state_process, struct sock *sk, struct sk_buff *skb)
{
	__u8 s = sk->__sk_common.skc_state;
	if (s != TCP_SYN_RECV && s != TCP_FIN_WAIT1 && s != TCP_FIN_WAIT2)
		return 0;
	struct skst *st = get_st(sk, s == TCP_SYN_RECV, ROLE_SERVER, false);
	if (!st)
		return 0;
	__u32 n = new_data(sk, skb, false);
	if (!n)
		return 0;
	on_data(sk, st, bpf_ktime_get_ns(), n);
	return 0;
}

SEC("fentry/tcp_fastopen_add_skb")
int BPF_PROG(on_fastopen_add_skb, struct sock *sk, struct sk_buff *skb)
{
	struct skst *st = get_st(sk, true, ROLE_SERVER, false);
	if (!st)
		return 0;
	__u32 n = new_data(sk, skb, true);
	if (!n)
		return 0;
	on_data(sk, st, bpf_ktime_get_ns(), n);
	return 0;
}

SEC("fentry/tcp_sendmsg_locked")
int BPF_PROG(on_sendmsg_entry, struct sock *sk, struct msghdr *msg, __u64 size)
{
	struct skst *st = get_st(sk, false, ROLE_NONE, false);
	if (!st)
		return 0;
	/* a client send outside a request starts one (on_send) */
	bool peek_line = redecidable(st) && st->role == ROLE_CLIENT && st->state != ST_REQ;
	/* a server's first send in a request starts its reply */
	bool peek_reply = st->reply_wait && st->role == ROLE_SERVER && st->state == ST_REQ && !st->reply_peeked;
	if (!peek_line && !peek_reply && st->proto != P_UNDECIDED && st->proto != P_TLS_WAIT_SH)
		return 0;
	/* A later send is inside the reply, whatever this one is; the state
	 * stays ST_REQ across sends while the caller has left (pending). */
	if (peek_reply)
		st->reply_peeked = 1;
	__u64 len = 0;
	void *buf = iter_buf(msg, &len);
	if (!buf || !len)
		return 0;
	if (peek_line)
		redecide(st, LINE_SEND, buf, len);
	else if (peek_reply)
		confirm_reply(st, LINE_SEND, buf, len);
	else
		gather_and_decide(sk, st, buf, len, st->role == ROLE_CLIENT);
	return 0;
}

SEC("fexit/tcp_sendmsg_locked")
int BPF_PROG(on_sendmsg_exit, struct sock *sk, struct msghdr *msg, __u64 size, int ret)
{
	struct skst *st = get_st(sk, false, ROLE_NONE, false);
	if (!st)
		return 0;
	on_send(st, bpf_ktime_get_ns(), ret);
	return 0;
}

/* tcp_recvmsg: three prototypes; the loader keeps the matching pair. */
static __always_inline int recv_entry(struct sock *sk, struct msghdr *msg, int flags)
{
	if (flags & (MSG_PEEK | MSG_TRUNC | MSG_ERRQUEUE))
		return 0;
	struct skst *st = get_st(sk, false, ROLE_NONE, false);
	if (!st)
		return 0;
	/*
	 * The application's first read of a request reads from its start. A
	 * read can be entered before the request arrives (a server blocked in
	 * read on an idle connection): saved outside REQ too, and judged at the
	 * exit, after request_start has cleared req_read.
	 */
	bool peek_line = redecidable(st) && st->role == ROLE_SERVER && st->pending == PEND_NONE &&
			 (st->state != ST_REQ || !st->req_read);
	/*
	 * A client's first read of a reply, judged at the exit like the above.
	 * It can be entered before the request is sent (a reader thread blocked
	 * in read), so reads are saved while the connection is still decidable.
	 */
	bool peek_reply = st->role == ROLE_CLIENT && (st->reply_wait || redecidable(st));
	if (!peek_line && !peek_reply && st->proto != P_UNDECIDED && st->proto != P_TLS_WAIT_SH)
		return 0;
	__u64 len = 0;
	void *buf = iter_buf(msg, &len);
	if (!buf)
		return 0;
	__u64 id = bpf_get_current_pid_tgid();
	struct recv_ctx rc = { .buf = (__u64)buf, .len = len, .sk = (__u64)sk };
	if (bpf_map_update_elem(&recvs, &id, &rc, BPF_ANY) < 0) {
		cov_inc(st->cg, C_PEEK_FAIL);
		if (!peek_line && !peek_reply)
			set_proto(st, P_UNKNOWN);
	}
	return 0;
}

static __always_inline int recv_exit(struct sock *sk, int ret)
{
	__u64 id = bpf_get_current_pid_tgid();
	struct recv_ctx *rc = bpf_map_lookup_elem(&recvs, &id);
	if (!rc)
		return 0;
	__u64 buf = rc->buf;
	__u64 blen = rc->len;
	__u64 rsk = rc->sk;
	bpf_map_delete_elem(&recvs, &id);
	if (ret <= 0 || rsk != (__u64)sk)
		return 0;
	struct skst *st = get_st(sk, false, ROLE_NONE, false);
	if (!st)
		return 0;
	/* Only the first segment's bytes are known to be in its buffer. */
	__u64 n = (__u64)ret < blen ? (__u64)ret : blen;
	if (redecidable(st) && st->role == ROLE_SERVER) {
		if (st->state == ST_REQ && !st->req_read) {
			st->req_read = 1;
			redecide(st, LINE_RECV, (void *)buf, n);
		}
		return 0;
	}
	if (st->reply_wait && st->role == ROLE_CLIENT) {
		/* ST_RESP: the reply's first segment has arrived (on_data) */
		if (st->state == ST_RESP && !st->reply_peeked) {
			st->reply_peeked = 1;
			confirm_reply(st, LINE_RECV, (void *)buf, n);
		}
		return 0;
	}
	gather_and_decide(sk, st, (void *)buf, n, st->role == ROLE_SERVER);
	return 0;
}

SEC("fentry/tcp_recvmsg")
int BPF_PROG(on_recvmsg4_entry, struct sock *sk, struct msghdr *msg, __u64 len, int flags)
{
	return recv_entry(sk, msg, flags);
}

SEC("fexit/tcp_recvmsg")
int BPF_PROG(on_recvmsg4_exit, struct sock *sk, struct msghdr *msg, __u64 len, int flags, int ret)
{
	return recv_exit(sk, ret);
}

SEC("fentry/tcp_recvmsg")
int BPF_PROG(on_recvmsg5_entry, struct sock *sk, struct msghdr *msg, __u64 len, int flags, int *addr_len)
{
	return recv_entry(sk, msg, flags);
}

SEC("fexit/tcp_recvmsg")
int BPF_PROG(on_recvmsg5_exit, struct sock *sk, struct msghdr *msg, __u64 len, int flags, int *addr_len,
	     int ret)
{
	return recv_exit(sk, ret);
}

SEC("fentry/tcp_recvmsg")
int BPF_PROG(on_recvmsg6_entry, struct sock *sk, struct msghdr *msg, __u64 len, int nonblock, int flags,
	     int *addr_len)
{
	return recv_entry(sk, msg, flags);
}

SEC("fexit/tcp_recvmsg")
int BPF_PROG(on_recvmsg6_exit, struct sock *sk, struct msghdr *msg, __u64 len, int nonblock, int flags,
	     int *addr_len, int ret)
{
	return recv_exit(sk, ret);
}

SEC("fentry/tcp_close")
int BPF_PROG(on_close, struct sock *sk, long timeout)
{
	struct skst *st = get_st(sk, false, ROLE_NONE, false);
	if (!st)
		return 0;
	__u64 now = bpf_ktime_get_ns();
	struct run_cfg *c = get_cfg();
	if (st->role == ROLE_CLIENT) {
		if (req_measured(c, st)) {
			__u64 from = st->nreq == 1 && st->connect_start ? st->connect_start : st->req_start;
			__u64 d = now - from;
			if (goodbye(c, st, now)) {
				cov_inc(st->cg, C_GOODBYE);
			} else {
				hist_add(st, H_CLIENT_ABANDON, d);
				emit(st, EV_CLIENT_ABANDON, 0, now, d, 0);
				cov_inc(st->cg, C_ABANDONS);
			}
		}
		/* A response arriving in FIN_WAIT1 is no completion. */
		if (st->state == ST_REQ)
			st->state = ST_IDLE;
		st->flags |= SF_CLOSED_BY_US;
		return 0;
	}
	if (st->role == ROLE_SERVER && st->pending != PEND_NONE && st->reaction == RX_NONE)
		settle_left(st, RX_STOP, now);
	return 0;
}

SEC("tp_btf/tcp_receive_reset")
int BPF_PROG(on_receive_reset, struct sock *sk)
{
	struct skst *st = get_st(sk, false, ROLE_NONE, false);
	if (!st)
		return 0;
	on_peer_left(st, bpf_ktime_get_ns(), PEND_RESET);
	return 0;
}

SEC("fentry/tcp_v4_destroy_sock")
int BPF_PROG(on_destroy, struct sock *sk)
{
	struct skst *st = get_st(sk, false, ROLE_NONE, false);
	if (!st)
		return 0;
	if (st->flags & SF_COUNTED) {
		__u32 z = 0;
		__u64 *live = bpf_map_lookup_elem(&live_storages, &z);
		if (live)
			__sync_fetch_and_add(live, -1);
		st->flags &= ~SF_COUNTED;
	}
	if (st->flags & SF_GATHER) {
		__u64 key = (__u64)sk;
		bpf_map_delete_elem(&gathers, &key);
	}
	return 0;
}

SEC("tp_btf/cgroup_mkdir")
int BPF_PROG(on_cgroup_mkdir, struct cgroup *cgrp, const char *path)
{
	struct cgroup_subsys_state *ps = cgrp->self.parent;
	if (!ps)
		return 0;
	struct cgroup *parent = ps->cgroup;
	if (!parent || !parent->kn)
		return 0;
	__u64 pid = parent->kn->id;
	if (!bpf_map_lookup_elem(&tracked, &pid))
		return 0;
	__u64 id = cgrp->kn->id;
	__u8 one = 1;
	bpf_map_update_elem(&tracked, &id, &one, BPF_ANY);
	return 0;
}

/* The end walk: claims and reports requests still open. */
SEC("iter/bpf_sk_storage_map")
int end_walk(struct bpf_iter__bpf_sk_storage_map *ctx)
{
	struct sock *sk = ctx->sk;
	struct skst *st = ctx->value;
	if (!sk || !st)
		return 0;
	/*
	 * Open requests are censored at the end time, not the walk's: one that
	 * would have finished between the two is still open at the end.
	 */
	struct run_cfg *c = get_cfg();
	__u64 now = c && c->ended_ns ? c->ended_ns : bpf_ktime_get_ns();
	if (st->role != ROLE_SERVER)
		return 0;
	if (st->pending != PEND_NONE) {
		if (__sync_val_compare_and_swap(&st->claim, CLAIM_FREE, CLAIM_WALK) != CLAIM_FREE)
			return 0;
		if (st->pending == PEND_NONE)
			return 0; /* settled between the read and the claim */
		emit(st, EV_OPEN_LEFT, st->pending, st->t_left, st->t_left - st->req_start,
		     now > st->t_left ? now - st->t_left : 0);
		return 0;
	}
	if (st->state == ST_REQ && !(st->flags & (SF_SKIP_REQ | SF_IGNORED | SF_HOP)) && proto_measured(st) &&
	    st->req_start <= now /* not one that began after the end */) {
		if (__sync_val_compare_and_swap(&st->claim, CLAIM_FREE, CLAIM_WALK) != CLAIM_FREE)
			return 0;
		if (st->state != ST_REQ)
			return 0; /* its response started between the read and the claim */
		emit(st, EV_OPEN_INFLIGHT, 0, now, now - st->req_start, 0);
	}
	return 0;
}
