# kubectl-deadlines: architecture design (v31)

## Context
A common way a slowdown becomes an outage: a service slows down; its callers time out and retry; the slow service now
gets several times its normal load, and keeps working on requests whose callers have already given up (Google SRE
book, "Addressing Cascading Failures"; Brooker, "Timeouts, retries and backoff with jitter"). Three settings decide
whether that happens: each caller's **timeout**, its **retry policy**, and whether a callee stops working when its
caller leaves. Teams set them by guesswork, and checking them needs distributed tracing in every service.

kubectl-deadlines measures how the timeout and stop-on-disconnect settings behave in production, from live TCP traffic, with no code changes, no
tracing and no service mesh, using eBPF on the nodes. For every caller → callee edge it can interpret, it reports:
1. **Callers that leave early, and callees that keep working**: how long a callee goes on after its caller hung up.
2. **The caller's real timeout**, inferred from when callers abandon requests, and **timeout inversions**: a timeout
   shorter than the callee's normal tail latency.
3. **Budget violations**: a call whose own timeout outlasts its caller's timeout, so even a single attempt can still
   be running after the caller has given up.
Retry estimation is not in v1: TCP timing alone cannot yet tell a retry from new work reliably (see Future work).

The name: a deadline is the point in time by which a whole call chain must answer; the tool measures how each hop's
timeout spends that budget.

Related work, as found when this design was written (December 2026): trace analysers such as retrystack find retry
amplification and timeout inversions where every service is traced; Grafana Beyla / OpenTelemetry eBPF
Instrumentation, Pixie and Coroot measure per-request latency and errors with eBPF but do not infer caller timeouts,
estimate retries, or measure work done after a disconnect; meshes expose their configured timeouts, not what
applications do. Searches of GitHub and the web turned up no tool that measures work after a disconnect.

Who runs it: SRE and platform engineers, on demand, during load tests, game days, or while an incident is building.

## Scope: what TCP-level observation can see
For protocols that carry one request at a time per connection, a **request** runs from the first new bytes one way
to the first bytes back, and an **abandonment** is the caller fully closing the connection while its request is
outstanding. Whether a caller's timeout shows up as an abandonment depends on the client library:

| Client behaviour on timeout | Examples | Covered |
|---|---|---|
| closes the connection | Go `net/http` (HTTP/1.1), OkHttp, Java HttpClient (HTTP/1.1), urllib3/requests, go-redis, Jedis, go-sql-driver/mysql read timeouts, nginx/Envoy upstream timeouts on HTTP/1.1 | yes |
| cancels on another connection, keeps this one | libpq/psycopg and pgjdbc (PostgreSQL CancelRequest), MySQL Connector/J (`KILL QUERY`) | no: timeouts give no abandonment |
| multiplexes on one connection | HTTP/2, gRPC, Linkerd proxy-to-proxy, ztunnel-to-ztunnel (HBONE) | no: detected and reported as not covered |
| pipelines on one connection | Lettuce (the Spring Data Redis default), HTTP/1.1 pipelining | no: **not detected**; requests are mis-measured, which the docs state |

The report opens with **coverage**: the share of observed connections and requests the tool could interpret, per
edge and in total, with the reason for the rest. A **connection** is not covered when its first client bytes are the
HTTP/2 preface, or when TLS negotiates (or, where the choice is encrypted, may negotiate) HTTP/2 or a mesh-tunnel protocol (see
Protocol checks), or when it is a TLS connection that closes after its handshake exchanges (see Protocol
checks). A **port** is not covered when it is declared HTTP/2 or gRPC (port name `grpc*`, `grpc-web*`, `h2c*`,
`http2*`; `appProtocol` `grpc`, `kubernetes.io/h2c`), or is a mesh tunnel port (Linkerd inbound 4143, Istio ambient
HBONE 15008). Known mis-splits, listed in the docs and not detected: pipelining (two requests count as one),
`Expect: 100-continue` (one request counts as two), TLS started inside a protocol (MySQL or PostgreSQL SSLRequest,
STARTTLS: the handshake counts as requests), a TLS close_notify answered by the peer's close_notify (counts as a short
completed exchange), Redis pub/sub pushes (mis-time the next request).

## Non-goals (v1)
Exporting payloads, status codes, headers or request IDs; per-stream analysis of multiplexed protocols; UDP;
dashboards or exporters; a long-running agent; changing settings; nodes that forbid privileged probe pods (GKE
Autopilot, EKS Fargate); Windows; cgroup v1; kernels below the support floor.

## Commands
| Command | Writes to the cluster |
|---|---|
| `observe [--namespace ns]... [--all-namespaces] [--selector l=v] [--for 10m] [--port p] [--min-abandons 20] [--inversion-share 1%] [--max-total-rate 64Mi/min] [--session-file f] [--yes]` | probe Jobs only; prints the report and writes a local session file |
| `observe --from <session file>` | nothing: rebuilds the report from a session file |
| `cleanup [--session <id>] [--all] [--dry-run]` | deletes this tool's probe Jobs: by default only finished Jobs of sessions started from this machine; `--all` every finished Job |

`--port` limits observation to one container port (repeatable). `--namespace` is the tool's own repeatable flag (cli-runtime's single-valued namespace flag is disabled by leaving
`ConfigFlags.Namespace` nil); `--all-namespaces` excludes
`kube-system` and the tool namespace. Before creating any Job, `observe` prints its plan (nodes, Jobs, that traffic
metadata of every pod on those nodes leaves the nodes, and whether raw external addresses do) and asks; `--yes` skips
the question. Global: `--output table|json|dot`, `--tool-namespace` (default `kubectl-deadlines`),
`--image <ref@sha256:…>`, and the kubeconfig flags from `k8s.io/cli-runtime`. Ctrl-C ends the session early: the CLI
deletes its Jobs (`propagationPolicy: Background`), keeps following each probe's log until its final line or the
grace period, and reports what it has; a node whose final summary never arrived is reported with "open requests
unknown".

## Architecture
```
 laptop                                              cluster
 kubectl-deadlines ── create Job (nodeName) ───────▶ probe Job per node that runs an observed pod
   preflight, resolve ◀── pods/log NDJSON deltas ──── (eBPF socket hooks, aggregates in kernel maps)
   identity timeline  ◀── watches: Pods, EndpointSlices, Services, Nodes (cluster-wide), Leases (kube-node-lease)
   session file, report
```
1. **Resolve** the observed pods and their nodes. During the window the CLI starts a probe Job on any node where an
   observed pod appears and has none; that node's coverage is reported as starting late.
2. **Preflight**: SelfSubjectAccessReview for every verb; the tool namespace exists and holds only this tool's pods;
   a server-side dry-run create of the probe Pod (Pod Security, the tool's admission policy and other webhooks); the
   probe image digest is in the admission policy's allowed list.
3. **Probe Jobs**: `nodeName` set (the kubelet admits directly; a rejected pod, e.g. OutOfcpu, is reported as an
   uncovered node); every taint tolerated; requests 100m CPU and 768Mi memory, no CPU limit, a 768Mi memory
   limit (sized from the worst-case kernel memory below); the end time is passed as an absolute time already corrected by
   that node's estimated skew; the probe exits by itself then, after its final line; `activeDeadlineSeconds` =
   (end − creation) + 60 s as a backstop; `ttlSecondsAfterFinished: 3600`; `backoffLimit: 0`; names and labels carry
   the session id.
4. **Identity timeline**: full-object watches of Pods, EndpointSlices, Services and Nodes cluster-wide (Pods are
   needed for callers that sit behind no Service; on large clusters this is the CLI's main memory and API cost, which
   the README states), and of Leases in `kube-node-lease`. They record which address belonged to which pod (with its
   owner workload), Service ClusterIP, node, or nothing, with time ranges. Each node's clock skew is estimated to about
   ±1 s from its kubelet Lease `renewTime` against API-server time and applied to that node's timestamps; ±1 s is
   enough to attribute 10 s deltas.
5. **Data channel**: NDJSON on the probe's stdout through `pods/log`: a header; every delta period (10 s) one sparse
   **delta** line per key (only keys and buckets that changed in that period) with the node's wall-clock time, the
   events read since the last line; a
   final summary of totals. The CLI checks the final totals against the deltas it received: what the totals hold beyond
   them was in lost lines, and counts toward timeout inference and caller-left but in no period, so never in a calm one. Client abandonment events are a capped sample once the budget is reached; the
   abandonment histograms keep the full counts.
   Lines are at most 8191 bytes including the newline (CRI-O splits at 8 KiB, containerd at 16 KiB), split by bucket range with part
   numbers. The CLI follows the log, dedups by (key, sequence, part), reconnects with `sinceTime` from the stream's
   own timestamps, and marks sequence gaps (a dropped stream, a log rotation) as partial for that node and period.
   The CLI passes the UIDs of the pods on the node that are out of scope at Job creation, so under the budget those
   pods' lines are dropped first. Pods that start after the Job are unknown to the probe (it sees only their UID) and
   rank with the in-scope pods; the CLI removes those that turn out to be out of scope. The plan prints the worst-case total
   (nodes × budget) and asks; `--max-total-rate` (default 64Mi per minute) lowers the per-node budget to fit. A
   per-node byte budget (2 MiB per minute, or less under the total cap) is enforced in steps, each counted and reported per node:
   histogram lines move to a 30 s delta period (a 30 s line is judged against three periods' share, also the line that
   escalates, so the budget reaches the merge step only when 30 s lines do not fit; a budget minute is six ticks); then the per-peer server histograms of each container are merged into
   one per (container, port); then lines are dropped (their caller-left records go to the merged estimate on a merged port, else count in no
   period). Calm periods follow the delta period. Each probe ticks on
   wall-clock multiples of the period (to within that node's clock skew). No payload leaves the node. Peer addresses (except loopback and Istio's `::6`, the same-pod hop) outside the pod CIDRs,
   Service CIDRs and node addresses the CLI passes in are folded to one "external" peer inside the probe; when the CLI
   cannot learn the CIDRs (no ServiceCIDR API before 1.33, empty `Node.spec.podCIDRs` with some CNIs) it says so in
   the plan and folds in the CLI, so raw external addresses leave the node. Nodes added during the window are folded
   as "external" by probes started before them; the report notes it.
6. **Session file and report**: the CLI writes every header, line and identity record to a local session file (the
   only input `--from` needs), attributes each period's deltas to the address owners at that time, builds the edge
   graph, applies the rules, and prints table, JSON or Graphviz `dot`.

## Measurement (in the kernel)

### Hooks
| Hook | Purpose |
|---|---|
| `tp_btf/inet_sock_set_state` | opens: passive (`SYN_RECV → ESTABLISHED`), active (`SYN_SENT → ESTABLISHED`, connect start at `CLOSE → SYN_SENT`); listening ports (`→ LISTEN`); failed connects (`SYN_SENT → CLOSE`); **peer FIN** (`ESTABLISHED → CLOSE_WAIT`, or `SYN_RECV → CLOSE_WAIT` after TFO); half-close decision at `→ CLOSE` |
| `fentry/tcp_rcv_established`; `fentry/tcp_rcv_state_process` in `SYN_RECV`, `FIN_WAIT1` and `FIN_WAIT2`; `fentry/tcp_fastopen_add_skb` | arrival of segments with new data: `end_seq − fin` beyond `rcv_nxt` (the kernel's own test; a bare FIN carries no data); in `tcp_fastopen_add_skb` the SYN's data length is `end_seq − seq − 1` |
| `fentry/tcp_sendmsg_locked` | on a connection's first sends (client and server), a peek at the bytes from the intact message iterator (`ITER_UBUF`/`ITER_IOVEC` user memory only) with `bpf_probe_read_user`: HTTP/2 preface, TLS ClientHello and ServerHello; on an adopted client connection still unknown, a peek at each send that starts a request, for an HTTP/1.x request line; on an adopted server connection decided from one, at the first send of each reply until a status line confirms it |
| `fentry`/`fexit` `tcp_recvmsg` (until the protocol is decided; on an adopted server connection still unknown, at the first read of each request; on an adopted client connection decided from a request line, at the first read of each reply until a status line confirms it) | the receive-side peek: the entry saves the user buffer pointer keyed by task (`pid_tgid`), since the call can sleep and resume on another CPU; the exit reads what was copied (reads with `MSG_PEEK` in their flags are skipped: the real read returns the same bytes again; so are
  `MSG_ERRQUEUE` reads, which can return the socket's own sent bytes, and `MSG_TRUNC` reads, which copy nothing; a full
  pointer map skips the peek and the socket counts as "unknown"; every entry has its matching exit, which deletes it); so a server socket sees the client's preface or ClientHello and a client socket sees the ServerHello. `tcp_recvmsg` has three prototypes across the support range (with `nonblock` up to 5.18, `(sk, msg, len, flags, addr_len)`, then `(sk, msg, len, flags)`); the loader reads its argument count from vmlinux BTF and loads the matching program variant |
| `fexit/tcp_sendmsg_locked` (also used by kTLS and zero-copy sends; `sendfile` since 6.5, where `do_tcp_sendpages` was removed; before 6.5 a `sendfile` response is not seen, so its request settles at `tcp_close`) | sends, timed at return: a positive return is a send; `−EPIPE`/`−ECONNRESET` is a failed write after the peer left |
| `fentry/tcp_close` | the application's full close, in process context |
| `fentry/tcp_v4_destroy_sock` | the socket is destroyed (newer kernels use it as `tcpv6_prot.destroy`; older ones reach it through `tcp_v6_destroy_sock`; never-accepted listener children reach it too): the live-storage counter is lowered, the gather buffer freed |
| `tp_btf/tcp_receive_reset` | a reset received |
| `tp_btf/cgroup_mkdir` | a cgroup created under a tracked cgroup is tracked at once (attached before the start-up scan, so nothing falls between them) |

Times are segment-processing and send-call times (a segment that waits in the socket backlog while the application
holds the socket lock is timed when processed). The socket's cgroup comes from `sk->sk_cgrp_data`, never from the
current task, because receive, FIN and reset handling run in softirq. Addresses are stored as 16-byte IPv6 (IPv4 as
v4-mapped).

### Which sockets
Per-socket state lives in a `BPF_MAP_TYPE_SK_STORAGE` map: freed with the socket, never evicted. The probe tracks the
sockets of **every pod on its node**: at start it registers the cgroup IDs of the kubelet's `kubepods` QoS
hierarchies and every pod and container cgroup below them; the `cgroup_mkdir` hook adds new cgroups whose parent is
tracked, so a pod created during the window is tracked from its first socket. User space resolves each cgroup to its
pod UID and container ID from its path; the CLI drops pods outside the observed scope by UID. The probe's log
therefore carries aggregates for all pods on the node, which the plan and the docs state.

Ignored: sockets whose peer is loopback, and sockets whose peer is the same pod's own address (an app talking to its
sidecar; this also drops traffic between two hostNetwork pods on one node, which the docs state), and client sockets
bound to 127.0.0.6 (the Istio proxy's upstream socket to its own application, the other end of the hop below; the CLI
also drops client keys whose peer is the pod's own address). Exception: server
sockets whose peer is 127.0.0.6 (`::6` with IPv6) or the socket's own local address are kept in every pod, flagged "same-pod hop"
(the probe cannot know which pods have sidecars); the CLI uses them only in sidecar pods, as described next. In a pod with a
known sidecar proxy (container `istio-proxy` or `linkerd-proxy`, or a native sidecar running one of those images) the
CLI keeps only the proxy container's sockets, so a call is not counted twice. In Istio's default REDIRECT mode the
proxy's inbound sockets have local port 15006: they are reported as "inbound via sidecar", attributed to a Service
port only when the pod's Services expose a single port, otherwise per pod with the reason (TPROXY mode keeps the
original port). In such pods the application container's server sockets on the proxy → app hop (peer 127.0.0.6 or the pod's own
address) are used **for caller-left settlement only**, per callee port (their peer is always the proxy): the proxy closes or resets its upstream connection when its
downstream caller leaves, so those sockets show whether the application keeps working; edges, rates and latency come
from the proxy's sockets. The proxy's own retries (Istio's default route retries) appear on its client sockets as
ordinary extra requests; they are real load. Linkerd: a linkerd-proxy outbound socket whose peer pod runs a `linkerd-proxy` container is
not covered (proxy-to-proxy traffic is multiplexed). Istio ambient: the application's own sockets carry ordinary
traffic with real peers and are measured; all of the ztunnel pod's sockets (15001, 15006, 15008 and its delivery sockets) are left out.

Role: **server** after a passive open; **client** after an active open; an adopted connection (open before the probe
started) is a server if its local port is a listening port of its container (declared container ports, plus ports
seen going to `LISTEN` or in passive opens), or if its local port is below 32768 and its peer's is not (Linux's
default ephemeral range starts at 32768: an undeclared listener opened before the probe, such as an Istio sidecar's
15006, whose connections are all older than the probe), else a client. Its protocol starts "unknown": it is seen from
the middle of its stream, where an HTTP/2 frame or a TLS record would pass the first-bytes check as plaintext. It is
decided as HTTP/1.x, and measured as plaintext from then on, when the bytes where a request starts are an HTTP/1.x
request line (a method of 3 to 15 capital letters, a space, a target with no control bytes, ` HTTP/1.0` or ` HTTP/1.1`,
CRLF) within the first 512 bytes: at a client send outside a request, or at a server's first read of a request (also a
read entered before the request arrived, as a server blocked in read on an idle connection does). Nothing else a client
sends starts with such a line (TLS records, HTTP/2 frames, masked WebSocket frames; reasons in `redecide`), but a
send or a read can start inside a frame, where an HTTP/2 connection carrying plaintext HTTP/1.1 (an h2c tunnel)
matches. So a request line only decides it; a status line at the start of the reply (`HTTP/1.0` or `HTTP/1.1`, a
space, three digits, checked as far as the bytes go and at least to `HTTP/1.x`) confirms it, and only then do its
completions and events lose the unknown bit. The reply's start is the server's first send of it and the client's
first read that returns it, also a read entered before the request was sent (a client's reader thread). Any other
reply leaves the connection unknown for good: a tunnel would have to start its reply inside a frame at a tunnelled
status line as well. After eight
request starts that are not one (body bytes, PostgreSQL, Redis, TLS, gRPC), the connection stays unknown and is not
peeked again. Each end decides on its own and still skips its first exchange after adoption (`ADOPT_WAIT`): a request
whose first segment arrived before the probe would be timed from a later one. So a pooled HTTP/1.1 connection older than
the probe loses one exchange at the server end and two at the client end. The server confirms before it times the
reply. The client times a reply before it reads it, so the exchange that decides it counts as unknown; when the
decision is made at the first request after adoption, that exchange is the one already skipped, so nothing more is
lost. Methods with a hyphen or longer than 15
letters (some WebDAV ones), HTTP/1.x over TLS, HTTP/2 and other protocols stay unknown on adopted connections; each edge
reports their share.

### Protocol checks
Both ends of a connection read its first bytes, so a probe that sees only one end still decides: the sender peeks at
its own first sends, the receiver at its first reads (hooks above). One 2 KiB buffer per socket, reused for each direction, holds the first bytes (TLS stacks with post-quantum key
shares put ALPN past the first 512 bytes; OpenSSL reads a record's 5-byte header and its body in separate reads).
TLS and the preface alternate directions, so the sent ClientHello is parsed and released before the ServerHello is
read, and the reverse on the server. The buffers live in a separate map of undecided sockets, keyed by the socket and freed as soon as the
protocol is decided or the socket is destroyed; it is capped at 4096 sockets (8 MiB), and a socket that finds it full
is counted with protocol "unknown". Peeks read `ITER_UBUF` (6.0 and later) and `ITER_IOVEC` (field `iov`, later
`__iov`, picked by CO-RE) user memory. On some kernels (6.6 and 6.12 among those tested) the verifier types the
`__iov` pointer as the user pointer that shares its union and will not follow it: the loader then loads the probe
again with `ITER_IOVEC` peeks off (a constant the verifier sees), and sockets sending or reading through an iovec
(`writev`, `sendmsg`/`recvmsg` with an iovec) stay "unknown". The connection's first exchange is held back,
not counted, until the protocol is decided. Kernel-memory iterators (io_uring registered buffers), read faults, and sockets whose reads bypass
`tcp_recvmsg` (sockmap redirection such as Merbridge or Kmesh through `tcp_bpf_recvmsg`, `TCP_ZEROCOPY_RECEIVE`, splice
reads, io_uring zero-copy receive) leave the protocol "unknown". Requests on such sockets are measured one at a time
like plaintext but carry the coverage reason "protocol unknown" and are kept out of the edge's covered share, so an
unknown socket that is really HTTP/2 cannot pass as covered; the report prints their share per edge. Kernel lockdown
in confidentiality mode removes `bpf_probe_read_kernel` (a program that calls it fails to load) but leaves
`bpf_probe_read_user` and direct BTF pointer access untouched; the programs therefore read kernel fields only by
direct BTF access at constant offsets with CO-RE relocations (`__builtin_preserve_access_index`,
`bpf_core_field_exists`, `BPF_CORE_READ_BITFIELD` if a bitfield is ever needed), never through `BPF_CORE_READ`,
which expands to `bpf_probe_read_kernel`; `tcp_sock` fields such as `rcv_nxt` are reached through
`bpf_skc_to_tcp_sock()` (a plain cast reads past `struct sock` and is rejected); iterator arrays are read at constant,
unrolled indexes; and the protocol checks work under lockdown. CI rejects any call to `bpf_probe_read_kernel`,
`bpf_probe_read_kernel_str` or the compat `bpf_probe_read` in the built objects. Integrity lockdown gates only BPF writes to user memory, which
the probe does not do. The checks:
- the 24-byte HTTP/2 preface → connection not covered;
- a TLS handshake record (first byte 0x16): a parse of the ClientHello extensions, bounded to 32 extensions and to
  the bytes read; the offered ALPN list is remembered (seen by the client when it sends, by
  the server when it reads). An offer of `transport.l5d.io/v1` → not covered. If `h2` or `istio-h2` is offered, the
  server's choice decides, from the ServerHello (seen by the server when it sends, by the client when it reads). In TLS ≤ 1.2 the ServerHello carries the selected
  ALPN in the clear: `h2`/`istio-h2` → not covered, otherwise covered. In TLS 1.3 (`supported_versions` = 0x0304) the
  selection travels in the encrypted EncryptedExtensions, so the connection is not covered with the reason "h2
  offered, selection encrypted"; when the ServerHello could not be read the reason is "h2 offered, selection not seen". This is a real
  coverage cost: Go `http.Transport`, OkHttp and Java HttpClient offer `h2,http/1.1` by default, so most of their TLS
  edges to TLS 1.3 servers are not covered, which the README says up front. A ClientHello whose ALPN list was not
  read in full (past the 2 KiB, or after the 32-extension or 8-name bound) is not covered, with the reason "ALPN not
  parsed". When the client decides on a ServerHello that selected http/1.1, its first exchange (the ClientHello) has
  already ended, so one exchange is left to skip. Otherwise TLS: the first **two** exchanges are not counted (the
  handshake; then either the TLS 1.2 key exchange or, in TLS 1.3, the client's Finished with the server's reply, which
  may be only a session ticket), so in TLS 1.3 the first application request on a connection may not be measured and a
  HelloRetryRequest shifts the count by one; TLS connections that close after the skipped exchanges are counted under
  their own coverage reason, and each edge reports the share of its requests that fell in skipped exchanges. Because
  every abandonment closes its connection, the next request on a TLS 1.3 edge often falls in a skipped exchange, so on
  TLS edges the caller-left share is printed as a lower bound.
Bytes are compared and parsed in the kernel and never exported.
**Server greeting**: every server byte before the first client byte (MySQL, SMTP-like protocols, a greeting split
across writes) is greeting and starts no request.

### Request state machine (per socket)
`IDLE → REQ` on request start, `REQ → RESP` on response start, `RESP → REQ` on the next request start.
- **Client abandonment**: `tcp_close` while in `REQ`, with duration d = close − request start (or close − connect
  start for the first request on a connection when it is sent within 1 ms of the connection's establishment, so dial
  time counts as it does for most client timeouts; a later first send means the connection waited in a pool, and the
  request start is used) **and close − request start ≥ 1 ms** (the *goodbye floor*) **and not a small goodbye**: a
  request of at most 32 bytes closed within 50 ms. Shorter closes in `REQ`, and small goodbyes, are "goodbye then
  close" (TLS close_notify, 24 to 31 bytes; PostgreSQL Terminate and MySQL `COM_QUIT`, 5 bytes; Redis `QUIT`, 14
  bytes) and counted apart: a client process that exits after its goodbye can take milliseconds to close (psql on a
  loaded node: 1 to 13 ms, which the 1 ms floor alone read as abandonments and a 3 ms "timeout"). The cost: a request
  of at most 32 bytes (a short memcached or Redis command) abandoned by a timeout under 50 ms counts as a goodbye.
  Every HTTP/1.1 request a client library sends, and every TLS record carrying one, is longer. The probe counts each
  request's bytes (saturating at 65535): sent bytes on the client, new received bytes on the server. After its own close a socket is marked closed-by-us; a later `tcp_receive_reset` on it
  is not classified as a client failure (when an orphaned socket in `FIN_WAIT1` or `FIN_WAIT2` receives late data the kernel may abort it
  through the reset path; other orphan and timewait paths fire nothing; both are harmless here).
- **Client failure**: a reset received in `REQ` on a socket not closed by us; a peer FIN in `REQ`; a failed connect.
  A failure ends the request (`REQ → IDLE`), so the application's following close is no abandonment; likewise an
  abandonment ends it, so a response that arrives in `FIN_WAIT1` is no completion.
- **Server, caller left**: in `REQ` (no response byte sent), a peer FIN (not a goodbye, by the same rule) or a received reset
  marks the request *pending caller-left* at time t_left; nothing is emitted yet. This holds while the protocol is
  still undecided (a callee that has not read the request yet: a full accept queue or worker pool); the protocol is
  decided at settlement, as "unknown" if the application never read it. Settlement:
  - **after a reset** (the socket is already `CLOSE`; its storage lives until the application releases it): the
    application's next failed write (`−EPIPE`/`−ECONNRESET`) → **responded after the caller left** (a failed write is recorded as a response: time to respond = failed write − t_left), or its `tcp_close`
    with no write → **closed without responding**; still pending at the session end → reported as open and censored (see Session end), so a
    callee that works past the session end keeps its slowest requests in the inversion estimate;
  - **after a FIN**, decided at `→ CLOSE`: a reset seen before it → the caller had fully closed: the request left,
    with the reaction from the first send (**responded after the caller left**) or from `tcp_close` with no send
    (**closed without responding**); no reset → **half-close**: the client closed only its write side and read the
    response, so the request is a normal completed request. A callee that closes without responding to a half-closed
    client is also classed "closed without responding" (rare; documented).
  A settled caller-left request is emitted as one event and recorded **censored at its age at t_left**, independent of
  what the callee did next, which is what Kaplan–Meier needs. Some servers write a response even after cancelling the
  work (Go `net/http` flushes the response of a handler that returned on context cancellation), so "responded after
  the caller left" alone does not mean the callee kept working; see Finding 1.
- **Completed request**: on response start, its latency goes into the role's histogram, except for a server request
  already pending caller-left: its completion is deferred and added only if it settles as a half-close, so a dropped
  event can never leave a spurious completion behind.
- Data that arrives in `SYN_RECV`, before the open event, on a socket that never went through `SYN_SENT` belongs to
  a server socket (a listener's child; simultaneous open is the other way into `SYN_RECV`).
- An abortive close by the server after it responded in `CLOSE_WAIT` (`SO_LINGER` 0) reaches `→ CLOSE` without a
  reset: such a request is counted as "undecided" and documented. A FIN-pending request at the session end is
  reported as open, like a reset-pending one.

### Session end
At the end time, or on SIGTERM (the probe's `terminationGracePeriodSeconds` is 30 s, and it treats SIGTERM as the end
time), the probe sets a global "ended" flag, drains the event ring buffer, walks the socket storage map with a
`bpf_sk_storage_map` iterator (since 5.9; the iterator's value is writable and allows compare-and-exchange), waits a
few milliseconds, drains the ring buffer again, and writes its final summary. After the flag no completion is counted,
and the walk censors open requests at the flag's time, so a request finishing between the two is open at the end in
both the deltas and the totals. Pending caller-left requests and
in-flight server requests in `REQ` are each **claimed** with a compare-and-exchange on their state, by the settle or
response-start path or by the walk, whichever comes first, so none is counted twice (a settle path that wins after
the second drain loses its record: at most once). The walk emits each claimed caller-left request's key, t_left and
age at t_left (the CLI adds it as a censoring at that age in t_left's period), and each claimed in-flight request as a
censoring at (end − start) in the period that holds the end time. A FIN-pending request that already responded is
reported open, a window of about one round trip, which is conservative. The final summary is split by the part rule
and counted against the byte budget; beyond a cap, these censorings are sent as a per-key histogram of ages with counts
per period, entered into Kaplan–Meier at the bucket midpoints.

### Kernel maps and memory
- Histograms: log-linear, 16 sub-buckets per power of two of microseconds from 1 µs to 2^27 µs, plus an underflow and
  an overflow bucket (434 counters, u32, atomic adds; the probe computes deltas with modular subtraction), cumulative.
  Every key carries a "protocol unknown" bit; findings use only decided keys, and unknown keys count only toward
  coverage. Six kinds: server completed `(container, local port, peer address)`; client completed and client
  abandonment durations `(container, peer address, peer port)`, so timeout inference keeps its input when events are dropped in a
  storm (16 sub-buckets per power of two are at most 6.25% wide, so a bucket's midpoint is within 3.1%, inside the 5% mode
  band); and per server key
  censored, time-to-stop and time-to-respond. Hash maps without preallocation, capped
  at 8192 keys per kind (one map with a per-kind key count, plus room for the "other peers" keys); overflow goes to
  a per-container "other peers" key and is counted. A key that another CPU created first is found again, not
  counted as overflow. A socket that cannot be tracked (storage cap, failed allocation) is marked in a second,
  one-byte socket-storage map and counted once. Worst case about 8192 × (434 ×
  4 B + element overhead) ≈ 15 MiB per map, ≈ 90 MiB for six.
- Line buffers: two per CPU, 512 bytes each, for the request-line and status-line checks of adopted connections, one
  for the send program and one for the receive program. A program does not run again on a CPU while it is preempted there (the
  trampoline counts a recursion miss), but the other program can, hence two.
- Gather buffers: 4096 × 4 KiB (16 MiB) for undecided sockets (2 KiB of data; the buffer is twice that so the
  verifier can bound a read at a variable offset), plus a hash of saved `tcp_recvmsg` buffer pointers
  keyed by task (65536 entries, about 5 MiB with element overhead when full), deleted at the exit hook;
  `fexit/tcp_recvmsg` is attached before `fentry/tcp_recvmsg` and detached after it, so every saved pointer has its
  exit.
- Event ring buffer (16 MiB): client
  abandonments and failures (with key, d and the abandoned request's start time), settled caller-left records. A failed reserve is counted per container; edges whose events were dropped are marked
  partial.
- Socket storage is created on a socket's first tracked event and charged both to the socket's option memory and to
  the probe's memory cgroup, at about 0.4 KiB per socket. Two contexts can create a socket's storage at once; the one that loses gets NULL and looks the storage up again
  without creating it, and only the context that sets the storage's init flag (compare-and-exchange) raises the live
  counter. Live storages are capped (default 200,000 per node, ≈ 80
  MiB): a global counter is raised on create and lowered when the socket is destroyed (`tcp_v4_destroy_sock`, which also
  covers listener children that were never accepted); above the cap, and when a
  creation fails, the socket is counted as untracked. The cap must be accurate: on kernels where storage created in softirq is an atomic
  allocation (before the `bpf_map_kmalloc_nolock` allocator), its memory-cgroup charge can exceed the limit, so an
  overrun would land on the probe's Go side; newer kernels fail the creation instead.
- Coverage counters per container: sockets by role, adopted, untracked, ignored (loopback, same pod), not covered by
  reason, greetings, goodbye closes, half-closes, map overflows, event ring-buffer drops; adopted connections later
  decided as HTTP/1.x and confirmed by a reply (`adopted_http1`; each is also in `proto_unknown`, which counts every
  adopted connection once).
- Map memory is charged to the probe's memory cgroup. With the Go side's previous snapshot and read buffers the
  worst case is about 90 MiB of histograms, 16 MiB of event ring buffer, 16 MiB of gather buffers, 5 MiB of saved pointers and 80 MiB of
socket storage (≈ 207 MiB), plus the Go side. The probe requests memory equal to its 768Mi limit (so it is not an early eviction
candidate; it is Burstable with no CPU limit, so CFS throttling cannot stall its readers) and sets `GOMEMLIMIT` =
limit − kernel maximum − 100 MiB headroom ≈ 461 MiB; the README publishes the measured per-socket cost and totals.

## Analysis (in the CLI)

### Edges
An edge is (caller workload, callee Service or workload, Service port). Client data names the peer by the address
the socket connected to (a Service VIP with kube-proxy, a backend pod IP with socket-level load balancing); server data
names the caller by pod IP and the port as the container port, which EndpointSlices map back to the Service port
(every mapping seen during the session is kept, so a pod that leaves its Service during the window, in a rollout or a
scale-down, keeps its earlier data on the Service's edge; mappings are matched by the endpoint's pod UID, so a pod IP
reused by another Service's pod maps to that pod's Service) (when
two Service ports map to the same pod port, in one Service or in two, the edge is attributed to the pod, with the
reason).
Peers that are node IPs (SNAT, NodePort, hostNetwork pods) or unknown addresses are shown as such. Each edge merges the
caller's client view and the callee's server view; an edge seen from one side only says so.

### Timeout inference
Per edge with at least `--min-abandons` (default 20) abandonments, from the abandonment-duration histograms: a mode is a band of width max(5% of its median,
5 ms) holding at least 30% of the abandonment durations; up to two non-overlapping modes are reported, each with its
median (an edge whose callers use two timeouts shows both). No mode: "abandons at varied times (no single timeout)";
no abandonments: "no timeout observed", with the longest completed request as a lower bound; nothing measured on an
edge seen only on connections of unknown protocol (most often long-lived TLS, HTTP/2 or non-HTTP connections opened
before the probe started): "not measured: protocol unknown".

**Cancellation propagation.** A caller that closes its call when its own caller leaves (nginx and Envoy by default, a
Go handler that passes the request's context on) abandons at its callers' timeouts, not at a timeout of its own. An
abandonment record is *propagated* when a caller left the same pod (a caller-left record's t_left) at most 10 ms
before it closed (1 ms of clock slack the other way); on a real edge the gap was a median of 0.2 ms, and the calls of
a service with its own timeout matched by coincidence about 5% of the time. An edge whose abandonment records are at
least half propagated reports its modes with that label and its share, gets "inversion not evaluable: abandonments
follow the caller's own callers leaving" (those timeouts are judged on the inbound edges), and is never the outbound
edge of a budget pair (its call ends when the inbound caller leaves, which is the fix the tool recommends). Its
caller-left finding stands: the callee may still waste the work. Two timeouts that are equal and start together look
the same; then the outbound call also ends within milliseconds of the inbound caller leaving, so no work outlives it. When only the callee is
observed, T is estimated from the server-side ages at caller-left (the request's and the FIN's one-way trips cancel;
the dial time of a connection's first request is missed) and labelled as such.

### Calm periods
A delta period is **calm for a callee** when the callee itself is in its normal state: its inbound request count in
the period is within ±max(25% of the median, 2√median) requests of its session median (a Poisson band, so low-rate callees can be calm), and the share of its own outbound requests that failed or were abandoned is at most
max(2 × its session median, 0.5%) (its dependencies were as healthy as usual; a service with a steady low rate of
cache timeouts still has calm periods). Abandonments by any of its callers do not matter: they are what inversion is
measuring. The report prints the share of periods that were calm for each callee, and warns when the calm periods differ
from the session's earliest periods by more than the band (a session that is mostly incident would make the incident
look normal); `--from` with an earlier session file can serve as the baseline instead.

### Findings
1. **Callers that leave early** per callee and per edge: the share of requests whose caller left, then one
   Kaplan–Meier median of the callee's **first reaction** (time to respond = first send or failed write − t_left; time
   to stop = `tcp_close` − t_left) over all caller-left requests, with requests still open at the session end censored
   at (session end − t_left), reported as "≥ x" (x = the longest follow-up) when the curve stays above 0.5; when that x is below the
   keeps-working threshold the verdict is "insufficient data", not "callee stops". Beside it: the shares by kind (responded
   after the caller left / closed without responding / open), and the medians "among requests that responded" and
   "among requests closed without responding". "Callee keeps working after its caller leaves" is reported when the
   first-reaction median is at least max(5 ms, 5% of T) (the shorter T on a two-mode edge; where no T is known, 5% of
   the median age at caller-left); otherwise "callee stops (or responds at once) when its caller leaves". In sidecar
   pods this is judged on the proxy → app hop; when that hop cannot be seen, the finding says "proxy closes at once;
   application not observed". In Istio TPROXY mode the proxy keeps the caller's address on the hop, so the hop is not
   recognised and the finding says "application not observed".
2. **Timeout inversion** per edge with T whose callee is observed ("inversion not evaluable: callee not observed"
   otherwise), from periods calm for the callee, evaluated at t* = T − max(5% of T, 5 ms) (T is only known to that
   tolerance, and requests abandoned just before T leave the risk set before T); the estimate is the survival Surv(t*) = P(service time > t*) of **this edge's**
   requests, by Kaplan–Meier over the completed and censored server-side requests whose peer is one of the caller's pods
   (summed over the callee's pods), and the edge's abandonment share in those periods. A caller whose requests are
   slower than the callee's other traffic is judged on its own requests. A caller the callee sees through SNAT (as a
   node address) gets "inversion not evaluable: callee sees this caller as <node address>"; the node-address edge
   keeps its own server-side estimate, labelled as pooled over everything behind that node. Caller-left counts are
   attributed to the address owner at t_left, using the settled records (which carry t_left), and filed in the period
   of the node's histogram line whose interval holds t_left, so they share a period with that interval's completions
   (also at the 30 s step). Records and the `H_SERVER_CENSORED` histogram are reconciled per (node, container, port),
   since the budget's merge and the key cap pool histograms over peers but never records: what the histograms hold
   beyond the records received was in lost records, counts in no period, and marks the edges partial. Only where the
   byte budget merged the per-peer histograms is the estimate pooled over callers: in that interval the records go to
   the merged estimate too, and each caller's edge is judged on its own calm periods together with the merged
   estimate's (no request is in both), labelled so. A histogram line's inbound rate counts in each 10 s slot whose
   middle it covers (one for a 10 s line, two for the 20 s line of a step change, three for a 30 s line); each line
   carries the time of the snapshot before it, so a line after a lost one still covers only its own interval, so a node at the 30 s step shares its
   slots with the 10 s lines of the callee's other nodes; 30 s snapshots fall on wall-clock multiples of 30 s. The per-kind key cap's
   "other peers" keys are treated the same way: on a server port with an "other peers" completion key, the
   records of callers that never had a decided completion key of their own go to it (the cap is per kind, completions fill
   first, and keys are never freed). The final-totals check ignores the peer only for server ports the budget merged. Ties within a histogram bucket
   put completions before censorings, and Surv(t*) is read at the upper edge of the bucket that holds t*. When
   t* < T/2 (T under 10 ms, inside the inference tolerance) the verdict is "inversion not evaluable: timeout within
   inference tolerance". Reading at t*: half a bucket
   (3.1%) is inside the tolerance, and the read point can fall up to about 1% past T; censorings in that bucket
   (including abandonments at T) stay at risk at the read point and count among the requests whose status is known,
   which can only keep inverted requests in the estimate. The interval is the log-log (Kalbfleisch–Prentice) 95% interval, or, at the two ends, the exact one-sided 97.5% bounds
   [0, 1 − 0.025^(1/n)] when no request survives past t* and [0.025^(1/n), 1] when every request does, with n = the
   edge's calm requests whose status at t* is known (all of them except those censored in buckets before t*'s bucket; when nothing
   survives, that is its calm completed requests): **inversion** when the lower bound is at least
   `--inversion-share`, **no inversion** when the upper bound is below it, otherwise "insufficient data". There is no
   separate minimum: the interval width decides (at the default 1%, "no inversion" needs at least 368 calm completed
   requests and none longer than t*, and more when some are). An edge with two timeout modes is evaluated at each mode,
   each counted as a test, the shorter mode first; the shorter mode's verdict pools in the longer-timeout traffic, so
   it is labelled "pooled with the longer-timeout traffic" and printed beside the abandonment share in that mode's band. The estimate, its interval and the
   number of censored requests are printed, and the report states how many edges were tested and that up to 0.025 × that
   number of false inversion flags are expected (each verdict is one side of a two-sided 95% interval).
3. **Budget violation** for every pair (inbound edge A→B with inferred timeout T_in, outbound edge B→C with inferred
   timeout T_out), with tol = max(5% of T_in, 5 ms) + max(5% of T_out, 5 ms) (both timeouts carry the inference
   error): T_out > T_in + tol is reported as *possible* whatever T_in is (a single attempt on B→C can still be running
   after A has certainly given up, and any retries on B→C make it worse); T_out in [T_in − tol, T_in + tol] is
   "possible (timeouts equal within tolerance)" when T_in ≥ 10 ms and "not evaluable" when T_in < 10 ms, the same
   tolerance rule as inversion; T_out < T_in − tol is no violation. It is "possible", not certain, because without
   request IDs the tool cannot prove that the outbound call serves that inbound request.
Every finding prints its evidence and a fix: raise the timeout or cut the callee's tail; keep each hop's timeout
below its caller's; propagate deadlines; stop work when the caller disconnects.

## Security and RBAC
Probe pods need the tool namespace at the `privileged` Pod Security level. Because anyone who can create pods there
could otherwise run a privileged pod on any node, `docs/install.md` ships, with the namespace (its name a parameter, matching `--tool-namespace`), **two**
ValidatingAdmissionPolicies (GA in 1.30) with their bindings, because the API server fetches a binding's parameters
before it evaluates match conditions, so one policy with a parameter would block every request it matches whenever the
parameter is missing:
- **create policy**: `matchConstraints` on `pods` with operation `CREATE` only, `paramKind` ConfigMap, binding with
  `parameterNotFoundAction: Deny`, `failurePolicy: Fail` (so a configuration error denies rather than admits). It
  admits a pod only when the image digest is in the ConfigMap of allowed digests
  (two during an upgrade) and the spec is exactly the probe's: one container, fixed command, env entries with values
  only, capabilities `BPF` and `PERFMON` only, seccomp and AppArmor `Unconfined`, SELinux `spc_t`, a read-only hostPath
  `/sys/fs/cgroup` at `/host/sys/fs/cgroup`, `runAsUser: 0`, no service-account token, no host network, PID, IPC or
  ports. A missing ConfigMap denies probe creates, which is the safe side.
- **update policy**: no parameters, `failurePolicy: Fail` (`request.subResource` is absent, not empty, on a request to
  the pod itself, so the policy reads it through `has()`); `matchConstraints` on `pods` with operation `UPDATE` (rule: `object.spec ==
  oldObject.spec`, so the Job controller can still remove its `batch.kubernetes.io/job-tracking` finalizer and labels
  or annotations can change, while the image and security context cannot) and on `pods/ephemeralcontainers` with
  operation `UPDATE` (deny). Not `pods/*`, which would also catch `pods/eviction` and `pods/binding`, whose objects
  have no pod spec, and block node drains; `pods/resize` can change only resources, which is no escalation. Rotating or
  deleting the digest ConfigMap never affects it.
Operations are restricted in `matchConstraints`, never in `matchConditions` (which apply to the whole policy). A
third-party mutating webhook that edits pod specs on UPDATE would make the finalizer patch fail the spec rule;
`docs/install.md` says to exclude the tool namespace from mutating webhooks, which preflight's CREATE dry run cannot
detect. RBAC cannot restrict a create to dry-run; the policy is
what makes a real create in that namespace harmless.
`docs/rbac.md` ships a ClusterRole (get/list/watch Pods, EndpointSlices, Services, ServiceCIDRs, Nodes, Namespaces),
a Role in `kube-node-lease` (get/list/watch Leases) and a Role in the tool namespace (create Pods; create, get, list,
watch, delete Jobs; get `pods/log`; list events). Together they reveal traffic metadata of every workload on the
observed nodes and belong to the platform team; `pods/exec`, `pods/attach`, pod updates in the tool namespace (a label edit can release a pod from its Job's
selector, and with it the Job's `activeDeadlineSeconds` backstop) and writes to the digest ConfigMap must not be
granted to anyone not trusted with node root.

## Support floor
Kubernetes ≥ 1.30. x86-64 kernels ≥ 5.15 (BTF/CO-RE, fentry/fexit, `tp_btf`, socket storage from tracing programs
since 5.11, ring buffer); arm64 ≥ 6.0 (BPF trampolines for fentry/fexit). The kernel allows at most 38 fentry/fexit
programs on one function (`BPF_MAX_TRAMP_LINKS`; 27 on s390x), counted over every tool on the node: each probe takes
two (an fentry and an fexit) on `tcp_sendmsg_locked` and on `tcp_recvmsg`, and one on each other hook. When another tool has filled one, attach fails with `E2BIG` and
the probe says that the function's trampoline is full; the node is reported uncovered.

## Repository layout
`cmd/kubectl-deadlines`, `cmd/probe`, `bpf/` (C, CO-RE, bpf2go), `internal/`: `probe` (load, attach, maps, deltas), `hist`, `wire`, `cluster` (resolve, preflight, Jobs, logs), `identity`, `analysis`, `report`;
`deploy/`, `docs/`, `test/e2e`, `hack/`.

## Verification
- **Unit**: socket state machines (keep-alive, idle close with a bare FIN, adopted, loopback, own close then late
  reset, abortive close, goodbye then close, half-close, reset in `REQ`/`RESP`, failed write after reset, TLS 1.2 and
  1.3 skips, ALPN `h2`/`istio-h2` with TLS 1.2 and 1.3 servers, HTTP/2 preface and ClientHello seen only from the server side, a ClientHello read as header then body, `MSG_PEEK`
  inspectors, ServerHello seen only from the client side, server
  greeting split across writes, settlement after reset and
  after FIN with and without a following reset), timeout inference (one timeout, two,
  jitter, none, below 100 ms), Kaplan–Meier with censoring and log-log intervals, a T = 3 ms edge ("not evaluable"), budget pairs inside and beyond the tolerance, the end walk
  (reset- and FIN-pending requests and in-flight requests censored, none counted twice when a settle races the flag), inversion verdicts at t* (healthy edge → "no inversion",
  planted inversion with first-request censoring → "inversion"), calm-period selection, budget rule, identity timeline with IP reuse and skew, edge merging, sparse
  deltas, line splitting, dedup and gaps, session file round trip.
- **Admission policy on kind**: with the policy installed, a probe Job completes and its TTL removes it; Ctrl-C and
  `cleanup` leave no pod in Terminating; a spec change and an ephemeral container are denied; a digest rotation while a Job runs does not block it; deleting
  the digest ConfigMap while a Job runs lets the Job complete, leaves no pod in Terminating after Ctrl-C, and denies a
  new probe create.
- **Ground truth on kind** (`test/e2e`): a chain frontend → checkout → payments with configurable latency, timeout and retries;
  callers in Go, Java (OkHttp) and Python (stdlib `http.client` on keep-alive connections, closing a connection that
  timed out as urllib3 does), with and without retries (retries must not disturb the other
  findings); one TLS edge over HTTP/1.1 and one that offers `h2`; an nginx edge (nginx closes its upstream call when
  its caller leaves: the upstream edge's abandonments must be read as propagated, with no budget finding); Go and Python callees that stop or
  keep working on disconnect; a callee with two callers, one fast and heavy and one slow and light
  whose timeout is below its latency (the slow caller's inversion must be reported; the run is sized so that caller
  has enough calm requests); a PostgreSQL edge with `statement_timeout` (measured as plain request/response, with no
  timeout and no caller-left: libpq cancels on another connection and closes with a goodbye) and a gRPC edge that
  must come out as not covered (its clients reconnect during the session, so the preface is seen); a caller that
  appears on a node without a probe (a late probe) and a callee rollout mid-session; runs with kube-proxy, Istio
  sidecars and Cilium socket-LB; a heavy keep-alive caller whose connections are all older than the probe must be
  measured, not left unknown.
- **Kernel, without Kubernetes** (`make e2e-lite`): real traffic through the probe on the running kernel, checked
  against exact totals: timeouts, a callee that drops the connection, goodbyes, and connections opened before the
  probe (HTTP/1.1 ones to a Go server, to one that blocks in read, and from a client whose reader thread is blocked in
  read, decided at both ends: the server end measured from its second exchange, the client end from its third; a line
  protocol without an HTTP version, and HTTP/1.1
  request lines answered with a Redis reply, left unknown at both ends). Pass: inferred timeouts within max(5%, 5 ms) of
  configured; Istio mTLS between sidecars measured to show which TLS version and
  ALPN it negotiates and what that does to coverage; time-to-respond within 10% of the callee's own measurement; every planted
  inversion and budget violation reported; none in the correctly configured control run.
- **Kernel matrix** (little-vm-helper): 5.15, 6.1, 6.6, 6.12, 6.18, newest 7.x on x86-64; 6.1, 6.12, newest 7.x on
  arm64; one x86-64 kernel booted with `lockdown=confidentiality`. `.github/workflows/ci.yml` runs the x86-64 ones
  (`hack/loadcheck.go`: load, attach, and the verifier's instruction count per program, failing above 80% of its 1M
  limit; 7.2 is the newest kernel little-vm-helper has an image for); arm64 and the lockdown kernel are run by hand,
  and arm64 has not been run yet.
- **Overhead**: wrk against nginx with and without the probe, plus a receive-heavy case (the `tcp_recvmsg` hooks
  return after one storage lookup once a connection's protocol is decided, and an adopted connection is peeked at
  most once per request until it is decided or has had eight tries, then the server once per reply until a reply
  confirms it; an adopted client connection saves each read until a reply confirms it or it is given up);
  published per-event cost and BPF map memory.

## Future work: retries
Retry amplification was in the first designs and was removed from v1 after four reviewed attempts, each of which
failed on real traffic patterns. What a next attempt has to solve:
- **Telling a retry from new work.** Counting extra starts after a timeout fails for callers with a fixed number of
  workers (one start follows a timeout whether they retry or not) and for sequential calls.
- **Matching a retry to its original without payloads.** Request byte counts collide for uniform traffic (one dominant
  request size, Redis key schemas) and change across fresh TLS connections; a retry after an abandonment is always
  the first request on a new connection, which TLS 1.3 hides behind the handshake exchanges.
- **Attribution.** Without status codes, a caller's (or its sidecar's) retry on a 503 looks like a retry on the
  callee's own outbound edge.
- **Timing.** Retries can back off beyond any fixed window and complete after it, and storms are exactly when export
  volume is highest.
A sound version probably needs either cooperation from a proxy (Envoy's retry statistics, `x-envoy-attempt-count`) or
protocol-aware parsing on cleartext ports, which v1 deliberately avoids.

## Review log
**Round 1** (paranoia questions agent, 30 questions; super-review design pass with the owner's rules and gatekeeper
design checklist, 10 blockers) → v2: socket storage and `tcp_close`-based abandonment; abandonments trigger retries;
start bins summed per Service; separate server/client keys; censoring and Kaplan–Meier; mesh, database and HTTP/2
coverage made honest; session file; all pod cgroups tracked; and smaller fixes.

**Round 2** (fresh design pass, 12 blockers, checked against bpf-next) → v3:
- metadata-only watches carry no IPs or Lease times → full-object watches, Leases only in `kube-node-lease`;
- "calm" excluded the edge's own abandonments, so inversions could never fire → calm is defined by the callee's state,
  the edge's abandonments are kept;
- a bare FIN counted as new data → the kernel's `end_seq − fin` test, FINs from state transitions;
- out-of-turn needed a "response complete" state → only `IDLE` events, ALPN `h2` detection, no one-second exemption,
  pipelining listed as undetected;
- TLS handshakes span two exchanges → two skipped, first application request not measured, single-request TLS
  connections counted apart;
- goodbye messages before close looked like zero-length abandonments → minimum abandonment duration, counted apart;
- a send after a received reset always fails → failed writes settle the interval;
- Go `net/http` responds after cancelling, so "finished anyway" mislabelled callees that stop → categories named by
  what TCP shows, "keeps working" judged by time to respond, every caller-left request censored at t_left;
- half-closed clients' data arrives through `tcp_rcv_state_process` → hooked in `FIN_WAIT1/2`;
- retry baseline overlapped the trigger's own request and isolation was per edge → baseline before the request,
  isolation per caller container and Service, looking back; "not enough isolated triggers";
- the largest excess was noise, so budget violations fired everywhere → attempt chains or the interval's upper bound;
- sidecar inbound sockets all use port 15006 → "inbound via sidecar", port attribution only when unambiguous;
- also: `fentry` peek for the first bytes, lazy settlement, u32 counters and sized memory, plain-hash bins with counted
  failures, skew precision and per-node end time, log gaps, up to two timeout modes, server greetings, plan prompt,
  `cgroup_mkdir` tracking, preface as a connection reason, delta-period bins, namespaced Lease role, smaller wording.

**Round 3** (fresh design pass, 7 blockers, four caused by round 2's fixes) → v4:
- settlement used the wrong events (a reset closes the socket before the callee reacts; a FIN's reset comes one RTT
  after the response) → reset case settled at the application's failed write or close, half-close decided at `→ CLOSE`,
  caller-left records emitted only once settled;
- the "keeps working" threshold went negative → median time to respond ≥ max(5 ms, 5% of T);
- calm periods still excluded other edges' abandonments → calm is the callee's own rate and its own outbound health;
- retry isolation and the 100 ms bins miscounted bursts and short timeouts, and attempt chains linked by coincidence →
  a distributed-lag regression over 100 ms bins with the triggers' own requests removed exactly, inbound load as a
  covariate and a block bootstrap; attempt chains removed;
- "not covered" was claimed for traffic nothing detected → mesh ALPNs and tunnel ports detected; pipelining listed
  as not detected; the out-of-turn check, which caught nothing named, removed; greeting = every server byte before
  the first client byte;
- also: user-memory-only peek, ALPN parse bounds, TLS 1.2/1.3 skip wording and HelloRetryRequest, in-protocol TLS
  listed, SYN_RECV data is server data, connect timeouts, scan order with `cgroup_mkdir`, untracked sockets counted,
  five histogram maps sized with overhead, modular deltas, byte budget order, `--port` explained, port names,
  line-length wording, send time at return.

**Round 4** (fresh design pass, 6 blockers; round 3's TCP settlement confirmed against bpf-next) → v5:
- removing triggers' own starts deleted retries that also time out → every start kept, only a same-bin own start
  removed; attempts per call 1/(1 − r) used for multipliers and k;
- closed-loop callers and load ramps looked like retries → completions as a regressor (retries = Σα − Σω) and
  per-pod per-minute fixed effects;
- k from the interval's upper end flagged budget violations everywhere → per-pod pooled fit, k from the point
  estimate, k = 1 "attempts unknown" otherwise; the verification trigger count stated;
- busy services were never calm → calm when the callee's outbound failure share is at most max(2 × median, 0.5%);
  calm share reported;
- in Istio sidecar pods Finding 1 measured Envoy → the proxy → app hop kept for caller-left settlement;
- the byte budget could not bound per-peer server bins → server bins per (container, port), budget steps through
  1 s bins with retry estimates marked degraded, compact encoding;
- also: selected ALPN from the ServerHello, Linkerd by peer pod, ambient through application sockets, singular lag
  blocks and rank-deficient resamples, A/F collinearity, time-to-stop defined, open FIN-pending requests, abortive
  close after a response, memory request = limit and `GOMEMLIMIT`, retries only from the caller's node, two Services
  on one pod port, Surv(T) renamed, more documented mis-splits.

**Round 5** (fresh design pass, 7 blockers, five in round 4's mechanisms) → v6:
- in TLS 1.3 the selected ALPN is encrypted → TLS 1.3 with an `h2` offer is "selection encrypted", not covered, and
  the coverage cost is stated;
- the count-based retry model could not work: same-bin completions forced ω₀ ≈ 1, fixed-concurrency callers start one
  request after a timeout whether they retry or not, sequential calls gave negative values, 1/(1 − r) exploded when
  timeouts are rare, and the bootstrap rejected most resamples → retries matched by request signature (first-send
  length) in the kernel against a same-length baseline, attempts from observed chains, load multiplier measured
  directly; the 100 ms bins removed, which also removes the byte-budget step that held them back;
- socket storage was missing from the memory sizing and `GOMEMLIMIT` left no room for kernel maps → storage capped and
  sized, limit raised to 768Mi, `GOMEMLIMIT` derived from it;
- also: same-pod hop flagged in the kernel and used per callee port, mesh retry policy named, Poisson band for
  low-rate calm periods, Burstable without CPU limit explained, hook table and wording fixes.

**Round 6** (fresh design pass, 4 blockers, all in round 5's retry matching) → v7:
- matches (0 or 1 per trigger) were compared with an uncapped baseline count, matches were assigned across peers
  before the Service filter, and retries landed in baselines → the kernel only counts per (container, peer,
  signature) in one-second slots; the CLI estimates retries from the union of post-trigger windows against a
  background rate taken outside them, the same way on both sides;
- chains linked by coincidence again → chains removed; attempts k = 1 + r ÷ (1 − r · a) from the corrected estimate;
- first-send length is not stable under Go's TLS record sizing → the signature is the request's total byte count,
  and multi-record TLS requests are counted as not matchable;
- the 4096-entry ring and 32-entry pending table overflowed at storm rates → replaced by the counters, whose reach
  does not depend on rate;
- also: dial failures excluded from retries, storage cap lowered after both close and `→ CLOSE`, calm periods checked
  against the earliest periods, TPROXY and client-only inversion cases, Istio mTLS measured in the kind run, "selection
  not seen" wording, block bootstrap over delta periods.

**Round 7** (fresh design pass, 8 blockers, seven in the retry estimator rebuilt in round 6) → v8:
- retries removed from v1 and moved to Future work, with what the next attempt must solve: the trigger's own request,
  retries still running at export, the 64-slot horizon, partial sends, TLS 1.3 fresh connections, uniform request
  sizes under fixed-concurrency callers, attribution of a caller's 503 retries, and export volume in storms are not
  solvable from TCP timing and byte counts alone without the payload parsing v1 avoids;
- budget violations no longer depend on an attempt count: T_out > T_in, reported as possible;
- signature counters, the retry window flag and retry verification removed; memory and the hook table updated.

**Round 8** (fresh end-to-end design pass, 2 blockers, kernel claims confirmed) → v9:
- server sockets never saw the client's first bytes, so the preface and ALPN-offer checks could not run on the callee
  side → a receive-side peek (`tcp_recvmsg` entry/exit), the first exchange held back until decided, ServerHello seen
  from either end;
- the Context still said the tool measures retries → reworded;
- also: abandonment-duration histograms so storms keep timeout inference, checkpoints in the byte budget, skipped-TLS
  share and a lower-bound caller-left share on TLS edges, a tolerance for equal timeouts, a Greenwood lower bound and
  a 100-at-risk minimum for inversions, Finding 1 without a T, the storage counter lowered at socket destruction, the
  ignored reset scoped to failure classification, all ztunnel sockets excluded, a 2 KiB peek, goodbye floor named,
  allocator-dependent memory wording.

**Round 9** (fresh end-to-end design pass, 2 blockers; destroy hook and storage claims confirmed) → v10:
- the receive-side gather could not keep bytes in a per-CPU buffer across reads, `MSG_PEEK` reads corrupted it, and
  the saved pointer could not be per CPU across a sleep → pointer keyed by task, `MSG_PEEK` skipped, per-socket gather
  buffers in a capped map of undecided sockets, sized;
- the 100-at-risk-at-T minimum blocked healthy and inverted edges alike → evaluation at t* = T − tolerance, a minimum
  on calm requests, log-log intervals, explicit "inversion" / "no inversion" / "insufficient data" verdicts;
- also: the three `tcp_recvmsg` prototypes loaded by BTF argument count, out-of-scope pods dropped first under the
  budget, a total rate cap, multiple-testing note, sockmap sockets "unknown", concurrent storage creation, cli-runtime
  namespace flag, bucket-width wording, destroy-hook wording, `ITER_UBUF` from 6.0.

**Round 10** (fresh end-to-end design pass, 2 blockers) → v11:
- a probe cannot learn the namespace of a pod created after its Job started, and nothing can confirm it later → new
  pods rank with in-scope pods under the budget; only pods known at creation to be out of scope are dropped first;
- the inversion verdict pooled all callers, so a slow light caller was hidden by a fast heavy one → Surv(t*) per edge
  from that edge's own server keys; pooled only where the budget merged them, and labelled; a two-caller ground-truth
  case;
- also: "protocol unknown" requests kept out of the covered share, one gather buffer per socket reused per direction,
  full pointer map handled, `MSG_ERRQUEUE`/`MSG_TRUNC` skipped, zero-copy and splice reads listed,
  rate-cap units, the one-sided α of the multiple-testing note, Kaplan–Meier tie and bucket conventions, n defined.

**Round 11** (fresh end-to-end design pass, 1 blocker) → v12:
- the round-10 lockdown flag rested on a false claim (lockdown never gates `bpf_probe_read_user`; it removes
  `bpf_probe_read_kernel`, which `BPF_CORE_READ` uses, so the probe would not load) → kernel fields read only by direct
  BTF access, a CI check against `bpf_probe_read_kernel`, a lockdown kernel in the matrix;
- also: a "protocol unknown" bit on histogram keys so unknown traffic never feeds findings, completions of pending
  caller-left requests deferred instead of corrected by events, SNAT callers "not evaluable", caller-left counts
  attributed at t_left, no fixed calm minimum (the interval decides), 3.69/n and the all-survive bound, pointer-map
  memory, attach order of the recvmsg hooks, "two Service ports".

**Round 12** (fresh end-to-end design pass, 1 blocker; every kernel read confirmed reachable by direct BTF access) →
v13:
- with n = "at risk just before t*" a healthy edge had n = 0, so "no inversion" could never be reached → n = calm
  requests whose status at t* is known, exact one-sided bounds at both ends;
- also: `bpf_skc_to_tcp_sock()` for `tcp_sock` fields and constant iterator indexes, the CI check widened to every
  lockdown-gated read helper, caller-left attribution from settled records, Finding 1's median by Kaplan–Meier with
  open requests censored, inversion at each of two timeout modes, bucket read-point wording, the flag named.

**Round 13** (fresh end-to-end design pass, 1 blocker; checked against bpf-next and the Kubernetes Job controller) →
v14:
- the admission policy denied all pod updates, which blocks the Job controller's finalizer patch, so Jobs never
  finished and deleted probe pods hung in Terminating → only pod-spec changes are denied, ephemeral containers matched
  explicitly, a kind test with the policy installed;
- also: open requests found by a socket-storage iterator at the end time, the pooled label on a two-mode edge's shorter
  verdict, in-bucket censorings counted as known, each settled request recorded once under its first reaction, lockdown
  and calm-band wording.

**Round 14** (fresh end-to-end design pass, 2 blockers; the round-13 admission rule confirmed against the Job
controller) → v15:
- a timeout within the 5 ms tolerance made t* negative, so every such edge read as an inversion and every outbound
  edge as a budget violation → "not evaluable" when t* < T/2 or T_in − tolerance ≤ 0;
- Finding 1 took two medians "over all" requests although each request is stored under one reaction (a
  competing-risks error) → one first-reaction median, with shares by kind and per-kind medians labelled as such;
- also: requests open at the end feed the inversion estimate as censorings, an "ended" flag before the end walk, digest
  and shape checks on CREATE only, why not `pods/*`, mutating webhooks excluded, n defined by bucket, the label-edit
  reason, `GOMEMLIMIT` arithmetic.

**Round 15** (fresh end-to-end design pass, 1 blocker; checked against the Kubernetes admission dispatcher) → v16:
- the API server fetches a binding's parameters before match conditions, so one policy with a parameter and
  `parameterNotFoundAction: Deny` blocked the finalizer patch when the ConfigMap was missing → two policies: a
  parameterised create policy and a parameter-free update/ephemeral-container policy, operations restricted in
  `matchConstraints`;
- also: one tolerance rule for inversion and budget (beyond tolerance is "possible" whatever T_in), SIGTERM as the end
  time and the CLI waiting for final summaries, an exactly-once claim between settle paths and the end walk, in-flight
  requests censored at the end, a capped final summary, the KM "≥ x" rule, sentence splits, detach order, new tests.

**Round 16** (fresh end-to-end design pass): **no blockers**; the round-15 admission order and the iterator's
writable value confirmed in the source. Its questions and nits were applied in v17: a "Session end" paragraph with a
second drain, a claim on in-flight requests so they are never both censored and completed, their calm period,
`failurePolicy: Fail` on both policies, `pods/resize` explained, half-open budget bands with both timeouts' error, the
termination grace period.

**v30** (kind e2e, then a super-review code pass, 1 blocker):
- keep-alive connections older than the probe were all "unknown", so a busy pooled caller was 9% measured → adopted
  connections decided as HTTP/1.x at a request line;
- servers that block in read were never decided (their read is entered before the request arrives) → the receive
  peek is saved in any state and judged at the exit;
- one per-CPU line buffer could be overwritten by the other program on a preemptible kernel → one slot per program.

**v31** (follow-up to v30's open risk):
- a send or a read that starts inside an h2c frame carrying plaintext HTTP/1.1 could decide an HTTP/2 connection as
  HTTP/1.x → the decision is confirmed by the reply's status line, and stays "unknown" until then; the client's
  reply read is saved also when entered before the request (a reader thread), which a review found would otherwise
  be judged in the middle of the reply.
- the kernel matrix had no runner, and the probe had been loaded on 7.3 only → a CI workflow for the x86-64 kernels,
  printing each program's verifier instruction count.
- the first verifier counts showed the send and receive programs at 72% of the 1M-instruction limit on 7.3, little
  room for 5.15's weaker pruning: each exit from the request-line scan taught the verifier a different line end and
  length, so the rest of the check was verified once per byte → both go through the map value, which the verifier
  does not track (about 20% now; global functions, tried first, were rejected on 6.6 and 6.12).
- the first CI run on the other kernels found the probe had never loaded before 6.18: the TLS parser's two global
  functions are rejected in tracing programs there; 5.15 and 6.1 rejected reads whose mask or bound the compiler had
  dropped as redundant; 6.6 and 6.12 cannot follow the iovec pointer → the parser is inline, its results kept in
  the map value so it is verified once; every gather read goes through one helper that keeps its mask; the size
  test is split so its bound stays on the read's register; and iovec peeks are dropped at load where the kernel
  rejects them. Loaded in VMs on 5.15, 6.1, 6.6 and 6.12 before the push, at most 19% of the limit.
