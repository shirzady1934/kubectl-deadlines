# kubectl-deadlines

A kubectl plugin that watches your pods' TCP connections with eBPF for a few minutes and tells you where timeouts do
not fit together:

- **wasted work**: a callee that keeps working on a request after its caller has gone (and how long, as a
  Kaplan–Meier median of its first reaction);
- **inferred client timeouts**: from when callers give up, without reading any configuration;
- **timeout inversions**: a caller whose timeout is shorter than the share of its own requests the callee takes
  longer than that to serve, with a 95% interval;
- **budget violations**: a service whose own call to a dependency waits longer than its caller waits for it.

It reads no payload and needs no sidecar, library or restart. Plain HTTP/1.x and TLS-wrapped HTTP/1.x are measured;
HTTP/2, gRPC and other multiplexed protocols are detected and reported as not covered. On kernels whose verifier
refuses to follow an iovec (6.6 and 6.12 among those tested), connections whose first bytes are sent or read through
one (`writev`, `sendmsg`: nginx, Envoy and Java NIO send this way) stay unknown; the report gives each edge's unknown
share, and the CLI names the node.
`docs/design.md` explains what TCP-level observation can and cannot see.

What a session looks like (the numbers are illustrative):

```text
$ kubectl deadlines observe -n shop --for 10m
Plan for session 3f9a21c0:
  observe 14 pods on 3 nodes for 10m0s
  create 3 probe Jobs in namespace kubectl-deadlines, image …@sha256:…
  traffic metadata (peer addresses, ports, timings; no payload) of EVERY pod on those nodes leaves the nodes
Proceed? [y/N] y
…
Findings:
  [!] TIMEOUT INVERSION  shop/Deployment/checkout → shop/svc/payments:80
      caller gives up at 1.00s; 3.1% of this caller's requests still run past t*=950.0ms on the callee (95% CI 2.6%–3.7%)
  [!] WASTED WORK  shop/Deployment/checkout → shop/svc/payments:80
      3.0% of requests outlive their caller; callee's first reaction a median 2.00s after the caller left
```

## Install

From a [release](https://github.com/shirzady1934/kubectl-deadlines/releases): put `kubectl-deadlines` from the archive
for your platform (Linux, macOS, Windows) on your `PATH`, so `kubectl deadlines` finds it, and apply that release's
`install.yaml`, which allows its probe image, and `rbac.yaml` (`docs/install.md`). Each release lists the probe image
digest the plugin uses by default, and `SHA256SUMS` for the archives.

## Commands

| Command | Writes to the cluster |
|---|---|
| `observe -n ns… \| -A [-l sel] [--for 10m] [--port p]… [--yes]` | one probe Job per node that runs an observed pod |
| `observe --from kd-<id>.kd` | nothing: rebuilds the report from the session file |
| `cleanup [--session id] [--all] [--dry-run]` | deletes finished probe Jobs (by default only this machine's) |

`-o table|json|dot` picks the report format. Ctrl-C ends a session early and still reports what arrived.

## Requirements

- Kubernetes ≥ 1.30; `deploy/install.yaml` and `deploy/rbac.yaml` applied (`docs/install.md`, `docs/rbac.md`).
- Linux nodes with BTF: x86-64 ≥ 5.15; arm64 ≥ 6.0, not tested yet (the image is built for it, but the probe has not
  been loaded on an arm64 kernel). Kernel lockdown (`confidentiality`) is fine: the probe never reads kernel memory
  through `bpf_probe_read_kernel` (`make check-bpf` enforces it). CI (`.github/workflows/ci.yml`) loads the probe on
  x86-64 5.15, 6.1, 6.6, 6.12, 6.18 and 7.2 (little-vm-helper's newest).
- What it costs: each probe requests 100m CPU and 768Mi memory (its eBPF maps' worst case is about 207 MiB), and
  sends at most 2 MiB of log per minute (`--max-total-rate` caps the total). The CLI's identity watches of Pods,
  EndpointSlices, Services and Nodes are cluster-wide: on a large cluster they are its main memory and API cost.

## Privacy

Each probe sees every pod on its node, not only the observed ones, and its log carries their traffic metadata; the
CLI drops the out-of-scope pods. Peer addresses outside the cluster are folded to "external" on the node when the CLI
can learn the cluster's CIDRs (the ServiceCIDR API, Kubernetes ≥ 1.33, and `Node.spec.podCIDRs`); otherwise the plan
says so and the CLI folds them. Two pods that both use the host network on one node are not seen talking to each
other. The session file is written with mode 0600.

## Build

```sh
make generate   # bpf2go: needs clang
make build test check-bpf
make e2e-lite   # the probe against real traffic on this machine's kernel, in a privileged container
make image
make dist VERSION=v1.2.3 PROBE_IMAGE=<ref@sha256:…>   # release archives and install.yaml, as the release workflow does
```

Pushing a `v*` tag runs `.github/workflows/ci.yml` on it, and when that passes, `.github/workflows/release.yml`: the
probe image for linux/amd64 and linux/arm64 on ghcr.io, then the GitHub release.

## License

GPL-3.0-or-later. The vendored libbpf headers in `bpf/include` are LGPL-2.1 OR BSD-2-Clause.
