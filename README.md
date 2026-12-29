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
  observe 14 pods on 3 nodes for 10m0s (from about 20s after the Jobs start)
  create 3 probe Jobs in namespace kubectl-deadlines, image …@sha256:…
  traffic metadata (peer addresses, ports, timings; no payload) of EVERY pod on those nodes leaves the nodes
Proceed? [y/N] y
…
Findings (2):
┌──────────────────────────────────────────────────────────────────────────────────────────────────┐
│ TIMEOUT INVERSION                                                                                │
├──────────────────────────────────────────────────────────────────────────────────────────────────┤
│ shop/Deployment/checkout → shop/svc/payments:80                                                  │
├──────────────────────────────────────────────────────────────────────────────────────────────────┤
│ the caller gives up at 1.00s; 3.1% of its requests still run past t*=950.0ms on the callee (95%  │
│ CI 2.6%–3.7%, 17589 known, 1052 censored)                                                        │
├──────────────────────────────────────────────────────────────────────────────────────────────────┤
│ Fix: raise the caller's timeout above the callee's tail, or cut the tail                         │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
┌──────────────────────────────────────────────────────────────────────────────────────────────────┐
│ WASTED WORK                                                                                      │
├──────────────────────────────────────────────────────────────────────────────────────────────────┤
│ shop/Deployment/checkout → shop/svc/payments:80                                                  │
├──────────────────────────────────────────────────────────────────────────────────────────────────┤
│ 3.0% of requests outlive their caller (547); the callee's first reaction comes a median 2.00s    │
│ after the caller left (responded 97.0%, closed 3.0%, still open 0.0%)                            │
├──────────────────────────────────────────────────────────────────────────────────────────────────┤
│ Fix: stop work when the caller disconnects; propagate deadlines                                  │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘

Edges:
┌──────────────────────────┬──────────┬─────────┬───────┬───────────┬───────────────┬─────────────────────┬───────────┐
│ CALLER → CALLEE          │ REQUESTS │     P50 │   P99 │ ABANDONED │ TIMEOUT       │ CALLER LEFT         │ INVERSION │
├──────────────────────────┼──────────┼─────────┼───────┼───────────┼───────────────┼─────────────────────┼───────────┤
│ shop/Deployment/checkout │   18,234 │ 412.0ms │ 1.12s │       565 │ 1.00s (96.3%) │ 3.0%: keeps working │ INVERSION │
│ → shop/svc/payments:80   │          │         │       │           │               │                     │           │
└──────────────────────────┴──────────┴─────────┴───────┴───────────┴───────────────┴─────────────────────┴───────────┘
```

The tables fit the terminal, or `$COLUMNS` (120 when unset) when the output is piped; `-o json` has every number.

## Install

You need Kubernetes 1.30 or later, and cluster-admin once, to install the namespace and admission policies. After
that, running sessions needs only the role in `rbac.yaml`. Check the node requirements below first.

**1. The plugin**, on each machine that runs sessions. With [Krew](https://krew.sigs.k8s.io/), add this repository
as a plugin index once, then install from it. `kubectl krew upgrade deadlines` gets later releases, once the
cluster-admin has added the new release's image digest (`docs/install.md`, step 4): until then its probes are refused.

```sh
kubectl krew index add deadlines https://github.com/shirzady1934/kubectl-deadlines.git
kubectl krew install deadlines/deadlines
kubectl deadlines version
```

Without Krew, pick a version from the
[releases](https://github.com/shirzady1934/kubectl-deadlines/releases) and your platform (`linux` or `darwin`, with
`amd64` or `arm64`). On Linux and macOS:

```sh
VERSION=v0.1.0 PLATFORM=linux_amd64
BASE=https://github.com/shirzady1934/kubectl-deadlines/releases/download/$VERSION
NAME=kubectl-deadlines_${VERSION}_${PLATFORM}
curl -fsSLO "$BASE/$NAME.tar.gz" &&
  curl -fsSL "$BASE/SHA256SUMS" | grep " $NAME.tar.gz\$" | sha256sum -c - &&
  tar -xzf "$NAME.tar.gz" &&
  sudo install "$NAME/kubectl-deadlines" /usr/local/bin/ &&
  kubectl deadlines version
```

Each step runs only if the one before it worked, so a failed download or checksum stops before `sudo`. The last
command prints the version and the probe image the plugin runs. On macOS, use `shasum -a 256 -c -` for
`sha256sum -c -`. Any directory on your `PATH` works; `kubectl` finds the plugin by its name.

On Windows, download `kubectl-deadlines_<version>_windows_amd64.tar.gz` and `SHA256SUMS`, compare
`certutil -hashfile <archive> SHA256` with its line in `SHA256SUMS`, unpack it with `tar -xzf <archive>`, and put
`kubectl-deadlines.exe` on your `PATH`. On macOS, an archive downloaded with a browser instead of `curl` is
quarantined: run `xattr -d com.apple.quarantine kubectl-deadlines` once.

**2. The cluster side**, once per cluster, as cluster-admin, with the same version as the plugin:

```sh
VERSION=v0.1.0
BASE=https://github.com/shirzady1934/kubectl-deadlines/releases/download/$VERSION
kubectl apply -f "$BASE/install.yaml"
kubectl apply -f "$BASE/rbac.yaml"
```

`install.yaml` creates the `kubectl-deadlines` namespace and two admission policies, which allow only this release's
probe image to run there; `rbac.yaml` creates the `kubectl-deadlines-user` roles. Then give the roles to the people
who will run sessions: set `GROUP` to their group instead of `your-group` (or use `--user=` instead of `--group=`).
Grant them only to people you would trust with node root on the observed nodes (`docs/rbac.md` says why):

```sh
GROUP=your-group
kubectl create clusterrolebinding kubectl-deadlines-user --clusterrole=kubectl-deadlines-user --group="$GROUP"
kubectl -n kube-node-lease create rolebinding kubectl-deadlines-user --role=kubectl-deadlines-user --group="$GROUP"
kubectl -n kubectl-deadlines create rolebinding kubectl-deadlines-user --role=kubectl-deadlines-user --group="$GROUP"
```

**3. A first session:**

```sh
kubectl deadlines observe -n my-namespace --for 5m
```

It prints the plan (which nodes get a probe, and what leaves them) and asks before it starts. The probe image is
pulled from ghcr.io, by the digest `kubectl deadlines version` prints. If your nodes pull from a mirror, copy the
whole multi-platform image with a tool that keeps its digest, such as `crane copy` or `skopeo copy --all
--preserve-digests`, and pass it as `--image <mirror>/kubectl-deadlines-probe@sha256:<that digest>`: `install.yaml`
already allows that digest. `docker pull` and `docker push` copy one platform only, under another digest, which
`install.yaml` does not allow.

Upgrades, mutating webhooks and other namespaces: `docs/install.md`.

**Uninstall**, with the version that was installed: first the finished probe Jobs of every machine, then what the
install created. Deleting the `kubectl-deadlines` namespace also stops any running probe and removes the role binding
in it.

```sh
VERSION=v0.1.0
BASE=https://github.com/shirzady1934/kubectl-deadlines/releases/download/$VERSION
kubectl deadlines cleanup --all
kubectl delete -f "$BASE/rbac.yaml" -f "$BASE/install.yaml"
kubectl delete clusterrolebinding kubectl-deadlines-user
kubectl -n kube-node-lease delete rolebinding kubectl-deadlines-user
```

## Commands

| Command | Writes to the cluster |
|---|---|
| `observe -n ns… \| -A [-l sel] [--for 10m] [--port p]… [--yes]` | one probe Job per node that runs an observed pod |
| `observe --from kd-<id>.kd` | nothing: rebuilds the report from the session file |
| `cleanup [--session id] [--all] [--dry-run]` | deletes finished probe Jobs (by default only this machine's) |

`-o table|json|dot` picks the report format. Ctrl-C ends a session early and still reports what arrived.

## Requirements

- Kubernetes ≥ 1.30 (Install above).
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
make generate
make build test check-bpf
make e2e-lite
make image
make dist VERSION=v1.2.3 PROBE_IMAGE=<ref@sha256:…>
```

`make generate` runs bpf2go and needs clang. `make e2e-lite` runs the probe against real traffic on this machine's
kernel, in a privileged container. `make dist` writes the release archives and `install.yaml`, as the release
workflow does.

Pushing a `v*` tag runs `.github/workflows/ci.yml` on it, and when that passes, `.github/workflows/release.yml`: the
probe image for linux/amd64 and linux/arm64 on ghcr.io, then the GitHub release, which includes the Krew manifest
`deadlines.yaml`. Copy that file to `plugins/deadlines.yaml` and commit it: Krew users get the release from there.

## License

GPL-3.0-or-later. The vendored libbpf headers in `bpf/include` are LGPL-2.1 OR BSD-2-Clause.
