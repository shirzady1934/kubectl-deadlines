# kind e2e

Ground truth for `kubectl deadlines observe` on a real cluster: workloads with planted timeouts, latencies and
behaviour on disconnect, a checker that compares the report with them and with each workload's own measurements,
and a lifecycle script for the probe Jobs and the admission policies.

| File | What |
|---|---|
| `app/` | Go HTTP and gRPC servers with a planted latency (lognormal body, uniform tail), keep or stop on disconnect, an optional upstream call; open-loop callers with a timeout, retries, reconnects |
| `py/e2e.py` | Python server that keeps working, and a keep-alive caller with a read timeout (stdlib only) |
| `java/Caller.java` | OkHttp caller with a call timeout |
| `manifests.py` | the scenarios (`shop`, `ctrl`, `mesh`) as YAML, and the ground truth (`manifests.py truth`) |
| `collect.py` | each pod's last self-measurement line |
| `check.py` | report against ground truth: timeouts within max(5%, 5 ms), every planted inversion and budget violation, nothing unplanted, caller-left verdicts, coverage, plaintext HTTP/1.1 edges measured although their connections are older than the probe, p50 within 10% of the caller's and the callee's own |
| `lifecycle.sh` | Ctrl-C, a second Ctrl-C, a killed CLI and `cleanup`, digest rotation and ConfigMap deletion mid-run, TTL, RBAC as a `deploy/rbac.yaml` user |

Every caller and server prints its own percentiles every 10 s; restart the workloads before a session so their
counts cover about the same window.

```sh
# A local registry the nodes pull from (containerd certs.d), the probe image by digest:
docker build -t localhost:5002/kubectl-deadlines-probe:e2e . && docker push localhost:5002/kubectl-deadlines-probe:e2e
for k in go py java; do docker build -f test/e2e/$k.Dockerfile -t localhost:5002/e2e-$k:1 test/e2e && docker push localhost:5002/e2e-$k:1; done
# Install deploy/install.yaml with that digest and deploy/rbac.yaml, then:
python3 test/e2e/manifests.py shop shop localhost:5002 | kubectl apply -f -
python3 test/e2e/manifests.py ctrl ctrl localhost:5002 | kubectl apply -f -
kubectl deadlines observe -n shop --for 8m --yes --image <ref@sha256:…> -o json > shop.json
(cd test/e2e && python3 collect.py shop > apps.json && python3 check.py shop shop ../../shop.json apps.json)
test/e2e/lifecycle.sh bin/kubectl-deadlines <ref@sha256:…> <another allowed digest> ctrl <rbac user kubeconfig>
```

Run it on a host with idle CPU. On a saturated one (load far above the core count), the callers' own timers fire
late and spread out, so `check.py` fails on what is really the callers' behaviour: the apps' own `timeout` p50 and p99
show it.

The nodes share the host's kernel: every probe on it, and every other tool's fentry/fexit program, counts toward the
kernel's 38 programs per function (see docs/design.md, Support floor). Two sessions on a three-node kind cluster take
eight of them on `tcp_sendmsg_locked`.
