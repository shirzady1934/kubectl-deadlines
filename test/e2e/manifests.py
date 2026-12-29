# SPDX-License-Identifier: GPL-3.0-or-later
"""Prints the ground-truth workloads of the kind e2e run as YAML.

usage: manifests.py <scenario> <namespace> <registry>
scenario "shop" plants the findings, "ctrl" is the correctly configured control; "mesh" is the shop chain alone (for
the Istio and Cilium runs). Every planted value is also written to the ground-truth JSON the checker reads
(manifests.py truth)."""

import json
import sys

# What each caller is configured with; the checker compares the report with it.
TRUTH = {
    "shop": {
        "timeouts": {
            "frontend→checkout:80": 250, "checkout→payments:80": 400, "py-caller→inventory:8080": 300,
            "java-caller→catalog:8080": 200, "search-light→search:8080": 150, "tls-caller→secure:443": 150,
            "nginx-caller→nginx:8080": 300, "retry-caller→ledger:8080": 200,
        },
        "inversions": ["frontend→checkout:80", "checkout→payments:80", "py-caller→inventory:8080",
                       "java-caller→catalog:8080", "search-light→search:8080", "tls-caller→secure:443",
                       "nginx-caller→nginx:8080", "retry-caller→ledger:8080"],
        "no_timeout": ["search-heavy→search:8080", "pg-caller→pg:5432"],
        # PostgreSQL is measured as plain request/response, but statement_timeout cancels on the server and libpq
        # closes with a 5-byte Terminate: no abandonment, no caller-left.
        "no_caller_left": ["pg-caller→pg:5432"],
        "budget": [["frontend→checkout:80", "checkout→payments:80"]],
        "keeps_working": ["frontend→checkout:80", "checkout→payments:80", "py-caller→inventory:8080",
                          "tls-caller→secure:443", "retry-caller→ledger:8080"],
        "stops": ["java-caller→catalog:8080", "nginx-caller→nginx:8080"],
        "not_covered": {"grpc-caller→grpc:9090": "http2", "tls-h2-caller→secure-h2:9443": "alpn"},
        # Plaintext HTTP/1.1 edges: their keep-alive connections are older than the probe, and must be decided at a
        # request line, not left unknown.
        "measured": ["frontend→checkout:80", "checkout→payments:80", "py-caller→inventory:8080",
                     "java-caller→catalog:8080", "search-light→search:8080", "search-heavy→search:8080",
                     "nginx-caller→nginx:8080", "retry-caller→ledger:8080"],
        # Callees with one caller (payments has two in this scenario: checkout and nginx).
        "callee_stats": {"checkout": "checkout:80", "inventory": "inventory:8080",
                         "catalog": "catalog:8080", "secure": "secure:443", "ledger": "ledger:8080"},
    },
    "ctrl": {
        "timeouts": {"frontend→checkout:80": 1000, "checkout→payments:80": 300},
        "inversions": [],
        "no_inversion": ["frontend→checkout:80", "checkout→payments:80"],
        "measured": ["frontend→checkout:80", "checkout→payments:80"],
        "budget": [],
        "callee_stats": {"checkout": "checkout:80", "payments": "payments:80"},
    },
}
TRUTH["mesh"] = {
    "timeouts": {"frontend→checkout:80": 250, "checkout→payments:80": 400},
    "inversions": ["frontend→checkout:80", "checkout→payments:80"],
    "budget": [["frontend→checkout:80", "checkout→payments:80"]],
    "keeps_working": ["frontend→checkout:80", "checkout→payments:80"],
    "callee_stats": {"checkout": "checkout:80", "payments": "payments:80"},
}


def deploy(name, image, args, port=None, replicas=1, svc_port=None, command=None, extra=None):
    c = {"name": "app", "image": image, "args": args, "resources": {"requests": {"cpu": "20m", "memory": "32Mi"}}}
    if command:
        c["command"] = command
    if port:
        c["ports"] = [{"containerPort": port, "protocol": "TCP"}]
    if extra:
        c.update(extra.get("container", {}))
    spec = {"containers": [c], "terminationGracePeriodSeconds": 1}
    if extra:
        spec.update(extra.get("pod", {}))
    out = [{
        "apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": name, "labels": {"app": name}},
        "spec": {"replicas": replicas, "selector": {"matchLabels": {"app": name}},
                 "template": {"metadata": {"labels": {"app": name}}, "spec": spec}},
    }]
    if port:
        out.append({"apiVersion": "v1", "kind": "Service", "metadata": {"name": name},
                    "spec": {"selector": {"app": name},
                             "ports": [{"name": "p", "port": svc_port or port, "targetPort": port}]}})
    return out


def shop(r, chain_only=False):
    go, py, java = f"{r}/e2e-go:2", f"{r}/e2e-py:1", f"{r}/e2e-java:1"
    o = []
    # Chain: frontend (250 ms) → checkout → payments (400 ms): a budget violation, two inversions.
    o += deploy("payments", go, ["server", "-mode", "keep", "-median", "120ms", "-sigma", "0.25", "-tail", "0.08",
                                 "-tail-min", "300ms", "-tail-max", "700ms"], 8080, 2, 80)
    o += deploy("checkout", go, ["server", "-mode", "keep", "-upstream", "http://payments/", "-upstream-timeout",
                                 "400ms", "-median", "5ms", "-sigma", "0.2"], 8080, 2, 80)
    o += deploy("frontend", go, ["client", "-target", "http://checkout/", "-rate", "40", "-timeout", "250ms"])
    if chain_only:
        return o
    # Python caller and callee (keeps working).
    o += deploy("inventory", py, ["server", "--median", "100", "--sigma", "0.3", "--tail", "0.10",
                                  "--tail-min", "350", "--tail-max", "600"], 8080, 2)
    o += deploy("py-caller", py, ["client", "--target", "http://inventory:8080/", "--rate", "20", "--timeout", "0.3"])
    # Java (OkHttp) caller, Go callee that stops when its caller leaves.
    o += deploy("catalog", go, ["server", "-mode", "stop", "-median", "80ms", "-sigma", "0.3", "-tail", "0.10",
                                "-tail-min", "250ms", "-tail-max", "500ms"], 8080, 2)
    o += deploy("java-caller", java, ["http://catalog:8080/", "20", "200"],
                extra={"container": {"resources": {"requests": {"cpu": "50m", "memory": "128Mi"}}}})
    # One callee, two callers: heavy and fast with a long timeout, light and slow with a short one.
    o += deploy("search", go, ["server", "-mode", "keep", "-median", "20ms", "-sigma", "0.3"], 8080, 2)
    o += deploy("search-heavy", go, ["client", "-target", "http://search:8080/", "-rate", "80", "-timeout", "2s"])
    o += deploy("search-light", go, ["client", "-target", "http://search:8080/?med=140&sigma=0.15", "-rate", "5",
                                     "-timeout", "150ms"])
    # TLS over HTTP/1.1 (covered) and with h2 in ALPN (not covered).
    o += deploy("secure", go, ["server", "-tls", "-listen", ":8443", "-mode", "keep", "-median", "60ms", "-tail", "0.1",
                               "-tail-min", "200ms", "-tail-max", "400ms"], 8443, 1, 443)
    o += deploy("tls-caller", go, ["client", "-target", "https://secure/", "-rate", "20", "-timeout", "150ms"])
    o += deploy("secure-h2", go, ["server", "-tls", "-h2", "-listen", ":9443", "-median", "30ms"], 9443, 1)
    o += deploy("tls-h2-caller", go, ["client", "-h2", "-target", "https://secure-h2:9443/", "-rate", "10",
                                      "-timeout", "150ms", "-reconnect", "20s"])
    # nginx in front of payments: closes its upstream when its caller leaves.
    o += [{"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "nginx-conf"}, "data": {"nginx.conf": NGINX}}]
    o += deploy("nginx", f"{r}/nginx:1", ["-c", "/conf/nginx.conf", "-e", "/dev/stderr"], 8080, 1,
                command=["/usr/bin/nginx"],
                extra={"container": {"volumeMounts": [{"name": "conf", "mountPath": "/conf"},
                                                      {"name": "tmp", "mountPath": "/tmp"}],
                                     "securityContext": {"runAsUser": 101}},
                       "pod": {"volumes": [{"name": "conf", "configMap": {"name": "nginx-conf"}},
                                           {"name": "tmp", "emptyDir": {}}]}})
    o += deploy("nginx-caller", go, ["client", "-target", "http://nginx:8080/", "-rate", "20", "-timeout", "300ms"])
    # A caller that retries twice after a timeout.
    o += deploy("ledger", go, ["server", "-mode", "keep", "-median", "100ms", "-sigma", "0.3", "-tail", "0.1",
                               "-tail-min", "250ms", "-tail-max", "500ms"], 8080, 1)
    o += deploy("retry-caller", go, ["client", "-target", "http://ledger:8080/", "-rate", "10", "-timeout", "200ms",
                                     "-retries", "2"])
    # Not covered: gRPC (HTTP/2) and PostgreSQL with statement_timeout.
    o += deploy("grpc", go, ["grpc-server", "-listen", ":9090", "-median", "50ms"], 9090, 1)
    o += deploy("grpc-caller", go, ["grpc-client", "-target", "grpc:9090", "-rate", "20", "-timeout", "60ms",
                                     "-reconnect", "20s"])
    pg = f"{r}/postgres:17"
    o += deploy("pg", pg, ["-c", PG_SERVER], 5432, 1, command=["/bin/sh"],
                extra={"container": {"volumeMounts": [{"name": "tmp", "mountPath": "/tmp"}]},
                       "pod": {"volumes": [{"name": "tmp", "emptyDir": {}}]}})
    o += deploy("pg-caller", pg, ["-c", PG_CLIENT], command=["/bin/sh"])
    return o


def ctrl(r):
    go = f"{r}/e2e-go:2"
    o = []
    o += deploy("payments", go, ["server", "-mode", "keep", "-median", "60ms", "-sigma", "0.25", "-tail", "0.005",
                                 "-tail-min", "500ms", "-tail-max", "800ms"], 8080, 2, 80)
    o += deploy("checkout", go, ["server", "-mode", "keep", "-upstream", "http://payments/", "-upstream-timeout",
                                 "300ms", "-median", "5ms", "-sigma", "0.2", "-tail", "0.005", "-tail-min", "1200ms",
                                 "-tail-max", "1500ms"], 8080, 2, 80)
    o += deploy("frontend", go, ["client", "-target", "http://checkout/", "-rate", "40", "-timeout", "1s"])
    return o


NGINX = """worker_processes 1;
daemon off;
pid /tmp/nginx.pid;
events { worker_connections 4096; }
http {
  access_log off;
  client_body_temp_path /tmp/body; proxy_temp_path /tmp/proxy; fastcgi_temp_path /tmp/fcgi;
  upstream payments { server payments:80; keepalive 64; }
  server {
    listen 8080;
    location / {
      proxy_pass http://payments;
      proxy_http_version 1.1;
      proxy_set_header Connection "";
      proxy_read_timeout 1s;
    }
  }
}
"""

PG_SERVER = r"""set -e
export PATH=/usr/lib/postgresql/17/bin:$PATH
initdb -D /tmp/pg -A trust -U postgres >/dev/null
echo "host all all 0.0.0.0/0 trust" >> /tmp/pg/pg_hba.conf
exec postgres -D /tmp/pg -c listen_addresses='*' -c max_connections=200 -c unix_socket_directories=/tmp
"""

PG_CLIENT = r"""until psql -h pg -U postgres -c 'select 1' >/dev/null 2>&1; do sleep 1; done
while true; do
  for i in 1 2 3 4 5; do
    psql -h pg -U postgres -qAt -c "set statement_timeout = 100; select pg_sleep(random() * 0.2)" >/dev/null 2>&1 &
  done
  sleep 1
done
"""


def main():
    if sys.argv[1] == "truth":
        json.dump(TRUTH, sys.stdout, ensure_ascii=False, indent=1)
        return
    scenario, ns, reg = sys.argv[1:4]
    objs = {"shop": lambda: shop(reg), "ctrl": lambda: ctrl(reg), "mesh": lambda: shop(reg, chain_only=True)}[scenario]()
    docs = [{"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": ns}}]
    for o in objs:
        o["metadata"]["namespace"] = ns
        docs.append(o)
    # JSON is valid YAML; one document per object.
    print("\n---\n".join(json.dumps(d) for d in docs))


if __name__ == "__main__":
    main()
