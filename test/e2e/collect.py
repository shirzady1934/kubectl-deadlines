# SPDX-License-Identifier: GPL-3.0-or-later
"""Prints {deployment: [last measurement line of each pod]} for a namespace (kubectl from $PATH)."""

import json
import subprocess
import sys

ns = sys.argv[1]
pods = json.loads(subprocess.check_output(["kubectl", "-n", ns, "get", "pods", "-o", "json"]))["items"]
out = {}
for p in pods:
    app = p["metadata"]["labels"].get("app")
    logs = subprocess.run(["kubectl", "-n", ns, "logs", p["metadata"]["name"], "--tail=20"], capture_output=True,
                          text=True).stdout
    last = [line for line in logs.splitlines() if line.startswith("{")]
    if app and last:
        out.setdefault(app, []).append(json.loads(last[-1]))
json.dump(out, sys.stdout, indent=1)
