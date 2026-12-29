# Permissions

`deploy/rbac.yaml` holds what a user of `kubectl deadlines observe` needs. Bind it to the platform team only.

| Where | What | Why |
|---|---|---|
| cluster | get, list, watch Pods, Services, Nodes, Namespaces, EndpointSlices, ServiceCIDRs | resolve the observed pods and build the identity timeline (which address belonged to whom, and when) |
| `kube-node-lease` | get, list, watch Leases | estimate each node's clock skew from its kubelet's renewals |
| tool namespace | create Pods (the server-side dry run in preflight), get and list Pods | preflight; following each probe pod's state |
| tool namespace | create, get, list, watch, delete Jobs; get `pods/log`; list events | run the probes and read their output |

Together these reveal traffic metadata (peer addresses, ports and timings, never payload) of every workload on the
observed nodes.

Never grant, to anyone not trusted with node root:

- `pods/exec` or `pods/attach` in the tool namespace: the probe runs as root with `CAP_BPF` and `CAP_PERFMON`;
- updates of pods in the tool namespace: a label edit releases a pod from its Job's selector, and with it the Job's
  `activeDeadlineSeconds` backstop;
- writes to the `kubectl-deadlines-digests` ConfigMap: it decides which image may run privileged on every node.

The admission policies in `deploy/install.yaml` are what make the tool namespace's Pod Security level
(`privileged`) safe: they admit only the exact probe pod, from an allowed digest, and deny any later change to its
spec and any ephemeral container. RBAC cannot restrict a create to a dry run; the policy is what makes a real create
in that namespace harmless.
