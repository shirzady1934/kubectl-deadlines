# Install

1. Put the release's probe image digest in `deploy/install.yaml` (the `kubectl-deadlines-digests` ConfigMap; one key
   per allowed digest, two during an upgrade), then apply it:

   ```sh
   kubectl apply -f deploy/install.yaml
   kubectl apply -f deploy/rbac.yaml   # then bind the ClusterRole and Roles to the platform team
   ```

   It creates the tool namespace at Pod Security `privileged`, and two ValidatingAdmissionPolicies (Kubernetes ≥ 1.30):

   - `kubectl-deadlines-probe-create` admits a pod in the tool namespace only when it is exactly the probe pod
     (one container, the fixed command, an allowed digest, capabilities `BPF` and `PERFMON` only, a read-only
     `/sys/fs/cgroup`, no token, no host namespaces). Without the ConfigMap it denies every create.
   - `kubectl-deadlines-probe-update` has no parameters, so rotating or deleting the ConfigMap never blocks the Job
     controller's finalizer patch; it denies any change to a probe pod's spec and any ephemeral container.

2. Exclude the tool namespace from mutating webhooks that edit pod specs on UPDATE: the update policy would deny their
   changes, and with them the Job controller's finalizer removal. Preflight cannot detect this.

3. To use another namespace name, replace `kubectl-deadlines` as a namespace everywhere in `deploy/install.yaml` and
   `deploy/rbac.yaml`, and pass `--tool-namespace`.

4. Upgrade: add the new digest as a second key, upgrade the plugin, then remove the old key. A running probe is never
   affected by a ConfigMap change.

`hack/vapcheck` checks the policies against a live API server: it creates the probe pod and variants of it that must be denied, and
patches the admitted pod (labels and finalizers must pass, spec changes and ephemeral containers must not).
