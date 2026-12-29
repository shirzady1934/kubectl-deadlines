# Install

1. Apply the release's `install.yaml` and `rbac.yaml` (the commands below are for the release files; from source they
   are `deploy/install.yaml`, with your image's digest put in first, and `deploy/rbac.yaml`, or the files `make dist`
   writes). The release's `install.yaml` allows its probe image digest in the `kubectl-deadlines-digests` ConfigMap,
   under a key named after the release:

   ```sh
   kubectl apply -f install.yaml
   kubectl apply -f rbac.yaml   # then bind the ClusterRole and Roles to the platform team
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

4. Upgrade: add the new release's digest as a second key, upgrade the plugin everywhere it is used, then remove the
   old key. A running probe is never affected by a ConfigMap change. Don't apply the new `install.yaml` for the first
   step: `kubectl apply` would also delete the old key, which its last applied version had, and plugins not yet
   upgraded could no longer create probes. Add the key with a patch (the release notes give the digest):

   ```sh
   kubectl -n kubectl-deadlines patch configmap kubectl-deadlines-digests --type merge \
     -p '{"data":{"v1.2.4":"sha256:…"}}'
   # after every plugin is upgraded:
   kubectl -n kubectl-deadlines patch configmap kubectl-deadlines-digests --type json \
     -p '[{"op":"remove","path":"/data/v1.2.3"}]'
   ```

   Apply the new `install.yaml` only when its release notes say the policies changed, after the old key is removed.

`hack/vapcheck` checks the policies against a live API server: it creates the probe pod and variants of it that must be denied, and
patches the admitted pod (labels and finalizers must pass, spec changes and ephemeral containers must not).
