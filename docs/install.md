# Install

1. As cluster-admin, with the plugin:

   ```sh
   kubectl deadlines install --bind-group <the group that runs sessions>
   ```

   It applies the manifests built into the plugin (`deploy/install.yaml` with this release's probe image digest, and
   `deploy/rbac.yaml`) with server-side apply, and adds the group (or users, with `--bind-user`) to the bindings of the
   `kubectl-deadlines-user` roles; earlier groups keep their access. `--print` writes the manifests instead, for review
   or GitOps; the release's `install.yaml` and `rbac.yaml` are the same files. Use either `install` or GitOps, not both:
   each takes over the fields the other set. The digest goes in the `kubectl-deadlines-digests` ConfigMap, under a key
   named after the release.

   It creates the tool namespace at Pod Security `privileged`, and two ValidatingAdmissionPolicies (Kubernetes ≥ 1.30):

   - `kubectl-deadlines-probe-create` admits a pod in the tool namespace only when it is exactly the probe pod
     (one container, the fixed command, an allowed digest, capabilities `BPF` and `PERFMON` only, a read-only
     `/sys/fs/cgroup`, no token, no host namespaces). Without the ConfigMap it denies every create.
   - `kubectl-deadlines-probe-update` has no parameters, so rotating or deleting the ConfigMap never blocks the Job
     controller's finalizer patch; it denies any change to a probe pod's spec and any ephemeral container.

2. Exclude the tool namespace from mutating webhooks that edit pod specs on UPDATE: the update policy would deny their
   changes, and with them the Job controller's finalizer removal. Preflight cannot detect this.

3. To use another namespace name, replace `kubectl-deadlines` as a namespace everywhere in `deploy/install.yaml` and
   `deploy/rbac.yaml`, apply them by hand (`install` uses `kubectl-deadlines` only), and pass `--tool-namespace`.

4. Upgrade: run the new plugin's `kubectl deadlines install` before its first session. Each release applies its
   digest key with a field manager of its own, so the new digest is added next to the old one and plugins not yet
   upgraded keep working; a running probe is never affected by a ConfigMap change. An older plugin's install refuses
   while a newer release is installed (it would roll the policies back), unless `--allow-downgrade`. Once every plugin
   is upgraded, the old key can go:

   ```sh
   kubectl -n kubectl-deadlines patch configmap kubectl-deadlines-digests --type json \
     -p '[{"op":"remove","path":"/data/v1.2.3"}]'
   ```

   With the release files instead (GitOps), don't `kubectl apply` the new `install.yaml` over the old one:
   client-side apply would delete the old key, which its last applied version had. Add the new key instead:

   ```sh
   kubectl -n kubectl-deadlines patch configmap kubectl-deadlines-digests --type merge \
     -p '{"data":{"v1.2.4":"sha256:…"}}'
   ```

5. Uninstall: `kubectl deadlines cleanup --all`, then `kubectl deadlines uninstall`, which deletes the namespace (and
   any running probe), the policies, the roles and their bindings: the objects this release's install makes. Run it
   with the newest plugin; an object only an older release made (none so far) stays.

`hack/vapcheck` checks the policies against a live API server: it creates the probe pod and variants of it that must be denied, and
patches the admitted pod (labels and finalizers must pass, spec changes and ephemeral containers must not).
