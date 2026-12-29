// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/kubernetes"

	"github.com/shirzady1934/kubectl-deadlines/deploy"
	"github.com/shirzady1934/kubectl-deadlines/internal/cluster"
)

// installDigest is the probe image digest install allows: this release's
// (the plugin's default image). A mirror copied with the digest kept needs no
// other; a dev build without a default takes --image's.
func installDigest(g *globals) (string, error) {
	_, def, hasDef := strings.Cut(defaultImage, "@")
	_, given, hasGiven := strings.Cut(g.image, "@")
	switch {
	case hasDef && hasGiven && given != def:
		return "", fmt.Errorf("--image has digest %s, but this release's probe is %s: install allows this release's "+
			"image only (a mirror must keep its digest: README, Install)", given, def)
	case hasDef:
		return def, nil
	case hasGiven:
		return given, nil
	}
	return "", fmt.Errorf("this build has no default probe image: pass --image ref@sha256:…")
}

// subjects is the bindings' existing subjects (read with cs, unless nil) with
// groups and users added: install adds to whom the roles are bound, never
// removes.
func subjects(ctx context.Context, cs kubernetes.Interface, groups, users []string) ([]rbacv1.Subject, error) {
	var out []rbacv1.Subject
	if cs != nil {
		b, err := cs.RbacV1().ClusterRoleBindings().Get(ctx, deploy.Role, metav1.GetOptions{})
		switch {
		case err == nil:
			out = b.Subjects
		case !apierrors.IsNotFound(err):
			return nil, fmt.Errorf("read the existing bindings: %w", err)
		}
	}
	add := func(kind, name string) {
		s := rbacv1.Subject{APIGroup: rbacv1.GroupName, Kind: kind, Name: name}
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	for _, g := range groups {
		add("Group", g)
	}
	for _, u := range users {
		add("User", u)
	}
	return out, nil
}

// semverRe matches a release version, v<major>.<minor>.<patch>; a
// pre-release suffix is ignored.
var semverRe = regexp.MustCompile(`^v(\d+)\.(\d+)\.(\d+)`)

// newerThan says whether release a is newer than b; a version that is not a
// release (dev) is never newer and never older.
func newerThan(a, b string) bool {
	ma, mb := semverRe.FindStringSubmatch(a), semverRe.FindStringSubmatch(b)
	if ma == nil || mb == nil {
		return false
	}
	for i := 1; i <= 3; i++ {
		// Digits by the regexp: Atoi fails only past int's range, which no
		// release reaches.
		x, _ := strconv.Atoi(ma[i])
		y, _ := strconv.Atoi(mb[i])
		if x != y {
			return x > y
		}
	}
	return false
}

// newerRelease is the newest release in the digest ConfigMap that is newer
// than this plugin's, or "".
func newerRelease(ctx context.Context, cs kubernetes.Interface) (string, error) {
	cm, err := cs.CoreV1().ConfigMaps(deploy.Namespace).Get(ctx, deploy.DigestsConfigMap, metav1.GetOptions{})
	switch {
	case apierrors.IsNotFound(err):
		return "", nil
	case err != nil:
		return "", fmt.Errorf("read the installed releases: %w", err)
	}
	newest := ""
	for k := range cm.Data {
		if newerThan(k, version) && (newest == "" || newerThan(k, newest)) {
			newest = k
		}
	}
	return newest, nil
}

func installCmd(g *globals) *cobra.Command {
	var groups, users []string
	var printOnly, dry, allowDowngrade bool
	c := &cobra.Command{
		Use:   "install",
		Short: "Install the cluster side (namespace, admission policies, roles) as cluster-admin",
		Long: `Applies the tool namespace, its two admission policies allowing this release's probe image, and the
kubectl-deadlines-user roles (docs/install.md, docs/rbac.md), with server-side apply. Run it again after an upgrade:
the new release's image digest is added next to the earlier ones, which stay allowed until uninstall.
--bind-group and --bind-user add to whom the roles are bound; grant them only to people you would trust with root on
the observed nodes. Use either install or the release's install.yaml and rbac.yaml (GitOps), not both: each takes
the fields the other set.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if g.toolNS != deploy.Namespace {
				return fmt.Errorf("install uses the namespace %s; for --tool-namespace %s, edit deploy/install.yaml and "+
					"deploy/rbac.yaml by hand (docs/install.md)", deploy.Namespace, g.toolNS)
			}
			digest, err := installDigest(g)
			if err != nil {
				return err
			}
			install, err := deploy.InstallYAML(version, digest)
			if err != nil {
				return err
			}
			docs := [][]byte{install, deploy.RBACYAML()}
			if printOnly {
				// No cluster is read: --print works without a kubeconfig.
				if len(groups)+len(users) > 0 {
					subj, _ := subjects(cmd.Context(), nil, groups, users) // reads no cluster: no error
					docs = append(docs, deploy.Bindings(subj))
				}
				_, err := cmd.OutOrStdout().Write(bytes.Join(docs, []byte("\n---\n")))
				return err
			}
			rc, err := g.flags.ToRESTConfig()
			if err != nil {
				return err
			}
			cs, err := kubernetes.NewForConfig(rc)
			if err != nil {
				return err
			}
			if newer, err := newerRelease(cmd.Context(), cs); err != nil {
				return err
			} else if newer != "" && !allowDowngrade {
				return fmt.Errorf("release %s is installed, newer than this plugin's %s: installing would roll its policies "+
					"back; install with the newer plugin, or pass --allow-downgrade", newer, version)
			}
			if len(groups)+len(users) > 0 {
				subj, err := subjects(cmd.Context(), cs, groups, users)
				if err != nil {
					return err
				}
				docs = append(docs, deploy.Bindings(subj))
			}
			objs, err := cluster.Objects(bytes.Join(docs, []byte("\n---\n")))
			if err != nil {
				return err
			}
			// One manager for everything, so a later release can change or
			// drop a field; the release's digest key alone under a manager of
			// its own, so it stays when the next release adds its key.
			var items []cluster.Item
			for _, o := range objs {
				if o.GetKind() == "ConfigMap" && o.GetName() == deploy.DigestsConfigMap {
					// The key's own apply names the ConfigMap and the key, nothing else.
					key := &unstructured.Unstructured{Object: map[string]any{
						"apiVersion": "v1", "kind": "ConfigMap",
						"metadata": map[string]any{"name": o.GetName(), "namespace": o.GetNamespace()},
						"data":     map[string]any{version: o.Object["data"].(map[string]any)[version]},
					}}
					o.Object["data"] = map[string]any{}
					items = append(items, cluster.Item{Obj: o, Manager: "kubectl-deadlines"},
						cluster.Item{Obj: key, Manager: "kubectl-deadlines-" + version, Part: "key " + version})
					continue
				}
				items = append(items, cluster.Item{Obj: o, Manager: "kubectl-deadlines"})
			}
			done, err := cluster.Apply(cmd.Context(), rc, items, dry)
			for _, d := range done {
				fmt.Fprintln(cmd.OutOrStdout(), d)
			}
			return err
		},
	}
	c.Flags().StringArrayVar(&groups, "bind-group", nil, "also bind the kubectl-deadlines-user roles to this group (repeatable)")
	c.Flags().StringArrayVar(&users, "bind-user", nil, "also bind the kubectl-deadlines-user roles to this user (repeatable)")
	c.Flags().BoolVar(&printOnly, "print", false, "print the manifests instead of applying them")
	c.Flags().BoolVar(&dry, "dry-run", false, "send them to the API server as a dry run")
	c.Flags().BoolVar(&allowDowngrade, "allow-downgrade", false, "install even when a newer release is installed")
	c.MarkFlagsMutuallyExclusive("print", "dry-run")
	return c
}

func uninstallCmd(g *globals) *cobra.Command {
	var dry bool
	c := &cobra.Command{
		Use:   "uninstall",
		Short: "Remove the cluster side, with its probe Jobs and the role bindings",
		Long: `Deletes the tool namespace (with any probe Job in it), the admission policies, the roles and their
bindings. It deletes the objects this release's install makes; an object only an earlier release made stays.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if g.toolNS != deploy.Namespace {
				return fmt.Errorf("uninstall uses the namespace %s; for --tool-namespace %s, delete by hand", deploy.Namespace,
					g.toolNS)
			}
			objs, err := cluster.Objects(deploy.UninstallYAML())
			if err != nil {
				return err
			}
			rc, err := g.flags.ToRESTConfig()
			if err != nil {
				return err
			}
			done, err := cluster.Delete(cmd.Context(), rc, objs, dry)
			for _, d := range done {
				fmt.Fprintln(cmd.OutOrStdout(), d)
			}
			return err
		},
	}
	c.Flags().BoolVar(&dry, "dry-run", false, "send the deletions to the API server as a dry run")
	return c
}
