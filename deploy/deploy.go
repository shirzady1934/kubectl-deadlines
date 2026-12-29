// SPDX-License-Identifier: GPL-3.0-or-later

// Package deploy is the cluster side of the tool, built into the plugin:
// the tool namespace and its admission policies (install.yaml), the roles of
// the people who run sessions (rbac.yaml), and bindings of those roles.
package deploy

import (
	"bytes"
	_ "embed"
	"fmt"
	"regexp"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/yaml"
)

//go:embed install.yaml
var install []byte

//go:embed rbac.yaml
var rbac []byte

const (
	// Namespace is the tool namespace install.yaml makes.
	Namespace = "kubectl-deadlines"
	// DigestsConfigMap holds the allowed probe image digests, one key per
	// release.
	DigestsConfigMap = "kubectl-deadlines-digests"
	// Role names the ClusterRole and Roles of rbac.yaml and their bindings.
	Role = "kubectl-deadlines-user"
)

// placeholder is install.yaml's digest line, which a release fills in.
var placeholder = []byte(`  current: "sha256:REPLACE_WITH_THE_RELEASE_DIGEST"`)

// key is a valid ConfigMap key: a release version such as v1.2.3, or dev.
var key = regexp.MustCompile(`^[-._a-zA-Z0-9]+$`)

// digest is an image digest.
var digest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// InstallYAML is install.yaml allowing the probe image digest d under the
// key version: the file of a release.
func InstallYAML(version, d string) ([]byte, error) {
	if !key.MatchString(version) {
		return nil, fmt.Errorf("version %q is not a ConfigMap key", version)
	}
	if !digest.MatchString(d) {
		return nil, fmt.Errorf("%q is not an image digest (sha256:<64 hex>)", d)
	}
	if bytes.Count(install, placeholder) != 1 {
		return nil, fmt.Errorf("install.yaml has no digest placeholder line")
	}
	return bytes.Replace(install, placeholder, fmt.Appendf(nil, "  %s: %q", version, d), 1), nil
}

// RBACYAML is rbac.yaml.
func RBACYAML() []byte { return bytes.Clone(rbac) }

// Bindings binds the roles of rbac.yaml to subjects: the ClusterRoleBinding
// and the RoleBindings in kube-node-lease and the tool namespace, as YAML.
// With no subjects they carry only their names (what uninstall deletes).
func Bindings(subjects []rbacv1.Subject) []byte {
	ref := func(kind string) rbacv1.RoleRef {
		return rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: kind, Name: Role}
	}
	objs := []any{&rbacv1.ClusterRoleBinding{
		TypeMeta:   metav1.TypeMeta{APIVersion: "rbac.authorization.k8s.io/v1", Kind: "ClusterRoleBinding"},
		ObjectMeta: metav1.ObjectMeta{Name: Role},
		RoleRef:    ref("ClusterRole"), Subjects: subjects,
	}}
	for _, ns := range []string{"kube-node-lease", Namespace} {
		objs = append(objs, &rbacv1.RoleBinding{
			TypeMeta:   metav1.TypeMeta{APIVersion: "rbac.authorization.k8s.io/v1", Kind: "RoleBinding"},
			ObjectMeta: metav1.ObjectMeta{Name: Role, Namespace: ns},
			RoleRef:    ref("Role"), Subjects: subjects,
		})
	}
	var docs [][]byte
	for _, o := range objs {
		b, err := yaml.Marshal(o)
		if err != nil {
			panic(err) // a fixed struct always marshals
		}
		docs = append(docs, b)
	}
	return bytes.Join(docs, []byte("---\n"))
}

// UninstallYAML lists every object install makes, by name: what uninstall
// deletes.
func UninstallYAML() []byte {
	return bytes.Join([][]byte{install, rbac, Bindings(nil)}, []byte("\n---\n"))
}
