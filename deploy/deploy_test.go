// SPDX-License-Identifier: GPL-3.0-or-later

package deploy

import (
	"bytes"
	"strings"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
	"sigs.k8s.io/yaml"
)

const d = "sha256:1111111111111111111111111111111111111111111111111111111111111111"

func TestInstallYAML(t *testing.T) {
	out, err := InstallYAML("v1.2.3", d)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(out, []byte(`  v1.2.3: "`+d+`"`)) || bytes.Contains(out, []byte("REPLACE_WITH")) {
		t.Fatalf("the digest line was not filled in:\n%s", out)
	}
	for _, c := range []struct{ version, digest, err string }{
		{"v1.2.3", "sha256:abc", "not an image digest"},
		{"v1 2", d, "not a ConfigMap key"},
	} {
		if _, err := InstallYAML(c.version, c.digest); err == nil || !strings.Contains(err.Error(), c.err) {
			t.Errorf("InstallYAML(%q, %q): got %v, want %q", c.version, c.digest, err, c.err)
		}
	}
}

func TestBindings(t *testing.T) {
	subjects := []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: "Group", Name: `team "a": b`}}
	docs := bytes.Split(Bindings(subjects), []byte("---\n"))
	if len(docs) != 3 {
		t.Fatalf("got %d documents, want 3", len(docs))
	}
	for i, want := range []struct{ kind, ns, roleKind string }{
		{"ClusterRoleBinding", "", "ClusterRole"},
		{"RoleBinding", "kube-node-lease", "Role"},
		{"RoleBinding", Namespace, "Role"},
	} {
		var b rbacv1.RoleBinding // both kinds decode into its fields
		var tm struct{ Kind string }
		if err := yaml.Unmarshal(docs[i], &b); err != nil {
			t.Fatal(err)
		}
		if err := yaml.Unmarshal(docs[i], &tm); err != nil {
			t.Fatal(err)
		}
		if tm.Kind != want.kind || b.Namespace != want.ns || b.Name != Role || b.RoleRef.Kind != want.roleKind ||
			b.RoleRef.Name != Role || len(b.Subjects) != 1 || b.Subjects[0].Name != `team "a": b` {
			t.Errorf("document %d: %s %+v", i, tm.Kind, b)
		}
	}
	if bytes.Contains(Bindings(nil), []byte("subjects")) {
		t.Error("bindings without subjects must not list any")
	}
}

func TestUninstallYAML(t *testing.T) {
	// Every kind install makes, by name.
	u := string(UninstallYAML())
	for _, s := range []string{"kind: Namespace", "kind: ConfigMap", "kind: ValidatingAdmissionPolicy\n",
		"kind: ValidatingAdmissionPolicyBinding", "kind: ClusterRole\n", "kind: Role\n", "kind: ClusterRoleBinding",
		"kind: RoleBinding"} {
		if !strings.Contains(u, s) {
			t.Errorf("UninstallYAML has no %q", strings.TrimSpace(s))
		}
	}
}

func TestRBACYAMLIsACopy(t *testing.T) {
	b := RBACYAML()
	b[0] = 'X'
	if RBACYAML()[0] == 'X' {
		t.Fatal("RBACYAML must return a copy")
	}
}
