// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

type plugin struct {
	Metadata struct{ Name string }
	Spec     struct {
		Version   string
		Platforms []struct {
			Selector struct {
				MatchLabels map[ /*label*/ string] /*value*/ string `json:"matchLabels"`
			}
			URI    string
			Sha256 string
			Files  []struct{ From, To string }
			Bin    string
		}
	}
}

func TestManifest(t *testing.T) {
	// Lines that are not CLI archives are skipped.
	const sums = "aaa  deadlines.yaml\n" +
		"111  install.yaml\n" +
		"222  kubectl-deadlines_v1.2.3_linux_amd64.tar.gz\n" +
		"333  kubectl-deadlines_v1.2.3_windows_amd64.tar.gz\n"
	for _, c := range []struct {
		name, version, sums, err string
	}{
		{"two archives", "v1.2.3", sums, ""},
		{"not semver", "ci", sums, "not v<major>.<minor>.<patch>"},
		{"archive of another version", "v1.2.4", sums, "is not of version v1.2.4"},
		{"no archives", "v1.2.3", "111  install.yaml\n", "no CLI archives"},
	} {
		t.Run(c.name, func(t *testing.T) {
			out, err := manifest(c.version, strings.NewReader(c.sums))
			if c.err != "" {
				if err == nil || !strings.Contains(err.Error(), c.err) {
					t.Fatalf("got error %v, want one with %q", err, c.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var p plugin
			if err := yaml.Unmarshal([]byte(out), &p); err != nil {
				t.Fatalf("not YAML: %v\n%s", err, out)
			}
			if p.Metadata.Name != "deadlines" || p.Spec.Version != "v1.2.3" || len(p.Spec.Platforms) != 2 {
				t.Fatalf("got %+v", p)
			}
			lin, win := p.Spec.Platforms[0], p.Spec.Platforms[1]
			if lin.Selector.MatchLabels["os"] != "linux" || lin.Sha256 != "222" || lin.Bin != "kubectl-deadlines" ||
				lin.URI != repo+"/releases/download/v1.2.3/kubectl-deadlines_v1.2.3_linux_amd64.tar.gz" ||
				lin.Files[0].From != "kubectl-deadlines_v1.2.3_linux_amd64/kubectl-deadlines" {
				t.Errorf("linux platform: %+v", lin)
			}
			if win.Selector.MatchLabels["os"] != "windows" || win.Sha256 != "333" || win.Bin != "kubectl-deadlines.exe" ||
				win.Files[0].From != "kubectl-deadlines_v1.2.3_windows_amd64/kubectl-deadlines.exe" {
				t.Errorf("windows platform: %+v", win)
			}
		})
	}
}
