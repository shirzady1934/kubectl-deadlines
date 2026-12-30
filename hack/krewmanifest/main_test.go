// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"fmt"
	"os"
	"regexp"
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

// sumsFor is a SHA256SUMS of version's archives for platforms ("os/arch"),
// with install.yaml in it too, which is no archive.
func sumsFor(version string, platforms []string) string {
	var b strings.Builder
	b.WriteString("aaa  install.yaml\n")
	for i, p := range platforms {
		fmt.Fprintf(&b, "ab%062x  kubectl-deadlines_%s_%s.tar.gz\n", i+1, version, strings.ReplaceAll(p, "/", "_"))
	}
	return b.String()
}

func TestManifest(t *testing.T) {
	krew, err := os.ReadFile("../../.krew.yaml")
	if err != nil {
		t.Fatal(err)
	}
	// The Makefile's PLATFORMS: the archives a release has.
	mk, err := os.ReadFile("../../Makefile")
	if err != nil {
		t.Fatal(err)
	}
	pm := regexp.MustCompile(`(?m)^PLATFORMS\s*[:?]?=\s*(.+)$`).FindSubmatch(mk)
	if pm == nil {
		t.Fatal("no PLATFORMS line in the Makefile")
	}
	all := strings.Fields(string(pm[1]))
	const v = "v1.2.3"
	for _, c := range []struct {
		name, version, sums, err string
	}{
		{"every platform of the Makefile", v, sumsFor(v, all), ""},
		{"not semver", "ci", sumsFor(v, all), "not v<major>.<minor>.<patch>"},
		{"archive of another version", "v1.2.4", sumsFor(v, all), "is not of version v1.2.4"},
		{"no archives", v, "111  install.yaml\n", "no CLI archives"},
		{"an archive .krew.yaml names is missing", v, sumsFor(v, all[1:]), "does not list"},
		{"an archive .krew.yaml does not name", v, sumsFor(v, append(all, "windows/arm64")), "not in .krew.yaml"},
	} {
		t.Run(c.name, func(t *testing.T) {
			out, err := manifest(c.version, strings.NewReader(c.sums), string(krew))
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
			if p.Metadata.Name != "deadlines" || p.Spec.Version != v || len(p.Spec.Platforms) != len(all) {
				t.Fatalf("got %s %s with %d platforms, want deadlines %s with %d", p.Metadata.Name, p.Spec.Version,
					len(p.Spec.Platforms), v, len(all))
			}
			for _, pl := range p.Spec.Platforms {
				osArch := pl.Selector.MatchLabels["os"] + "_" + pl.Selector.MatchLabels["arch"]
				dir := "kubectl-deadlines_" + v + "_" + osArch
				bin := "kubectl-deadlines"
				if pl.Selector.MatchLabels["os"] == "windows" {
					bin += ".exe"
				}
				want := "https://github.com/shirzady1934/kubectl-deadlines/releases/download/" + v + "/" + dir + ".tar.gz"
				if pl.URI != want || len(pl.Sha256) != 64 || pl.Bin != bin || pl.Files[0].From != dir+"/"+bin {
					t.Errorf("%s: got %+v", osArch, pl)
				}
			}
		})
	}
}
