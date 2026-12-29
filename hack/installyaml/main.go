// SPDX-License-Identifier: GPL-3.0-or-later

// Command installyaml writes a release's install.yaml: deploy/install.yaml
// with the probe image digest, as the plugin's install applies it.
//
//	go run ./hack/installyaml -version v1.2.3 -digest sha256:… > dist/install.yaml
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/shirzady1934/kubectl-deadlines/deploy"
)

func main() {
	version := flag.String("version", "", "the release tag, e.g. v1.2.3 (required)")
	digest := flag.String("digest", "", "the probe image digest, sha256:… (required)")
	flag.Parse()
	out, err := deploy.InstallYAML(*version, *digest)
	if err != nil {
		fmt.Fprintln(os.Stderr, "installyaml:", err)
		os.Exit(1)
	}
	os.Stdout.Write(out)
}
