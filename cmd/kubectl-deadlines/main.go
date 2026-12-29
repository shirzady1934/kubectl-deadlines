// SPDX-License-Identifier: GPL-3.0-or-later

// Command kubectl-deadlines finds wasted work after callers disconnect,
// inferred client timeouts, timeout inversions and budget violations, from
// TCP-level observation by short-lived eBPF probe Jobs.
package main

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
	"k8s.io/cli-runtime/pkg/genericclioptions"
)

type globals struct {
	flags  *genericclioptions.ConfigFlags
	output string
	toolNS string
	image  string
}

func main() {
	g := &globals{flags: genericclioptions.NewConfigFlags(true)}
	// The tool has its own repeatable --namespace; cli-runtime's is disabled.
	g.flags.Namespace = nil
	root := &cobra.Command{
		Use:           "kubectl-deadlines",
		Short:         "Find timeouts that do not fit together, and work that outlives its caller",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	pf := root.PersistentFlags()
	g.flags.AddFlags(pf)
	pf.StringVarP(&g.output, "output", "o", "table", "report format: table, json or dot")
	pf.StringVar(&g.toolNS, "tool-namespace", "kubectl-deadlines", "namespace the probe Jobs run in (made by install)")
	pf.StringVar(&g.image, "image", defaultImage, "probe image, by digest (ref@sha256:…)")
	root.AddCommand(observeCmd(g), cleanupCmd(g), installCmd(g), uninstallCmd(g), versionCmd())
	if err := root.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

// defaultImage is set at build time (-ldflags -X main.defaultImage=…).
var defaultImage = ""

var version = "dev"

func versionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print the version and the default probe image",
		Run: func(cmd *cobra.Command, _ []string) {
			fmt.Fprintf(cmd.OutOrStdout(), "kubectl-deadlines %s\nprobe image %s\n", version, defaultImage)
		},
	}
}
