// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"fmt"

	"github.com/spf13/cobra"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/shirzady1934/kubectl-deadlines/internal/cluster"
)

func finished(j *batchv1.Job) bool {
	for _, c := range j.Status.Conditions {
		if (c.Type == batchv1.JobComplete || c.Type == batchv1.JobFailed) && c.Status == corev1.ConditionTrue {
			return true
		}
	}
	return false
}

func cleanupCmd(g *globals) *cobra.Command {
	var sess string
	var all, dry bool
	c := &cobra.Command{
		Use:   "cleanup",
		Short: "Delete this tool's finished probe Jobs (by default only those of sessions started from this machine)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			rc, err := g.flags.ToRESTConfig()
			if err != nil {
				return err
			}
			cs, err := kubernetes.NewForConfig(rc)
			if err != nil {
				return err
			}
			sel := cluster.LabelApp + "=" + cluster.AppName
			if sess != "" {
				sel += "," + cluster.LabelSession + "=" + sess
			}
			if !all {
				sel += "," + cluster.LabelOrigin + "=" + origin()
			}
			ctx := cmd.Context()
			jobs, err := cs.BatchV1().Jobs(g.toolNS).List(ctx, metav1.ListOptions{LabelSelector: sel})
			if err != nil {
				return err
			}
			bg := metav1.DeletePropagationBackground
			n := 0
			for i := range jobs.Items {
				j := &jobs.Items[i]
				if !finished(j) && sess == "" {
					continue // a running session's Job: only by --session
				}
				n++
				if dry {
					fmt.Fprintf(cmd.OutOrStdout(), "would delete job %s/%s (session %s)\n", j.Namespace, j.Name, j.Labels[cluster.LabelSession])
					continue
				}
				if err := cs.BatchV1().Jobs(g.toolNS).Delete(ctx, j.Name, metav1.DeleteOptions{PropagationPolicy: &bg}); err != nil {
					return err
				}
				fmt.Fprintf(cmd.OutOrStdout(), "deleted job %s/%s\n", j.Namespace, j.Name)
			}
			if n == 0 {
				fmt.Fprintln(cmd.OutOrStdout(), "nothing to delete")
			}
			return nil
		},
	}
	c.Flags().StringVar(&sess, "session", "", "only this session's Jobs (finished or not)")
	c.Flags().BoolVar(&all, "all", false, "every finished Job of this tool, from any machine")
	c.Flags().BoolVar(&dry, "dry-run", false, "list what would be deleted")
	return c
}
