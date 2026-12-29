// SPDX-License-Identifier: GPL-3.0-or-later

package cluster

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"time"

	authv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

type access struct {
	ns, group, resource, sub, verb string
}

func required(toolNS string) []access {
	var out []access
	for _, r := range []struct{ g, r string }{{"", "pods"}, {"discovery.k8s.io", "endpointslices"}, {"", "services"}, {"", "nodes"}} {
		for _, v := range []string{"get", "list", "watch"} {
			out = append(out, access{"", r.g, r.r, "", v})
		}
	}
	for _, v := range []string{"get", "list", "watch"} {
		out = append(out, access{"kube-node-lease", "coordination.k8s.io", "leases", "", v})
	}
	for _, v := range []string{"create", "get", "list", "watch", "delete"} {
		out = append(out, access{toolNS, "batch", "jobs", "", v})
	}
	out = append(out, access{toolNS, "", "pods", "", "create"}, access{toolNS, "", "pods", "log", "get"},
		access{toolNS, "", "pods", "", "list"}, access{toolNS, "", "pods", "", "get"})
	return out
}

// Preflight checks access, the tool namespace and a dry-run create of a probe
// pod. It returns the API-server clock offset (server − local) learnt from the
// dry-run object's creationTimestamp (one-second resolution).
func Preflight(ctx context.Context, cs kubernetes.Interface, toolNS string, job *JobParams) (time.Duration, []string, error) {
	var problems []string
	for _, a := range required(toolNS) {
		r, err := cs.AuthorizationV1().SelfSubjectAccessReviews().Create(ctx, &authv1.SelfSubjectAccessReview{
			Spec: authv1.SelfSubjectAccessReviewSpec{ResourceAttributes: &authv1.ResourceAttributes{
				Namespace: a.ns, Group: a.group, Resource: a.resource, Subresource: a.sub, Verb: a.verb}},
		}, metav1.CreateOptions{})
		if err != nil {
			return 0, nil, fmt.Errorf("access review: %w", err)
		}
		if !r.Status.Allowed {
			res := a.resource
			if a.sub != "" {
				res += "/" + a.sub
			}
			where := "cluster-wide"
			if a.ns != "" {
				where = "in " + a.ns
			}
			problems = append(problems, fmt.Sprintf("missing permission: %s %s %s (a cluster-admin can grant it with kubectl deadlines install --bind-user or --bind-group; docs/rbac.md)", a.verb, res, where))
		}
	}
	if len(problems) > 0 {
		return 0, problems, nil
	}
	ns, err := cs.CoreV1().Namespaces().Get(ctx, toolNS, metav1.GetOptions{})
	if err != nil {
		return 0, nil, fmt.Errorf("tool namespace %q: %w (run kubectl deadlines install as cluster-admin)", toolNS, err)
	}
	if lvl := ns.Labels["pod-security.kubernetes.io/enforce"]; lvl != "" && lvl != "privileged" {
		problems = append(problems, fmt.Sprintf("namespace %s enforces Pod Security %q; probes need privileged", toolNS, lvl))
	}
	pods, err := cs.CoreV1().Pods(toolNS).List(ctx, metav1.ListOptions{})
	if err != nil {
		return 0, nil, err
	}
	for _, p := range pods.Items {
		if p.Labels[LabelApp] != AppName {
			problems = append(problems, fmt.Sprintf("pod %s/%s in the tool namespace is not this tool's; the namespace must hold only probe pods", toolNS, p.Name))
		}
	}
	// Dry-run the probe pod as the Job controller would create it.
	j := ProbeJob(*job)
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{GenerateName: "kd-preflight-", Namespace: toolNS, Labels: j.Spec.Template.Labels},
		Spec:       j.Spec.Template.Spec,
	}
	before := time.Now()
	created, err := cs.CoreV1().Pods(toolNS).Create(ctx, pod, metav1.CreateOptions{DryRun: []string{metav1.DryRunAll}})
	after := time.Now()
	if err != nil {
		msg := err.Error()
		if strings.Contains(msg, "ValidatingAdmissionPolicy") {
			msg += " (is the probe image digest in the allowed-digests ConfigMap?)"
		}
		problems = append(problems, "dry-run create of the probe pod was refused: "+msg)
		return 0, problems, nil
	}
	mid := before.Add(after.Sub(before) / 2)
	offset := created.CreationTimestamp.Time.Add(500 * time.Millisecond).Sub(mid)
	if offset > -time.Second && offset < time.Second {
		offset = 0
	}
	return offset, problems, nil
}

// ServiceCIDRs reads the ServiceCIDR objects (Kubernetes ≥ 1.33); ok is
// false when the API is not served.
func ServiceCIDRs(ctx context.Context, cs kubernetes.Interface) ([]netip.Prefix, bool) {
	list, err := cs.NetworkingV1().ServiceCIDRs().List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, false
	}
	var out []netip.Prefix
	for _, s := range list.Items {
		for _, c := range s.Spec.CIDRs {
			if p, err := netip.ParsePrefix(c); err == nil {
				out = append(out, p)
			}
		}
	}
	return out, len(out) > 0
}
