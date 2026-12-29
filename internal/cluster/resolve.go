// SPDX-License-Identifier: GPL-3.0-or-later

package cluster

import (
	"context"
	"fmt"
	"sort"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// Scope is what the user asked to observe.
type Scope struct {
	Namespaces    []string
	AllNamespaces bool
	Selector      string
	Ports         []uint16
	ToolNamespace string
}

// InScope reports whether a pod is observed.
func (s Scope) InScope(p *corev1.Pod, sel func(map[string]string) bool) bool {
	if p.Spec.HostNetwork {
		return false
	}
	if s.AllNamespaces {
		if p.Namespace == "kube-system" || p.Namespace == s.ToolNamespace {
			return false
		}
	} else {
		found := false
		for _, ns := range s.Namespaces {
			if ns == p.Namespace {
				found = true
			}
		}
		if !found {
			return false
		}
	}
	return sel == nil || sel(p.Labels)
}

// Resolve lists the running pods in scope and groups them by node.
func Resolve(ctx context.Context, cs kubernetes.Interface, s Scope) (map[string][]*corev1.Pod, error) {
	namespaces := s.Namespaces
	if s.AllNamespaces {
		namespaces = []string{metav1.NamespaceAll}
	}
	byNode := map[string][]*corev1.Pod{}
	for _, ns := range namespaces {
		list, err := cs.CoreV1().Pods(ns).List(ctx, metav1.ListOptions{LabelSelector: s.Selector})
		if err != nil {
			return nil, fmt.Errorf("list pods in %q: %w", ns, err)
		}
		for i := range list.Items {
			p := &list.Items[i]
			if p.Status.Phase != corev1.PodRunning || p.Spec.NodeName == "" || !s.InScope(p, nil) {
				continue
			}
			byNode[p.Spec.NodeName] = append(byNode[p.Spec.NodeName], p)
		}
	}
	for _, pods := range byNode {
		sort.Slice(pods, func(i, j int) bool {
			return pods[i].Namespace+"/"+pods[i].Name < pods[j].Namespace+"/"+pods[j].Name
		})
	}
	return byNode, nil
}

// notCoveredPort reports whether a declared port is HTTP/2, gRPC or a mesh
// tunnel port (docs/design.md, "Scope").
func notCoveredPort(name string, appProtocol *string, port int32) bool {
	n := strings.ToLower(name)
	for _, p := range []string{"grpc", "h2c", "http2"} {
		if strings.HasPrefix(n, p) {
			return true
		}
	}
	if appProtocol != nil {
		switch strings.ToLower(*appProtocol) {
		case "grpc", "kubernetes.io/h2c":
			return true
		}
	}
	switch port {
	case 4143, 15008:
		return true
	}
	return false
}

// ListeningPorts returns the declared container ports of a pod.
func ListeningPorts(p *corev1.Pod, only []uint16) []uint16 {
	var out []uint16
	add := func(cs []corev1.Container) {
		for _, c := range cs {
			for _, cp := range c.Ports {
				if cp.Protocol != "" && cp.Protocol != corev1.ProtocolTCP {
					continue
				}
				out = append(out, uint16(cp.ContainerPort))
			}
		}
	}
	add(p.Spec.Containers)
	add(p.Spec.InitContainers)
	return out
}
