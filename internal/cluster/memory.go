// SPDX-License-Identifier: GPL-3.0-or-later

package cluster

import (
	"context"
	"fmt"
	"regexp"
	"strconv"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// ProbeMemory is the memory a probe pod requests, in bytes.
func ProbeMemory() int64 {
	q := resource.MustParse(Memory)
	return q.Value()
}

// NotCovered starts the status of a node the session has no probe on.
const NotCovered = "not covered: "

// NodeMemory is a node's allocatable memory and what of it its pods have not
// requested, in bytes.
type NodeMemory struct{ Free, Allocatable int64 }

// FreeMemory is the memory the scheduler and the kubelet count as free on
// each of nodes: allocatable less the memory requests of the pods there that
// have not finished. A probe pod that requests more is rejected (OutOfmemory).
// One node is read with a field selector; more with one list of all pods and
// one of all nodes.
func FreeMemory(ctx context.Context, cs kubernetes.Interface, nodes ...string) (map[ /*node*/ string]NodeMemory, error) {
	want := map[string]bool{}
	for _, n := range nodes {
		want[n] = true
	}
	var nodeList []corev1.Node
	podOpts := metav1.ListOptions{FieldSelector: "status.phase!=Succeeded,status.phase!=Failed"}
	if len(nodes) == 1 {
		n, err := cs.CoreV1().Nodes().Get(ctx, nodes[0], metav1.GetOptions{})
		if err != nil {
			return nil, err
		}
		nodeList = []corev1.Node{*n}
		podOpts.FieldSelector += ",spec.nodeName=" + nodes[0]
	} else {
		l, err := cs.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
		if err != nil {
			return nil, err
		}
		nodeList = l.Items
	}
	pods, err := cs.CoreV1().Pods(metav1.NamespaceAll).List(ctx, podOpts)
	if err != nil {
		return nil, err
	}
	used := map[string]int64{}
	for i := range pods.Items {
		p := &pods.Items[i]
		// The selector already leaves finished pods out; a client that does
		// not apply it (the fake) still gets the same answer.
		if want[p.Spec.NodeName] && p.Status.Phase != corev1.PodSucceeded && p.Status.Phase != corev1.PodFailed {
			used[p.Spec.NodeName] += memoryRequest(p)
		}
	}
	out := map[string]NodeMemory{}
	for i := range nodeList {
		n := &nodeList[i]
		if want[n.Name] {
			alloc := n.Status.Allocatable.Memory().Value()
			out[n.Name] = NodeMemory{Free: alloc - used[n.Name], Allocatable: alloc}
		}
	}
	return out, nil
}

// TooLittleMemory is the status of a node without the free memory a probe
// requests, or "" when it has room.
func TooLittleMemory(m NodeMemory) string {
	if m.Free >= ProbeMemory() {
		return ""
	}
	return NotCovered + fmt.Sprintf("too little free memory for the probe (it needs %s; %s of %s free)",
		Bytes(ProbeMemory()), Bytes(max(m.Free, 0)), Bytes(m.Allocatable))
}

// memoryRequest is a pod's memory request as the scheduler counts it: its
// containers and sidecars (init containers that keep running), or its largest
// other init container with the sidecars started before it if that is more,
// plus the pod overhead.
func memoryRequest(p *corev1.Pod) int64 {
	req := func(c *corev1.Container) int64 { return c.Resources.Requests.Memory().Value() }
	var regular, sidecars, initPeak int64
	for i := range p.Spec.Containers {
		regular += req(&p.Spec.Containers[i])
	}
	for i := range p.Spec.InitContainers {
		c := &p.Spec.InitContainers[i]
		if c.RestartPolicy != nil && *c.RestartPolicy == corev1.ContainerRestartPolicyAlways {
			sidecars += req(c)
			continue
		}
		initPeak = max(initPeak, sidecars+req(c))
	}
	total := max(regular+sidecars, initPeak)
	if m, ok := p.Spec.Overhead[corev1.ResourceMemory]; ok {
		total += m.Value()
	}
	return total
}

// Bytes is n in MiB, or in GiB from 10 GiB up.
func Bytes(n int64) string {
	if n >= 10<<30 {
		return fmt.Sprintf("%.1fGi", float64(n)/(1<<30))
	}
	return fmt.Sprintf("%dMi", n>>20)
}

// outOf matches the kubelet's admission message for a node out of a resource.
var outOf = regexp.MustCompile(`enough resource: (\w+), requested: (\d+), used: (\d+), capacity: (\d+)`)

// podFailure says in words why a probe pod failed.
func podFailure(reason, msg string) string {
	if m := outOf.FindStringSubmatch(msg); m != nil {
		req, _ := strconv.ParseInt(m[2], 10, 64)
		used, _ := strconv.ParseInt(m[3], 10, 64)
		capacity, _ := strconv.ParseInt(m[4], 10, 64)
		if m[1] == "memory" {
			return NotCovered + fmt.Sprintf("the node had too little free memory for the probe (it needs %s; %s of %s "+
				"were free)", Bytes(req), Bytes(max(capacity-used, 0)), Bytes(capacity))
		}
		return NotCovered + fmt.Sprintf("the node had too little free %s for the probe (it needs %d; %d of %d were free)",
			m[1], req, max(capacity-used, 0), capacity)
	}
	return NotCovered + "the probe pod failed: " + reason + ": " + msg
}
