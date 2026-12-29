// SPDX-License-Identifier: GPL-3.0-or-later

package cluster

import (
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func container(mem string) corev1.Container {
	return corev1.Container{Resources: corev1.ResourceRequirements{
		Requests: corev1.ResourceList{corev1.ResourceMemory: resource.MustParse(mem)}}}
}

func TestMemoryRequest(t *testing.T) {
	always := corev1.ContainerRestartPolicyAlways
	sidecar := container("100Mi")
	sidecar.RestartPolicy = &always
	for _, c := range []struct {
		name string
		spec corev1.PodSpec
		want string
	}{
		{"containers add up", corev1.PodSpec{Containers: []corev1.Container{container("100Mi"), container("50Mi")}}, "150Mi"},
		{"a larger init container wins", corev1.PodSpec{Containers: []corev1.Container{container("100Mi")},
			InitContainers: []corev1.Container{container("300Mi")}}, "300Mi"},
		{"a sidecar adds to the containers", corev1.PodSpec{Containers: []corev1.Container{container("100Mi")},
			InitContainers: []corev1.Container{sidecar}}, "200Mi"},
		{"overhead adds", corev1.PodSpec{Containers: []corev1.Container{container("100Mi")},
			Overhead: corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("10Mi")}}, "110Mi"},
		{"no requests", corev1.PodSpec{Containers: []corev1.Container{{}}}, "0"},
	} {
		want := resource.MustParse(c.want)
		if got := memoryRequest(&corev1.Pod{Spec: c.spec}); got != want.Value() {
			t.Errorf("%s: got %d, want %d", c.name, got, want.Value())
		}
	}
}

func TestFreeMemory(t *testing.T) {
	node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "n1"},
		Status: corev1.NodeStatus{Allocatable: corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("1Gi")}}}
	pod := func(name, mem string, phase corev1.PodPhase) *corev1.Pod {
		return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "a"},
			Spec:   corev1.PodSpec{NodeName: "n1", Containers: []corev1.Container{container(mem)}},
			Status: corev1.PodStatus{Phase: phase}}
	}
	other := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "n2"},
		Status: corev1.NodeStatus{Allocatable: corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("4Gi")}}}
	cs := fake.NewClientset(node, other, pod("running", "600Mi", corev1.PodRunning),
		pod("done", "300Mi", corev1.PodSucceeded))
	for _, nodes := range [][]string{{"n1"}, {"n1", "n2"}} {
		got, err := FreeMemory(t.Context(), cs, nodes...)
		if err != nil {
			t.Fatal(err)
		}
		m := got["n1"]
		if m.Allocatable != 1<<30 || m.Free != 424<<20 {
			t.Fatalf("%v: got %+v, want 424Mi free of 1Gi (a finished pod's request is free)", nodes, m)
		}
		if TooLittleMemory(m) == "" {
			t.Fatalf("%v: a node with %s free must be too small for the probe's %s", nodes, Bytes(m.Free), Memory)
		}
		if len(nodes) == 2 && (got["n2"].Free != 4<<30 || TooLittleMemory(got["n2"]) != "") {
			t.Fatalf("n2: got %+v, want all 4Gi free and room for the probe", got["n2"])
		}
	}
}

func TestPodFailure(t *testing.T) {
	// The kubelet's message from a real rejection.
	got := podFailure("OutOfmemory", "Pod was rejected: Node didn't have enough resource: memory, requested: 805306368, "+
		"used: 15110933030, capacity: 15510409216")
	want := "not covered: the node had too little free memory for the probe (it needs 768Mi; 380Mi of 14.4Gi were free)"
	if got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	if got := podFailure("Evicted", "The node was low on resource"); got != "not covered: the probe pod failed: Evicted: The node was low on resource" {
		t.Errorf("other failures keep the kubelet's words: %q", got)
	}
}
