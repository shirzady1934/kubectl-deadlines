// SPDX-License-Identifier: GPL-3.0-or-later

// Command vapcheck tests deploy/install.yaml's admission policies against a
// live API server (kubeconfig from $KUBECONFIG): the probe pod the CLI builds
// is admitted, and each way of turning it into something else is denied.
// It needs the policies installed, the digest ConfigMap holding
// sha256:<64 × 'a'> and the default ServiceAccount in the tool namespace.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	nodev1 "k8s.io/api/node/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/shirzady1934/kubectl-deadlines/internal/cluster"
)

const ns = "kubectl-deadlines"

var digest = "sha256:" + strings.Repeat("a", 64)

func probePod(image string) *corev1.Pod {
	j := cluster.ProbeJob(cluster.JobParams{Namespace: ns, Image: image, Session: "test", Origin: "o", Node: "node-1",
		CountStart: time.Now(), End: time.Now().Add(time.Minute), Created: time.Now(), ServerEnd: time.Now().Add(time.Minute),
		Pods: "{}", Budget: 1})
	return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{GenerateName: "kd-test-", Namespace: ns, Labels: j.Spec.Template.Labels},
		Spec: j.Spec.Template.Spec}
}

func main() {
	cfg, err := clientcmd.BuildConfigFromFlags("", os.Getenv("KUBECONFIG"))
	if err != nil {
		panic(err)
	}
	cs := kubernetes.NewForConfigOrDie(cfg)
	ctx := context.Background()
	fail := 0
	create := func(name string, p *corev1.Pod, wantOK bool) *corev1.Pod {
		got, err := cs.CoreV1().Pods(ns).Create(ctx, p, metav1.CreateOptions{})
		ok := err == nil
		mark := "PASS"
		if ok != wantOK {
			mark = "FAIL"
			fail++
		} else if !ok && !strings.Contains(err.Error(), "ValidatingAdmissionPolicy") {
			// Refused before the policy ran: the case does not test it.
			mark = "FAIL (not the policy)"
			fail++
		}
		msg := ""
		if err != nil {
			msg = err.Error()
			if len(msg) > 160 {
				msg = msg[:160] + "…"
			}
		}
		fmt.Printf("%s create %-34s admitted=%v %s\n", mark, name, ok, msg)
		return got
	}
	good := create("probe pod", probePod("example.test/probe@"+digest), true)

	mut := func(name string, f func(p *corev1.Pod)) {
		p := probePod("example.test/probe@" + digest)
		f(p)
		create(name, p, false)
	}
	mut("other digest", func(p *corev1.Pod) {
		p.Spec.Containers[0].Image = "example.test/probe@sha256:" + strings.Repeat("b", 64)
	})
	mut("tag instead of digest", func(p *corev1.Pod) { p.Spec.Containers[0].Image = "example.test/probe:latest" })
	mut("privileged", func(p *corev1.Pod) {
		// Privileged needs allowPrivilegeEscalation unset or true to pass API validation.
		t := true
		p.Spec.Containers[0].SecurityContext.Privileged = &t
		p.Spec.Containers[0].SecurityContext.AllowPrivilegeEscalation = nil
	})
	mut("extra capability", func(p *corev1.Pod) {
		c := p.Spec.Containers[0].SecurityContext.Capabilities
		c.Add = append(c.Add, "SYS_ADMIN")
	})
	mut("command", func(p *corev1.Pod) { p.Spec.Containers[0].Command = []string{"/bin/sh"} })
	mut("args", func(p *corev1.Pod) { p.Spec.Containers[0].Args = []string{"-c", "x"} })
	mut("env from secret", func(p *corev1.Pod) {
		p.Spec.Containers[0].Env = append(p.Spec.Containers[0].Env, corev1.EnvVar{Name: "X", ValueFrom: &corev1.EnvVarSource{
			SecretKeyRef: &corev1.SecretKeySelector{LocalObjectReference: corev1.LocalObjectReference{Name: "s"}, Key: "k"}}})
	})
	mut("second container", func(p *corev1.Pod) {
		p.Spec.Containers = append(p.Spec.Containers, p.Spec.Containers[0])
		p.Spec.Containers[1].Name = "b"
	})
	mut("init container", func(p *corev1.Pod) {
		c := p.Spec.Containers[0]
		c.Name = "init"
		p.Spec.InitContainers = []corev1.Container{c}
	})
	mut("host path /", func(p *corev1.Pod) { p.Spec.Volumes[0].HostPath.Path = "/" })
	mut("writable mount", func(p *corev1.Pod) { p.Spec.Containers[0].VolumeMounts[0].ReadOnly = false })
	mut("host PID", func(p *corev1.Pod) { p.Spec.HostPID = true })
	mut("host network", func(p *corev1.Pod) { p.Spec.HostNetwork = true })
	mut("service-account token", func(p *corev1.Pod) { t := true; p.Spec.AutomountServiceAccountToken = &t })
	mut("SELinux other type", func(p *corev1.Pod) { p.Spec.SecurityContext.SELinuxOptions.Type = "container_t" })
	mut("container seccomp override", func(p *corev1.Pod) {
		p.Spec.Containers[0].SecurityContext.SeccompProfile = &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault}
	})
	mut("allowPrivilegeEscalation", func(p *corev1.Pod) { t := true; p.Spec.Containers[0].SecurityContext.AllowPrivilegeEscalation = &t })
	mut("container port", func(p *corev1.Pod) { p.Spec.Containers[0].Ports = []corev1.ContainerPort{{ContainerPort: 80}} })
	mut("critical priority class", func(p *corev1.Pod) { p.Spec.PriorityClassName = "system-node-critical" })
	mut("larger requests", func(p *corev1.Pod) {
		p.Spec.Containers[0].Resources.Requests[corev1.ResourceCPU] = resource.MustParse("64")
	})
	mut("no memory limit", func(p *corev1.Pod) { p.Spec.Containers[0].Resources.Limits = nil })
	// The RuntimeClass must exist, or the RuntimeClass admission plugin refuses the pod first.
	rcName := "kd-vapcheck"
	_, err = cs.NodeV1().RuntimeClasses().Create(ctx, &nodev1.RuntimeClass{ObjectMeta: metav1.ObjectMeta{Name: rcName},
		Handler: "test-handler"}, metav1.CreateOptions{})
	if err != nil && !apierrors.IsAlreadyExists(err) {
		panic(err)
	}
	mut("runtime class", func(p *corev1.Pod) { p.Spec.RuntimeClassName = &rcName })
	_ = cs.NodeV1().RuntimeClasses().Delete(ctx, rcName, metav1.DeleteOptions{})
	mut("shared process namespace", func(p *corev1.Pod) { t := true; p.Spec.ShareProcessNamespace = &t })
	mut("hostPath type unset", func(p *corev1.Pod) { p.Spec.Volumes[0].HostPath.Type = nil })

	if good == nil {
		fmt.Println("FAIL no admitted pod to update")
		os.Exit(1)
	}
	update := func(name string, pt types.PatchType, patch any, sub string, wantOK bool) {
		b, _ := json.Marshal(patch)
		var err error
		if sub == "" {
			_, err = cs.CoreV1().Pods(ns).Patch(ctx, good.Name, pt, b, metav1.PatchOptions{})
		} else {
			_, err = cs.CoreV1().Pods(ns).Patch(ctx, good.Name, pt, b, metav1.PatchOptions{}, sub)
		}
		ok := err == nil
		mark := "PASS"
		if ok != wantOK {
			mark = "FAIL"
			fail++
		} else if !ok && !strings.Contains(err.Error(), "ValidatingAdmissionPolicy") {
			// Refused before the policy ran: the case does not test it.
			mark = "FAIL (not the policy)"
			fail++
		}
		msg := ""
		if err != nil {
			msg = err.Error()
			if len(msg) > 140 {
				msg = msg[:140] + "…"
			}
		}
		fmt.Printf("%s update %-34s admitted=%v %s\n", mark, name, ok, msg)
	}
	update("label (metadata only)", types.MergePatchType, map[string]any{"metadata": map[string]any{"labels": map[string]string{"x": "y"}}}, "", true)
	update("finalizer add+remove", types.MergePatchType, map[string]any{"metadata": map[string]any{"finalizers": []string{"batch.kubernetes.io/job-tracking"}}}, "", true)
	update("finalizer removal", types.MergePatchType, map[string]any{"metadata": map[string]any{"finalizers": nil}}, "", true)
	update("image change", types.JSONPatchType, []map[string]any{{"op": "replace", "path": "/spec/containers/0/image", "value": "evil.test/x@" + digest}}, "", false)
	update("tolerations append", types.JSONPatchType, []map[string]any{{"op": "add", "path": "/spec/tolerations/-", "value": map[string]any{"key": "k", "operator": "Exists", "effect": "NoSchedule"}}}, "", false)
	update("ephemeral container", types.StrategicMergePatchType, map[string]any{"spec": map[string]any{"ephemeralContainers": []map[string]any{{"name": "dbg", "image": "busybox", "command": []string{"sh"}}}}}, "ephemeralcontainers", false)

	// The ConfigMap gone: creates are denied, updates still work.
	if err := cs.CoreV1().ConfigMaps(ns).Delete(ctx, "kubectl-deadlines-digests", metav1.DeleteOptions{}); err != nil {
		fmt.Println("FAIL delete ConfigMap:", err)
		fail++
	}
	time.Sleep(2 * time.Second)
	create("probe pod, no ConfigMap", probePod("example.test/probe@"+digest), false)
	update("label, no ConfigMap", types.MergePatchType, map[string]any{"metadata": map[string]any{"labels": map[string]string{"z": "1"}}}, "", true)
	// A pod outside the tool namespace is not this policy's business.
	other := probePod("busybox:latest")
	other.Namespace = "default"
	other.Spec.SecurityContext = nil
	if _, err := cs.CoreV1().Pods("default").Create(ctx, other, metav1.CreateOptions{DryRun: []string{metav1.DryRunAll}}); err != nil {
		fmt.Println("FAIL pod in default denied:", err)
		fail++
	} else {
		fmt.Println("PASS create pod in another namespace        admitted=true")
	}
	if fail > 0 {
		fmt.Printf("%d FAILED\n", fail)
		os.Exit(1)
	}
	fmt.Println("all policy checks passed")
}
