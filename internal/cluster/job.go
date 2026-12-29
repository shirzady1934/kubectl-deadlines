// SPDX-License-Identifier: GPL-3.0-or-later

// Package cluster talks to the Kubernetes API: it resolves the observed pods,
// runs preflight, creates and deletes probe Jobs, follows their logs and
// watches the objects the identity timeline is built from.
package cluster

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strconv"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/shirzady1934/kubectl-deadlines/internal/probe"
)

// Labels and names. deploy/install.yaml matches on them.
const (
	LabelApp     = "app.kubernetes.io/name"
	AppName      = "kubectl-deadlines"
	LabelSession = "kubectl-deadlines.io/session"
	LabelOrigin  = "kubectl-deadlines.io/origin"
	LabelNode    = "kubectl-deadlines.io/node"
	Container    = "probe"
	CgroupMount  = "/host/sys/fs/cgroup"
	ProbeCommand = "/probe"
	Memory       = "768Mi"
	CPURequest   = "100m"
)

// JobParams are the per-node inputs of a probe Job.
type JobParams struct {
	Namespace  string
	Image      string
	Session    string
	Origin     string
	Node       string
	CountStart time.Time // node clock
	End        time.Time // node clock
	Created    time.Time // API-server clock, for activeDeadlineSeconds
	ServerEnd  time.Time // API-server clock
	Pods       string    // JSON of probe.PodSpec per UID
	CIDRs      string
	Budget     int
}

// JobName is the probe Job's name for a session and node (63 characters at most).
func JobName(session, node string) string {
	h := sha256.Sum256([]byte(node))
	return fmt.Sprintf("kd-%s-%s", session, hex.EncodeToString(h[:])[:10])
}

// ProbeJob builds the probe Job. The pod spec must match what the create
// admission policy in deploy/install.yaml admits, field for field.
func ProbeJob(p JobParams) *batchv1.Job {
	deadline := int64(p.ServerEnd.Sub(p.Created).Seconds()) + 60
	if deadline < 60 {
		deadline = 60
	}
	ttl := int32(3600)
	backoff := int32(0)
	no := false
	yes := true
	root := int64(0)
	labels := map[string]string{
		LabelApp:     AppName,
		LabelSession: p.Session,
		LabelOrigin:  p.Origin,
		LabelNode:    nodeLabel(p.Node),
	}
	env := []corev1.EnvVar{
		{Name: probe.EnvSession, Value: p.Session},
		{Name: probe.EnvNode, Value: p.Node},
		{Name: probe.EnvCountStart, Value: strconv.FormatInt(p.CountStart.UnixNano(), 10)},
		{Name: probe.EnvEnd, Value: strconv.FormatInt(p.End.UnixNano(), 10)},
		{Name: probe.EnvCgroupRoot, Value: CgroupMount},
		{Name: probe.EnvBudget, Value: strconv.Itoa(p.Budget)},
		{Name: probe.EnvPods, Value: p.Pods},
		{Name: probe.EnvCIDRs, Value: p.CIDRs},
		{Name: "GOMEMLIMIT", Value: "461MiB"},
	}
	hostPathDir := corev1.HostPathDirectory
	return &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{Name: JobName(p.Session, p.Node), Namespace: p.Namespace, Labels: labels},
		Spec: batchv1.JobSpec{
			BackoffLimit:            &backoff,
			TTLSecondsAfterFinished: &ttl,
			ActiveDeadlineSeconds:   &deadline,
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: labels},
				Spec: corev1.PodSpec{
					NodeName:                     p.Node,
					RestartPolicy:                corev1.RestartPolicyNever,
					AutomountServiceAccountToken: &no,
					EnableServiceLinks:           &no,
					Tolerations:                  []corev1.Toleration{{Operator: corev1.TolerationOpExists}},
					SecurityContext: &corev1.PodSecurityContext{
						SeccompProfile:  &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeUnconfined},
						AppArmorProfile: &corev1.AppArmorProfile{Type: corev1.AppArmorProfileTypeUnconfined},
						SELinuxOptions:  &corev1.SELinuxOptions{Type: "spc_t"},
					},
					Containers: []corev1.Container{{
						Name:    Container,
						Image:   p.Image,
						Command: []string{ProbeCommand},
						Env:     env,
						Resources: corev1.ResourceRequirements{
							Requests: corev1.ResourceList{
								corev1.ResourceCPU:    resource.MustParse(CPURequest),
								corev1.ResourceMemory: resource.MustParse(Memory),
							},
							Limits: corev1.ResourceList{corev1.ResourceMemory: resource.MustParse(Memory)},
						},
						SecurityContext: &corev1.SecurityContext{
							RunAsUser:                &root,
							AllowPrivilegeEscalation: &no,
							ReadOnlyRootFilesystem:   &yes,
							Capabilities: &corev1.Capabilities{
								Drop: []corev1.Capability{"ALL"},
								Add:  []corev1.Capability{"BPF", "PERFMON"},
							},
						},
						VolumeMounts:             []corev1.VolumeMount{{Name: "cgroup", MountPath: CgroupMount, ReadOnly: true}},
						TerminationMessagePolicy: corev1.TerminationMessageFallbackToLogsOnError,
					}},
					Volumes: []corev1.Volume{{Name: "cgroup", VolumeSource: corev1.VolumeSource{
						HostPath: &corev1.HostPathVolumeSource{Path: "/sys/fs/cgroup", Type: &hostPathDir},
					}}},
				},
			},
		},
	}
}

// nodeLabel turns a node name into a valid label value (names can exceed 63).
func nodeLabel(node string) string {
	if len(node) <= 63 {
		return node
	}
	h := sha256.Sum256([]byte(node))
	return hex.EncodeToString(h[:])[:63]
}
