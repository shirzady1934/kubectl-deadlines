// SPDX-License-Identifier: GPL-3.0-or-later

// Package identity records, over a session, which pod, Service or node owned
// each address, so a pod IP reused after a restart maps to the right owner at
// each point in time (docs/design.md, "Identity timeline").
package identity

import (
	"encoding/json"
	"fmt"
	"sort"
	"sync"
	"time"
)

// Kind of an address owner.
type Kind string

const (
	KindPod      Kind = "pod"
	KindService  Kind = "service"
	KindNode     Kind = "node"
	KindExternal Kind = "external"
	KindUnknown  Kind = "unknown"
	KindOther    Kind = "other-peers"
)

// Owner is who an address belonged to.
type Owner struct {
	Kind      Kind   `json:"kind"`
	Namespace string `json:"ns,omitempty"`
	Name      string `json:"name,omitempty"`     // pod, Service or node name
	Workload  string `json:"workload,omitempty"` // owner workload "Kind/name" for pods
	PodUID    string `json:"uid,omitempty"`
}

// Label is a short human name: ns/workload for pods, ns/svc for Services.
func (o Owner) Label() string {
	switch o.Kind {
	case KindPod:
		if o.Workload != "" {
			return o.Namespace + "/" + o.Workload
		}
		return o.Namespace + "/pod/" + o.Name
	case KindService:
		return o.Namespace + "/svc/" + o.Name
	case KindNode:
		return "node/" + o.Name
	default:
		return string(o.Kind)
	}
}

// Range is one ownership of an address.
type Range struct {
	Owner Owner     `json:"owner"`
	From  time.Time `json:"from"`
	To    time.Time `json:"to,omitempty"` // zero: still owned
}

// Pod is what the analysis needs to know about a pod.
type Pod struct {
	UID         string            `json:"uid"`
	Namespace   string            `json:"ns"`
	Name        string            `json:"name"`
	Workload    string            `json:"workload,omitempty"`
	Node        string            `json:"node,omitempty"`
	IPs         []string          `json:"ips,omitempty"`
	NotCovered  []uint16          `json:"not_covered,omitempty"` // declared HTTP/2, gRPC or mesh-tunnel ports
	Ignored     bool              `json:"ignored,omitempty"`     // all its sockets are left out (Istio ztunnel)
	Containers  map[string]string `json:"containers,omitempty"`  // container ID → name
	Sidecar     string            `json:"sidecar,omitempty"`     // container name of a known proxy
	HealthPorts []uint16          `json:"health_ports,omitempty"`
}

// ServicePort maps a Service port to the target container port on a pod.
type ServicePort struct {
	Namespace string `json:"ns"`
	Service   string `json:"svc"`
	Port      uint16 `json:"port"`
	Target    uint16 `json:"target"`
	PodIP     string `json:"pod_ip"`
	// PodUID is the endpoint's targetRef: mappings are matched by it, so a
	// pod IP reused by another Service's pod maps to that pod's Service.
	PodUID string `json:"pod_uid,omitempty"`
}

// targets reports whether sp is a mapping of the pod with this UID and IP:
// by UID when both are known, else by IP.
func (sp ServicePort) targets(podUID, podIP string) bool {
	if sp.PodUID != "" && podUID != "" {
		return sp.PodUID == podUID
	}
	return sp.PodIP == podIP
}

// Timeline holds the ranges per address, plus pods and Service ports.
type Timeline struct {
	mu       sync.RWMutex
	Addrs    map[string][]Range `json:"addrs"`
	Pods     map[string]*Pod    `json:"pods"`
	SvcPorts []ServicePort      `json:"svc_ports"`
	// NotCoveredSvc holds "ns/svc/name:port" of Service ports declared HTTP/2 or gRPC.
	NotCoveredSvc map[string]bool `json:"not_covered_svc,omitempty"`
}

// New returns an empty timeline.
func New() *Timeline {
	return &Timeline{Addrs: map[string][]Range{}, Pods: map[string]*Pod{}}
}

// SetNotCoveredService marks a Service port declared HTTP/2 or gRPC.
func (tl *Timeline) SetNotCoveredService(ns, svc string, port uint16) {
	tl.mu.Lock()
	defer tl.mu.Unlock()
	if tl.NotCoveredSvc == nil {
		tl.NotCoveredSvc = map[string]bool{}
	}
	tl.NotCoveredSvc[fmt.Sprintf("%s/svc/%s:%d", ns, svc, port)] = true
}

// IsNotCovered reports whether an edge callee label and port were declared
// HTTP/2 or gRPC.
func (tl *Timeline) IsNotCovered(callee string, port uint16) bool {
	tl.mu.RLock()
	defer tl.mu.RUnlock()
	return tl.NotCoveredSvc[fmt.Sprintf("%s:%d", callee, port)]
}

// Assign records that addr belongs to o from t on, closing any open range of
// a different owner.
func (tl *Timeline) Assign(addr string, o Owner, t time.Time) {
	if addr == "" {
		return
	}
	tl.mu.Lock()
	defer tl.mu.Unlock()
	rs := tl.Addrs[addr]
	if n := len(rs); n > 0 && rs[n-1].To.IsZero() {
		if rs[n-1].Owner == o {
			return
		}
		rs[n-1].To = t
	}
	tl.Addrs[addr] = append(rs, Range{Owner: o, From: t})
}

// Release closes the open range of addr if it belongs to o.
func (tl *Timeline) Release(addr string, o Owner, t time.Time) {
	tl.mu.Lock()
	defer tl.mu.Unlock()
	rs := tl.Addrs[addr]
	if n := len(rs); n > 0 && rs[n-1].To.IsZero() && rs[n-1].Owner == o {
		rs[n-1].To = t
	}
}

// Lookup returns the owner of addr at t. An address owned before the session
// started (the first range) also covers earlier times.
func (tl *Timeline) Lookup(addr string, t time.Time) Owner {
	switch addr {
	case "external":
		return Owner{Kind: KindExternal}
	case "other":
		return Owner{Kind: KindOther}
	}
	tl.mu.RLock()
	defer tl.mu.RUnlock()
	rs := tl.Addrs[addr]
	if len(rs) == 0 {
		return Owner{Kind: KindUnknown}
	}
	i := sort.Search(len(rs), func(i int) bool { return rs[i].From.After(t) })
	if i == 0 {
		return rs[0].Owner
	}
	r := rs[i-1]
	if !r.To.IsZero() && !t.Before(r.To) {
		// between ranges: nobody owned it then
		if i < len(rs) {
			return Owner{Kind: KindUnknown}
		}
	}
	return r.Owner
}

// SetPod records a pod's metadata.
func (tl *Timeline) SetPod(p *Pod) {
	tl.mu.Lock()
	defer tl.mu.Unlock()
	tl.Pods[p.UID] = p
}

// Pod returns a pod by UID.
func (tl *Timeline) Pod(uid string) (*Pod, bool) {
	tl.mu.RLock()
	defer tl.mu.RUnlock()
	p, ok := tl.Pods[uid]
	return p, ok
}

// SetServicePorts adds the Service-port mappings of one Service.
//
// Mappings are kept for the whole session, never dropped: a pod that leaves
// the Service during the window (a rollout, a scale-down) still has its data
// from before attributed to the Service.
func (tl *Timeline) SetServicePorts(ns, svc string, ports []ServicePort) {
	tl.mu.Lock()
	defer tl.mu.Unlock()
	have := map[ServicePort]bool{}
	for _, sp := range tl.SvcPorts {
		have[sp] = true
	}
	for _, sp := range ports {
		if !have[sp] {
			have[sp] = true
			tl.SvcPorts = append(tl.SvcPorts, sp)
		}
	}
}

// PodList returns the pods known so far.
func (tl *Timeline) PodList() []*Pod {
	tl.mu.RLock()
	defer tl.mu.RUnlock()
	out := make([]*Pod, 0, len(tl.Pods))
	for _, p := range tl.Pods {
		out = append(out, p)
	}
	return out
}

// ServicePortsOf returns the distinct Service ports that target a pod.
func (tl *Timeline) ServicePortsOf(podUID, podIP string) []ServicePort {
	tl.mu.RLock()
	defer tl.mu.RUnlock()
	seen := map[[3]string]bool{}
	var out []ServicePort
	for _, sp := range tl.SvcPorts {
		k := [3]string{sp.Namespace, sp.Service, fmt.Sprint(sp.Port)}
		if sp.targets(podUID, podIP) && !seen[k] {
			seen[k] = true
			out = append(out, sp)
		}
	}
	return out
}

// MarshalJSON encodes the timeline under its lock: the watches may still
// be writing to it.
func (tl *Timeline) MarshalJSON() ([]byte, error) {
	tl.mu.RLock()
	defer tl.mu.RUnlock()
	type plain struct {
		Addrs         map[string][]Range `json:"addrs"`
		Pods          map[string]*Pod    `json:"pods"`
		SvcPorts      []ServicePort      `json:"svc_ports"`
		NotCoveredSvc map[string]bool    `json:"not_covered_svc,omitempty"`
	}
	return json.Marshal(plain{tl.Addrs, tl.Pods, tl.SvcPorts, tl.NotCoveredSvc})
}

// TargetPorts returns the container ports a Service port targets.
func (tl *Timeline) TargetPorts(ns, svc string, port uint16) []uint16 {
	tl.mu.RLock()
	defer tl.mu.RUnlock()
	seen := map[uint16]bool{}
	var out []uint16
	for _, sp := range tl.SvcPorts {
		if sp.Namespace == ns && sp.Service == svc && sp.Port == port && !seen[sp.Target] {
			seen[sp.Target] = true
			out = append(out, sp.Target)
		}
	}
	return out
}

// ServiceFor maps a pod (UID and IP) and container port to the Service and
// Service port that target it. ok is false when none does, or more than one
// does (two Service ports on one pod port: the edge is then attributed to the
// pod).
func (tl *Timeline) ServiceFor(podUID, podIP string, target uint16) (ns, svc string, port uint16, ok bool, reason string) {
	tl.mu.RLock()
	defer tl.mu.RUnlock()
	// Distinct Service ports: a dual-stack pod has one mapping per IP family
	// (one EndpointSlice each) with the same UID.
	var found []ServicePort
	seen := map[[3]string]bool{}
	for _, sp := range tl.SvcPorts {
		k := [3]string{sp.Namespace, sp.Service, fmt.Sprint(sp.Port)}
		if sp.targets(podUID, podIP) && sp.Target == target && !seen[k] {
			seen[k] = true
			found = append(found, sp)
		}
	}
	switch len(found) {
	case 0:
		return "", "", 0, false, "no Service targets this pod port"
	case 1:
		return found[0].Namespace, found[0].Service, found[0].Port, true, ""
	default:
		return "", "", 0, false, fmt.Sprintf("%d Service ports map to this pod port", len(found))
	}
}
