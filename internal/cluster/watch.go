// SPDX-License-Identifier: GPL-3.0-or-later

package cluster

import (
	"context"
	"net/netip"
	"strings"
	"sync"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/cache"

	"github.com/shirzady1934/kubectl-deadlines/internal/identity"
)

// Sidecar proxy container names (docs/design.md, "Which sockets").
var sidecarNames = map[string]bool{"istio-proxy": true, "linkerd-proxy": true}

// Watcher keeps the identity timeline current from full-object watches.
type Watcher struct {
	TL *identity.Timeline
	// ServerOffset is API-server time minus local time.
	ServerOffset time.Duration

	mu       sync.Mutex
	skew     map[string]time.Duration // node → node clock minus API-server clock
	nodeIPs  map[string][]string
	podCIDRs []netip.Prefix
	services map[string]*corev1.Service // ns/name
	slices   map[string]*discoveryv1.EndpointSlice
	factory  informers.SharedInformerFactory
	leases   informers.SharedInformerFactory
	cancel   context.CancelFunc
}

// NewWatcher starts the watches and waits for their first sync.
func NewWatcher(ctx context.Context, cs kubernetes.Interface, tl *identity.Timeline, offset time.Duration) (*Watcher, error) {
	ctx, cancel := context.WithCancel(ctx)
	w := &Watcher{TL: tl, ServerOffset: offset, skew: map[string]time.Duration{}, nodeIPs: map[string][]string{},
		services: map[string]*corev1.Service{}, slices: map[string]*discoveryv1.EndpointSlice{}, cancel: cancel}
	w.factory = informers.NewSharedInformerFactory(cs, 0)
	w.leases = informers.NewSharedInformerFactoryWithOptions(cs, 0, informers.WithNamespace("kube-node-lease"))
	h := func(add func(any), del func(any)) cache.ResourceEventHandlerFuncs {
		return cache.ResourceEventHandlerFuncs{
			AddFunc:    add,
			UpdateFunc: func(_, n any) { add(n) },
			DeleteFunc: func(o any) {
				if t, ok := o.(cache.DeletedFinalStateUnknown); ok {
					o = t.Obj
				}
				del(o)
			},
		}
	}
	regs := []struct {
		inf cache.SharedIndexInformer
		h   cache.ResourceEventHandlerFuncs
	}{
		{w.factory.Core().V1().Pods().Informer(), h(w.pod, w.podGone)},
		{w.factory.Core().V1().Services().Informer(), h(w.service, w.serviceGone)},
		{w.factory.Discovery().V1().EndpointSlices().Informer(), h(w.slice, w.sliceGone)},
		{w.factory.Core().V1().Nodes().Informer(), h(w.node, w.nodeGone)},
		{w.leases.Coordination().V1().Leases().Informer(), cache.ResourceEventHandlerFuncs{UpdateFunc: w.lease}},
	}
	for _, r := range regs {
		if _, err := r.inf.AddEventHandler(r.h); err != nil {
			return nil, err
		}
	}
	w.factory.Start(ctx.Done())
	w.leases.Start(ctx.Done())
	for _, ok := range w.factory.WaitForCacheSync(ctx.Done()) {
		if !ok {
			cancel()
			return nil, ctx.Err()
		}
	}
	w.leases.WaitForCacheSync(ctx.Done())
	return w, nil
}

// Stop ends the watches and waits for their handlers, so the timeline no
// longer changes.
func (w *Watcher) Stop() {
	w.cancel()
	w.factory.Shutdown()
	w.leases.Shutdown()
}

func (w *Watcher) now() time.Time { return time.Now().Add(w.ServerOffset) }

// Workload names a pod's owner: Deployment/x for a ReplicaSet with a
// pod-template-hash, else Kind/name of the controller, else empty.
func Workload(p *corev1.Pod) string {
	for _, o := range p.OwnerReferences {
		if o.Controller == nil || !*o.Controller {
			continue
		}
		switch o.Kind {
		case "ReplicaSet":
			if h := p.Labels["pod-template-hash"]; h != "" && strings.HasSuffix(o.Name, "-"+h) {
				return "Deployment/" + strings.TrimSuffix(o.Name, "-"+h)
			}
		case "Job":
			if cj := p.Labels["batch.kubernetes.io/cronjob-name"]; cj != "" {
				return "CronJob/" + cj
			}
		}
		return o.Kind + "/" + o.Name
	}
	return ""
}

func podOwner(p *corev1.Pod) identity.Owner {
	return identity.Owner{Kind: identity.KindPod, Namespace: p.Namespace, Name: p.Name, Workload: Workload(p), PodUID: string(p.UID)}
}

// PodInfo converts a pod to what the analysis needs.
func PodInfo(p *corev1.Pod) *identity.Pod {
	info := &identity.Pod{UID: string(p.UID), Namespace: p.Namespace, Name: p.Name, Workload: Workload(p),
		Node: p.Spec.NodeName, Containers: map[string]string{},
		// Istio ambient's node proxy: all of its sockets are left out.
		Ignored: p.Labels["app"] == "ztunnel"}
	for _, ip := range p.Status.PodIPs {
		info.IPs = append(info.IPs, ip.IP)
	}
	statuses := append(append([]corev1.ContainerStatus{}, p.Status.ContainerStatuses...), p.Status.InitContainerStatuses...)
	for _, cs := range statuses {
		if i := strings.Index(cs.ContainerID, "://"); i >= 0 {
			info.Containers[cs.ContainerID[i+3:]] = cs.Name
		}
		if sidecarNames[cs.Name] || strings.Contains(cs.Image, "proxyv2") || strings.Contains(cs.Image, "linkerd2-proxy") {
			info.Sidecar = cs.Name
		}
	}
	for _, c := range append(append([]corev1.Container{}, p.Spec.Containers...), p.Spec.InitContainers...) {
		for _, cp := range c.Ports {
			if notCoveredPort(cp.Name, nil, cp.ContainerPort) {
				info.NotCovered = append(info.NotCovered, uint16(cp.ContainerPort))
			}
		}
	}
	return info
}

func (w *Watcher) pod(o any) {
	p, ok := o.(*corev1.Pod)
	if !ok {
		return
	}
	if p.Spec.HostNetwork {
		return // its address is the node's
	}
	w.TL.SetPod(PodInfo(p))
	now := w.now()
	done := p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed || p.DeletionTimestamp != nil
	for _, ip := range p.Status.PodIPs {
		if done {
			w.TL.Release(ip.IP, podOwner(p), now)
		} else {
			w.TL.Assign(ip.IP, podOwner(p), now)
		}
	}
}

func (w *Watcher) podGone(o any) {
	p, ok := o.(*corev1.Pod)
	if !ok {
		return
	}
	for _, ip := range p.Status.PodIPs {
		w.TL.Release(ip.IP, podOwner(p), w.now())
	}
}

func svcOwner(s *corev1.Service) identity.Owner {
	return identity.Owner{Kind: identity.KindService, Namespace: s.Namespace, Name: s.Name}
}

func (w *Watcher) service(o any) {
	s, ok := o.(*corev1.Service)
	if !ok {
		return
	}
	for _, ip := range s.Spec.ClusterIPs {
		if ip != "" && ip != corev1.ClusterIPNone {
			w.TL.Assign(ip, svcOwner(s), w.now())
		}
	}
	for _, p := range s.Spec.Ports {
		if notCoveredPort(p.Name, p.AppProtocol, p.Port) {
			w.TL.SetNotCoveredService(s.Namespace, s.Name, uint16(p.Port))
		}
	}
	w.mu.Lock()
	w.services[s.Namespace+"/"+s.Name] = s
	w.mu.Unlock()
	w.rebuild(s.Namespace, s.Name)
}

func (w *Watcher) serviceGone(o any) {
	s, ok := o.(*corev1.Service)
	if !ok {
		return
	}
	for _, ip := range s.Spec.ClusterIPs {
		w.TL.Release(ip, svcOwner(s), w.now())
	}
	w.mu.Lock()
	delete(w.services, s.Namespace+"/"+s.Name)
	w.mu.Unlock()
	w.rebuild(s.Namespace, s.Name)
}

func (w *Watcher) slice(o any) {
	es, ok := o.(*discoveryv1.EndpointSlice)
	if !ok {
		return
	}
	w.mu.Lock()
	w.slices[es.Namespace+"/"+es.Name] = es
	w.mu.Unlock()
	w.rebuild(es.Namespace, es.Labels[discoveryv1.LabelServiceName])
}

func (w *Watcher) sliceGone(o any) {
	es, ok := o.(*discoveryv1.EndpointSlice)
	if !ok {
		return
	}
	w.mu.Lock()
	delete(w.slices, es.Namespace+"/"+es.Name)
	w.mu.Unlock()
	w.rebuild(es.Namespace, es.Labels[discoveryv1.LabelServiceName])
}

// rebuild recomputes a Service's (pod IP, target port) → Service port map.
func (w *Watcher) rebuild(ns, svc string) {
	if svc == "" {
		return
	}
	w.mu.Lock()
	s := w.services[ns+"/"+svc]
	var slices []*discoveryv1.EndpointSlice
	for _, es := range w.slices {
		if es.Namespace == ns && es.Labels[discoveryv1.LabelServiceName] == svc {
			slices = append(slices, es)
		}
	}
	w.mu.Unlock()
	var out []identity.ServicePort
	if s != nil {
		for _, es := range slices {
			for _, ep := range es.Endpoints {
				for _, port := range es.Ports {
					if port.Port == nil {
						continue
					}
					name := ""
					if port.Name != nil {
						name = *port.Name
					}
					for _, sp := range s.Spec.Ports {
						if sp.Name != name || (sp.Protocol != "" && sp.Protocol != corev1.ProtocolTCP) {
							continue
						}
						uid := ""
						if ep.TargetRef != nil && ep.TargetRef.Kind == "Pod" {
							uid = string(ep.TargetRef.UID)
						}
						for _, addr := range ep.Addresses {
							out = append(out, identity.ServicePort{Namespace: ns, Service: svc, Port: uint16(sp.Port),
								Target: uint16(*port.Port), PodIP: addr, PodUID: uid})
						}
					}
				}
			}
		}
	}
	w.TL.SetServicePorts(ns, svc, out)
}

func (w *Watcher) node(o any) {
	n, ok := o.(*corev1.Node)
	if !ok {
		return
	}
	owner := identity.Owner{Kind: identity.KindNode, Name: n.Name}
	var ips []string
	for _, a := range n.Status.Addresses {
		if a.Type == corev1.NodeInternalIP || a.Type == corev1.NodeExternalIP {
			w.TL.Assign(a.Address, owner, w.now())
			ips = append(ips, a.Address)
		}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.nodeIPs[n.Name] = ips
	for _, c := range n.Spec.PodCIDRs {
		if p, err := netip.ParsePrefix(c); err == nil {
			found := false
			for _, q := range w.podCIDRs {
				if q == p {
					found = true
				}
			}
			if !found {
				w.podCIDRs = append(w.podCIDRs, p)
			}
		}
	}
}

func (w *Watcher) nodeGone(o any) {
	n, ok := o.(*corev1.Node)
	if !ok {
		return
	}
	for _, a := range n.Status.Addresses {
		w.TL.Release(a.Address, identity.Owner{Kind: identity.KindNode, Name: n.Name}, w.now())
	}
}

// lease estimates the node's clock skew from its kubelet Lease renewals:
// the kubelet renews about every 10 s and the update arrives soon after, so
// renewTime − arrival (in API-server time) is the skew less a delivery delay.
// Only updates whose renewTime changed count (the initial list carries a
// renewal up to 10 s old), and the largest estimate is kept, since delay
// only makes an estimate smaller.
func (w *Watcher) lease(oldObj, newObj any) {
	o, ok1 := oldObj.(*coordinationv1.Lease)
	l, ok2 := newObj.(*coordinationv1.Lease)
	if !ok1 || !ok2 || l.Spec.RenewTime == nil {
		return
	}
	if o.Spec.RenewTime != nil && o.Spec.RenewTime.Equal(l.Spec.RenewTime) {
		return
	}
	w.sampleSkew(l.Name, l.Spec.RenewTime.Time, w.now())
}

func (w *Watcher) sampleSkew(node string, renew, arrived time.Time) {
	skew := renew.Sub(arrived)
	w.mu.Lock()
	defer w.mu.Unlock()
	if prev, ok := w.skew[node]; !ok || skew > prev {
		w.skew[node] = skew
	}
}

// Skew returns a node's estimated clock skew and whether one was seen.
func (w *Watcher) Skew(node string) (time.Duration, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	s, ok := w.skew[node]
	if ok && s > -time.Second && s < time.Second {
		s = 0 // within the estimate's own error
	}
	return s, ok
}

// NodeSkews returns every node's skew estimate.
func (w *Watcher) NodeSkews() map[string]time.Duration {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := map[string]time.Duration{}
	for k, v := range w.skew {
		out[k] = v
	}
	return out
}

// podIPsIn reports whether every known pod IP is inside the pod CIDRs: with
// some CNIs (Cilium cluster-pool, a Calico IPPool) pod IPs come from other
// ranges than Node.spec.podCIDRs, and folding by them would make every pod
// peer "external".
func (w *Watcher) podIPsIn(cidrs []netip.Prefix) bool {
	for _, p := range w.TL.PodList() {
		for _, s := range p.IPs {
			a, err := netip.ParseAddr(s)
			if err != nil {
				continue
			}
			in := false
			for _, c := range cidrs {
				if c.Contains(a) {
					in = true
				}
			}
			if !in {
				return false
			}
		}
	}
	return true
}

// ClusterCIDRs returns the pod CIDRs, node addresses (as /32 or /128) and the
// Service CIDRs given; ok is false when no pod CIDR is known.
func (w *Watcher) ClusterCIDRs(serviceCIDRs []netip.Prefix) (out []netip.Prefix, ok bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	out = append(out, w.podCIDRs...)
	ok = len(w.podCIDRs) > 0 && len(serviceCIDRs) > 0 && w.podIPsIn(w.podCIDRs)
	out = append(out, serviceCIDRs...)
	for _, ips := range w.nodeIPs {
		for _, s := range ips {
			if a, err := netip.ParseAddr(s); err == nil {
				out = append(out, netip.PrefixFrom(a, a.BitLen()))
			}
		}
	}
	return out, ok
}
