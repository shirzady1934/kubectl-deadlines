// SPDX-License-Identifier: GPL-3.0-or-later

package identity

import (
	"testing"
	"time"
)

func TestIPReuse(t *testing.T) {
	tl := New()
	t0 := time.Unix(1000, 0)
	a := Owner{Kind: KindPod, Namespace: "shop", Name: "checkout-1", Workload: "Deployment/checkout"}
	b := Owner{Kind: KindPod, Namespace: "shop", Name: "payments-7", Workload: "Deployment/payments"}
	tl.Assign("10.0.0.5", a, t0)
	tl.Release("10.0.0.5", a, t0.Add(60*time.Second))
	tl.Assign("10.0.0.5", b, t0.Add(90*time.Second))
	cases := []struct {
		at   time.Duration
		want Kind
		name string
	}{
		{-10 * time.Second, KindPod, "checkout-1"}, // before the session: the first owner
		{30 * time.Second, KindPod, "checkout-1"},
		{75 * time.Second, KindUnknown, ""},
		{120 * time.Second, KindPod, "payments-7"},
	}
	for _, c := range cases {
		o := tl.Lookup("10.0.0.5", t0.Add(c.at))
		if o.Kind != c.want || o.Name != c.name {
			t.Errorf("at %v: %+v", c.at, o)
		}
	}
	if tl.Lookup("external", t0).Kind != KindExternal || tl.Lookup("10.9.9.9", t0).Kind != KindUnknown {
		t.Error("special addresses")
	}
}

func TestServiceForAmbiguous(t *testing.T) {
	tl := New()
	tl.SetServicePorts("shop", "api", []ServicePort{{Namespace: "shop", Service: "api", Port: 80, Target: 8080, PodIP: "10.0.0.5"}})
	if _, svc, port, ok, _ := tl.ServiceFor("", "10.0.0.5", 8080); !ok || svc != "api" || port != 80 {
		t.Fatal("single mapping")
	}
	tl.SetServicePorts("shop", "api-alt", []ServicePort{{Namespace: "shop", Service: "api-alt", Port: 81, Target: 8080, PodIP: "10.0.0.5"}})
	if _, _, _, ok, reason := tl.ServiceFor("", "10.0.0.5", 8080); ok || reason == "" {
		t.Fatal("two Service ports on one pod port must be ambiguous")
	}
}

// A pod IP reused by another Service's pod on the same target port: matched
// by the endpoint's pod UID, each pod maps to its own Service.
func TestServiceForIPReuseAcrossServices(t *testing.T) {
	tl := New()
	tl.SetServicePorts("shop", "payments", []ServicePort{{Namespace: "shop", Service: "payments", Port: 80, Target: 8080, PodIP: "10.0.0.5", PodUID: "u-old"}})
	tl.SetServicePorts("shop", "orders", []ServicePort{{Namespace: "shop", Service: "orders", Port: 80, Target: 8080, PodIP: "10.0.0.5", PodUID: "u-new"}})
	if _, svc, _, ok, why := tl.ServiceFor("u-new", "10.0.0.5", 8080); !ok || svc != "orders" {
		t.Fatalf("new pod: %q %v %s", svc, ok, why)
	}
	if _, svc, _, ok, _ := tl.ServiceFor("u-old", "10.0.0.5", 8080); !ok || svc != "payments" {
		t.Fatalf("old pod: %q %v", svc, ok)
	}
	if n := len(tl.ServicePortsOf("u-new", "10.0.0.5")); n != 1 {
		t.Fatalf("%d Service ports for the new pod", n)
	}
}

// A dual-stack pod has one mapping per IP family (one EndpointSlice each),
// with the same UID: that is one Service port, not two.
func TestServiceForDualStack(t *testing.T) {
	tl := New()
	tl.SetServicePorts("shop", "payments", []ServicePort{
		{Namespace: "shop", Service: "payments", Port: 80, Target: 8080, PodIP: "10.0.0.5", PodUID: "u-1"},
		{Namespace: "shop", Service: "payments", Port: 80, Target: 8080, PodIP: "fd00::5", PodUID: "u-1"},
	})
	if _, svc, port, ok, why := tl.ServiceFor("u-1", "10.0.0.5", 8080); !ok || svc != "payments" || port != 80 {
		t.Fatalf("%q %d %v %s", svc, port, ok, why)
	}
}
