// SPDX-License-Identifier: GPL-3.0-or-later

package cluster

import (
	"testing"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func leaseAt(t time.Time) *coordinationv1.Lease {
	mt := metav1.NewMicroTime(t)
	return &coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{Name: "n1"}, Spec: coordinationv1.LeaseSpec{RenewTime: &mt}}
}

func TestLeaseSkewUsesFreshRenewalsOnly(t *testing.T) {
	w := &Watcher{skew: map[string]time.Duration{}}
	now := time.Now()
	// An update that does not change renewTime (a label edit) says nothing.
	w.lease(leaseAt(now.Add(-7*time.Second)), leaseAt(now.Add(-7*time.Second)))
	if _, ok := w.Skew("n1"); ok {
		t.Fatal("skew taken from an unchanged renewTime")
	}
	// A node 3 s ahead: renewals arrive with some delay; the largest wins.
	w.sampleSkew("n1", now.Add(3*time.Second), now.Add(400*time.Millisecond))
	w.sampleSkew("n1", now.Add(3*time.Second), now.Add(50*time.Millisecond))
	if s, _ := w.Skew("n1"); s < 2900*time.Millisecond || s > 3*time.Second {
		t.Fatalf("skew %v, want ≈ 3s", s)
	}
	// Within ±1 s it is noise.
	w2 := &Watcher{skew: map[string]time.Duration{}}
	w2.sampleSkew("n1", now, now.Add(300*time.Millisecond))
	if s, ok := w2.Skew("n1"); !ok || s != 0 {
		t.Fatalf("skew %v %v, want 0", s, ok)
	}
}
