// SPDX-License-Identifier: GPL-3.0-or-later

package hist

import (
	"testing"
	"time"
)

func TestBucketEdges(t *testing.T) {
	cases := []struct {
		d    time.Duration
		want int
	}{
		{0, 0},
		{999 * time.Nanosecond, 0},
		{time.Microsecond, 1},
		{2 * time.Microsecond, 17},
		{1023 * time.Microsecond, 16*9 + 15 + 1},
		{time.Second, Bucket(time.Second)},
		{200 * time.Second, NBuckets - 1},
	}
	for _, c := range cases {
		if got := Bucket(c.d); got != c.want {
			t.Errorf("Bucket(%v) = %d, want %d", c.d, got, c.want)
		}
	}
}

func TestBucketContainsValue(t *testing.T) {
	for _, d := range []time.Duration{time.Microsecond, 3 * time.Microsecond, 17 * time.Microsecond,
		999 * time.Microsecond, 5 * time.Millisecond, 950 * time.Millisecond, 59 * time.Second} {
		b := Bucket(d)
		if d < Lower(b) || d >= Upper(b) {
			t.Errorf("%v in bucket %d [%v, %v)", d, b, Lower(b), Upper(b))
		}
		if w := float64(Upper(b)-Lower(b)) / float64(Lower(b)); w > 0.0626 && d >= 16*time.Microsecond {
			t.Errorf("bucket %d is %.3f wide relative to its lower edge", b, w)
		}
	}
}

func TestQuantileAndSparse(t *testing.T) {
	var h H
	for i := 0; i < 99; i++ {
		h[Bucket(10*time.Millisecond)]++
	}
	h[Bucket(2*time.Second)]++
	if q := h.Quantile(0.99); q > 11*time.Millisecond {
		t.Errorf("p99 = %v", q)
	}
	var back H
	back.FromSparse(h.ToSparse())
	if back != h {
		t.Error("sparse round trip changed the histogram")
	}
}

func TestDeltaWraps(t *testing.T) {
	prev := make([]uint32, NBuckets)
	cur := make([]uint32, NBuckets)
	prev[3] = 0xfffffff0
	cur[3] = 5
	if d := DeltaU32(cur, prev); d[3] != 21 {
		t.Errorf("wrapped delta = %d, want 21", d[3])
	}
}
