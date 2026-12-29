// SPDX-License-Identifier: GPL-3.0-or-later

// Package hist mirrors the probe's log-linear latency histogram: an underflow
// bucket, 16 sub-buckets per power of two of microseconds from 1 µs to
// 2^27 µs, and an overflow bucket.
package hist

import (
	"math"
	"math/bits"
	"time"
)

// NBuckets is the number of buckets, the same as in bpf/probe.bpf.c.
const NBuckets = 434

// Bucket returns the bucket index of a duration, exactly as the kernel does.
func Bucket(d time.Duration) int {
	us := uint64(d.Nanoseconds()) / 1000
	if d <= 0 || us == 0 {
		return 0
	}
	e := uint64(bits.Len64(us) - 1)
	if e >= 27 {
		return NBuckets - 1
	}
	sub := ((us - (1 << e)) << 4) >> e
	return int(1 + e*16 + sub)
}

// Lower returns the lower edge of a bucket.
func Lower(b int) time.Duration {
	switch {
	case b <= 0:
		return 0
	case b >= NBuckets-1:
		return time.Duration(1<<27) * time.Microsecond
	}
	e := uint((b - 1) / 16)
	sub := uint64((b - 1) % 16)
	us := float64(uint64(1)<<e) + float64(sub)*float64(uint64(1)<<e)/16
	return time.Duration(us * float64(time.Microsecond))
}

// Upper returns the upper edge of a bucket (the lower edge of the next).
func Upper(b int) time.Duration {
	if b >= NBuckets-1 {
		return time.Duration(math.MaxInt64)
	}
	if b <= 0 {
		return time.Microsecond
	}
	return Lower(b + 1)
}

// Mid returns the midpoint of a bucket, used for summed latency.
func Mid(b int) time.Duration {
	if b <= 0 {
		return 500 * time.Nanosecond
	}
	if b >= NBuckets-1 {
		return Lower(b)
	}
	return (Lower(b) + Upper(b)) / 2
}

// H is a histogram of counts.
type H [NBuckets]uint64

// Add adds another histogram.
func (h *H) Add(o *H) {
	for i := range h {
		h[i] += o[i]
	}
}

// Total is the number of observations.
func (h *H) Total() uint64 {
	var n uint64
	for _, c := range h {
		n += c
	}
	return n
}

// Quantile returns the upper edge of the bucket holding quantile q.
func (h *H) Quantile(q float64) time.Duration {
	n := h.Total()
	if n == 0 {
		return 0
	}
	target := uint64(math.Ceil(q * float64(n)))
	if target == 0 {
		target = 1
	}
	var acc uint64
	for i, c := range h {
		acc += c
		if acc >= target {
			return Upper(i)
		}
	}
	return Upper(NBuckets - 1)
}

// MinBucket returns the lowest non-empty bucket, or -1.
func (h *H) MinBucket() int {
	for i, c := range h {
		if c > 0 {
			return i
		}
	}
	return -1
}

// MaxBucket returns the highest non-empty bucket, or -1.
func (h *H) MaxBucket() int {
	for i := NBuckets - 1; i >= 0; i-- {
		if h[i] > 0 {
			return i
		}
	}
	return -1
}

// Sparse is the wire form: index → count for non-empty buckets.
type Sparse [][2]uint64

// ToSparse returns the non-empty buckets.
func (h *H) ToSparse() Sparse {
	var s Sparse
	for i, c := range h {
		if c > 0 {
			s = append(s, [2]uint64{uint64(i), c})
		}
	}
	return s
}

// FromSparse adds sparse buckets to h; out-of-range indexes are ignored.
func (h *H) FromSparse(s Sparse) {
	for _, p := range s {
		if p[0] < NBuckets {
			h[p[0]] += p[1]
		}
	}
}

// DeltaU32 returns cur − prev bucket by bucket with modular u32 arithmetic,
// as the kernel's counters are u32 and may wrap.
func DeltaU32(cur, prev []uint32) H {
	var d H
	for i := 0; i < NBuckets && i < len(cur); i++ {
		var p uint32
		if i < len(prev) {
			p = prev[i]
		}
		d[i] = uint64(cur[i] - p)
	}
	return d
}
