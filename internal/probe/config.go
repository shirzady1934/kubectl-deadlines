// SPDX-License-Identifier: GPL-3.0-or-later

package probe

import (
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// Config is the probe's configuration, from env values set by the CLI.
type Config struct {
	Session      string
	Node         string
	CgroupRoot   string
	CountStart   time.Time // wall clock, already corrected for this node's skew
	End          time.Time
	Period       time.Duration
	MaxStorages  uint64
	BudgetPerMin int // bytes per minute
	// Pods: declared container ports per pod UID, and pods known to be out
	// of scope (dropped first under the budget).
	Ports      map[string][]uint16
	OutOfScope map[string]bool
	// Cluster CIDRs; peers outside them are folded to "external". Empty:
	// no folding here (the CLI folds).
	ClusterCIDRs []netip.Prefix
	Out          io.Writer
}

// Env names the CLI sets on the probe container. The admission policy admits
// env entries with literal values only (no valueFrom).
const (
	EnvSession     = "KD_SESSION"
	EnvNode        = "KD_NODE"
	EnvCountStart  = "KD_COUNT_START" // unix ns, node-skew corrected
	EnvEnd         = "KD_END"         // unix ns, node-skew corrected
	EnvPeriod      = "KD_PERIOD"
	EnvMaxStorages = "KD_MAX_STORAGES"
	EnvBudget      = "KD_BUDGET_PER_MIN"
	EnvPods        = "KD_PODS" // JSON: {"<uid>": {"ports":[...], "out":true}}
	EnvCIDRs       = "KD_CLUSTER_CIDRS"
	EnvCgroupRoot  = "KD_CGROUP_ROOT"
)

// PodSpec is the per-pod configuration in EnvPods.
type PodSpec struct {
	Ports []uint16 `json:"ports,omitempty"`
	Out   bool     `json:"out,omitempty"`
}

// ConfigFromEnv builds a Config from env values.
func ConfigFromEnv(get func(string) string) (Config, error) {
	c := Config{
		Session:      get(EnvSession),
		Node:         get(EnvNode),
		CgroupRoot:   get(EnvCgroupRoot),
		Period:       10 * time.Second,
		MaxStorages:  200000,
		BudgetPerMin: 2 << 20,
		Ports:        map[string][]uint16{},
		OutOfScope:   map[string]bool{},
	}
	if c.CgroupRoot == "" {
		c.CgroupRoot = "/host/sys/fs/cgroup"
	}
	ns := func(name string) (time.Time, error) {
		v := get(name)
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return time.Time{}, fmt.Errorf("%s=%q: %w", name, v, err)
		}
		return time.Unix(0, n), nil
	}
	var err error
	if c.CountStart, err = ns(EnvCountStart); err != nil {
		return c, err
	}
	if c.End, err = ns(EnvEnd); err != nil {
		return c, err
	}
	if !c.End.After(c.CountStart) {
		return c, fmt.Errorf("end %v is not after the counting start %v", c.End, c.CountStart)
	}
	if v := get(EnvPeriod); v != "" {
		if c.Period, err = time.ParseDuration(v); err != nil || c.Period < time.Second {
			return c, fmt.Errorf("%s=%q: want a duration of at least 1s", EnvPeriod, v)
		}
	}
	if v := get(EnvMaxStorages); v != "" {
		if c.MaxStorages, err = strconv.ParseUint(v, 10, 64); err != nil {
			return c, fmt.Errorf("%s: %w", EnvMaxStorages, err)
		}
	}
	if v := get(EnvBudget); v != "" {
		if c.BudgetPerMin, err = strconv.Atoi(v); err != nil {
			return c, fmt.Errorf("%s: %w", EnvBudget, err)
		}
	}
	if v := get(EnvPods); v != "" {
		var pods map[string]PodSpec
		if err := json.Unmarshal([]byte(v), &pods); err != nil {
			return c, fmt.Errorf("%s: %w", EnvPods, err)
		}
		for uid, p := range pods {
			c.Ports[uid] = p.Ports
			if p.Out {
				c.OutOfScope[uid] = true
			}
		}
	}
	for _, s := range strings.Split(get(EnvCIDRs), ",") {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return c, fmt.Errorf("%s: %w", EnvCIDRs, err)
		}
		c.ClusterCIDRs = append(c.ClusterCIDRs, p)
	}
	return c, nil
}
