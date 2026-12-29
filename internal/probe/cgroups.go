// SPDX-License-Identifier: GPL-3.0-or-later

package probe

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// CgroupInfo is what a cgroup directory's path says about its pod.
type CgroupInfo struct {
	ID        uint64
	Path      string
	PodUID    string
	Container string
}

// parsePath extracts the pod UID and container ID from a kubelet cgroup path,
// for the systemd and cgroupfs drivers and the containerd, CRI-O and Docker
// runtimes.
func parsePath(path string) (podUID, container string) {
	for _, seg := range strings.Split(path, "/") {
		s := strings.TrimSuffix(strings.TrimSuffix(seg, ".slice"), ".scope")
		switch {
		case strings.Contains(s, "kubepods") && strings.Contains(s, "-pod"):
			// systemd: kubepods-burstable-pod<uid with _>, or with a kubelet
			// cgroupRoot such as kind's /kubelet: kubelet-kubepods-…-pod<uid>
			uid := s[strings.LastIndex(s, "-pod")+4:]
			podUID = strings.ReplaceAll(uid, "_", "-")
		case strings.HasPrefix(s, "pod") && len(s) > 3 && strings.Count(s, "-") == 4:
			// cgroupfs: pod<uid>
			podUID = s[3:]
		case podUID != "" && container == "":
			if strings.HasPrefix(s, "crio-conmon-") {
				continue // CRI-O's monitor process, not a container
			}
			for _, p := range []string{"cri-containerd-", "crio-", "docker-", "containerd-"} {
				if strings.HasPrefix(s, p) {
					container = s[len(p):]
				}
			}
			if container == "" && len(s) == 64 && isHex(s) {
				container = s
			}
		}
	}
	return podUID, container
}

func isHex(s string) bool {
	for _, c := range s {
		if !strings.ContainsRune("0123456789abcdef", c) {
			return false
		}
	}
	return true
}

func inode(path string) (uint64, bool) {
	fi, err := os.Stat(path)
	if err != nil {
		return 0, false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return st.Ino, true
}

// ScanKubepods walks the cgroup root and returns every cgroup at or below a
// kubepods hierarchy (the cgroup id is the directory's inode number).
func ScanKubepods(root string) ([]CgroupInfo, error) {
	var out []CgroupInfo
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // a cgroup removed during the walk
		}
		if !d.IsDir() {
			return nil
		}
		rel := strings.TrimPrefix(p, root)
		if !strings.Contains(rel, "kubepods") {
			if rel != "" && strings.Count(rel, "/") > 2 {
				return fs.SkipDir
			}
			return nil
		}
		id, ok := inode(p)
		if !ok {
			return nil
		}
		uid, ctr := parsePath(rel)
		out = append(out, CgroupInfo{ID: id, Path: rel, PodUID: uid, Container: ctr})
		return nil
	})
	return out, err
}
