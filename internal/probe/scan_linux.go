// SPDX-License-Identifier: GPL-3.0-or-later

package probe

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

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
