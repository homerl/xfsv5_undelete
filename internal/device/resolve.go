// Copyright (c) 2026 homerl
// SPDX-License-Identifier: LicenseRef-MITNC-1.0
//
// MIT + NO CLAUDE License (MITNC-1.0) - see LICENSE.

package device

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ResolvedTarget describes the resolved block device or image file to scan.
type ResolvedTarget struct {
	InputPath  string
	DevicePath string
	MountPoint string // Non-empty if resolved from /proc/mounts
	ReadOnly   bool   // True if mounted read-only (only meaningful when MountPoint != "")
}

// Resolve accepts either a block device/image file path or a mountpoint directory.
// If inputPath is a directory, it looks up the underlying block device in /proc/mounts.
func Resolve(inputPath string) (*ResolvedTarget, error) {
	clean, err := filepath.Abs(inputPath)
	if err != nil {
		return nil, err
	}
	fi, err := os.Stat(clean)
	if err != nil {
		return nil, err
	}
	if !fi.IsDir() {
		return &ResolvedTarget{
			InputPath:  inputPath,
			DevicePath: clean,
		}, nil
	}

	// Directory input: resolve longest matching mountpoint from /proc/mounts
	// so passing a subdirectory under a mountpoint (e.g. /mnt/data/project) also works.
	f, err := os.Open("/proc/mounts")
	if err != nil {
		return nil, fmt.Errorf("open /proc/mounts: %w", err)
	}
	defer f.Close()

	var best *ResolvedTarget
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 4 {
			continue
		}
		dev, mp, fsType, opts := fields[0], unescapeMountPath(fields[1]), fields[2], fields[3]
		if !isSameOrSubpath(clean, mp) {
			continue
		}
		if best == nil || len(mp) > len(best.MountPoint) {
			ro := false
			for _, opt := range strings.Split(opts, ",") {
				if opt == "ro" {
					ro = true
					break
				}
			}
			best = &ResolvedTarget{
				InputPath:  inputPath,
				DevicePath: dev,
				MountPoint: mp,
				ReadOnly:   ro,
			}
			if fsType != "xfs" {
				// Keep tracking longest mountpoint so we report accurate fsType if nested
				best.DevicePath = ""
				best.InputPath = fsType
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if best == nil {
		return nil, fmt.Errorf("path %s is a directory but not under an active mountpoint", clean)
	}
	if best.DevicePath == "" {
		return nil, fmt.Errorf("path %s is on mountpoint %s (%s), not xfs", clean, best.MountPoint, best.InputPath)
	}
	return best, nil
}

func isSameOrSubpath(path, mountPoint string) bool {
	if mountPoint == "/" {
		return strings.HasPrefix(path, "/")
	}
	return path == mountPoint || strings.HasPrefix(path, mountPoint+"/")
}

func unescapeMountPath(s string) string {
	s = strings.ReplaceAll(s, `\040`, " ")
	s = strings.ReplaceAll(s, `\011`, "\t")
	s = strings.ReplaceAll(s, `\012`, "\n")
	s = strings.ReplaceAll(s, `\134`, `\`)
	return s
}
