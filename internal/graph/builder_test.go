// Copyright (c) 2026 homerl
// SPDX-License-Identifier: LicenseRef-MITNC-1.0
//
// MIT + NO CLAUDE License (MITNC-1.0) - see LICENSE.

package graph

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"xfsv5_undelete/internal/pack"
)

func TestBuildLow32DeletedDirResolutionAndTierIsolation(t *testing.T) {
	dir := t.TempDir()
	// Simulate >32-bit 492TiB filesystem: AGShift = 28 + 3 = 31 (each AG = 1<<31 inos)
	m := pack.Manifest{
		ScanMode:     "full",
		UUID:         "9426b17f-8b64-44fa-bff8-8672e209b6fe",
		DeviceSize:   uint64(1) << 40,
		Ranges:       []pack.ByteRange{{Start: 0, End: uint64(1) << 40}},
		BlockSize:    4096,
		DirBlockSize: 4096,
		InodeSize:    512,
		AGBlocks:     268435392,
		AGCount:      492,
		AGBlkLog:     28,
		RootIno:      512,
		MaxIno:       uint64(1) << 40,
		NumBuckets:   16,
	}
	w, err := pack.CreateWriter(dir, m)
	if err != nil {
		t.Fatalf("CreateWriter: %v", err)
	}

	// Real 64-bit directory in AG 5 (ino = (5 << 31) | 0x123456)
	realSubDir := (uint64(5) << 31) | 0x123456
	childDir := (uint64(5) << 31) | 0x222222
	// Child's ".." edge establishes realSubDir as a known 64-bit dir node
	_ = w.WriteDirEdge(pack.DirEdgeRec{ParentIno: realSubDir, DirIno: childDir, Flags: pack.EdgeFlagDotDot, Tier: pack.Tier1Certain})
	_ = w.WriteDirEdge(pack.DirEdgeRec{ParentIno: realSubDir, DirIno: childDir, Tier: pack.Tier1Certain, Name: "leaf"})
	// Parent's 0xffff deleted directory entry only has low32 = uint32(realSubDir)
	_ = w.WriteDirEdge(pack.DirEdgeRec{
		ParentIno: 512,
		DirIno:    uint64(uint32(realSubDir)),
		Flags:     pack.EdgeFlagDeleted,
		Tier:      pack.Tier2Inferred,
		Name:      "project_deleted",
	})
	// A bad-CRC Tier 2 directory edge that MUST NOT leak into Tier 1
	badCRCDir := (uint64(5) << 31) | 0x333333
	_ = w.WriteDirEdge(pack.DirEdgeRec{
		ParentIno: 512,
		DirIno:    badCRCDir,
		Flags:     pack.EdgeFlagBadCRC,
		Tier:      pack.Tier2Inferred,
		Name:      "bad_crc_dir",
	})
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Tier 1 build: unique low32 match MUST heal realSubDir -> /project_deleted, while badCRCDir MUST be excluded!
	skel1, err := BuildWithTier(dir, pack.Tier1Certain)
	if err != nil {
		t.Fatalf("BuildWithTier(1): %v", err)
	}
	p, full := skel1.ResolvePath(childDir)
	if !full || p != "/project_deleted/leaf" {
		t.Fatalf("expected /project_deleted/leaf (full=true), got %q (full=%v)", p, full)
	}
	if _, leaked := skel1.Index[badCRCDir]; leaked {
		t.Fatalf("Tier 2 bad-CRC dir leaked into Tier 1 skeleton")
	}

	// Tier 2 build: badCRCDir IS included
	skel2, err := BuildWithTier(dir, pack.Tier2Inferred)
	if err != nil {
		t.Fatalf("BuildWithTier(2): %v", err)
	}
	p2, full2 := skel2.ResolvePath(badCRCDir)
	if !full2 || p2 != "/bad_crc_dir" {
		t.Fatalf("expected /bad_crc_dir in Tier 2, got %q (full=%v)", p2, full2)
	}
}

func TestEscapeTSVAndExport(t *testing.T) {
	if got := EscapeTSV("a\tb\nc\rd"); got != `a\tb\nc\rd` {
		t.Fatalf("EscapeTSV mismatch: got %q", got)
	}
	dir := t.TempDir()
	m := pack.Manifest{UUID: "9426b17f-8b64-44fa-bff8-8672e209b6fe", RootIno: 128, MaxIno: 1000, NumBuckets: 4}
	w, err := pack.CreateWriter(dir, m)
	if err != nil {
		t.Fatal(err)
	}
	_ = w.WriteDirEdge(pack.DirEdgeRec{ParentIno: 128, DirIno: 256, Tier: pack.Tier1Certain, Name: "bad\tname\nline"})
	_ = w.Close()

	skel, err := Build(dir)
	if err != nil {
		t.Fatal(err)
	}
	tsvPath := filepath.Join(dir, "dirs.tsv")
	if err := skel.ExportTSV(tsvPath); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(tsvPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 3 { // header + root + 1 child (no broken newline!)
		t.Fatalf("expected 3 lines in TSV (escaped newline), got %d:\n%s", len(lines), string(raw))
	}
}
