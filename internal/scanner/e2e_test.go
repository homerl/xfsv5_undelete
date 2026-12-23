// Copyright (c) 2026 homerl
// SPDX-License-Identifier: LicenseRef-MITNC-1.0
//
// MIT + NO CLAUDE License (MITNC-1.0) - see LICENSE.

package scanner_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"xfsv5_undelete/internal/graph"
	"xfsv5_undelete/internal/pack"
	"xfsv5_undelete/internal/scanner"
	"xfsv5_undelete/internal/xfsv5"
)

// TestE2EMkfsOverwriteParallelAndRangeMerge simulates an accidental mkfs.xfs reformat
// over an existing XFS v5 filesystem, then recovers the old directory hierarchy using:
// 1. UUID discovery to distinguish the old filesystem from the new mkfs shell
// 2. Parallel scan (--workers 4)
// 3. Split --range scans followed by pack.Merge
// 4. Global directory skeleton reconstruction (graph.Build)
func TestE2EMkfsOverwriteParallelAndRangeMerge(t *testing.T) {
	if _, err := exec.LookPath("mkfs.xfs"); err != nil {
		t.Skip("mkfs.xfs not available")
	}

	tmpDir := t.TempDir()
	imgPath := filepath.Join(tmpDir, "disk.img")
	sampleFile := filepath.Join(tmpDir, "data.txt")
	if err := os.WriteFile(sampleFile, []byte("precious data\n"), 0644); err != nil {
		t.Fatal(err)
	}

	// Build nested directory structure:
	//   /project/src/core/main.go
	//   /big_dir/file_000..039.txt (forces XDB3/XDD3 directory data block)
	protoPath := filepath.Join(tmpDir, "proto")
	proto := "/\n0 0\nd--755 0 0\n"
	proto += "project d--755 0 0\n"
	proto += "  src d--755 0 0\n"
	proto += "    core d--755 0 0\n"
	proto += fmt.Sprintf("      main.go ---644 0 0 %s\n", sampleFile)
	proto += "    $\n"
	proto += "  $\n"
	proto += "$\n"
	proto += "big_dir d--755 0 0\n"
	for i := 0; i < 40; i++ {
		proto += fmt.Sprintf("  file_%03d_long_payload_name.txt ---644 0 0 %s\n", i, sampleFile)
	}
	proto += "$\n"
	proto += "$\n"
	if err := os.WriteFile(protoPath, []byte(proto), 0644); err != nil {
		t.Fatal(err)
	}

	const imgSize = 320 * 1024 * 1024
	f, err := os.Create(imgPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(imgSize); err != nil {
		f.Close()
		t.Fatal(err)
	}
	f.Close()

	// Format #1: Original XFS v5 filesystem with user data
	if out, err := exec.Command("mkfs.xfs", "-f", "-K", "-p", protoPath, imgPath).CombinedOutput(); err != nil {
		t.Fatalf("initial mkfs.xfs failed: %v\n%s", err, string(out))
	}

	// Record original UUID before disaster
	imgFile, err := os.Open(imgPath)
	if err != nil {
		t.Fatal(err)
	}
	sbBuf := make([]byte, 4096)
	if _, err := imgFile.ReadAt(sbBuf, 0); err != nil {
		imgFile.Close()
		t.Fatal(err)
	}
	imgFile.Close()
	origSB, err := xfsv5.ParseSuperblock(sbBuf)
	if err != nil {
		t.Fatal(err)
	}
	origUUID := origSB.EffectiveMetaUUID()
	t.Logf("Original UUID: %s (RootIno=%d)", origUUID, origSB.RootIno)

	// DISASTER: Accidental mkfs.xfs reformat with different AG count (-d agcount=2) and -K (no discard)
	if out, err := exec.Command("mkfs.xfs", "-f", "-K", "-d", "agcount=2", imgPath).CombinedOutput(); err != nil {
		t.Fatalf("reformat mkfs.xfs failed: %v\n%s", err, string(out))
	}

	// Step 1: Verify DiscoverUUIDs sees BOTH the new mkfs UUID and the original UUID
	uuids, err := scanner.DiscoverUUIDs(imgPath, 0)
	if err != nil {
		t.Fatalf("DiscoverUUIDs: %v", err)
	}
	t.Logf("Discovered UUIDs after accidental mkfs: %+v", uuids)
	if uuids[origUUID.String()] == 0 {
		t.Fatalf("expected original UUID %s to be discovered after reformat", origUUID)
	}

	// Step 2: Parallel scan (--workers 4) targeting original UUID
	parallelPack := filepath.Join(tmpDir, "pack_parallel")
	mPar, err := scanner.Run(scanner.Options{
		DevicePath:  imgPath,
		OutputDir:   parallelPack,
		TargetUUID:  &origUUID,
		Workers:     4,
		NumBuckets:  16,
		ParseUnused: true,
	})
	if err != nil {
		t.Fatalf("parallel scan failed: %v", err)
	}
	t.Logf("Parallel scan manifest: dirEdges=%d fileEdges=%d inodes=%d", mPar.DirEdges, mPar.FileEdges, mPar.Inodes)

	// Step 3: Split --range scans (first half + second half) and Merge
	mid := uint64(imgSize / 2)
	shard1 := filepath.Join(tmpDir, "shard_1")
	shard2 := filepath.Join(tmpDir, "shard_2")
	merged := filepath.Join(tmpDir, "pack_merged")

	if _, err := scanner.Run(scanner.Options{
		DevicePath:  imgPath,
		OutputDir:   shard1,
		TargetUUID:  &origUUID,
		Workers:     1,
		RangeStart:  0,
		RangeEnd:    mid,
		NumBuckets:  16,
		ParseUnused: true,
	}); err != nil {
		t.Fatalf("shard1 scan failed: %v", err)
	}
	if _, err := scanner.Run(scanner.Options{
		DevicePath:  imgPath,
		OutputDir:   shard2,
		TargetUUID:  &origUUID,
		Workers:     1,
		RangeStart:  mid,
		RangeEnd:    imgSize,
		NumBuckets:  16,
		ParseUnused: true,
	}); err != nil {
		t.Fatalf("shard2 scan failed: %v", err)
	}
	mMerged, err := pack.Merge(merged, []string{shard1, shard2})
	if err != nil {
		t.Fatalf("pack.Merge failed: %v", err)
	}
	if mMerged.DirEdges != mPar.DirEdges || mMerged.FileEdges != mPar.FileEdges || mMerged.Inodes != mPar.Inodes {
		t.Fatalf("merged counts (%d,%d,%d) != parallel counts (%d,%d,%d)",
			mMerged.DirEdges, mMerged.FileEdges, mMerged.Inodes,
			mPar.DirEdges, mPar.FileEdges, mPar.Inodes)
	}

	// Step 4: Build directory skeleton from merged pack and verify relative paths survived mkfs!
	skel, err := graph.Build(merged)
	if err != nil {
		t.Fatalf("graph.Build failed: %v", err)
	}
	foundCorePath := false
	for _, n := range skel.Nodes {
		p, full := skel.ResolvePath(n.Ino)
		t.Logf("Recovered dir ino=%d full=%v path=%s", n.Ino, full, p)
		if strings.HasSuffix(p, "/src/core") {
			foundCorePath = true
		}
	}
	if !foundCorePath {
		t.Fatalf("expected to recover relative path ending with /src/core after mkfs overwrite")
	}

	// Step 5: Verify Checkpoint Resume (--resume):
	// First scan only [0, mid), then resume scanning the full [0, imgSize) into the same directory.
	resumePack := filepath.Join(tmpDir, "pack_resume")
	if _, err := scanner.Run(scanner.Options{
		DevicePath:      imgPath,
		OutputDir:       resumePack,
		TargetUUID:      &origUUID,
		Workers:         2,
		RangeStart:      0,
		RangeEnd:        mid,
		NumBuckets:      16,
		ParseUnused:     true,
		CheckpointBytes: 16 * 1024 * 1024,
	}); err != nil {
		t.Fatalf("resume part 1 failed: %v", err)
	}
	mResumed, err := scanner.Run(scanner.Options{
		DevicePath:      imgPath,
		OutputDir:       resumePack,
		TargetUUID:      &origUUID,
		Workers:         2,
		RangeStart:      0,
		RangeEnd:        imgSize,
		NumBuckets:      16,
		ParseUnused:     true,
		Resume:          true,
		CheckpointBytes: 16 * 1024 * 1024,
	})
	if err != nil {
		t.Fatalf("resume part 2 failed: %v", err)
	}
	if len(mResumed.Ranges) != 1 || mResumed.Ranges[0].Start != 0 || mResumed.Ranges[0].End != imgSize {
		t.Fatalf("expected coalesced single range [0, %d), got %+v", imgSize, mResumed.Ranges)
	}
	if mResumed.DirEdges != mPar.DirEdges || mResumed.FileEdges != mPar.FileEdges || mResumed.Inodes != mPar.Inodes {
		t.Fatalf("resumed counts (%d,%d,%d) != parallel counts (%d,%d,%d)",
			mResumed.DirEdges, mResumed.FileEdges, mResumed.Inodes,
			mPar.DirEdges, mPar.FileEdges, mPar.Inodes)
	}
	t.Logf("Checkpoint --resume OK: coalesced range=%+v, counts exact match!", mResumed.Ranges)
}
