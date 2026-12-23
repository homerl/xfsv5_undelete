// Copyright (c) 2026 homerl
// SPDX-License-Identifier: LicenseRef-MITNC-1.0
//
// MIT + NO CLAUDE License (MITNC-1.0) - see LICENSE.

package restore_test

import (
	"fmt"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"xfsv5_undelete/internal/graph"
	"xfsv5_undelete/internal/pack"
	"xfsv5_undelete/internal/restore"
	"xfsv5_undelete/internal/xfsv5"
)

// TestScale100KFilesEndToEnd benchmarks pack writing, pointer-free Merge dedup,
// global directory skeleton build, and per-bucket Sort-Merge Join at 100,000 files + 5,000 dirs.
func TestScale100KFilesEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping 100K scale test in -short mode")
	}

	const (
		numDirs    = 5000
		numFiles   = 100000
		numBuckets = 64
	)

	tmpDir := t.TempDir()
	shard1 := filepath.Join(tmpDir, "shard1")
	shard2 := filepath.Join(tmpDir, "shard2")
	merged := filepath.Join(tmpDir, "merged")

	baseManifest := pack.Manifest{
		UUID:       "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
		BlockSize:  4096,
		InodeSize:  512,
		AGBlocks:   1310720,
		AGBlkLog:   21,
		RootIno:    128,
		MaxIno:     1 << 30,
		NumBuckets: numBuckets,
	}

	t0 := time.Now()
	w1, err := pack.CreateWriter(shard1, baseManifest)
	if err != nil {
		t.Fatal(err)
	}
	w2, err := pack.CreateWriter(shard2, baseManifest)
	if err != nil {
		t.Fatal(err)
	}

	// Create 5,000 nested directories (10-level deep tree) split across 2 shards with overlap
	for d := 0; d < numDirs; d++ {
		dirIno := uint64(1000 + d)
		parentIno := uint64(128)
		if d >= 10 {
			parentIno = uint64(1000 + (d / 10))
		}
		rec := pack.DirEdgeRec{
			ParentIno: parentIno,
			DirIno:    dirIno,
			Tier:      pack.Tier1Certain,
			Name:      fmt.Sprintf("dir_%05d", d),
		}
		if d < numDirs/2+200 { // intentional overlap to exercise Merge dedup
			if err := w1.WriteDirEdge(rec); err != nil {
				t.Fatal(err)
			}
		}
		if d >= numDirs/2-200 {
			if err := w2.WriteDirEdge(rec); err != nil {
				t.Fatal(err)
			}
		}
	}

	// Create 100,000 files distributed across the 5,000 directories across 2 shards
	for i := 0; i < numFiles; i++ {
		fileIno := uint64(100000 + i)
		dirIno := uint64(1000 + (i % numDirs))
		inoRec := pack.InodeRec{
			Ino:        fileIno,
			DiskOffset: fileIno * 512,
			Size:       4096,
			Mode:       xfsv5.ModeReg | 0644,
			Format:     xfsv5.DinodeFmtExtents,
		}
		feRec := pack.FileEdgeRec{
			FileIno: fileIno,
			DirIno:  dirIno,
			FType:   xfsv5.FTypeRegFile,
			Tier:    pack.Tier1Certain,
			Name:    fmt.Sprintf("file_%06d.dat", i),
		}
		if i < numFiles/2+500 {
			if err := w1.WriteInode(inoRec); err != nil {
				t.Fatal(err)
			}
			if err := w1.WriteFileEdge(feRec); err != nil {
				t.Fatal(err)
			}
		}
		if i >= numFiles/2-500 {
			if err := w2.WriteInode(inoRec); err != nil {
				t.Fatal(err)
			}
			if err := w2.WriteFileEdge(feRec); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := w1.Close(); err != nil {
		t.Fatal(err)
	}
	if err := w2.Close(); err != nil {
		t.Fatal(err)
	}
	writeDur := time.Since(t0)

	// Merge with pointer-free sort dedup
	t1 := time.Now()
	mMerged, err := pack.Merge(merged, []string{shard1, shard2})
	if err != nil {
		t.Fatalf("Merge failed: %v", err)
	}
	mergeDur := time.Since(t1)
	if mMerged.DirEdges != numDirs || mMerged.FileEdges != numFiles || mMerged.Inodes != numFiles {
		t.Fatalf("dedup mismatch after merge: got dir=%d fe=%d ino=%d want (%d,%d,%d)",
			mMerged.DirEdges, mMerged.FileEdges, mMerged.Inodes, numDirs, numFiles, numFiles)
	}

	// Build global directory skeleton
	t2 := time.Now()
	skel, err := graph.Build(merged)
	if err != nil {
		t.Fatalf("graph.Build failed: %v", err)
	}
	buildDur := time.Since(t2)
	if len(skel.Nodes) != numDirs+1 { // +1 for RootIno 128
		t.Fatalf("expected %d skeleton nodes, got %d", numDirs+1, len(skel.Nodes))
	}

	// Per-bucket Sort-Merge Join (DryRun + TSV export)
	t3 := time.Now()
	tsvPath := filepath.Join(tmpDir, "100k.tsv")
	stats, err := restore.Run(restore.Options{
		PackDir:       merged,
		ExportListTSV: tsvPath,
		MaxTier:       1,
		DryRun:        true,
	})
	if err != nil {
		t.Fatalf("restore.Run failed: %v", err)
	}
	joinDur := time.Since(t3)
	if stats.MatchedFiles != numFiles {
		t.Fatalf("expected %d matched files, got %d", numFiles, stats.MatchedFiles)
	}

	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	t.Logf("100K-File Scale Benchmark (5K dirs, 100K files, 64 buckets, with shard overlap dedup):")
	t.Logf("  Write 2 shards: %v", writeDur)
	t.Logf("  Merge + dedup:  %v", mergeDur)
	t.Logf("  Graph Build:    %v", buildDur)
	t.Logf("  Sort-Merge Join:%v", joinDur)
	t.Logf("  HeapAlloc=%.1f MiB, TotalSys=%.1f MiB", float64(ms.HeapAlloc)/(1024*1024), float64(ms.Sys)/(1024*1024))
}
