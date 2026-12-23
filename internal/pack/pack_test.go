// Copyright (c) 2026 homerl
// SPDX-License-Identifier: LicenseRef-MITNC-1.0
//
// MIT + NO CLAUDE License (MITNC-1.0) - see LICENSE.

package pack

import (
	"testing"

	"xfsv5_undelete/internal/xfsv5"
)

func TestBucketedJournalExtentsAndMerge(t *testing.T) {
	p1 := t.TempDir()
	p2 := t.TempDir()
	merged := t.TempDir()

	m := Manifest{
		UUID:       "8597afa9-9b25-41dc-a71f-47d266b546d2",
		BlockSize:  4096,
		InodeSize:  512,
		NumBuckets: 8,
	}

	w1, err := CreateWriter(p1, m)
	if err != nil {
		t.Fatal(err)
	}
	_ = w1.WriteInode(InodeRec{Ino: 1001, DiskOffset: 4096, Size: 100, Mode: xfsv5.ModeReg | 0644})
	_ = w1.WriteFileEdge(FileEdgeRec{FileIno: 1001, DirIno: 128, FType: xfsv5.FTypeRegFile, Tier: Tier1Certain, Name: "a.txt"})
	_ = w1.WriteJournalExt(JournalExtRec{
		Ino:     2003,
		Size:    8192,
		LSN:     0,
		Extents: []xfsv5.Extent{{StartOff: 0, StartBlock: 100, BlockCount: 2}},
	})
	w1.MarkJournalScanned()
	if err := w1.Close(); err != nil {
		t.Fatal(err)
	}

	w2, err := CreateWriter(p2, m)
	if err != nil {
		t.Fatal(err)
	}
	// Duplicate inode/edge + second BMA3 leaf for same ino 2003
	_ = w2.WriteInode(InodeRec{Ino: 1001, DiskOffset: 4096, Size: 100, Mode: xfsv5.ModeReg | 0644})
	_ = w2.WriteFileEdge(FileEdgeRec{FileIno: 1001, DirIno: 128, FType: xfsv5.FTypeRegFile, Tier: Tier1Certain, Name: "a.txt"})
	_ = w2.WriteJournalExt(JournalExtRec{
		Ino:     2003,
		Size:    16384,
		LSN:     0,
		Extents: []xfsv5.Extent{{StartOff: 2, StartBlock: 200, BlockCount: 2}},
	})
	if err := w2.Close(); err != nil {
		t.Fatal(err)
	}

	outM, err := Merge(merged, []string{p1, p2})
	if err != nil {
		t.Fatalf("Merge: %v", err)
	}
	if !outM.JournalScanned {
		t.Fatalf("expected JournalScanned=true after merge")
	}
	if outM.Inodes != 1 || outM.FileEdges != 1 {
		t.Fatalf("expected deduped 1 inode / 1 file edge, got %d / %d", outM.Inodes, outM.FileEdges)
	}

	b := int(2003 & uint64(outM.NumBuckets-1))
	jeMap, err := LoadJournalExtentsBucket(merged, b, outM.NumBuckets)
	if err != nil {
		t.Fatalf("LoadJournalExtentsBucket: %v", err)
	}
	rec, ok := jeMap[2003]
	if !ok || len(rec.Extents) != 2 || rec.Extents[0].StartOff != 0 || rec.Extents[1].StartOff != 2 {
		t.Fatalf("expected merged 2 extents for ino 2003, got %+v", rec)
	}
}
