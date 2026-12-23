// Copyright (c) 2026 homerl
// SPDX-License-Identifier: LicenseRef-MITNC-1.0
//
// MIT + NO CLAUDE License (MITNC-1.0) - see LICENSE.

package restore

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"xfsv5_undelete/internal/pack"
	"xfsv5_undelete/internal/xfsv5"
)

// resolveTier2Low32 resolves a 0xffff deleted directory entry whose high 32 bits of inumber were overwritten,
// using four-way cross-verification:
//  1. Same-AG locality (XFS default file allocation places files in the parent directory's AG)
//  2. ftype vs inode format consistency
//  3. ctime proximity to parent directory / sibling deleted files
//  4. On-demand 512B file header Magic vs filename extension check (only triggered on multi-candidate conflict)
func resolveTier2Low32(
	edge fileEdgeItem,
	name string,
	candidates []pack.InodeRec,
	hasActiveConflict bool,
	parentCTime int64,
	m pack.Manifest,
	devFile *os.File,
	journalExts map[uint64]pack.JournalExtRec,
	fsbToOff xfsv5.FSBConverter,
	inodeBuf []byte,
) (pack.InodeRec, bool) {
	var zero pack.InodeRec
	if len(candidates) == 0 {
		return zero, false
	}

	var agShift uint
	hasAG := m.InodeSize > 0 && m.BlockSize >= uint32(m.InodeSize) && m.AGBlkLog > 0
	if hasAG {
		inoPerBlkLog := log2Uint64(uint64(m.BlockSize) / uint64(m.InodeSize))
		agShift = uint(m.AGBlkLog) + inoPerBlkLog
	}
	dirAG := edge.DirIno >> agShift

	bestIdx := -1
	bestScore := -1000
	tie := false

	for i, cand := range candidates {
		score := 0
		sameAG := false

		// 1. Same-AG locality
		if hasAG {
			candAG := cand.Ino >> agShift
			if candAG == dirAG {
				score += 40
				sameAG = true
			} else if absDiffUint64(candAG, dirAG) == 1 {
				score += 10
			} else if hasActiveConflict {
				// If an active (reused) inode shares this low32, penalize far cross-AG candidates
				// so they cannot win without strong Magic confirmation.
				score -= 35
			}
		}

		// 2. ftype vs inode format consistency
		switch edge.FType {
		case xfsv5.FTypeRegFile:
			if cand.Format == xfsv5.DinodeFmtExtents || cand.Format == xfsv5.DinodeFmtBTree {
				score += 25
			} else if cand.Format == xfsv5.DinodeFmtLocal {
				score -= 40
			}
		case xfsv5.FTypeSymlink:
			if cand.Format == xfsv5.DinodeFmtLocal || cand.Format == xfsv5.DinodeFmtExtents {
				score += 25
			}
		}

		// 3. ctime window correlation
		if parentCTime > 0 && cand.CTimeSec > 0 {
			diff := absDiffInt64(cand.CTimeSec, parentCTime)
			if diff <= 300 {
				score += 20
			} else if diff <= 3600 {
				score += 10
			}
		}

		// 4. On-demand 512B Magic vs extension check
		magicScore := 0
		if devFile != nil {
			if hdr, ok := readFirst512Bytes(devFile, m, cand, journalExts, fsbToOff, inodeBuf); ok {
				magicScore = matchExtMagicScore(name, hdr)
				score += magicScore
			}
		}

		// Reject hard Magic mismatch or cross-AG active-conflict without Magic confirmation
		if magicScore < 0 {
			continue
		}
		if hasActiveConflict && hasAG && !sameAG && magicScore <= 0 {
			continue
		}

		if score > bestScore {
			bestScore = score
			bestIdx = i
			tie = false
		} else if score == bestScore {
			tie = true
		}
	}

	if bestIdx < 0 || tie || bestScore <= 0 {
		return zero, false
	}
	return candidates[bestIdx], true
}

func readFirst512Bytes(
	devFile *os.File,
	m pack.Manifest,
	rec pack.InodeRec,
	journalExts map[uint64]pack.JournalExtRec,
	fsbToOff xfsv5.FSBConverter,
	inodeBuf []byte,
) ([]byte, bool) {
	if devFile == nil {
		return nil, false
	}
	var exts []xfsv5.Extent
	var effSize uint64

	// 1. Try journal/BMA3 extents first if inode was truncated
	if rec.Size == 0 && journalExts != nil {
		if je, ok := journalExts[rec.Ino]; ok && len(je.Extents) > 0 {
			exts = je.Extents
			effSize = je.Size
		}
	}

	// 2. Otherwise read on-disk dinode (active extents or residual data fork / BMBT for deleted rm files)
	if len(exts) == 0 {
		if _, err := devFile.ReadAt(inodeBuf, int64(rec.DiskOffset)); err != nil {
			return nil, false
		}
		d, err := xfsv5.ParseDinode(inodeBuf)
		if err != nil {
			return nil, false
		}
		if d.Size > 0 {
			exts, err = xfsv5.ReadAllExtents(devFile, inodeBuf, d, m.BlockSize, fsbToOff)
			if err != nil {
				return nil, false
			}
			effSize = d.Size
		} else if d.IsDeleted() {
			if d.Format == xfsv5.DinodeFmtBTree {
				exts = xfsv5.ParseResidualBTreeExtents(devFile, inodeBuf, d, m.BlockSize, m.AGCount, m.AGBlocks, m.AGBlkLog, fsbToOff)
			} else {
				exts = xfsv5.ParseResidualExtents(inodeBuf, d, m.AGCount, m.AGBlocks, m.AGBlkLog)
				if len(exts) == 0 {
					exts = xfsv5.ParseResidualBTreeExtents(devFile, inodeBuf, d, m.BlockSize, m.AGCount, m.AGBlocks, m.AGBlkLog, fsbToOff)
				}
			}
			effSize = uint64(m.BlockSize)
		}
	}

	if len(exts) == 0 {
		return nil, false
	}
	for _, ext := range exts {
		if ext.Unwritten || ext.BlockCount == 0 {
			continue
		}
		readLen := uint64(512)
		if effSize > 0 && effSize < readLen {
			readLen = effSize
		}
		buf := make([]byte, readLen)
		if _, err := devFile.ReadAt(buf, int64(fsbToOff(ext.StartBlock))); err != nil {
			return nil, false
		}
		return buf, true
	}
	return nil, false
}

// matchExtMagicScore returns +50 on strong extension/magic match, -30 on mismatch, 0 if unknown.
func matchExtMagicScore(name string, hdr []byte) int {
	ext := strings.ToLower(filepath.Ext(name))
	if ext == "" || len(hdr) < 4 {
		return 0
	}

	checkPrefix := func(magic ...[]byte) int {
		for _, m := range magic {
			if bytes.HasPrefix(hdr, m) {
				return 50
			}
		}
		return -30
	}

	switch ext {
	case ".pdf":
		return checkPrefix([]byte("%PDF-"))
	case ".jpg", ".jpeg":
		return checkPrefix([]byte{0xff, 0xd8, 0xff})
	case ".png":
		return checkPrefix([]byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a})
	case ".gif":
		return checkPrefix([]byte("GIF87a"), []byte("GIF89a"))
	case ".gz", ".tgz":
		return checkPrefix([]byte{0x1f, 0x8b})
	case ".zip", ".docx", ".xlsx", ".pptx", ".jar":
		return checkPrefix([]byte{'P', 'K', 0x03, 0x04})
	case ".xz":
		return checkPrefix([]byte{0xfd, '7', 'z', 'X', 'Z', 0x00})
	case ".zst":
		return checkPrefix([]byte{0x28, 0xb5, 0x2f, 0xfd})
	case ".sqlite", ".db":
		return checkPrefix([]byte("SQLite format 3\x00"))
	case ".mp4", ".mov":
		if len(hdr) >= 8 && bytes.Equal(hdr[4:8], []byte("ftyp")) {
			return 50
		}
		return -30
	case ".txt", ".md", ".go", ".c", ".h", ".py", ".json", ".yaml", ".yml", ".csv", ".tsv", ".sh", ".log":
		if isMostlyText(hdr) {
			return 35
		}
		return -30
	default:
		return 0
	}
}

func isMostlyText(b []byte) bool {
	// Strip block-aligned trailing NUL padding (common on deleted residual_fork / EFI files < 512B).
	trimmed := bytes.TrimRight(b, "\x00")
	if len(trimmed) == 0 || bytes.IndexByte(trimmed, 0) >= 0 || !utf8.Valid(trimmed) {
		return false
	}
	printable := 0
	for _, c := range trimmed {
		if c == '\n' || c == '\r' || c == '\t' || (c >= 0x20 && c <= 0x7e) || c >= 0x80 {
			printable++
		}
	}
	return printable*10 >= len(trimmed)*9
}

func log2Uint64(v uint64) uint {
	var l uint
	for (uint64(1) << l) < v {
		l++
	}
	return l
}

func absDiffUint64(a, b uint64) uint64 {
	if a > b {
		return a - b
	}
	return b - a
}

func absDiffInt64(a, b int64) int64 {
	if a > b {
		return a - b
	}
	return b - a
}
