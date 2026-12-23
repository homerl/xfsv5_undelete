// Copyright (c) 2026 homerl
// SPDX-License-Identifier: LicenseRef-MITNC-1.0
//
// MIT + NO CLAUDE License (MITNC-1.0) - see LICENSE.

package graph

import (
	"bufio"
	"fmt"
	"os"
	"slices"
	"strings"

	"xfsv5_undelete/internal/pack"
)

// DirNode is a pointer-free directory skeleton node for zero-GC-overhead scaling to tens of millions of dirs.
type DirNode struct {
	Ino       uint64
	ParentIno uint64
	NameOff   uint64
	NameLen   uint16
	Flags     uint8
	Tier      uint8
	Priority  uint8
}

// AltParentEdge preserves conflicting historical parent links (e.g. directory moved/reused across generations).
type AltParentEdge struct {
	DirIno    uint64
	ParentIno uint64
	NameOff   uint64
	NameLen   uint16
	Flags     uint8
	Tier      uint8
}

type pendingLow32DirEdge struct {
	ParentIno uint64
	Low32Ino  uint32
	NameOff   uint64
	NameLen   uint16
	Flags     uint8
	Tier      uint8
}

// Skeleton holds the global directory tree (full paths + orphaned subtrees + alt parent history) in memory.
type Skeleton struct {
	RootIno   uint64
	Nodes     []DirNode
	AltEdges  []AltParentEdge
	NameArena []byte
	Index     map[uint64]uint32 // ino -> index in Nodes (noscan map: zero GC pointer scanning)
}

// Build loads dir_edges.bin from a scan pack with default strict Tier 1 isolation.
func Build(packDir string) (*Skeleton, error) {
	return BuildWithTier(packDir, pack.Tier1Certain)
}

// BuildWithTier loads dir_edges.bin from a scan pack and constructs the global directory skeleton,
// strictly isolating edges to <= maxTier and resolving >32-bit 0xffff deleted directory edges
// against known 64-bit directory nodes (unique low32 match = Tier 1, same-AG match = Tier 2).
func BuildWithTier(packDir string, maxTier uint8) (*Skeleton, error) {
	if maxTier == 0 {
		maxTier = pack.Tier1Certain
	}
	m, err := pack.ReadManifest(packDir)
	if err != nil {
		return nil, err
	}
	fits32Bit := m.MaxIno > 0 && m.MaxIno <= (1<<32)
	fullDisk := isFullDiskCoverage(m)

	s := &Skeleton{
		RootIno:   m.RootIno,
		Nodes:     make([]DirNode, 0, 1024),
		NameArena: make([]byte, 0, 32*1024),
		Index:     make(map[uint64]uint32, 1024),
	}

	var pendingLow32 []pendingLow32DirEdge

	err = pack.StreamDirEdges(packDir, func(parentIno, dirIno uint64, flags, tier uint8, name []byte) error {
		if dirIno == 0 {
			return nil
		}
		isDeleted := (flags & pack.EdgeFlagDeleted) != 0
		isBadCRC := (flags & pack.EdgeFlagBadCRC) != 0

		// Upgrade <=32-bit 0xffff deleted edges to Tier 1 (unless bad CRC)
		if isDeleted && fits32Bit && !isBadCRC && tier == pack.Tier2Inferred {
			tier = pack.Tier1Certain
		}

		// Defer >32-bit 0xffff deleted directory edges to Pass 2 so we can match their low 32 bits
		// against real 64-bit directory nodes discovered from hdr.owner / ".." / active / journal edges.
		if isDeleted && !fits32Bit && dirIno <= 0xffffffff {
			// Always register parentIno as a known 64-bit directory node even if all its children were deleted
			if parentIno != 0 && (!isBadCRC || maxTier >= pack.Tier2Inferred) {
				s.ensureNode(parentIno)
			}
			if isBadCRC && maxTier < pack.Tier2Inferred {
				return nil
			}
			var nOff uint64
			var nLen uint16
			if len(name) > 0 {
				nOff = uint64(len(s.NameArena))
				nLen = uint16(len(name))
				s.NameArena = append(s.NameArena, name...)
			}
			pendingLow32 = append(pendingLow32, pendingLow32DirEdge{
				ParentIno: parentIno,
				Low32Ino:  uint32(dirIno),
				NameOff:   nOff,
				NameLen:   nLen,
				Flags:     flags,
				Tier:      tier,
			})
			return nil
		}

		// Strict tier isolation: never mix Tier 2+ edges into Tier 1 skeleton
		if tier > maxTier {
			return nil
		}

		s.addDirEdge(parentIno, dirIno, flags, tier, name, 0, 0, false)
		return nil
	})
	if err != nil {
		return nil, err
	}

	// Pass 2: Resolve >32-bit 0xffff deleted directory edges against known 64-bit directory nodes
	if len(pendingLow32) > 0 {
		byLow32 := make(map[uint32][]uint64, len(s.Nodes))
		for _, n := range s.Nodes {
			if n.Ino > 0 {
				low := uint32(n.Ino)
				byLow32[low] = append(byLow32[low], n.Ino)
			}
		}

		var agShift uint
		hasAG := m.InodeSize > 0 && m.BlockSize >= uint32(m.InodeSize) && m.AGBlkLog > 0
		if hasAG {
			inoPerBlk := uint64(m.BlockSize) / uint64(m.InodeSize)
			var inoPerBlkLog uint
			for v := inoPerBlk; v > 1; v >>= 1 {
				inoPerBlkLog++
			}
			agShift = uint(m.AGBlkLog) + inoPerBlkLog
		}

		for _, pe := range pendingLow32 {
			rawCands := byLow32[pe.Low32Ino]
			if len(rawCands) == 0 {
				continue
			}
			// Only consider candidate dirs without a conflicting confirmed parent (never steal a dir from another AG)
			var cands []uint64
			for _, c := range rawCands {
				if idx, ok := s.Index[c]; ok {
					pIno := s.Nodes[idx].ParentIno
					if pIno == 0 || pIno == pe.ParentIno {
						cands = append(cands, c)
					}
				}
			}
			if len(cands) == 0 {
				continue
			}
			isBadCRC := (pe.Flags & pack.EdgeFlagBadCRC) != 0
			var resolvedIno uint64
			var effTier uint8

			if len(rawCands) == 1 && len(cands) == 1 && fullDisk {
				// Global unique low-32 match across a full-disk scan -> Tier 1 deterministic (SPEC §4)
				resolvedIno = cands[0]
				effTier = pack.Tier1Certain
				if isBadCRC {
					effTier = pack.Tier2Inferred
				}
			} else if maxTier >= pack.Tier2Inferred && hasAG && pe.ParentIno != 0 {
				// Partial scan or multi-candidate conflict: require unique same-AG match (Tier 2)
				parentAG := pe.ParentIno >> agShift
				var agMatches []uint64
				for _, c := range cands {
					if (c >> agShift) == parentAG {
						agMatches = append(agMatches, c)
					}
				}
				if len(agMatches) == 1 {
					resolvedIno = agMatches[0]
					effTier = pack.Tier2Inferred
				}
			}

			if resolvedIno == 0 || effTier > maxTier {
				continue
			}
			s.addDirEdge(pe.ParentIno, resolvedIno, pe.Flags, effTier, nil, pe.NameOff, pe.NameLen, true)
		}
	}

	return s, nil
}

// isFullDiskCoverage reports whether the manifest covers the entire device in full-scan mode.
// Only full-disk packs qualify for deterministic Tier 1 "globally unique low-32" promotion.
func isFullDiskCoverage(m pack.Manifest) bool {
	if m.ScanMode != "full" || m.DeviceSize == 0 || len(m.Ranges) != 1 {
		return false
	}
	return m.Ranges[0].Start == 0 && m.Ranges[0].End >= m.DeviceSize
}

func (s *Skeleton) addDirEdge(parentIno, dirIno uint64, flags, tier uint8, name []byte, preOff uint64, preLen uint16, usePre bool) {
	if parentIno != 0 && parentIno != dirIno {
		s.ensureNode(parentIno)
	}
	idx := s.ensureNode(dirIno)
	hasName := len(name) > 0 || (usePre && preLen > 0)
	prio := edgePriority(flags, tier, hasName)

	allocName := func() (uint64, uint16) {
		if usePre {
			return preOff, preLen
		}
		if len(name) == 0 {
			return 0, 0
		}
		off := uint64(len(s.NameArena))
		s.NameArena = append(s.NameArena, name...)
		return off, uint16(len(name))
	}

	node := &s.Nodes[idx]
	if prio > node.Priority || (prio == node.Priority && node.ParentIno == 0 && parentIno != 0) {
		if node.ParentIno != 0 && node.ParentIno != parentIno && parentIno != 0 {
			s.AltEdges = append(s.AltEdges, AltParentEdge{
				DirIno:    dirIno,
				ParentIno: node.ParentIno,
				NameOff:   node.NameOff,
				NameLen:   node.NameLen,
				Flags:     node.Flags,
				Tier:      node.Tier,
			})
		}
		node.ParentIno = parentIno
		node.Flags = flags
		node.Tier = tier
		node.Priority = prio
		if hasName {
			node.NameOff, node.NameLen = allocName()
		}
	} else if node.NameLen == 0 && hasName && node.ParentIno == parentIno {
		node.NameOff, node.NameLen = allocName()
	} else if parentIno != 0 && node.ParentIno != 0 && parentIno != node.ParentIno {
		nOff, nLen := allocName()
		s.AltEdges = append(s.AltEdges, AltParentEdge{
			DirIno:    dirIno,
			ParentIno: parentIno,
			NameOff:   nOff,
			NameLen:   nLen,
			Flags:     flags,
			Tier:      tier,
		})
	}
}

func (s *Skeleton) ensureNode(ino uint64) uint32 {
	if idx, ok := s.Index[ino]; ok {
		return idx
	}
	idx := uint32(len(s.Nodes))
	s.Nodes = append(s.Nodes, DirNode{Ino: ino})
	s.Index[ino] = idx
	return idx
}

func edgePriority(flags, tier uint8, hasName bool) uint8 {
	isDeleted := (flags & pack.EdgeFlagDeleted) != 0
	isDotDot := (flags & pack.EdgeFlagDotDot) != 0
	isJournal := (flags & pack.EdgeFlagJournal) != 0
	switch {
	case !isDeleted && !isDotDot && !isJournal && hasName && tier == pack.Tier1Certain:
		return 50 // Current on-disk active named edge (highest priority)
	case !isDeleted && !isDotDot && isJournal && hasName && tier == pack.Tier1Certain:
		return 45 // Historical Journal named edge (never overrides active on-disk rename)
	case !isDeleted && !isDotDot && hasName:
		return 40 // Active named edge salvaged from bad-CRC block
	case isDeleted && hasName && tier == pack.Tier1Certain:
		return 30 // Deleted 0xffff named edge (<= 32-bit deterministic)
	case isDeleted && hasName:
		return 20 // Deleted 0xffff named edge (Tier 2 inferred)
	case isDotDot:
		return 10 // Unnamed ".." parent link
	default:
		return 5
	}
}

// NodeName returns the directory name for a node, or a placeholder "dir_<ino>" if unnamed.
func (s *Skeleton) NodeName(n DirNode) string {
	if n.NameLen > 0 {
		return string(s.NameArena[n.NameOff : n.NameOff+uint64(n.NameLen)])
	}
	return fmt.Sprintf("dir_%d", n.Ino)
}

// ResolvePath reconstructs the path for dirIno, returning (path, isFullPath).
// Uses stack-allocated cycle detection (zero map allocation on normal depths <= 64).
func (s *Skeleton) ResolvePath(dirIno uint64) (string, bool) {
	if s.RootIno != 0 && dirIno == s.RootIno {
		return "/", true
	}

	var stackParts [32]string
	parts := stackParts[:0]

	var visitedStack [64]uint64
	visitedLen := 0
	var visitedOverflow map[uint64]struct{}

	cur := dirIno
	for {
		// Cycle check without heap map for normal depths
		if visitedOverflow != nil {
			if _, seen := visitedOverflow[cur]; seen {
				break
			}
			visitedOverflow[cur] = struct{}{}
		} else {
			seen := false
			for i := 0; i < visitedLen; i++ {
				if visitedStack[i] == cur {
					seen = true
					break
				}
			}
			if seen {
				break
			}
			if visitedLen < len(visitedStack) {
				visitedStack[visitedLen] = cur
				visitedLen++
			} else {
				visitedOverflow = make(map[uint64]struct{}, 128)
				for i := 0; i < visitedLen; i++ {
					visitedOverflow[visitedStack[i]] = struct{}{}
				}
				visitedOverflow[cur] = struct{}{}
			}
		}

		if s.RootIno != 0 && cur == s.RootIno {
			slices.Reverse(parts)
			return "/" + strings.Join(parts, "/"), true
		}

		idx, ok := s.Index[cur]
		if !ok {
			parts = append(parts, fmt.Sprintf("dir_%d", cur))
			break
		}
		node := s.Nodes[idx]
		if node.ParentIno == 0 || node.ParentIno == cur {
			if node.NameLen > 0 {
				parts = append(parts, s.NodeName(node))
			} else {
				parts = append(parts, fmt.Sprintf("dir_%d", node.Ino))
			}
			slices.Reverse(parts)
			return "subtrees/" + strings.Join(parts, "/"), false
		}

		parts = append(parts, s.NodeName(node))
		cur = node.ParentIno
	}

	slices.Reverse(parts)
	return "subtrees/" + strings.Join(parts, "/"), false
}

// SubtreeRoots returns all directory inodes that have no known parent (in-degree 0) and are not RootIno.
func (s *Skeleton) SubtreeRoots() []uint64 {
	var roots []uint64
	for _, n := range s.Nodes {
		if s.RootIno != 0 && n.Ino == s.RootIno {
			continue
		}
		if n.ParentIno == 0 || n.ParentIno == n.Ino {
			roots = append(roots, n.Ino)
		}
	}
	slices.Sort(roots)
	return roots
}

// EscapeTSV sanitizes tab, newline, and carriage return characters in a path/name so TSV columns stay intact.
func EscapeTSV(s string) string {
	if !strings.ContainsAny(s, "\t\n\r") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 4)
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\t':
			b.WriteString(`\t`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// ExportTSV writes all reconstructed directory paths to a TSV file.
func (s *Skeleton) ExportTSV(outPath string) error {
	f, err := os.Create(outPath)
	if err != nil {
		return err
	}
	defer f.Close()

	w := bufio.NewWriterSize(f, 256*1024)
	if _, err := fmt.Fprintln(w, "dir_ino\tparent_ino\ttier\tis_full\tpath"); err != nil {
		return err
	}
	for _, n := range s.Nodes {
		p, full := s.ResolvePath(n.Ino)
		if _, err := fmt.Fprintf(w, "%d\t%d\t%d\t%v\t%s\n", n.Ino, n.ParentIno, n.Tier, full, EscapeTSV(p)); err != nil {
			return err
		}
	}
	return w.Flush()
}
