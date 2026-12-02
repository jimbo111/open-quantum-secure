package native

import (
	"bytes"
	"sort"
)

// constantScanner accumulates constant matches across one or more chunks of
// binary data. Once any pattern for an algorithm has matched, the remaining
// patterns for that algorithm are skipped, so each algorithm costs at most
// one successful search per binary.
type constantScanner struct {
	seen    map[string]struct{}
	matches []indexedConstantMatch
}

// indexedConstantMatch pairs a match with its catalogue position so results
// can be returned in catalogue order regardless of where in the file each
// pattern was found.
type indexedConstantMatch struct {
	index int
	match ConstantMatch
}

func newConstantScanner() *constantScanner {
	return &constantScanner{seen: make(map[string]struct{})}
}

// scan searches chunk for every pattern whose algorithm has not matched yet.
// base is the offset of chunk within the scanned data.
func (cs *constantScanner) scan(chunk []byte, base int) {
	if len(chunk) == 0 {
		return
	}
	for i, cc := range cryptoConstants {
		if _, ok := cs.seen[cc.algorithm]; ok {
			continue
		}
		idx := bytes.Index(chunk, cc.pattern)
		if idx < 0 {
			continue
		}
		cs.seen[cc.algorithm] = struct{}{}
		cs.matches = append(cs.matches, indexedConstantMatch{
			index: i,
			match: ConstantMatch{
				Algorithm:   cc.algorithm,
				Primitive:   cc.primitive,
				Offset:      base + idx,
				PatternName: cc.name,
			},
		})
	}
}

// result returns the matches in catalogue order, one per algorithm.
func (cs *constantScanner) result() []ConstantMatch {
	if len(cs.matches) == 0 {
		return nil
	}
	sort.SliceStable(cs.matches, func(i, j int) bool {
		return cs.matches[i].index < cs.matches[j].index
	})
	out := make([]ConstantMatch, len(cs.matches))
	for i, m := range cs.matches {
		out[i] = m.match
	}
	return out
}

// maxConstantLen is the length of the longest pattern in cryptoConstants.
// Chunked scans overlap by at least maxConstantLen-1 bytes so a pattern
// straddling a chunk boundary is still found.
func maxConstantLen() int {
	n := 0
	for _, cc := range cryptoConstants {
		if len(cc.pattern) > n {
			n = len(cc.pattern)
		}
	}
	return n
}

// ScanConstants searches data for known cryptographic byte constant patterns.
// It returns at most one ConstantMatch per algorithm: the first pattern (in
// catalogue order) that occurs, at its first offset.
func ScanConstants(data []byte) []ConstantMatch {
	cs := newConstantScanner()
	cs.scan(data, 0)
	return cs.result()
}
