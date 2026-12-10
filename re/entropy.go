// Adapted in part from Reverse Engineer Anything (MIT License, Copyright (c) 2026 morluto):
// src/domain/native/byteEntropy.ts.

package re

import "math"

// EntropySpan marks a contiguous file range whose Shannon byte entropy exceeds
// a configured threshold (e.g. >= 7.2 bits/byte, typical of compressed,
// encrypted, or dense lookup-table data).
type EntropySpan struct {
	FileOffset uint64  `json:"file_offset"`
	Length     uint64  `json:"length"`
	Peak       float64 `json:"peak_entropy"`
}

// ShannonEntropy computes the Shannon entropy in bits/byte [0.0, 8.0] of data.
func ShannonEntropy(data []byte) float64 {
	if len(data) == 0 {
		return 0
	}
	var counts [256]int
	for _, b := range data {
		counts[b]++
	}
	invLen := 1.0 / float64(len(data))
	var ent float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) * invLen
		ent -= p * math.Log2(p)
	}
	return math.Round(ent*1000) / 1000
}

// HighEntropySpans scans data with fixed non-overlapping windows and merges
// adjacent windows whose entropy >= threshold (capped to maxSpans).
func HighEntropySpans(data []byte, windowSize int, threshold float64, maxSpans int) []EntropySpan {
	if windowSize <= 0 {
		windowSize = 4096
	}
	if threshold <= 0 {
		threshold = 7.2
	}
	if maxSpans <= 0 {
		maxSpans = 32
	}
	if len(data) < windowSize {
		return nil
	}
	var out []EntropySpan
	var cur *EntropySpan
	for off := 0; off+windowSize <= len(data); off += windowSize {
		e := ShannonEntropy(data[off : off+windowSize])
		if e >= threshold {
			if cur != nil && cur.FileOffset+cur.Length == uint64(off) {
				cur.Length += uint64(windowSize)
				if e > cur.Peak {
					cur.Peak = e
				}
			} else {
				if len(out) >= maxSpans {
					break
				}
				out = append(out, EntropySpan{
					FileOffset: uint64(off),
					Length:     uint64(windowSize),
					Peak:       e,
				})
				cur = &out[len(out)-1]
			}
		} else {
			cur = nil
		}
	}
	return out
}
