package triage

import (
	"context"
	"time"
)

// DDMinOptions bounds delta minimization latency and evaluation count.
type DDMinOptions struct {
	MaxEvals int
	Timeout  time.Duration
}

// Minimize runs Andreas Zeller's ddmin delta debugging algorithm on input,
// returning the shortest byte slice for which stillFails(candidate) returns true.
// It preserves failure across the disagreeing runtime pair while bounding runtime.
func Minimize(ctx context.Context, input []byte, stillFails func([]byte) bool, opts DDMinOptions) []byte {
	if len(input) <= 1 || stillFails == nil {
		return append([]byte(nil), input...)
	}
	if opts.MaxEvals <= 0 {
		opts.MaxEvals = 160
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 5 * time.Second
	}

	deadline := time.Now().Add(opts.Timeout)
	evals := 0
	check := func(candidate []byte) bool {
		if ctx.Err() != nil || time.Now().After(deadline) || evals >= opts.MaxEvals {
			return false
		}
		evals++
		return stillFails(candidate)
	}

	best := append([]byte(nil), input...)
	// Quick empty check
	if check([]byte{}) {
		return []byte{}
	}

	n := 2
	for len(best) >= 2 && evals < opts.MaxEvals && time.Now().Before(deadline) && ctx.Err() == nil {
		if n > len(best) {
			n = len(best)
		}
		chunks := splitChunks(best, n)
		reduced := false

		// 1. Try each individual chunk (aggressive shrink)
		for _, chunk := range chunks {
			if len(chunk) == 0 || len(chunk) == len(best) {
				continue
			}
			if check(chunk) {
				best = append([]byte(nil), chunk...)
				n = 2
				reduced = true
				break
			}
		}
		if reduced {
			continue
		}

		// 2. Try complements (removing one chunk at a time)
		for i := range chunks {
			comp := make([]byte, 0, len(best)-len(chunks[i]))
			for j, c := range chunks {
				if j != i {
					comp = append(comp, c...)
				}
			}
			if len(comp) == len(best) {
				continue
			}
			if check(comp) {
				best = comp
				n = max(n-1, 2)
				reduced = true
				break
			}
		}
		if reduced {
			continue
		}

		// 3. Increase granularity
		if n >= len(best) {
			break
		}
		n = min(n*2, len(best))
	}

	return best
}

func splitChunks(data []byte, n int) [][]byte {
	if n <= 1 || len(data) == 0 {
		return [][]byte{data}
	}
	if n > len(data) {
		n = len(data)
	}
	chunks := make([][]byte, 0, n)
	base := len(data) / n
	rem := len(data) % n
	pos := 0
	for i := range n {
		sz := base
		if i < rem {
			sz++
		}
		chunks = append(chunks, data[pos:pos+sz])
		pos += sz
	}
	return chunks
}
