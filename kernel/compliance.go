package kernel

// FuzzBytes runs fn over deterministic mutations of seed (byte flips,
// truncations, extensions, zeroing) and returns how many inputs panicked.
// Errors from fn are expected — malformed input must error, never panic.
// Deterministic: the same seed and rounds always produce the same inputs.
func FuzzBytes(seed []byte, rounds int, fn func([]byte) error) (panics int) {
	if fn == nil || rounds <= 0 {
		return 0
	}
	if len(seed) == 0 {
		seed = []byte{0}
	}
	// xorshift64 PRNG, seeded from the input for reproducibility.
	state := uint64(0x9e3779b97f4a7c15)
	for _, c := range seed {
		state = state*1099511628211 ^ uint64(c)
	}
	next := func() uint64 {
		state ^= state << 13
		state ^= state >> 7
		state ^= state << 17
		return state
	}
	for i := 0; i < rounds; i++ {
		buf := append([]byte(nil), seed...)
		switch next() % 5 {
		case 0: // flip a few bytes
			for j := 0; j < 1+int(next()%4); j++ {
				buf[next()%uint64(len(buf))] ^= byte(1 << (next() % 8))
			}
		case 1: // truncate
			buf = buf[:next()%uint64(len(buf)+1)]
		case 2: // extend with junk
			for j := 0; j < 1+int(next()%16); j++ {
				buf = append(buf, byte(next()))
			}
		case 3: // zero a span
			start := int(next() % uint64(len(buf)))
			for j := start; j < len(buf) && j < start+8; j++ {
				buf[j] = 0
			}
		case 4: // set a byte to an extreme
			buf[next()%uint64(len(buf))] = []byte{0x00, 0xff, '\n', '\r'}[next()%4]
		}
		func() {
			defer func() {
				if recover() != nil {
					panics++
				}
			}()
			_ = fn(buf)
		}()
	}
	return panics
}
