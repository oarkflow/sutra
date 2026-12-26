package memcached

// Stats: general, items, slabs, settings, and sizes subsets with real
// counters. There is no slab allocator or LRU: slab classes are a
// size-bucket model (chunk sizes grow by 1.25 from 96 bytes, like
// upstream defaults) used only for reporting, so evicted/reclaimed/
// moves_* counters are genuinely zero and total_malloced is the sum of
// chunk sizes of live items. stats sizes reports a 32-byte-bucket
// histogram of live item sizes.

import (
	"sort"
	"strconv"
	"strings"
	"time"
)

type mcStats struct {
	cmdGet, cmdSet, cmdDelete, cmdTouch, cmdFlush uint64
	getHits, getMisses                            uint64
	deleteHits, deleteMisses                      uint64
	incrHits, incrMisses                          uint64
	decrHits, decrMisses                          uint64
	casHits, casMisses, casBadval                 uint64
	touchHits, touchMisses                        uint64
	authCmds, authErrors                          uint64
	totalItems                                    uint64
	totalConnections                              uint64
	currConnections                               int64
	bytesRead, bytesWritten                       uint64
	slabs                                         map[int]*slabStats
}

type slabStats struct {
	getHits, cmdSet, deleteHits, incrHits, decrHits uint64
	casHits, casBadval, touchHits                   uint64
}

func (s *server) slabStat(class int) *slabStats {
	if s.stats.slabs == nil {
		s.stats.slabs = map[int]*slabStats{}
	}
	st := s.stats.slabs[class]
	if st == nil {
		st = &slabStats{}
		s.stats.slabs[class] = st
	}
	return st
}

// slabChunks returns modelled chunk sizes up to covering MaxValue.
func (s *server) slabChunks() []int {
	var chunks []int
	size := 96
	for {
		chunks = append(chunks, size)
		if size >= s.opts.MaxValue+64 || len(chunks) > 64 {
			return chunks
		}
		size = int(float64(size) * 1.25)
		size = (size + 7) &^ 7
	}
}

// slabClassFor returns the 1-based class for a value size.
func (s *server) slabClassFor(valueSize int) int {
	need := valueSize + 64 // modelled item overhead
	for i, chunk := range s.slabChunks() {
		if chunk >= need {
			return i + 1
		}
	}
	return len(s.slabChunks())
}

// Counter helpers; caller holds s.mu.
func (s *server) noteGet(valueSize int, hit bool) {
	s.stats.cmdGet++
	if hit {
		s.stats.getHits++
		s.slabStat(s.slabClassFor(valueSize)).getHits++
	} else {
		s.stats.getMisses++
	}
}
func (s *server) noteSet(valueSize int) {
	s.stats.cmdSet++
	s.slabStat(s.slabClassFor(valueSize)).cmdSet++
}
func (s *server) noteDelete(valueSize int, hit bool) {
	s.stats.cmdDelete++
	if hit {
		s.stats.deleteHits++
		s.slabStat(s.slabClassFor(valueSize)).deleteHits++
	} else {
		s.stats.deleteMisses++
	}
}
func (s *server) noteTouch(valueSize int, hit bool) {
	s.stats.cmdTouch++
	if hit {
		s.stats.touchHits++
		s.slabStat(s.slabClassFor(valueSize)).touchHits++
	} else {
		s.stats.touchMisses++
	}
}
func (s *server) noteArith(incr bool, valueSize int, hit bool) {
	if incr {
		if hit {
			s.stats.incrHits++
			s.slabStat(s.slabClassFor(valueSize)).incrHits++
		} else {
			s.stats.incrMisses++
		}
	} else {
		if hit {
			s.stats.decrHits++
			s.slabStat(s.slabClassFor(valueSize)).decrHits++
		} else {
			s.stats.decrMisses++
		}
	}
}
func (s *server) noteCAS(valueSize int, result string) {
	switch result {
	case "hit":
		s.stats.casHits++
		s.slabStat(s.slabClassFor(valueSize)).casHits++
	case "miss":
		s.stats.casMisses++
	case "badval":
		s.stats.casBadval++
		s.slabStat(s.slabClassFor(valueSize)).casBadval++
	}
}
func (s *server) noteAuth(ok bool) {
	s.mu.Lock()
	s.stats.authCmds++
	if !ok {
		s.stats.authErrors++
	}
	s.mu.Unlock()
}

// liveItems returns non-expired items. Caller holds s.mu.
func (s *server) liveItems() map[string]*item {
	now := time.Now()
	out := map[string]*item{}
	for k, it := range s.data {
		if !it.expire.IsZero() && !now.Before(it.expire) {
			continue
		}
		out[k] = it
	}
	return out
}

// statsPairs renders one stats kind as key/value pairs. Caller does
// not hold s.mu.
func (s *server) statsPairs(kind string) ([][2]string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	live := s.liveItems()
	var totalBytes uint64
	for _, it := range live {
		totalBytes += uint64(it.size)
	}
	u := strconv.FormatUint
	switch kind {
	case "":
		_, port := splitAddrMC(s.listenAddr)
		pairs := [][2]string{
			{"pid", "0"},
			{"uptime", strconv.FormatInt(int64(time.Since(s.startTime).Seconds()), 10)},
			{"time", strconv.FormatInt(time.Now().Unix(), 10)},
			{"version", "sutra-0.2.0"},
			{"pointer_size", "64"},
			{"curr_items", strconv.Itoa(len(live))},
			{"total_items", u(s.stats.totalItems, 10)},
			{"bytes", u(totalBytes, 10)},
			{"curr_connections", strconv.FormatInt(s.stats.currConnections, 10)},
			{"total_connections", u(s.stats.totalConnections, 10)},
			{"cmd_get", u(s.stats.cmdGet, 10)},
			{"cmd_set", u(s.stats.cmdSet, 10)},
			{"cmd_delete", u(s.stats.cmdDelete, 10)},
			{"cmd_touch", u(s.stats.cmdTouch, 10)},
			{"cmd_flush", u(s.stats.cmdFlush, 10)},
			{"get_hits", u(s.stats.getHits, 10)},
			{"get_misses", u(s.stats.getMisses, 10)},
			{"delete_hits", u(s.stats.deleteHits, 10)},
			{"delete_misses", u(s.stats.deleteMisses, 10)},
			{"incr_hits", u(s.stats.incrHits, 10)},
			{"incr_misses", u(s.stats.incrMisses, 10)},
			{"decr_hits", u(s.stats.decrHits, 10)},
			{"decr_misses", u(s.stats.decrMisses, 10)},
			{"cas_hits", u(s.stats.casHits, 10)},
			{"cas_misses", u(s.stats.casMisses, 10)},
			{"cas_badval", u(s.stats.casBadval, 10)},
			{"touch_hits", u(s.stats.touchHits, 10)},
			{"touch_misses", u(s.stats.touchMisses, 10)},
			{"auth_cmds", u(s.stats.authCmds, 10)},
			{"auth_errors", u(s.stats.authErrors, 10)},
			{"evictions", "0"},
			{"reclaimed", "0"},
			{"bytes_read", u(s.stats.bytesRead, 10)},
			{"bytes_written", u(s.stats.bytesWritten, 10)},
			{"limit_maxbytes", "0"},
			{"threads", "1"},
			{"tcpport", strconv.Itoa(port)},
		}
		return pairs, true
	case "items", "slabs":
		byClass := map[int][]*item{}
		for _, it := range live {
			class := s.slabClassFor(it.size)
			byClass[class] = append(byClass[class], it)
		}
		classes := make([]int, 0, len(byClass))
		for c := range byClass {
			classes = append(classes, c)
		}
		sort.Ints(classes)
		chunks := s.slabChunks()
		var pairs [][2]string
		if kind == "slabs" {
			var totalMalloced uint64
			for _, class := range classes {
				items := byClass[class]
				chunk := chunks[class-1]
				var requested uint64
				for _, it := range items {
					requested += uint64(it.size)
				}
				totalMalloced += uint64(chunk * len(items))
				st := s.stats.slabs[class]
				if st == nil {
					st = &slabStats{}
				}
				perPage := (1 << 20) / chunk
				if perPage < 1 {
					perPage = 1
				}
				pages := (len(items) + perPage - 1) / perPage
				if pages < 1 {
					pages = 1
				}
				prefix := strconv.Itoa(class) + ":"
				pairs = append(pairs,
					[2]string{prefix + "chunk_size", strconv.Itoa(chunk)},
					[2]string{prefix + "chunks_per_page", strconv.Itoa(perPage)},
					[2]string{prefix + "total_pages", strconv.Itoa(pages)},
					[2]string{prefix + "total_chunks", strconv.Itoa(pages * perPage)},
					[2]string{prefix + "used_chunks", strconv.Itoa(len(items))},
					[2]string{prefix + "free_chunks", strconv.Itoa(pages*perPage - len(items))},
					[2]string{prefix + "free_chunks_end", "0"},
					[2]string{prefix + "mem_requested", u(requested, 10)},
					[2]string{prefix + "get_hits", u(st.getHits, 10)},
					[2]string{prefix + "cmd_set", u(st.cmdSet, 10)},
					[2]string{prefix + "delete_hits", u(st.deleteHits, 10)},
					[2]string{prefix + "incr_hits", u(st.incrHits, 10)},
					[2]string{prefix + "decr_hits", u(st.decrHits, 10)},
					[2]string{prefix + "cas_hits", u(st.casHits, 10)},
					[2]string{prefix + "cas_badval", u(st.casBadval, 10)},
					[2]string{prefix + "touch_hits", u(st.touchHits, 10)},
				)
			}
			pairs = append(pairs,
				[2]string{"active_slabs", strconv.Itoa(len(classes))},
				[2]string{"total_malloced", u(totalMalloced, 10)})
			return pairs, true
		}
		for _, class := range classes {
			items := byClass[class]
			var oldest time.Time
			for _, it := range items {
				if oldest.IsZero() || it.created.Before(oldest) {
					oldest = it.created
				}
			}
			age := int64(0)
			if !oldest.IsZero() {
				age = int64(time.Since(oldest).Seconds())
			}
			st := s.stats.slabs[class]
			if st == nil {
				st = &slabStats{}
			}
			prefix := "items:" + strconv.Itoa(class) + ":"
			pairs = append(pairs,
				[2]string{prefix + "number", strconv.Itoa(len(items))},
				[2]string{prefix + "age", strconv.FormatInt(age, 10)},
				[2]string{prefix + "evicted", "0"},
				[2]string{prefix + "evicted_nonzero", "0"},
				[2]string{prefix + "evicted_time", "0"},
				[2]string{prefix + "outofmemory", "0"},
				[2]string{prefix + "tailrepairs", "0"},
				[2]string{prefix + "reclaimed", "0"},
				[2]string{prefix + "expired_unfetched", "0"},
				[2]string{prefix + "evicted_unfetched", "0"},
				[2]string{prefix + "evicted_active", "0"},
				[2]string{prefix + "crawler_reclaimed", "0"},
				[2]string{prefix + "crawler_items_checked", "0"},
				[2]string{prefix + "lrutail_reflocked", "0"},
				[2]string{prefix + "moves_to_cold", "0"},
				[2]string{prefix + "moves_to_warm", "0"},
				[2]string{prefix + "moves_within_lru", "0"},
				[2]string{prefix + "direct_reclaims", "0"},
				[2]string{prefix + "hits_to_hot", u(st.getHits, 10)},
				[2]string{prefix + "hits_to_warm", "0"},
				[2]string{prefix + "hits_to_cold", "0"},
				[2]string{prefix + "hits_to_temp", "0"},
			)
		}
		return pairs, true
	case "settings":
		_, port := splitAddrMC(s.listenAddr)
		auth := "no"
		if len(s.opts.Users) > 0 {
			auth = "yes"
		}
		chunks := s.slabChunks()
		pairs := [][2]string{
			{"maxbytes", "0"},
			{"maxconns", "0"},
			{"tcpport", strconv.Itoa(port)},
			{"udpport", "0"},
			{"inter", ""},
			{"verbosity", "0"},
			{"oldest", "0"},
			{"evictions", "on"},
			{"domain_socket", ""},
			{"umask", "0"},
			{"growth_factor", "1.25"},
			{"chunk_size", "48"},
			{"num_threads", "1"},
			{"stat_key_prefix", ""},
			{"detail_enabled", "no"},
			{"reqs_per_event", "20"},
			{"backlog", "1024"},
			{"binding_protocol", "auto"},
			{"auth_enabled", auth},
			{"item_size_max", strconv.Itoa(s.opts.MaxValue)},
			{"slab_chunk_max", strconv.Itoa(chunks[len(chunks)-1])},
			{"slab_page_size", strconv.Itoa(1 << 20)},
			{"slab_automove", "0"},
			{"hash_algorithm", "go-map"},
			{"flush_enabled", "yes"},
			{"dump_enabled", "no"},
		}
		return pairs, true
	case "sizes":
		buckets := map[int]int{}
		for _, it := range live {
			bucket := (it.size + 31) &^ 31
			if bucket < 32 {
				bucket = 32
			}
			buckets[bucket]++
		}
		sizes := make([]int, 0, len(buckets))
		for b := range buckets {
			sizes = append(sizes, b)
		}
		sort.Ints(sizes)
		var pairs [][2]string
		for _, b := range sizes {
			pairs = append(pairs, [2]string{strconv.Itoa(b), strconv.Itoa(buckets[b])})
		}
		return pairs, true
	}
	return nil, false
}

func splitAddrMC(addr string) (string, int) {
	host, port := addr, 11211
	if i := strings.LastIndex(addr, ":"); i >= 0 {
		host = addr[:i]
		if p, err := strconv.Atoi(addr[i+1:]); err == nil {
			port = p
		}
	}
	return host, port
}
