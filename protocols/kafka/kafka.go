// Package kafka implements a subset of the Apache Kafka wire protocol:
// the request/response header codec (non-flexible and flexible),
// the v2 record-batch codec used by Produce/Fetch, and an in-memory
// log broker server (see broker.go), optionally clustered in-process
// with replication (see cluster.go).
//
// Supported APIs and versions (advertised via ApiVersions):
//   - Produce (0): v3-v9 (v9 flexible). Record batches with
//     base-offset assignment and CRC-32C validation; acks=0 gets no
//     response. Compression: gzip, snappy (xerial), lz4 (frame), and
//     zstd (frame subset: raw/RLE/literal-only blocks, see zstd.go;
//     FSE/Huffman frames from a real compressor are rejected).
//     Idempotent-producer sequences are tracked per producer/partition:
//     duplicates are rejected DUPLICATE_SEQUENCE_NUMBER (46), gaps
//     OUT_OF_ORDER_SEQUENCE_NUMBER (45), stale epochs PRODUCER_FENCED.
//   - Fetch (1): v4-v12 (v12 flexible). Long-polling, fetch sessions,
//     read_committed isolation, records bounded by the high watermark.
//   - ListOffsets (2): v1-v6 (v6 flexible). Earliest/latest (HW)/
//     timestamp lookup.
//   - Metadata (3): v1-v9 (v9 flexible). Advertises every cluster
//     broker and per-partition leader/replicas/ISR/offline replicas.
//   - OffsetCommit (8): v2-v5; OffsetFetch (9): v1-v5.
//   - FindCoordinator (10): v0-v2. JoinGroup (11): v0-v5,
//     Heartbeat (12): v0-v3, LeaveGroup (13): v0-v3, SyncGroup (14):
//     v0-v3, including static membership (group.instance.id): a known
//     instance rejoins without a generation bump, mismatched instance
//     ids are FENCED_INSTANCE_ID (82).
//   - SaslHandshake (17): v0-v1, SaslAuthenticate (36): v0-v1
//     (PLAIN, SCRAM-SHA-256).
//   - InitProducerId (22): v0-v1, AddPartitionsToTxn (24): v0-v1,
//     AddOffsetsToTxn (25): v0-v1, EndTxn (26): v0-v1,
//     TxnOffsetCommit (28): v0-v3 (v3 flexible; offsets staged until
//     EndTxn commit).
//   - DescribeAcls (29), CreateAcls (30), DeleteAcls (31): v0-v2
//     (v2 flexible). Enforcement covers Produce (Write) and Fetch
//     (Read) on topics once ACLs are configured/created.
//   - ApiVersions (18): v0-v3 (v3 flexible body, v0 response header).
//
// Replication subset (cluster.go): in-process multi-broker cluster,
// leader/follower fetch replication (synchronous on produce), ISR
// tracking, high watermark = min ISR log-end offset, manual
// PromoteLeader. No inter-broker wire protocol or election.
//
// TLS via Options.TLSConfig or ServeTLS; per-client produce/fetch
// quotas report throttle_time_ms. Topics auto-create on
// Metadata/Produce (replicated when clustered).
//
// Honest limits: in-memory only (nothing persists), ACL enforcement
// only for produce/fetch, zstd subset as above, no transaction
// timeout enforcement, authorized-operations fields report
// INT32_MIN (unknown), and no other API keys (unknown keys are
// forwarded to the handler under the Sutra-internal convention).
// Malformed requests close the connection.
package kafka

import (
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

// Definition is the BCL sketch for this protocol.
const Definition = `
// tier: B; oracle: Apache Kafka, kcat, raw-wire tests
protocol kafka {
  version "produce-v3-9 fetch-v4-12 listoffsets-v1-6 metadata-v1-9 apiversions-v0-3"
  bearer tcp:9092
  security none | sasl_native | tls
  framing length_i32be_header_body
  message request_header { api_key i16be; api_version i16be; correlation_id i32be; client_id nullable_string }
  message record_batch { base_offset i64be; crc32c u32be; records varint_framed }
  map produce -> messaging.publish
  map fetch -> messaging.consume
  map metadata -> control.describe
  map list_offsets -> control.describe
  map api_versions -> control.describe
  compliance { max_frame: 16mb }
}
`

// API keys used by this subset.
const (
	APIProduce            = 0
	APIFetch              = 1
	APIListOffsets        = 2
	APIMetadata           = 3
	APIOffsetCommit       = 8
	APIOffsetFetch        = 9
	APIFindCoordinator    = 10
	APIJoinGroup          = 11
	APIHeartbeat          = 12
	APILeaveGroup         = 13
	APISyncGroup          = 14
	APISaslHandshake      = 17
	APIApiVersions        = 18
	APIInitProducerID     = 22
	APIAddPartitionsToTxn = 24
	APIAddOffsetsToTxn    = 25
	APIEndTxn             = 26
	APITxnOffsetCommit    = 28
	APIDescribeACLs       = 29
	APICreateACLs         = 30
	APIDeleteACLs         = 31
	APISaslAuthenticate   = 36
)

// Kafka error codes used by this subset.
const (
	ErrNone                       = 0
	ErrOffsetOutOfRange           = 1
	ErrCorruptMessage             = 2
	ErrUnknownTopicOrPartition    = 3
	ErrInvalidTopic               = 17
	ErrIllegalGeneration          = 22
	ErrInconsistentGroupProtocol  = 23
	ErrUnknownMemberID            = 25
	ErrRebalanceInProgress        = 27
	ErrUnsupportedSaslMechanism   = 33
	ErrIllegalSaslState           = 34
	ErrUnsupportedVersion         = 35
	ErrInvalidRequest             = 42
	ErrInvalidTxnState            = 48
	ErrSaslAuthenticationFailed   = 58
	ErrUnknownProducerID          = 59
	ErrNotLeaderOrFollower        = 6
	ErrTopicAuthorizationFailed   = 29
	ErrGroupAuthorizationFailed   = 30
	ErrClusterAuthorizationFailed = 31
	ErrOutOfOrderSequenceNumber   = 45
	ErrDuplicateSequenceNumber    = 46
	ErrFencedInstanceID           = 82
	ErrProducerFenced             = 90
	ErrFetchSessionIDNotFound     = 70
	ErrInvalidFetchSessionEpoch   = 71
	ErrUnsupportedCompressionType = 76
)

// MaxFrame bounds one length-prefixed frame.
const MaxFrame = 16 << 20

// RequestHeader is the non-flexible Kafka request header (the length
// prefix is handled by EncodeRequest/ReadFrame).
type RequestHeader struct {
	APIKey        int16
	APIVersion    int16
	CorrelationID int32
	ClientID      string
	ClientIDNull  bool // client id encoded as null (-1)
}

// EncodeHeader serializes the header without the length prefix.
func (h RequestHeader) EncodeHeader() []byte {
	b := make([]byte, 0, 10+len(h.ClientID))
	b = binary.BigEndian.AppendUint16(b, uint16(h.APIKey))
	b = binary.BigEndian.AppendUint16(b, uint16(h.APIVersion))
	b = binary.BigEndian.AppendUint32(b, uint32(h.CorrelationID))
	if h.ClientIDNull {
		b = binary.BigEndian.AppendUint16(b, 0xffff) // -1
	} else {
		b = binary.BigEndian.AppendUint16(b, uint16(len(h.ClientID)))
		b = append(b, h.ClientID...)
	}
	return b
}

// DecodeHeader parses a header from the front of b, returning the header
// and the remaining body bytes.
func DecodeHeader(b []byte) (RequestHeader, []byte, error) {
	var h RequestHeader
	if len(b) < 10 {
		return h, nil, fmt.Errorf("%w: short kafka request header", kernel.ErrMalformed)
	}
	h.APIKey = int16(binary.BigEndian.Uint16(b[0:2]))
	h.APIVersion = int16(binary.BigEndian.Uint16(b[2:4]))
	h.CorrelationID = int32(binary.BigEndian.Uint32(b[4:8]))
	idLen := int(int16(binary.BigEndian.Uint16(b[8:10])))
	rest := b[10:]
	if idLen < 0 {
		h.ClientIDNull = true
		return h, rest, nil
	}
	if len(rest) < idLen {
		return h, nil, fmt.Errorf("%w: kafka client id truncated", kernel.ErrMalformed)
	}
	h.ClientID = string(rest[:idLen])
	return h, rest[idLen:], nil
}

// EncodeRequest frames header+body with the i32 length prefix.
func EncodeRequest(h RequestHeader, body []byte) []byte {
	payload := append(h.EncodeHeader(), body...)
	out := binary.BigEndian.AppendUint32(nil, uint32(len(payload)))
	return append(out, payload...)
}

// EncodeResponse frames a response with a v0 response header: length,
// correlation id, body. Flexible-version responses additionally carry
// a tagged-fields buffer after the correlation id; the server emits
// that internally where the API version requires it.
func EncodeResponse(correlationID int32, body []byte) []byte {
	out := binary.BigEndian.AppendUint32(nil, uint32(4+len(body)))
	out = binary.BigEndian.AppendUint32(out, uint32(correlationID))
	return append(out, body...)
}

// ReadFrame reads one i32-length-prefixed frame (without the prefix).
func ReadFrame(r io.Reader) ([]byte, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return nil, err
	}
	n := int32(binary.BigEndian.Uint32(lenBuf[:]))
	if n < 0 || n > MaxFrame {
		return nil, fmt.Errorf("%w: bad kafka frame length %d", kernel.ErrMalformed, n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

// --- Record batch (magic v2), as carried by Produce/Fetch ---------------

// Record is one Kafka record. Key may be nil (null key).
type Record struct {
	Key   []byte
	Value []byte
	// Headers are preserved on decode; encode writes them in map order
	// sorted by key for determinism.
	Headers map[string][]byte
}

// RecordBatch is a decoded v2 record batch header plus its records.
// Only the fields this subset interprets are exposed.
type RecordBatch struct {
	BaseOffset           int64
	PartitionLeaderEpoch int32
	Attributes           int16
	LastOffsetDelta      int32
	BaseTimestamp        int64
	MaxTimestamp         int64
	ProducerID           int64
	ProducerEpoch        int16
	BaseSequence         int32
	Records              []Record
	// Compression is the attributes codec (CompressionNone/Gzip/
	// Snappy/LZ4/Zstd); Transactional and Control are the attributes
	// bits 0x10 and 0x20.
	Compression   int16
	Transactional bool
	Control       bool
}

var castagnoli = crc32.MakeTable(crc32.Castagnoli)

func appendVarint(b []byte, v int64) []byte {
	// Zigzag, then unsigned LEB128 (Kafka varints).
	u := uint64(v<<1) ^ uint64(v>>63)
	for u >= 0x80 {
		b = append(b, byte(u)|0x80)
		u >>= 7
	}
	return append(b, byte(u))
}

type varintReader struct {
	b   []byte
	off int
	err error
}

func (r *varintReader) next() int64 {
	if r.err != nil {
		return 0
	}
	var u uint64
	var shift uint
	for {
		if r.off >= len(r.b) || shift > 63 {
			r.err = fmt.Errorf("%w: truncated kafka varint", kernel.ErrMalformed)
			return 0
		}
		c := r.b[r.off]
		r.off++
		u |= uint64(c&0x7f) << shift
		if c&0x80 == 0 {
			break
		}
		shift += 7
	}
	return int64(u>>1) ^ -int64(u&1)
}

func (r *varintReader) bytes() []byte {
	n := r.next()
	if r.err != nil {
		return nil
	}
	if n < 0 {
		return nil // null
	}
	if int64(len(r.b)-r.off) < n {
		r.err = fmt.Errorf("%w: kafka record field truncated", kernel.ErrMalformed)
		return nil
	}
	out := append([]byte(nil), r.b[r.off:r.off+int(n)]...)
	r.off += int(n)
	return out
}

// BatchOptions controls EncodeRecordBatchWithOptions.
type BatchOptions struct {
	Compression   int16 // CompressionNone (default), Gzip, Snappy, LZ4, Zstd (subset, see zstd.go)
	ProducerID    int64 // 0 with ProducerEpoch 0 means -1/-1 (no producer) unless HasProducer
	ProducerEpoch int16
	HasProducer   bool
	BaseSequence  int32 // used when HasProducer; -1 otherwise
	Transactional bool
	Control       bool
}

// EncodeRecordBatch encodes records as one uncompressed v2 record batch
// with a correct CRC-32C, as a Produce request would carry.
func EncodeRecordBatch(records []Record) []byte {
	return EncodeRecordBatchWithOptions(records, BatchOptions{})
}

// EncodeRecordBatchWithOptions encodes records as one v2 record batch
// with compression and/or producer/transaction attributes. It panics
// on an unsupported compression codec (a programming error; the
// supported set is CompressionNone/Gzip/Snappy/LZ4/Zstd).
func EncodeRecordBatchWithOptions(records []Record, opts BatchOptions) []byte {
	var recs []byte
	for i, rec := range records {
		var one []byte
		one = append(one, 0) // record attributes
		one = appendVarint(one, 0)
		one = appendVarint(one, int64(i))
		if rec.Key == nil {
			one = appendVarint(one, -1)
		} else {
			one = appendVarint(one, int64(len(rec.Key)))
			one = append(one, rec.Key...)
		}
		if rec.Value == nil {
			one = appendVarint(one, -1)
		} else {
			one = appendVarint(one, int64(len(rec.Value)))
			one = append(one, rec.Value...)
		}
		keys := sortedKeys(rec.Headers)
		one = appendVarint(one, int64(len(keys)))
		for _, k := range keys {
			one = appendVarint(one, int64(len(k)))
			one = append(one, k...)
			v := rec.Headers[k]
			if v == nil {
				one = appendVarint(one, -1)
			} else {
				one = appendVarint(one, int64(len(v)))
				one = append(one, v...)
			}
		}
		recs = appendVarint(recs, int64(len(one)))
		recs = append(recs, one...)
	}
	now := time.Now().UnixMilli()
	compressed, err := compressRecords(opts.Compression, recs)
	if err != nil {
		panic(err)
	}
	attrs := opts.Compression & 0x07
	if opts.Transactional {
		attrs |= 0x10
	}
	if opts.Control {
		attrs |= 0x20
	}
	// Everything from attributes onward is covered by the CRC.
	tail := make([]byte, 0, 40+len(compressed))
	tail = binary.BigEndian.AppendUint16(tail, uint16(attrs))
	lastDelta := int32(0)
	if len(records) > 0 {
		lastDelta = int32(len(records) - 1)
	}
	tail = binary.BigEndian.AppendUint32(tail, uint32(lastDelta))
	tail = binary.BigEndian.AppendUint64(tail, uint64(now)) // base timestamp
	tail = binary.BigEndian.AppendUint64(tail, uint64(now)) // max timestamp
	producerID, producerEpoch, baseSeq := int64(-1), int16(-1), int32(-1)
	if opts.HasProducer {
		producerID, producerEpoch, baseSeq = opts.ProducerID, opts.ProducerEpoch, opts.BaseSequence
	}
	tail = binary.BigEndian.AppendUint64(tail, uint64(producerID))
	tail = binary.BigEndian.AppendUint16(tail, uint16(producerEpoch))
	tail = binary.BigEndian.AppendUint32(tail, uint32(baseSeq))
	tail = binary.BigEndian.AppendUint32(tail, uint32(len(records)))
	tail = append(tail, compressed...)

	batchLen := 4 + 1 + 4 + len(tail) // epoch+magic+crc+tail, after batchLength field
	out := make([]byte, 0, 12+batchLen)
	out = binary.BigEndian.AppendUint64(out, 0) // base offset
	out = binary.BigEndian.AppendUint32(out, uint32(batchLen))
	out = binary.BigEndian.AppendUint32(out, 0xffffffff) // partition leader epoch -1
	out = append(out, 2)                                 // magic v2
	out = binary.BigEndian.AppendUint32(out, crc32.Checksum(tail, castagnoli))
	return append(out, tail...)
}

func sortedKeys(m map[string][]byte) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	for i := 1; i < len(keys); i++ {
		for j := i; j > 0 && keys[j] < keys[j-1]; j-- {
			keys[j], keys[j-1] = keys[j-1], keys[j]
		}
	}
	return keys
}

// DecodeRecordBatch parses one v2 record batch and verifies its CRC-32C,
// decompressing gzip/snappy/lz4/zstd-subset record sections.
func DecodeRecordBatch(b []byte) (*RecordBatch, error) {
	// Fixed header: baseOffset8 batchLength4 epoch4 magic1 crc4 attrs2
	// lastDelta4 baseTs8 maxTs8 producerId8 epoch2 baseSeq4 count4 = 61.
	if len(b) < 61 {
		return nil, fmt.Errorf("%w: short kafka record batch", kernel.ErrMalformed)
	}
	batchLen := int(int32(binary.BigEndian.Uint32(b[8:12])))
	if batchLen < 49 || 12+batchLen > len(b) {
		return nil, fmt.Errorf("%w: bad kafka batch length %d", kernel.ErrMalformed, batchLen)
	}
	b = b[:12+batchLen]
	if b[16] != 2 {
		return nil, fmt.Errorf("%w: unsupported kafka record magic %d", kernel.ErrMalformed, b[16])
	}
	wantCRC := binary.BigEndian.Uint32(b[17:21])
	if crc32.Checksum(b[21:], castagnoli) != wantCRC {
		return nil, fmt.Errorf("%w: kafka record batch crc mismatch", kernel.ErrMalformed)
	}
	rb := &RecordBatch{
		BaseOffset:           int64(binary.BigEndian.Uint64(b[0:8])),
		PartitionLeaderEpoch: int32(binary.BigEndian.Uint32(b[12:16])),
		Attributes:           int16(binary.BigEndian.Uint16(b[21:23])),
		LastOffsetDelta:      int32(binary.BigEndian.Uint32(b[23:27])),
		BaseTimestamp:        int64(binary.BigEndian.Uint64(b[27:35])),
		MaxTimestamp:         int64(binary.BigEndian.Uint64(b[35:43])),
		ProducerID:           int64(binary.BigEndian.Uint64(b[43:51])),
		ProducerEpoch:        int16(binary.BigEndian.Uint16(b[51:53])),
		BaseSequence:         int32(binary.BigEndian.Uint32(b[53:57])),
	}
	rb.Compression = rb.Attributes & 0x07
	rb.Transactional = rb.Attributes&0x10 != 0
	rb.Control = rb.Attributes&0x20 != 0
	count := int(int32(binary.BigEndian.Uint32(b[57:61])))
	if count < 0 || count > 1_000_000 {
		return nil, fmt.Errorf("%w: bad kafka record count %d", kernel.ErrMalformed, count)
	}
	recordBytes, err := decompressRecords(rb.Compression, b[61:])
	if err != nil {
		return nil, err
	}
	r := &varintReader{b: recordBytes}
	for i := 0; i < count; i++ {
		recLen := r.next()
		if r.err != nil {
			return nil, r.err
		}
		if recLen < 0 || int64(len(r.b)-r.off) < recLen {
			return nil, fmt.Errorf("%w: kafka record truncated", kernel.ErrMalformed)
		}
		sub := &varintReader{b: r.b[r.off : r.off+int(recLen)]}
		r.off += int(recLen)
		if len(sub.b) < 1 {
			return nil, fmt.Errorf("%w: empty kafka record", kernel.ErrMalformed)
		}
		sub.off++      // attributes
		_ = sub.next() // timestamp delta
		_ = sub.next() // offset delta
		rec := Record{Key: sub.bytes(), Value: sub.bytes()}
		nHeaders := sub.next()
		if sub.err != nil {
			return nil, sub.err
		}
		if nHeaders < 0 || nHeaders > 10000 {
			return nil, fmt.Errorf("%w: bad kafka header count", kernel.ErrMalformed)
		}
		if nHeaders > 0 {
			rec.Headers = make(map[string][]byte, nHeaders)
			for j := int64(0); j < nHeaders; j++ {
				k := sub.bytes()
				v := sub.bytes()
				if sub.err != nil {
					return nil, sub.err
				}
				rec.Headers[string(k)] = v
			}
		}
		rb.Records = append(rb.Records, rec)
	}
	return rb, nil
}

// --- ApiVersions ----------------------------------------------------------

// apiVersionEntry is one advertised API key range.
type apiVersionEntry struct{ key, min, max int16 }

// advertisedAPIs is the exact supported surface; keep in sync with the
// version checks in broker.go and the package comment.
var advertisedAPIs = []apiVersionEntry{
	{APIProduce, 3, 9},
	{APIFetch, 4, 12},
	{APIListOffsets, 1, 6},
	{APIMetadata, 1, 9},
	{APIOffsetCommit, 2, 5},
	{APIOffsetFetch, 1, 5},
	{APIFindCoordinator, 0, 2},
	{APIJoinGroup, 0, 5},
	{APIHeartbeat, 0, 3},
	{APILeaveGroup, 0, 3},
	{APISyncGroup, 0, 3},
	{APISaslHandshake, 0, 1},
	{APIApiVersions, 0, 3},
	{APIInitProducerID, 0, 1},
	{APIAddPartitionsToTxn, 0, 1},
	{APIAddOffsetsToTxn, 0, 1},
	{APIEndTxn, 0, 1},
	{APITxnOffsetCommit, 0, 3},
	{APIDescribeACLs, 0, 2},
	{APICreateACLs, 0, 2},
	{APIDeleteACLs, 0, 2},
	{APISaslAuthenticate, 0, 1},
}

func apiRange(key int16) (min, max int16, ok bool) {
	for _, e := range advertisedAPIs {
		if e.key == key {
			return e.min, e.max, true
		}
	}
	return 0, 0, false
}

// flexibleFrom is the first flexible (compact + tagged-field) version
// of an API, or -1 for APIs outside this subset.
func flexibleFrom(key int16) int16 {
	switch key {
	case APIProduce:
		return 9
	case APIFetch:
		return 12
	case APIListOffsets:
		return 6
	case APIMetadata:
		return 9
	case APIApiVersions:
		return 3
	case APIOffsetCommit:
		return 8
	case APIOffsetFetch:
		return 6
	case APIFindCoordinator:
		return 3
	case APIJoinGroup:
		return 6
	case APIHeartbeat, APILeaveGroup, APISyncGroup:
		return 4
	case APISaslHandshake, APISaslAuthenticate:
		return 2
	case APIInitProducerID, APIAddPartitionsToTxn, APIAddOffsetsToTxn, APIEndTxn:
		return 2
	case APITxnOffsetCommit:
		return 3
	case APIDescribeACLs, APICreateACLs, APIDeleteACLs:
		return 2
	}
	return -1
}

// IsFlexibleVersion reports whether key/version uses flexible encoding.
func IsFlexibleVersion(key, version int16) bool {
	from := flexibleFrom(key)
	return from >= 0 && version >= from
}

// EncodeApiVersionsResponse builds the ApiVersions response body
// (without the response header, which is always v0 for this API) for
// versions 0-3. Outside that range it builds the UNSUPPORTED_VERSION
// v0-layout body naming only the ApiVersions range (KIP-511), which is
// what a client needs to downgrade and retry. The v3 body carries an
// empty tagged-field buffer: no supported/finalized features are
// advertised.
func EncodeApiVersionsResponse(version int16) []byte {
	if version < 0 || version > 3 {
		body := binary.BigEndian.AppendUint16(nil, uint16(ErrUnsupportedVersion))
		body = binary.BigEndian.AppendUint32(body, 1)
		body = binary.BigEndian.AppendUint16(body, uint16(APIApiVersions))
		body = binary.BigEndian.AppendUint16(body, 0)
		return binary.BigEndian.AppendUint16(body, 3)
	}
	if version == 3 {
		w := &kwriter{flex: true}
		w.i16(ErrNone)
		w.arrayLen(len(advertisedAPIs), false)
		for _, e := range advertisedAPIs {
			w.i16(e.key)
			w.i16(e.min)
			w.i16(e.max)
			w.tagged()
		}
		w.i32(0) // throttle time ms
		w.tagged()
		return w.b
	}
	body := binary.BigEndian.AppendUint16(nil, 0) // error code: none
	body = binary.BigEndian.AppendUint32(body, uint32(len(advertisedAPIs)))
	for _, e := range advertisedAPIs {
		body = binary.BigEndian.AppendUint16(body, uint16(e.key))
		body = binary.BigEndian.AppendUint16(body, uint16(e.min))
		body = binary.BigEndian.AppendUint16(body, uint16(e.max))
	}
	if version >= 1 {
		body = binary.BigEndian.AppendUint32(body, 0) // throttle time ms
	}
	return body
}
