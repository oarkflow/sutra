package kernel

import (
	"fmt"
	"sort"
	"strings"
)

// Recipe is a parameterized definition template: the known shapes most
// protocols take. Render produces a complete, valid BCL definition for a
// new protocol name; seven shapes (line_commands, length_prefixed_rpc,
// tlv_datagram, binary_tlv_rpc, pubsub_topic, datagram_request_reply,
// stream_session) also generate working adapters via GenerateGo.
type Recipe struct {
	Name        string
	Description string
	Framing     string
	Bearer      string
	Generatable bool // GenerateGo emits a working adapter for this shape
	template    string
}

var recipes = []Recipe{
	{Name: "line_commands", Description: "Text command lines with reply codes (SMTP/POP3/FTP-control/AT)", Framing: "lines", Bearer: "tcp", Generatable: true, template: `bcl { edition 2 strict true }
protocol %s {
  version "1.0" tier "A" oracle "recipe line_commands"
  bearer "tcp | tls" security "none | tls" framing "lines"
  reliability "delivery=at_most_once ordering=per_connection" recipe "line_commands"
  compliance { max_line 8192 unknown_fields "reject" }
}
map command { wire "COMMAND" target "rpc.call" args "verb, args" }
option max_line { type "bytes" default 8192 }
message command {
  field verb { wire "token" }
  field args { wire "string" repeated true }
}
message reply {
  field code { wire "u16" }
  field text { wire "string" }
}
session main { states ["connected", "authenticated", "closed"] transitions [
  { from "connected" event "AUTH" to "authenticated" args "" action "" },
  { from "connected" event "COMMAND" to "connected" args "" action "" },
  { from "authenticated" event "COMMAND" to "authenticated" args "" action "" },
  { from "any" event "QUIT" to "closed" args "" action "" },
] }
errors { entries [
  { name "unknown_command" wire "500 unknown command" },
  { name "malformed" wire "501 syntax error" },
] }`},
	{Name: "length_prefixed_rpc", Description: "Length-prefixed request/reply frames (PostgreSQL/MySQL/MongoDB wire)", Framing: "length_prefixed(u32be)", Bearer: "tcp", Generatable: true, template: `bcl { edition 2 strict true }
protocol %s {
  version "1.0" tier "A" oracle "recipe length_prefixed_rpc"
  bearer "tcp | tls" security "none | tls" framing "length_prefixed(u32be)"
  reliability "delivery=at_least_once ordering=per_connection" recipe "length_prefixed_rpc"
  compliance { max_frame 16777216 unknown_fields "ignore" }
}
map request { wire "REQUEST" target "rpc.call" args "verb, args, body" }
option max_frame { type "bytes" default 16777216 }
message request {
  field length { wire "u32be" }
  field verb { wire "token" }
  field args { wire "string" repeated true }
  field body { wire "bytes" }
}
message response {
  field length { wire "u32be" }
  field status { wire "u16" }
  field body { wire "bytes" }
}
session main { states ["connected", "ready", "closed"] transitions [
  { from "connected" event "HELLO" to "ready" args "" action "" },
  { from "ready" event "REQUEST" to "ready" args "" action "" },
  { from "any" event "CLOSE" to "closed" args "" action "" },
] }
errors { entries [
  { name "unknown_operation" wire "400 unknown operation" },
  { name "too_large" wire "413 frame too large" },
] }`},
	{Name: "tlv_datagram", Description: "Type-length-value datagrams (DHCP/SNMP/CoAP options/LDAP)", Framing: "tlv", Bearer: "udp", Generatable: true, template: `bcl { edition 2 strict true }
protocol %s {
  version "1.0" tier "A" oracle "recipe tlv_datagram"
  bearer "udp" security "none | dtls" framing "tlv"
  reliability "delivery=at_most_once ordering=none retransmit=timer" recipe "tlv_datagram"
  compliance { max_datagram 65507 unknown_fields "ignore" }
}
map request { wire "REQUEST" target "datagram.send" args "type, value" }
option max_datagram { type "bytes" default 65507 }
message datagram {
  field type { wire "u8" }
  field length { wire "u16be" }
  field value { wire "bytes" constraint "[length]" }
}
message reply {
  field type { wire "u8" }
  field length { wire "u16be" }
  field value { wire "bytes" constraint "[length]" }
}
session main { states ["idle", "awaiting_reply"] transitions [
  { from "idle" event "REQUEST" to "awaiting_reply" args "" action "" },
  { from "awaiting_reply" event "REPLY" to "idle" args "" action "" },
  { from "awaiting_reply" event "TIMEOUT" to "idle" args "" action "" },
] }
errors { entries [
  { name "malformed" wire "drop" },
  { name "too_large" wire "drop" },
] }`},
	{Name: "binary_tlv_rpc", Description: "Binary TLV request/reply over TCP (type u16be, length u32be)", Framing: "binary_tlv(u16be,u32be)", Bearer: "tcp", Generatable: true, template: `bcl { edition 2 strict true }
protocol %s {
  version "1.0" tier "A" oracle "recipe binary_tlv_rpc"
  bearer "tcp | tls" security "none | tls" framing "binary_tlv(u16be,u32be)"
  reliability "delivery=at_least_once ordering=per_connection" recipe "binary_tlv_rpc"
  compliance { max_frame 16777216 unknown_fields "ignore" }
}
map op_1 { wire "1" target "rpc.call" args "body" }
option max_frame { type "bytes" default 16777216 }
message request {
  field type { wire "u16be" }
  field length { wire "u32be" }
  field body { wire "bytes" constraint "[length]" }
}
message response {
  field type { wire "u16be" }
  field length { wire "u32be" }
  field body { wire "bytes" constraint "[length]" }
}
session main { states ["connected", "closed"] transitions [
  { from "connected" event "REQUEST" to "connected" args "" action "" },
  { from "any" event "CLOSE" to "closed" args "" action "" },
] }
errors { entries [
  { name "unknown_type" wire "type 0xffff" },
  { name "too_large" wire "type 0xffff" },
] }`},
	{Name: "pubsub_topic", Description: "Line-protocol topic pub/sub with broker fan-out (SUB/PUB/UNSUB)", Framing: "pubsub_topic lines", Bearer: "tcp", Generatable: true, template: `bcl { edition 2 strict true }
protocol %s {
  version "1.0" tier "A" oracle "recipe pubsub_topic"
  bearer "tcp | tls" security "none | tls" framing "pubsub_topic lines"
  reliability "delivery=at_most_once ordering=per_topic" recipe "pubsub_topic"
  compliance { max_line 65536 unknown_fields "reject" }
}
map pub { wire "PUB" target "pubsub.publish" args "topic, payload" }
map sub { wire "SUB" target "pubsub.subscribe" args "topic" }
map unsub { wire "UNSUB" target "pubsub.unsubscribe" args "topic" }
option max_line { type "bytes" default 65536 }
message publish {
  field topic { wire "token" }
  field payload { wire "string" }
}
message subscribe {
  field topic { wire "token" }
}
session main { states ["connected", "closed"] transitions [
  { from "connected" event "SUB" to "connected" args "" action "" },
  { from "connected" event "PUB" to "connected" args "" action "" },
  { from "connected" event "UNSUB" to "connected" args "" action "" },
  { from "any" event "QUIT" to "closed" args "" action "" },
] }
errors { entries [
  { name "unknown_command" wire "ERR unknown_command" },
  { name "malformed" wire "ERR usage" },
] }`},
	{Name: "datagram_request_reply", Description: "UDP request/reply datagrams with u32be request-id echo", Framing: "datagram_request_reply(u32be_id)", Bearer: "udp", Generatable: true, template: `bcl { edition 2 strict true }
protocol %s {
  version "1.0" tier "A" oracle "recipe datagram_request_reply"
  bearer "udp" security "none | dtls" framing "datagram_request_reply(u32be_id)"
  reliability "delivery=at_most_once ordering=none retransmit=timer" recipe "datagram_request_reply"
  compliance { max_datagram 65507 unknown_fields "ignore" }
}
map request { wire "REQUEST" target "datagram.request" args "body" }
option max_datagram { type "bytes" default 65507 }
message request {
  field id { wire "u32be" }
  field body { wire "bytes/rest" }
}
message response {
  field id { wire "u32be" }
  field body { wire "bytes/rest" }
}
session main { states ["idle", "awaiting_reply"] transitions [
  { from "idle" event "REQUEST" to "awaiting_reply" args "" action "" },
  { from "awaiting_reply" event "REPLY" to "idle" args "" action "" },
  { from "awaiting_reply" event "TIMEOUT" to "idle" args "" action "" },
] }
errors { entries [
  { name "malformed" wire "drop" },
  { name "too_large" wire "drop" },
] }`},
	{Name: "stream_session", Description: "TCP session: HELLO/auth line, length-prefixed frames, BYE", Framing: "stream_session length_prefixed(u32be)", Bearer: "tcp", Generatable: true, template: `bcl { edition 2 strict true }
protocol %s {
  version "1.0" tier "A" oracle "recipe stream_session"
  bearer "tcp | tls" security "none | tls" framing "stream_session length_prefixed(u32be)"
  reliability "delivery=at_least_once ordering=per_connection" recipe "stream_session"
  compliance { max_frame 16777216 unknown_fields "ignore" }
}
map hello { wire "HELLO" target "session.hello" args "principal" }
map message { wire "MESSAGE" target "stream.message" args "body" }
map bye { wire "BYE" target "session.bye" args "" }
option max_frame { type "bytes" default 16777216 }
message hello {
  field principal { wire "token" }
  field token { wire "string" optional true }
}
message frame {
  field length { wire "u32be" }
  field body { wire "bytes" constraint "[length]" }
}
session main { states ["await_hello", "active", "closed"] transitions [
  { from "await_hello" event "HELLO" to "active" args "" action "" },
  { from "active" event "MESSAGE" to "active" args "" action "" },
  { from "any" event "BYE" to "closed" args "" action "" },
] }
errors { entries [
  { name "unauthorized" wire "ERR unauthorized" },
  { name "malformed" wire "ERR expected HELLO" },
] }`},
	{Name: "header_body_http", Description: "HTTP-like start line + headers + body (HTTP/1.1/SIP/RTSP/WebDAV/S3)", Framing: "header_body", Bearer: "tcp", template: `bcl { edition 2 strict true }
protocol %s {
  version "1.0" tier "A" oracle "recipe header_body_http"
  bearer "tcp | tls" security "none | tls" framing "header_body"
  reliability "delivery=at_most_once ordering=per_connection" recipe "header_body_http"
  compliance { max_headers "64kb" unknown_fields "preserve" }
}
map request { wire "request" target "rpc.call" args "method, target, headers, body" }
message request {
  field method { wire "token" }
  field target { wire "uri" }
  field headers { wire "string" repeated true }
  field body { wire "stream" }
}
message response {
  field status { wire "u16" }
  field headers { wire "string" repeated true }
  field body { wire "stream" }
}
session main { states ["connected", "closed"] transitions [
  { from "connected" event "REQUEST" to "connected" args "" action "" },
  { from "any" event "CLOSE" to "closed" args "" action "" },
] }
errors { entries [
  { name "malformed" wire "400 Bad Request" },
  { name "not_found" wire "404 Not Found" },
] }`},
	{Name: "pubsub_session", Description: "Session pub/sub with QoS (MQTT/NATS/STOMP)", Framing: "fixed_header varint_length", Bearer: "tcp", template: `bcl { edition 2 strict true }
protocol %s {
  version "1.0" tier "A" oracle "recipe pubsub_session"
  bearer "tcp | tls | websocket" security "none | tls" framing "fixed_header varint_length"
  reliability "delivery=at_least_once ordering=per_topic ack=qos" recipe "pubsub_session"
  compliance { max_packet "1mb" unknown_fields "reject" }
}
map publish { wire "PUBLISH" target "pubsub.publish" args "topic, payload" }
map subscribe { wire "SUBSCRIBE" target "pubsub.subscribe" args "topic_filter" }
message publish {
  field topic { wire "string" }
  field payload { wire "bytes" }
  field qos { wire "u8" constraint "in 0..2" }
  field retain { wire "bool" }
}
message subscribe {
  field topic_filter { wire "string" }
  field qos { wire "u8" constraint "in 0..2" }
}
session main { states ["await_connect", "connected", "closed"] transitions [
  { from "await_connect" event "CONNECT" to "connected" args "" action "" },
  { from "connected" event "PUBLISH" to "connected" args "" action "" },
  { from "connected" event "SUBSCRIBE" to "connected" args "" action "" },
  { from "any" event "DISCONNECT" to "closed" args "" action "" },
] }
errors { entries [
  { name "malformed" wire "disconnect" },
  { name "unauthorized" wire "disconnect" },
] }`},
	{Name: "register_device", Description: "Register/coil device IO (Modbus/BACnet/KNX)", Framing: "mbap length_prefixed pdu", Bearer: "tcp", template: `bcl { edition 2 strict true }
protocol %s {
  version "1.0" tier "A" oracle "recipe register_device"
  bearer "tcp | serial" security "none" framing "mbap length_prefixed pdu"
  reliability "delivery=at_most_once ordering=per_connection" recipe "register_device"
  compliance { max_pdu 253 unknown_fields "reject" }
}
map read { wire "READ" target "device.read_registers" args "address, count" }
map write { wire "WRITE" target "device.write_registers" args "address, values" }
message request {
  field txn { wire "u16be" }
  field unit { wire "u8" }
  field function { wire "u8" }
  field address { wire "u16be" }
  field count { wire "u16be" constraint "in 1..125" }
}
message response {
  field txn { wire "u16be" }
  field unit { wire "u8" }
  field function { wire "u8" }
  field values { wire "u16be" repeated true }
}
session main { states ["connected", "closed"] transitions [
  { from "connected" event "READ" to "connected" args "" action "" },
  { from "connected" event "WRITE" to "connected" args "" action "" },
  { from "any" event "CLOSE" to "closed" args "" action "" },
] }
errors { entries [
  { name "illegal_function" wire "exception 0x01" },
  { name "illegal_address" wire "exception 0x02" },
] }`},
	{Name: "object_store", Description: "Bucket/object HTTP API (S3/WebDAV/GCS-style)", Framing: "header_body", Bearer: "tcp", template: `bcl { edition 2 strict true }
protocol %s {
  version "1.0" tier "A" oracle "recipe object_store"
  bearer "tcp | tls" security "sigv4" framing "header_body"
  reliability "delivery=at_least_once ordering=none" recipe "object_store"
  compliance { max_object "5tb" unknown_fields "preserve" }
}
map put { wire "PUT" target "object.put" args "bucket, key, body" }
map get { wire "GET" target "object.get" args "bucket, key" }
message put {
  field bucket { wire "string" }
  field key { wire "string" }
  field body { wire "stream" }
  field etag { wire "string" }
}
message get {
  field bucket { wire "string" }
  field key { wire "string" }
  field range { wire "string" optional true }
}
session main { states ["connected", "closed"] transitions [
  { from "connected" event "PUT" to "connected" args "" action "" },
  { from "connected" event "GET" to "connected" args "" action "" },
  { from "any" event "CLOSE" to "closed" args "" action "" },
] }
errors { entries [
  { name "no_such_key" wire "404 NoSuchKey" },
  { name "access_denied" wire "403 AccessDenied" },
] }`},
	{Name: "file_transfer", Description: "Handle-based file IO (FTP/SFTP/TFTP/9P)", Framing: "length_prefixed typed", Bearer: "tcp", template: `bcl { edition 2 strict true }
protocol %s {
  version "1.0" tier "A" oracle "recipe file_transfer"
  bearer "tcp" security "none | ssh | tls" framing "length_prefixed typed"
  reliability "delivery=at_least_once ordering=per_handle" recipe "file_transfer"
  compliance { max_packet "256kb" unknown_fields "reject" }
}
map open { wire "OPEN" target "file.open" args "path, flags" }
map read { wire "READ" target "file.read" args "handle, offset, length" }
map write { wire "WRITE" target "file.write" args "handle, offset, data" }
message open {
  field path { wire "string" }
  field flags { wire "u32be" }
  field attrs { wire "bytes" }
}
message read {
  field handle { wire "string" }
  field offset { wire "u64be" }
  field length { wire "u32be" }
}
message write {
  field handle { wire "string" }
  field offset { wire "u64be" }
  field data { wire "bytes" }
}
session main { states ["connected", "authenticated", "closed"] transitions [
  { from "connected" event "AUTH" to "authenticated" args "" action "" },
  { from "authenticated" event "OPEN" to "authenticated" args "" action "" },
  { from "authenticated" event "READ" to "authenticated" args "" action "" },
  { from "any" event "CLOSE" to "closed" args "" action "" },
] }
errors { entries [
  { name "no_such_file" wire "status 2" },
  { name "permission_denied" wire "status 3" },
] }`},
	{Name: "query_wire", Description: "Database query wire (SQL/CQL protocols)", Framing: "length_prefixed typed", Bearer: "tcp", template: `bcl { edition 2 strict true }
protocol %s {
  version "1.0" tier "A" oracle "recipe query_wire"
  bearer "tcp | tls" security "scram | password" framing "length_prefixed typed"
  reliability "delivery=at_least_once ordering=per_connection" recipe "query_wire"
  compliance { max_message "64mb" unknown_fields "ignore" }
}
map query { wire "QUERY" target "query.execute" args "sql, params" }
message query {
  field sql { wire "string" }
  field params { wire "bytes" repeated true }
}
message result {
  field columns { wire "string" repeated true }
  field rows { wire "bytes" repeated true }
}
session main { states ["startup", "auth", "ready", "closed"] transitions [
  { from "startup" event "HELLO" to "auth" args "" action "" },
  { from "auth" event "AUTH_OK" to "ready" args "" action "" },
  { from "ready" event "QUERY" to "ready" args "" action "" },
  { from "any" event "TERMINATE" to "closed" args "" action "" },
] }
errors { entries [
  { name "syntax" wire "sqlstate 42601" },
  { name "unauthorized" wire "sqlstate 28000" },
] }`},
	{Name: "media_flow", Description: "Realtime media packets (RTP/WebRTC data)", Framing: "fixed header payload", Bearer: "udp", template: `bcl { edition 2 strict true }
protocol %s {
  version "1.0" tier "A" oracle "recipe media_flow"
  bearer "udp | dtls_srtp" security "srtp" framing "fixed header payload"
  reliability "delivery=at_most_once ordering=sequence deadline=realtime" recipe "media_flow"
  compliance { max_packet 1500 unknown_fields "ignore" }
}
map packet { wire "PACKET" target "media.frame" args "sequence, timestamp, payload" }
message packet {
  field sequence { wire "u16be" }
  field timestamp { wire "u32be" }
  field ssrc { wire "u32be" }
  field payload { wire "bytes" }
}
message report {
  field ssrc { wire "u32be" }
  field lost { wire "u32be" }
  field jitter { wire "u32be" }
}
session main { states ["negotiating", "flowing", "closed"] transitions [
  { from "negotiating" event "SETUP" to "flowing" args "" action "" },
  { from "flowing" event "PACKET" to "flowing" args "" action "" },
  { from "any" event "TEARDOWN" to "closed" args "" action "" },
] }
errors { entries [
  { name "malformed" wire "drop" },
] }`},
	{Name: "gossip_peer", Description: "Peer gossip / DHT membership (BitTorrent/cluster)", Framing: "length_prefixed typed", Bearer: "tcp", template: `bcl { edition 2 strict true }
protocol %s {
  version "1.0" tier "A" oracle "recipe gossip_peer"
  bearer "tcp | udp" security "none | noise" framing "length_prefixed typed"
  reliability "delivery=at_least_once ordering=none dedup=key" recipe "gossip_peer"
  compliance { max_message "1mb" unknown_fields "ignore" }
}
map announce { wire "ANNOUNCE" target "control.announce" args "key, value" }
map query { wire "QUERY" target "control.lookup" args "key" }
message handshake {
  field peer_id { wire "bytes" constraint "[20]" }
  field info_hash { wire "bytes" constraint "[20]" }
}
message announce {
  field key { wire "bytes" }
  field value { wire "bytes" }
  field ttl { wire "u32be" }
}
session main { states ["connecting", "peered", "closed"] transitions [
  { from "connecting" event "HANDSHAKE" to "peered" args "" action "" },
  { from "peered" event "ANNOUNCE" to "peered" args "" action "" },
  { from "peered" event "QUERY" to "peered" args "" action "" },
  { from "any" event "CLOSE" to "closed" args "" action "" },
] }
errors { entries [
  { name "malformed" wire "disconnect" },
] }`},
	{Name: "document_message", Description: "Structured document messages (FIX/HL7v2/ISO 8583/SWIFT)", Framing: "segments delimited checksum", Bearer: "tcp", template: `bcl { edition 2 strict true }
protocol %s {
  version "1.0" tier "A" oracle "recipe document_message"
  bearer "tcp | tls" security "logon credentials" framing "segments delimited checksum"
  reliability "delivery=at_least_once ordering=sequence recovery=resend" recipe "document_message"
  compliance { max_message "1mb" unknown_fields "preserve" }
}
map document { wire "DOCUMENT" target "document.submit" args "type, fields" }
message document {
  field type { wire "token" }
  field fields { wire "string" repeated true }
  field checksum { wire "string" }
}
message ack {
  field type { wire "token" }
  field status { wire "token" }
  field reason { wire "string" optional true }
}
session main { states ["await_logon", "active", "closed"] transitions [
  { from "await_logon" event "LOGON" to "active" args "" action "" },
  { from "active" event "DOCUMENT" to "active" args "" action "" },
  { from "active" event "HEARTBEAT" to "active" args "" action "" },
  { from "any" event "LOGOUT" to "closed" args "" action "" },
] }
errors { entries [
  { name "malformed" wire "reject" },
  { name "sequence_gap" wire "resend_request" },
] }`},
}

// Recipes returns all recipe templates sorted by name.
func Recipes() []Recipe {
	out := append([]Recipe(nil), recipes...)
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// GetRecipe returns one recipe by name.
func GetRecipe(name string) (Recipe, bool) {
	for _, r := range recipes {
		if r.Name == name {
			return r, true
		}
	}
	return Recipe{}, false
}

// Render produces a complete BCL definition for protocolName from the
// recipe. The result parses and passes ValidateFull.
func (r Recipe) Render(protocolName string) (string, error) {
	if !validIdent(protocolName) {
		return "", fmt.Errorf("sutra: invalid protocol name %q", protocolName)
	}
	return fmt.Sprintf(r.template, protocolName) + "\n", nil
}

func validIdent(s string) bool {
	if s == "" {
		return false
	}
	for i, c := range s {
		if c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(i > 0 && c >= '0' && c <= '9') {
			continue
		}
		return false
	}
	return !strings.Contains(s, "__")
}
