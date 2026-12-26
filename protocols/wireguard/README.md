# wireguard

WireGuard (Noise IKpsk2_25519_ChaChaPoly_BLAKE2s), zero-dependency,
stdlib only. Two layers:

- `Conn` — single-peer packet state machine: handshake
  initiation/response, cookie replies, transport data with a
  2048-bit replay window, rekey/reject limits.
- `Device` — concurrent multi-peer endpoint over UDP (or any
  `PacketConn`): peers by public key, endpoint roaming on
  authenticated packets, allowed-IPs cryptokey routing
  (longest-prefix match, v4+v6 binary trie, inbound source check),
  packet queueing during handshakes, previous-keypair decrypt grace
  after rekey (`PreviousKeypairGrace`, default 30s, capped by
  RejectAfterTime; sending always uses the current keypair), rekey/
  retry/reject timers, persistent + passive keepalives, and
  handshake rate limiting with cookie replies under load (cookie
  secret rotation, mac2 verification bound to source IP).

Endpoint DNS re-resolution: a peer `Endpoint` hostname is
re-resolved before a handshake retry after a failure, and
periodically (`EndpointResolveInterval`, default 30s) while the
peer has no live session, so a moved peer is found again. A healthy
session's endpoint is never overwritten by DNS (roaming wins). The
resolver is injectable (`DeviceConfig.Resolver`, default
`net.ResolveUDPAddr`; IP literals are not re-resolved through the
default resolver), runs without the device lock, and a result that
races roaming/reconfiguration is discarded. `ReResolveEndpoint`
forces one peer immediately. Failures keep the old endpoint and are
counted in `PeerStats`.

Fwmark: `DeviceConfig.FwMark` is applied to the UDP socket at
`Start` via Linux `SO_MARK` (build-tagged; `SetFwMark`/`FwMark`
expose it directly). It needs CAP_NET_ADMIN; if it cannot be
applied — wrong platform, a `PacketConn` with no socket fd, or
EPERM — `Start` fails with the error (`ErrFwMarkUnsupported` where
applicable) instead of silently running unmarked.

TUN abstraction (`TUN` interface, packet pump in `Device`):
in-memory pair for tests (`NewMemoryTUNPair`, `NewMemoryHub` /
`MemoryPacketConn` for the transport side), and Linux
`/dev/net/tun` via TUNSETIFF ioctl (`OpenTUN`, build-tagged;
graceful error without CAP_NET_ADMIN, `ErrTUNUnsupported`
elsewhere).

Netlink interface configuration (Linux, `NETLINK_ROUTE`, pure Go
syscall, no x/sys): `ConfigureInterface` sets MTU, brings a link
up, adds addresses and routes (REPLACE semantics, re-applying is
safe; not atomic — errors name the failed step);
`CreateWireGuardInterface` creates a kernel WireGuard interface,
`DeleteInterface`/`SetLinkUp` cover teardown. Message encoding is
platform-independent and unit-tested; the socket half needs
CAP_NET_ADMIN and returns the kernel errno wrapped (EPERM is
`errors.Is`-matchable). Typical userspace flow: `OpenTUN` →
`ConfigureInterface` → `Device` with that TUN.

wg-quick config files: `ParseQuickConfig` parses `[Interface]` /
`[Peer]` including Address/DNS/MTU/Table/SaveConfig/FwMark and the
PreUp/PostUp/PreDown/PostDown hooks (recorded, never executed
unless `ExecHooks` is called explicitly — `%i` substitution,
injectable runner). `QuickConfig.DeviceConfig()` / `NewDevice()`
build the Device + peers, `NetlinkConfig(name)` converts
address/MTU/allowed-IPs to interface configuration (routes skipped
for `Table = off`, numeric table honoured), and `String()` renders
canonical wg-quick text that re-parses to the same config. Unknown
keys/sections and malformed values are errors with line numbers.

Crypto from scratch (stdlib has neither): ChaCha20, HChaCha20,
XChaCha20-Poly1305, BLAKE2s/HKDF-BLAKE2s, and constant-time
26-bit-limb Poly1305 (no secret-dependent branches/lookups, 0
allocs). X25519 via `crypto/ecdh`.

Verified against RFC 8439 vectors, OpenSSL EVP (AEAD tag), libsodium
(HChaCha20/XChaCha20-Poly1305), Python hashlib (BLAKE2s), a
test-only `math/big` Poly1305 oracle (differential, many lengths),
and two-Device exchanges over the in-memory transport (roaming,
multi-peer, cookie-under-flood, keepalives, rekey/reject timers,
previous-keypair grace both directions incl. expiry, DNS
re-resolution with a fake resolver, TUN pump). Netlink message
encoding is unit-tested byte-level; wg-quick parse/render
round-trips.

Not verified / limits: no `wg`/`wireguard-go` oracle on the build VM
and UDP loopback, TUN creation, `SO_MARK`, and netlink mutations
are blocked in the sandbox (`operation not permitted`), so those
tests self-skip there and must run on a real host; no interop run
against kernel/wireguard-go yet. One previous keypair of grace (not
the full current/previous/next trio), simultaneous-initiation glare
resolved by accepting the inbound handshake. Netlink subset only:
no address/route deletion, no policy-routing rules (`ip rule
fwmark`), no DNS/resolvconf application, no SaveConfig write-back,
and `CreateWireGuardInterface` interfaces are not driven by the
userspace `Device` (kernel generic-netlink key/peer configuration
is not implemented). `Table = auto` uses the main table rather than
wg-quick's separate table + rules.
