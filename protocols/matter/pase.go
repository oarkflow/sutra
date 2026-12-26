package matter

// SPAKE2+ PASE (Passcode-Authenticated Session Establishment) over
// P-256, following the Matter profile of SPAKE2+
// (draft-bar-cfrg-spake2plus-01 key schedule, as referenced by the
// Matter Core Specification §3.10):
//
//	w0s||w1s = PBKDF2-HMAC-SHA256(passcode as u32le, salt, iterations, 80)
//	w0 = w0s mod n, w1 = w1s mod n, L = w1*G   (verifier stores w0, L)
//	prover:   X = x*G + w0*M
//	verifier: Y = y*G + w0*N
//	Z = x*(Y - w0*N) = y*(X - w0*M);  V = w1*(Y - w0*N) = y*L
//	TT = len-prefixed(Context, "", "", M, N, X, Y, Z, V, w0)
//	Ka||Ke = SHA-256(TT);  KcA||KcB = HKDF(nil, Ka, "ConfirmationKeys", 32)
//	cA = HMAC-SHA256(KcA, Y);  cB = HMAC-SHA256(KcB, X)
//
// M/N are the RFC 9383 P-256 points. Ke (16 bytes) is the shared
// secret from which Matter session keys are derived.
//
// Honest limits: no commissioning flow, discovery, or session
// message encryption here; passcode validity rules (invalid
// passcodes, iteration bounds) are checked only for the documented
// iteration range. Matter certification is external (CSA).

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"

	"github.com/oarkflow/sutra/kernel"
)

// SPAKE2+ P-256 M and N points (RFC 9383 §4), uncompressed.
var (
	spakeM = mustPoint("886e2f97ace46e55ba9dd7242579f2993b64e16ef3dcab95afd497333d8fa12f",
		"5ff355163e43ce224e0b0e65ff02ac8e5c7be09419c785e0ca547d55a12e2d20")
	spakeN = mustPoint("d8bbd6c639c62937b04d997f38c3770719c629d7014d49a24b4f98baa1292b49",
		"07d60aa6bfade45008a636337f5168c64d9bd36034808cd564490b1e656edbe7")
)

type ecPoint struct{ x, y *big.Int }

func mustPoint(xHex, yHex string) ecPoint {
	x, ok1 := new(big.Int).SetString(xHex, 16)
	y, ok2 := new(big.Int).SetString(yHex, 16)
	if !ok1 || !ok2 || !p256.IsOnCurve(x, y) {
		panic("matter: bad SPAKE2+ M/N constant")
	}
	return ecPoint{x, y}
}

func (p ecPoint) encode() []byte { return encodePoint(p.x, p.y) }

func pointAdd(a, b ecPoint) ecPoint {
	x, y := p256.Add(a.x, a.y, b.x, b.y)
	return ecPoint{x, y}
}

func pointScalarMult(p ecPoint, s *big.Int) ecPoint {
	x, y := p256.ScalarMult(p.x, p.y, scalarBytes(new(big.Int).Mod(s, p256Order())))
	return ecPoint{x, y}
}

func pointNeg(p ecPoint) ecPoint {
	prime := p256.Params().P
	return ecPoint{p.x, new(big.Int).Mod(new(big.Int).Neg(p.y), prime)}
}

func pointSub(a, b ecPoint) ecPoint { return pointAdd(a, pointNeg(b)) }

func baseMult(s *big.Int) ecPoint {
	x, y := p256.ScalarBaseMult(scalarBytes(new(big.Int).Mod(s, p256Order())))
	return ecPoint{x, y}
}

// Matter PBKDF iteration bounds (Core Spec §3.10).
const (
	MinPBKDFIterations = 1000
	MaxPBKDFIterations = 100000
)

// DerivePasscodeW0W1 derives (w0, w1) scalars (32-byte big-endian)
// from a setup passcode via PBKDF2-HMAC-SHA256 over the passcode as
// a little-endian u32, 80 output bytes split 40/40 and reduced mod n.
func DerivePasscodeW0W1(passcode uint32, salt []byte, iterations int) (w0, w1 []byte, err error) {
	if iterations < MinPBKDFIterations || iterations > MaxPBKDFIterations {
		return nil, nil, fmt.Errorf("%w: PBKDF2 iterations %d outside Matter range %d..%d",
			kernel.ErrMalformed, iterations, MinPBKDFIterations, MaxPBKDFIterations)
	}
	if len(salt) < 16 || len(salt) > 32 {
		return nil, nil, fmt.Errorf("%w: PBKDF2 salt %d bytes, want 16..32", kernel.ErrMalformed, len(salt))
	}
	var pw [4]byte
	binary.LittleEndian.PutUint32(pw[:], passcode)
	ws, err := PBKDF2SHA256(pw[:], salt, iterations, 80)
	if err != nil {
		return nil, nil, err
	}
	n := p256Order()
	w0 = scalarBytes(new(big.Int).Mod(new(big.Int).SetBytes(ws[:40]), n))
	w1 = scalarBytes(new(big.Int).Mod(new(big.Int).SetBytes(ws[40:]), n))
	return w0, w1, nil
}

// PasscodeVerifier is what a device stores: w0 and L = w1*G. It
// never contains the passcode or w1.
type PasscodeVerifier struct {
	W0 []byte // 32-byte scalar
	L  []byte // 65-byte uncompressed point
}

// NewPasscodeVerifier derives the verifier record from a passcode.
func NewPasscodeVerifier(passcode uint32, salt []byte, iterations int) (*PasscodeVerifier, error) {
	w0, w1, err := DerivePasscodeW0W1(passcode, salt, iterations)
	if err != nil {
		return nil, err
	}
	l := baseMult(new(big.Int).SetBytes(w1))
	return &PasscodeVerifier{W0: w0, L: l.encode()}, nil
}

// PASEContext builds the SPAKE2+ context for Matter commissioning:
// "CHIP PAKE V1 Commissioning" || SHA-256(PBKDFParamRequest ||
// PBKDFParamResponse), where the arguments are the encoded TLV
// payloads as exchanged.
func PASEContext(pbkdfParamRequest, pbkdfParamResponse []byte) []byte {
	h := sha256.New()
	h.Write(pbkdfParamRequest)
	h.Write(pbkdfParamResponse)
	return append([]byte("CHIP PAKE V1 Commissioning"), h.Sum(nil)...)
}

type spakeKeys struct {
	ke, ka, kcA, kcB, cA, cB []byte
}

func spakeKeySchedule(context, xShare, yShare []byte, z, v ecPoint, w0 *big.Int) (*spakeKeys, error) {
	var tt []byte
	add := func(b []byte) {
		var lb [8]byte
		binary.LittleEndian.PutUint64(lb[:], uint64(len(b)))
		tt = append(tt, lb[:]...)
		tt = append(tt, b...)
	}
	add(context)
	add(nil) // idProver (empty in Matter)
	add(nil) // idVerifier (empty in Matter)
	add(spakeM.encode())
	add(spakeN.encode())
	add(xShare)
	add(yShare)
	add(z.encode())
	add(v.encode())
	add(scalarBytes(w0))
	digest := sha256.Sum256(tt)
	ka, ke := digest[:16], digest[16:]
	kc, err := HKDFSHA256(ka, nil, []byte("ConfirmationKeys"), 32)
	if err != nil {
		return nil, err
	}
	hmacSHA := func(key, msg []byte) []byte {
		mac := hmac.New(sha256.New, key)
		mac.Write(msg)
		return mac.Sum(nil)
	}
	return &spakeKeys{
		ke: append([]byte(nil), ke...), ka: append([]byte(nil), ka...),
		kcA: kc[:16], kcB: kc[16:],
		cA: hmacSHA(kc[:16], yShare),
		cB: hmacSHA(kc[16:], xShare),
	}, nil
}

// PASEProver is the commissioner side of PASE (knows the passcode).
type PASEProver struct {
	context []byte
	w0, w1  *big.Int
	x       *big.Int
	shareX  []byte
	keys    *spakeKeys
	rand    io.Reader
}

// NewPASEProver derives w0/w1 from the passcode. context is normally
// PASEContext(req, resp); randSrc may be nil.
func NewPASEProver(passcode uint32, salt []byte, iterations int, context []byte, randSrc io.Reader) (*PASEProver, error) {
	w0, w1, err := DerivePasscodeW0W1(passcode, salt, iterations)
	if err != nil {
		return nil, err
	}
	return &PASEProver{
		context: append([]byte(nil), context...),
		w0:      new(big.Int).SetBytes(w0),
		w1:      new(big.Int).SetBytes(w1),
		rand:    randSrc,
	}, nil
}

// Start produces Pake1 (pA = X). Encode with EncodePake1 for the wire.
func (p *PASEProver) Start() (Pake1, error) {
	x, err := randomScalar(p.rand)
	if err != nil {
		return Pake1{}, err
	}
	p.x = x
	share := pointAdd(baseMult(x), pointScalarMult(spakeM, p.w0))
	p.shareX = share.encode()
	return Pake1{PA: append([]byte(nil), p.shareX...)}, nil
}

// ProcessPake2 verifies the verifier's confirmation cB and returns
// Pake3 (cA). A wrong passcode (or tampered share) fails here.
func (p *PASEProver) ProcessPake2(pake2 Pake2) (Pake3, error) {
	if p.x == nil {
		return Pake3{}, fmt.Errorf("%w: PASE prover not started", kernel.ErrMalformed)
	}
	yx, yy, err := decodePoint(pake2.PB)
	if err != nil {
		return Pake3{}, err
	}
	yShare := ecPoint{yx, yy}
	unmasked := pointSub(yShare, pointScalarMult(spakeN, p.w0))
	z := pointScalarMult(unmasked, p.x)
	v := pointScalarMult(unmasked, p.w1)
	keys, err := spakeKeySchedule(p.context, p.shareX, pake2.PB, z, v, p.w0)
	if err != nil {
		return Pake3{}, err
	}
	if len(pake2.CB) != 32 || subtle.ConstantTimeCompare(pake2.CB, keys.cB) != 1 {
		return Pake3{}, fmt.Errorf("%w: PASE verifier confirmation cB mismatch (wrong passcode?)", kernel.ErrMalformed)
	}
	p.keys = keys
	return Pake3{CA: append([]byte(nil), keys.cA...)}, nil
}

// SharedSecret returns Ke after a successful ProcessPake2.
func (p *PASEProver) SharedSecret() []byte {
	if p.keys == nil {
		return nil
	}
	return append([]byte(nil), p.keys.ke...)
}

// PASEVerifier is the device side of PASE (holds w0 and L only).
type PASEVerifier struct {
	context []byte
	w0      *big.Int
	l       ecPoint
	keys    *spakeKeys
	rand    io.Reader
}

// NewPASEVerifier creates the verifier side from a stored record.
func NewPASEVerifier(verifier *PasscodeVerifier, context []byte, randSrc io.Reader) (*PASEVerifier, error) {
	if verifier == nil || len(verifier.W0) != 32 {
		return nil, fmt.Errorf("%w: passcode verifier w0 must be 32 bytes", kernel.ErrMalformed)
	}
	lx, ly, err := decodePoint(verifier.L)
	if err != nil {
		return nil, err
	}
	return &PASEVerifier{
		context: append([]byte(nil), context...),
		w0:      new(big.Int).SetBytes(verifier.W0),
		l:       ecPoint{lx, ly},
		rand:    randSrc,
	}, nil
}

// ProcessPake1 consumes Pake1 and returns Pake2 (pB = Y, cB).
func (v *PASEVerifier) ProcessPake1(pake1 Pake1) (Pake2, error) {
	xx, xy, err := decodePoint(pake1.PA)
	if err != nil {
		return Pake2{}, err
	}
	xShare := ecPoint{xx, xy}
	y, err := randomScalar(v.rand)
	if err != nil {
		return Pake2{}, err
	}
	shareY := pointAdd(baseMult(y), pointScalarMult(spakeN, v.w0))
	unmasked := pointSub(xShare, pointScalarMult(spakeM, v.w0))
	z := pointScalarMult(unmasked, y)
	vv := pointScalarMult(v.l, y)
	keys, err := spakeKeySchedule(v.context, pake1.PA, shareY.encode(), z, vv, v.w0)
	if err != nil {
		return Pake2{}, err
	}
	v.keys = keys
	return Pake2{PB: shareY.encode(), CB: append([]byte(nil), keys.cB...)}, nil
}

// ProcessPake3 verifies the prover's confirmation cA. A wrong
// passcode fails here (and already at the prover's cB check).
func (v *PASEVerifier) ProcessPake3(pake3 Pake3) error {
	if v.keys == nil {
		return fmt.Errorf("%w: PASE verifier has not processed Pake1", kernel.ErrMalformed)
	}
	if len(pake3.CA) != 32 || subtle.ConstantTimeCompare(pake3.CA, v.keys.cA) != 1 {
		return fmt.Errorf("%w: PASE prover confirmation cA mismatch (wrong passcode?)", kernel.ErrMalformed)
	}
	return nil
}

// SharedSecret returns Ke after ProcessPake1 (trust it only after
// ProcessPake3 succeeds).
func (v *PASEVerifier) SharedSecret() []byte {
	if v.keys == nil {
		return nil
	}
	return append([]byte(nil), v.keys.ke...)
}
