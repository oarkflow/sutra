package matter

// Operational credentials subset: Matter certificate TLV structures
// (NOC / ICAC / root CA certs share the structure), distinguished
// names with node-id/fabric-id attributes, and the
// OperationalCredentials cluster (0x003E) command payloads AddNOC,
// CSRRequest/CSRResponse (+ NOCSRElements) and NOCResponse.
//
// Certificate TLV tags (Matter Core Spec §6.5): 1 serial number,
// 2 signature algorithm, 3 issuer DN, 4 not-before, 5 not-after,
// 6 subject DN, 7 public-key algorithm, 8 elliptic-curve identifier,
// 9 EC public key, 10 extensions, 11 signature. DNs are lists of
// single-element structures whose context tag is the attribute type
// (17 = node id, 21 = fabric id, others carried generically).
// Extensions are a list of structures tagged by extension type
// (1 basic constraints, 2 key usage, 3 extended key usage,
// 4 subject key id, 5 authority key id).
//
// Honest limits: encode/decode only — no certificate chain
// validation, no X.509 DER conversion, no attestation (DAC/PAI/CD)
// verification. Matter certification is external (CSA).

import (
	"fmt"

	"github.com/oarkflow/sutra/kernel"
)

// OperationalCredentials cluster id and command ids.
const (
	ClusterOperationalCredentials = 0x003E
	OpCredAttestationRequest      = 0x00
	OpCredAttestationResponse     = 0x01
	OpCredCertificateChainRequest = 0x02
	OpCredCertificateChainResp    = 0x03
	OpCredCSRRequest              = 0x04
	OpCredCSRResponse             = 0x05
	OpCredAddNOC                  = 0x06
	OpCredUpdateNOC               = 0x07
	OpCredNOCResponse             = 0x08
	OpCredUpdateFabricLabel       = 0x09
	OpCredRemoveFabric            = 0x0A
	OpCredAddTrustedRootCert      = 0x0B
)

// Signature / public-key algorithm identifiers (Matter §6.5).
const (
	SigAlgECDSASHA256 = 1
	PubKeyAlgEC       = 1
	CurveIDP256       = 1
)

// DN attribute types.
const (
	DNAttrCommonName = 1
	DNAttrNodeID     = 17
	DNAttrFabricID   = 21
)

// DNAttribute is one distinguished-name attribute. Exactly one of
// Uint (node/fabric ids) or Str (names) is meaningful, per Type.
type DNAttribute struct {
	Type   byte
	Uint   uint64
	Str    string
	IsStr  bool
	RawTLV *TLV // set on decode for attributes this subset doesn't model
}

func (a DNAttribute) toTLV() TLV {
	if a.RawTLV != nil {
		return *a.RawTLV
	}
	var inner TLV
	if a.IsStr {
		inner = TLVString(int(a.Type), a.Str)
	} else {
		inner = TLVUint(int(a.Type), a.Uint)
	}
	return TLVStruct(-1, inner)
}

func dnToTLV(tag int, dn []DNAttribute) TLV {
	children := make([]TLV, 0, len(dn))
	for _, a := range dn {
		children = append(children, a.toTLV())
	}
	return TLVList(tag, children...)
}

func dnFromTLV(t TLV) []DNAttribute {
	var out []DNAttribute
	for _, entry := range t.Children {
		if len(entry.Children) != 1 {
			raw := entry
			out = append(out, DNAttribute{RawTLV: &raw})
			continue
		}
		inner := entry.Children[0]
		attr := DNAttribute{Type: inner.ContextTag}
		switch {
		case inner.Type >= TLVUTF8_1 && inner.Type <= TLVUTF8_8:
			attr.Str, attr.IsStr = inner.Str, true
		case inner.Type >= TLVUnsigned1 && inner.Type <= TLVUnsigned8:
			attr.Uint = inner.Uint
		default:
			raw := entry
			attr.RawTLV = &raw
		}
		out = append(out, attr)
	}
	return out
}

// CertExtensions is the modelled subset of certificate extensions.
type CertExtensions struct {
	HasBasicConstraints bool
	IsCA                bool
	PathLen             *uint64
	KeyUsage            *uint64
	ExtendedKeyUsage    []uint64
	SubjectKeyID        []byte
	AuthorityKeyID      []byte
	Extra               []TLV // unmodelled extension structures, preserved
}

func (e *CertExtensions) toTLV(tag int) TLV {
	var children []TLV
	if e.HasBasicConstraints {
		bc := []TLV{TLVBool(1, e.IsCA)}
		if e.PathLen != nil {
			bc = append(bc, TLVUint(2, *e.PathLen))
		}
		children = append(children, TLVStruct(1, bc...))
	}
	if e.KeyUsage != nil {
		children = append(children, TLVStruct(2, TLVUint(1, *e.KeyUsage)))
	}
	if e.ExtendedKeyUsage != nil {
		var usages []TLV
		for _, u := range e.ExtendedKeyUsage {
			usages = append(usages, TLVUint(-1, u))
		}
		children = append(children, TLVStruct(3, TLVArray(1, usages...)))
	}
	if e.SubjectKeyID != nil {
		children = append(children, TLVStruct(4, TLVBytes(1, e.SubjectKeyID)))
	}
	if e.AuthorityKeyID != nil {
		children = append(children, TLVStruct(5, TLVBytes(1, e.AuthorityKeyID)))
	}
	children = append(children, e.Extra...)
	return TLVList(tag, children...)
}

func extensionsFromTLV(t TLV) *CertExtensions {
	e := &CertExtensions{}
	for _, ext := range t.Children {
		switch ext.ContextTag {
		case 1:
			e.HasBasicConstraints = true
			if c, ok := ext.Child(1); ok {
				e.IsCA = c.Bool
			}
			if c, ok := ext.Child(2); ok {
				v := c.Uint
				e.PathLen = &v
			}
		case 2:
			if c, ok := ext.Child(1); ok {
				v := c.Uint
				e.KeyUsage = &v
			}
		case 3:
			if c, ok := ext.Child(1); ok {
				for _, u := range c.Children {
					e.ExtendedKeyUsage = append(e.ExtendedKeyUsage, u.Uint)
				}
			}
		case 4:
			if c, ok := ext.Child(1); ok {
				e.SubjectKeyID = c.Bytes
			}
		case 5:
			if c, ok := ext.Child(1); ok {
				e.AuthorityKeyID = c.Bytes
			}
		default:
			e.Extra = append(e.Extra, ext)
		}
	}
	return e
}

// OperationalCertificate is a Matter NOC/ICAC/root certificate TLV
// structure. Times are Matter epoch seconds (seconds since
// 2000-01-01T00:00:00Z). PublicKey is the 65-byte uncompressed
// P-256 point; Signature is the raw 64-byte ECDSA r||s value.
type OperationalCertificate struct {
	SerialNumber       []byte
	SignatureAlgorithm uint64
	Issuer             []DNAttribute
	NotBefore          uint64
	NotAfter           uint64
	Subject            []DNAttribute
	PublicKeyAlgorithm uint64
	CurveID            uint64
	PublicKey          []byte
	Extensions         *CertExtensions
	Signature          []byte
}

// NodeID / FabricID extract the subject DN attributes (0 if absent).
func (c *OperationalCertificate) NodeID() uint64 {
	for _, a := range c.Subject {
		if a.Type == DNAttrNodeID {
			return a.Uint
		}
	}
	return 0
}
func (c *OperationalCertificate) FabricID() uint64 {
	for _, a := range c.Subject {
		if a.Type == DNAttrFabricID {
			return a.Uint
		}
	}
	return 0
}

// EncodeOperationalCertificate encodes the certificate TLV.
func EncodeOperationalCertificate(c *OperationalCertificate) ([]byte, error) {
	if c == nil {
		return nil, fmt.Errorf("%w: nil certificate", kernel.ErrMalformed)
	}
	if len(c.PublicKey) != 65 {
		return nil, fmt.Errorf("%w: certificate public key %d bytes, want 65", kernel.ErrMalformed, len(c.PublicKey))
	}
	sigAlg := c.SignatureAlgorithm
	if sigAlg == 0 {
		sigAlg = SigAlgECDSASHA256
	}
	pkAlg := c.PublicKeyAlgorithm
	if pkAlg == 0 {
		pkAlg = PubKeyAlgEC
	}
	curve := c.CurveID
	if curve == 0 {
		curve = CurveIDP256
	}
	children := []TLV{
		TLVBytes(1, c.SerialNumber),
		TLVUint(2, sigAlg),
		dnToTLV(3, c.Issuer),
		TLVUint(4, c.NotBefore),
		TLVUint(5, c.NotAfter),
		dnToTLV(6, c.Subject),
		TLVUint(7, pkAlg),
		TLVUint(8, curve),
		TLVBytes(9, c.PublicKey),
	}
	if c.Extensions != nil {
		children = append(children, c.Extensions.toTLV(10))
	}
	if c.Signature != nil {
		children = append(children, TLVBytes(11, c.Signature))
	}
	return EncodeTLV(TLVStruct(-1, children...))
}

// DecodeOperationalCertificate parses a certificate TLV structure.
func DecodeOperationalCertificate(b []byte) (*OperationalCertificate, error) {
	t, err := decodeStruct(b)
	if err != nil {
		return nil, err
	}
	c := &OperationalCertificate{}
	if child, ok := t.Child(1); ok {
		c.SerialNumber = child.Bytes
	}
	if child, ok := t.Child(2); ok {
		c.SignatureAlgorithm = child.Uint
	}
	if child, ok := t.Child(3); ok {
		c.Issuer = dnFromTLV(child)
	}
	if child, ok := t.Child(4); ok {
		c.NotBefore = child.Uint
	}
	if child, ok := t.Child(5); ok {
		c.NotAfter = child.Uint
	}
	if child, ok := t.Child(6); ok {
		c.Subject = dnFromTLV(child)
	}
	if child, ok := t.Child(7); ok {
		c.PublicKeyAlgorithm = child.Uint
	}
	if child, ok := t.Child(8); ok {
		c.CurveID = child.Uint
	}
	pub, err := reqBytes(t, 9, 65)
	if err != nil {
		return nil, err
	}
	c.PublicKey = pub
	if child, ok := t.Child(10); ok {
		c.Extensions = extensionsFromTLV(child)
	}
	if child, ok := t.Child(11); ok {
		c.Signature = child.Bytes
	}
	return c, nil
}

// --- OperationalCredentials command payloads -------------------------

// AddNOCRequest is the AddNOC command fields (tags 0..4). NOCValue /
// ICACValue are certificate TLV bytes; IPKValue is the 16-byte epoch
// identity protection key.
type AddNOCRequest struct {
	NOCValue         []byte
	ICACValue        []byte // optional
	IPKValue         []byte // 16 bytes
	CaseAdminSubject uint64
	AdminVendorID    uint16
}

// EncodeAddNOCRequest encodes the command field structure.
func EncodeAddNOCRequest(r AddNOCRequest) ([]byte, error) {
	if len(r.NOCValue) == 0 {
		return nil, fmt.Errorf("%w: AddNOC NOCValue empty", kernel.ErrMalformed)
	}
	if len(r.IPKValue) != 16 {
		return nil, fmt.Errorf("%w: AddNOC IPKValue %d bytes, want 16", kernel.ErrMalformed, len(r.IPKValue))
	}
	children := []TLV{TLVBytes(0, r.NOCValue)}
	if r.ICACValue != nil {
		children = append(children, TLVBytes(1, r.ICACValue))
	}
	children = append(children,
		TLVBytes(2, r.IPKValue),
		TLVUint(3, r.CaseAdminSubject),
		TLVUint(4, uint64(r.AdminVendorID)),
	)
	return EncodeTLV(TLVStruct(-1, children...))
}

// DecodeAddNOCRequest parses the command field structure.
func DecodeAddNOCRequest(b []byte) (AddNOCRequest, error) {
	t, err := decodeStruct(b)
	if err != nil {
		return AddNOCRequest{}, err
	}
	var r AddNOCRequest
	if child, ok := t.Child(0); ok {
		r.NOCValue = child.Bytes
	}
	if child, ok := t.Child(1); ok {
		r.ICACValue = child.Bytes
	}
	if child, ok := t.Child(2); ok {
		r.IPKValue = child.Bytes
	}
	if child, ok := t.Child(3); ok {
		r.CaseAdminSubject = child.Uint
	}
	if child, ok := t.Child(4); ok {
		r.AdminVendorID = uint16(child.Uint)
	}
	if len(r.NOCValue) == 0 || len(r.IPKValue) != 16 {
		return r, fmt.Errorf("%w: AddNOC missing NOCValue or bad IPKValue", kernel.ErrMalformed)
	}
	return r, nil
}

// CSRRequest is the CSRRequest command fields.
type CSRRequest struct {
	CSRNonce       []byte // 32 bytes
	IsForUpdateNOC *bool  // optional
}

// EncodeCSRRequest / DecodeCSRRequest codec the CSRRequest fields.
func EncodeCSRRequest(r CSRRequest) ([]byte, error) {
	if len(r.CSRNonce) != 32 {
		return nil, fmt.Errorf("%w: CSRNonce %d bytes, want 32", kernel.ErrMalformed, len(r.CSRNonce))
	}
	children := []TLV{TLVBytes(0, r.CSRNonce)}
	if r.IsForUpdateNOC != nil {
		children = append(children, TLVBool(1, *r.IsForUpdateNOC))
	}
	return EncodeTLV(TLVStruct(-1, children...))
}

func DecodeCSRRequest(b []byte) (CSRRequest, error) {
	t, err := decodeStruct(b)
	if err != nil {
		return CSRRequest{}, err
	}
	var r CSRRequest
	nonce, err := reqBytes(t, 0, 32)
	if err != nil {
		return r, err
	}
	r.CSRNonce = nonce
	if child, ok := t.Child(1); ok {
		v := child.Bool
		r.IsForUpdateNOC = &v
	}
	return r, nil
}

// NOCSRElements is the structure carried inside CSRResponse:
// tag 1 CSR (PKCS#10 DER, opaque here), tag 2 CSRNonce echo.
type NOCSRElements struct {
	CSR      []byte
	CSRNonce []byte
}

// EncodeNOCSRElements / DecodeNOCSRElements codec the structure.
func EncodeNOCSRElements(e NOCSRElements) ([]byte, error) {
	if len(e.CSRNonce) != 32 {
		return nil, fmt.Errorf("%w: NOCSRElements CSRNonce %d bytes, want 32", kernel.ErrMalformed, len(e.CSRNonce))
	}
	return EncodeTLV(TLVStruct(-1, TLVBytes(1, e.CSR), TLVBytes(2, e.CSRNonce)))
}

func DecodeNOCSRElements(b []byte) (NOCSRElements, error) {
	t, err := decodeStruct(b)
	if err != nil {
		return NOCSRElements{}, err
	}
	var e NOCSRElements
	if child, ok := t.Child(1); ok {
		e.CSR = child.Bytes
	}
	nonce, err := reqBytes(t, 2, 32)
	if err != nil {
		return e, err
	}
	e.CSRNonce = nonce
	return e, nil
}

// CSRResponse is the CSRResponse command fields: NOCSRElements TLV
// bytes plus the attestation signature over them.
type CSRResponse struct {
	NOCSRElements        []byte
	AttestationSignature []byte
}

// EncodeCSRResponse / DecodeCSRResponse codec the fields.
func EncodeCSRResponse(r CSRResponse) ([]byte, error) {
	if len(r.NOCSRElements) == 0 {
		return nil, fmt.Errorf("%w: CSRResponse NOCSRElements empty", kernel.ErrMalformed)
	}
	return EncodeTLV(TLVStruct(-1,
		TLVBytes(0, r.NOCSRElements),
		TLVBytes(1, r.AttestationSignature),
	))
}

func DecodeCSRResponse(b []byte) (CSRResponse, error) {
	t, err := decodeStruct(b)
	if err != nil {
		return CSRResponse{}, err
	}
	var r CSRResponse
	if child, ok := t.Child(0); ok {
		r.NOCSRElements = child.Bytes
	}
	if child, ok := t.Child(1); ok {
		r.AttestationSignature = child.Bytes
	}
	if len(r.NOCSRElements) == 0 {
		return r, fmt.Errorf("%w: CSRResponse missing NOCSRElements", kernel.ErrMalformed)
	}
	return r, nil
}

// NOCResponse status codes (OperationalCredentials).
const (
	NOCStatusOK                  = 0
	NOCStatusInvalidPublicKey    = 1
	NOCStatusInvalidNodeOpID     = 2
	NOCStatusInvalidNOC          = 3
	NOCStatusMissingCsr          = 4
	NOCStatusTableFull           = 5
	NOCStatusInvalidAdminSubject = 6
)

// NOCResponse is the response to AddNOC/UpdateNOC/RemoveFabric.
type NOCResponse struct {
	StatusCode  byte
	FabricIndex *byte // optional
	DebugText   string
}

// EncodeNOCResponse / DecodeNOCResponse codec the fields.
func EncodeNOCResponse(r NOCResponse) ([]byte, error) {
	children := []TLV{TLVUint(0, uint64(r.StatusCode))}
	if r.FabricIndex != nil {
		children = append(children, TLVUint(1, uint64(*r.FabricIndex)))
	}
	if r.DebugText != "" {
		children = append(children, TLVString(2, r.DebugText))
	}
	return EncodeTLV(TLVStruct(-1, children...))
}

func DecodeNOCResponse(b []byte) (NOCResponse, error) {
	t, err := decodeStruct(b)
	if err != nil {
		return NOCResponse{}, err
	}
	var r NOCResponse
	if child, ok := t.Child(0); ok {
		r.StatusCode = byte(child.Uint)
	}
	if child, ok := t.Child(1); ok {
		v := byte(child.Uint)
		r.FabricIndex = &v
	}
	if child, ok := t.Child(2); ok {
		r.DebugText = child.Str
	}
	return r, nil
}
