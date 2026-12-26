package modbus

// v0.4.0: Modbus/TCP Security certificate role authorization.
//
// The Modbus security specification carries the client's role in an
// X.509v3 extension with OID 1.3.6.1.4.1.50316.802.1 (Modbus.org
// private enterprise 50316, arc 802) holding one ASN.1 UTF8String.
// ServeTLSWithRoles extracts that role from the peer certificate
// (falling back to a configured CN -> role mapping when the
// extension is absent) and checks every request's function code
// against the role's permissions before the PDU reaches the bank;
// unauthorized requests get exception 0x01 (illegal function), per
// the specification. A certificate with no role and no CN mapping is
// denied everything unless the authorizer sets a Default.
//
// Role names and their rights are vendor-defined by the spec; the
// presets here (viewer/operator/admin plus the SunSpec role names)
// are a starting policy, fully replaceable via RoleAuthorizer.
// Certificate verification itself remains crypto/tls + the caller's
// ClientCAs; this file only does authorization.

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"net"

	"github.com/oarkflow/sutra/kernel"
)

// RoleOID is the Modbus role certificate extension OID.
var RoleOID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 50316, 802, 1}

// RoleExtension builds the x509 extension carrying role, for use in
// x509.Certificate.ExtraExtensions when issuing client certificates.
func RoleExtension(role string) (pkix.Extension, error) {
	value, err := asn1.MarshalWithParams(role, "utf8")
	if err != nil {
		return pkix.Extension{}, err
	}
	return pkix.Extension{Id: RoleOID, Critical: false, Value: value}, nil
}

// RoleFromCertificate extracts the Modbus role extension from cert.
func RoleFromCertificate(cert *x509.Certificate) (string, bool) {
	if cert == nil {
		return "", false
	}
	for _, ext := range cert.Extensions {
		if !ext.Id.Equal(RoleOID) {
			continue
		}
		var role string
		if _, err := asn1.Unmarshal(ext.Value, &role); err == nil && role != "" {
			return role, true
		}
		// Tolerate a raw (non-ASN.1-wrapped) UTF-8 value.
		if len(ext.Value) > 0 {
			return string(ext.Value), true
		}
	}
	return "", false
}

// RolePermissions is the set of function codes a role may use.
type RolePermissions struct {
	AllowAll  bool
	Functions map[byte]bool
}

// Allows reports whether the permissions include function fn.
func (p RolePermissions) Allows(fn byte) bool {
	return p.AllowAll || p.Functions[fn]
}

// PermissionsForFunctions builds permissions for exactly fns.
func PermissionsForFunctions(fns ...byte) RolePermissions {
	p := RolePermissions{Functions: map[byte]bool{}}
	for _, fn := range fns {
		p.Functions[fn] = true
	}
	return p
}

// ReadOnlyPermissions allows the read/report function codes.
func ReadOnlyPermissions() RolePermissions {
	return PermissionsForFunctions(
		FuncReadCoils, FuncReadDiscrete, FuncReadHolding, FuncReadInput,
		FuncReportServerID,
	)
}

// ReadWritePermissions allows reads plus writes (not diagnostics).
func ReadWritePermissions() RolePermissions {
	return PermissionsForFunctions(
		FuncReadCoils, FuncReadDiscrete, FuncReadHolding, FuncReadInput,
		FuncReportServerID, FuncWriteSingleCoil, FuncWriteSingle,
		FuncWriteCoils, FuncWriteMultiple, FuncReadWriteRegs,
	)
}

// AdminPermissions allows every function code.
func AdminPermissions() RolePermissions { return RolePermissions{AllowAll: true} }

// RoleAuthorizer maps roles (and optionally certificate CNs) to
// permissions. Unknown roles and role-less certificates are denied
// unless Default is set.
type RoleAuthorizer struct {
	Roles   map[string]RolePermissions
	CNRoles map[string]string // cert Subject.CommonName -> role
	Default *RolePermissions  // nil = deny unknown/no role
}

// DefaultRoleAuthorizer returns the preset policy: viewer and
// ReadOnlySunSpec read-only; operator, GridServiceSunSpec and
// NetworkAdministratorSunSpec read/write; admin and
// SuperAdministratorSunSpec unrestricted.
func DefaultRoleAuthorizer() *RoleAuthorizer {
	return &RoleAuthorizer{Roles: map[string]RolePermissions{
		"viewer":                      ReadOnlyPermissions(),
		"ReadOnlySunSpec":             ReadOnlyPermissions(),
		"operator":                    ReadWritePermissions(),
		"GridServiceSunSpec":          ReadWritePermissions(),
		"NetworkAdministratorSunSpec": ReadWritePermissions(),
		"admin":                       AdminPermissions(),
		"SuperAdministratorSunSpec":   AdminPermissions(),
	}}
}

// Authorize reports whether role may use function fn.
func (a *RoleAuthorizer) Authorize(role string, fn byte) bool {
	if a == nil {
		return true
	}
	if perms, ok := a.Roles[role]; ok {
		return perms.Allows(fn)
	}
	if a.Default != nil {
		return a.Default.Allows(fn)
	}
	return false
}

// RoleForCertificate resolves a certificate's role: role extension
// first, then the CN mapping. ok=false means no role.
func (a *RoleAuthorizer) RoleForCertificate(cert *x509.Certificate) (string, bool) {
	if role, ok := RoleFromCertificate(cert); ok {
		return role, true
	}
	if a != nil && cert != nil {
		if role, ok := a.CNRoles[cert.Subject.CommonName]; ok {
			return role, true
		}
	}
	return "", false
}

// AuthorizeCertificate resolves cert's role and checks fn.
func (a *RoleAuthorizer) AuthorizeCertificate(cert *x509.Certificate, fn byte) (role string, ok bool) {
	role, _ = a.RoleForCertificate(cert)
	return role, a.Authorize(role, fn)
}

// ServeTLSWithRoles is ServeBankTLS with per-request role
// authorization enforced on the server. cfg must carry a server
// certificate; client certificates are required (ClientAuth is
// raised from NoClientCert to RequireAndVerifyClientCert when
// ClientCAs is set, else RequireAnyClientCert — set ClientCAs for
// real verification). auth nil means DefaultRoleAuthorizer.
func ServeTLSWithRoles(addr string, h kernel.Handler, bank *Bank, cfg *tls.Config, auth *RoleAuthorizer) (net.Listener, error) {
	if cfg == nil || (len(cfg.Certificates) == 0 && cfg.GetCertificate == nil) {
		return nil, fmt.Errorf("modbus: ServeTLSWithRoles needs a tls.Config with a server certificate: %w", kernel.ErrMalformed)
	}
	if bank == nil {
		bank = NewBank()
	}
	if auth == nil {
		auth = DefaultRoleAuthorizer()
	}
	scfg := secureConfig(cfg)
	if scfg.ClientAuth == tls.NoClientCert {
		if scfg.ClientCAs != nil {
			scfg.ClientAuth = tls.RequireAndVerifyClientCert
		} else {
			scfg.ClientAuth = tls.RequireAnyClientCert
		}
	}
	ln, err := tls.Listen("tcp", addr, scfg)
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveConnRoles(c, h, bank, auth)
		}
	}()
	return ln, nil
}

func serveConnRoles(c net.Conn, h kernel.Handler, bank *Bank, auth *RoleAuthorizer) {
	role := ""
	if tc, ok := c.(*tls.Conn); ok {
		if err := tc.Handshake(); err != nil {
			c.Close()
			return
		}
		if certs := tc.ConnectionState().PeerCertificates; len(certs) > 0 {
			role, _ = auth.RoleForCertificate(certs[0])
		}
	}
	serveConnAuth(c, h, bank, auth, role)
}
