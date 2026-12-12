// Copyright 2026 The Inspektor Gadget authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package tlsparse

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"time"
)

// CertInfo describes one certificate of a TLS certificate chain.
type CertInfo struct {
	Subject            string `json:"subject"`
	Issuer             string `json:"issuer"`
	Serial             string `json:"serial"`
	NotBefore          string `json:"not_before"` // RFC 3339 UTC
	NotAfter           string `json:"not_after"`  // RFC 3339 UTC
	PublicKeyAlgorithm string `json:"public_key_algorithm"`
	KeySize            int    `json:"key_size,omitempty"`
	Curve              string `json:"curve,omitempty"`
	SignatureAlgorithm string `json:"signature_algorithm"`
	SHA256             string `json:"sha256"`        // lowercase hex
	DER                string `json:"der,omitempty"` // base64 std
}

var oidNames = map[string]string{
	"1.3.101.110":             "X25519",
	"1.3.101.111":             "X448",
	"1.3.101.112":             "Ed25519",
	"1.3.101.113":             "Ed448",
	"2.16.840.1.101.3.4.3.17": "ML-DSA-44",
	"2.16.840.1.101.3.4.3.18": "ML-DSA-65",
	"2.16.840.1.101.3.4.3.19": "ML-DSA-87",
	"2.16.840.1.101.3.4.4.1":  "ML-KEM-512",
	"2.16.840.1.101.3.4.4.2":  "ML-KEM-768",
	"2.16.840.1.101.3.4.4.3":  "ML-KEM-1024",
}

// oidKeySizes are the key sizes in bits, by public key algorithm OID, of the
// keys crypto/x509 does not report. As for ECDSA, the size is the size of the
// curve (Ed448 keys are encoded in 456 bits but the curve has 448).
var oidKeySizes = map[string]int{
	"1.3.101.110": 256,
	"1.3.101.111": 448,
	"1.3.101.112": 256,
	"1.3.101.113": 448,
}

func oidName(oid asn1.ObjectIdentifier) string {
	s := oid.String()
	if n, ok := oidNames[s]; ok {
		return n
	}
	return "oid:" + s
}

// ParseCertificateMsg parses the body of a TLS <=1.2 Certificate handshake message.
func ParseCertificateMsg(body []byte, includeDER bool) ([]CertInfo, error) {
	if len(body) < 3 {
		return nil, errors.New("certificate message too short")
	}
	listLen := int(body[0])<<16 | int(body[1])<<8 | int(body[2])
	list := body[3:]
	if listLen > len(list) {
		return nil, fmt.Errorf("certificate list truncated: want %d bytes, have %d", listLen, len(list))
	}
	list = list[:listLen]

	var out []CertInfo
	for len(list) > 0 {
		if len(list) < 3 {
			return nil, errors.New("certificate length truncated")
		}
		n := int(list[0])<<16 | int(list[1])<<8 | int(list[2])
		list = list[3:]
		if n > len(list) {
			return nil, fmt.Errorf("certificate truncated: want %d bytes, have %d", n, len(list))
		}
		out = append(out, parseCert(list[:n], includeDER))
		list = list[n:]
	}
	return out, nil
}

func parseCert(der []byte, includeDER bool) CertInfo {
	sum := sha256.Sum256(der)
	ci := CertInfo{SHA256: hex.EncodeToString(sum[:])}
	if includeDER {
		ci.DER = base64.StdEncoding.EncodeToString(der)
	}

	cert, err := x509.ParseCertificate(der)
	xok := err == nil
	if xok {
		ci.Subject = cert.Subject.String()
		ci.Issuer = cert.Issuer.String()
		ci.Serial = cert.SerialNumber.Text(16)
		ci.NotBefore = cert.NotBefore.UTC().Format(time.RFC3339)
		ci.NotAfter = cert.NotAfter.UTC().Format(time.RFC3339)
		ci.SignatureAlgorithm = cert.SignatureAlgorithm.String()
		switch pk := cert.PublicKey.(type) {
		case *rsa.PublicKey:
			ci.PublicKeyAlgorithm = "RSA"
			ci.KeySize = pk.N.BitLen()
		case *ecdsa.PublicKey:
			ci.PublicKeyAlgorithm = "ECDSA"
			ci.Curve = pk.Curve.Params().Name
			ci.KeySize = pk.Curve.Params().BitSize
		case ed25519.PublicKey:
			ci.PublicKeyAlgorithm = "Ed25519"
			ci.KeySize = 256
		}
		if cert.SignatureAlgorithm == x509.UnknownSignatureAlgorithm {
			ci.SignatureAlgorithm = ""
		}
		if ci.PublicKeyAlgorithm != "" && ci.SignatureAlgorithm != "" {
			return ci
		}
	}

	// Fallback: walk the raw ASN.1 structure.
	raw, ok := walkCert(der)
	if !ok {
		return ci
	}
	if ci.PublicKeyAlgorithm == "" {
		ci.PublicKeyAlgorithm = oidName(raw.spkiAlg)
		ci.KeySize = oidKeySizes[raw.spkiAlg.String()]
	}
	if ci.SignatureAlgorithm == "" {
		ci.SignatureAlgorithm = oidName(raw.sigAlg)
	}
	if !xok {
		ci.Subject = raw.subject
		ci.Issuer = raw.issuer
		ci.Serial = raw.serial
		ci.NotBefore = raw.notBefore
		ci.NotAfter = raw.notAfter
	}
	return ci
}

type rawCert struct {
	spkiAlg, sigAlg         asn1.ObjectIdentifier
	subject, issuer, serial string
	notBefore, notAfter     string
}

type algID struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

type rawTBS struct {
	Version  int `asn1:"optional,explicit,default:0,tag:0"`
	Serial   *big.Int
	SigAlg   algID
	Issuer   asn1.RawValue
	Validity struct{ NotBefore, NotAfter asn1.RawValue }
	Subject  asn1.RawValue
	SPKI     struct {
		Algorithm algID
		PublicKey asn1.BitString
	}
	Rest []asn1.RawValue `asn1:"optional"`
}

func walkCert(der []byte) (rc rawCert, ok bool) {
	var c struct {
		TBS    rawTBS
		SigAlg algID
		Sig    asn1.BitString
	}
	if _, err := asn1.Unmarshal(der, &c); err != nil {
		return rc, false
	}
	rc.spkiAlg = c.TBS.SPKI.Algorithm.Algorithm
	rc.sigAlg = c.SigAlg.Algorithm
	rc.issuer = rdnString(c.TBS.Issuer.FullBytes)
	rc.subject = rdnString(c.TBS.Subject.FullBytes)
	rc.serial = c.TBS.Serial.Text(16)
	rc.notBefore = asn1Time(c.TBS.Validity.NotBefore)
	rc.notAfter = asn1Time(c.TBS.Validity.NotAfter)
	return rc, true
}

func rdnString(b []byte) string {
	var seq pkix.RDNSequence
	if _, err := asn1.Unmarshal(b, &seq); err != nil {
		return ""
	}
	return seq.String()
}

func asn1Time(v asn1.RawValue) string {
	var t time.Time
	if _, err := asn1.Unmarshal(v.FullBytes, &t); err != nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}
