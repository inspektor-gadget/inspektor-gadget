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
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func tls12CertBody(t *testing.T) []byte {
	t.Helper()
	cc, sc := defaultConfigs(t)
	cc.MaxVersion = tls.VersionTLS12
	sc.MaxVersion = tls.VersionTLS12
	_, s2c := recordHandshake(t, cc, sc)
	msgs, _ := messages(t, s2c)
	m, ok := first(msgs, 11)
	require.True(t, ok)
	return m.Body
}

func TestParseCertificateMsgRSAChain(t *testing.T) {
	certs, err := ParseCertificateMsg(tls12CertBody(t), true)
	require.NoError(t, err)
	require.Len(t, certs, 1)
	c := certs[0]
	require.Equal(t, "RSA", c.PublicKeyAlgorithm)
	require.Equal(t, 2048, c.KeySize)
	require.Equal(t, "SHA256-RSA", c.SignatureAlgorithm)
	require.NotEmpty(t, c.DER)
	der, err := base64.StdEncoding.DecodeString(c.DER)
	require.NoError(t, err)
	sum := sha256.Sum256(der)
	require.Equal(t, hex.EncodeToString(sum[:]), c.SHA256)
	require.Contains(t, c.Subject, "example.test")
	require.NotEmpty(t, c.NotBefore)
}

func TestParseCertificateMsgNoDER(t *testing.T) {
	certs, err := ParseCertificateMsg(tls12CertBody(t), false)
	require.NoError(t, err)
	require.Len(t, certs, 1)
	require.Empty(t, certs[0].DER)
	require.NotEmpty(t, certs[0].SHA256)
}

func buildPQCert(t *testing.T, oid asn1.ObjectIdentifier) []byte {
	t.Helper()
	empty, err := asn1.Marshal(struct{}{})
	require.NoError(t, err)
	return buildPQCertFull(t, oid, 7, empty, empty)
}

func buildPQCertFull(t *testing.T, oid asn1.ObjectIdentifier, serial int, issuerDER, subjectDER []byte) []byte {
	t.Helper()
	alg := struct{ Algorithm asn1.ObjectIdentifier }{oid}
	type spki struct {
		Algorithm struct{ Algorithm asn1.ObjectIdentifier }
		PublicKey asn1.BitString
	}
	tbs := struct {
		Version  int `asn1:"explicit,tag:0"`
		Serial   int
		SigAlg   struct{ Algorithm asn1.ObjectIdentifier }
		Issuer   asn1.RawValue
		Validity struct{ NotBefore, NotAfter asn1.RawValue }
		Subject  asn1.RawValue
		SPKI     spki
	}{
		Version: 2, Serial: serial, SigAlg: alg,
		Issuer:  asn1.RawValue{FullBytes: issuerDER},
		Subject: asn1.RawValue{FullBytes: subjectDER},
	}
	tbs.Validity.NotBefore = asn1.RawValue{FullBytes: []byte{0x17, 0x0d, '2', '5', '0', '1', '0', '1', '0', '0', '0', '0', '0', '0', 'Z'}}
	tbs.Validity.NotAfter = asn1.RawValue{FullBytes: []byte{0x17, 0x0d, '3', '5', '0', '1', '0', '1', '0', '0', '0', '0', '0', '0', 'Z'}}
	tbs.SPKI.Algorithm.Algorithm = oid
	tbs.SPKI.PublicKey = asn1.BitString{Bytes: []byte{1, 2, 3, 4}, BitLength: 32}
	tbsDER, err := asn1.Marshal(tbs)
	require.NoError(t, err)
	der, err := asn1.Marshal(struct {
		TBS    asn1.RawValue
		SigAlg struct{ Algorithm asn1.ObjectIdentifier }
		Sig    asn1.BitString
	}{
		TBS: asn1.RawValue{FullBytes: tbsDER}, SigAlg: alg,
		Sig: asn1.BitString{Bytes: []byte{9, 9, 9}, BitLength: 24},
	})
	require.NoError(t, err)
	return der
}

func wrapCertMsg(der ...[]byte) []byte {
	var list []byte
	for _, d := range der {
		list = append(list, byte(len(d)>>16), byte(len(d)>>8), byte(len(d)))
		list = append(list, d...)
	}
	return append([]byte{byte(len(list) >> 16), byte(len(list) >> 8), byte(len(list))}, list...)
}

func TestParseCertificateMsgMLDSA(t *testing.T) {
	der := buildPQCert(t, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18})
	certs, err := ParseCertificateMsg(wrapCertMsg(der), false)
	require.NoError(t, err)
	require.Len(t, certs, 1)
	require.Equal(t, "ML-DSA-65", certs[0].PublicKeyAlgorithm)
	require.Equal(t, "ML-DSA-65", certs[0].SignatureAlgorithm)
}

func TestParseCertificateMsgUnknownOID(t *testing.T) {
	der := buildPQCert(t, asn1.ObjectIdentifier{1, 2, 3, 4})
	certs, err := ParseCertificateMsg(wrapCertMsg(der), false)
	require.NoError(t, err)
	require.Equal(t, "oid:1.2.3.4", certs[0].PublicKeyAlgorithm)
}

func TestParseCertificateMsgTruncated(t *testing.T) {
	body := tls12CertBody(t)
	for _, n := range []int{0, 2, 5, len(body) / 2, len(body) - 1} {
		require.NotPanics(t, func() {
			_, err := ParseCertificateMsg(body[:n], true)
			require.Error(t, err)
		})
	}
}

func TestParseCertificateMsgFallbackWhenX509Fails(t *testing.T) {
	issuer, err := asn1.Marshal(pkix.Name{CommonName: "Test CA"}.ToRDNSequence())
	require.NoError(t, err)
	subject, err := asn1.Marshal(pkix.Name{CommonName: "pq.example.test", Organization: []string{"Org"}}.ToRDNSequence())
	require.NoError(t, err)
	der := buildPQCertFull(t, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}, -5, issuer, subject)
	_, xerr := x509.ParseCertificate(der)
	require.Error(t, xerr, "fixture must be rejected by x509 to exercise the fallback")

	certs, err := ParseCertificateMsg(wrapCertMsg(der), true)
	require.NoError(t, err)
	require.Len(t, certs, 1)
	c := certs[0]
	require.Equal(t, "CN=pq.example.test,O=Org", c.Subject)
	require.Equal(t, "CN=Test CA", c.Issuer)
	require.Equal(t, "-5", c.Serial)
	require.Equal(t, "2025-01-01T00:00:00Z", c.NotBefore)
	require.Equal(t, "2035-01-01T00:00:00Z", c.NotAfter)
	require.Equal(t, "ML-DSA-87", c.PublicKeyAlgorithm)
	require.Equal(t, "ML-DSA-87", c.SignatureAlgorithm)
	require.NotEmpty(t, c.SHA256)
	require.NotEmpty(t, c.DER)
}

func selfSignedDER(t *testing.T, pub, priv any) []byte {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "key.example.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	require.NoError(t, err)
	return der
}

func TestParseCertificateMsgKeySizes(t *testing.T) {
	for _, tc := range []struct {
		curve elliptic.Curve
		name  string
		bits  int
	}{
		{elliptic.P256(), "P-256", 256},
		{elliptic.P384(), "P-384", 384},
		{elliptic.P521(), "P-521", 521},
	} {
		key, err := ecdsa.GenerateKey(tc.curve, rand.Reader)
		require.NoError(t, err)
		certs, err := ParseCertificateMsg(wrapCertMsg(selfSignedDER(t, &key.PublicKey, key)), false)
		require.NoError(t, err)
		require.Equal(t, "ECDSA", certs[0].PublicKeyAlgorithm, tc.name)
		require.Equal(t, tc.name, certs[0].Curve)
		require.Equal(t, tc.bits, certs[0].KeySize, tc.name)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	certs, err := ParseCertificateMsg(wrapCertMsg(selfSignedDER(t, pub, priv)), false)
	require.NoError(t, err)
	require.Equal(t, "Ed25519", certs[0].PublicKeyAlgorithm)
	require.Equal(t, 256, certs[0].KeySize)
	require.Empty(t, certs[0].Curve)
}

func TestParseCertificateMsgEdwardsOIDs(t *testing.T) {
	for _, tc := range []struct {
		oid  asn1.ObjectIdentifier
		name string
		bits int
	}{
		{asn1.ObjectIdentifier{1, 3, 101, 110}, "X25519", 256},
		{asn1.ObjectIdentifier{1, 3, 101, 111}, "X448", 448},
		{asn1.ObjectIdentifier{1, 3, 101, 112}, "Ed25519", 256},
		{asn1.ObjectIdentifier{1, 3, 101, 113}, "Ed448", 448},
	} {
		certs, err := ParseCertificateMsg(wrapCertMsg(buildPQCert(t, tc.oid)), false)
		require.NoError(t, err)
		require.Equal(t, tc.name, certs[0].PublicKeyAlgorithm)
		require.Equal(t, tc.name, certs[0].SignatureAlgorithm)
		require.Equal(t, tc.bits, certs[0].KeySize, tc.name)
	}
}
