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
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestFieldsEmptyResult(t *testing.T) {
	f := BuildEventFields(RoleServer, &Result{CertVisibility: "not_observed", IncompleteReason: "timeout"})
	require.Equal(t, EventFields{
		Role:             "server",
		CertVisibility:   "not_observed",
		Certificates:     "[]",
		IncompleteReason: "timeout",
	}, f)
}

func TestFieldsHandcrafted(t *testing.T) {
	r := &Result{
		Client: &ClientHello{
			LegacyVersion:           0x0303,
			SupportedVersions:       []uint16{0x0a0a, 0x0304, 0x0303},
			CipherSuites:            []uint16{0x1a1a, 0x1301, 0x1302},
			SupportedGroups:         []uint16{0x2a2a, 0x11ec, 0x001d},
			KeyShareGroups:          []uint16{0x11ec, 0x001d},
			SignatureAlgorithms:     []uint16{0x0804, 0x0403},
			SignatureAlgorithmsCert: []uint16{0x0804},
			SNI:                     "example.test",
			ALPN:                    []string{"h2", "http/1.1"},
			ECH:                     true,
		},
		HRR:    &ServerHello{Version: 0x0304, KeyShareGroup: 0x11ec, IsHRR: true},
		Server: &ServerHello{Version: 0x0304, CipherSuite: 0x1301, KeyShareGroup: 0x11ec},
		Certs: []CertInfo{
			{PublicKeyAlgorithm: "ECDSA", SignatureAlgorithm: "ECDSA-SHA256", KeySize: 256},
			{PublicKeyAlgorithm: "RSA", KeySize: 4096},
		},
		CertVisibility: "encrypted_tls13",
		Complete:       true,
	}
	f := BuildEventFields(RoleClient, r)
	require.Equal(t, "client", f.Role)
	require.Equal(t, "example.test", f.SNI)
	require.Equal(t, "h2,http/1.1", f.ALPN)
	require.Equal(t, "TLS 1.2", f.ClientLegacyVersion)
	require.Equal(t, "TLS 1.3,TLS 1.2", f.ClientSupportedVersions)
	require.Equal(t, "TLS_AES_128_GCM_SHA256,TLS_AES_256_GCM_SHA384", f.ClientCipherSuites)
	require.Equal(t, "X25519MLKEM768,x25519", f.ClientSupportedGroups)
	require.Equal(t, "X25519MLKEM768,x25519", f.ClientKeyShareGroups)
	require.Equal(t, "rsa_pss_rsae_sha256,ecdsa_secp256r1_sha256", f.ClientSignatureAlgorithms)
	require.Equal(t, "rsa_pss_rsae_sha256", f.ClientSignatureAlgorithmsCert)
	require.True(t, f.ECHPresent)
	require.Equal(t, "TLS 1.3", f.Version)
	require.Equal(t, "TLS_AES_128_GCM_SHA256", f.CipherSuite)
	require.Equal(t, "X25519MLKEM768", f.KeyExchangeGroup)
	require.True(t, f.HelloRetryRequest)
	require.Equal(t, "X25519MLKEM768", f.HRRRequestedGroup)
	require.False(t, f.Resumed)
	require.Equal(t, "ECDSA", f.LeafPubkeyAlg)
	require.Equal(t, uint16(256), f.LeafKeySize)
	require.Equal(t, "ECDSA-SHA256", f.LeafSigAlg)
	require.True(t, f.PQKeyExchange)
	require.True(t, f.Complete)

	var certs []CertInfo
	require.NoError(t, json.Unmarshal([]byte(f.Certificates), &certs))
	require.Equal(t, r.Certs, certs)
}

func TestFieldsTLS12Group(t *testing.T) {
	r := &Result{
		Server:     &ServerHello{Version: 0x0303, CipherSuite: 0xc02f, KeyShareGroup: 0x11ec},
		TLS12Group: 0x0017,
	}
	f := BuildEventFields(RoleClient, r)
	require.Equal(t, "secp256r1", f.KeyExchangeGroup)
	require.False(t, f.PQKeyExchange)
}

func TestFieldsResumed(t *testing.T) {
	id := []byte{1, 2, 3}
	// TLS 1.2: session ID echoed.
	r := &Result{
		Client: &ClientHello{SessionID: id},
		Server: &ServerHello{Version: 0x0303, SessionID: id},
	}
	require.True(t, BuildEventFields(RoleClient, r).Resumed)
	// TLS 1.3 always echoes the session ID; only an accepted PSK means resumption.
	r.Server.Version = 0x0304
	require.False(t, BuildEventFields(RoleClient, r).Resumed)
	r.Server.PSKAccepted = true
	require.True(t, BuildEventFields(RoleClient, r).Resumed)
}

func TestFieldsLeafKeySizeClamped(t *testing.T) {
	r := &Result{Certs: []CertInfo{{KeySize: 1 << 20}}}
	require.Equal(t, uint16(0xffff), BuildEventFields(RoleClient, r).LeafKeySize)
}
