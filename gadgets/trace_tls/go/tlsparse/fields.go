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
	"bytes"
	"encoding/json"
	"strings"
)

// EventFields holds one handshake event's output fields. The comment on each field is its
// output field name.
type EventFields struct {
	Role string // role: client | server
	SNI  string // sni
	ALPN string // alpn

	ClientLegacyVersion           string // client_legacy_version
	ClientSupportedVersions       string // client_supported_versions
	ClientCipherSuites            string // client_cipher_suites
	ClientSupportedGroups         string // client_supported_groups
	ClientKeyShareGroups          string // client_key_share_groups
	ClientSignatureAlgorithms     string // client_signature_algorithms
	ClientSignatureAlgorithmsCert string // client_signature_algorithms_cert
	ECHPresent                    bool   // ech_present

	Version          string // version
	CipherSuite      string // cipher_suite
	KeyExchangeGroup string // key_exchange_group

	HelloRetryRequest bool   // hello_retry_request
	HRRRequestedGroup string // hrr_requested_group
	Resumed           bool   // resumed

	CertVisibility string // cert_visibility
	Certificates   string // certificates: JSON array, leaf first, "[]" when none
	LeafPubkeyAlg  string // leaf_pubkey_alg
	LeafKeySize    uint16 // leaf_key_size
	LeafSigAlg     string // leaf_sig_alg

	PQKeyExchange    bool   // pq_key_exchange
	Complete         bool   // complete
	IncompleteReason string // incomplete_reason
}

// BuildEventFields flattens a Result into the output fields.
func BuildEventFields(role Role, r *Result) EventFields {
	f := EventFields{Role: "client", Certificates: "[]"}
	if role == RoleServer {
		f.Role = "server"
	}
	if r == nil {
		return f
	}

	if ch := r.Client; ch != nil {
		f.SNI = ch.SNI
		f.ALPN = strings.Join(ch.ALPN, ",")
		f.ClientLegacyVersion = VersionName(ch.LegacyVersion)
		f.ClientSupportedVersions = JoinNames(ch.SupportedVersions, VersionName)
		f.ClientCipherSuites = JoinNames(ch.CipherSuites, CipherSuiteName)
		f.ClientSupportedGroups = JoinNames(ch.SupportedGroups, GroupName)
		f.ClientKeyShareGroups = JoinNames(ch.KeyShareGroups, GroupName)
		f.ClientSignatureAlgorithms = JoinNames(ch.SignatureAlgorithms, SignatureSchemeName)
		f.ClientSignatureAlgorithmsCert = JoinNames(ch.SignatureAlgorithmsCert, SignatureSchemeName)
		f.ECHPresent = ch.ECH
	}

	var group uint16
	if sh := r.Server; sh != nil {
		f.Version = VersionName(sh.Version)
		f.CipherSuite = CipherSuiteName(sh.CipherSuite)
		if sh.Version > versionTLS12 {
			group = sh.KeyShareGroup
			f.Resumed = sh.PSKAccepted
		} else {
			group = r.TLS12Group
			f.Resumed = r.Client != nil && len(r.Client.SessionID) > 0 &&
				bytes.Equal(r.Client.SessionID, sh.SessionID)
		}
	}
	if group != 0 {
		f.KeyExchangeGroup = GroupName(group)
		f.PQKeyExchange = IsPQGroup(group)
	}

	if r.HRR != nil {
		f.HelloRetryRequest = true
		if r.HRR.KeyShareGroup != 0 {
			f.HRRRequestedGroup = GroupName(r.HRR.KeyShareGroup)
		}
	}

	f.CertVisibility = r.CertVisibility
	if len(r.Certs) > 0 {
		if b, err := json.Marshal(r.Certs); err == nil {
			f.Certificates = string(b)
		}
		leaf := r.Certs[0]
		f.LeafPubkeyAlg = leaf.PublicKeyAlgorithm
		f.LeafSigAlg = leaf.SignatureAlgorithm
		switch {
		case leaf.KeySize > 0xffff:
			f.LeafKeySize = 0xffff
		case leaf.KeySize > 0:
			f.LeafKeySize = uint16(leaf.KeySize)
		}
	}

	f.Complete = r.Complete
	f.IncompleteReason = r.IncompleteReason
	return f
}
