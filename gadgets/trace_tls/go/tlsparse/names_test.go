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

import "testing"

func TestGroupNames(t *testing.T) {
	cases := map[uint16]string{
		0x11EC: "X25519MLKEM768", 0x11EB: "SecP256r1MLKEM768", 0x11ED: "SecP384r1MLKEM1024",
		0x0200: "MLKEM512", 0x0201: "MLKEM768", 0x0202: "MLKEM1024",
		0x6399: "X25519Kyber768Draft00", 0x001D: "x25519", 0x0017: "secp256r1", 0x11EE: "0x11ee",
	}
	for id, want := range cases {
		if got := GroupName(id); got != want {
			t.Errorf("GroupName(%#x)=%q want %q", id, got, want)
		}
	}
}

func TestSignatureSchemeNames(t *testing.T) {
	cases := map[uint16]string{
		0x0904: "mldsa44", 0x0905: "mldsa65", 0x0906: "mldsa87",
		0x0804: "rsa_pss_rsae_sha256", 0x0403: "ecdsa_secp256r1_sha256",
	}
	for id, want := range cases {
		if got := SignatureSchemeName(id); got != want {
			t.Errorf("SignatureSchemeName(%#x)=%q want %q", id, got, want)
		}
	}
}

func TestCipherSuiteNames(t *testing.T) {
	cases := map[uint16]string{
		0x1301: "TLS_AES_128_GCM_SHA256",
		0xC02F: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
		0x00FF: "TLS_EMPTY_RENEGOTIATION_INFO_SCSV",
		0xFFFF: "0xffff",
	}
	for id, want := range cases {
		if got := CipherSuiteName(id); got != want {
			t.Errorf("CipherSuiteName(%#x)=%q want %q", id, got, want)
		}
	}
}

func TestVersionNames(t *testing.T) {
	cases := map[uint16]string{
		0x0304: "TLS 1.3", 0x0303: "TLS 1.2", 0x0302: "TLS 1.1", 0x0301: "TLS 1.0", 0x0300: "SSL 3.0",
	}
	for id, want := range cases {
		if got := VersionName(id); got != want {
			t.Errorf("VersionName(%#x)=%q want %q", id, got, want)
		}
	}
}

func TestIsPQGroup(t *testing.T) {
	for _, id := range []uint16{0x11EB, 0x11EC, 0x11ED, 0x0200, 0x0201, 0x0202, 0x6399} {
		if !IsPQGroup(id) {
			t.Errorf("IsPQGroup(%#x) = false", id)
		}
	}
	if IsPQGroup(0x001D) {
		t.Error("IsPQGroup(x25519) = true")
	}
}

func TestIsGREASE(t *testing.T) {
	if !IsGREASE(0x0a0a) || !IsGREASE(0xfafa) {
		t.Error("expected GREASE")
	}
	if IsGREASE(0x0a1a) || IsGREASE(0x001d) {
		t.Error("unexpected GREASE")
	}
}

func TestJoinNamesDropsGrease(t *testing.T) {
	if got := JoinNames([]uint16{0x0a0a, 0x11EC, 0x001D}, GroupName); got != "X25519MLKEM768,x25519" {
		t.Errorf("got %q", got)
	}
	if got := JoinNames(nil, GroupName); got != "" {
		t.Errorf("got %q", got)
	}
}
