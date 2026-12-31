// Copyright 2025 The Inspektor Gadget authors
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

package cosign

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"path/filepath"
	"testing"

	"github.com/distribution/reference"
	"github.com/stretchr/testify/require"
	"oras.land/oras-go/v2/content/oci"
)

func genPublicKey(t *testing.T, kind string) string {
	t.Helper()

	var pub crypto.PublicKey
	switch kind {
	case "rsa1024", "rsa2048", "rsa3072":
		bits := map[string]int{"rsa1024": 1024, "rsa2048": 2048, "rsa3072": 3072}[kind]
		k, err := rsa.GenerateKey(rand.Reader, bits)
		require.NoError(t, err)
		pub = &k.PublicKey
	case "p384":
		k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		require.NoError(t, err)
		pub = &k.PublicKey
	case "p521":
		k, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
		require.NoError(t, err)
		pub = &k.PublicKey
	case "ed25519":
		p, _, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		pub = p
	default:
		t.Fatalf("unknown key kind %q", kind)
	}

	der, err := x509.MarshalPKIXPublicKey(pub)
	require.NoError(t, err)

	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func TestNewVerifier(t *testing.T) {
	t.Parallel()

	type testDefinition struct {
		opts      VerifierOptions
		shouldErr bool
	}

	publicKey0 := `
-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEn6u8dLv8gnPGFEoAeeRXZ9r1QUqu
vxvpnBNH+Gwent1O0IisyCeEYEeGAOVcmqCLFywoF62CUMZIex/Xw56nfw==
-----END PUBLIC KEY-----
`
	publicKey1 := `
-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEIur1/9dgnL6gwRsXRoE5tgpiZX0V
wE3h/OMa2IqglFFvk8Qh1EX9zr5aASFdRcTKScjrU7uS1y6Z1z3NQe2P+g==
-----END PUBLIC KEY-----
`

	tests := map[string]testDefinition{
		"no_public_key": {
			shouldErr: true,
		},
		"malformed_public_key": {
			opts: VerifierOptions{
				PublicKeys: []string{"foobar"},
			},
			shouldErr: true,
		},
		"p256_public_key_rejected": {
			opts: VerifierOptions{
				PublicKeys: []string{publicKey0},
			},
			shouldErr: true,
		},
		"p256_public_key_among_good_ones_rejected": {
			opts: VerifierOptions{
				PublicKeys: []string{genPublicKey(t, "rsa3072"), publicKey1},
			},
			shouldErr: true,
		},
		"ed25519_public_key_rejected": {
			opts: VerifierOptions{
				PublicKeys: []string{genPublicKey(t, "ed25519")},
			},
			shouldErr: true,
		},
		"rsa1024_public_key_rejected": {
			opts: VerifierOptions{
				PublicKeys: []string{genPublicKey(t, "rsa1024")},
			},
			shouldErr: true,
		},
		"rsa2048_public_key": {
			opts: VerifierOptions{
				PublicKeys: []string{genPublicKey(t, "rsa2048")},
			},
		},
		"rsa3072_public_key": {
			opts: VerifierOptions{
				PublicKeys: []string{genPublicKey(t, "rsa3072")},
			},
		},
		"p384_public_key": {
			opts: VerifierOptions{
				PublicKeys: []string{genPublicKey(t, "p384")},
			},
		},
		"p521_public_key": {
			opts: VerifierOptions{
				PublicKeys: []string{genPublicKey(t, "p521")},
			},
		},
		"correct_public_keys": {
			opts: VerifierOptions{
				PublicKeys: []string{
					genPublicKey(t, "rsa3072"),
					genPublicKey(t, "p384"),
				},
			},
		},
	}

	for name, test := range tests {
		test := test
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := NewVerifier(test.opts)
			if test.shouldErr {
				require.Error(t, err)
				return
			}

			require.NoError(t, err)
		})
	}
}

func TestVerify(t *testing.T) {
	t.Parallel()

	type testDefinition struct {
		opts      VerifierOptions
		image     string
		shouldErr bool
	}

	bundleSignedImage := "ttl.sh/signed_with_cosign_bundle:latest"
	legacySignedImage := "ttl.sh/signed_with_cosign_legacy:latest"
	oci11SignedImage := "ttl.sh/signed_with_cosign_oci11:latest"
	nonSignedImage := "ghcr.io/inspektor-gadget/gadget/unsigned:francis-signature-unit-tests"

	goodPublicKey := `
-----BEGIN PUBLIC KEY-----
MIIBojANBgkqhkiG9w0BAQEFAAOCAY8AMIIBigKCAYEA1bT+fxkmsui+/DWoRoR4
W2tbHatcJn9DH7fJb80pxw8VQQMRhAiAgTiaTa25qjIPDsU7MBGUd6opwf/0TtLs
eAM1tyMbwLTPxZtl0b6lnuy+i1TtrTd8mWhKFczlgD9CkBqhM1Ug77acZFBgJ5kf
b/KDdPGnNGaGQKN7u7M+bMQrn4f88/rcRLf23EFAiiNMtuft0nvmvDGSEGJfaB85
xPstIubgOiFGbghKYnR8LqGkSAo+COW1i4WfMyN9kmyYI1qyPxoAk6A02U7urI7X
GP0evmmGNkjpaBooOHLdycrAgMHOhAj/Xrv6EgNpaLwpV3e3jo6NXHCXVO+iPjkC
QcT3WWIuwqxh11i2wpjFkMS5rSvW8ipyjeRh++ZFAX5AisEYJAem2o0/ZSRS11nb
HhN2HH3cValVVf/cOoLooInsWlOObr7IvYGB4b9kA5EaiLJAZhGL7YQnpPGycJz2
lXVkAvjp+ahKWFE269BgpljMnYgWuR8y/ZOKvzQDxtWPAgMBAAE=
-----END PUBLIC KEY-----
`
	wrongPublicKey := `
-----BEGIN PUBLIC KEY-----
MIIBojANBgkqhkiG9w0BAQEFAAOCAY8AMIIBigKCAYEAlRQjktSqanhD43ngg5PD
SAGujHRgsDSDmVPPblSkQjA5iITR7+IDYFs3LEr1spt+FF/Cj1djOz7AN7tQ6Ei9
0EkKtglly7tuUiEO3CzHLFQ+gV/yaKC/4xM8WBApPoBpBWYkGixk93mL1Asss4Ky
XKzP6tIScFtiMCoZM4EKSdQgFretwo9f+2kPSUSha37e2MfrqcLwWz76hnX3nU8l
mbn9u77FVSjepVfpqjHvOEU7c+grjCUzfLJ+oltFw8l1x4wh6EC9Cqen/DTltSCq
tkCsDH5A8cWbjkVjK+3tpjylCQIoU90TL0jHMulHl9e5y+0eHfbmOXl147DPhJme
qPN0+S9c5aAFz8qkeCffutT72gJLjdPoLwd+PugqzUgqmEDJKH+AyOlQLK7VUesf
7g7Mm88ou8nuv7GR1wAhxT3vneJSxf9Lnxm9xqX1ld5dPHsXqGM3Ihlr0bP3fW8u
OWdyuzOd6TYfGtxSg3aZj/RnwTiqPPHLV4ND/DCmnnQxAgMBAAE=
-----END PUBLIC KEY-----
`

	tests := map[string]testDefinition{
		"good_public_key_with_legacy_signed_image": {
			opts: VerifierOptions{
				PublicKeys: []string{goodPublicKey},
			},
			image: legacySignedImage,
		},
		"good_public_key_with_oci11_signed_image": {
			opts: VerifierOptions{
				PublicKeys: []string{goodPublicKey},
			},
			image: oci11SignedImage,
		},
		"good_public_key_with_bundle_signed_image": {
			opts: VerifierOptions{
				PublicKeys: []string{goodPublicKey},
			},
			image: bundleSignedImage,
		},
		"wrong_public_key_with_signed_image": {
			opts: VerifierOptions{
				PublicKeys: []string{wrongPublicKey},
			},
			image:     legacySignedImage,
			shouldErr: true,
		},
		"public_key_with_unsigned_image": {
			opts: VerifierOptions{
				PublicKeys: []string{goodPublicKey},
			},
			image:     nonSignedImage,
			shouldErr: true,
		},
		"several_public_keys_with_signed_image": {
			opts: VerifierOptions{
				PublicKeys: []string{
					wrongPublicKey,
					goodPublicKey,
				},
			},
			image: legacySignedImage,
		},
	}

	for name, test := range tests {
		test := test
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			store, err := oci.New(filepath.Join("..", "..", "testdata", "oci-store"))
			require.NoError(t, err)

			ref, err := reference.ParseNormalizedNamed(test.image)
			require.NoError(t, err)
			ref = reference.TagNameOnly(ref)

			verifier, err := NewVerifier(test.opts)
			require.NoError(t, err)

			err = verifier.Verify(context.Background(), store, ref)
			if test.shouldErr {
				require.Error(t, err)
				return
			}

			require.NoError(t, err)
		})
	}
}
