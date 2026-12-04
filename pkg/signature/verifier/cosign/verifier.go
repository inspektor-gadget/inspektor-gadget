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
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"

	"github.com/distribution/reference"
	"github.com/sigstore/sigstore/pkg/signature"
	"oras.land/oras-go/v2"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/signature/helpers"
	signatureformat "github.com/inspektor-gadget/inspektor-gadget/pkg/signature/verifier/cosign/signature-format"
)

type VerifierOptions struct {
	PublicKeys []string
}

type Verifier struct {
	verifiers []signature.Verifier
}

var supportedFormats = []signatureformat.SignatureFormat{
	&signatureformat.LegacyFormat{},
	&signatureformat.OCI11Format{},
	&signatureformat.BundleFormat{},
}

func loadSigningInformation(ctx context.Context, imageDigest string, imageStore oras.GraphTarget) ([]byte, []byte, []byte, signatureformat.SignatureFormat, error) {
	errs := make([]error, 0)
	for _, format := range supportedFormats {
		signingInfoTag, err := format.CraftSigningInfoTag(imageDigest)
		if err != nil {
			errs = append(errs, fmt.Errorf("crafting signing info tag for %s format: %w", format.Name(), err))

			continue
		}

		signatureTag, err := format.FindSignatureTag(ctx, imageStore, signingInfoTag)
		if err != nil {
			errs = append(errs, fmt.Errorf("finding signature tag for %s format: %w", format.Name(), err))

			continue
		}

		signature, payload, rawPayload, err := format.LoadSignatureAndPayload(ctx, imageStore, signatureTag)
		if err != nil {
			errs = append(errs, fmt.Errorf("loading signature and payload for %s format: %w", format.Name(), err))

			continue
		}

		return signature, payload, rawPayload, format, nil
	}

	return nil, nil, nil, nil, errors.Join(errs...)
}

const (
	minRSAKeyBits   = 2048
	minECDSAKeyBits = 384
)

// checkKeyStrength rejects public keys considered too weak: RSA keys smaller
// than 2048 bits, ECDSA keys on curves smaller than 384 bits (e.g. P-256) and
// Ed25519 keys.
func checkKeyStrength(pub crypto.PublicKey) error {
	switch pk := pub.(type) {
	case *rsa.PublicKey:
		if bits := pk.N.BitLen(); bits < minRSAKeyBits {
			return fmt.Errorf("RSA public key of %d bits is too weak, use at least RSA 3072 or ECDSA P-384", bits)
		}
	case *ecdsa.PublicKey:
		if bits := pk.Curve.Params().BitSize; bits < minECDSAKeyBits {
			return fmt.Errorf("ECDSA public key on %s is not allowed anymore, use RSA 3072 or ECDSA P-384", pk.Curve.Params().Name)
		}
	case ed25519.PublicKey:
		return errors.New("public keys of type Ed25519 are not allowed anymore, use RSA 3072 or ECDSA P-384")
	default:
		return fmt.Errorf("unsupported public key type %T", pub)
	}

	return nil
}

func newVerifier(publicKey []byte) (signature.Verifier, error) {
	block, _ := pem.Decode(publicKey)
	if block == nil {
		return nil, fmt.Errorf("decoding public key to PEM blocks")
	}

	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parsing public key: %w", err)
	}

	if err := checkKeyStrength(pub); err != nil {
		return nil, err
	}

	verifier, err := signature.LoadDefaultVerifier(pub)
	if err != nil {
		return nil, fmt.Errorf("loading verifier: %w", err)
	}

	return verifier, nil
}

func (c *Verifier) Verify(ctx context.Context, imageStore oras.GraphTarget, ref reference.Named) error {
	imageDigest, err := helpers.GetImageDigest(ctx, imageStore, ref.String())
	if err != nil {
		return fmt.Errorf("getting image digest: %w", err)
	}

	signatureBytes, payloadBytes, rawPayload, format, err := loadSigningInformation(ctx, imageDigest, imageStore)
	if err != nil {
		return fmt.Errorf("getting signing information: %w", err)
	}

	verified := false
	var errs error
	for _, verifier := range c.verifiers {
		err = verifier.VerifySignature(bytes.NewReader(signatureBytes), bytes.NewReader(payloadBytes))
		if err == nil {
			verified = true

			break
		}

		errs = errors.Join(errs, err)
	}

	if !verified {
		return fmt.Errorf("the image was not signed by the provided keys: %w", errs)
	}

	// We should not read the payload before confirming it was signed, so let's
	// do this check once it was confirmed to be signed:
	// https://github.com/containers/image/blob/main/docs/containers-signature.5.md#the-cryptographic-signature
	err = format.CheckPayloadImage(rawPayload, imageDigest)
	if err != nil {
		return fmt.Errorf("checking payload image: %w", err)
	}

	return nil
}

func NewVerifier(opts VerifierOptions) (*Verifier, error) {
	keys := len(opts.PublicKeys)
	if keys == 0 {
		return nil, errors.New("no public keys given")
	}

	verifier := &Verifier{
		verifiers: make([]signature.Verifier, keys),
	}

	for i, publicKey := range opts.PublicKeys {
		verif, err := newVerifier([]byte(publicKey))
		if err != nil {
			return nil, fmt.Errorf("creating verifier for %s: %w", publicKey, err)
		}

		verifier.verifiers[i] = verif
	}

	return verifier, nil
}
