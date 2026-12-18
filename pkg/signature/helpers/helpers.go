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

package helpers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"oras.land/oras-go/v2"
	"oras.land/oras-go/v2/errdef"
	"oras.land/oras-go/v2/registry"
)

func GetImageDigest(ctx context.Context, store oras.ReadOnlyGraphTarget, imageRef string) (string, error) {
	desc, err := store.Resolve(ctx, imageRef)
	if err != nil {
		return "", fmt.Errorf("resolving image %q: %w", imageRef, err)
	}

	return desc.Digest.String(), nil
}

func CraftSignatureIndexTag(digest string) (string, error) {
	// When signature are used as reference artifacts, we can find them by using
	// this tag:
	// https://github.com/opencontainers/distribution-spec/blob/v1.1.1/spec.md#referrers-tag-schema
	// This is used by default for Notation:
	// https://github.com/notaryproject/notation/commit/0f556be80571
	// And only when using specific flag and options for Cosign:
	// https://www.chainguard.dev/unchained/building-towards-oci-v1-1-support-in-cosign
	parts := strings.Split(digest, ":")
	if len(parts) != 2 {
		return "", fmt.Errorf("wrong digest, expected two parts, got %d", len(parts))
	}

	return fmt.Sprintf("%s-%s", parts[0], parts[1]), nil
}

func CraftCosignSignatureTag(digest string) (string, error) {
	parts := strings.Split(digest, ":")
	if len(parts) != 2 {
		return "", fmt.Errorf("wrong digest, expected two parts, got %d", len(parts))
	}

	return fmt.Sprintf("%s-%s.sig", parts[0], parts[1]), nil
}

const (
	BundleV03MediaType = "application/vnd.dev.sigstore.bundle.v0.3+json" // https://github.com/sigstore/cosign/blob/ee3d9fe1c55e/pkg/cosign/bundle/protobundle.go#L36

	CosignSignatureMediaType = "application/vnd.dev.cosign.artifact.sig.v1+json" // https://github.com/sigstore/cosign/blob/45bda40b8ef4/internal/pkg/oci/remote/remote.go#L24

	NotationSignatureMediatype = "application/vnd.cncf.notary.signature" // https://github.com/notaryproject/notation-go/blob/a48f22835cb5/registry/mediatype.go#L18
)

func FindBundleTag(ctx context.Context, imageStore oras.ReadOnlyGraphTarget, imageDigest string) (string, error) {
	return findReferrerTag(ctx, imageStore, imageDigest, BundleV03MediaType)
}

func hasOCI11Signature(ctx context.Context, imageStore oras.ReadOnlyGraphTarget, tag string) error {
	_, indexBytes, err := oras.FetchBytes(ctx, imageStore, tag, oras.DefaultFetchBytesOptions)
	if err != nil {
		return fmt.Errorf("getting index bytes for %q: %w", tag, err)
	}

	index := &ocispec.Index{}
	if err := json.Unmarshal(indexBytes, index); err != nil {
		return fmt.Errorf("decoding index %q: %w", tag, err)
	}

	for _, manifest := range index.Manifests {
		if manifest.ArtifactType == CosignSignatureMediaType || manifest.ArtifactType == NotationSignatureMediatype {
			return nil
		}
	}

	return fmt.Errorf("no OCI 1.1 signature found in index %q: %w", tag, errdef.ErrNotFound)
}

func FindOCI11SignatureTag(ctx context.Context, imageStore oras.ReadOnlyGraphTarget, imageDigest string) (string, error) {
	// OCI 1.1 can be used with both notation and cosign, in these two cases this
	// will store different kind of signature (one for notation and one for
	// cosign).
	// Let's first try to find the signature tag using the referrers API for both
	// type and default to crafting it.
	// This can occur if the registry does not support the referrers API:
	// https://github.com/opencontainers/distribution-spec/blob/v1.1.1/spec.md#referrers-tag-schema
	signingInfoTag, err := FindCosignSignatureTag(ctx, imageStore, imageDigest)
	if err == nil {
		return signingInfoTag, nil
	}
	if !errors.Is(err, errdef.ErrNotFound) && !errors.Is(err, errdef.ErrUnsupported) {
		return "", err
	}

	signingInfoTag, err = FindNotationSignatureTag(ctx, imageStore, imageDigest)
	if err == nil {
		return signingInfoTag, nil
	}
	if !errors.Is(err, errdef.ErrNotFound) && !errors.Is(err, errdef.ErrUnsupported) {
		return "", err
	}

	signingInfoTag, err = CraftSignatureIndexTag(imageDigest)
	if err != nil {
		return "", err
	}

	if err := hasOCI11Signature(ctx, imageStore, signingInfoTag); err != nil {
		return "", err
	}

	return signingInfoTag, nil
}

func FindNotationSignatureTag(ctx context.Context, imageStore oras.ReadOnlyGraphTarget, imageDigest string) (string, error) {
	return findReferrerTag(ctx, imageStore, imageDigest, NotationSignatureMediatype)
}

func FindCosignSignatureTag(ctx context.Context, imageStore oras.ReadOnlyGraphTarget, imageDigest string) (string, error) {
	return findReferrerTag(ctx, imageStore, imageDigest, CosignSignatureMediaType)
}

func findReferrerTag(ctx context.Context, imageStore oras.ReadOnlyGraphTarget, imageDigest string, artifactType string) (string, error) {
	desc, err := imageStore.Resolve(ctx, imageDigest)
	if err != nil {
		return "", fmt.Errorf("resolving %s: %w", imageDigest, err)
	}

	descriptors, err := registry.Referrers(ctx, imageStore, desc, artifactType)
	if err != nil {
		return "", fmt.Errorf("searching for %q referring %q: %w", artifactType, imageDigest, err)
	}

	if len(descriptors) == 0 {
		// Report this the same way a registry reports a missing signature tag,
		// so callers can tell "nothing is signed here" from a real failure.
		return "", fmt.Errorf("no referrers found: %w", errdef.ErrNotFound)
	}

	if len(descriptors) > 1 {
		return "", fmt.Errorf("images with several %q referrers are not supported", artifactType)
	}

	signingInfoTag := descriptors[0].Digest.String()

	return signingInfoTag, nil
}

func CopySigningInformation(ctx context.Context, src oras.ReadOnlyGraphTarget, dst oras.Target, digest string, craftSigningInfoTag func(digest string) (string, error)) error {
	signingInfoTag, err := craftSigningInfoTag(digest)
	if err != nil {
		return fmt.Errorf("crafting signing information tag: %w", err)
	}

	_, err = oras.Copy(ctx, src, signingInfoTag, dst, signingInfoTag, oras.DefaultCopyOptions)
	return err
}
