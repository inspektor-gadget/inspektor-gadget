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

package helpers

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"

	"github.com/opencontainers/go-digest"
	specs "github.com/opencontainers/image-spec/specs-go"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/stretchr/testify/require"
	"oras.land/oras-go/v2"
	"oras.land/oras-go/v2/content/oci"
	"oras.land/oras-go/v2/errdef"
)

func pushTestImage(t *testing.T, ctx context.Context, store *oci.Store) ocispec.Descriptor {
	t.Helper()

	desc, err := oras.PackManifest(ctx, store, oras.PackManifestVersion1_1, "application/vnd.example.image", oras.PackManifestOptions{})
	require.NoError(t, err)
	require.NoError(t, store.Tag(ctx, desc, "example.com/gadget:latest"))

	return desc
}

func pushFallbackIndex(t *testing.T, ctx context.Context, store *oci.Store, imageDigest string, manifests []ocispec.Descriptor) string {
	t.Helper()

	tag, err := CraftSignatureIndexTag(imageDigest)
	require.NoError(t, err)

	index := ocispec.Index{
		Versioned: specs.Versioned{SchemaVersion: 2},
		MediaType: ocispec.MediaTypeImageIndex,
		Manifests: manifests,
	}
	data, err := json.Marshal(index)
	require.NoError(t, err)

	desc := ocispec.Descriptor{
		MediaType: ocispec.MediaTypeImageIndex,
		Digest:    digest.FromBytes(data),
		Size:      int64(len(data)),
	}
	require.NoError(t, store.Push(ctx, desc, bytes.NewReader(data)))
	require.NoError(t, store.Tag(ctx, desc, tag))

	return tag
}

func TestFindOCI11SignatureTag(t *testing.T) {
	t.Parallel()

	t.Run("fallback_index_with_cosign_oci11_signature", func(t *testing.T) {
		t.Parallel()
		ctx := context.Background()

		store, err := oci.New(t.TempDir())
		require.NoError(t, err)

		imgDesc := pushTestImage(t, ctx, store)
		wantTag := pushFallbackIndex(t, ctx, store, imgDesc.Digest.String(), []ocispec.Descriptor{
			{
				MediaType:    ocispec.MediaTypeImageManifest,
				Digest:       digest.FromString("cosign-oci11-sig"),
				Size:         16,
				ArtifactType: CosignSignatureMediaType,
			},
		})

		got, err := FindOCI11SignatureTag(ctx, store, imgDesc.Digest.String())
		require.NoError(t, err)
		require.Equal(t, wantTag, got)
	})

	t.Run("fallback_index_with_notation_signature", func(t *testing.T) {
		t.Parallel()
		ctx := context.Background()

		store, err := oci.New(t.TempDir())
		require.NoError(t, err)

		imgDesc := pushTestImage(t, ctx, store)
		wantTag := pushFallbackIndex(t, ctx, store, imgDesc.Digest.String(), []ocispec.Descriptor{
			{
				MediaType:    ocispec.MediaTypeImageManifest,
				Digest:       digest.FromString("notation-sig"),
				Size:         12,
				ArtifactType: NotationSignatureMediatype,
			},
		})

		got, err := FindOCI11SignatureTag(ctx, store, imgDesc.Digest.String())
		require.NoError(t, err)
		require.Equal(t, wantTag, got)
	})

	t.Run("fallback_index_without_oci11_signature_returns_not_found", func(t *testing.T) {
		t.Parallel()
		ctx := context.Background()

		store, err := oci.New(t.TempDir())
		require.NoError(t, err)

		imgDesc := pushTestImage(t, ctx, store)
		pushFallbackIndex(t, ctx, store, imgDesc.Digest.String(), []ocispec.Descriptor{
			{
				MediaType:    ocispec.MediaTypeImageManifest,
				Digest:       digest.FromString("bundle-1"),
				Size:         8,
				ArtifactType: BundleV03MediaType,
			},
			{
				MediaType:    ocispec.MediaTypeImageManifest,
				Digest:       digest.FromString("bundle-2"),
				Size:         8,
				ArtifactType: BundleV03MediaType,
			},
		})

		_, err = FindOCI11SignatureTag(ctx, store, imgDesc.Digest.String())
		require.ErrorIs(t, err, errdef.ErrNotFound)
	})

	t.Run("multiple_cosign_referrers_does_not_fall_back", func(t *testing.T) {
		t.Parallel()
		ctx := context.Background()

		store, err := oci.New(t.TempDir())
		require.NoError(t, err)

		imgDesc := pushTestImage(t, ctx, store)
		for _, id := range []string{"1", "2"} {
			_, err = oras.PackManifest(ctx, store, oras.PackManifestVersion1_1, CosignSignatureMediaType, oras.PackManifestOptions{
				Subject:             &imgDesc,
				ManifestAnnotations: map[string]string{"test.id": id},
			})
			require.NoError(t, err)
		}

		_, err = FindOCI11SignatureTag(ctx, store, imgDesc.Digest.String())
		require.Error(t, err)
		require.NotErrorIs(t, err, errdef.ErrNotFound)
		require.ErrorContains(t, err, "several")
	})
}
