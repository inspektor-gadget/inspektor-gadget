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

package verifier

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/distribution/reference"
	"github.com/stretchr/testify/require"
	"oras.land/oras-go/v2"
	"oras.land/oras-go/v2/errdef"
)

type stubVerifier struct {
	err error
}

func (s stubVerifier) Verify(_ context.Context, _ oras.GraphTarget, _ reference.Named) error {
	return s.err
}

func TestSignatureVerifierErrors(t *testing.T) {
	t.Parallel()

	ref, err := reference.ParseNormalizedNamed("ghcr.io/inspektor-gadget/gadget/trace_open:latest")
	require.NoError(t, err)

	t.Run("all_not_found_returns_not_found", func(t *testing.T) {
		t.Parallel()

		v := &SignatureVerifier{
			verifiers: map[string]Verifier{
				"cosign":   stubVerifier{err: fmt.Errorf("missing: %w", errdef.ErrNotFound)},
				"notation": stubVerifier{err: fmt.Errorf("no signature: %w", errdef.ErrNotFound)},
			},
		}

		err := v.Verify(context.Background(), nil, ref)
		require.ErrorIs(t, err, errdef.ErrNotFound)
	})

	t.Run("real_error_wins_over_not_found", func(t *testing.T) {
		t.Parallel()

		realErr := errors.New(`images with several "application/vnd.dev.sigstore.bundle.v0.3+json" referrers are not supported`)
		v := &SignatureVerifier{
			verifiers: map[string]Verifier{
				"cosign":   stubVerifier{err: realErr},
				"notation": stubVerifier{err: fmt.Errorf("no signature: %w", errdef.ErrNotFound)},
			},
		}

		err := v.Verify(context.Background(), nil, ref)
		require.Error(t, err)
		require.NotErrorIs(t, err, errdef.ErrNotFound)
		require.ErrorIs(t, err, realErr)
	})

	t.Run("succeeds_if_any_verifier_succeeds", func(t *testing.T) {
		t.Parallel()

		v := &SignatureVerifier{
			verifiers: map[string]Verifier{
				"cosign":   stubVerifier{err: nil},
				"notation": stubVerifier{err: fmt.Errorf("no signature: %w", errdef.ErrNotFound)},
			},
		}

		err := v.Verify(context.Background(), nil, ref)
		require.NoError(t, err)
	})
}
