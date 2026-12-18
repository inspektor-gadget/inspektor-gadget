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

//go:build linux

package ustack

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/logger"
	gadgetcontext "github.com/inspektor-gadget/inspektor-gadget/pkg/operators/testing/gadget-context"
)

type recordingLogger struct {
	logger.Logger
	warnings []string
}

func (l *recordingLogger) Warnf(format string, params ...any) {
	l.warnings = append(l.warnings, fmt.Sprintf(format, params...))
}

func TestReadUserStackMapNegativeErrno(t *testing.T) {
	testCases := []struct {
		name    string
		errno   unix.Errno
		wantMsg string
	}{
		{
			name:    "EEXIST",
			errno:   unix.EEXIST,
			wantMsg: "user stack not collected, bpf_get_stackid failed: file exists",
		},
		{
			name:    "ENOMEM",
			errno:   unix.ENOMEM,
			wantMsg: "user stack not collected, bpf_get_stackid failed: cannot allocate memory",
		},
		{
			name:    "EFAULT",
			errno:   unix.EFAULT,
			wantMsg: "user stack not collected, bpf_get_stackid failed: bad address",
		},
		{
			name:    "EINVAL",
			errno:   unix.EINVAL,
			wantMsg: "user stack not collected, bpf_get_stackid failed: invalid argument",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			rec := &recordingLogger{Logger: logger.DefaultLogger()}
			gadgetCtx := &gadgetcontext.MockGadgetContext{
				Ctx: context.Background(),
				Log: rec,
			}

			// Assign to a runtime variable first; converting a negative int32 constant to uint32 won't compile.
			negErrno := -int32(tc.errno)
			stackID := uint32(negErrno)
			if tc.errno == unix.EEXIST {
				require.Equal(t, uint32(4294967279), stackID)
			}

			addresses, buildID, queries, err := readUserStackMap(gadgetCtx, nil, nil, stackID)
			require.NoError(t, err)
			require.Empty(t, addresses)
			require.Empty(t, buildID)
			require.Nil(t, queries)
			require.Equal(t, []string{tc.wantMsg}, rec.warnings)
		})
	}
}
