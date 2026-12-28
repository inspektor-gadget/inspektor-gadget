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

package rawsock

import (
	"math"
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/utils/host"
)

func TestOpenRawSockNonExistentPid(t *testing.T) {
	origProcFs := host.HostProcFs
	host.HostProcFs = "/proc"
	t.Cleanup(func() {
		host.HostProcFs = origProcFs
	})

	sock, err := OpenRawSock(math.MaxInt32)
	require.ErrorIs(t, err, os.ErrNotExist)
	require.Equal(t, -1, sock)
}
