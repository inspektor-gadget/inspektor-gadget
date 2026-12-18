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
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/imports/wasi_snapshot_preview1"
)

// wasmMemoryLimitPages matches WithMemoryLimitPages in the wasm operator
// (pkg/operators/wasm): 16 MiB.
const wasmMemoryLimitPages = 256

// TestTrackerWasmMemory checks that a workload opening connections that look
// like TLS but never complete a handshake cannot make the trace_tls module run
// out of memory: with DefaultMaxBufferedBytes and MemoryLimit, the tracker
// built for wasm stays within the operator's memory limit.
func TestTrackerWasmMemory(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs a wasm module")
	}
	wasmPath := filepath.Join(t.TempDir(), "wasmmem.wasm")
	build := exec.Command("go", "build", "-o", wasmPath, "./testdata/wasmmem")
	build.Env = append(os.Environ(), "GOOS=wasip1", "GOARCH=wasm")
	out, err := build.CombinedOutput()
	require.NoError(t, err, "building wasmmem: %s", out)
	bin, err := os.ReadFile(wasmPath)
	require.NoError(t, err)

	ctx := context.Background()
	rt := wazero.NewRuntimeWithConfig(ctx, wazero.NewRuntimeConfig().
		WithMemoryLimitPages(wasmMemoryLimitPages))
	defer rt.Close(ctx)
	wasi_snapshot_preview1.MustInstantiate(ctx, rt)

	var stdout, stderr bytes.Buffer
	// 1000 connections per round fill the budget many times over; three
	// rounds keep it full while new connections replace evicted ones.
	mod, err := rt.InstantiateWithConfig(ctx, bin, wazero.NewModuleConfig().
		WithArgs("wasmmem", "1000", "3").
		WithStdout(&stdout).WithStderr(&stderr))
	require.NoError(t, err, "stderr: %s", stderr.String())
	require.Equal(t, "survived\n", stdout.String(), "stderr: %s", stderr.String())

	// Linear memory only grows, so its final size is the peak.
	t.Logf("peak wasm memory: %.1f MiB", float64(mod.Memory().Size())/(1<<20))
}
