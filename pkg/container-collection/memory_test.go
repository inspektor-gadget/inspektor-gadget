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

package containercollection

import (
	"fmt"
	"os"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/container-utils/testutils"
	containerutilsTypes "github.com/inspektor-gadget/inspektor-gadget/pkg/container-utils/types"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/testing/utils"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/types"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/utils/host"
)

const mib = 1024 * 1024.0

// envVarSize is the size of each variable returned by largeEnv.
const envVarSize = 64

// largeEnv returns n environment variables of envVarSize bytes each.
func largeEnv(n int) []string {
	env := make([]string, n)
	for i := range env {
		env[i] = fmt.Sprintf("VAR%05d=%s", i, strings.Repeat("a", envVarSize-9))
	}
	return env
}

// procStatusBytes returns a memory field of /proc/self/status, in bytes.
func procStatusBytes(t *testing.T, field string) uint64 {
	data, err := os.ReadFile("/proc/self/status")
	require.NoError(t, err)
	for _, line := range strings.Split(string(data), "\n") {
		if v, ok := strings.CutPrefix(line, field+":"); ok {
			kib, err := strconv.ParseUint(strings.TrimSuffix(strings.TrimSpace(v), " kB"), 10, 64)
			require.NoError(t, err, "parsing %s", line)
			return kib * 1024
		}
	}
	require.FailNow(t, "field not found in /proc/self/status", field)
	return 0
}

// TestInitialContainersMemory measures the memory used to fetch the initial
// containers from containerd when their OCI config is large, as on nodes with
// many Kubernetes services and enableServiceLinks. The results are logged
// and, on GitHub Actions, added to the job summary.
func TestInitialContainersMemory(t *testing.T) {
	const (
		nContainers = 10
		// With enableServiceLinks, Kubernetes injects 7 variables per
		// Service of the namespace: 16384 variables (1 MiB) is about
		// 2300 Services.
		nEnv       = 16384
		envBytes   = nEnv * envVarSize
		namespace  = "ig-test-memory"
		socketPath = "/run/containerd/containerd.sock"
	)

	utils.RequireRoot(t)
	if _, err := os.Stat(socketPath); err != nil {
		t.Skipf("containerd not available: %s", err)
	}
	require.NoError(t, host.Init(host.Config{}))

	env := largeEnv(nEnv)

	// A dedicated namespace keeps other containers on the host out of the
	// measurement.
	prefix := fmt.Sprintf("test-ig-memory-%d-", os.Getpid())
	start := time.Now()
	for i := 0; i < nContainers; i++ {
		c := testutils.NewContainerdContainer(fmt.Sprintf("%s%03d", prefix, i), "sleep inf",
			testutils.WithNamespace(namespace), testutils.WithEnv(env), testutils.WithoutLogs())
		c.Start(t)
		t.Cleanup(func() { c.Stop(t) })
	}
	t.Logf("started %d containers with %d env vars (%d KiB) in %s",
		nContainers, len(env), envBytes/1024, time.Since(start).Round(time.Millisecond))

	// Return freed memory to the OS and reset the RSS high water mark
	// (VmHWM), so VmHWM measures the peak during Initialize.
	debug.FreeOSMemory()
	require.NoError(t, os.WriteFile("/proc/self/clear_refs", []byte("5"), 0))
	baseRSS := procStatusBytes(t, "VmRSS")
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	baseHeap, baseTotalAlloc := ms.HeapAlloc, ms.TotalAlloc

	start = time.Now()
	cc := &ContainerCollection{}
	err := cc.Initialize(
		WithOCIConfigEnrichment(),
		WithCgroupEnrichment(),
		WithLinuxNamespaceEnrichment(),
		WithMultipleContainerRuntimesEnrichment([]*containerutilsTypes.RuntimeConfig{{
			Name:            types.RuntimeNameContainerd,
			SocketPath:      socketPath,
			RuntimeProtocol: containerutilsTypes.RuntimeProtocolInternal,
			Extra:           containerutilsTypes.ExtraConfig{Namespace: namespace},
		}}),
		WithOCIConfigForInitialContainer(),
	)
	elapsed := time.Since(start)
	require.NoError(t, err)
	t.Cleanup(cc.Close)

	peakRSS := procStatusBytes(t, "VmHWM")
	runtime.ReadMemStats(&ms)
	allocated := ms.TotalAlloc - baseTotalAlloc
	runtime.GC()
	runtime.ReadMemStats(&ms)
	retained := int64(ms.HeapAlloc) - int64(baseHeap)

	found, ociConfigBytes := 0, 0
	cc.ContainerRange(func(c *Container) {
		if strings.HasPrefix(c.Runtime.ContainerName, prefix) {
			found++
			ociConfigBytes += len(c.OciConfig)
		}
	})
	require.Equal(t, nContainers, found, "test containers in the collection")

	rows := [][2]string{
		{"Initialize duration", elapsed.Round(time.Millisecond).String()},
		{"Peak RSS increase (VmHWM)", fmt.Sprintf("%.1f MiB", float64(peakRSS-baseRSS)/mib)},
		{"Allocated", fmt.Sprintf("%.1f MiB", float64(allocated)/mib)},
		{"Retained heap after GC", fmt.Sprintf("%.1f MiB", float64(retained)/mib)},
		{"OciConfig kept", fmt.Sprintf("%.1f MiB", float64(ociConfigBytes)/mib)},
		{"Allocated per container", fmt.Sprintf("%.2f MiB", float64(allocated)/mib/nContainers)},
		{"Retained per container", fmt.Sprintf("%.2f MiB", float64(retained)/mib/nContainers)},
	}
	var md strings.Builder
	fmt.Fprintf(&md, "### Container collection memory: %d initial containerd containers with %d KiB of environment\n\n",
		nContainers, envBytes/1024)
	md.WriteString("| Metric | Value |\n|---|---|\n")
	for _, r := range rows {
		t.Logf("%s: %s", r[0], r[1])
		fmt.Fprintf(&md, "| %s | %s |\n", r[0], r[1])
	}
	md.WriteString("\n")

	if summary := os.Getenv("GITHUB_STEP_SUMMARY"); summary != "" {
		f, err := os.OpenFile(summary, os.O_APPEND|os.O_WRONLY, 0)
		require.NoError(t, err)
		defer f.Close()
		_, err = f.WriteString(md.String())
		require.NoError(t, err)
	}
}
