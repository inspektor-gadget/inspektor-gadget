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

package containerhook

import (
	"bytes"
	"os/exec"
	"runtime"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/btfgen"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/testing/utils"
)

// TestExecveEntryRecordsOnEveryCPU checks that ig_execve_e records the execve
// arguments for an execve that runs on a CPU other than 0.
//
// On linux-7.1.y v7.1.6 and later, and on Ubuntu 7.0 kernels from 7.0.0-38,
// a program on the sys_enter_execve tracepoint runs only on CPUs where the
// tracepoint has a perf event, and cilium/ebpf opens it on CPU 0 only. The
// container hook then missed every container whose runtime ran on another
// CPU. The test runs the execve on the highest allowed CPU other than 0, so
// it fails on such a kernel if ig_execve_e is attached to the tracepoint
// again.
func TestExecveEntryRecordsOnEveryCPU(t *testing.T) {
	utils.RequireRoot(t)

	spec, err := loadExecruntime()
	require.NoError(t, err)
	var objs struct {
		IgExecveE *ebpf.Program `ebpf:"ig_execve_e"`
		ExecArgs  *ebpf.Map     `ebpf:"exec_args"`
	}
	err = spec.LoadAndAssign(&objs, &ebpf.CollectionOptions{
		Programs: ebpf.ProgramOptions{KernelTypes: btfgen.GetBTFSpec()},
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		objs.IgExecveE.Close()
		objs.ExecArgs.Close()
	})

	// Only the entry program is attached: without ig_sched_exec and
	// ig_execve_x, the record stays in exec_args after the execve.
	l, err := attachExecveEntry(objs.IgExecveE)
	require.NoError(t, err)
	t.Cleanup(func() { l.Close() })

	// A unique argument, so the record can be found without knowing the pid
	// as the kernel sees it (the test may run in a pid namespace).
	// ig_execve_e stores the filename, then argv[1] onwards, each ending in
	// a NUL.
	marker := "ig-execve-entry-probe"
	want := []byte("/bin/echo\x00" + marker + "\x00")

	// The child inherits the CPU affinity of the thread that forks it.
	// The thread is never unlocked: when the test goroutine exits, Go
	// terminates the locked thread, so the narrowed affinity does not leak
	// into later tests.
	runtime.LockOSThread()
	// Pick from the allowed mask, not runtime.NumCPU(): in a cgroup that
	// allows CPUs {4,5}, NumCPU is 2 and CPU 1 is not allowed.
	var allowed unix.CPUSet
	require.NoError(t, unix.SchedGetaffinity(0, &allowed))
	cpu := -1
	// 1024 is CPU_SETSIZE, the size of unix.CPUSet.
	for c := 1023; c > 0; c-- {
		if allowed.IsSet(c) {
			cpu = c
			break
		}
	}
	if cpu < 0 {
		t.Skip("needs an allowed CPU other than 0 to run the execve on")
	}
	var set unix.CPUSet
	set.Set(cpu)
	require.NoError(t, unix.SchedSetaffinity(0, &set))
	require.NoError(t, exec.Command("/bin/echo", marker).Run())

	var (
		key    uint32
		record execruntimeRecord
		found  bool
	)
	iter := objs.ExecArgs.Iterate()
	for iter.Next(&key, &record) {
		if bytes.Equal(record.Args[:record.ArgsSize], want) {
			found = true
			break
		}
	}
	require.NoError(t, iter.Err())
	require.True(t, found, "no exec_args record for an execve on CPU %d: ig_execve_e did not run there", cpu)
}
