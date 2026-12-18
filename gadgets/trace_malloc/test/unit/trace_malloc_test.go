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

package tests

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	gadgettesting "github.com/inspektor-gadget/inspektor-gadget/gadgets/testing"
	containercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators/ebpf/types"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/testing/gadgetrunner"
	utils "github.com/inspektor-gadget/inspektor-gadget/pkg/testing/utils"
)

const (
	opMalloc  = 0
	opFree    = 1
	allocSize = 1234
)

type traceMallocEvent struct {
	Proc         types.Process `json:"proc"`
	OperationRaw int           `json:"operation_raw"`
	Size         uint64        `json:"size"`
	Addr         uint64        `json:"addr"`
}

type filterMode int

const (
	filterMatching filterMode = iota
	filterNoMatch
)

const cProgram = `#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(void) {
	char c;
	read(0, &c, 1); 

	volatile char *p = malloc(1234);
	if (!p)
		return 1;
	memset((void *)p, 1, 1234);
	free((void *)p);

	sleep(1);
	return 0;
}
`

func TestTraceMalloc(t *testing.T) {
	gadgettesting.InitUnitTest(t)

	testCases := []struct {
		name       string
		mode       filterMode
		wantEvents bool
	}{
		{name: "captures_events_with_matching_filter", mode: filterMatching, wantEvents: true},
		{name: "captures_no_events_with_non_matching_filter", mode: filterNoMatch, wantEvents: false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			pid, events := runAndCapture(t, tc.mode)

			if tc.wantEvents {
				requireMallocAndFree(t, pid, events)
			} else {
				requireNoEventsFor(t, pid, events)
			}
		})
	}
}

func buildAllocBinary(t *testing.T) string {
	t.Helper()

	dir := t.TempDir()
	src := filepath.Join(dir, "alloc.c")
	bin := filepath.Join(dir, "alloc")

	if err := os.WriteFile(src, []byte(cProgram), 0o644); err != nil {
		t.Fatalf("writing C source: %v", err)
	}

	out, err := exec.Command("gcc", "-O0", src, "-o", bin).CombinedOutput()
	if err != nil {
		t.Fatalf("compiling helper program: %v\n%s", err, out)
	}

	return bin
}

func runAndCapture(t *testing.T, mode filterMode) (int, []traceMallocEvent) {
	t.Helper()

	bin := buildAllocBinary(t)

	runner := utils.NewRunnerWithTest(t, &utils.RunnerConfig{})

	nsID := runner.Info.MountNsID
	if mode == filterNoMatch {
		nsID = 0
	}
	mntnsMap := utils.CreateMntNsFilterMap(t, nsID)
	defer mntnsMap.Close()

	var pid int
	var stdin io.WriteCloser
	var startErr error

	onGadgetRun := func(gadgetCtx operators.GadgetContext) error {
		utils.RunWithRunner(t, runner, func() error {
			cmd := exec.Command(bin)
			var err error
			stdin, err = cmd.StdinPipe()
			if err != nil {
				startErr = err
				return err
			}

			if err := cmd.Start(); err != nil {
				startErr = err
				return err
			}
			pid = cmd.Process.Pid

			go func() { _ = cmd.Wait() }()
			return nil
		})
		if startErr != nil {
			return startErr
		}
		defer stdin.Close()
		instance, _ := gadgetCtx.GetVar("ebpfInstance")
		attacher, ok := instance.(interface {
			AttachContainer(*containercollection.Container) error
		})
		if !ok {
			return fmt.Errorf("%T cannot attach containers", instance)
		}
		c := &containercollection.Container{}
		c.Runtime.ContainerPID = uint32(pid)
		return attacher.AttachContainer(c)
	}

	opts := gadgetrunner.GadgetRunnerOpts[traceMallocEvent]{
		Image:          "trace_malloc",
		Timeout:        5 * time.Second,
		MntnsFilterMap: mntnsMap,
		OnGadgetRun:    onGadgetRun,
	}

	gr := gadgetrunner.NewGadgetRunner(t, opts)
	gr.RunGadget()

	if startErr != nil {
		t.Fatalf("starting helper program: %v", startErr)
	}

	return pid, gr.CapturedEvents
}

func requireMallocAndFree(t *testing.T, pid int, events []traceMallocEvent) {
	t.Helper()

	var mallocEv *traceMallocEvent
	for i := range events {
		ev := &events[i]
		if ev.Proc.Pid == uint32(pid) && ev.OperationRaw == opMalloc &&
			ev.Size == allocSize && ev.Addr != 0 {
			mallocEv = ev
			break
		}
	}
	if mallocEv == nil {
		t.Fatalf("no malloc(%d) event for pid=%d, captured %d events in total",
			allocSize, pid, len(events))
	}

	for _, ev := range events {
		if ev.Proc.Pid == uint32(pid) && ev.OperationRaw == opFree &&
			ev.Addr == mallocEv.Addr {
			return
		}
	}
	t.Fatalf("no free event for address %#x (pid=%d)", mallocEv.Addr, pid)
}

func requireNoEventsFor(t *testing.T, pid int, events []traceMallocEvent) {
	t.Helper()

	for _, ev := range events {
		if ev.Proc.Pid == uint32(pid) {
			t.Fatalf("unexpected event for pid=%d: %+v", pid, ev)
		}
	}
}
