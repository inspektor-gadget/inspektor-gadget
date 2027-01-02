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

package localmanager

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	containercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/container-utils/testutils"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/logger"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/testing/utils"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/types"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/utils/host"
)

const (
	// The product of these to constants defines the maximum wait
	// time before failing the checkFdList condition. These should
	// be large enough to allow all resources to be freed. These
	// only affect the duration of the failing tests, hence it's not
	// a big problem to have big delays here.
	checkFdListInterval = 100 * time.Millisecond
	checkFdListAttempts = 20
)

func TestLocalManagerBasic(t *testing.T) {
	utils.RequireRoot(t)

	// Call host.Init() as it'd be done by the local runtime. Otherwise, all
	// calls to host.IsHost*() done by container-collection enrichers will fail.
	err := host.Init(host.Config{})
	require.NoError(t, err, "Failed to initialize host")

	lm := &localManager{}
	gParams := lm.GlobalParamDescs().ToParams()
	err = lm.Init(gParams)
	require.NoError(t, err, "Failed to initialize localManager")
	lm.Close()
}

func TestLocalManagerMountNsMap(t *testing.T) {
	utils.RequireRoot(t)

	// Call host.Init() as it'd be done by the local runtime. Otherwise, all
	// calls to host.IsHost*() done by container-collection enrichers will fail.
	err := host.Init(host.Config{})
	require.NoError(t, err, "Failed to initialize host")

	lm := &localManager{}
	gParams := lm.GlobalParamDescs().ToParams()
	err = lm.Init(gParams)
	require.NoError(t, err, "Failed to initialize localManager")
	defer func() {
		err = lm.Close()
		require.NoError(t, err, "Failed to close localManager")
	}()

	id := "foo"

	err = lm.tracerCollection.AddTracer(id, containercollection.ContainerSelector{})
	require.NoError(t, err, "Failed to add tracer")
	defer func() {
		err = lm.tracerCollection.RemoveTracer(id)
		require.NoError(t, err, "Failed to remove tracer")
	}()

	mountnsmap, err := lm.tracerCollection.TracerMountNsMap(id)
	require.NoError(t, err, "Failed to get mount namespace map")
	require.NotNil(t, mountnsmap, "Mount namespace map should not be nil")
}

func currentFdList(t *testing.T) map[int]string {
	files, err := os.ReadDir("/proc/self/fd")
	require.NoError(t, err, "Failed to list fds")

	fds := make(map[int]string, len(files))
	for _, file := range files {
		fd, err := strconv.Atoi(file.Name())
		if err != nil {
			continue
		}
		dest, err := os.Readlink("/proc/self/fd/" + file.Name())
		if err != nil {
			continue
		}
		fds[fd] = dest
	}
	return fds
}

func leakedFds(initial, current map[int]string) map[int]string {
	leaked := make(map[int]string)
	for fd, dest := range current {
		if initDest, ok := initial[fd]; !ok || initDest != dest {
			leaked[fd] = dest
		}
	}
	return leaked
}

func formatFdList(fds map[int]string) string {
	fdNums := make([]int, 0, len(fds))
	for fd := range fds {
		fdNums = append(fdNums, fd)
	}
	slices.Sort(fdNums)

	var sb strings.Builder
	for _, fd := range fdNums {
		fmt.Fprintf(&sb, "%d: %s\n", fd, fds[fd])
	}
	return sb.String()
}

func checkFdList(t *testing.T, initialFdList map[int]string, attempts int, sleep time.Duration) {
	for i := 0; ; i++ {
		finalFdList := currentFdList(t)
		leaked := leakedFds(initialFdList, finalFdList)
		if len(leaked) == 0 {
			return
		}

		if i >= (attempts - 1) {
			require.Failf(t, "fd leaked", "After %d attempts, fd leaked:\nleaked:\n%s\ninitial:\n%s\nfinal:\n%s",
				attempts, formatFdList(leaked), formatFdList(initialFdList), formatFdList(finalFdList))
		}

		time.Sleep(sleep)
	}
}

func TestCheckFdList(t *testing.T) {
	r, w, err := os.Pipe()
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = r.Close()
		_ = w.Close()
	})

	initial := currentFdList(t)
	require.Contains(t, initial, int(r.Fd()))
	require.Contains(t, initial, int(w.Fd()))
	checkFdList(t, initial, 1, 0)

	r2, w2, err := os.Pipe()
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = r2.Close()
		_ = w2.Close()
	})

	leaked := leakedFds(initial, currentFdList(t))
	require.Contains(t, leaked, int(r2.Fd()))
	require.Contains(t, leaked, int(w2.Fd()))

	require.NoError(t, r2.Close())
	require.NoError(t, w2.Close())
	require.NoError(t, r.Close())
	require.NoError(t, w.Close())
	checkFdList(t, initial, 1, 0)

	require.Equal(t, map[int]string{7: "socket:[99999]"}, leakedFds(
		map[int]string{0: "/dev/null", 7: "socket:[48145]"},
		map[int]string{0: "/dev/null", 7: "socket:[99999]"},
	))
	require.Equal(t, "2: a\n10: b\n", formatFdList(map[int]string{10: "b", 2: "a"}))
}

// TestLocalManagerClose tests that resources aren't leaked after calling Close()
func TestLocalManagerClose(t *testing.T) {
	utils.RequireRoot(t)

	// Call host.Init() as it'd be done by the local runtime. Otherwise, all
	// calls to host.IsHost*() done by container-collection enrichers will fail.
	err := host.Init(host.Config{})
	require.NoError(t, err, "Failed to initialize host")

	c := testutils.NewDockerContainer("test-lm-close", "sleep inf", testutils.WithoutLogs())
	c.Start(t)
	t.Cleanup(func() {
		c.Stop(t)
	})

	initialFdList := currentFdList(t)

	lm := &localManager{}
	gParams := lm.GlobalParamDescs().ToParams()
	gParams.Set(Runtimes, "docker")

	for i := range 4 {
		err := lm.Init(gParams)
		require.NoError(t, err, "Failed to initialize localManager")

		if i%2 == 0 {
			testutils.RunDockerFailedContainer(context.Background(), t)
		}

		lm.Close()
	}

	checkFdList(t, initialFdList, checkFdListAttempts, checkFdListInterval)
}

type fakeAttacher struct {
	attached []*containercollection.Container
	detached []*containercollection.Container
}

func (f *fakeAttacher) AttachContainer(c *containercollection.Container) error {
	f.attached = append(f.attached, c)
	return nil
}

func (f *fakeAttacher) DetachContainer(c *containercollection.Container) error {
	f.detached = append(f.detached, c)
	return nil
}

func TestNewLocalManagerHostFakeContainer(t *testing.T) {
	expected := &containercollection.Container{
		Runtime: containercollection.RuntimeMetadata{
			BasicRuntimeMetadata: types.BasicRuntimeMetadata{
				ContainerPID: 1,
			},
		},
		Mntns: 4026531841,
	}

	for _, withCollection := range []bool{true, false} {
		name := "without_collection"
		if withCollection {
			name = "with_collection"
		}
		t.Run(name, func(t *testing.T) {
			var cc *containercollection.ContainerCollection
			if withCollection {
				cc = &containercollection.ContainerCollection{}
				require.NoError(t, cc.Initialize(containercollection.WithPubSub()))
				defer cc.Close()
			}

			lm := NewLocalManager(cc, nil)
			require.NotNil(t, lm.fakeContainer, "NewLocalManager must initialize fakeContainer")
			lm.fakeContainer = func() (*containercollection.Container, error) {
				return expected, nil
			}

			p := lm.ParamDescs().ToParams()
			require.NoError(t, p.Set(Host, "true"))

			attacher := &fakeAttacher{}
			trace := &localManagerTrace{
				manager:            lm,
				attachedContainers: make(map[*containercollection.Container]struct{}),
				params:             p,
				gadgetInstance:     attacher,
			}

			// Even without calling Init(), host=true must attach and detach a non-nil fakeContainer once.
			require.NoError(t, trace.handleGadgetInstance(logger.DefaultLogger()))
			require.Len(t, attacher.attached, 1)
			require.Same(t, expected, attacher.attached[0])

			require.NoError(t, trace.PostGadgetRun())
			require.Len(t, attacher.detached, 1)
			require.Same(t, expected, attacher.detached[0])
		})
	}
}
