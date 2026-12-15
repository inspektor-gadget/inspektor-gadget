// Copyright 2023 The Inspektor Gadget authors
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
	"math/rand"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/testing/utils"
	types "github.com/inspektor-gadget/inspektor-gadget/pkg/types"
)

type fakeTracerMapsUpdater struct {
	containers map[string]*Container
}

var r *rand.Rand = rand.New(rand.NewSource(time.Now().UnixNano()))

func TestInitializeCleansUpOnError(t *testing.T) {
	cleanedUp := false
	workerDone := make(chan struct{})
	var cc ContainerCollection

	err := cc.Initialize(
		func(cc *ContainerCollection) error {
			go func() {
				<-cc.done
				close(workerDone)
			}()
			cc.cleanUpFuncs = append(cc.cleanUpFuncs, func() {
				cleanedUp = true
			})
			return nil
		},
		func(*ContainerCollection) error {
			return fmt.Errorf("initialization failed")
		},
	)

	require.EqualError(t, err, "initialization failed")
	require.True(t, cleanedUp)
	select {
	case <-workerDone:
	case <-time.After(time.Second):
		close(cc.done)
		t.Fatal("initialization worker did not stop")
	}
}

func TestAddContainerClosesRejectedDuplicate(t *testing.T) {
	var cc ContainerCollection
	cc.AddContainer(&Container{
		Runtime: RuntimeMetadata{
			BasicRuntimeMetadata: types.BasicRuntimeMetadata{ContainerID: "container"},
		},
	})

	mntPipe := make([]int, 2)
	require.NoError(t, unix.Pipe(mntPipe))
	t.Cleanup(func() {
		unix.Close(mntPipe[0])
		unix.Close(mntPipe[1])
	})
	netPipe := make([]int, 2)
	require.NoError(t, unix.Pipe(netPipe))
	t.Cleanup(func() {
		unix.Close(netPipe[0])
		unix.Close(netPipe[1])
	})

	cc.AddContainer(&Container{
		Runtime: RuntimeMetadata{
			BasicRuntimeMetadata: types.BasicRuntimeMetadata{ContainerID: "container"},
		},
		mntNsFd: mntPipe[0],
		netNsFd: netPipe[0],
	})

	for _, fd := range []int{mntPipe[0], netPipe[0]} {
		require.Eventually(t, func() bool {
			_, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
			return err == unix.EBADF
		}, time.Second, 10*time.Millisecond)
	}
}

// TestRemoveContainerReleasesMountNamespace checks that a removed container
// does not keep its mount namespace while it is cached: the namespace would
// keep the container's volumes mounted after the kubelet unmounted them.
func TestRemoveContainerReleasesMountNamespace(t *testing.T) {
	// A pipe stands for a namespace reference: once its read end is closed,
	// writing to the other end fails with EPIPE. Unlike EBADF on the read end,
	// this does not depend on the fd number staying unused.
	newPipe := func() []int {
		p := make([]int, 2)
		require.NoError(t, unix.Pipe(p))
		t.Cleanup(func() { unix.Close(p[1]) })
		return p
	}
	released := func(p []int) bool {
		_, err := unix.Write(p[1], []byte{0})
		return err == unix.EPIPE
	}
	mntPipe := newPipe()
	netPipe := newPipe()

	cc := ContainerCollection{cachedContainers: &sync.Map{}}
	cc.AddContainer(&Container{
		Runtime: RuntimeMetadata{
			BasicRuntimeMetadata: types.BasicRuntimeMetadata{ContainerID: "container"},
		},
		mntNsFd: mntPipe[0],
		netNsFd: netPipe[0],
	})

	cc.RemoveContainer("container")
	// A second removal, as from another hook, must not close it again.
	cc.RemoveContainer("container")

	require.Eventually(t, func() bool { return released(mntPipe) }, time.Second, 10*time.Millisecond,
		"the mount namespace must be released when the container is removed")
	require.False(t, released(netPipe), "the net namespace must be kept while the container is cached")

	cached, ok := cc.cachedContainers.Load("container")
	require.True(t, ok, "the removed container must be cached")
	cached.(*Container).close()
	require.Eventually(t, func() bool { return released(netPipe) }, time.Second, 10*time.Millisecond,
		"the net namespace must be released when the container leaves the cache")
}

func TestCloseRunsCleanupWithoutCollectionLock(t *testing.T) {
	var cc ContainerCollection
	require.NoError(t, cc.Initialize(func(cc *ContainerCollection) error {
		cc.cleanUpFuncs = append(cc.cleanUpFuncs, func() {
			cc.mu.Lock()
			cc.mu.Unlock() //nolint:staticcheck // only checks that the lock is free
		})
		return nil
	}))

	done := make(chan struct{})
	go func() {
		cc.Close()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Close held the collection lock while running cleanup")
	}
}

func TestOwnerReferenceConcurrentAccess(t *testing.T) {
	var cc ContainerCollection
	container := &Container{
		Runtime: RuntimeMetadata{
			BasicRuntimeMetadata: types.BasicRuntimeMetadata{ContainerID: "container"},
		},
	}
	cc.AddContainer(container)

	done := make(chan struct{})
	go func() {
		for range 1000 {
			container.K8s.ownerReferenceMu.Lock()
			container.K8s.ownerReference = &metav1.OwnerReference{Kind: "Deployment", Name: "test"}
			container.K8s.ownerReferenceMu.Unlock()
		}
		close(done)
	}()
	for range 1000 {
		container.K8sOwnerReference()
	}
	<-done
}

func (f *fakeTracerMapsUpdater) TracerMapsUpdater() FuncNotify {
	return func(event PubSubEvent) {
		switch event.Type {
		case EventTypeAddContainer:
			f.containers[event.Container.Runtime.ContainerID] = event.Container
		case EventTypeRemoveContainer:
			delete(f.containers, event.Container.Runtime.ContainerID)
		}
	}
}

func BenchmarkCreateContainerCollection(b *testing.B) {
	b.ReportAllocs()

	for n := 0; n < b.N; n++ {
		cc := ContainerCollection{}
		cc.AddContainer(&Container{
			Runtime: RuntimeMetadata{
				BasicRuntimeMetadata: types.BasicRuntimeMetadata{
					ContainerID: fmt.Sprint(n),
				},
			},
			Mntns: uint64(n),
		})
	}
}

const (
	TestContainerCount = 10000
)

func BenchmarkLookupContainerByMntns(b *testing.B) {
	cc := ContainerCollection{}

	for n := 0; n < TestContainerCount; n++ {
		cc.AddContainer(&Container{
			Runtime: RuntimeMetadata{
				BasicRuntimeMetadata: types.BasicRuntimeMetadata{
					ContainerID: fmt.Sprint(n),
				},
			},
			Mntns: uint64(n),
		})
	}

	b.ResetTimer()

	for n := 0; n < b.N; n++ {
		mntnsID := uint64(r.Intn(TestContainerCount))
		container := cc.LookupContainerByMntns(mntnsID)
		if container == nil {
			b.Fatalf("there should be a container for mount namespace ID %d", mntnsID)
		}
	}
}

func BenchmarkLookupContainerByNetns(b *testing.B) {
	cc := ContainerCollection{}

	for n := 0; n < TestContainerCount; n++ {
		cc.AddContainer(&Container{
			Runtime: RuntimeMetadata{
				BasicRuntimeMetadata: types.BasicRuntimeMetadata{
					ContainerID: fmt.Sprint(n),
				},
			},
			Netns: uint64(n),
		})
	}

	b.ResetTimer()

	for n := 0; n < b.N; n++ {
		netnsID := uint64(r.Intn(TestContainerCount))
		container := cc.LookupContainersByNetns(netnsID)
		if len(container) == 0 {
			b.Fatalf("there should be a container for net namespace ID %d", netnsID)
		}
	}
}

func TestWithTracerCollection(t *testing.T) {
	t.Parallel()

	// We need root to create the runners that will act as containers on this test
	utils.RequireRoot(t)

	cc := ContainerCollection{}
	f := &fakeTracerMapsUpdater{containers: make(map[string]*Container)}

	err := cc.Initialize(WithTracerCollection(f))
	require.NoError(t, err, "Failed to initialize container collection")

	nContainers := 5

	// We have to use real runners here as the WithTracerCollection() will drop the enricher if
	// this doesn't have a valid PID
	runners := make([]*utils.Runner, nContainers)
	containers := make([]*Container, nContainers)

	for i := 0; i < nContainers; i++ {
		runner, err := utils.NewRunner(nil)
		require.NoError(t, err, "Creating runner")
		t.Cleanup(runner.Close)

		runners[i] = runner

		containers[i] = &Container{
			Runtime: RuntimeMetadata{
				BasicRuntimeMetadata: types.BasicRuntimeMetadata{
					RuntimeName:   types.RuntimeNameDocker,
					ContainerName: fmt.Sprintf("name%d", i),
					ContainerID:   fmt.Sprintf("id%d", i),
					ContainerPID:  uint32(runner.Info.Pid),
				},
			},
			Mntns: runner.Info.MountNsID,
			Netns: runner.Info.NetworkNsID,
			K8s: K8sMetadata{
				BasicK8sMetadata: types.BasicK8sMetadata{
					ContainerName: fmt.Sprintf("name%d", i),
					Namespace:     fmt.Sprintf("namespace%d", i),
					PodName:       fmt.Sprintf("pod%d", i),
				},
			},
		}
		cc.AddContainer(containers[i])
	}

	require.Equal(t, nContainers, len(f.containers), "number of containers should be equal")

	verifyEnrichByMntNs := func() {
		for i := 0; i < nContainers; i++ {
			ev := types.CommonData{}
			expected := types.CommonData{
				Runtime: types.BasicRuntimeMetadata{
					RuntimeName:   containers[i].Runtime.RuntimeName,
					ContainerName: containers[i].Runtime.ContainerName,
					ContainerID:   containers[i].Runtime.ContainerID,
				},
				K8s: types.K8sMetadata{
					BasicK8sMetadata: types.BasicK8sMetadata{
						Namespace:     containers[i].K8s.Namespace,
						PodName:       containers[i].K8s.PodName,
						ContainerName: containers[i].K8s.ContainerName,
					},
				},
			}

			cc.EnrichByMntNs(&ev, containers[i].Mntns)

			require.Equal(t, expected, ev, "events should be equal")
		}
	}

	verifyEnrichByNetNs := func() {
		for i := 0; i < nContainers; i++ {
			ev := types.CommonData{}
			expected := types.CommonData{
				Runtime: types.BasicRuntimeMetadata{
					RuntimeName:   containers[i].Runtime.RuntimeName,
					ContainerName: containers[i].Runtime.ContainerName,
					ContainerID:   containers[i].Runtime.ContainerID,
				},
				K8s: types.K8sMetadata{
					BasicK8sMetadata: types.BasicK8sMetadata{
						Namespace:     containers[i].K8s.Namespace,
						PodName:       containers[i].K8s.PodName,
						ContainerName: containers[i].K8s.ContainerName,
					},
				},
			}

			cc.EnrichByNetNs(&ev, containers[i].Netns)

			require.Equal(t, expected, ev, "events should be equal")
		}
	}

	// Enrich by should work
	verifyEnrichByMntNs()
	verifyEnrichByNetNs()

	cc.RemoveContainer(containers[0].Runtime.ContainerID)

	// Pubsub events should be triggered immediately after container removal
	require.Equal(t, nContainers-1, len(f.containers), "number of containers should be equal")

	time.Sleep(1 * time.Second)

	// Enrich should work 1 second after removing container
	verifyEnrichByMntNs()
	verifyEnrichByNetNs()

	time.Sleep(6 * time.Second)

	// Enrich should **not** work after removing container more than 6 seconds ago
	ev := types.CommonData{}
	expected := types.CommonData{}
	cc.EnrichByMntNs(&ev, containers[0].Mntns)
	require.Equal(t, expected, ev, "events should be equal")

	// This is in a separated line to understand who is causing the issue.
	cc.EnrichByNetNs(&ev, containers[0].Netns)
	require.Equal(t, expected, ev, "events should be equal")
}
