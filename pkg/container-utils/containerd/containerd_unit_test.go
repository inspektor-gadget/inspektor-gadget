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

package containerd

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	containersapi "github.com/containerd/containerd/api/services/containers/v1"
	imagesapi "github.com/containerd/containerd/api/services/images/v1"
	tasksapi "github.com/containerd/containerd/api/services/tasks/v1"
	apitypes "github.com/containerd/containerd/api/types"
	tasktypes "github.com/containerd/containerd/api/types/task"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/anypb"

	runtimeclient "github.com/inspektor-gadget/inspektor-gadget/pkg/container-utils/runtime-client"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/types"
)

type fakeContainerdServer struct {
	containersapi.UnimplementedContainersServer

	containers map[string]*containersapi.Container
	images     map[string]*imagesapi.Image
	pids       map[string]uint32

	containerListCalls atomic.Int32
	containerGetCalls  atomic.Int32
	imageGetCalls      atomic.Int32
}

func (f *fakeContainerdServer) List(_ context.Context, _ *containersapi.ListContainersRequest) (*containersapi.ListContainersResponse, error) {
	f.containerListCalls.Add(1)
	list := make([]*containersapi.Container, 0, len(f.containers))
	for _, c := range f.containers {
		list = append(list, c)
	}
	return &containersapi.ListContainersResponse{Containers: list}, nil
}

func (f *fakeContainerdServer) Get(_ context.Context, req *containersapi.GetContainerRequest) (*containersapi.GetContainerResponse, error) {
	f.containerGetCalls.Add(1)
	c, ok := f.containers[req.ID]
	if !ok {
		return nil, status.Errorf(codes.NotFound, "container %q not found", req.ID)
	}
	return &containersapi.GetContainerResponse{Container: c}, nil
}

type fakeImagesServer struct {
	imagesapi.UnimplementedImagesServer
	parent *fakeContainerdServer
}

func (f *fakeImagesServer) Get(_ context.Context, req *imagesapi.GetImageRequest) (*imagesapi.GetImageResponse, error) {
	f.parent.imageGetCalls.Add(1)
	img, ok := f.parent.images[req.Name]
	if !ok {
		return nil, status.Errorf(codes.NotFound, "image %q not found", req.Name)
	}
	return &imagesapi.GetImageResponse{Image: img}, nil
}

type fakeTasksServer struct {
	tasksapi.UnimplementedTasksServer
	parent *fakeContainerdServer
}

func (f *fakeTasksServer) Get(_ context.Context, req *tasksapi.GetRequest) (*tasksapi.GetResponse, error) {
	pid, ok := f.parent.pids[req.ContainerID]
	if !ok {
		return nil, status.Errorf(codes.NotFound, "task %q not found", req.ContainerID)
	}
	return &tasksapi.GetResponse{
		Process: &tasktypes.Process{
			ContainerID: req.ContainerID,
			ID:          req.ContainerID,
			Pid:         pid,
			Status:      tasktypes.Status_RUNNING,
		},
	}, nil
}

func startFakeContainerd(t *testing.T, fake *fakeContainerdServer) *ContainerdClient {
	t.Helper()

	tmpDir, err := os.MkdirTemp("", "ig-cd-*")
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = os.RemoveAll(tmpDir)
	})

	sockPath := filepath.Join(tmpDir, "containerd.sock")
	lis, err := net.Listen("unix", sockPath)
	require.NoError(t, err)

	srv := grpc.NewServer()
	containersapi.RegisterContainersServer(srv, fake)
	imagesapi.RegisterImagesServer(srv, &fakeImagesServer{parent: fake})
	tasksapi.RegisterTasksServer(srv, &fakeTasksServer{parent: fake})
	go func() {
		_ = srv.Serve(lis)
	}()
	t.Cleanup(func() {
		srv.Stop()
		lis.Close()
	})

	client, err := NewContainerdClient(sockPath, "", nil)
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, client.Close())
	})

	return client.(*ContainerdClient)
}

func newTestFakeServer() *fakeContainerdServer {
	const sharedImage = "docker.io/library/busybox:latest"
	const sharedDigest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

	return &fakeContainerdServer{
		containers: map[string]*containersapi.Container{
			"sandbox-1": {
				ID:    "sandbox-1",
				Image: "registry.k8s.io/pause:3.10",
				Labels: map[string]string{
					LabelK8sContainerdKind: LabelK8sContainerdKindSandbox,
				},
			},
			"container-1": {
				ID:    "container-1",
				Image: sharedImage,
				Labels: map[string]string{
					LabelK8sContainerName:                       "app-1",
					runtimeclient.ContainerLabelK8sPodName:      "pod-1",
					runtimeclient.ContainerLabelK8sPodNamespace: "ns-1",
					runtimeclient.ContainerLabelK8sPodUID:       "uid-1",
				},
				Spec: &anypb.Any{
					TypeUrl: "types.containerd.io/opencontainers/runtime-spec/1/Spec",
					Value:   []byte(`{"linux":{"cgroupsPath":"/kubepods/pod1/c1"},"mounts":[{"source":"/src","destination":"/dst"}]}`),
				},
			},
			"container-2": {
				ID:    "container-2",
				Image: sharedImage,
				Labels: map[string]string{
					LabelK8sContainerName:                       "app-2",
					runtimeclient.ContainerLabelK8sPodName:      "pod-2",
					runtimeclient.ContainerLabelK8sPodNamespace: "ns-2",
					runtimeclient.ContainerLabelK8sPodUID:       "uid-2",
				},
				Spec: &anypb.Any{
					TypeUrl: "types.containerd.io/opencontainers/runtime-spec/1/Spec",
					Value:   []byte(`{"mounts":[]}`),
				},
			},
		},
		images: map[string]*imagesapi.Image{
			sharedImage: {
				Name: sharedImage,
				Target: &apitypes.Descriptor{
					Digest: sharedDigest,
				},
			},
		},
		pids: map[string]uint32{
			"container-1": 1234,
			"container-2": 5678,
		},
	}
}

func TestGetContainersAvoidsRedundantGetRPCs(t *testing.T) {
	fake := newTestFakeServer()
	client := startFakeContainerd(t, fake)

	got, err := client.GetContainers()
	require.NoError(t, err)
	require.Len(t, got, 2)

	// Must only call Containers.List once and never re-fetch via Containers.Get.
	require.Equal(t, int32(1), fake.containerListCalls.Load())
	require.Equal(t, int32(0), fake.containerGetCalls.Load())
	// Both non-sandbox containers share the same image, so Images.Get is cached.
	require.Equal(t, int32(1), fake.imageGetCalls.Load())

	byID := make(map[string]*runtimeclient.ContainerData, len(got))
	for _, c := range got {
		byID[c.Runtime.ContainerID] = c
	}
	require.Contains(t, byID, "container-1")
	require.Contains(t, byID, "container-2")
	require.Equal(t, "app-1", byID["container-1"].Runtime.ContainerName)
	require.Equal(t, "pod-1", byID["container-1"].K8s.PodName)
	require.Equal(t, runtimeclient.StateRunning, byID["container-1"].Runtime.State)
	require.Equal(t, types.RuntimeNameContainerd, byID["container-1"].Runtime.RuntimeName)
}

func TestGetContainerSingleGetRPC(t *testing.T) {
	fake := newTestFakeServer()
	client := startFakeContainerd(t, fake)

	got, err := client.GetContainer("container-1")
	require.NoError(t, err)
	require.Equal(t, "container-1", got.Runtime.ContainerID)
	require.Equal(t, "app-1", got.Runtime.ContainerName)
	require.Equal(t, int32(1), fake.containerGetCalls.Load())

	// Sandbox container must return ErrPauseContainer using a single Get RPC.
	_, err = client.GetContainer("sandbox-1")
	require.ErrorIs(t, err, runtimeclient.ErrPauseContainer)
	require.Equal(t, int32(2), fake.containerGetCalls.Load())
}

func TestGetContainerDetailsSingleGetRPC(t *testing.T) {
	fake := newTestFakeServer()
	client := startFakeContainerd(t, fake)

	details, err := client.GetContainerDetails("container-1")
	require.NoError(t, err)
	require.Equal(t, 1234, details.Pid)
	require.Equal(t, "/kubepods/pod1/c1", details.CgroupsPath)
	require.Equal(t, []runtimeclient.ContainerMountData{{Source: "/src", Destination: "/dst"}}, details.Mounts)
	require.Equal(t, "app-1", details.Runtime.ContainerName)
	require.Equal(t, "pod-1", details.K8s.PodName)
	// Must fetch the container record exactly once (down from 5 Get RPCs).
	require.Equal(t, int32(1), fake.containerGetCalls.Load())

	// Spec without Linux section should not panic and should return empty CgroupsPath.
	details2, err := client.GetContainerDetails("container-2")
	require.NoError(t, err)
	require.Equal(t, 5678, details2.Pid)
	require.Empty(t, details2.CgroupsPath)
	require.Equal(t, int32(2), fake.containerGetCalls.Load())
}
