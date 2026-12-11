// Copyright 2019-2022 The Inspektor Gadget authors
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

package cri_test

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	runtime "k8s.io/cri-api/pkg/apis/runtime/v1"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/container-utils/cri"
	runtimeclient "github.com/inspektor-gadget/inspektor-gadget/pkg/container-utils/runtime-client"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/types"
)

func TestParseExtraInfo(t *testing.T) {
	table := []struct {
		description string
		info        map[string]string
		expected    *runtimeclient.ContainerDetailsData
	}{
		// Invalid params
		{
			description: "From empty map",
			info:        map[string]string{},
		},
		{
			description: "Nil map",
			info:        nil,
		},
		// Former format
		{
			description: "Former format: No pid entry",
			info:        map[string]string{"sandboxID": "myID"},
		},
		{
			description: "Former format: Invalid PID",
			info:        map[string]string{"sandboxID": "myID", "pid": "abc"},
		},
		{
			description: "Former format: Zero PID",
			info:        map[string]string{"sandboxID": "myID", "pid": "0"},
		},
		{
			description: "Former format: Pid 1234",
			info:        map[string]string{"sandboxID": "myID", "pid": "1234"},
			expected:    &runtimeclient.ContainerDetailsData{Pid: 1234},
		},
		{
			description: "Former format: cgroupPath missing",
			info: map[string]string{
				"sandboxID": "myID", "pid": "1234",
				"runtimeSpec": `{"linux":{"cgroupsPath2":"/mypath"}}`,
			},
			expected: &runtimeclient.ContainerDetailsData{Pid: 1234},
		},
		{
			description: "Former format: cgroupPath",
			info: map[string]string{
				"sandboxID": "myID", "pid": "1234",
				"runtimeSpec": `{"linux":{"cgroupsPath":"/mypath"}}`,
			},
			expected: &runtimeclient.ContainerDetailsData{Pid: 1234, CgroupsPath: "/mypath"},
		},
		{
			description: "Former format: mounts",
			info: map[string]string{
				"sandboxID": "myID", "pid": "1234",
				"runtimeSpec": `{
					"linux": { "cgroupsPath": "/mypath" },
					"mounts": [
						{
							"source": "/src/a1",
							"destination": "/dst/b1"
						},
						{
							"source": "/src/a2",
							"destination": "/dst/b2"
						}
					]
				}`,
			},
			expected: &runtimeclient.ContainerDetailsData{
				Pid:         1234,
				CgroupsPath: "/mypath",
				Mounts: []runtimeclient.ContainerMountData{
					{Source: "/src/a1", Destination: "/dst/b1"},
					{Source: "/src/a2", Destination: "/dst/b2"},
				},
			},
		},
		// New format
		{
			description: "New format: Invalid format",
			info:        map[string]string{"info": `{"InvalidFormat"}`},
		},
		{
			description: "New format: No pid entry",
			info:        map[string]string{"info": `{"sandboxID":"myID"}`},
		},
		{
			description: "New format: Zero pid",
			info:        map[string]string{"info": `{"sandboxID":"myID","pid":0}`},
		},
		{
			description: "New format: Invalid PID",
			info:        map[string]string{"info": `{"sandboxID":"myID","pid":1.2}`},
		},
		{
			description: "New format: Pid 1234",
			info:        map[string]string{"info": `{"sandboxID":"myID","pid":1234}`},
			expected:    &runtimeclient.ContainerDetailsData{Pid: 1234},
		},

		{
			description: "New format: cgroupPath missing",
			info: map[string]string{
				"info": `{
					"pid": 1234,
					"runtimeSpec": {
						"linux": { "cgroupsPath2": "/mypath" }
					}
				}`,
			},
			expected: &runtimeclient.ContainerDetailsData{Pid: 1234},
		},
		{
			description: "New format: cgroupPath",
			info: map[string]string{
				"info": `{
					"pid": 1234,
					"runtimeSpec": {
						"linux": { "cgroupsPath": "/mypath" }
					}
				}`,
			},
			expected: &runtimeclient.ContainerDetailsData{Pid: 1234, CgroupsPath: "/mypath"},
		},
		{
			description: "New format: mounts",
			info: map[string]string{
				"info": `{
					"pid": 1234,
					"runtimeSpec": {
						"linux": { "cgroupsPath": "/mypath" },
						"mounts": [
							{
								"source": "/src/a1",
								"destination": "/dst/b1"
							},
							{
								"source": "/src/a2",
								"destination": "/dst/b2"
							}
						]
					}
				}`,
			},
			expected: &runtimeclient.ContainerDetailsData{
				Pid:         1234,
				CgroupsPath: "/mypath",
				Mounts: []runtimeclient.ContainerMountData{
					{Source: "/src/a1", Destination: "/dst/b1"},
					{Source: "/src/a2", Destination: "/dst/b2"},
				},
			},
		},
	}

	// Iterate on all tests.
	for _, entry := range table {
		// Parse the extra info.
		containerDetailsData := &runtimeclient.ContainerDetailsData{}
		err := cri.ParseExtraInfoTest(entry.info, containerDetailsData)
		// Expected error.
		if err != nil {
			require.Nil(t, entry.expected, "Failed test %q: unexpected error", entry.description)
			// An error was returned, no point in checking rest of fields.
			continue
		}

		// Make sure expected field was filled.
		require.NotNil(t, entry.expected, "Failed test %q: unexpected success (expected error)", entry.description)

		require.Equal(t, entry.expected, containerDetailsData, "%q: event doesn't match:\n%s", entry.description,
			cmp.Diff(entry.expected, containerDetailsData))
	}
}

type fakeRuntimeServiceServer struct {
	runtime.UnimplementedRuntimeServiceServer
	containers     []*runtime.Container
	sandboxes      []*runtime.PodSandbox
	listContErr    error
	listSandboxErr error
}

func (f *fakeRuntimeServiceServer) ListContainers(context.Context, *runtime.ListContainersRequest) (*runtime.ListContainersResponse, error) {
	if f.listContErr != nil {
		return nil, f.listContErr
	}
	return &runtime.ListContainersResponse{Containers: f.containers}, nil
}

func (f *fakeRuntimeServiceServer) ListPodSandbox(context.Context, *runtime.ListPodSandboxRequest) (*runtime.ListPodSandboxResponse, error) {
	if f.listSandboxErr != nil {
		return nil, f.listSandboxErr
	}
	return &runtime.ListPodSandboxResponse{Items: f.sandboxes}, nil
}

func startFakeCRIServer(t *testing.T, srv runtime.RuntimeServiceServer) *cri.CRIClient {
	t.Helper()

	tmpDir, err := os.MkdirTemp("", "ig-cri-*")
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = os.RemoveAll(tmpDir)
	})

	sockPath := filepath.Join(tmpDir, "cri.sock")
	lis, err := net.Listen("unix", sockPath)
	require.NoError(t, err)

	grpcSrv := grpc.NewServer()
	runtime.RegisterRuntimeServiceServer(grpcSrv, srv)
	go func() {
		_ = grpcSrv.Serve(lis)
	}()
	t.Cleanup(func() {
		grpcSrv.Stop()
		lis.Close()
	})

	client, err := cri.NewCRIClient(types.RuntimeNameContainerd, sockPath, 2*time.Second)
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, client.Close())
	})
	return client
}

func TestGetContainersSkipsMissingSandbox(t *testing.T) {
	srv := &fakeRuntimeServiceServer{
		containers: []*runtime.Container{
			{
				Id:           "container-valid-1",
				PodSandboxId: "sandbox-1",
				State:        runtime.ContainerState_CONTAINER_RUNNING,
				Metadata:     &runtime.ContainerMetadata{Name: "app-1"},
				Image:        &runtime.ImageSpec{Image: "busybox:latest"},
				ImageRef:     "busybox@sha256:1111",
				Labels: map[string]string{
					runtimeclient.ContainerLabelK8sContainerName: "app-1",
					runtimeclient.ContainerLabelK8sPodName:       "pod-1",
					runtimeclient.ContainerLabelK8sPodNamespace:  "ns-1",
					runtimeclient.ContainerLabelK8sPodUID:        "uid-1",
				},
			},
			{
				// Simulates a pod deleted between ListContainers and ListPodSandbox.
				Id:           "container-orphaned",
				PodSandboxId: "sandbox-deleted",
				State:        runtime.ContainerState_CONTAINER_RUNNING,
				Metadata:     &runtime.ContainerMetadata{Name: "ephemeral"},
			},
			{
				Id:           "container-valid-2",
				PodSandboxId: "sandbox-2",
				State:        runtime.ContainerState_CONTAINER_RUNNING,
				Metadata:     &runtime.ContainerMetadata{Name: "app-2"},
				Image:        &runtime.ImageSpec{Image: "nginx:latest"},
				ImageRef:     "nginx@sha256:2222",
				Labels: map[string]string{
					runtimeclient.ContainerLabelK8sContainerName: "app-2",
					runtimeclient.ContainerLabelK8sPodName:       "pod-2",
					runtimeclient.ContainerLabelK8sPodNamespace:  "ns-2",
					runtimeclient.ContainerLabelK8sPodUID:        "uid-2",
				},
			},
		},
		sandboxes: []*runtime.PodSandbox{
			{
				Id:     "sandbox-1",
				Labels: map[string]string{"app": "one", "io.cri-containerd.kind": "sandbox"},
			},
			{
				Id:     "sandbox-2",
				Labels: map[string]string{"app": "two"},
			},
		},
	}

	client := startFakeCRIServer(t, srv)
	got, err := client.GetContainers()
	require.NoError(t, err)
	require.Len(t, got, 2)

	require.Equal(t, "container-valid-1", got[0].Runtime.ContainerID)
	require.Equal(t, "pod-1", got[0].K8s.PodName)
	require.Equal(t, map[string]string{"app": "one"}, got[0].K8s.PodLabels)

	require.Equal(t, "container-valid-2", got[1].Runtime.ContainerID)
	require.Equal(t, "pod-2", got[1].K8s.PodName)
	require.Equal(t, map[string]string{"app": "two"}, got[1].K8s.PodLabels)
}

func TestGetContainersReturnsListErrors(t *testing.T) {
	t.Run("ListContainers error", func(t *testing.T) {
		client := startFakeCRIServer(t, &fakeRuntimeServiceServer{
			listContErr: errors.New("boom containers"),
		})
		_, err := client.GetContainers()
		require.Error(t, err)
	})

	t.Run("ListPodSandbox error", func(t *testing.T) {
		client := startFakeCRIServer(t, &fakeRuntimeServiceServer{
			listSandboxErr: errors.New("boom sandboxes"),
		})
		_, err := client.GetContainers()
		require.Error(t, err)
	})
}
