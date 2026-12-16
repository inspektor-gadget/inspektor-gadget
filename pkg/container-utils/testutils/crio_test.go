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

package testutils

import (
	"context"
	"net"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	cri "k8s.io/cri-api/pkg/apis/runtime/v1"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/types"
)

type fakeCrio struct {
	cri.UnimplementedRuntimeServiceServer
	cri.UnimplementedImageServiceServer
	t        *testing.T
	scenario string
	calls    chan string
}

func (f *fakeCrio) PullImage(_ context.Context, r *cri.PullImageRequest) (*cri.PullImageResponse, error) {
	assert.Equal(f.t, "example.org/test:v1", r.Image.Image)
	f.calls <- "pull"
	return &cri.PullImageResponse{ImageRef: "image"}, nil
}

func (f *fakeCrio) RunPodSandbox(_ context.Context, r *cri.RunPodSandboxRequest) (*cri.RunPodSandboxResponse, error) {
	assert.NotEmpty(f.t, r.Config.Metadata.Uid)
	f.calls <- "sandbox"
	return &cri.RunPodSandboxResponse{PodSandboxId: "pod"}, nil
}

func (f *fakeCrio) CreateContainer(_ context.Context, r *cri.CreateContainerRequest) (*cri.CreateContainerResponse, error) {
	assert.Equal(f.t, "pod", r.PodSandboxId)
	assert.Equal(f.t, "example.org/test:v1", r.Config.Image.UserSpecifiedImage)
	assert.Equal(f.t, []string{"/bin/sh", "-c", "echo ok"}, r.Config.Command)
	assert.Equal(f.t, r.SandboxConfig.Metadata.Uid, r.Config.Labels["io.kubernetes.pod.uid"])
	f.calls <- "create"
	if f.scenario == "create" {
		return nil, status.Error(codes.Internal, "create failed")
	}
	return &cri.CreateContainerResponse{ContainerId: "id"}, nil
}

func (f *fakeCrio) StartContainer(_ context.Context, r *cri.StartContainerRequest) (*cri.StartContainerResponse, error) {
	assert.Equal(f.t, "id", r.ContainerId)
	f.calls <- "start"
	if f.scenario == "start" {
		return nil, status.Error(codes.Internal, "start failed")
	}
	return &cri.StartContainerResponse{}, nil
}

func (f *fakeCrio) ContainerStatus(_ context.Context, r *cri.ContainerStatusRequest) (*cri.ContainerStatusResponse, error) {
	assert.Equal(f.t, "id", r.ContainerId)
	if f.scenario == "status" {
		return &cri.ContainerStatusResponse{}, nil
	}
	resp := &cri.ContainerStatusResponse{Status: &cri.ContainerStatus{State: cri.ContainerState_CONTAINER_RUNNING}}
	if r.Verbose {
		resp.Info = map[string]string{"info": `{"pid":42,"runtimeSpec":{}}`}
		if f.scenario == "pid" {
			resp.Info["info"] = `{"pid":"bad"}`
		}
	}
	if f.scenario == "exit" {
		resp.Status.State = cri.ContainerState_CONTAINER_EXITED
		resp.Status.ExitCode = 17
	}
	return resp, nil
}

func (f *fakeCrio) PodSandboxStatus(context.Context, *cri.PodSandboxStatusRequest) (*cri.PodSandboxStatusResponse, error) {
	return &cri.PodSandboxStatusResponse{Status: &cri.PodSandboxStatus{Network: &cri.PodSandboxNetworkStatus{Ip: "10.0.0.1"}}}, nil
}

func (f *fakeCrio) StopPodSandbox(_ context.Context, r *cri.StopPodSandboxRequest) (*cri.StopPodSandboxResponse, error) {
	assert.Equal(f.t, "pod", r.PodSandboxId)
	f.calls <- "stop"
	return &cri.StopPodSandboxResponse{}, nil
}

func (f *fakeCrio) RemovePodSandbox(_ context.Context, r *cri.RemovePodSandboxRequest) (*cri.RemovePodSandboxResponse, error) {
	assert.Equal(f.t, "pod", r.PodSandboxId)
	f.calls <- "remove"
	return &cri.RemovePodSandboxResponse{}, nil
}

func newFakeCrio(t *testing.T, scenario string) (*CrioContainer, *fakeCrio) {
	t.Helper()
	socket := filepath.Join(t.TempDir(), "cri.sock")
	l, err := net.Listen("unix", socket)
	require.NoError(t, err)
	srv := grpc.NewServer()
	f := &fakeCrio{t: t, scenario: scenario, calls: make(chan string, 16)}
	cri.RegisterRuntimeServiceServer(srv, f)
	cri.RegisterImageServiceServer(srv, f)
	go srv.Serve(l)
	t.Cleanup(srv.Stop)
	container, err := NewContainer(types.RuntimeNameCrio, "demo", "echo ok", WithImage("example.org/test"), WithImageTag("v1"))
	require.NoError(t, err)
	c := container.(*CrioContainer)
	c.socket = socket
	return c, f
}

func (f *fakeCrio) checkCalls(expected ...string) {
	f.t.Helper()
	var got []string
	for len(f.calls) > 0 {
		got = append(got, <-f.calls)
	}
	require.Equal(f.t, expected, got)
}

func TestCrioLifecycle(t *testing.T) {
	c, f := newFakeCrio(t, "")
	c.Start(t)
	c.Start(t)
	require.True(t, c.Running())
	require.Equal(t, "id", c.ID())
	require.Equal(t, 42, c.Pid())
	require.Equal(t, "10.0.0.1", c.IP())
	require.Equal(t, "k8s_demo_demo_default_"+c.metadata.Uid+"_0", c.RuntimeName())
	c.Stop(t)
	c.Stop(t)
	require.False(t, c.Running())
	f.checkCalls("pull", "sandbox", "create", "start", "stop", "remove")
}

func TestCrioCancelledContext(t *testing.T) {
	c, f := newFakeCrio(t, "")
	ctx, cancel := context.WithCancel(t.Context())
	WithContext(ctx)(c.options)
	c.Start(t)
	cancel()
	c.Stop(t)
	f.checkCalls("pull", "sandbox", "create", "start", "stop", "remove")
}

func TestCrioRun(t *testing.T) {
	c, f := newFakeCrio(t, "exit")
	WithoutImagePull()(c.options)
	WithExpectedExitCode(17)(c.options)
	c.Run(t)
	f.checkCalls("sandbox", "create", "start", "stop", "remove")
}

func TestCrioCleanupAfterSetupFailure(t *testing.T) {
	for stage, message := range map[string]string{
		"create": "create failed",
		"start":  "start failed",
		"status": "no status",
		"pid":    "reading CRI-O pid",
	} {
		t.Run(stage, func(t *testing.T) {
			c, f := newFakeCrio(t, stage)
			t.Run("setup", func(t *testing.T) {
				require.ErrorContains(t, c.start(t), message)
			})
			require.False(t, c.Running())
			require.Nil(t, c.conn)
			want := []string{"pull", "sandbox", "create"}
			if stage != "create" {
				want = append(want, "start")
			}
			f.checkCalls(append(want, "stop", "remove")...)
		})
	}
}
