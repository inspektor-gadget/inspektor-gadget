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
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	cri "k8s.io/cri-api/pkg/apis/runtime/v1"

	runtimeclient "github.com/inspektor-gadget/inspektor-gadget/pkg/container-utils/runtime-client"
)

// CrioContainer owns a dedicated pod sandbox for each local test workload.
type CrioContainer struct {
	containerSpec
	socket    string
	conn      *grpc.ClientConn
	sandboxID string
	metadata  *cri.PodSandboxMetadata
}

func NewCrioContainer(name, cmd string, options ...Option) *CrioContainer {
	c := &CrioContainer{
		containerSpec: containerSpec{name: name, cmd: cmd, options: defaultContainerOptions()},
		socket:        runtimeclient.CrioDefaultSocketPath,
	}
	for _, opt := range options {
		opt(c.options)
	}
	return c
}

// RuntimeName is the composed name reported by the CRI and NRI readers.
func (c *CrioContainer) RuntimeName() string {
	if c.metadata == nil {
		return ""
	}
	return fmt.Sprintf("k8s_%s_%s_%s_%s_0", c.name, c.metadata.Name, c.metadata.Namespace, c.metadata.Uid)
}

func (c *CrioContainer) Start(t *testing.T) {
	t.Helper()
	if c.started {
		return
	}
	require.Empty(t, c.options.mounts, "CRI-O bind mounts are not supported")
	require.Empty(t, c.options.seccompProfile, "CRI-O seccomp profiles are not supported")
	require.Empty(t, c.options.portBindings, "CRI-O port bindings are not supported")
	require.Empty(t, c.options.limits, "CRI-O resource limits are not supported")
	require.False(t, c.options.expectStartError, "CRI-O expected start errors are not supported")

	require.NoError(t, c.start(t))
}

func (c *CrioContainer) start(t *testing.T) error {
	t.Helper()
	dir := t.TempDir()
	conn, err := grpc.NewClient("unix://"+c.socket, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return err
	}
	c.conn = conn
	// Stop before the log directory is removed, even after a failed start.
	t.Cleanup(func() {
		if c.conn == conn {
			c.Stop(t)
		}
	})
	ctx, cancel := context.WithTimeout(c.options.ctx, 2*time.Minute)
	defer cancel()
	client := cri.NewRuntimeServiceClient(c.conn)
	ref := getFullImage(c.options)
	// CRI-O uses the original reference for signature verification at creation.
	image := &cri.ImageSpec{Image: ref, UserSpecifiedImage: ref}
	ns := c.options.namespace
	if ns == "" {
		ns = "default"
	}
	c.metadata = &cri.PodSandboxMetadata{Name: c.name, Namespace: ns, Uid: uuid.NewString()}
	sandbox := &cri.PodSandboxConfig{
		Metadata:     c.metadata,
		LogDirectory: dir,
		Linux: &cri.LinuxPodSandboxConfig{
			Sysctls:         c.options.sysctls,
			SecurityContext: &cri.LinuxSandboxSecurityContext{Privileged: c.options.privileged},
		},
	}
	if c.options.pullImage {
		_, err := cri.NewImageServiceClient(c.conn).PullImage(ctx, &cri.PullImageRequest{Image: image, SandboxConfig: sandbox})
		if err != nil {
			return fmt.Errorf("pulling %s: %w", image.Image, err)
		}
	}
	pod, err := client.RunPodSandbox(ctx, &cri.RunPodSandboxRequest{Config: sandbox})
	if err != nil {
		return fmt.Errorf("running pod sandbox: %w", err)
	}
	c.sandboxID = pod.PodSandboxId
	config := &cri.ContainerConfig{
		Metadata: &cri.ContainerMetadata{Name: c.name},
		Image:    image,
		LogPath:  "container.log",
		Labels: map[string]string{
			runtimeclient.ContainerLabelK8sContainerName: c.name,
			runtimeclient.ContainerLabelK8sPodName:       c.metadata.Name,
			runtimeclient.ContainerLabelK8sPodNamespace:  ns,
			runtimeclient.ContainerLabelK8sPodUID:        c.metadata.Uid,
		},
		Linux: &cri.LinuxContainerConfig{SecurityContext: &cri.LinuxContainerSecurityContext{Privileged: c.options.privileged}},
	}
	if c.cmd != "" {
		config.Command = []string{"/bin/sh", "-c", c.cmd}
	}
	result, err := client.CreateContainer(ctx, &cri.CreateContainerRequest{PodSandboxId: c.sandboxID, Config: config, SandboxConfig: sandbox})
	if err != nil {
		return fmt.Errorf("creating container: %w", err)
	}
	c.id = result.ContainerId
	if _, err = client.StartContainer(ctx, &cri.StartContainerRequest{ContainerId: c.id}); err != nil {
		return fmt.Errorf("starting container: %w", err)
	}
	status, err := client.ContainerStatus(ctx, &cri.ContainerStatusRequest{ContainerId: c.id, Verbose: true})
	if err != nil {
		return fmt.Errorf("reading container status: %w", err)
	}
	if status.GetStatus() == nil {
		return fmt.Errorf("CRI-O returned no status for container %s", c.id)
	}
	var info struct {
		PID int `json:"pid"`
	}
	if raw := status.Info["info"]; raw != "" {
		if err = json.Unmarshal([]byte(raw), &info); err != nil {
			return fmt.Errorf("reading CRI-O pid: %w", err)
		}
	}
	c.pid = info.PID
	podStatus, err := client.PodSandboxStatus(ctx, &cri.PodSandboxStatusRequest{PodSandboxId: c.sandboxID})
	if err != nil {
		return fmt.Errorf("reading sandbox status: %w", err)
	}
	c.ip = podStatus.GetStatus().GetNetwork().GetIp()
	c.started = true
	return nil
}

func (c *CrioContainer) Run(t *testing.T) {
	t.Helper()
	c.Start(t)
	if c.options.removal {
		defer c.Stop(t)
	}
	if !c.options.wait {
		return
	}
	client := cri.NewRuntimeServiceClient(c.conn)
	ctx, cancel := context.WithTimeout(c.options.ctx, 2*time.Minute)
	defer cancel()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		status, err := client.ContainerStatus(ctx, &cri.ContainerStatusRequest{ContainerId: c.id})
		require.NoError(t, err)
		require.NotNil(t, status.Status)
		if status.Status.State == cri.ContainerState_CONTAINER_EXITED {
			if c.options.expectedExitCode != nil {
				require.Equal(t, *c.options.expectedExitCode, int(status.Status.ExitCode))
			}
			return
		}
		select {
		case <-ticker.C:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
}

func (c *CrioContainer) Stop(t *testing.T) {
	t.Helper()
	if c.conn == nil {
		return
	}
	defer c.conn.Close()
	if c.sandboxID != "" {
		// CRI guarantees that stopping and removing the sandbox also tears down
		// all its containers, including a container that failed to start.
		client := cri.NewRuntimeServiceClient(c.conn)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_, err := client.StopPodSandbox(ctx, &cri.StopPodSandboxRequest{PodSandboxId: c.sandboxID})
		assert.NoError(t, err)
		removeCtx, removeCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer removeCancel()
		_, err = client.RemovePodSandbox(removeCtx, &cri.RemovePodSandboxRequest{PodSandboxId: c.sandboxID})
		assert.NoError(t, err)
	}
	c.conn = nil
	c.sandboxID = ""
	c.started = false
}
