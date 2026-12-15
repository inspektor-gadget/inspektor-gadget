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

package containerd

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	tasksapi "github.com/containerd/containerd/api/services/tasks/v1"
	tasktypes "github.com/containerd/containerd/api/types/task"
	containerd "github.com/containerd/containerd/v2/client"
	"github.com/containerd/containerd/v2/core/containers"
	"github.com/containerd/containerd/v2/pkg/namespaces"
	"github.com/containerd/errdefs"
	"github.com/sirupsen/logrus"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/container-utils/cri"
	runtimeclient "github.com/inspektor-gadget/inspektor-gadget/pkg/container-utils/runtime-client"
	containerutilsTypes "github.com/inspektor-gadget/inspektor-gadget/pkg/container-utils/types"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/types"
)

const (
	DefaultTimeout = 2 * time.Second

	LabelK8sContainerName         = "io.kubernetes.container.name"
	LabelK8sContainerdKind        = "io.cri-containerd.kind"
	LabelK8sContainerdKindSandbox = "sandbox"
)

var log = logrus.WithField("container-client", "containerd")

type ContainerdClient struct {
	client *containerd.Client
	ctx    context.Context
}

func NewContainerdClient(socketPath string, protocol string, config *containerutilsTypes.ExtraConfig) (runtimeclient.ContainerRuntimeClient, error) {
	if socketPath == "" {
		socketPath = runtimeclient.ContainerdDefaultSocketPath
	}

	switch protocol {
	// Empty string falls back to "internal". Used by unit tests.
	case "", containerutilsTypes.RuntimeProtocolInternal:
		// handled below

	case containerutilsTypes.RuntimeProtocolCRI:
		return cri.NewCRIClient(types.RuntimeNameContainerd, socketPath, DefaultTimeout)

	default:
		return nil, fmt.Errorf("unknown runtime protocol %q", protocol)
	}

	namespace := runtimeclient.K8sContainerdNamespace
	if config != nil && config.Namespace != "" {
		namespace = config.Namespace
	}

	dialCtx, cancelFunc := context.WithTimeout(context.TODO(), DefaultTimeout)
	defer cancelFunc()
	//nolint:staticcheck
	grpcConn, err := grpc.DialContext(
		dialCtx,
		"unix:"+socketPath,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		return nil, err
	}

	client, err := containerd.NewWithConn(grpcConn)
	if err != nil {
		return nil, err
	}

	containerdCtx := namespaces.WithNamespace(
		context.TODO(),
		namespace,
	)

	return &ContainerdClient{
		client: client,
		ctx:    containerdCtx,
	}, nil
}

func (c *ContainerdClient) Close() error {
	if c.client != nil {
		return c.client.Close()
	}
	return nil
}

func (c *ContainerdClient) GetContainers() ([]*runtimeclient.ContainerData, error) {
	containersList, err := c.client.Containers(c.ctx)
	if err != nil {
		return nil, fmt.Errorf("listing containers: %w", err)
	}

	ret := make([]*runtimeclient.ContainerData, 0, len(containersList))
	if len(containersList) == 0 {
		return ret, nil
	}

	tasksByID, err := c.listContainerTasks()
	if err != nil {
		return nil, fmt.Errorf("listing tasks: %w", err)
	}

	imageCache := make(map[string]imageMetadata)
	for i, container := range containersList {
		// Drop reference to the full container record (which includes the ~1 MB
		// OCI spec) once this iteration finishes so GC can reclaim it incrementally.
		containersList[i] = nil

		info, err := container.Info(c.ctx, containerd.WithoutRefreshedMetadata)
		if err != nil {
			log.Debugf("getting cached info for container %q: %s", container.ID(), err)
			continue
		}

		if isSandboxLabels(info.Labels) {
			log.Debugf("container %q is a sandbox container. Temporary skipping it", info.ID)
			continue
		}

		task, ok := tasksByID[info.ID]
		if !ok {
			// According to nerdctl, if there is no task, we can assume the
			// container was just created but it is not running yet:
			// https://github.com/containerd/nerdctl/blob/b0a75d880ef9e6d1f1a8752804c9087ee2d02f73/pkg/formatter/formatter.go#L48-L55
			task = containerTask{
				status: runtimeclient.StateCreated,
				pid:    0,
			}
			log.Debugf("No task for %q. Assuming it is in %q status", info.ID, task.status)
		}

		containerData, err := c.buildContainerData(info, &task, imageCache)
		if err != nil {
			log.Debugf("creating containerData for container %q: %s", info.ID, err)
			continue
		}

		ret = append(ret, containerData)
	}

	return ret, nil
}

func (c *ContainerdClient) GetContainer(containerID string) (*runtimeclient.ContainerData, error) {
	_, info, err := c.getContainer(containerID)
	if err != nil {
		return nil, err
	}

	return c.buildContainerData(info, nil, nil)
}

type containerdSpecSummary struct {
	Mounts []struct {
		Source      string `json:"source"`
		Destination string `json:"destination"`
	} `json:"mounts"`
	Linux *struct {
		CgroupsPath string `json:"cgroupsPath"`
	} `json:"linux"`
}

func parseSpecSummary(info containers.Container) (*containerdSpecSummary, error) {
	if info.Spec == nil || len(info.Spec.GetValue()) == 0 {
		return nil, fmt.Errorf("getting spec for container %q: spec is empty", info.ID)
	}

	var spec containerdSpecSummary
	if err := json.Unmarshal(info.Spec.GetValue(), &spec); err != nil {
		return nil, fmt.Errorf("getting spec for container %q: %w", info.ID, err)
	}

	return &spec, nil
}

func (c *ContainerdClient) GetContainerDetails(containerID string) (*runtimeclient.ContainerDetailsData, error) {
	containerID, err := runtimeclient.ParseContainerID(types.RuntimeNameContainerd, containerID)
	if err != nil {
		return nil, err
	}

	containerData, info, task, err := c.getContainerDataAndInfoAndTask(containerID)
	if err != nil {
		return nil, err
	}
	if task.pid == 0 {
		return nil, fmt.Errorf("got zero pid")
	}

	spec, err := parseSpecSummary(info)
	if err != nil {
		return nil, err
	}

	mountData := make([]runtimeclient.ContainerMountData, len(spec.Mounts))
	for i := range spec.Mounts {
		mount := spec.Mounts[i]
		mountData[i] = runtimeclient.ContainerMountData{
			Source:      mount.Source,
			Destination: mount.Destination,
		}
	}

	var cgroupsPath string
	if spec.Linux != nil {
		cgroupsPath = spec.Linux.CgroupsPath
	}

	return &runtimeclient.ContainerDetailsData{
		ContainerData: *containerData,
		Pid:           int(task.pid),
		CgroupsPath:   cgroupsPath,
		Mounts:        mountData,
	}, nil
}

func (c *ContainerdClient) getContainerDataAndInfoAndTask(containerID string) (*runtimeclient.ContainerData, containers.Container, *containerTask, error) {
	container, info, err := c.getContainer(containerID)
	if err != nil {
		return nil, containers.Container{}, nil, err
	}

	task, err := c.getContainerTask(container)
	if err != nil {
		return nil, containers.Container{}, nil, err
	}

	containerData, err := c.buildContainerData(info, task, nil)
	if err != nil {
		return nil, containers.Container{}, nil, err
	}

	return containerData, info, task, nil
}

// getContainer returns the corresponding containerd.Container instance and its
// already-loaded metadata for the given id without extra Get RPCs.
func (c *ContainerdClient) getContainer(id string) (containerd.Container, containers.Container, error) {
	container, err := c.client.LoadContainer(c.ctx, id)
	if err != nil {
		return nil, containers.Container{}, fmt.Errorf("loading container with id %q: %w", id, err)
	}

	info, err := container.Info(c.ctx, containerd.WithoutRefreshedMetadata)
	if err != nil {
		return nil, containers.Container{}, fmt.Errorf("getting cached info for container %q: %w", id, err)
	}

	if isSandboxLabels(info.Labels) {
		log.Debugf("container %q is a sandbox container. Temporary skipping it", info.ID)
		return nil, containers.Container{}, runtimeclient.ErrPauseContainer
	}

	return container, info, nil
}

// containerTask represents the task information for a given container.
type containerTask struct {
	status string
	pid    uint32
}

// listContainerTasks fetches all tasks in the current containerd namespace in
// a single Tasks.List RPC and indexes them by container ID.
func (c *ContainerdClient) listContainerTasks() (map[string]containerTask, error) {
	resp, err := c.client.TaskService().List(c.ctx, &tasksapi.ListTasksRequest{})
	if err != nil {
		return nil, err
	}

	tasksByID := make(map[string]containerTask, len(resp.GetTasks()))
	for _, t := range resp.GetTasks() {
		// containerd's Tasks.List populates Process.ID (see getProcessState in
		// containerd's plugins/services/tasks/local.go) and leaves ContainerID
		// empty; fall back to ContainerID when ID is unset.
		id := t.GetID()
		if id == "" {
			id = t.GetContainerID()
		}
		if id == "" {
			continue
		}

		tasksByID[id] = containerTask{
			status: taskStatusToRuntimeClientState(t.GetStatus()),
			pid:    t.GetPid(),
		}
	}

	return tasksByID, nil
}

// getContainerTask returns the containerTask information for a given container.
// If the container is not running yet, it returns a containerTask with status
// StateCreated and pid 0.
func (c *ContainerdClient) getContainerTask(container containerd.Container) (*containerTask, error) {
	task, err := container.Task(c.ctx, nil)
	if err != nil {
		// According to nerdctl, if there is no task, we can assume the
		// container was just created but it is not running yet:
		// https://github.com/containerd/nerdctl/blob/b0a75d880ef9e6d1f1a8752804c9087ee2d02f73/pkg/formatter/formatter.go#L48-L55
		if !errdefs.IsNotFound(err) {
			return nil, fmt.Errorf("getting task for container %q: %w", container.ID(), err)
		}

		t := &containerTask{
			status: runtimeclient.StateCreated,
			pid:    0,
		}
		log.Debugf("No task for %q. Assuming it is in %q status", container.ID(), t.status)

		return t, nil
	}

	containerdStatus, err := task.Status(c.ctx)
	if err != nil {
		return nil, fmt.Errorf("getting status of task for container %q: %w", container.ID(), err)
	}

	return &containerTask{
		status: processStatusStateToRuntimeClientState(containerdStatus.Status),
		pid:    task.Pid(),
	}, nil
}

// isSandboxLabels checks if the K8s label for the container kind equals sandbox.
func isSandboxLabels(labels map[string]string) bool {
	if kind, ok := labels[LabelK8sContainerdKind]; ok {
		return kind == LabelK8sContainerdKindSandbox
	}

	return false
}

// Convert the state from container status to state of runtime client.
func processStatusStateToRuntimeClientState(status containerd.ProcessStatus) string {
	switch status {
	case containerd.Created:
		return runtimeclient.StateCreated
	case containerd.Running:
		return runtimeclient.StateRunning
	case containerd.Stopped:
		return runtimeclient.StateExited
	default:
		return runtimeclient.StateUnknown
	}
}

func taskStatusToRuntimeClientState(status tasktypes.Status) string {
	switch status {
	case tasktypes.Status_CREATED:
		return runtimeclient.StateCreated
	case tasktypes.Status_RUNNING:
		return runtimeclient.StateRunning
	case tasktypes.Status_STOPPED:
		return runtimeclient.StateExited
	default:
		return runtimeclient.StateUnknown
	}
}

// getContainerName returns the name of the container. If the container is
// managed by Kubernetes, it returns the name of the container as defined in
// Kubernetes. Otherwise, it returns the container ID.
func getContainerName(containerID string, labels map[string]string) string {
	if k8sName, ok := labels[LabelK8sContainerName]; ok {
		return k8sName
	}

	return containerID
}

// imageMetadata holds the image fields copied into runtimeclient.ContainerData.
// It is cached by image reference for the duration of one GetContainers call,
// so containers sharing an image need a single GetImage call.
//
// Example for docker.io/library/busybox:1.36:
//
//	name:   docker.io/library/busybox:1.36
//	id:     sha256:b7c873bd...
//	digest: sha256:73aaf090...
type imageMetadata struct {
	// name is the image reference as stored in containerd.
	name string
	// id is the digest of the image config (ContainerImageID). This is the
	// IMAGE ID shown by "docker images" and "crictl images". Falls back to
	// digest if the image config cannot be read.
	id string
	// digest is the digest of what the image name points to in the registry
	// (ContainerImageDigest): the index for multi-platform images, otherwise
	// the manifest. This is the digest used in "name@sha256:..." references.
	digest string
}

func (c *ContainerdClient) getImageMetadata(containerID, imageName string, cache map[string]imageMetadata) (imageMetadata, error) {
	if imageName == "" {
		return imageMetadata{}, fmt.Errorf("getting image of container %q: container not created from an image: %w", containerID, errdefs.ErrNotFound)
	}

	if cache != nil {
		if meta, ok := cache[imageName]; ok {
			return meta, nil
		}
	}

	image, err := c.client.GetImage(c.ctx, imageName)
	if err != nil {
		return imageMetadata{}, fmt.Errorf("getting image of container %q: %w", containerID, err)
	}

	containerImageDigest := image.Target().Digest.String()
	containerImageID := containerImageDigest
	if imageConfig, err := image.Config(c.ctx); err == nil {
		containerImageID = imageConfig.Digest.String()
	} else {
		log.Debugf("getting image config for container %q: %s. Falling back to using the image digest as the image ID", containerID, err)
	}

	meta := imageMetadata{
		name:   image.Name(),
		id:     containerImageID,
		digest: containerImageDigest,
	}
	if cache != nil {
		cache[imageName] = meta
	}
	return meta, nil
}

// buildContainerData retrieves and sets basic runtime metadata for a given container,
// including its ID, name, runtime name, image name, and image digest. It also retrieves and sets
// the container's state (which is set to "Running" by default, unless a container task is provided).
func (c *ContainerdClient) buildContainerData(info containers.Container, task *containerTask, imageCache map[string]imageMetadata) (*runtimeclient.ContainerData, error) {
	imgMeta, err := c.getImageMetadata(info.ID, info.Image, imageCache)
	if err != nil {
		return nil, err
	}

	// When `task` is nil, state is getting set to `Running` for the following reasons:
	// 1. `buildContainerData` is called by `GetContainer`, which is only getting called on
	//    new created containers
	// 2. We would need to get the Task for the Container. containerd needs to acquire a mutex
	//    that is currently hold by the creating process, which we interrupted -> deadlock
	taskState := runtimeclient.StateRunning
	if task != nil {
		taskState = task.status
	}

	containerData := &runtimeclient.ContainerData{
		Runtime: runtimeclient.RuntimeContainerData{
			ContainerID:          info.ID,
			ContainerName:        getContainerName(info.ID, info.Labels),
			RuntimeName:          types.RuntimeNameContainerd,
			ContainerImageName:   imgMeta.name,
			ContainerImageID:     imgMeta.id,
			ContainerImageDigest: imgMeta.digest,
			State:                taskState,
		},
	}
	runtimeclient.EnrichWithK8sMetadata(containerData, info.Labels)

	return containerData, nil
}
