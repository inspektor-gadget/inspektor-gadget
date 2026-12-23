// Copyright 2022-2024 The Inspektor Gadget authors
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
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/moby/moby/client/pkg/stringid"
	"golang.org/x/sys/unix"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/dynamic"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/columns"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/k8sutil"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/types"
)

// Container represents a container with its metadata.
type Container struct {
	// Runtime contains the metadata of the container runtime
	Runtime RuntimeMetadata `json:"runtime,omitempty" column:"runtime" columnTags:"runtime"`

	// K8s contains the Kubernetes metadata of the container.
	K8s K8sMetadata `json:"k8s,omitempty" column:"k8s" columnTags:"kubernetes"`

	// Container's configuration is the config.json from the OCI runtime
	// spec
	OciConfig string `json:"ociConfig,omitempty"`

	// Bundle is the directory containing the config.json from the OCI
	// runtime spec
	// See https://github.com/opencontainers/runtime-spec/blob/main/bundle.md
	Bundle string `json:"bundle,omitempty"`

	// SandboxId is the sandbox id for the corresponding pod
	SandboxId string `json:"sandboxId,omitempty"`

	// Linux metadata can be derived from the pid via /proc/$pid/...
	Mntns       uint64 `json:"mntns,omitempty" column:"mntns,template:ns"`
	Netns       uint64 `json:"netns,omitempty" column:"netns,template:ns"`
	HostNetwork bool   `json:"hostNetwork,omitempty" column:"hostNetwork,width:11,fixed,hide"`
	CgroupPath  string `json:"cgroupPath,omitempty"`
	CgroupID    uint64 `json:"cgroupID,omitempty"`
	// Data required to find the container to Pod association in the
	// gadgettracermanager.
	CgroupV1 string `json:"cgroupV1,omitempty"`
	CgroupV2 string `json:"cgroupV2,omitempty"`

	// podLabelsAsString is the same as K8s.PodLabels but in a string representation.
	// Kept in sync via SetPodLabels() and GetPodLabelsAsString() helpers.
	// It is used to avoid re-serializing the map[string]string for every event.
	podLabelsAsString string

	// We keep an open file descriptor of the containers mount and net namespaces to be sure the
	// kernel doesn't reuse the inode id before we get rid of this container. This logic avoids
	// a race condition when the ns inode id is reused by a new container and we erroneously
	// pick events from it or enrich data using it.
	// The mount namespace is released as soon as the container is removed, while the net
	// namespace is kept until the container leaves the cache: see releaseMntNs().
	// These are only used when cachedContainers are enabled through WithTracerCollection().
	mntNsFd int
	netNsFd int

	// when the container was removed. Useful for running cached containers.
	deletionTimestamp time.Time
}

// releaseMntNs closes the reference to the container's mount namespace.
//
// RemoveContainer() calls it at once instead of leaving it to the cache: a
// mount namespace keeps its mounts, and with them the filesystems of the
// container's volumes, alive. Held after the container exited, it turns the
// kubelet's unmount of a volume into a no-op for the filesystem, and the CSI
// driver detaches the block device under a filesystem that is still mounted:
// data not yet written back is lost. The price is that the mount namespace
// inode id can be reused while the container is cached.
func (c *Container) releaseMntNs() {
	fd := c.mntNsFd
	c.mntNsFd = 0
	if fd != 0 {
		// Closing the last reference unmounts the namespace's mounts, which
		// can block, e.g. on an NFS mount: don't block the caller.
		go unix.Close(fd)
	}
}

// close releases any resources (like  file descriptors) the container is using.
func (c *Container) close() {
	c.releaseMntNs()
	fd := c.netNsFd
	c.netNsFd = 0
	if fd != 0 {
		go unix.Close(fd)
	}
}

type RuntimeMetadata struct {
	types.BasicRuntimeMetadata `json:",inline"`
}

type K8sMetadata struct {
	types.BasicK8sMetadata `json:",inline"`
	PodUID                 string `json:"podUID,omitempty"`

	ownerReferenceMu    *sync.Mutex
	ownerReference      *metav1.OwnerReference
	deferOwnerReference bool
}

type K8sSelector struct {
	types.BasicK8sMetadata
}

type RuntimeSelector struct {
	// TODO: Support filtering by all the fields in BasicRuntimeMetadata
	ContainerName        string
	ContainerImageID     string
	ContainerImageDigest string
}

type ContainerSelector struct {
	K8s     K8sSelector
	Runtime RuntimeSelector
}

// GetOwnerReference returns the owner reference information of the
// container. Currently it's added to the seccomp profile as annotations
// to help users to identify the workflow of the profile. We "lazily
// enrich" this information because this operation is expensive and this
// information is only needed in some cases.
func (c *Container) GetOwnerReference(kubeconfigPath string) (*metav1.OwnerReference, error) {
	return c.getOwnerReference(context.TODO(), kubeconfigPath)
}

func (c *Container) getOwnerReference(ctx context.Context, kubeconfigPath string) (*metav1.OwnerReference, error) {
	if c.K8s.ownerReferenceMu == nil {
		c.K8s.ownerReferenceMu = &sync.Mutex{}
	}
	c.K8s.ownerReferenceMu.Lock()
	defer c.K8s.ownerReferenceMu.Unlock()

	if c.K8s.ownerReference != nil {
		return c.K8s.ownerReference, nil
	}

	kubeconfig, err := k8sutil.NewKubeConfig(kubeconfigPath, "container-collection/GetOwnerReference")
	if err != nil {
		return nil, fmt.Errorf("getting Kubernetes config: %w", err)
	}
	dynamicClient, err := dynamic.NewForConfig(kubeconfig)
	if err != nil {
		return nil, fmt.Errorf("getting get dynamic Kubernetes client: %w", err)
	}

	err = ownerReferenceEnrichment(ctx, dynamicClient, c, nil)
	if err != nil {
		return nil, fmt.Errorf("enriching owner reference: %w", err)
	}

	return c.K8s.ownerReference, nil
}

// maxOwnerReferenceDepth caps how many owner-reference hops the enricher will
// follow before giving up. Legitimate Kubernetes controller chains are shallow
// (Pod -> ReplicaSet -> Deployment, Pod -> Job -> CronJob: depth 3); this cap
// is a defensive backstop paired with the visited-set cycle check below.
const maxOwnerReferenceDepth = 8

func ownerReferenceEnrichment(
	ctx context.Context,
	dynamicClient dynamic.Interface,
	container *Container,
	ownerReferences []metav1.OwnerReference,
) error {
	resGroupVersion := "v1"
	resKind := "pods"
	resName := container.K8s.PodName
	resNamespace := container.K8s.Namespace

	var highestOwnerRef *metav1.OwnerReference

	// Kubernetes tolerates cycles in metadata.ownerReferences (the garbage
	// collector declines to delete them rather than rejecting them at
	// admission), so an unprivileged namespaced user can craft a cyclic
	// ownership graph. Without a visited set this loop walks the graph as
	// if it were a tree and never terminates, hammering the apiserver and
	// wedging the caller (the container-hook FAN_ACCESS_PERM permission
	// response is deferred until AddContainer returns).
	type visitedKey struct {
		namespace, kind, name string
	}
	visited := map[visitedKey]struct{}{
		{resNamespace, resKind, resName}: {},
	}

	// Iterate until we reach the highest level of reference with one of the
	// expected resource kind. Take into account that if this logic is changed,
	// the gadget cluster role needs to be updated accordingly.
	for depth := 0; depth < maxOwnerReferenceDepth; depth++ {
		if len(ownerReferences) == 0 {
			var err error
			ownerReferences, err = getOwnerReferences(ctx, dynamicClient,
				resNamespace, resKind, resGroupVersion, resName)
			if err != nil {
				return fmt.Errorf("getting %s/%s/%s/%s owner reference: %w",
					resNamespace, resKind, resGroupVersion, resName, err)
			}

			// No owner reference found
			if len(ownerReferences) == 0 {
				break
			}
		}

		ownerRef := getExpectedOwnerReference(ownerReferences)
		if ownerRef == nil {
			// None expected owner reference found
			break
		}

		// Update parameters for next iteration (Namespace does not change)
		highestOwnerRef = ownerRef
		resGroupVersion = ownerRef.APIVersion
		resKind = strings.ToLower(ownerRef.Kind) + "s"
		resName = ownerRef.Name
		ownerReferences = nil

		next := visitedKey{resNamespace, resKind, resName}
		if _, seen := visited[next]; seen {
			// Cycle in ownerReferences; stop walking and keep the last
			// valid owner we saw. Returning an error would just make the
			// caller log and continue, dropping the partial enrichment.
			break
		}
		visited[next] = struct{}{}
	}

	// Update container's owner reference (If any)
	if highestOwnerRef != nil {
		container.K8s.ownerReference = &metav1.OwnerReference{
			APIVersion: highestOwnerRef.APIVersion,
			Kind:       highestOwnerRef.Kind,
			Name:       highestOwnerRef.Name,
			UID:        highestOwnerRef.UID,
		}
	}

	return nil
}

func GetColumns() *columns.Columns[Container] {
	cols := columns.MustCreateColumns[Container]()

	cols.MustSetExtractor("runtime.containerImageName", func(container *Container) any {
		if container == nil {
			return ""
		}
		if strings.Contains(container.Runtime.ContainerImageName, "sha256") {
			return stringid.TruncateID(container.Runtime.ContainerImageName)
		}
		return container.Runtime.ContainerImageName
	})

	return cols
}

func (c *Container) K8sMetadata() *types.BasicK8sMetadata {
	return &c.K8s.BasicK8sMetadata
}

func (c *Container) RuntimeMetadata() *types.BasicRuntimeMetadata {
	return &c.Runtime.BasicRuntimeMetadata
}

func (c *Container) UsesHostNetwork() bool {
	return c.HostNetwork
}

func (c *Container) ContainerPid() uint32 {
	return c.Runtime.ContainerPID
}

func (c *Container) K8sOwnerReference() *types.K8sOwnerReference {
	if c.K8s.ownerReferenceMu == nil {
		return &types.K8sOwnerReference{}
	}
	c.K8s.ownerReferenceMu.Lock()
	defer c.K8s.ownerReferenceMu.Unlock()

	if c.K8s.ownerReference == nil {
		return &types.K8sOwnerReference{}
	}
	return &types.K8sOwnerReference{
		Kind: c.K8s.ownerReference.Kind,
		Name: c.K8s.ownerReference.Name,
	}
}

func (c *Container) K8sPodLabelsAsString() string {
	return c.podLabelsAsString
}

func (c *Container) SetPodLabels(podLabels map[string]string) {
	if len(podLabels) == 0 {
		// IsEnriched relies on c.K8s.PodLabels == nil to know if it
		// has been initialized.
		c.K8s.PodLabels = nil
		c.podLabelsAsString = ""
		return
	}

	kvPairs := make([]string, 0, len(podLabels))
	c.K8s.PodLabels = make(map[string]string, len(podLabels))
	for k, v := range podLabels {
		c.K8s.PodLabels[k] = v
		kvPairs = append(kvPairs, fmt.Sprintf("%s=%s", k, v))
	}
	c.podLabelsAsString = strings.Join(kvPairs, ",")
}
