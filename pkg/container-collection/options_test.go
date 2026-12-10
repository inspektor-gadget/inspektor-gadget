// Copyright 2019-2021 The Inspektor Gadget authors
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
	"testing"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/types"
)

func TestGetExpectedOwnerReference(t *testing.T) {
	cTrue := true
	cFalse := false
	table := []struct {
		description     string
		ownerReferences []metav1.OwnerReference
		expectedResult  *metav1.OwnerReference
	}{
		{
			description:     "From empty list",
			ownerReferences: []metav1.OwnerReference{},
		},
		{
			description: "Neither controller reference nor expected kind",
			ownerReferences: []metav1.OwnerReference{
				{
					UID:        "abcde1",
					Kind:       "non-expected-kind",
					Controller: &cFalse,
				},
				{
					UID:        "abcde2",
					Kind:       "non-expected-kind",
					Controller: &cFalse,
				},
				{
					UID:        "abcde3",
					Kind:       "non-expected-kind",
					Controller: &cFalse,
				},
			},
		},
		{
			description: "One element with expected kind",
			ownerReferences: []metav1.OwnerReference{
				{
					UID:        "abcde",
					Kind:       "Deployment",
					Controller: &cFalse,
				},
			},
			expectedResult: &metav1.OwnerReference{
				UID: "abcde",
			},
		},
		{
			description: "Selecting first expected kind reference (First element)",
			ownerReferences: []metav1.OwnerReference{
				{
					UID:        "abcde1",
					Kind:       "ReplicaSet",
					Controller: &cFalse,
				},
				{
					UID:        "abcde2",
					Kind:       "StatefulSet",
					Controller: &cFalse,
				},
				{
					UID:        "abcde3",
					Kind:       "DaemonSet",
					Controller: &cFalse,
				},
			},
			expectedResult: &metav1.OwnerReference{
				UID: "abcde1",
			},
		},
		{
			description: "Selecting first expected kind reference (Intermediate element)",
			ownerReferences: []metav1.OwnerReference{
				{
					UID:        "abcde1",
					Kind:       "non-expected-kind",
					Controller: &cFalse,
				},
				{
					UID:        "abcde2",
					Kind:       "Job",
					Controller: &cFalse,
				},
				{
					UID:        "abcde3",
					Kind:       "CronJob",
					Controller: &cFalse,
				},
			},
			expectedResult: &metav1.OwnerReference{
				UID: "abcde2",
			},
		},
		{
			description: "Selecting first expected kind reference (Last element)",
			ownerReferences: []metav1.OwnerReference{
				{
					UID:        "abcde1",
					Kind:       "non-expected-kind",
					Controller: &cFalse,
				},
				{
					UID:        "abcde2",
					Kind:       "non-expected-kind",
					Controller: &cFalse,
				},
				{
					UID:        "abcde3",
					Kind:       "ReplicationController",
					Controller: &cFalse,
				},
			},
			expectedResult: &metav1.OwnerReference{
				UID: "abcde3",
			},
		},
		{
			description: "Nil controller flag",
			ownerReferences: []metav1.OwnerReference{
				{
					UID:  "abcde",
					Kind: "CronJob",
				},
			},
			expectedResult: &metav1.OwnerReference{
				UID: "abcde",
			},
		},
		{
			description: "Controller reference without expected kind and no fallback",
			ownerReferences: []metav1.OwnerReference{
				{
					UID:        "abcde1",
					Kind:       "non-expected-kind",
					Controller: &cTrue,
				},
				{
					UID:        "abcde2",
					Kind:       "non-expected-kind",
					Controller: &cFalse,
				},
				{
					UID:        "abcde3",
					Kind:       "non-expected-kind",
					Controller: &cFalse,
				},
			},
		},
		{
			description: "Fallback references for controller reference without expected kind",
			ownerReferences: []metav1.OwnerReference{
				{
					UID:        "abcde1",
					Kind:       "non-expected-kind",
					Controller: &cTrue,
				},
				{
					UID:        "abcde2",
					Kind:       "ReplicaSet",
					Controller: &cFalse,
				},
				{
					UID:        "abcde3",
					Kind:       "StatefulSet",
					Controller: &cFalse,
				},
			},
			expectedResult: &metav1.OwnerReference{
				UID: "abcde2",
			},
		},
		{
			description: "Selecting controller reference (First element)",
			ownerReferences: []metav1.OwnerReference{
				{
					UID:        "abcde1",
					Kind:       "Deployment",
					Controller: &cTrue,
				},
				{
					UID:        "abcde2",
					Kind:       "Job",
					Controller: &cFalse,
				},
				{
					UID:        "abcde3",
					Kind:       "ReplicaSet",
					Controller: &cFalse,
				},
			},
			expectedResult: &metav1.OwnerReference{
				UID: "abcde1",
			},
		},
		{
			description: "Selecting controller reference (Intermediate element)",
			ownerReferences: []metav1.OwnerReference{
				{
					UID:        "abcde1",
					Kind:       "DaemonSet",
					Controller: &cFalse,
				},
				{
					UID:        "abcde2",
					Kind:       "ReplicationController",
					Controller: &cTrue,
				},
				{
					UID:        "abcde3",
					Kind:       "StatefulSet",
					Controller: &cFalse,
				},
			},
			expectedResult: &metav1.OwnerReference{
				UID: "abcde2",
			},
		},
		{
			description: "Selecting controller reference (Last element)",
			ownerReferences: []metav1.OwnerReference{
				{
					UID:        "abcde1",
					Kind:       "ReplicaSet",
					Controller: &cFalse,
				},
				{
					UID:        "abcde2",
					Kind:       "Deployment",
					Controller: &cFalse,
				},
				{
					UID:        "abcde3",
					Kind:       "CronJob",
					Controller: &cTrue,
				},
			},
			expectedResult: &metav1.OwnerReference{
				UID: "abcde3",
			},
		},
	}

	for i, entry := range table {
		result := getExpectedOwnerReference(entry.ownerReferences)
		if entry.expectedResult == nil {
			require.Nil(t, result, "Failed test %q (index %d): result %+v expected %+v",
				entry.description, i, result, entry.expectedResult)
		} else {
			require.NotNil(t, result, "Failed test %q (index %d): result %+v expected %+v",
				entry.description, i, result, entry.expectedResult)
			require.Equal(t, entry.expectedResult.UID, result.UID, "Failed test %q (index %d): result %+v expected %+v",
				entry.description, i, result, entry.expectedResult)
		}
	}
}

func TestWithDropOCIConfig(t *testing.T) {
	const sampleConfig = `{"annotations":{"io.kubernetes.cri.container-type":"container","io.kubernetes.cri.container-name":"app","io.kubernetes.cri.sandbox-name":"my-pod","io.kubernetes.cri.sandbox-namespace":"default","io.kubernetes.cri.sandbox-uid":"uid-1","io.kubernetes.cri.sandbox-id":"sb-1","io.kubernetes.cri.image-name":"busybox:latest"}}`

	t.Run("retained by default", func(t *testing.T) {
		var cc ContainerCollection
		require.NoError(t, cc.Initialize(WithOCIConfigEnrichment()))
		defer cc.Close()

		cc.AddContainer(&Container{
			Runtime: RuntimeMetadata{
				BasicRuntimeMetadata: types.BasicRuntimeMetadata{ContainerID: "c-keep"},
			},
			OciConfig: sampleConfig,
		})

		got := cc.GetContainer("c-keep")
		require.NotNil(t, got)
		require.Equal(t, "app", got.K8s.ContainerName)
		require.Equal(t, "my-pod", got.K8s.PodName)
		require.Equal(t, sampleConfig, got.OciConfig)
	})

	t.Run("dropped after all enrichers run", func(t *testing.T) {
		var sawConfigInDownstreamEnricher bool
		var pubsubOciConfig string
		var pubsubPodName string

		var cc ContainerCollection
		require.NoError(t, cc.Initialize(
			WithPubSub(func(ev PubSubEvent) {
				if ev.Type == EventTypeAddContainer {
					pubsubOciConfig = ev.Container.OciConfig
					pubsubPodName = ev.Container.K8s.PodName
				}
			}),
			WithOCIConfigEnrichment(),
			func(cc *ContainerCollection) error {
				// Simulate a downstream enricher (e.g. WithKubernetesEnrichment)
				// that also inspects container.OciConfig during AddContainer.
				cc.containerEnrichers = append(cc.containerEnrichers, func(c *Container) bool {
					sawConfigInDownstreamEnricher = c.OciConfig == sampleConfig
					return true
				})
				return nil
			},
			WithDropOCIConfig(),
			func(cc *ContainerCollection) error {
				cc.initialContainers = append(cc.initialContainers, &Container{
					Runtime: RuntimeMetadata{
						BasicRuntimeMetadata: types.BasicRuntimeMetadata{ContainerID: "c-initial"},
					},
					OciConfig: sampleConfig,
				})
				return nil
			},
		))
		defer cc.Close()

		require.True(t, sawConfigInDownstreamEnricher, "downstream enricher must see OciConfig before it is dropped")

		gotInitial := cc.GetContainer("c-initial")
		require.NotNil(t, gotInitial)
		require.Equal(t, "app", gotInitial.K8s.ContainerName)
		require.Equal(t, "my-pod", gotInitial.K8s.PodName)
		require.Equal(t, "default", gotInitial.K8s.Namespace)
		require.Empty(t, gotInitial.OciConfig, "OciConfig must be cleared after enrichment")
		require.Empty(t, pubsubOciConfig, "published container event must not retain OciConfig")
		require.Equal(t, "my-pod", pubsubPodName)

		// Also verify containers added after Initialize().
		sawConfigInDownstreamEnricher = false
		cc.AddContainer(&Container{
			Runtime: RuntimeMetadata{
				BasicRuntimeMetadata: types.BasicRuntimeMetadata{ContainerID: "c-live"},
			},
			OciConfig: sampleConfig,
		})

		require.True(t, sawConfigInDownstreamEnricher)
		gotLive := cc.GetContainer("c-live")
		require.NotNil(t, gotLive)
		require.Equal(t, "app", gotLive.K8s.ContainerName)
		require.Empty(t, gotLive.OciConfig)
	})

	t.Run("initial container lazy read and drop per container", func(t *testing.T) {
		origLoader := ociConfigForContainerFunc
		t.Cleanup(func() {
			ociConfigForContainerFunc = origLoader
		})

		configs := map[string]string{
			"c-init-1": `{"annotations":{"io.kubernetes.cri.container-type":"container","io.kubernetes.cri.container-name":"app-1","io.kubernetes.cri.sandbox-name":"pod-1","io.kubernetes.cri.sandbox-namespace":"ns-1"}}`,
			"c-init-2": `{"annotations":{"io.kubernetes.cri.container-type":"container","io.kubernetes.cri.container-name":"app-2","io.kubernetes.cri.sandbox-name":"pod-2","io.kubernetes.cri.sandbox-namespace":"ns-2"}}`,
		}

		var cc ContainerCollection
		var loadedOrder []string
		var firstDroppedBeforeSecondRead bool
		ociConfigForContainerFunc = func(c *Container) (string, error) {
			loadedOrder = append(loadedOrder, c.Runtime.ContainerID)
			if c.Runtime.ContainerID == "c-init-2" {
				first := cc.GetContainer("c-init-1")
				firstDroppedBeforeSecondRead = first != nil && first.OciConfig == ""
			}
			return configs[c.Runtime.ContainerID], nil
		}

		require.NoError(t, cc.Initialize(
			WithOCIConfigEnrichment(),
			func(cc *ContainerCollection) error {
				// Containers added without OciConfig so Initialize() must lazily load each one.
				cc.initialContainers = append(cc.initialContainers,
					&Container{Runtime: RuntimeMetadata{BasicRuntimeMetadata: types.BasicRuntimeMetadata{ContainerID: "c-init-1"}}},
					&Container{Runtime: RuntimeMetadata{BasicRuntimeMetadata: types.BasicRuntimeMetadata{ContainerID: "c-init-2"}}},
				)
				return nil
			},
			WithOCIConfigForInitialContainer(),
			WithDropOCIConfig(),
		))
		defer cc.Close()

		require.Equal(t, []string{"c-init-1", "c-init-2"}, loadedOrder)
		require.True(t, firstDroppedBeforeSecondRead, "first initial container OciConfig must be dropped before second is read")

		c1 := cc.GetContainer("c-init-1")
		require.NotNil(t, c1)
		require.Equal(t, "app-1", c1.K8s.ContainerName)
		require.Equal(t, "pod-1", c1.K8s.PodName)
		require.Empty(t, c1.OciConfig)

		c2 := cc.GetContainer("c-init-2")
		require.NotNil(t, c2)
		require.Equal(t, "app-2", c2.K8s.ContainerName)
		require.Equal(t, "pod-2", c2.K8s.PodName)
		require.Empty(t, c2.OciConfig)
	})
}
