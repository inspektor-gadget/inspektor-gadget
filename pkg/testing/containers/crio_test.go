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

package containers

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/container-utils/testutils"
)

func TestCrioFactory(t *testing.T) {
	factory, err := NewContainerFactory("cri-o")
	require.NoError(t, err)
	container := factory.NewContainer("demo", "echo ok", WithStartAndStop())
	require.IsType(t, &testutils.CrioContainer{}, container.Container)
	require.True(t, container.IsStartAndStop())
	require.Equal(t, "demo: echo ok", container.DisplayName())
}

func TestContainerFactoryRuntimes(t *testing.T) {
	for name, want := range map[string]ContainerFactory{
		"docker":          &DockerManager{},
		"containerd":      &ContainerdManager{},
		RuntimeKubernetes: &K8sManager{},
		"cri-o":           &CrioManager{},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := NewContainerFactory(name)
			require.NoError(t, err)
			require.IsType(t, want, got)
		})
	}
	_, err := NewContainerFactory("invalid")
	require.Error(t, err)
}
