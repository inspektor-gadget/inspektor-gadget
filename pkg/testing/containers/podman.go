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
	"context"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/container-utils/testutils"
)

// PodmanManager creates test containers through Podman's Docker-compatible API.
// Set DOCKER_HOST to the Podman socket before running the integration tests.
type PodmanManager struct{}

func (pm *PodmanManager) NewContainer(name, cmd string, opts ...ContainerOption) *TestContainer {
	c := &TestContainer{}

	for _, o := range opts {
		o(&c.cOptions)
	}
	c.options = append(c.options, testutils.WithContext(context.Background()))

	c.Container = testutils.NewDockerContainer(name, cmd, c.options...)
	return c
}
