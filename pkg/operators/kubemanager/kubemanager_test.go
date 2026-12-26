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

package kubemanager

import (
	"context"
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	containercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection"
	gadgetcontext "github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-context"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-service/api"
	tracercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/tracer-collection"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/types"
)

type fakeAttacher struct {
	attached []string
	detached []string
}

func (f *fakeAttacher) AttachContainer(c *containercollection.Container) error {
	f.attached = append(f.attached, c.Runtime.ContainerID)
	return nil
}

func (f *fakeAttacher) DetachContainer(c *containercollection.Container) error {
	f.detached = append(f.detached, c.Runtime.ContainerID)
	return nil
}

func newTestContainer(id string) *containercollection.Container {
	return &containercollection.Container{
		Runtime: containercollection.RuntimeMetadata{
			BasicRuntimeMetadata: types.BasicRuntimeMetadata{ContainerID: id},
		},
	}
}

// TestKubeManagerInstanceClose tests that Close() undoes what PreStart() did:
// the gadget is detached from its containers and it is not notified about new
// containers anymore.
func TestKubeManagerInstanceClose(t *testing.T) {
	cc := &containercollection.ContainerCollection{}
	require.NoError(t, cc.Initialize(containercollection.WithPubSub()))
	t.Cleanup(cc.Close)

	tc, err := tracercollection.NewTracerCollectionTest(cc)
	require.NoError(t, err)

	km := NewKubeManager(cc, tc)

	attacher := &fakeAttacher{}
	gadgetCtx := gadgetcontext.New(context.Background(), "")
	gadgetCtx.SetVar("config", viper.New())
	// The eBPF operator sets these variables for gadgets that have to be
	// attached to containers.
	gadgetCtx.SetVar("NeedContainerEvents", true)
	gadgetCtx.SetVar("ebpfInstance", attacher)

	instance, err := km.InstantiateDataOperator(gadgetCtx, api.ParamValues{})
	require.NoError(t, err)
	require.NotNil(t, instance)
	require.NoError(t, instance.(*KubeManagerInstance).PreStart(gadgetCtx))

	cc.AddContainer(newTestContainer("c1"))
	require.Equal(t, []string{"c1"}, attacher.attached)
	require.Empty(t, attacher.detached)

	require.NoError(t, instance.Close(gadgetCtx))
	assert.Equal(t, []string{"c1"}, attacher.detached)

	// The subscription to the container collection must be gone.
	cc.AddContainer(newTestContainer("c2"))
	assert.Equal(t, []string{"c1"}, attacher.attached)
}
