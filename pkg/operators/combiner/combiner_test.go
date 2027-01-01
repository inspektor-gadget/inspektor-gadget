// Copyright 2027 The Inspektor Gadget authors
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

package combiner

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/datasource"
	gadgetcontext "github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-context"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-service/api"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/runtime"
)

func TestCombinerStop(t *testing.T) {
	type batches [][]uint64

	tests := map[string]struct {
		interval string
		count    string
		ticked   []uint64
		pending  []uint64
		expected batches
	}{
		"data after the last tick": {
			interval: "1s", count: "0",
			ticked: []uint64{10, 20}, pending: []uint64{3, 7},
			expected: batches{{10, 20}, {3, 7}},
		},
		"stop before the first tick": {
			interval: "10s", count: "0",
			pending:  []uint64{3, 7},
			expected: batches{{3, 7}},
		},
		"nothing pending": {
			interval: "1s", count: "0",
			ticked:   []uint64{10, 20},
			expected: batches{{10, 20}},
		},
		"all targets answer on stop": {
			interval: "0s", count: "0",
			pending:  []uint64{3, 7},
			expected: batches{{3, 7}},
		},
		"one target never answers": {
			interval: "0s", count: "0",
			pending:  []uint64{3},
			expected: batches{{3}},
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				remote := gadgetcontext.New(t.Context(), "gadget")
				ds, err := remote.RegisterDataSource(datasource.TypeArray, "samples")
				require.NoError(t, err)
				ds.AddAnnotation(api.FetchIntervalAnnotation, test.interval)
				ds.AddAnnotation(api.FetchCountAnnotation, test.count)
				value, err := ds.AddField("value", api.Kind_Uint64)
				require.NoError(t, err)
				info, err := remote.SerializeGadgetInfo(false)
				require.NoError(t, err)

				gadgetCtx := gadgetcontext.New(t.Context(), "gadget", gadgetcontext.WithDataOperators(CombinerOperator))
				gadgetCtx.SetVar(runtime.NumRunTargets, 2)
				require.NoError(t, gadgetCtx.LoadGadgetInfo(info, nil, true, nil))

				input := gadgetCtx.GetAllDataSources()["samples"]
				combined := gadgetCtx.GetDataSources()[DataSourcePrefix+"-samples"]
				require.NotNil(t, combined)

				var got batches
				combinedValue := combined.GetField("value")
				require.NoError(t, combined.SubscribeArray(func(_ datasource.DataSource, array datasource.DataArray) error {
					var batch []uint64
					for i := 0; i < array.Len(); i++ {
						v, err := combinedValue.Uint64(array.Get(i))
						require.NoError(t, err)
						batch = append(batch, v)
					}
					got = append(got, batch)
					return nil
				}, 0))

				send := func(values []uint64) {
					for _, v := range values {
						packet, err := ds.NewPacketArray()
						require.NoError(t, err)
						row := packet.New()
						require.NoError(t, value.PutUint64(row, v))
						packet.Append(row)
						payload, err := proto.Marshal(packet.Raw())
						require.NoError(t, err)
						ds.Release(packet)

						received, err := input.NewPacketArrayFromRaw(payload)
						require.NoError(t, err)
						require.NoError(t, input.EmitAndRelease(received))
					}
					synctest.Wait()
				}

				if len(test.ticked) > 0 {
					send(test.ticked)
					time.Sleep(1500 * time.Millisecond)
					synctest.Wait()
				}
				send(test.pending)
				gadgetCtx.StopLocalOperators()

				require.Equal(t, test.expected, got)
			})
		})
	}
}
