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

package ebpfoperator

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/stretchr/testify/require"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/logger"
)

func buildStructSpec(t *testing.T, name string, members []btf.Member, size uint32) *btf.Spec {
	t.Helper()
	st := &btf.Struct{
		Name:    name,
		Size:    size,
		Members: members,
	}
	b, err := btf.NewBuilder([]btf.Type{st}, nil)
	require.NoError(t, err)
	spec, err := b.Spec()
	require.NoError(t, err)
	return spec
}

func testU32() *btf.Int {
	return &btf.Int{Name: "unsigned int", Size: 4, Encoding: btf.Unsigned}
}

func testU64() *btf.Int {
	return &btf.Int{Name: "unsigned long long", Size: 8, Encoding: btf.Unsigned}
}

func testGPUMetaSpec(t *testing.T, withClockOffset bool) *btf.Spec {
	t.Helper()
	u32 := testU32()
	u64 := testU64()
	members := []btf.Member{
		{Name: "schema_version", Type: u32, Offset: btf.Bits(0)},
		{Name: "last_update_boottime_ns", Type: u64, Offset: btf.Bits(8 * 8)},
	}
	size := uint32(16)
	if withClockOffset {
		members = append(members, btf.Member{Name: "clock_offset_ns", Type: u64, Offset: btf.Bits(16 * 8)})
		size = 24
	}
	return buildStructSpec(t, "gpu_meta", members, size)
}

func testCombinedObjectSpec(t *testing.T) *btf.Spec {
	t.Helper()
	u32 := testU32()
	u64 := testU64()
	meta := &btf.Struct{
		Name: "gpu_meta",
		Size: 24,
		Members: []btf.Member{
			{Name: "schema_version", Type: u32, Offset: btf.Bits(0)},
			{Name: "last_update_boottime_ns", Type: u64, Offset: btf.Bits(8 * 8)},
			{Name: "clock_offset_ns", Type: u64, Offset: btf.Bits(16 * 8)},
		},
	}
	dev := &btf.Struct{
		Name: "gpu_device_metrics",
		Size: 16,
		Members: []btf.Member{
			{Name: "timestamp_ns", Type: u64, Offset: btf.Bits(0)},
			{Name: "sm_util_pct", Type: u32, Offset: btf.Bits(8 * 8)},
		},
	}
	b, err := btf.NewBuilder([]btf.Type{meta, dev}, nil)
	require.NoError(t, err)
	spec, err := b.Spec()
	require.NoError(t, err)
	return spec
}

func TestConfigureGPUBridgeRelocations(t *testing.T) {
	t.Run("no bridge maps leaves options untouched", func(t *testing.T) {
		spec := &ebpf.CollectionSpec{
			Maps: map[string]*ebpf.MapSpec{
				"events": {Type: ebpf.RingBuf, Pinning: ebpf.PinNone},
			},
			Types: testCombinedObjectSpec(t),
		}
		opts := &ebpf.CollectionOptions{Maps: ebpf.MapOptions{PinPath: "/sys/fs/bpf"}}
		called := 0
		err := configureGPUBridgeRelocations(spec, opts, logger.DefaultLogger(), func(string) (pinnedBridgeMap, error) {
			called++
			return pinnedBridgeMap{}, os.ErrNotExist
		})
		require.NoError(t, err)
		require.Equal(t, 0, called)
		require.Empty(t, opts.Programs.ExtraRelocationTargets)
	})

	t.Run("ignores bridge-named map without PinByName", func(t *testing.T) {
		spec := &ebpf.CollectionSpec{
			Maps: map[string]*ebpf.MapSpec{
				"gpu_meta": {Type: ebpf.Array, KeySize: 4, ValueSize: 24, Pinning: ebpf.PinNone},
			},
			Types: testCombinedObjectSpec(t),
		}
		opts := &ebpf.CollectionOptions{Maps: ebpf.MapOptions{PinPath: "/sys/fs/bpf"}}
		called := 0
		err := configureGPUBridgeRelocations(spec, opts, logger.DefaultLogger(), func(string) (pinnedBridgeMap, error) {
			called++
			return pinnedBridgeMap{}, os.ErrNotExist
		})
		require.NoError(t, err)
		require.Equal(t, 0, called)
		require.Empty(t, opts.Programs.ExtraRelocationTargets)
	})

	t.Run("missing pinned maps fall back to gadget object BTF and preserve existing targets", func(t *testing.T) {
		existing := buildStructSpec(t, "gadget_socket_value", []btf.Member{
			{Name: "mntns", Type: testU64(), Offset: btf.Bits(0)},
		}, 8)
		spec := &ebpf.CollectionSpec{
			Maps: map[string]*ebpf.MapSpec{
				"gpu_meta": {Type: ebpf.Array, KeySize: 4, ValueSize: 24, Pinning: ebpf.PinByName},
			},
			Types: testCombinedObjectSpec(t),
		}
		opts := &ebpf.CollectionOptions{
			Maps: ebpf.MapOptions{PinPath: "/sys/fs/bpf"},
			Programs: ebpf.ProgramOptions{
				ExtraRelocationTargets: []*btf.Spec{existing},
			},
		}
		err := configureGPUBridgeRelocations(spec, opts, logger.DefaultLogger(), func(string) (pinnedBridgeMap, error) {
			return pinnedBridgeMap{}, os.ErrNotExist
		})
		require.NoError(t, err)
		require.Equal(t, uint32(24), spec.Maps["gpu_meta"].ValueSize)
		require.Len(t, opts.Programs.ExtraRelocationTargets, 2)
		require.Same(t, existing, opts.Programs.ExtraRelocationTargets[0])
		var meta *btf.Struct
		require.NoError(t, opts.Programs.ExtraRelocationTargets[1].TypeByName("gpu_meta", &meta))
		require.Equal(t, uint32(24), meta.Size)
	})

	t.Run("older pinned bridge overrides value size and isolates struct from gadget BTF", func(t *testing.T) {
		olderMeta := testGPUMetaSpec(t, false)
		spec := &ebpf.CollectionSpec{
			Maps: map[string]*ebpf.MapSpec{
				"gpu_meta":   {Type: ebpf.Array, KeySize: 4, ValueSize: 24, Pinning: ebpf.PinByName},
				"gpu_device": {Type: ebpf.Array, KeySize: 4, ValueSize: 16, Pinning: ebpf.PinByName},
			},
			Types: testCombinedObjectSpec(t),
		}
		opts := &ebpf.CollectionOptions{Maps: ebpf.MapOptions{PinPath: "/custom/bpf"}}
		err := configureGPUBridgeRelocations(spec, opts, logger.DefaultLogger(), func(path string) (pinnedBridgeMap, error) {
			if path == filepath.Join("/custom/bpf", "gpu_meta") {
				return pinnedBridgeMap{
					typ:       ebpf.Array,
					keySize:   4,
					valueSize: 16,
					btfSpec:   olderMeta,
				}, nil
			}
			return pinnedBridgeMap{}, os.ErrNotExist
		})
		require.NoError(t, err)
		require.Equal(t, uint32(16), spec.Maps["gpu_meta"].ValueSize)
		require.Equal(t, uint32(16), spec.Maps["gpu_device"].ValueSize)
		require.Len(t, opts.Programs.ExtraRelocationTargets, 2)

		// Verify clock_offset_ns is absent across ALL targets, so CORERelocate
		// cannot accidentally pick the newer struct from the gadget object.
		foundMeta := 0
		foundDev := 0
		for _, target := range opts.Programs.ExtraRelocationTargets {
			var st *btf.Struct
			if err := target.TypeByName("gpu_meta", &st); err == nil {
				foundMeta++
				require.Equal(t, uint32(16), st.Size)
				for _, m := range st.Members {
					require.NotEqual(t, "clock_offset_ns", m.Name)
				}
			}
			if err := target.TypeByName("gpu_device_metrics", &st); err == nil {
				foundDev++
				require.Equal(t, uint32(16), st.Size)
			}
		}
		require.Equal(t, 1, foundMeta)
		require.Equal(t, 1, foundDev)
	})

	t.Run("newer pinned bridge with extra field updates value size and uses bridge layout", func(t *testing.T) {
		u32 := testU32()
		u64 := testU64()
		newerMeta := buildStructSpec(t, "gpu_meta", []btf.Member{
			{Name: "schema_version", Type: u32, Offset: btf.Bits(0)},
			{Name: "reserved_new", Type: u32, Offset: btf.Bits(4 * 8)},
			{Name: "extra_field", Type: u64, Offset: btf.Bits(8 * 8)},
			{Name: "last_update_boottime_ns", Type: u64, Offset: btf.Bits(16 * 8)},
			{Name: "clock_offset_ns", Type: u64, Offset: btf.Bits(24 * 8)},
		}, 32)
		spec := &ebpf.CollectionSpec{
			Maps: map[string]*ebpf.MapSpec{
				"gpu_meta": {Type: ebpf.Array, KeySize: 4, ValueSize: 24, Pinning: ebpf.PinByName},
			},
			Types: testCombinedObjectSpec(t),
		}
		opts := &ebpf.CollectionOptions{Maps: ebpf.MapOptions{PinPath: "/sys/fs/bpf"}}
		err := configureGPUBridgeRelocations(spec, opts, logger.DefaultLogger(), func(string) (pinnedBridgeMap, error) {
			return pinnedBridgeMap{typ: ebpf.Array, keySize: 4, valueSize: 32, btfSpec: newerMeta}, nil
		})
		require.NoError(t, err)
		require.Equal(t, uint32(32), spec.Maps["gpu_meta"].ValueSize)
		require.Len(t, opts.Programs.ExtraRelocationTargets, 1)
		var st *btf.Struct
		require.NoError(t, opts.Programs.ExtraRelocationTargets[0].TypeByName("gpu_meta", &st))
		require.Equal(t, uint32(32), st.Size)
	})

	t.Run("pinned map without BTF falls back to gadget object BTF without altering value size", func(t *testing.T) {
		spec := &ebpf.CollectionSpec{
			Maps: map[string]*ebpf.MapSpec{
				"gpu_meta": {Type: ebpf.Array, KeySize: 4, ValueSize: 24, Pinning: ebpf.PinByName},
			},
			Types: testCombinedObjectSpec(t),
		}
		opts := &ebpf.CollectionOptions{Maps: ebpf.MapOptions{PinPath: "/sys/fs/bpf"}}
		err := configureGPUBridgeRelocations(spec, opts, logger.DefaultLogger(), func(string) (pinnedBridgeMap, error) {
			return pinnedBridgeMap{typ: ebpf.Array, keySize: 4, valueSize: 32, btfSpec: nil}, nil
		})
		require.NoError(t, err)
		require.Equal(t, uint32(24), spec.Maps["gpu_meta"].ValueSize)
		require.Len(t, opts.Programs.ExtraRelocationTargets, 1)
		var st *btf.Struct
		require.NoError(t, opts.Programs.ExtraRelocationTargets[0].TypeByName("gpu_meta", &st))
		require.Equal(t, uint32(24), st.Size)
	})

	t.Run("incompatible pinned map type or key size is skipped", func(t *testing.T) {
		spec := &ebpf.CollectionSpec{
			Maps: map[string]*ebpf.MapSpec{
				"gpu_meta": {Type: ebpf.Array, KeySize: 4, ValueSize: 24, Pinning: ebpf.PinByName},
			},
			Types: testCombinedObjectSpec(t),
		}
		opts := &ebpf.CollectionOptions{Maps: ebpf.MapOptions{PinPath: "/sys/fs/bpf"}}
		err := configureGPUBridgeRelocations(spec, opts, logger.DefaultLogger(), func(string) (pinnedBridgeMap, error) {
			return pinnedBridgeMap{typ: ebpf.Hash, keySize: 4, valueSize: 32, btfSpec: testGPUMetaSpec(t, false)}, nil
		})
		require.NoError(t, err)
		require.Equal(t, uint32(24), spec.Maps["gpu_meta"].ValueSize)
		require.Empty(t, opts.Programs.ExtraRelocationTargets)
	})

	t.Run("unexpected load error is returned", func(t *testing.T) {
		spec := &ebpf.CollectionSpec{
			Maps: map[string]*ebpf.MapSpec{
				"gpu_meta": {Type: ebpf.Array, KeySize: 4, ValueSize: 24, Pinning: ebpf.PinByName},
			},
			Types: testCombinedObjectSpec(t),
		}
		opts := &ebpf.CollectionOptions{Maps: ebpf.MapOptions{PinPath: "/sys/fs/bpf"}}
		wantErr := errors.New("boom")
		err := configureGPUBridgeRelocations(spec, opts, logger.DefaultLogger(), func(string) (pinnedBridgeMap, error) {
			return pinnedBridgeMap{}, wantErr
		})
		require.ErrorIs(t, err, wantErr)
	})

	t.Run("empty PinPath falls back to gadget object BTF", func(t *testing.T) {
		spec := &ebpf.CollectionSpec{
			Maps: map[string]*ebpf.MapSpec{
				"gpu_meta": {Type: ebpf.Array, KeySize: 4, ValueSize: 24, Pinning: ebpf.PinByName},
			},
			Types: testCombinedObjectSpec(t),
		}
		opts := &ebpf.CollectionOptions{}
		called := 0
		err := configureGPUBridgeRelocations(spec, opts, logger.DefaultLogger(), func(string) (pinnedBridgeMap, error) {
			called++
			return pinnedBridgeMap{}, errors.New("should not be called")
		})
		require.NoError(t, err)
		require.Equal(t, 0, called)
		require.Len(t, opts.Programs.ExtraRelocationTargets, 1)
	})
}
