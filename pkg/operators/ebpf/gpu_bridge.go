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
	"fmt"
	"os"
	"path/filepath"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/logger"
)

// gpuBridgeMapDefs lists the bpffs-pinned maps published by gpu-ebpf-bridge
// alongside their C struct names from include/gadget/gpu_types.h. Keep in sync
// with include/gadget/gpu_bridge_maps.h.
var gpuBridgeMapDefs = []struct {
	mapName    string
	structName string
}{
	{"gpu_device", "gpu_device_metrics"},
	{"gpu_meta", "gpu_meta"},
	{"gpu_per_pid", "gpu_pid_metrics_aggregated"},
	{"gpu_per_pid_per_device", "gpu_pid_metrics"},
}

type pinnedBridgeMap struct {
	typ       ebpf.MapType
	keySize   uint32
	valueSize uint32
	btfSpec   *btf.Spec
}

type pinnedBridgeMapLoader func(path string) (pinnedBridgeMap, error)

func (i *ebpfInstance) configureGPUBridgeRelocations(opts *ebpf.CollectionOptions) error {
	btfByID := make(map[btf.ID]*btf.Spec)
	loader := func(path string) (pinnedBridgeMap, error) {
		return loadPinnedBridgeMap(path, btfByID)
	}
	return configureGPUBridgeRelocations(i.collectionSpec, opts, i.logger, loader)
}

func loadPinnedBridgeMap(path string, btfByID map[btf.ID]*btf.Spec) (pinnedBridgeMap, error) {
	m, err := ebpf.LoadPinnedMap(path, nil)
	if err != nil {
		return pinnedBridgeMap{}, err
	}
	defer m.Close()

	info, err := m.Info()
	if err != nil {
		return pinnedBridgeMap{}, fmt.Errorf("inspecting pinned map %s: %w", path, err)
	}

	out := pinnedBridgeMap{
		typ:       info.Type,
		keySize:   info.KeySize,
		valueSize: info.ValueSize,
	}

	btfID, ok := info.BTFID()
	if !ok || btfID == 0 {
		return out, nil
	}

	if cached, ok := btfByID[btfID]; ok {
		out.btfSpec = cached
		return out, nil
	}

	h, err := btf.NewHandleFromID(btfID)
	if err != nil {
		return pinnedBridgeMap{}, fmt.Errorf("opening BTF handle %d for %s: %w", btfID, path, err)
	}
	defer h.Close()

	spec, err := h.Spec(nil)
	if err != nil {
		return pinnedBridgeMap{}, fmt.Errorf("loading BTF spec %d for %s: %w", btfID, path, err)
	}

	btfByID[btfID] = spec
	out.btfSpec = spec
	return out, nil
}

// configureGPUBridgeRelocations adds per-map CO-RE relocation targets for any
// gpu-ebpf-bridge maps declared with PinByName. When a pinned bridge map
// carries BTF, its value struct (and value size, when map type and key size
// match) is used so consumers stay version-skew safe across older and newer
// bridge builds. When a map is absent or lacks BTF, the gadget's own object
// BTF is used for that struct only so mixed states cannot shadow a skewed
// pinned map's schema during CO-RE target scoring.
func configureGPUBridgeRelocations(
	spec *ebpf.CollectionSpec,
	opts *ebpf.CollectionOptions,
	log logger.Logger,
	loadPinned pinnedBridgeMapLoader,
) error {
	if spec == nil {
		return nil
	}

	for _, def := range gpuBridgeMapDefs {
		mapSpec, ok := spec.Maps[def.mapName]
		if !ok || mapSpec == nil || mapSpec.Pinning != ebpf.PinByName {
			continue
		}

		var target *btf.Spec
		if opts.Maps.PinPath != "" {
			pinned, err := loadPinned(filepath.Join(opts.Maps.PinPath, def.mapName))
			switch {
			case err == nil:
				if pinned.typ != mapSpec.Type || pinned.keySize != mapSpec.KeySize {
					log.Debugf("pinned GPU bridge map %q has incompatible type/key size (%s/%d vs %s/%d); skipping BTF target",
						def.mapName, pinned.typ, pinned.keySize, mapSpec.Type, mapSpec.KeySize)
					continue
				}
				if pinned.btfSpec != nil {
					target, err = extractStructSpec(pinned.btfSpec, def.structName)
					if err != nil && !errors.Is(err, btf.ErrNotFound) {
						return fmt.Errorf("extracting BTF type %q for pinned map %q: %w", def.structName, def.mapName, err)
					}
					if target != nil {
						mapSpec.ValueSize = pinned.valueSize
					} else {
						log.Debugf("pinned GPU bridge map %q BTF lacks struct %q; falling back to gadget object BTF",
							def.mapName, def.structName)
					}
				} else {
					log.Debugf("pinned GPU bridge map %q has no BTF; falling back to gadget object BTF", def.mapName)
				}
			case errors.Is(err, os.ErrNotExist):
				log.Debugf("GPU bridge map %q not pinned; falling back to gadget object BTF", def.mapName)
			default:
				return fmt.Errorf("loading pinned GPU bridge map %q: %w", def.mapName, err)
			}
		}

		if target == nil && spec.Types != nil {
			var err error
			target, err = extractStructSpec(spec.Types, def.structName)
			if err != nil && !errors.Is(err, btf.ErrNotFound) {
				return fmt.Errorf("extracting gadget BTF type %q for map %q: %w", def.structName, def.mapName, err)
			}
		}

		if target != nil {
			opts.Programs.ExtraRelocationTargets = append(opts.Programs.ExtraRelocationTargets, target)
		}
	}

	return nil
}

func extractStructSpec(src *btf.Spec, name string) (*btf.Spec, error) {
	if src == nil {
		return nil, btf.ErrNotFound
	}
	var st *btf.Struct
	if err := src.TypeByName(name, &st); err != nil {
		return nil, err
	}
	b, err := btf.NewBuilder([]btf.Type{st}, nil)
	if err != nil {
		return nil, err
	}
	return b.Spec()
}
