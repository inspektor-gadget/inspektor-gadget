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

// Package catalog contains the types and helpers used to expose a server-side
// curated list ("catalog") of gadgets to clients for discovery purposes.
package catalog

import (
	"context"
	"fmt"

	"github.com/distribution/reference"
	"github.com/go-viper/mapstructure/v2"
	"github.com/spf13/viper"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/config/gadgettracermanagerconfig"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-service/api"
)

// Provider lists gadgets from a server-side source.
type Provider interface {
	List(context.Context) ([]Entry, error)
}

// Entry describes a gadget that clients can discover.
type Entry struct {
	// Gadget is the short name / image reference of the gadget (e.g. trace_open).
	Gadget string `mapstructure:"gadget" yaml:"gadget"`

	// Description is a short description of what the gadget does.
	Description string `mapstructure:"description" yaml:"description"`

	// Tags can hold multiple opaque strings so that users can more easily find
	// gadgets in the catalog.
	Tags []string `mapstructure:"tags" yaml:"tags"`
}

// ToAPI converts catalog entries to their gRPC representation.
func ToAPI(entries []Entry) []*api.CatalogGadget {
	gadgets := make([]*api.CatalogGadget, 0, len(entries))
	for _, entry := range entries {
		gadgets = append(gadgets, &api.CatalogGadget{
			Gadget:      entry.Gadget,
			Description: entry.Description,
			Tags:        entry.Tags,
		})
	}
	return gadgets
}

type configProvider struct {
	cfg *viper.Viper
}

// NewConfigProvider reads catalog entries from the daemon configuration.
func NewConfigProvider(cfg *viper.Viper) Provider {
	return &configProvider{cfg: cfg}
}

func (p *configProvider) List(_ context.Context) ([]Entry, error) {
	if p.cfg == nil {
		return nil, nil
	}
	defaults, err := p.readEntries(gadgettracermanagerconfig.DefaultCatalog)
	if err != nil {
		return nil, err
	}
	custom, err := p.readEntries(gadgettracermanagerconfig.Catalog)
	if err != nil {
		return nil, err
	}

	var entries []Entry
	index := make(map[string]int, len(defaults)+len(custom))
	for _, list := range [][]Entry{defaults, custom} {
		for _, entry := range list {
			if i, ok := index[entry.Gadget]; ok {
				entries[i] = entry
				continue
			}
			index[entry.Gadget] = len(entries)
			entries = append(entries, entry)
		}
	}
	return entries, nil
}

func (p *configProvider) readEntries(key string) ([]Entry, error) {
	if !p.cfg.IsSet(key) {
		return nil, nil
	}

	var entries []Entry
	if err := p.cfg.UnmarshalKey(key, &entries, func(dc *mapstructure.DecoderConfig) {
		dc.WeaklyTypedInput = false
		dc.ErrorUnused = true
		dc.DecodeHook = nil
	}); err != nil {
		return nil, fmt.Errorf("unmarshalling %q: %w", key, err)
	}
	for i, entry := range entries {
		if _, err := reference.Parse(entry.Gadget); err != nil {
			return nil, fmt.Errorf("%s entry %d: invalid gadget reference %q: %w", key, i+1, entry.Gadget, err)
		}
	}
	return entries, nil
}
