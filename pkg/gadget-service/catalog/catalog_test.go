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

package catalog

import (
	"bytes"
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestConfigProvider(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		yaml    string
		nilCfg  bool
		want    []Entry
		wantErr bool
	}{
		{
			name:   "nil config",
			nilCfg: true,
			want:   nil,
		},
		{
			name: "unset catalog",
			yaml: "events-buffer-length: 16384\n",
			want: nil,
		},
		{
			name: "empty catalog",
			yaml: "catalog: []\n",
		},
		{
			name: "default catalog without custom entries",
			yaml: "default-catalog: [{gadget: trace_open}]\ncatalog: []\n",
			want: []Entry{{Gadget: "trace_open"}},
		},
		{
			name: "custom entries extend defaults and replace matching entries",
			yaml: `
default-catalog:
  - gadget: trace_open
  - gadget: trace_dns
    description: Official DNS entry
    tags: [network, dns]
catalog:
  - gadget: trace_dns
    description: Custom DNS entry
    tags: [custom]
  - gadget: registry.example.com/gadgets/custom-trace:v1
`,
			want: []Entry{
				{Gadget: "trace_open"},
				{Gadget: "trace_dns", Description: "Custom DNS entry", Tags: []string{"custom"}},
				{Gadget: "registry.example.com/gadgets/custom-trace:v1"},
			},
		},
		{
			name: "custom catalog with defaults disabled",
			yaml: `
default-catalog: []
catalog:
  - gadget: trace_open
    description: Trace open() system calls
    tags:
      - file
      - trace
`,
			want: []Entry{
				{
					Gadget:      "trace_open",
					Description: "Trace open() system calls",
					Tags:        []string{"file", "trace"},
				},
			},
		},
		{
			name: "multiple entries with minimal fields",
			yaml: `
catalog:
  - gadget: trace_open
  - gadget: trace_exec
    description: Trace new processes
`,
			want: []Entry{
				{Gadget: "trace_open"},
				{Gadget: "trace_exec", Description: "Trace new processes"},
			},
		},
		{
			name:    "missing gadget reference",
			yaml:    "catalog: [{description: missing}]\n",
			wantErr: true,
		},
		{
			name:    "bad gadget reference",
			yaml:    "catalog: [{gadget: 'not an image'}]\n",
			wantErr: true,
		},
		{
			name:    "bad default entry is not silently discarded",
			yaml:    "default-catalog: [{gadget: 'not an image'}]\ncatalog: [{gadget: trace_open}]\n",
			wantErr: true,
		},
		{
			name:    "wrong type for tags",
			yaml:    "catalog: [{gadget: trace_open, tags: network}]\n",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var cfg *viper.Viper
			if !tt.nilCfg {
				cfg = viper.New()
				cfg.SetConfigType("yaml")
				require.NoError(t, cfg.ReadConfig(bytes.NewBufferString(tt.yaml)))
			}

			got, err := NewConfigProvider(cfg).List(t.Context())
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}
