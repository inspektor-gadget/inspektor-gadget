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

package common

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/config"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-service/api"
)

type staticCatalog []*api.CatalogGadget

func (s staticCatalog) GetCatalog(context.Context) ([]*api.CatalogGadget, error) {
	return s, nil
}

func runCatalogList(t *testing.T, lister CatalogLister, args ...string) (string, string) {
	t.Helper()
	root := &cobra.Command{Use: "test"}
	AddCatalogCommands(root, lister)
	var stdout, stderr strings.Builder
	root.SetOut(&stdout)
	root.SetErr(&stderr)
	root.SetArgs(append([]string{"catalog", "list"}, args...))
	require.NoError(t, root.Execute())
	return stdout.String(), stderr.String()
}

// Not parallel: it replaces the global config.Config.
func TestLocalCatalogListCommand(t *testing.T) {
	oldConfig := config.Config
	t.Cleanup(func() { config.Config = oldConfig })
	configFile := filepath.Join(t.TempDir(), "config.yaml")

	config.Config = config.NewWithPath(configFile)
	require.NoError(t, config.Config.ReadConfig(strings.NewReader(`
catalog:
  - gadget: trace_open
    tags: [file]
  - gadget: registry.example.com/custom:v1
    description: Custom gadget
    tags: [file, custom]
  - gadget: trace_dns
    tags: [network]
`)))

	stdout, stderr := runCatalogList(t, LocalCatalog{}, "--tags", "file")
	assert.Empty(t, stderr)
	lines := strings.Split(strings.TrimSpace(stdout), "\n")
	require.Len(t, lines, 3)
	assert.Regexp(t, `^registry\.example\.com/custom:v1 +file,custom +Custom gadget`, lines[1])
	assert.Regexp(t, `^trace_open +file`, lines[2])

	stdout, stderr = runCatalogList(t, LocalCatalog{}, "--tags", "file,network")
	assert.Empty(t, stdout)
	assert.Equal(t, "No gadgets in the catalog match all tags: file,network\n", stderr)

	stdout, stderr = runCatalogList(t, LocalCatalog{}, "CUSTOM", "--tags", "file")
	assert.Empty(t, stderr)
	lines = strings.Split(strings.TrimSpace(stdout), "\n")
	require.Len(t, lines, 2)
	assert.Regexp(t, `^registry\.example\.com/custom:v1 `, lines[1])

	stdout, stderr = runCatalogList(t, LocalCatalog{}, "nothing", "--tags", "file")
	assert.Empty(t, stdout)
	assert.Equal(t, "No gadgets in the catalog match \"nothing\" and all tags: file\n", stderr)

	config.Config = config.NewWithPath(configFile)
	stdout, stderr = runCatalogList(t, LocalCatalog{})
	assert.Empty(t, stdout)
	assert.Equal(t, `No catalog configured. Add entries under the "catalog" key in `+configFile+".\n", stderr)
}

func TestRemoteEmptyCatalogHint(t *testing.T) {
	t.Parallel()

	stdout, stderr := runCatalogList(t, staticCatalog(nil))
	assert.Empty(t, stdout)
	assert.Equal(t, remoteEmptyCatalogHint+"\n", stderr)
}

func TestCatalogTableShowsFullReference(t *testing.T) {
	t.Parallel()

	const ref = "registry.example.com/gadgets/trace_open:v1"
	var out strings.Builder
	require.NoError(t, writeCatalogTable(&out, []*api.CatalogGadget{{Gadget: ref}}))
	require.Contains(t, out.String(), ref)
}

func TestFilterCatalogByTags(t *testing.T) {
	t.Parallel()

	gadgets := []*api.CatalogGadget{
		{Gadget: "trace_open", Tags: []string{"file", "trace"}},
		{Gadget: "trace_dns", Tags: []string{"network", "dns", "trace"}},
		{Gadget: "top_file", Tags: []string{"file", "top"}},
		{Gadget: "no_tags"},
	}

	tests := []struct {
		name      string
		tags      []string
		wantNames []string
	}{
		{
			name:      "no filter returns all",
			tags:      nil,
			wantNames: []string{"trace_open", "trace_dns", "top_file", "no_tags"},
		},
		{
			name:      "single tag",
			tags:      []string{"file"},
			wantNames: []string{"trace_open", "top_file"},
		},
		{
			name:      "all tags must match",
			tags:      []string{"file", "trace"},
			wantNames: []string{"trace_open"},
		},
		{
			name:      "unknown tag matches nothing",
			tags:      []string{"does-not-exist"},
			wantNames: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got := filterCatalogByTags(gadgets, tt.tags)
			var gotNames []string
			for _, g := range got {
				gotNames = append(gotNames, g.Gadget)
			}
			assert.Equal(t, tt.wantNames, gotNames)
		})
	}
}

func TestFilterCatalogByQuery(t *testing.T) {
	t.Parallel()

	gadgets := []*api.CatalogGadget{
		{Gadget: "trace_dns", Description: "Trace DNS requests", Tags: []string{"network"}},
		{Gadget: "trace_tcpretrans", Description: "Trace TCP retransmissions", Tags: []string{"tcp"}},
		{Gadget: "profile_tcprtt", Tags: []string{"latency"}},
	}

	tests := []struct {
		name      string
		query     string
		wantNames []string
	}{
		{name: "empty query returns all", query: " ", wantNames: []string{"trace_dns", "trace_tcpretrans", "profile_tcprtt"}},
		{name: "matches name", query: "dns", wantNames: []string{"trace_dns"}},
		{name: "matches description ignoring case", query: "RETRANS", wantNames: []string{"trace_tcpretrans"}},
		{name: "matches tag substring", query: "laten", wantNames: []string{"profile_tcprtt"}},
		{name: "matches across fields", query: "tcp", wantNames: []string{"trace_tcpretrans", "profile_tcprtt"}},
		{name: "no match", query: "gpu", wantNames: nil},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var gotNames []string
			for _, g := range filterCatalogByQuery(gadgets, tt.query) {
				gotNames = append(gotNames, g.GetGadget())
			}
			assert.Equal(t, tt.wantNames, gotNames)
		})
	}
}
