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

// emptyCatalog is a remote lister whose server has no catalog configured.
type emptyCatalog struct{}

func (emptyCatalog) GetCatalog(context.Context, *api.GetCatalogRequest) (*api.GetCatalogResponse, error) {
	return &api.GetCatalogResponse{}, nil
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

	stdout, stderr = runCatalogList(t, LocalCatalog{}, "CUSTOM", "--tags", "FILE")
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

	stdout, stderr := runCatalogList(t, emptyCatalog{})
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
