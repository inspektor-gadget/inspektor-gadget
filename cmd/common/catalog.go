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
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/columns"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/columns/ellipsis"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/columns/formatter/textcolumns"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/config"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-service/api"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-service/catalog"
)

type catalogGadget struct {
	cg *api.CatalogGadget
}

// CatalogLister returns the gadgets that a client can discover.
type CatalogLister interface {
	GetCatalog(context.Context) ([]*api.CatalogGadget, error)
}

// emptyCatalogHinter lets a lister explain where an empty catalog comes from.
type emptyCatalogHinter interface {
	EmptyCatalogHint() string
}

// LocalCatalog lists the catalog from the local configuration file.
type LocalCatalog struct{}

func (LocalCatalog) GetCatalog(ctx context.Context) ([]*api.CatalogGadget, error) {
	// Read config.Config at run time because --config replaces it after startup.
	entries, err := catalog.NewConfigProvider(config.Config).List(ctx)
	if err != nil {
		return nil, fmt.Errorf("reading catalog from config: %w", err)
	}
	return catalog.ToAPI(entries), nil
}

func (LocalCatalog) EmptyCatalogHint() string {
	return fmt.Sprintf("No catalog configured. Add entries under the \"catalog\" key in %s.",
		config.Config.ConfigFileUsed())
}

const remoteEmptyCatalogHint = "No catalog configured on the server. Add entries under the \"catalog\" key in its configuration."

// AddCatalogCommands adds the `catalog` command group, which lets clients
// discover a curated list of gadgets. It is discovery-only; use the regular
// run/attach commands to actually run a gadget.
func AddCatalogCommands(rootCmd *cobra.Command, lister CatalogLister) {
	catalogCmd := &cobra.Command{
		Use:          "catalog",
		Short:        "Discover gadgets in the catalog",
		SilenceUsage: true,
	}

	var tags []string

	listCmd := &cobra.Command{
		Use:     "list [QUERY]",
		Aliases: []string{"l", "ls"},
		Short:   "List gadgets available in the catalog",
		Long: `List gadgets available in the catalog.

If QUERY is given, only show gadgets whose name, description or tags contain
it (case-insensitive).`,
		Example: fmt.Sprintf(`  # Search for DNS-related gadgets
  %[1]s catalog list dns

  # Combine a search with tags
  %[1]s catalog list latency --tags network`, rootCmd.CommandPath()),
		Args:         cobra.MaximumNArgs(1),
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			var query string
			if len(args) == 1 {
				query = args[0]
			}
			gadgets, err := lister.GetCatalog(cmd.Context())
			if err != nil {
				return err
			}
			if len(gadgets) == 0 {
				hint := remoteEmptyCatalogHint
				if h, ok := lister.(emptyCatalogHinter); ok {
					hint = h.EmptyCatalogHint()
				}
				fmt.Fprintln(cmd.ErrOrStderr(), hint)
				return nil
			}
			gadgets = filterCatalogByQuery(filterCatalogByTags(gadgets, tags), query)
			if len(gadgets) == 0 {
				fmt.Fprintln(cmd.ErrOrStderr(), noCatalogMatch(query, tags))
				return nil
			}
			slices.SortFunc(gadgets, func(a, b *api.CatalogGadget) int {
				return strings.Compare(a.GetGadget(), b.GetGadget())
			})
			return writeCatalogTable(cmd.OutOrStdout(), gadgets)
		},
	}
	listCmd.Flags().StringSliceVar(&tags, "tags", nil,
		"Only show gadgets that have all of the given tags (comma-separated)")
	catalogCmd.AddCommand(listCmd)

	rootCmd.AddCommand(catalogCmd)
}

func writeCatalogTable(out io.Writer, gadgets []*api.CatalogGadget) error {
	cols := columns.MustCreateColumns[catalogGadget]()
	cols.MustAddColumn(columns.Attributes{
		Name:         "Gadget",
		Visible:      true,
		EllipsisType: ellipsis.End,
		Order:        10,
	}, func(g *catalogGadget) any {
		return g.cg.GetGadget()
	})
	cols.MustAddColumn(columns.Attributes{
		Name:         "Tags",
		Visible:      true,
		EllipsisType: ellipsis.End,
		Order:        20,
	}, func(g *catalogGadget) any {
		return strings.Join(g.cg.GetTags(), ",")
	})
	cols.MustAddColumn(columns.Attributes{
		Name:         "Description",
		Visible:      true,
		EllipsisType: ellipsis.End,
		Order:        30,
	}, func(g *catalogGadget) any {
		return g.cg.GetDescription()
	})

	entries := make([]*catalogGadget, 0, len(gadgets))
	for _, gadget := range gadgets {
		entries = append(entries, &catalogGadget{cg: gadget})
	}
	formatter := textcolumns.NewFormatter(cols.GetColumnMap(), textcolumns.WithAutoScale(false))
	// Keep full gadget references copyable, even on a narrow terminal.
	formatter.AdjustWidthsToContent(entries, true, 0, false)
	if err := formatter.WriteTable(out, entries); err != nil {
		return fmt.Errorf("writing catalog: %w", err)
	}
	return nil
}

// filterCatalogByTags returns the gadgets that contain all of the requested
// tags. When no tags are requested, all gadgets are returned.
func filterCatalogByTags(gadgets []*api.CatalogGadget, tags []string) []*api.CatalogGadget {
	if len(tags) == 0 {
		return gadgets
	}

	filtered := make([]*api.CatalogGadget, 0, len(gadgets))
	for _, gadget := range gadgets {
		if hasAllTags(gadget.GetTags(), tags) {
			filtered = append(filtered, gadget)
		}
	}
	return filtered
}

func hasAllTags(gadgetTags, wantTags []string) bool {
	for _, want := range wantTags {
		if !slices.Contains(gadgetTags, want) {
			return false
		}
	}
	return true
}

// filterCatalogByQuery returns the gadgets whose name, description or tags
// contain query, ignoring case. An empty query returns all gadgets.
func filterCatalogByQuery(gadgets []*api.CatalogGadget, query string) []*api.CatalogGadget {
	query = strings.ToLower(strings.TrimSpace(query))
	if query == "" {
		return gadgets
	}

	contains := func(s string) bool { return strings.Contains(strings.ToLower(s), query) }
	filtered := make([]*api.CatalogGadget, 0, len(gadgets))
	for _, gadget := range gadgets {
		if contains(gadget.GetGadget()) || contains(gadget.GetDescription()) ||
			slices.ContainsFunc(gadget.GetTags(), contains) {
			filtered = append(filtered, gadget)
		}
	}
	return filtered
}

func noCatalogMatch(query string, tags []string) string {
	var criteria []string
	if strings.TrimSpace(query) != "" {
		criteria = append(criteria, fmt.Sprintf("%q", query))
	}
	if len(tags) > 0 {
		criteria = append(criteria, "all tags: "+strings.Join(tags, ","))
	}
	return "No gadgets in the catalog match " + strings.Join(criteria, " and ")
}
