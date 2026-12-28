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
	"slices"
	"strings"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-service/api"
)

// Response builds the reply to req from the full list of catalog entries.
// Every client gets the same results because filtering happens here.
func Response(entries []Entry, req *api.GetCatalogRequest) *api.GetCatalogResponse {
	return &api.GetCatalogResponse{
		Gadgets: Filter(ToAPI(entries), req.GetQuery(), req.GetTags()),
		Total:   uint32(len(entries)),
	}
}

// Filter returns the gadgets that match query and have all of tags.
// query matches the gadget reference, description or any tag as a substring;
// tags must match exactly. Both ignore case, and empty filters match everything.
func Filter(gadgets []*api.CatalogGadget, query string, tags []string) []*api.CatalogGadget {
	query = strings.ToLower(strings.TrimSpace(query))
	var wantTags []string
	for _, tag := range tags {
		if tag = strings.ToLower(strings.TrimSpace(tag)); tag != "" {
			wantTags = append(wantTags, tag)
		}
	}
	if query == "" && len(wantTags) == 0 {
		return gadgets
	}

	filtered := make([]*api.CatalogGadget, 0, len(gadgets))
	for _, gadget := range gadgets {
		if matchesQuery(gadget, query) && hasAllTags(gadget.GetTags(), wantTags) {
			filtered = append(filtered, gadget)
		}
	}
	return filtered
}

func matchesQuery(gadget *api.CatalogGadget, query string) bool {
	contains := func(s string) bool { return strings.Contains(strings.ToLower(s), query) }
	return query == "" || contains(gadget.GetGadget()) || contains(gadget.GetDescription()) ||
		slices.ContainsFunc(gadget.GetTags(), contains)
}

func hasAllTags(gadgetTags, wantTags []string) bool {
	for _, want := range wantTags {
		if !slices.ContainsFunc(gadgetTags, func(tag string) bool { return strings.EqualFold(tag, want) }) {
			return false
		}
	}
	return true
}
