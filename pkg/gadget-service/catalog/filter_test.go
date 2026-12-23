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
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-service/api"
)

func TestFilter(t *testing.T) {
	t.Parallel()

	gadgets := []*api.CatalogGadget{
		{Gadget: "trace_dns", Description: "Trace DNS requests", Tags: []string{"network", "dns"}},
		{Gadget: "trace_tcpretrans", Description: "Trace TCP retransmissions", Tags: []string{"network", "TCP"}},
		{Gadget: "profile_tcprtt", Tags: []string{"latency"}},
		{Gadget: "no_tags"},
	}

	tests := []struct {
		name      string
		query     string
		tags      []string
		wantNames []string
	}{
		{name: "no filters returns all", query: " ", tags: []string{" "}, wantNames: []string{"trace_dns", "trace_tcpretrans", "profile_tcprtt", "no_tags"}},
		{name: "query matches name", query: "dns", wantNames: []string{"trace_dns"}},
		{name: "query matches description ignoring case", query: "RETRANS", wantNames: []string{"trace_tcpretrans"}},
		{name: "query matches tag substring", query: "laten", wantNames: []string{"profile_tcprtt"}},
		{name: "query matches across fields", query: "tcp", wantNames: []string{"trace_tcpretrans", "profile_tcprtt"}},
		{name: "single tag", tags: []string{"network"}, wantNames: []string{"trace_dns", "trace_tcpretrans"}},
		{name: "all tags must match", tags: []string{"network", "dns"}, wantNames: []string{"trace_dns"}},
		{name: "tags ignore case and spaces", tags: []string{" tcp", "NETWORK"}, wantNames: []string{"trace_tcpretrans"}},
		{name: "tags match exactly, not as substrings", tags: []string{"net"}, wantNames: []string{}},
		{name: "query and tags combined", query: "trace", tags: []string{"dns"}, wantNames: []string{"trace_dns"}},
		{name: "no match", query: "gpu", wantNames: []string{}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			gotNames := []string{}
			for _, g := range Filter(gadgets, tt.query, tt.tags) {
				gotNames = append(gotNames, g.GetGadget())
			}
			assert.Equal(t, tt.wantNames, gotNames)
		})
	}
}

func TestResponseReportsTotalBeforeFiltering(t *testing.T) {
	t.Parallel()

	entries := []Entry{{Gadget: "trace_dns"}, {Gadget: "trace_open"}}
	res := Response(entries, &api.GetCatalogRequest{Query: "dns"})
	assert.Equal(t, uint32(2), res.GetTotal())
	assert.Len(t, res.GetGadgets(), 1)

	res = Response(nil, &api.GetCatalogRequest{})
	assert.Zero(t, res.GetTotal())
	assert.Empty(t, res.GetGadgets())
}
