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

package gadgetservice

import (
	"net"
	"strings"
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-service/api"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-service/catalog"
	grpcruntime "github.com/inspektor-gadget/inspektor-gadget/pkg/runtime/grpc"
)

func TestCatalogRPC(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		config      string
		legacy      bool
		code        codes.Code
		errorText   string
		req         *api.GetCatalogRequest
		wantGadgets []string
		wantTotal   uint32
	}{
		{
			name:        "configured catalog",
			config:      "catalog: [{gadget: trace_open}, {gadget: trace_dns, description: DNS lookups, tags: [dns]}]",
			wantGadgets: []string{"trace_open", "trace_dns"},
			wantTotal:   2,
		},
		{
			name:        "filtered on the server",
			config:      "catalog: [{gadget: trace_open}, {gadget: trace_dns, description: DNS lookups, tags: [dns]}]",
			req:         &api.GetCatalogRequest{Query: "LOOKUP", Tags: []string{"DNS"}},
			wantGadgets: []string{"trace_dns"},
			wantTotal:   2,
		},
		{
			name: "empty catalog",
		},
		{
			name:      "invalid configuration",
			config:    "catalog: [{description: missing reference}]",
			code:      codes.Internal,
			errorText: "invalid gadget reference",
		},
		{
			name:      "older server",
			legacy:    true,
			code:      codes.Unimplemented,
			errorText: "the server does not support gadget catalog discovery",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			listener, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			t.Cleanup(func() { listener.Close() })
			server := grpc.NewServer()
			if !tt.legacy {
				cfg := viper.New()
				cfg.SetConfigType("yaml")
				require.NoError(t, cfg.ReadConfig(strings.NewReader(tt.config)))
				api.RegisterGadgetCatalogManagerServer(server, &catalogService{provider: catalog.NewConfigProvider(cfg)})
			}
			done := make(chan error, 1)
			go func() { done <- server.Serve(listener) }()
			t.Cleanup(func() {
				server.Stop()
				require.NoError(t, <-done)
			})

			runtime := grpcruntime.New()
			params := runtime.GlobalParamDescs().ToParams()
			require.NoError(t, params.Set(grpcruntime.ParamRemoteAddress, "tcp://"+listener.Addr().String()))
			require.NoError(t, runtime.Init(params))

			req := tt.req
			if req == nil {
				req = &api.GetCatalogRequest{}
			}
			res, err := runtime.GetCatalog(t.Context(), req)
			require.Equal(t, tt.code, status.Code(err))
			if tt.errorText != "" {
				require.ErrorContains(t, err, tt.errorText)
				return
			}
			require.Equal(t, tt.wantTotal, res.GetTotal())
			var names []string
			for _, gadget := range res.GetGadgets() {
				names = append(names, gadget.GetGadget())
				if gadget.GetGadget() == "trace_dns" {
					require.Equal(t, "DNS lookups", gadget.GetDescription())
					require.Equal(t, []string{"dns"}, gadget.GetTags())
				}
			}
			require.Equal(t, tt.wantGadgets, names)
		})
	}
}
