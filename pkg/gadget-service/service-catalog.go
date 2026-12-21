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
	"context"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-service/api"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-service/catalog"
)

type catalogService struct {
	api.UnimplementedGadgetCatalogManagerServer
	provider catalog.Provider
}

func (s *catalogService) GetCatalog(ctx context.Context, _ *api.GetCatalogRequest) (*api.GetCatalogResponse, error) {
	entries, err := s.provider.List(ctx)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "listing catalog: %v", err)
	}
	return &api.GetCatalogResponse{Gadgets: catalog.ToAPI(entries)}, nil
}
