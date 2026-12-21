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

package grpcruntime

import (
	"context"
	"fmt"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-service/api"
)

// GetCatalog returns the server-side curated catalog of gadgets, filtered by
// the server according to req. The catalog is shared across the deployment,
// so only one target is queried.
func (r *Runtime) GetCatalog(ctx context.Context, req *api.GetCatalogRequest) (*api.GetCatalogResponse, error) {
	timeout := time.Second * time.Duration(r.globalParams.Get(ParamConnectionTimeout).AsUint16())
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	conn, err := r.getConnToRandomTarget(ctx, r.ParamDescs().ToParams())
	if err != nil {
		return nil, fmt.Errorf("connecting to gadget service: %w", err)
	}
	defer conn.Close()

	res, err := api.NewGadgetCatalogManagerClient(conn).GetCatalog(ctx, req)
	if status.Code(err) == codes.Unimplemented {
		return nil, fmt.Errorf("the server does not support gadget catalog discovery: %w", err)
	}
	if err != nil {
		return nil, fmt.Errorf("getting catalog: %w", err)
	}
	return res, nil
}
