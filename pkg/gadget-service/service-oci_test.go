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
	"testing"
	"testing/synctest"

	"github.com/stretchr/testify/require"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-service/api"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/logger"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/runtime/local"
)

type runTestStream struct {
	api.GadgetManager_RunGadgetServer
	ctx      context.Context
	requests chan *api.GadgetControlRequest
	sends    chan uint32
	release  chan struct{}
}

func (s *runTestStream) Context() context.Context {
	return s.ctx
}

func (s *runTestStream) Recv() (*api.GadgetControlRequest, error) {
	select {
	case req := <-s.requests:
		return req, nil
	case <-s.ctx.Done():
		return nil, s.ctx.Err()
	}
}

func (s *runTestStream) Send(event *api.GadgetEvent) error {
	s.sends <- event.Type
	if event.Type == api.EventTypeGadgetInfo {
		select {
		case <-s.release:
		case <-s.ctx.Done():
			return s.ctx.Err()
		}
	}
	return nil
}

func TestRunGadgetStreamStartup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		svc := NewService(logger.DefaultLogger())
		svc.runtime = local.New()
		svc.operators = nil
		svc.SetEventBufferLength(32)
		stream := &runTestStream{
			ctx:      ctx,
			requests: make(chan *api.GadgetControlRequest, 1),
			sends:    make(chan uint32, 32),
			release:  make(chan struct{}),
		}
		stream.requests <- &api.GadgetControlRequest{
			Event: &api.GadgetControlRequest_RunRequest{
				RunRequest: &api.GadgetRunRequest{
					Version:     api.VersionGadgetRunProtocol,
					LogLevel:    uint32(logger.DebugLevel),
					ParamValues: api.ParamValues{"test": "queue a startup log"},
				},
			},
		}
		result := make(chan error, 1)
		go func() { result <- svc.RunGadget(stream) }()

		// No queued event should reach Send while the metadata send is blocked.
		synctest.Wait()
		require.Len(t, stream.sends, 1)
		require.Equal(t, uint32(api.EventTypeGadgetInfo), <-stream.sends)
		close(stream.release)

		synctest.Wait()
		require.NotEmpty(t, stream.sends)
		require.Equal(t, uint32(logger.DebugLevel)<<api.EventLogShift, <-stream.sends)

		stream.requests <- &api.GadgetControlRequest{
			Event: &api.GadgetControlRequest_StopRequest{StopRequest: &api.GadgetStopRequest{}},
		}
		synctest.Wait()
		select {
		case err := <-result:
			require.NoError(t, err)
		default:
			t.Fatal("run did not stop after the stop request")
		}
	})
}
