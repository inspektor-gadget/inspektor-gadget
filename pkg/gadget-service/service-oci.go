// Copyright 2024-2025 The Inspektor Gadget authors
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
	"errors"
	"fmt"
	"sync"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/protobuf/proto"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/datasource"
	gadgetcontext "github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-context"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-service/api"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-service/auth"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/logger"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators"
	kubemanagerpolicy "github.com/inspektor-gadget/inspektor-gadget/pkg/operators/kubemanager/policy"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators/simple"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/params"
)

func (s *Service) initOperators() error {
	for op, globalParams := range s.operators {
		err := op.Init(globalParams)
		if err != nil {
			return fmt.Errorf("initializing operator %s: %w", op.Name(), err)
		}
	}
	return nil
}

func (s *Service) GetOperatorMap() map[operators.DataOperator]*params.Params {
	return s.operators
}

// recordImageMetric increments ctr using the image name as attribute. It must
// only be called after the image has been admitted, as image names are
// caller-controlled and every distinct value is retained by the metrics SDK.
func (s *Service) recordImageMetric(ctr metric.Int64Counter, imageName string) {
	metricAttribs := attribute.NewSet(
		attribute.KeyValue{Key: "gadget_image", Value: attribute.StringValue(imageName)},
	)
	ctr.Add(context.Background(), 1, metric.WithAttributeSet(metricAttribs))
}

func (s *Service) GetGadgetInfo(ctx context.Context, req *api.GetGadgetInfoRequest) (*api.GetGadgetInfoResponse, error) {
	if req.Version != api.VersionGadgetInfo {
		return nil, fmt.Errorf("expected version to be %d, got %d", api.VersionGadgetInfo, req.Version)
	}

	p, ok := peer.FromContext(ctx)
	if ok && p.AuthInfo != nil {
		tlsInfo, ok := p.AuthInfo.(credentials.TLSInfo)
		if !ok {
			return nil, fmt.Errorf("authentication information is not TLS: %v", p.AuthInfo)
		}

		subject := tlsInfo.State.VerifiedChains[0][0].Subject
		s.logger.Infof("[%s] GetGadgetInfo(%q)", subject, req.ImageName)
	}

	if req.Flags&api.GadgetInfoRequestFlagUseInstance != 0 {
		if s.instanceMgr == nil {
			return nil, fmt.Errorf("instance manager not initialized")
		}
		gi := s.instanceMgr.LookupInstance(req.ImageName)
		if gi == nil {
			return nil, fmt.Errorf("instance %s not found", req.ImageName)
		}
		if err := kubemanagerpolicy.AuthorizeParamValues(ctx, gi.ParamValues()); err != nil {
			return nil, err
		}
		gadgetInfo, err := gi.GadgetInfo()
		if err != nil {
			return nil, err
		}
		s.recordImageMetric(s.ctrGetGadgetInfo, req.ImageName)
		return &api.GetGadgetInfoResponse{GadgetInfo: gadgetInfo}, nil
	}

	// Get all available operators
	ops := make([]operators.DataOperator, 0)
	for op := range s.operators {
		ops = append(ops, op)
	}

	// Image metadata is not namespace-scoped, and final namespace parameters are
	// unavailable while the client discovers the gadget's parameters.
	gadgetCtx := gadgetcontext.New(
		auth.WithoutPolicyScope(ctx),
		req.ImageName,
		gadgetcontext.WithDataOperators(ops...),
		gadgetcontext.WithAsRemoteCall(true),
		gadgetcontext.IncludeExtraInfo(req.RequestExtraInfo),
	)

	gi, err := s.runtime.GetGadgetInfo(gadgetCtx, s.runtime.ParamDescs().ToParams(), req.ParamValues)
	if err != nil {
		return nil, fmt.Errorf("getting gadget info: %w", err)
	}
	s.recordImageMetric(s.ctrGetGadgetInfo, req.ImageName)
	return &api.GetGadgetInfoResponse{GadgetInfo: gi}, nil
}

func (s *Service) RunGadget(runGadget api.GadgetManager_RunGadgetServer) error {
	ctrl, err := runGadget.Recv()
	if err != nil {
		return err
	}

	attachRequest := ctrl.GetAttachRequest()
	if attachRequest != nil {
		if attachRequest.Version != api.VersionGadgetRunProtocol {
			return fmt.Errorf("expected version to be %d, got %d", api.VersionGadgetRunProtocol, attachRequest.Version)
		}
		if s.instanceMgr == nil {
			return errors.New("instance manager not initialized")
		}
		gi := s.instanceMgr.LookupInstance(attachRequest.Id)
		if gi == nil {
			return fmt.Errorf("instance %s not found", attachRequest.Id)
		}
		if err := kubemanagerpolicy.AuthorizeParamValues(runGadget.Context(), gi.ParamValues()); err != nil {
			return err
		}

		s.ctrAttachGadget.Add(context.Background(), 1)
		return s.instanceMgr.AttachToGadgetInstance(attachRequest.Id, runGadget)
	}

	ociRequest := ctrl.GetRunRequest()
	if ociRequest == nil {
		return fmt.Errorf("expected first control message to be gadget run request")
	}

	p, ok := peer.FromContext(runGadget.Context())
	if ok && p.AuthInfo != nil {
		tlsInfo, ok := p.AuthInfo.(credentials.TLSInfo)
		if !ok {
			return fmt.Errorf("authentication information are not TLS: %v", p.AuthInfo)
		}

		subject := tlsInfo.State.VerifiedChains[0][0].Subject
		s.logger.Infof("[%s] RunGadget(%q)", subject, ociRequest.ImageName)
	}

	if ociRequest.Version != api.VersionGadgetRunProtocol {
		return fmt.Errorf("expected version to be %d, got %d", api.VersionGadgetRunProtocol, ociRequest.Version)
	}

	// Create payload buffer
	outputBuffer := make(chan *api.GadgetEvent, s.eventBufferLength)

	// Create a new logger that logs to gRPC and falls back to the standard logger when it failed to send the message
	logger := logger.NewFromGenericLogger(&Logger{
		send: func(event *api.GadgetEvent) error {
			select {
			case outputBuffer <- event:
			default:
				return fmt.Errorf("output buffer full")
			}
			return nil
		},
		level:          logger.Level(ociRequest.LogLevel),
		fallbackLogger: s.logger,
	})

	for k, v := range ociRequest.ParamValues {
		logger.Debugf("param %s: %s", k, v)
	}

	done := make(chan bool)
	var pump sync.WaitGroup
	defer func() {
		close(done)
		// Wait for the message pump below to return before leaving the handler.
		// gRPC writes the RPC status as soon as the handler returns and the
		// stream must not be used afterwards, so letting the pump outlive us
		// would race its Send() against that status. This does not flush
		// outputBuffer: the pump may see done first. If the client stops
		// reading, Send() and therefore this wait block until it reads again
		// or cancels the stream.
		pump.Wait()
	}()

	// Build a simple operator that subscribes to all events and forwards them
	svc := simple.New("svc",
		simple.WithPriority(50000),
		simple.OnInit(func(gadgetCtx operators.GadgetContext) error {
			log := gadgetCtx.Logger()

			s.recordImageMetric(s.ctrRunGadget, ociRequest.ImageName)

			go func() {
				// Receive control messages
				for {
					msg, err := runGadget.Recv()
					if err != nil {
						s.logger.Warnf("error on connection: %v", err)
						gadgetCtx.Cancel()
						return
					}
					switch msg.Event.(type) {
					case *api.GadgetControlRequest_StopRequest:
						log.Debugf("received stop request")
						gadgetCtx.Cancel()
						return
					default:
						s.logger.Warn("received unexpected request")
					}
				}
			}()

			seq := uint32(0)
			var seqLock sync.Mutex

			gi, err := gadgetCtx.SerializeGadgetInfo(false)
			if err != nil {
				return fmt.Errorf("serializing gadget info: %w", err)
			}

			// datasource mapping; we're sending an array of available DataSources including a
			// DataSourceID; this ID will be used when sending actual data and needs to be remapped
			// to the actual DataSource on the client later on
			dsLookup := make(map[string]uint32)
			for i, ds := range gi.DataSources {
				ds.Id = uint32(i)
				dsLookup[ds.Name] = ds.Id
			}

			// todo: skip DataSources we're not interested in

			for _, ds := range gadgetCtx.GetDataSources() {
				dsID := dsLookup[ds.Name()]
				lostSamples := uint64(0)
				ds.SubscribePacket(func(ds datasource.DataSource, packet datasource.Packet) error {
					// We'll be moving the lostSampleCount to the transport level here and have it
					// increase monotonically
					currentLostSamples := packet.LostSampleCount()
					packet.SetLostSampleCount(0)

					d, _ := proto.Marshal(packet.Raw())

					event := &api.GadgetEvent{
						Type:         api.EventTypeGadgetPayload,
						Payload:      d,
						DataSourceID: dsID,
					}

					seqLock.Lock()
					seq++
					event.Seq = seq

					// Increase global lostSampleCount within the lock to retain order and write it to
					// the event; if the event goes missing, we can still recover the delta on the client
					lostSamples += currentLostSamples
					event.LostSamples = lostSamples

					// Try to send event; if outputBuffer is full, it will be dropped by taking
					// the default path.
					select {
					case outputBuffer <- event:
					default:
					}
					seqLock.Unlock()
					return nil
				}, 1000000) // TODO: static int?
			}

			// Send gadget information
			d, _ := proto.Marshal(gi)
			err = runGadget.Send(&api.GadgetEvent{
				Type:    api.EventTypeGadgetInfo,
				Payload: d,
			})
			if err != nil {
				s.logger.Warnf("sending gadgetInfo: %v", err)
			}
			s.logger.Debugf("sent gadget info")

			// gRPC forbids calling Send() on a stream from several goroutines
			// at once. Therefore start message pump after sending GadgetInfo.
			pump.Add(1)
			go func() {
				// Message pump to handle slow readers
				defer pump.Done()
				for {
					select {
					case ev := <-outputBuffer:
						if err := runGadget.Send(ev); err != nil {
							// Send aborts the stream on error, so every
							// following one would fail too. Log to the
							// daemon's own logger: the gadget logger writes
							// to the stream that just failed.
							s.logger.Warnf("sending event: %v", err)
							return
						}
					case <-done:
						return
					}
				}
			}()

			return nil
		}),
	)

	ops := make([]operators.DataOperator, 0)
	for op := range s.operators {
		ops = append(ops, op)
	}
	ops = append(ops, svc)

	gadgetCtx := gadgetcontext.New(
		runGadget.Context(),
		ociRequest.ImageName,
		gadgetcontext.WithLogger(logger),
		gadgetcontext.WithDataOperators(ops...),
		gadgetcontext.WithTimeout(time.Duration(ociRequest.Timeout)),
		gadgetcontext.WithAsRemoteCall(true),
	)

	runtimeParams := s.runtime.ParamDescs().ToParams()
	runtimeParams.CopyFromMap(ociRequest.ParamValues, "runtime.")

	err = s.runtime.RunGadget(gadgetCtx, runtimeParams, ociRequest.ParamValues)
	if err != nil {
		return err
	}
	return nil
}
