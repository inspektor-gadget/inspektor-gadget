// Copyright 2024 The Inspektor Gadget authors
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

package otelmetrics

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/attribute"
	otelprometheus "go.opentelemetry.io/otel/exporters/prometheus"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/datasource"
	gadgetcontext "github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-context"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-service/api"
	apihelpers "github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-service/api-helpers"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators/simple"
)

func TestMetricsCounterAndGauge(t *testing.T) {
	o := &otelMetricsOperator{skipListen: true}
	globalParams := apihelpers.ToParamDescs(o.GlobalParams()).ToParams()
	globalParams.Set(ParamOtelMetricsListen, "true")
	err := o.Init(globalParams)
	require.NoError(t, err)

	var ds datasource.DataSource
	var ctr datasource.FieldAccessor
	var gauge datasource.FieldAccessor

	ctx, cancel := context.WithTimeout(context.TODO(), time.Second)
	defer cancel()

	prepare := func(gadgetCtx operators.GadgetContext) error {
		var err error
		ds, err = gadgetCtx.RegisterDataSource(datasource.TypeSingle, "metrics")
		require.NoError(t, err)
		ds.AddAnnotation(AnnotationMetricsCollect, "true")

		ctr, err = ds.AddField("ctr", api.Kind_Uint32, datasource.WithAnnotations(map[string]string{
			AnnotationMetricsType: MetricTypeCounter,
		}))
		require.NoError(t, err)

		gauge, err = ds.AddField("gauge", api.Kind_Uint32, datasource.WithAnnotations(map[string]string{
			AnnotationMetricsType: MetricTypeGauge,
		}))
		require.NoError(t, err)
		return nil
	}
	produce := func(operators.GadgetContext) error {
		for i := range 10 {
			data, err := ds.NewPacketSingle()
			require.NoError(t, err)
			err = ctr.PutUint32(data, uint32(1))
			assert.NoError(t, err)
			err = gauge.PutUint32(data, uint32(i))
			assert.NoError(t, err)
			err = ds.EmitAndRelease(data)
			assert.NoError(t, err)
		}
		cancel()
		return nil
	}

	producer := simple.New("producer",
		simple.WithPriority(Priority-1),
		simple.OnInit(prepare),
		simple.OnStart(produce),
	)

	gadgetCtx := gadgetcontext.New(ctx, "", gadgetcontext.WithDataOperators(o, producer))

	err = gadgetCtx.Run(api.ParamValues{
		"operator.otel-metrics.otel-metrics-name": "metrics:metrics",
	})

	require.NoError(t, err)

	md := &metricdata.ResourceMetrics{}

	err = o.exporter.Collect(context.Background(), md)
	require.NoError(t, err)

	assert.NotEmpty(t, md.ScopeMetrics)
	for _, sm := range md.ScopeMetrics {
		assert.NotEmpty(t, sm)
		foundCtr := false
		foundGauge := false
		for _, m := range sm.Metrics {
			if m.Name == "ctr" {
				foundCtr = true
				data, ok := m.Data.(metricdata.Sum[int64])
				assert.True(t, ok)
				assert.Equal(t, int64(10), data.DataPoints[0].Value)
			}
			if m.Name == "gauge" {
				foundGauge = true
				data, ok := m.Data.(metricdata.Gauge[int64])
				assert.True(t, ok)
				assert.Equal(t, int64(9), data.DataPoints[0].Value)
			}
		}
		assert.True(t, foundCtr)
		assert.True(t, foundGauge)
	}
}

func collectIntMetric(t *testing.T, exporter *otelprometheus.Exporter, name string) map[string]int64 {
	t.Helper()

	md := &metricdata.ResourceMetrics{}
	require.NoError(t, exporter.Collect(context.Background(), md))
	return intMetricValues(t, md, name)
}

func intMetricValues(t *testing.T, md *metricdata.ResourceMetrics, name string) map[string]int64 {
	t.Helper()

	values := make(map[string]int64)
	for _, sm := range md.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name != name {
				continue
			}
			switch data := m.Data.(type) {
			case metricdata.Gauge[int64]:
				for _, point := range data.DataPoints {
					values[point.Attributes.Encoded(attribute.DefaultEncoder())] = point.Value
				}
			case metricdata.Sum[int64]:
				for _, point := range data.DataPoints {
					values[point.Attributes.Encoded(attribute.DefaultEncoder())] = point.Value
				}
			default:
				t.Fatalf("unexpected metric data type %T for %q", m.Data, name)
			}
		}
	}
	return values
}

type snapshotTestRow struct {
	key   string
	gauge uint32
}

func TestSnapshotMetricsTopTCP(t *testing.T) {
	o := &otelMetricsOperator{skipListen: true}
	globalParams := apihelpers.ToParamDescs(o.GlobalParams()).ToParams()
	globalParams.Set(ParamOtelMetricsListen, "true")
	require.NoError(t, o.Init(globalParams))

	var ds datasource.DataSource
	var key, gauge, counter datasource.FieldAccessor
	forwardedSnapshots := 0

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	prepare := func(gadgetCtx operators.GadgetContext) error {
		var err error
		ds, err = gadgetCtx.RegisterDataSource(datasource.TypeArray, "tcp")
		require.NoError(t, err)
		ds.AddAnnotation(AnnotationMetricsCollect, "true")
		ds.AddAnnotation(AnnotationMetricsSnapshot, "true")
		ds.AddAnnotation(AnnotationMetricsSnapshotTimeout, time.Hour.String())

		key, err = ds.AddField("connection", api.Kind_String, datasource.WithAnnotations(map[string]string{
			AnnotationMetricsType: MetricTypeKey,
		}))
		require.NoError(t, err)
		gauge, err = ds.AddField("sent_raw", api.Kind_Uint32, datasource.WithAnnotations(map[string]string{
			AnnotationMetricsType: MetricTypeGauge,
		}))
		require.NoError(t, err)
		counter, err = ds.AddField("packets", api.Kind_Uint32, datasource.WithAnnotations(map[string]string{
			AnnotationMetricsType: MetricTypeCounter,
		}))
		require.NoError(t, err)
		require.NoError(t, ds.SubscribeArray(func(datasource.DataSource, datasource.DataArray) error {
			forwardedSnapshots++
			return nil
		}, Priority+1))
		return nil
	}

	newSnapshot := func(rows ...snapshotTestRow) datasource.PacketArray {
		packet, err := ds.NewPacketArray()
		require.NoError(t, err)
		for _, row := range rows {
			data := packet.New()
			require.NoError(t, key.PutString(data, row.key))
			require.NoError(t, gauge.PutUint32(data, row.gauge))
			require.NoError(t, counter.PutUint32(data, 1))
			packet.Append(data)
		}
		return packet
	}

	produce := func(operators.GadgetContext) error {
		require.NoError(t, ds.EmitAndRelease(newSnapshot(
			snapshotTestRow{key: "A", gauge: 1},
			snapshotTestRow{key: "B", gauge: 2},
		)))
		assert.Equal(t, map[string]int64{"connection=A": 1, "connection=B": 2}, collectIntMetric(t, o.exporter, "sent_raw"))

		require.NoError(t, ds.EmitAndRelease(newSnapshot(
			snapshotTestRow{key: "A", gauge: 3},
		)))
		assert.Equal(t, map[string]int64{"connection=A": 3}, collectIntMetric(t, o.exporter, "sent_raw"))

		require.NoError(t, ds.EmitAndRelease(newSnapshot(
			snapshotTestRow{key: "A", gauge: 4},
			snapshotTestRow{key: "A", gauge: 5},
		)))
		assert.Equal(t, map[string]int64{"connection=A": 3}, collectIntMetric(t, o.exporter, "sent_raw"))
		assert.Equal(t, 3, forwardedSnapshots)

		require.NoError(t, ds.EmitAndRelease(newSnapshot()))
		assert.Empty(t, collectIntMetric(t, o.exporter, "sent_raw"))
		assert.Equal(t, map[string]int64{"connection=A": 4, "connection=B": 1}, collectIntMetric(t, o.exporter, "packets"))
		assert.Equal(t, 4, forwardedSnapshots)

		cancel()
		return nil
	}

	producer := simple.New("producer",
		simple.WithPriority(Priority-1),
		simple.OnInit(prepare),
		simple.OnStart(produce),
	)
	gadgetCtx := gadgetcontext.New(ctx, "", gadgetcontext.WithDataOperators(o, producer))

	require.NoError(t, gadgetCtx.Run(api.ParamValues{
		"operator.otel-metrics.otel-metrics-name": "tcp:tcp",
	}))
}

func TestSnapshotMetricsExpire(t *testing.T) {
	o := &otelMetricsOperator{skipListen: true}
	globalParams := apihelpers.ToParamDescs(o.GlobalParams()).ToParams()
	globalParams.Set(ParamOtelMetricsListen, "true")
	require.NoError(t, o.Init(globalParams))

	var ds datasource.DataSource
	var gauge datasource.FieldAccessor

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	prepare := func(gadgetCtx operators.GadgetContext) error {
		var err error
		ds, err = gadgetCtx.RegisterDataSource(datasource.TypeArray, "expiring")
		require.NoError(t, err)
		ds.AddAnnotation(AnnotationMetricsCollect, "true")
		ds.AddAnnotation(AnnotationMetricsSnapshot, "true")
		ds.AddAnnotation(AnnotationMetricsSnapshotTimeout, "25ms")
		gauge, err = ds.AddField("gauge", api.Kind_Uint32, datasource.WithAnnotations(map[string]string{
			AnnotationMetricsType: MetricTypeGauge,
		}))
		require.NoError(t, err)
		return nil
	}
	produce := func(operators.GadgetContext) error {
		packet, err := ds.NewPacketArray()
		require.NoError(t, err)
		data := packet.New()
		require.NoError(t, gauge.PutUint32(data, 1))
		packet.Append(data)
		require.NoError(t, ds.EmitAndRelease(packet))
		require.NotEmpty(t, collectIntMetric(t, o.exporter, "gauge"))

		require.Eventually(t, func() bool {
			return len(collectIntMetric(t, o.exporter, "gauge")) == 0
		}, time.Second, 10*time.Millisecond)
		cancel()
		return nil
	}

	producer := simple.New("producer",
		simple.WithPriority(Priority-1),
		simple.OnInit(prepare),
		simple.OnStart(produce),
	)
	gadgetCtx := gadgetcontext.New(ctx, "", gadgetcontext.WithDataOperators(o, producer))

	require.NoError(t, gadgetCtx.Run(api.ParamValues{
		"operator.otel-metrics.otel-metrics-name": "expiring:expiring",
	}))
}

func TestSnapshotMetricsConfiguredProvider(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() {
		require.NoError(t, provider.Shutdown(context.Background()))
	})

	o := &otelMetricsOperator{skipListen: true}
	globalParams := apihelpers.ToParamDescs(o.GlobalParams()).ToParams()
	require.NoError(t, o.Init(globalParams))
	o.providers["manual"] = provider

	var ds datasource.DataSource
	var key, gauge datasource.FieldAccessor

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	prepare := func(gadgetCtx operators.GadgetContext) error {
		var err error
		ds, err = gadgetCtx.RegisterDataSource(datasource.TypeArray, "snapshot")
		require.NoError(t, err)
		ds.AddAnnotation(AnnotationMetricsCollect, "true")
		ds.AddAnnotation(AnnotationMetricsSnapshot, "true")
		ds.AddAnnotation(AnnotationMetricsSnapshotTimeout, time.Hour.String())
		key, err = ds.AddField("key", api.Kind_String, datasource.WithAnnotations(map[string]string{
			AnnotationMetricsType: MetricTypeKey,
		}))
		require.NoError(t, err)
		gauge, err = ds.AddField("gauge", api.Kind_Uint32, datasource.WithAnnotations(map[string]string{
			AnnotationMetricsType: MetricTypeGauge,
		}))
		return err
	}
	produce := func(operators.GadgetContext) error {
		packet, err := ds.NewPacketArray()
		require.NoError(t, err)
		data := packet.New()
		require.NoError(t, key.PutString(data, "A"))
		require.NoError(t, gauge.PutUint32(data, 1))
		packet.Append(data)
		require.NoError(t, ds.EmitAndRelease(packet))

		md := &metricdata.ResourceMetrics{}
		require.NoError(t, reader.Collect(context.Background(), md))
		assert.Equal(t, map[string]int64{"key=A": 1}, intMetricValues(t, md, "gauge"))

		empty, err := ds.NewPacketArray()
		require.NoError(t, err)
		require.NoError(t, ds.EmitAndRelease(empty))
		md = &metricdata.ResourceMetrics{}
		require.NoError(t, reader.Collect(context.Background(), md))
		assert.Empty(t, intMetricValues(t, md, "gauge"))

		cancel()
		return nil
	}

	producer := simple.New("producer",
		simple.WithPriority(Priority-1),
		simple.OnInit(prepare),
		simple.OnStart(produce),
	)
	gadgetCtx := gadgetcontext.New(ctx, "", gadgetcontext.WithDataOperators(o, producer))

	require.NoError(t, gadgetCtx.Run(api.ParamValues{
		"operator.otel-metrics.otel-metrics-name":     "snapshot:snapshot",
		"operator.otel-metrics.otel-metrics-exporter": "manual",
	}))
}

func TestSnapshotTimeout(t *testing.T) {
	tests := []struct {
		name          string
		fetchInterval string
		timeout       string
		expected      time.Duration
		errorContains string
	}{
		{
			name:     "configured without fetch interval",
			timeout:  "5s",
			expected: 5 * time.Second,
		},
		{
			name:          "configured with fetch interval",
			fetchInterval: "2s",
			timeout:       "5s",
			expected:      5 * time.Second,
		},
		{
			name:          "configured at minimum",
			fetchInterval: "2s",
			timeout:       "4s",
			expected:      4 * time.Second,
		},
		{
			name:          "configured below minimum",
			fetchInterval: "2s",
			timeout:       "3999ms",
			errorContains: "metrics.snapshot-timeout (3.999s) must be at least twice fetch-interval (2s)",
		},
		{
			name:          "derived from fetch interval",
			fetchInterval: "2s",
			expected:      6 * time.Second,
		},
		{
			name:          "missing",
			errorContains: AnnotationMetricsSnapshotTimeout,
		},
		{
			name:          "non-positive",
			timeout:       "0s",
			errorContains: "must be greater than zero",
		},
		{
			name:          "invalid",
			timeout:       "later",
			errorContains: "parsing",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ds, err := datasource.New(datasource.TypeArray, "snapshot")
			require.NoError(t, err)
			if tt.fetchInterval != "" {
				ds.AddAnnotation(api.FetchIntervalAnnotation, tt.fetchInterval)
			}
			if tt.timeout != "" {
				ds.AddAnnotation(AnnotationMetricsSnapshotTimeout, tt.timeout)
			}

			timeout, err := snapshotTimeout(ds)
			if tt.errorContains != "" {
				require.ErrorContains(t, err, tt.errorContains)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.expected, timeout)
		})
	}
}

func TestSnapshotValidation(t *testing.T) {
	tests := []struct {
		name           string
		dataSourceType datasource.Type
		errorContains  string
	}{
		{
			name:           "requires array data source",
			dataSourceType: datasource.TypeSingle,
			errorContains:  "requires an array data source",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o := &otelMetricsOperator{skipListen: true}
			globalParams := apihelpers.ToParamDescs(o.GlobalParams()).ToParams()
			require.NoError(t, o.Init(globalParams))

			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()

			producer := simple.New("producer",
				simple.WithPriority(Priority-1),
				simple.OnInit(func(gadgetCtx operators.GadgetContext) error {
					ds, err := gadgetCtx.RegisterDataSource(tt.dataSourceType, "metrics")
					require.NoError(t, err)
					ds.AddAnnotation(AnnotationMetricsCollect, "true")
					ds.AddAnnotation(AnnotationMetricsSnapshot, "true")
					_, err = ds.AddField("gauge", api.Kind_Uint32, datasource.WithAnnotations(map[string]string{
						AnnotationMetricsType: MetricTypeGauge,
					}))
					return err
				}),
			)
			gadgetCtx := gadgetcontext.New(ctx, "", gadgetcontext.WithDataOperators(o, producer))

			err := gadgetCtx.Run(nil)
			require.ErrorContains(t, err, tt.errorContains)
		})
	}
}

func TestMetricsHistogram(t *testing.T) {
	o := &otelMetricsOperator{skipListen: true}
	globalParams := apihelpers.ToParamDescs(o.GlobalParams()).ToParams()
	globalParams.Set(ParamOtelMetricsListen, "true")
	err := o.Init(globalParams)
	require.NoError(t, err)

	var ds datasource.DataSource
	var value datasource.FieldAccessor

	ctx, cancel := context.WithTimeout(context.TODO(), time.Second)
	defer cancel()

	expectedBuckets := []uint64{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 3, 2, 3, 0}

	prepare := func(gadgetCtx operators.GadgetContext) error {
		var err error
		ds, err = gadgetCtx.RegisterDataSource(datasource.TypeSingle, "metrics")
		require.NoError(t, err)
		ds.AddAnnotation(AnnotationMetricsCollect, "true")
		value, err = ds.AddField("duration", api.Kind_Uint32, datasource.WithAnnotations(map[string]string{
			AnnotationMetricsType: MetricTypeHistogram,
		}))
		require.NoError(t, err)
		return nil
	}
	produce := func(operators.GadgetContext) error {
		for i := range 10 {
			data, err := ds.NewPacketSingle()
			require.NoError(t, err)
			err = value.PutUint32(data, uint32((i+1)*1000))
			assert.NoError(t, err)
			err = ds.EmitAndRelease(data)
			assert.NoError(t, err)
		}
		cancel()
		return nil
	}

	producer := simple.New("producer",
		simple.WithPriority(Priority-1),
		simple.OnInit(prepare),
		simple.OnStart(produce),
	)

	gadgetCtx := gadgetcontext.New(ctx, "", gadgetcontext.WithDataOperators(o, producer))

	err = gadgetCtx.Run(api.ParamValues{
		"operator.otel-metrics.otel-metrics-name": "metrics:metrics",
	})
	require.NoError(t, err)

	md := &metricdata.ResourceMetrics{}

	err = o.exporter.Collect(context.Background(), md)
	require.NoError(t, err)

	assert.NotEmpty(t, md.ScopeMetrics)
	for _, sm := range md.ScopeMetrics {
		assert.NotEmpty(t, sm)
		found := false
		for _, m := range sm.Metrics {
			if m.Name == "duration" {
				found = true
				data, ok := m.Data.(metricdata.Histogram[int64])
				assert.True(t, ok)
				assert.Equal(t, 1, len(data.DataPoints))
				assert.Equal(t, len(expectedBuckets), len(data.DataPoints[0].BucketCounts))
				assert.Equal(t, expectedBuckets, data.DataPoints[0].BucketCounts)
			}
		}
		assert.True(t, found)
	}
}

func TestMetricsPrefix(t *testing.T) {
	o := &otelMetricsOperator{skipListen: true}
	globalParams := apihelpers.ToParamDescs(o.GlobalParams()).ToParams()
	globalParams.Set(ParamOtelMetricsListen, "true")
	globalParams.Set(ParamOtelMetricsPrefix, "ig_")
	require.NoError(t, o.Init(globalParams))

	var ds datasource.DataSource
	var ctr datasource.FieldAccessor
	var gauge datasource.FieldAccessor

	ctx, cancel := context.WithTimeout(context.TODO(), time.Second)
	defer cancel()

	prepare := func(gadgetCtx operators.GadgetContext) error {
		var err error
		ds, err = gadgetCtx.RegisterDataSource(datasource.TypeSingle, "metrics")
		require.NoError(t, err)
		ds.AddAnnotation(AnnotationMetricsCollect, "true")
		ds.AddAnnotation(AnnotationImplicitCounterName, "eventctr")

		ctr, err = ds.AddField("ctr", api.Kind_Uint32, datasource.WithAnnotations(map[string]string{
			AnnotationMetricsType: MetricTypeCounter,
		}))
		require.NoError(t, err)

		gauge, err = ds.AddField("gauge", api.Kind_Uint32, datasource.WithAnnotations(map[string]string{
			AnnotationMetricsType: MetricTypeGauge,
			AnnotationMetricsName: "renamed_gauge",
		}))
		require.NoError(t, err)
		return nil
	}
	produce := func(operators.GadgetContext) error {
		data, err := ds.NewPacketSingle()
		require.NoError(t, err)
		assert.NoError(t, ctr.PutUint32(data, 3))
		assert.NoError(t, gauge.PutUint32(data, 7))
		assert.NoError(t, ds.EmitAndRelease(data))
		cancel()
		return nil
	}

	producer := simple.New("producer",
		simple.WithPriority(Priority-1),
		simple.OnInit(prepare),
		simple.OnStart(produce),
	)

	gadgetCtx := gadgetcontext.New(ctx, "", gadgetcontext.WithDataOperators(o, producer))
	require.NoError(t, gadgetCtx.Run(api.ParamValues{
		"operator.otel-metrics.otel-metrics-name": "metrics:metrics",
	}))

	md := &metricdata.ResourceMetrics{}
	require.NoError(t, o.exporter.Collect(context.Background(), md))

	var names []string
	for _, sm := range md.ScopeMetrics {
		for _, m := range sm.Metrics {
			names = append(names, m.Name)
		}
	}
	assert.ElementsMatch(t, []string{"ig_ctr", "ig_renamed_gauge", "ig_eventctr"}, names)
	assert.Equal(t, map[string]int64{"": 3}, intMetricValues(t, md, "ig_ctr"))
	assert.Equal(t, map[string]int64{"": 7}, intMetricValues(t, md, "ig_renamed_gauge"))
	assert.Equal(t, map[string]int64{"": 1}, intMetricValues(t, md, "ig_eventctr"))
}

func TestMetricsPrefixValidation(t *testing.T) {
	for prefix, valid := range map[string]bool{
		"":                  true,
		"ig_":               true,
		"inspektor.gadget.": true,
		"ig-":               true,
		"_ig":               false,
		"1ig_":              false,
		"ig prefix":         false,
		"ig:":               false,
	} {
		t.Run(prefix, func(t *testing.T) {
			o := &otelMetricsOperator{skipListen: true}
			globalParams := apihelpers.ToParamDescs(o.GlobalParams()).ToParams()
			globalParams.Set(ParamOtelMetricsPrefix, prefix)
			err := o.Init(globalParams)
			if valid {
				assert.NoError(t, err)
				assert.Equal(t, prefix, o.metricsPrefix)
			} else {
				assert.ErrorContains(t, err, ParamOtelMetricsPrefix)
			}
		})
	}
}

func TestMetricsPrintMultipleDataSources(t *testing.T) {
	tests := []struct {
		name      string
		useGlobal bool
	}{
		{name: "local exporters", useGlobal: false},
		{name: "global exporter", useGlobal: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o := &otelMetricsOperator{skipListen: true}
			globalParams := apihelpers.ToParamDescs(o.GlobalParams()).ToParams()
			if tt.useGlobal {
				require.NoError(t, globalParams.Set(ParamOtelMetricsListen, "true"))
			}
			require.NoError(t, o.Init(globalParams))

			var ds1, ds2, ds3 datasource.DataSource
			var f1, f2, f3 datasource.FieldAccessor
			var mu sync.Mutex
			rendered := make(map[string]string)
			var renderedDSNames []string

			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			t.Cleanup(cancel)

			prepare := func(gadgetCtx operators.GadgetContext) error {
				var err error
				ds1, err = gadgetCtx.RegisterDataSource(datasource.TypeSingle, "ds1")
				if err != nil {
					return err
				}
				ds1.AddAnnotation(AnnotationMetricsCollect, "false")
				ds1.AddAnnotation(AnnotationMetricsPrint, "true")
				f1, err = ds1.AddField("hist_ds1", api.Kind_Uint32, datasource.WithAnnotations(map[string]string{
					AnnotationMetricsType: MetricTypeHistogram,
				}))
				if err != nil {
					return err
				}

				ds2, err = gadgetCtx.RegisterDataSource(datasource.TypeSingle, "ds2")
				if err != nil {
					return err
				}
				ds2.AddAnnotation(AnnotationMetricsCollect, "false")
				ds2.AddAnnotation(AnnotationMetricsPrint, "true")
				f2, err = ds2.AddField("hist_ds2", api.Kind_Uint32, datasource.WithAnnotations(map[string]string{
					AnnotationMetricsType: MetricTypeHistogram,
				}))
				if err != nil {
					return err
				}

				ds3, err = gadgetCtx.RegisterDataSource(datasource.TypeSingle, "ds3")
				if err != nil {
					return err
				}
				ds3.AddAnnotation(AnnotationMetricsCollect, "true")
				ds3.AddAnnotation(AnnotationMetricsPrint, "false")
				f3, err = ds3.AddField("hist_ds3", api.Kind_Uint32, datasource.WithAnnotations(map[string]string{
					AnnotationMetricsType: MetricTypeHistogram,
				}))
				return err
			}

			consumeInit := func(gadgetCtx operators.GadgetContext) error {
				for _, ds := range gadgetCtx.GetDataSources() {
					if !strings.HasSuffix(ds.Name(), "-"+PrintDataSourceSuffix) {
						continue
					}
					dsName := ds.Name()
					renderedDSNames = append(renderedDSNames, dsName)
					textField := ds.GetField(PrintFieldName)
					if textField == nil {
						return fmt.Errorf("missing %q field on %q", PrintFieldName, dsName)
					}
					if err := ds.Subscribe(func(_ datasource.DataSource, data datasource.Data) error {
						text, err := textField.String(data)
						if err != nil {
							return err
						}
						mu.Lock()
						rendered[dsName] = text
						mu.Unlock()
						return nil
					}, Priority+2); err != nil {
						return err
					}
				}
				return nil
			}

			produce := func(operators.GadgetContext) error {
				emit := func(ds datasource.DataSource, f datasource.FieldAccessor, vals ...uint32) error {
					for _, v := range vals {
						pkt, err := ds.NewPacketSingle()
						if err != nil {
							return err
						}
						if err := f.PutUint32(pkt, v); err != nil {
							return err
						}
						if err := ds.EmitAndRelease(pkt); err != nil {
							return err
						}
					}
					return nil
				}
				// Emit non-printed ds3 first so it is recorded before ds1/ds2 render.
				if err := emit(ds3, f3, 70); err != nil {
					return err
				}
				if err := emit(ds1, f1, 10, 20, 30); err != nil {
					return err
				}
				return emit(ds2, f2, 40, 50, 60)
			}

			producer := simple.New("producer",
				simple.WithPriority(Priority-1),
				simple.OnInit(prepare),
				simple.OnStart(produce),
			)
			consumer := simple.New("consumer",
				simple.WithPriority(Priority+1),
				simple.OnInit(consumeInit),
			)

			gadgetCtx := gadgetcontext.New(ctx, "", gadgetcontext.WithDataOperators(o, producer, consumer))
			runParams := api.ParamValues{
				"operator.otel-metrics.otel-metrics-print-interval": MinPrintInterval.String(),
			}
			if tt.useGlobal {
				runParams["operator.otel-metrics.otel-metrics-name"] = "ds1:m1,ds2:m2,ds3:m3"
			}

			errCh := make(chan error, 1)
			go func() {
				errCh <- gadgetCtx.Run(runParams)
			}()

			last := func(name string) string {
				mu.Lock()
				defer mu.Unlock()
				return rendered[name]
			}

			assert.Eventually(t, func() bool {
				return strings.Contains(last("ds1-rendered"), "hist_ds1") &&
					strings.Contains(last("ds2-rendered"), "hist_ds2")
			}, time.Second, 10*time.Millisecond)

			cancel()
			require.NoError(t, <-errCh)

			assert.ElementsMatch(t, []string{"ds1-rendered", "ds2-rendered"}, renderedDSNames)

			out1 := last("ds1-rendered")
			assert.Contains(t, out1, "hist_ds1")
			assert.NotContains(t, out1, "hist_ds2")
			assert.NotContains(t, out1, "hist_ds3")

			out2 := last("ds2-rendered")
			assert.Contains(t, out2, "hist_ds2")
			assert.NotContains(t, out2, "hist_ds1")
			assert.NotContains(t, out2, "hist_ds3")

			if tt.useGlobal {
				md := &metricdata.ResourceMetrics{}
				require.NoError(t, o.exporter.Collect(context.Background(), md))
				var names []string
				for _, sm := range md.ScopeMetrics {
					for _, m := range sm.Metrics {
						names = append(names, m.Name)
					}
				}
				assert.Contains(t, names, "hist_ds3")
			}
		})
	}
}
