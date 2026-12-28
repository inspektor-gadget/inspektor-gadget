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

package otel

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
	otelinterpreterconfig "go.opentelemetry.io/ebpf-profiler/interpreter/interpreterconfig"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	otellog "go.opentelemetry.io/ebpf-profiler/log"
	otelmetrics "go.opentelemetry.io/ebpf-profiler/metrics"
	"go.opentelemetry.io/ebpf-profiler/reporter/samples"
	oteltimes "go.opentelemetry.io/ebpf-profiler/times"
	oteltracer "go.opentelemetry.io/ebpf-profiler/tracer"
	"go.opentelemetry.io/otel/metric/noop"
	"golang.org/x/sys/unix"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/symbolizer"
)

func init() {
	symbolizer.RegisterResolver(&otelResolver{})
}

type otelResolver struct{}

func (d *otelResolver) NewInstance(options symbolizer.SymbolizerOptions) (symbolizer.ResolverInstance, error) {
	if !options.UseOtelEbpfProfiler {
		return nil, nil
	}

	o := &otelResolverInstance{
		options:        options,
		correlationMap: make(map[uint64]libpf.Frames),
		waiters:        make(map[uint64]chan struct{}),
		pruneCandidate: make(map[uint64]bool),
	}
	ctx := options.Context
	if ctx == nil {
		ctx = context.TODO()
	}
	if err := o.startOtelEbpfProfiler(ctx); err != nil {
		return nil, fmt.Errorf("starting OTel eBPF profiler: %w", err)
	}
	return o, nil
}

func (d *otelResolver) Priority() int {
	return 0
}

type otelResolverInstance struct {
	options symbolizer.SymbolizerOptions

	trc *oteltracer.Tracer

	// trampolines holds the profiler's external probe entry programs
	// (kprobe__external and perf_event__external) and their per-probe
	// ext_probe_value maps, loaded via the upstream RegisterCollectTrampoline
	// API. Gadget programs tail-call into them (via the otel_tc_kprobe and
	// otel_tc_perf prog arrays). They are retained for the lifetime of the
	// instance and closed in Close().
	trampolines *collectTrampolineProbe

	// mu protects correlationMap, waiters, and pruneCandidate.
	// There is a single producer (the traceReporter callback, called
	// from the OTel map monitor goroutine) but there can be multiple
	// consumers: a gadget may have several datasources (e.g. multiple
	// eBPF ring buffers or hash maps), each calling Resolve()
	// concurrently on the same correlation ID.
	mu             sync.Mutex
	correlationMap map[uint64]libpf.Frames
	// waiters holds channels for Resolve() calls waiting on a correlation ID.
	// The channel is closed by traceReporter when the trace arrives.
	waiters map[uint64]chan struct{}
	// pruneCandidate holds correlation IDs that were absent from the
	// BPF stack cache map on the previous prune cycle. An entry is
	// deleted from correlationMap only if it remains absent for two
	// consecutive prune cycles.
	pruneCandidate map[uint64]bool
}

// correlationTimeout is how long Resolve() waits for an OTel stack trace
// to arrive for a given correlation ID.
//
// The OTel trace event monitor polls its perf ring buffer every 250ms
// (TracePollInterval in otel-ebpf-profiler/times). After reading the raw
// trace, HandleTrace() processes it: this includes symbolization of
// interpreted frames which may involve reading the target process memory
// (e.g. via process_vm_readv for Python frame objects). In practice, the
// end-to-end latency from BPF event to correlationMap insertion has been
// observed at ~130ms on average.
//
// The 800ms timeout provides sufficient headroom over the worst case
// (one full 250ms poll interval + processing time).
const correlationTimeout = 800 * time.Millisecond

// otelSamplesPerSecond sizes the per-CPU trace_events perf ring buffer that the
// OTel profiler uses to send unwound stacks to userspace. The buffer is
// SamplesPerSecond*sizeof(Trace) bytes, or a single page (~4 KiB) when 0 (see
// startTraceEventMonitor in the profiler's tracer/events.go).
//
// We do not use CPU sampling (SetSampleFreq is the only other consumer of this
// value, via AttachTracer, which we never call), so it purely controls buffer
// sizing. A 4 KiB buffer overflows during bursts (e.g. profile_cuda tracing a
// GIL-bound process whose uprobes fire many stacks back-to-back faster than the
// 250 ms poll interval drains them); dropped traces never reach correlationMap,
// causing "no frames found" timeouts in Resolve(). A non-zero value enlarges the
// buffer (~494 KiB per CPU) to absorb these bursts.
const otelSamplesPerSecond = 20

func (o *otelResolverInstance) IsPruningNeeded() bool {
	return true
}

// PruneOldObjects removes stale entries from correlationMap by
// cross-referencing the BPF LRU stack cache map. A correlation ID is
// deleted only after being absent from the BPF map for two consecutive
// prune cycles, ensuring that in-flight events referencing that ID have
// time to be consumed by lookupOrWait.
func (o *otelResolverInstance) PruneOldObjects(now time.Time, ttl time.Duration) {
	if o.trc == nil {
		return
	}
	stackCacheMap := o.trc.GetStackCacheMap()
	if stackCacheMap == nil {
		return
	}

	// Collect all correlation IDs currently active in the BPF map.
	// The iterator uses GetNextKey internally with a ~24 KiB cursor
	// buffer (the TraceCache key), reused across iterations (O(1)
	// memory). We only read the u64 correlation ID values.
	//
	// If iteration is aborted (ErrIterationAborted), skip this prune
	// cycle entirely. This can happen when the BPF program on another
	// CPU inserts a new entry, causing the LRU to evict the entry the
	// iterator was using as its cursor. Since we can't distinguish
	// "read all entries" from "missed some entries", acting on a
	// partial result could prematurely delete IDs that are still
	// active in BPF, leading to timeouts in lookupOrWait.
	activeBPF := make(map[uint64]bool)
	iter := stackCacheMap.Iterate()
	var key []byte
	var correlationID uint64
	for iter.Next(&key, &correlationID) {
		activeBPF[correlationID] = true
	}
	if err := iter.Err(); err != nil {
		log.Debugf("OtelResolverInstance.PruneOldObjects: BPF map iteration aborted, skipping prune cycle: %v", err)
		return
	}

	o.pruneCorrelationMap(activeBPF)
}

// pruneCorrelationMap performs the two-cycle pruning logic given a set
// of correlation IDs known to be active in the BPF map.
func (o *otelResolverInstance) pruneCorrelationMap(activeBPF map[uint64]bool) {
	o.mu.Lock()
	defer o.mu.Unlock()

	// Delete entries that were candidates in the previous cycle and
	// are still absent from the BPF map.
	pruned := 0
	for id := range o.pruneCandidate {
		if activeBPF[id] {
			// Re-appeared in BPF map, no longer a candidate.
			continue
		}
		if _, exists := o.correlationMap[id]; exists {
			delete(o.correlationMap, id)
			pruned++
		}
	}

	// Build new candidate set: correlationMap entries absent from BPF.
	newCandidates := make(map[uint64]bool)
	for id := range o.correlationMap {
		if !activeBPF[id] {
			newCandidates[id] = true
		}
	}
	o.pruneCandidate = newCandidates

	if pruned > 0 || len(newCandidates) > 0 {
		log.Debugf("OtelResolverInstance.PruneOldObjects: pruned %d entries, %d new candidates, %d remaining in correlationMap",
			pruned, len(newCandidates), len(o.correlationMap))
	}
}

func (o *otelResolverInstance) Close() {
	if o.trampolines != nil {
		o.trampolines.Unload()
	}
	if o.trc != nil {
		o.trc.Close()
	}
}

// collectTrampolineProbe implements the oteltracer.Probe interface. Its Load
// method registers the profiler's kprobe and perf_event entry programs
// (kprobe__external, perf_event__external) via the RegisterCollectTrampoline
// API.
//
// Each trampoline comes with its own per-CPU ext_probe_value map (CtxMap).
// Before the tail call, the gadget writes a fresh correlation id into it; it
// reaches unwind_stop as the trace's context value, which deduplicates
// identical stacks and writes the id to use (the gadget's, or the one of the
// cached stack) to generic_params. Using separate maps for kprobe and perf
// keeps a perf_event NMI from overwriting the id of an interrupted kprobe.
type collectTrampolineProbe struct {
	kprobe *oteltracer.CollectTrampolineRef
	perf   *oteltracer.CollectTrampolineRef
}

func (p *collectTrampolineProbe) Load(_ context.Context, _ oteltracer.ProbeRegistrar, probeCtx *oteltracer.ProbeContext) error {
	// IG never exports OTel profiles, so the sample type is informative only.
	meta := &samples.TypeMetadata{
		SampleTypes: []samples.SampleType{{Type: "events", Unit: "count"}},
		AppendValues: func(dst []int64, _ *samples.TraceEventMeta) []int64 {
			return append(dst, 1)
		},
	}
	var err error
	p.kprobe, err = probeCtx.RegisterCollectTrampoline(meta, oteltracer.ProbeKProbe)
	if err != nil {
		return fmt.Errorf("registering kprobe collect trampoline: %w", err)
	}
	p.perf, err = probeCtx.RegisterCollectTrampoline(meta, oteltracer.ProbePerfEvent)
	if err != nil {
		p.Unload()
		return fmt.Errorf("registering perf_event collect trampoline: %w", err)
	}
	return nil
}

func (p *collectTrampolineProbe) Unload() error {
	var errs []error
	if p.kprobe != nil {
		errs = append(errs, p.kprobe.Close())
		p.kprobe = nil
	}
	if p.perf != nil {
		errs = append(errs, p.perf.Close())
		p.perf = nil
	}
	return errors.Join(errs...)
}

func (o *otelResolverInstance) GetEbpfReplacements() map[string]any {
	if o.trc == nil || o.trampolines == nil {
		return nil
	}
	return map[string]any{
		symbolizer.OtelEbpfProgramKprobe:    o.trampolines.kprobe,
		symbolizer.OtelEbpfProgramPerf:      o.trampolines.perf,
		symbolizer.OtelGenericParamsMapName: o.trc.GetGenericParamsEbpfMap(),
	}
}

func (o *otelResolverInstance) Resolve(task symbolizer.Task, stackQueries []symbolizer.StackItemQuery, stackResponses []symbolizer.StackItemResponse) ([]symbolizer.StackItemResponse, error) {
	log.Debugf("OtelResolverInstance.Resolve called for task %+v", task)
	if task.CorrelationID == 0 {
		return nil, nil
	}

	frames, ok := o.lookupOrWait(task.CorrelationID, task.EventBootTimestamp)
	if !ok {
		log.Warnf("OtelResolverInstance.Resolve: no frames found for correlation ID %d after timeout. Give up.", task.CorrelationID)
		return nil, nil
	}

	// Collect user (non-kernel, non-error) frames in a single pass.
	// Track real function names separately from synthetic fileName+0xoffset
	// fallbacks so native-only short/equal stacks still let symtab/debuginfod run.
	result := make([]symbolizer.StackItemResponse, 0, len(frames))
	hasFunctionName := false
	hasMapping := false
	for _, f := range frames {
		v := f.Value()
		if v.Type == libpf.KernelFrame || v.Type.IsError() {
			continue
		}
		if name := v.FunctionName.String(); name != "" {
			hasFunctionName = true
			result = append(result, symbolizer.StackItemResponse{Symbol: name, Found: true})
			log.Debugf("OtelResolverInstance.Resolve: resolved frame %d: %s", len(result)-1, name)
			continue
		}
		if v.Mapping.Valid() {
			if fileName := v.Mapping.Value().File.Value().FileName.String(); fileName != "" {
				hasMapping = true
				result = append(result, symbolizer.StackItemResponse{
					Symbol: fmt.Sprintf("%s+0x%x", fileName, uint64(v.AddressOrLineno)),
					Found:  true,
				})
				continue
			}
		}
		// Defer setting Found: true until we know this slice replaces stackResponses,
		// so the in-place native-only fallback never hides stackQueries[i].Addr.
		symbol := "[unknown]"
		if v.AddressOrLineno != 0 {
			symbol = fmt.Sprintf("0x%x", uint64(v.AddressOrLineno))
		}
		result = append(result, symbolizer.StackItemResponse{Symbol: symbol, Found: false})
	}

	log.Debugf("OtelResolverInstance.Resolve: otel has %d user frames, native stack has %d entries",
		len(result), len(stackResponses))

	if !hasFunctionName && !hasMapping {
		return nil, nil
	}

	// Replace stackResponses whenever OTel resolved real function names
	// (interpreted/JIT/Go stacks of any length) or unwound deeper than native FP.
	if hasFunctionName || len(result) > len(stackResponses) {
		// Mark every slot Found inside a replacement slice so ustack.go does not
		// splice alreadyKnownSymbols[i] (and non-empty Symbol prevents fallback
		// to stackQueries[i].Addr).
		for i := range result {
			result[i].Found = true
		}
		return result, nil
	}

	// Native-only fallback (mapping offsets only, length <= stackResponses):
	// fill in mapped frames and return nil so symtab/debuginfod can upgrade any
	// slot while unmapped slots stay empty for ustack.go's native PC fallback.
	for i, item := range result {
		if item.Found {
			stackResponses[i] = item
		}
	}
	return nil, nil
}

type traceReporter struct {
	reportTraceEvent func(t *libpf.Trace, meta *samples.TraceEventMeta) error
}

func (r traceReporter) ReportTraceEvent(t *libpf.Trace, meta *samples.TraceEventMeta) error {
	return r.reportTraceEvent(t, meta)
}

// lookupOrWait looks up the correlation ID in the map. If not found, it
// registers a waiter channel and blocks until the trace arrives or a
// timeout expires.
//
// If eventBootTimestamp is non-zero (from bpf_ktime_get_boot_ns in
// struct gadget_user_stack), the timeout is adaptive: it accounts for
// time already elapsed since the BPF event was produced. This prevents
// backlogged events from each waiting the full timeout, which would
// cause unbounded lag when OTel fails to unwind certain stacks.
// When eventBootTimestamp is zero (older gadgets without the field, or
// Linux < 5.8 where bpf_ktime_get_boot_ns is unavailable), the fixed
// correlationTimeout is used.
func (o *otelResolverInstance) lookupOrWait(correlationID uint64, eventBootTimestamp uint64) (libpf.Frames, bool) {
	o.mu.Lock()
	frames, ok := o.correlationMap[correlationID]
	if ok {
		o.mu.Unlock()
		return frames, true
	}

	// Register a waiter. If another Resolve() call from a different
	// datasource is already waiting for the same correlation ID, reuse
	// its channel so that close() wakes all waiters.
	ch, exists := o.waiters[correlationID]
	if !exists {
		ch = make(chan struct{})
		o.waiters[correlationID] = ch
	}
	o.mu.Unlock()

	timeout := correlationTimeout
	if eventBootTimestamp != 0 {
		// The timestamp comes from bpf_ktime_get_boot_ns() stored in
		// struct gadget_user_stack.boot_timestamp. Compare with
		// CLOCK_BOOTTIME which uses the same clock source.
		var ts unix.Timespec
		_ = unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts)
		nowBootNs := uint64(ts.Sec)*1e9 + uint64(ts.Nsec)
		if nowBootNs < eventBootTimestamp {
			// Clock anomaly: skip waiting entirely.
			timeout = 0
			log.Debugf("OtelResolverInstance: clock anomaly for correlation ID %d: skipping wait", correlationID)
		} else {
			elapsed := time.Duration(nowBootNs - eventBootTimestamp)
			timeout = correlationTimeout - elapsed
			if timeout <= 0 {
				log.Debugf("OtelResolverInstance: correlation ID %d already past deadline (event age %v): skipping wait", correlationID, elapsed)
				timeout = 0
			} else {
				log.Debugf("OtelResolverInstance: waiting for correlation ID %d (elapsed %v, remaining timeout %v)", correlationID, elapsed, timeout)
			}
		}
	} else {
		log.Debugf("OtelResolverInstance: waiting for correlation ID %d (no boot timestamp, using fixed timeout %v)", correlationID, timeout)
	}

	if timeout > 0 {
		select {
		case <-ch:
			log.Debugf("OtelResolverInstance: correlation ID %d arrived after wait", correlationID)
		case <-time.After(timeout):
			log.Debugf("OtelResolverInstance: timeout waiting for correlation ID %d after %v", correlationID, timeout)
		}
	}

	// Clean up waiter if it's still ours (the traceReporter may have
	// already removed it by closing the channel).
	o.mu.Lock()
	if w, ok := o.waiters[correlationID]; ok && w == ch {
		delete(o.waiters, correlationID)
	}
	frames, ok = o.correlationMap[correlationID]
	o.mu.Unlock()
	return frames, ok
}

func bpfVerifierLogLevel() uint32 {
	if log.IsLevelEnabled(log.DebugLevel) {
		return 2 // full verifier log
	}
	return 0
}

// logrusToSlogLevel maps IG's logrus level to the slog level used by the OTel
// profiler's internal logger, so the profiler logs at the same verbosity as IG.
func logrusToSlogLevel(level log.Level) slog.Level {
	switch level {
	case log.TraceLevel, log.DebugLevel:
		return slog.LevelDebug
	case log.InfoLevel:
		return slog.LevelInfo
	case log.WarnLevel:
		return slog.LevelWarn
	default: // Error, Fatal, Panic
		return slog.LevelError
	}
}

func (o *otelResolverInstance) startOtelEbpfProfiler(ctx context.Context) error {
	// Make the OTel profiler's internal logger follow IG's configured log
	// level, so enabling debug logging in IG also surfaces the profiler's
	// debug output.
	otellog.SetLevel(logrusToSlogLevel(log.GetLevel()))

	// Register the profiler's metric definitions. Without it, every metric
	// the profiler reports is logged as an "Invalid metric id". The noop
	// meter keeps them from being exported.
	otelmetrics.Start(noop.Meter{})

	monitorInterval := 2.0 * time.Second

	var rep traceReporter
	rep.reportTraceEvent = func(t *libpf.Trace, meta *samples.TraceEventMeta) error {
		log.Debugf("traceReporter.reportTraceEvent called for trace %+v and meta %+v", t, meta)
		var stackBuilder strings.Builder
		for i, h := range t.Frames {
			v := h.Value()
			if v.SourceLine != 0 {
				fmt.Fprintf(&stackBuilder, "  #%d: %s +0x%x\n    %s:%d\n",
					i, v.FunctionName, v.AddressOrLineno, v.SourceFile, v.SourceLine)
			} else {
				fmt.Fprintf(&stackBuilder, "  #%d: %s +0x%x\n",
					i, v.FunctionName, v.AddressOrLineno)
			}
		}
		stackStr := stackBuilder.String()
		// The gadget's correlation id is the trace's single context value,
		// written to ext_probe_value before the tail call.
		if len(meta.ContextValues) != 1 {
			log.Debugf("Ignoring OpenTelemetry trace with %d context values (pid %d, tid %d)",
				len(meta.ContextValues), meta.PID, meta.TID)
			return nil
		}
		correlationID := meta.ContextValues[0]
		log.Debugf("Received OpenTelemetry trace (correlation ID %d, pid %d, tid %d):\n%s\n",
			correlationID, meta.PID, meta.TID, stackStr)

		o.mu.Lock()
		o.correlationMap[correlationID] = t.Frames
		if ch, ok := o.waiters[correlationID]; ok {
			close(ch)
			delete(o.waiters, correlationID)
		}
		o.mu.Unlock()
		return nil
	}

	// Load the eBPF code and map definitions
	intervals := oteltimes.New(0, monitorInterval, 0)
	trc, err := oteltracer.NewTracer(ctx, &oteltracer.Config{
		Intervals:              intervals,
		InterpretersConfig:     otelinterpreterconfig.AllInterpreters(),
		FilterErrorFrames:      true,
		SamplesPerSecond:       otelSamplesPerSecond,
		MapScaleFactor:         0,
		KernelVersionCheck:     false,
		VerboseMode:            log.IsLevelEnabled(log.DebugLevel),
		BPFVerifierLogLevel:    bpfVerifierLogLevel(),
		ProbabilisticInterval:  0,
		ProbabilisticThreshold: 0,
		IncludeEnvVars:         nil,
		TraceReporter:          rep,
	})
	if err != nil {
		return fmt.Errorf("loading OpenTelemetry eBPF tracer: %w", err)
	}
	o.trc = trc

	// Load the profiler's external probe entry programs (kprobe__external and
	// perf_event__external) via the upstream RegisterCollectTrampoline API.
	// Gadget kprobe/uprobe and perf_event programs tail-call into them to
	// trigger stack unwinding. One trampoline per program type is shared
	// across all gadgets: IG correlates traces to events via its own
	// correlation id (the trace's context value and the generic_params
	// write-back), not via the profiler's per-origin model.
	probe := &collectTrampolineProbe{}
	if err := trc.Enable(ctx, probe); err != nil {
		trc.Close()
		return fmt.Errorf("enabling OTel collect trampolines: %w", err)
	}
	o.trampolines = probe

	log.Infof("Starting OpenTelemetry eBPF Profiler: %v", trc)

	// Inspect ELF files on request
	trc.StartPIDEventProcessor(ctx)

	// Cleanup ebpf maps when a process terminates
	if err := trc.AttachSchedMonitor(); err != nil {
		trc.Close()
		return fmt.Errorf("attaching scheduler monitor: %w", err)
	}

	if err := trc.StartMapMonitors(ctx); err != nil {
		trc.Close()
		return fmt.Errorf("starting map monitors: %w", err)
	}

	return nil
}
