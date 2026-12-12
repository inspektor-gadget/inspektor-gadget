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

package tlsparse

import (
	"cmp"
	"slices"
	"time"
)

// Reasons set by the Tracker.
const (
	ReasonTimeout       = "timeout"
	ReasonEvicted       = "evicted"
	ReasonGadgetStopped = "gadget_stopped"
)

// maxSweepInterval bounds how often Add scans the tracked sockets for timeouts.
const maxSweepInterval = time.Second

// DefaultMaxBufferedBytes is a budget for the buffers of all sessions
// together, see NewTracker. It is sized for the trace_tls WASM module: see
// MemoryLimit.
const DefaultMaxBufferedBytes = 4 << 20

// MemoryLimit is the Go soft memory limit the trace_tls WASM module sets. The
// wasm operator gives the module 16 MiB of memory, and the Go runtime does not
// collect early when the memory cannot grow: without a soft limit, the heap
// grows to about twice the live heap before the next collection and the
// module aborts with "out of memory". With this limit and
// DefaultMaxBufferedBytes, sessions that buffer as much as they can stay below
// 16 MiB (see TestTrackerWasmMemory).
const MemoryLimit = 10 << 20

type trackedSession[M any] struct {
	session *Session
	role    Role
	seq     uint64 // creation order
	// buffered is the session's share of Tracker.buffered.
	buffered int
	meta     M
}

// Tracker runs one Session per socket and reports each handshake once. M is
// the caller's per-socket metadata (process, endpoints, ...).
type Tracker[M any] struct {
	maxEntries  int
	maxBuffered int
	flowTimeout time.Duration
	includeDER  bool
	emit        func(meta *M, role Role, r *Result)

	// buffered is the number of stream bytes held by all sessions.
	buffered int

	sessions map[uint64]*trackedSession[M]
	// reported holds the sockets whose handshake was already reported but
	// whose final marker was not seen yet, with the time of their last chunk.
	// Their chunks are dropped instead of starting a new session mid-stream.
	reported  map[uint64]time.Time
	seq       uint64
	lastSweep time.Time
}

// NewTracker returns a tracker of at most maxEntries sessions (and as many
// reported sockets) whose buffers together hold at most about
// maxBufferedBytes (counted by capacity): when a chunk takes the total over it, the sessions idle the
// longest are reported with reason evicted until it fits again. emit is called
// once per handshake.
func NewTracker[M any](maxEntries, maxBufferedBytes int, flowTimeout time.Duration, includeDER bool,
	emit func(meta *M, role Role, r *Result),
) *Tracker[M] {
	return &Tracker[M]{
		maxEntries:  maxEntries,
		maxBuffered: maxBufferedBytes,
		flowTimeout: flowTimeout,
		includeDER:  includeDER,
		emit:        emit,
		sessions:    make(map[uint64]*trackedSession[M]),
		reported:    make(map[uint64]time.Time),
	}
}

// Len returns the number of sessions in progress.
func (t *Tracker[M]) Len() int { return len(t.sessions) }

// Buffered returns the number of stream bytes buffered by the sessions in
// progress.
func (t *Tracker[M]) Buffered() int { return t.buffered }

// Add feeds a chunk of socket id. update is called with the socket's
// metadata (created reports a new session) before the chunk is parsed, so
// it can record the process and endpoints the emitted event carries. now
// drives the flow timeout.
func (t *Tracker[M]) Add(id uint64, role Role, c Chunk, now time.Time, update func(meta *M, created bool)) {
	defer t.sweep(now)

	if _, ok := t.reported[id]; ok {
		if c.Flags&FlagFinal != 0 {
			delete(t.reported, id)
		} else {
			// Keep the socket remembered while it is still active.
			t.reported[id] = now
		}
		return
	}

	ts := t.sessions[id]
	if ts == nil {
		lost := c.Flags&FlagLost != 0
		switch {
		case len(c.Data) == 0 && (c.Flags&FlagFinal == 0 || !lost):
			// A socket is only tracked from its first data chunk: a
			// final marker or an empty chunk alone carries no
			// handshake. eBPF only sends final markers for the sockets
			// it captures, though, so a lost final marker means that
			// all the data of the socket was lost: it is reported.
			return
		case c.Offset != 0 && !lost:
			// A chunk in the middle of a stream belongs to a socket
			// that was reported and then forgotten: starting a session
			// would only report a gap.
			return
		}
		if len(t.sessions) >= t.maxEntries {
			t.evictOldest(now)
		}
		t.seq++
		ts = &trackedSession[M]{
			session: NewSession(role, t.includeDER, now),
			role:    role,
			seq:     t.seq,
		}
		t.sessions[id] = ts
		update(&ts.meta, true)
	} else {
		update(&ts.meta, false)
	}

	if r, ok := ts.session.Add(c, now); ok {
		t.report(id, ts, r, c.Flags&FlagFinal != 0, now)
		return
	}
	t.account(ts)
	for t.buffered > t.maxBuffered && len(t.sessions) > 1 {
		t.evictOldest(now)
	}
}

// account updates the buffered bytes of a session in progress.
func (t *Tracker[M]) account(ts *trackedSession[M]) {
	n := ts.session.Buffered()
	t.buffered += n - ts.buffered
	ts.buffered = n
}

// Stop reports every session in progress with reason gadget_stopped, in
// creation order, and forgets all sockets.
func (t *Tracker[M]) Stop() {
	entries := make([]*trackedSession[M], 0, len(t.sessions))
	for _, ts := range t.sessions {
		entries = append(entries, ts)
	}
	slices.SortFunc(entries, func(a, b *trackedSession[M]) int { return cmp.Compare(a.seq, b.seq) })
	for _, ts := range entries {
		t.emit(&ts.meta, ts.role, ts.session.Finish(ReasonGadgetStopped))
	}
	clear(t.sessions)
	clear(t.reported)
	t.buffered = 0
}

// report emits the result of a session and stops tracking it. Unless the
// socket's final marker was seen, the socket is remembered so that its later
// chunks do not start a new session.
func (t *Tracker[M]) report(id uint64, ts *trackedSession[M], r *Result, final bool, now time.Time) {
	t.emit(&ts.meta, ts.role, r)
	delete(t.sessions, id)
	t.buffered -= ts.buffered
	ts.buffered = 0
	if final {
		return
	}
	if len(t.reported) >= t.maxEntries {
		t.dropOldestReported()
	}
	t.reported[id] = now
}

// sweep reports the sessions without new data for flowTimeout and forgets the
// reported sockets idle for as long. It runs at most once per
// min(1s, flowTimeout) so a full map is not scanned on every chunk.
func (t *Tracker[M]) sweep(now time.Time) {
	if now.Sub(t.lastSweep) < min(maxSweepInterval, t.flowTimeout) {
		return
	}
	t.lastSweep = now

	for id, ts := range t.sessions {
		if now.Sub(ts.session.LastSeen()) > t.flowTimeout {
			t.report(id, ts, ts.session.Finish(ReasonTimeout), false, now)
		}
	}
	for id, last := range t.reported {
		if now.Sub(last) > t.flowTimeout {
			delete(t.reported, id)
		}
	}
}

// evictOldest reports and drops the session idle the longest. The scan is
// O(n) in the number of sessions, which is acceptable: it only runs when the
// tracker is at its session or byte cap, which normal traffic does not reach.
func (t *Tracker[M]) evictOldest(now time.Time) {
	var oldestID uint64
	var oldest *trackedSession[M]
	for id, ts := range t.sessions {
		if oldest == nil || ts.session.LastSeen().Before(oldest.session.LastSeen()) {
			oldestID, oldest = id, ts
		}
	}
	if oldest != nil {
		t.report(oldestID, oldest, oldest.session.Finish(ReasonEvicted), false, now)
	}
}

func (t *Tracker[M]) dropOldestReported() {
	var oldestID uint64
	var oldest time.Time
	first := true
	for id, last := range t.reported {
		if first || last.Before(oldest) {
			oldestID, oldest, first = id, last, false
		}
	}
	delete(t.reported, oldestID)
}
