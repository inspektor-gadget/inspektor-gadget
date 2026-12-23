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
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type trackerEvent struct {
	id     uint64
	role   Role
	result *Result
	pid    uint32
}

type testMeta struct {
	id  uint64
	pid uint32
}

type trackerHarness struct {
	t      *testing.T
	tr     *Tracker[testMeta]
	events []trackerEvent
}

const testTimeout = 10 * time.Second

func newTrackerHarness(t *testing.T, maxEntries int) *trackerHarness {
	return newTrackerHarnessBudget(t, maxEntries, DefaultMaxBufferedBytes)
}

func newTrackerHarnessBudget(t *testing.T, maxEntries, maxBufferedBytes int) *trackerHarness {
	h := &trackerHarness{t: t}
	h.tr = NewTracker(maxEntries, maxBufferedBytes, testTimeout, false, func(m *testMeta, role Role, r *Result) {
		h.events = append(h.events, trackerEvent{id: m.id, role: role, result: r, pid: m.pid})
	})
	return h
}

// add feeds a chunk with pid as its process (0 for none, as in sock_ops
// final markers).
func (h *trackerHarness) add(id uint64, c Chunk, now time.Time, pid uint32) {
	h.tr.Add(id, RoleClient, c, now, func(m *testMeta, created bool) {
		if created {
			m.id = id
		}
		if pid != 0 {
			m.pid = pid
		}
	})
}

// partialHello is the start of a ClientHello record, never completed.
var partialHello = []byte{0x16, 0x03, 0x01, 0x00, 0x50, 0x01}

func TestTrackerReportsOnceThenDropsUntilFinal(t *testing.T) {
	h := newTrackerHarness(t, 16)
	c2s, s2c := hybridHandshake(t)

	h.add(1, Chunk{Offset: 0, Dir: DirSent, Data: c2s}, t0, 42)
	h.add(1, Chunk{Offset: 0, Dir: DirReceived, Data: s2c}, t0, 42)
	require.Len(t, h.events, 1)
	require.True(t, h.events[0].result.Complete, h.events[0].result.IncompleteReason)
	require.Equal(t, uint32(42), h.events[0].pid)

	// Later chunks and the final marker produce nothing.
	h.add(1, Chunk{Offset: uint64(len(c2s)), Dir: DirSent, Data: []byte{0x17, 0x03, 0x03}}, t0, 42)
	h.add(1, Chunk{Dir: DirSent, Flags: FlagFinal}, t0, 0)
	require.Len(t, h.events, 1)
	require.Equal(t, 0, h.tr.Len())
}

func TestTrackerReportedRefreshedByChunks(t *testing.T) {
	h := newTrackerHarness(t, 16)

	// Socket 1 times out without a ServerHello.
	h.add(1, Chunk{Dir: DirSent, Data: partialHello}, t0, 7)
	now := t0.Add(testTimeout + 2*time.Second)
	h.add(2, Chunk{Dir: DirSent, Data: partialHello}, now, 8)
	require.Len(t, h.events, 1)
	require.Equal(t, uint64(1), h.events[0].id)
	require.Equal(t, ReasonTimeout, h.events[0].result.IncompleteReason)

	// Socket 1 keeps sending (eBPF missed the end of the handshake) for
	// three timeouts, every half timeout: no new session may start.
	off := uint64(len(partialHello))
	for i := 0; i < 6; i++ {
		now = now.Add(testTimeout / 2)
		h.add(1, Chunk{Offset: off, Dir: DirSent, Data: []byte{0xaa}}, now, 7)
		off++
		// Socket 2 stays alive too.
		h.add(2, Chunk{Offset: uint64(len(partialHello) + i), Dir: DirSent, Data: []byte{0}}, now, 8)
	}
	require.Len(t, h.events, 1, "spurious events: %+v", h.events)
	require.Equal(t, 1, h.tr.Len())
}

func TestTrackerReportedForgottenAfterIdleTimeout(t *testing.T) {
	h := newTrackerHarness(t, 16)
	h.add(1, Chunk{Dir: DirSent, Data: partialHello}, t0, 7)
	now := t0.Add(testTimeout + 2*time.Second)
	h.add(2, Chunk{Dir: DirSent, Data: partialHello}, now, 8)
	require.Len(t, h.events, 1)

	// Socket 1 stays idle: it is forgotten after another timeout.
	now = now.Add(testTimeout + 2*time.Second)
	h.add(2, Chunk{Offset: uint64(len(partialHello)), Dir: DirSent, Data: []byte{0}}, now, 8)
	_, ok := h.tr.reported[1]
	require.False(t, ok)
}

func TestTrackerFinalMarkerWithoutDataIgnored(t *testing.T) {
	h := newTrackerHarness(t, 16)
	h.add(1, Chunk{Dir: DirSent, Flags: FlagFinal}, t0, 0)
	h.add(2, Chunk{Dir: DirSent, Flags: FlagFinal | FlagCapReached}, t0, 3)
	h.add(3, Chunk{Dir: DirReceived}, t0, 3)
	require.Empty(t, h.events)
	require.Equal(t, 0, h.tr.Len())
	h.tr.Stop()
	require.Empty(t, h.events)
}

// eBPF only sends final markers for sockets it captures, so a lost final
// marker without a session means every chunk of the socket was lost.
func TestTrackerLostFinalWithoutSessionReported(t *testing.T) {
	h := newTrackerHarness(t, 16)
	h.add(1, Chunk{Offset: 517, Dir: DirSent, Flags: FlagFinal | FlagLost}, t0, 5)
	require.Len(t, h.events, 1)
	e := h.events[0]
	require.Equal(t, uint64(1), e.id)
	require.Equal(t, uint32(5), e.pid)
	require.False(t, e.result.Complete)
	require.Equal(t, ReasonChunksLost, e.result.IncompleteReason)
	require.Equal(t, 0, h.tr.Len())
	require.Empty(t, h.tr.reported)
}

func TestTrackerMidStreamChunkIgnored(t *testing.T) {
	h := newTrackerHarness(t, 16)
	// A chunk that does not start a stream, without a loss, belongs to a
	// socket the tracker forgot: it must not start a session.
	h.add(1, Chunk{Offset: 100, Dir: DirSent, Data: []byte{0x17, 0x03, 0x03}}, t0, 7)
	h.add(1, Chunk{Offset: 40, Dir: DirReceived, Data: []byte{0x17, 0x03, 0x03}}, t0, 7)
	require.Equal(t, 0, h.tr.Len())
	h.add(1, Chunk{Offset: 103, Dir: DirSent, Flags: FlagFinal}, t0, 0)
	h.tr.Stop()
	require.Empty(t, h.events)

	// With a loss, the session starts and reports the loss.
	h.add(2, Chunk{Offset: 100, Dir: DirSent, Data: partialHello, Flags: FlagLost}, t0, 8)
	require.Equal(t, 1, h.tr.Len())
	h.add(2, Chunk{Offset: 106, Dir: DirSent, Flags: FlagFinal}, t0, 0)
	require.Len(t, h.events, 1)
	require.Equal(t, ReasonChunksLost, h.events[0].result.IncompleteReason)
}

func TestTrackerNoSecondEventAfterTombstoneExpires(t *testing.T) {
	h := newTrackerHarness(t, 16)
	h.add(1, Chunk{Dir: DirSent, Data: partialHello}, t0, 7)
	// Socket 1 times out, then stays idle until it is forgotten.
	now := t0.Add(testTimeout + 2*time.Second)
	h.add(2, Chunk{Dir: DirSent, Data: partialHello}, now, 8)
	now = now.Add(testTimeout + 2*time.Second)
	h.add(2, Chunk{Offset: uint64(len(partialHello)), Dir: DirSent, Data: []byte{0}}, now, 8)
	require.NotContains(t, h.tr.reported, uint64(1))
	require.Len(t, h.events, 1)

	// Socket 1 wakes up mid-stream and closes: no new event.
	off := uint64(len(partialHello))
	h.add(1, Chunk{Offset: off, Dir: DirSent, Data: []byte{0xaa, 0xbb}}, now, 7)
	h.add(1, Chunk{Offset: off + 2, Dir: DirSent, Flags: FlagFinal}, now, 0)
	require.Len(t, h.events, 1, "spurious events: %+v", h.events)
}

func TestTrackerEvictsOverByteBudget(t *testing.T) {
	// The budget counts buffer capacity, which append rounds up: measure
	// what one partial ClientHello holds.
	probe := newTrackerHarness(t, 16)
	probe.add(1, Chunk{Dir: DirSent, Data: partialHello}, t0, 1)
	per := probe.tr.Buffered()
	require.GreaterOrEqual(t, per, len(partialHello))

	// Room for two partial ClientHellos, not three.
	h := newTrackerHarnessBudget(t, 16, 2*per+1)
	h.add(1, Chunk{Dir: DirSent, Data: partialHello}, t0, 1)
	h.add(2, Chunk{Dir: DirSent, Data: partialHello}, t0.Add(time.Millisecond), 2)
	require.Equal(t, 2*per, h.tr.Buffered())
	require.Empty(t, h.events)

	h.add(3, Chunk{Dir: DirSent, Data: partialHello}, t0.Add(2*time.Millisecond), 3)
	require.Len(t, h.events, 1)
	require.Equal(t, uint64(1), h.events[0].id)
	require.Equal(t, ReasonEvicted, h.events[0].result.IncompleteReason)
	require.Equal(t, 2, h.tr.Len())
	require.Equal(t, 2*per, h.tr.Buffered())

	// Reported sessions release their bytes.
	h.tr.Stop()
	require.Equal(t, 0, h.tr.Buffered())
}

func TestTrackerFinalAfterDataKeepsProc(t *testing.T) {
	h := newTrackerHarness(t, 16)
	h.add(1, Chunk{Dir: DirSent, Data: partialHello}, t0, 99)
	h.add(1, Chunk{Dir: DirSent, Flags: FlagFinal}, t0, 0)
	require.Len(t, h.events, 1)
	require.Equal(t, uint32(99), h.events[0].pid)
	require.Equal(t, ReasonServerHelloNotSeen, h.events[0].result.IncompleteReason)
	// The final marker was seen: the socket is not remembered.
	require.Empty(t, h.tr.reported)
}

func TestTrackerEvictsOldest(t *testing.T) {
	h := newTrackerHarness(t, 2)
	h.add(1, Chunk{Dir: DirSent, Data: partialHello}, t0, 1)
	h.add(2, Chunk{Dir: DirSent, Data: partialHello}, t0.Add(time.Millisecond), 2)
	h.add(1, Chunk{Offset: uint64(len(partialHello)), Dir: DirSent, Data: []byte{0}}, t0.Add(2*time.Millisecond), 1)
	h.add(3, Chunk{Dir: DirSent, Data: partialHello}, t0.Add(3*time.Millisecond), 3)
	require.Len(t, h.events, 1)
	require.Equal(t, uint64(2), h.events[0].id)
	require.Equal(t, ReasonEvicted, h.events[0].result.IncompleteReason)
	require.Equal(t, 2, h.tr.Len())
}

func TestTrackerStop(t *testing.T) {
	h := newTrackerHarness(t, 16)
	for id := uint64(1); id <= 3; id++ {
		h.add(id, Chunk{Dir: DirSent, Data: partialHello}, t0, uint32(id))
	}
	h.tr.Stop()
	require.Len(t, h.events, 3)
	for i, e := range h.events {
		require.Equal(t, uint64(i+1), e.id, "creation order")
		require.Equal(t, ReasonGadgetStopped, e.result.IncompleteReason)
	}
	require.Equal(t, 0, h.tr.Len())
}
