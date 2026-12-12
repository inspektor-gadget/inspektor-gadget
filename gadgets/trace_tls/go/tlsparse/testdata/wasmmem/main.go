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

// wasmmem drives a Tracker with handshakes that buffer as much as they can and
// never complete, with the memory settings of the trace_tls WASM module. It is
// built for wasip1 and run by TestTrackerWasmMemory.
//
// Args: connections, rounds.
package main

import (
	"fmt"
	"os"
	"runtime"
	"runtime/debug"
	"strconv"
	"time"

	"trace_tls/tlsparse"
)

// perDir is the default max-bytes-per-flow, captured in each direction.
const perDir = 32768

func main() {
	conns, _ := strconv.Atoi(os.Args[1])
	rounds, _ := strconv.Atoi(os.Args[2])

	debug.SetMemoryLimit(tlsparse.MemoryLimit)
	tr := tlsparse.NewTracker[struct{}](8192, tlsparse.DefaultMaxBufferedBytes,
		10*time.Second, false, func(*struct{}, tlsparse.Role, *tlsparse.Result) {})

	// A maximal handshake record whose message claims 16 MiB, then more
	// maximal handshake records: nothing completes, everything is buffered.
	stream := make([]byte, perDir)
	for i := range stream {
		stream[i] = 0x41
	}
	copy(stream, []byte{0x16, 0x03, 0x01, 0x48, 0x00, 0x01, 0xff, 0xff, 0xff})
	for off := 5 + 0x4800; off+5 < perDir; off += 5 + 0x4800 {
		copy(stream[off:], []byte{0x16, 0x03, 0x03, 0x48, 0x00})
	}

	const chunk = 4096 // TLS_CHUNK_SIZE
	now := time.Unix(1000, 0)
	for r := 0; r < rounds; r++ {
		for off := 0; off < perDir; off += chunk {
			for c := 0; c < conns; c++ {
				for _, d := range []tlsparse.Direction{tlsparse.DirSent, tlsparse.DirReceived} {
					now = now.Add(time.Microsecond)
					tr.Add(uint64(r*conns+c+1), tlsparse.RoleClient,
						tlsparse.Chunk{Offset: uint64(off), Dir: d, Data: stream[off : off+chunk]},
						now, func(*struct{}, bool) {})
					// Like wasmapi, which yields after each callback.
					runtime.Gosched()
				}
			}
		}
	}
	fmt.Println("survived")
}
