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
	"errors"
	"fmt"
)

const (
	recordTypeCCS       = 0x14
	recordTypeAlert     = 0x15
	recordTypeHandshake = 0x16
	recordTypeAppData   = 0x17

	maxRecordLen = 1<<14 + 2048
)

// HandshakeMsg is one reassembled TLS handshake message.
type HandshakeMsg struct {
	Type uint8
	Body []byte
}

// RecordReader reassembles handshake messages from a TLS byte stream (one direction).
type RecordReader struct {
	// SawAlert reports a plaintext alert record (see SetEncryptedAfterCCS).
	SawCCS, SawAppData, SawAlert bool

	encAfterCCS bool // handshake records after a CCS are encrypted (TLS 1.2 and below)
	stopped     bool // an encrypted handshake record was seen; nothing more is parseable

	raw []byte // unparsed stream bytes
	hs  []byte // handshake record payloads not yet returned as messages
}

// Write appends stream bytes.
func (r *RecordReader) Write(p []byte) {
	r.raw = append(r.raw, p...)
}

// Buffered returns the number of bytes the reader's buffers hold on to: their
// capacity rather than their length, since append grows them ahead of the
// data and the whole backing array stays allocated.
func (r *RecordReader) Buffered() int {
	return cap(r.raw) + cap(r.hs)
}

// consume drops the first n bytes of b. The rest is moved to the front, so
// that cap(b) is the size of the backing array (see Buffered); an empty buffer
// is released.
func consume(b []byte, n int) []byte {
	if n >= len(b) {
		return nil
	}
	return b[:copy(b, b[n:])]
}

// SetEncryptedAfterCCS declares that the connection is TLS 1.2 or older, where every record
// after ChangeCipherSpec is encrypted. Once set, the first handshake (0x16) record that follows
// a CCS record in stream order is treated as encrypted: Next returns (zero, false, nil) from then
// on, after returning the messages that were completely received before it. Do not call it for
// TLS 1.3, where a middlebox-compat CCS can be followed by plaintext handshake records.
func (r *RecordReader) SetEncryptedAfterCCS() {
	r.encAfterCCS = true
}

// Next returns the next complete handshake message. The bool is false when more bytes are
// needed, or when the stream is no longer parseable: after encrypted application data (0x17)
// was seen, or after an encrypted handshake record following a CCS (see SetEncryptedAfterCCS).
// Complete messages received before that point are still returned first.
func (r *RecordReader) Next() (HandshakeMsg, bool, error) {
	for {
		if len(r.hs) >= 4 {
			n := int(r.hs[1])<<16 | int(r.hs[2])<<8 | int(r.hs[3])
			if len(r.hs) >= 4+n {
				msg := HandshakeMsg{Type: r.hs[0], Body: append([]byte(nil), r.hs[4:4+n]...)}
				r.hs = consume(r.hs, 4+n)
				return msg, true, nil
			}
		}
		if r.SawAppData || r.stopped {
			return HandshakeMsg{}, false, nil
		}
		if len(r.raw) < 5 {
			return HandshakeMsg{}, false, nil
		}
		typ := r.raw[0]
		switch typ {
		case recordTypeCCS, recordTypeAlert, recordTypeHandshake, recordTypeAppData:
		default:
			return HandshakeMsg{}, false, fmt.Errorf("tls record: unknown record type 0x%02x", typ)
		}
		n := int(r.raw[3])<<8 | int(r.raw[4])
		if n > maxRecordLen {
			return HandshakeMsg{}, false, errors.New("tls record: length exceeds maximum")
		}
		if len(r.raw) < 5+n {
			return HandshakeMsg{}, false, nil
		}
		payload := r.raw[5 : 5+n]
		switch typ {
		case recordTypeHandshake:
			if r.encAfterCCS && r.SawCCS {
				r.stopped = true
				continue
			}
			r.hs = append(r.hs, payload...)
		case recordTypeCCS:
			r.SawCCS = true
		case recordTypeAppData:
			r.SawAppData = true
		case recordTypeAlert:
			// After a TLS <= 1.2 CCS, alerts are encrypted and may be
			// a harmless close_notify: only plaintext alerts count.
			if !r.encAfterCCS || !r.SawCCS {
				r.SawAlert = true
			}
		}
		r.raw = consume(r.raw, 5+n)
	}
}
