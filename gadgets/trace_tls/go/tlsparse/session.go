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
	"bytes"
	"time"
)

// Role is the side of the TLS connection the observed socket plays. Values match eBPF.
type Role uint8

const (
	RoleClient Role = 0
	RoleServer Role = 1
)

// Direction is the direction of a chunk relative to the observed socket. Values match eBPF.
type Direction uint8

const (
	DirSent     Direction = 0 // bytes sent by the observed socket
	DirReceived Direction = 1 // bytes received by the observed socket
)

// Chunk flags. Values match eBPF.
const (
	FlagFinal      = 1 << 0 // the socket is closed; no more chunks follow
	FlagLost       = 1 << 1 // eBPF dropped data for this socket
	FlagCapReached = 1 << 2 // the per-flow byte cap was reached
)

// Certificate visibility values.
const (
	CertVisPlaintext      = "plaintext"
	CertVisEncryptedTLS13 = "encrypted_tls13"
	CertVisResumed        = "not_sent_resumed"
	CertVisNotObserved    = "not_observed"
)

// Incomplete reasons set by the Session. Finish accepts any other reason string too.
const (
	ReasonChunksLost          = "chunks_lost"
	ReasonCapReached          = "cap_reached"
	ReasonAlertReceived       = "alert_received"
	ReasonServerHelloNotSeen  = "server_hello_not_seen"
	ReasonClientHelloNotSeen  = "client_hello_not_seen"
	ReasonParseError          = "parse_error"
	ReasonHandshakeIncomplete = "handshake_incomplete"
)

const (
	hsClientHello       = 1
	hsServerHello       = 2
	hsCertificate       = 11
	hsServerKeyExchange = 12
	hsServerHelloDone   = 14

	versionTLS12 = 0x0303
)

// Chunk is a piece of one direction of a socket's byte stream.
type Chunk struct {
	Offset uint64 // stream offset of Data[0] in direction Dir
	Dir    Direction
	Data   []byte
	Flags  uint8
}

// Result is the outcome of parsing one handshake.
type Result struct {
	Client *ClientHello
	HRR    *ServerHello
	Server *ServerHello

	TLS12Group uint16 // ECDHE curve from a TLS <= 1.2 ServerKeyExchange
	Certs      []CertInfo

	CertVisibility string // plaintext | encrypted_tls13 | not_sent_resumed | not_observed

	Complete         bool
	IncompleteReason string
}

type dirState struct {
	rr   *RecordReader // nil once the direction is done or lost
	next uint64        // next expected stream offset
}

// Session turns the chunks of one TCP socket into a handshake Result.
type Session struct {
	role       Role
	includeDER bool
	lastSeen   time.Time

	dirs [2]dirState // indexed by Direction

	res        Result
	lost       bool
	capReached bool
	alert      bool // a plaintext alert was seen before the result
	serverDone bool // the server stream yielded a terminal result
	tls12      bool // SetEncryptedAfterCCS was applied
	finished   bool
	final      *Result
}

// NewSession starts a session for a socket playing role.
func NewSession(role Role, includeDER bool, now time.Time) *Session {
	s := &Session{
		role:       role,
		includeDER: includeDER,
		lastSeen:   now,
		res:        Result{CertVisibility: CertVisNotObserved},
	}
	s.dirs[DirSent].rr = &RecordReader{}
	s.dirs[DirReceived].rr = &RecordReader{}
	return s
}

// LastSeen returns the time of the last Add (or the creation time).
func (s *Session) LastSeen() time.Time { return s.lastSeen }

// Buffered returns the number of stream bytes the session holds while waiting
// for the rest of a record or message. It is 0 once the session finished.
func (s *Session) Buffered() int {
	n := 0
	for i := range s.dirs {
		if rr := s.dirs[i].rr; rr != nil {
			n += rr.Buffered()
		}
	}
	return n
}

func (s *Session) clientDir() Direction {
	if s.role == RoleClient {
		return DirSent
	}
	return DirReceived
}

func (s *Session) serverDir() Direction { return 1 - s.clientDir() }

// Add feeds a chunk. It returns the result and true once the session is finished; later calls
// return (nil, false).
func (s *Session) Add(c Chunk, now time.Time) (*Result, bool) {
	if s.finished {
		return nil, false
	}
	s.lastSeen = now
	if c.Flags&FlagLost != 0 {
		s.lost = true
	}
	if c.Flags&FlagCapReached != 0 {
		s.capReached = true
	}

	if c.Dir <= DirReceived && len(c.Data) > 0 {
		s.feed(c)
		if err := s.process(); err != nil {
			return s.Finish(ReasonParseError), true
		}
		if s.ready() {
			return s.complete(), true
		}
	}

	if c.Flags&FlagFinal != 0 {
		return s.Finish(s.finalReason()), true
	}
	return nil, false
}

func (s *Session) feed(c Chunk) {
	d := &s.dirs[c.Dir]
	if d.rr == nil {
		return
	}
	data := c.Data
	switch {
	case c.Offset > d.next:
		s.lost = true
		d.rr = nil
		return
	case c.Offset < d.next:
		skip := d.next - c.Offset
		if skip >= uint64(len(data)) {
			return
		}
		data = data[skip:]
	}
	d.next += uint64(len(data))
	d.rr.Write(data)
}

func (s *Session) process() error {
	if err := s.processClient(); err != nil {
		return err
	}
	return s.processServer()
}

func (s *Session) processClient() error {
	d := &s.dirs[s.clientDir()]
	for d.rr != nil {
		msg, ok, err := d.rr.Next()
		if err != nil {
			return err
		}
		if !ok {
			s.noteAlert(d.rr)
			if exhausted(d.rr) {
				d.rr = nil
			}
			return nil
		}
		if msg.Type != hsClientHello {
			continue
		}
		ch, err := ParseClientHello(msg.Body)
		if err != nil {
			return err
		}
		// The first ClientHello is the client's own offer; nothing else in the client
		// stream is needed.
		s.res.Client = ch
		d.rr = nil
	}
	return nil
}

func (s *Session) processServer() error {
	d := &s.dirs[s.serverDir()]
	for d.rr != nil && !s.serverDone {
		msg, ok, err := d.rr.Next()
		if err != nil {
			return err
		}
		if !ok {
			break
		}
		if err := s.handleServerMsg(msg); err != nil {
			return err
		}
	}
	if d.rr != nil {
		s.noteAlert(d.rr)
	}
	// TLS <= 1.2 abbreviated handshake: the server's CCS follows the ServerHello directly.
	if d.rr != nil && !s.serverDone && s.tls12 && d.rr.SawCCS && s.sessionIDEchoed() {
		s.res.CertVisibility = CertVisResumed
		s.serverDone = true
	}
	if s.serverDone || (d.rr != nil && exhausted(d.rr)) {
		d.rr = nil
	}
	return nil
}

// noteAlert records a plaintext alert seen by rr. A peer that rejects the
// handshake sends one before closing the connection.
func (s *Session) noteAlert(rr *RecordReader) {
	if rr.SawAlert {
		s.alert = true
	}
}

// exhausted reports whether rr will never return another message, so its buffers can be
// released instead of accumulating unparseable bytes.
func exhausted(rr *RecordReader) bool {
	return rr.SawAppData || rr.stopped
}

func (s *Session) handleServerMsg(msg HandshakeMsg) error {
	switch msg.Type {
	case hsServerHello:
		sh, err := ParseServerHello(msg.Body)
		if err != nil {
			return err
		}
		if sh.IsHRR {
			if s.res.HRR == nil {
				s.res.HRR = sh
			}
			return nil
		}
		s.res.Server = sh
		if sh.Version > versionTLS12 {
			if sh.PSKAccepted {
				s.res.CertVisibility = CertVisResumed
			} else {
				s.res.CertVisibility = CertVisEncryptedTLS13
			}
			s.serverDone = true
			return nil
		}
		// TLS 1.2 Finished after CCS is encrypted in both directions.
		s.tls12 = true
		for i := range s.dirs {
			if s.dirs[i].rr != nil {
				s.dirs[i].rr.SetEncryptedAfterCCS()
			}
		}
	case hsCertificate:
		if s.res.Server == nil {
			return nil
		}
		certs, err := ParseCertificateMsg(msg.Body, s.includeDER)
		if err != nil {
			return err
		}
		s.res.Certs = certs
		s.res.CertVisibility = CertVisPlaintext
	case hsServerKeyExchange:
		if curve, ok := ParseServerKeyExchangeCurve(msg.Body); ok {
			s.res.TLS12Group = curve
		}
	case hsServerHelloDone:
		if s.res.Server != nil {
			s.serverDone = true
		}
	}
	return nil
}

func (s *Session) sessionIDEchoed() bool {
	return s.res.Client != nil && s.res.Server != nil && len(s.res.Client.SessionID) > 0 &&
		bytes.Equal(s.res.Client.SessionID, s.res.Server.SessionID)
}

// ready reports whether the server side is done and the client side is parsed or will never
// be (lost). Chunks of the two directions may arrive in any order, so a terminal server
// message alone is not enough.
func (s *Session) ready() bool {
	return s.serverDone && (s.res.Client != nil || s.dirs[s.clientDir()].rr == nil)
}

func (s *Session) complete() *Result {
	if s.res.Client == nil {
		return s.Finish(s.finalReason())
	}
	s.res.Complete = true
	return s.done()
}

func (s *Session) finalReason() string {
	switch {
	case s.lost:
		return ReasonChunksLost
	case s.capReached:
		return ReasonCapReached
	case s.alert:
		return ReasonAlertReceived
	case s.res.Server == nil:
		return ReasonServerHelloNotSeen
	case s.res.Client == nil:
		return ReasonClientHelloNotSeen
	default:
		// The ServerHello was seen but the handshake did not get far enough (e.g. a TLS 1.2
		// connection closed before ServerHelloDone).
		return ReasonHandshakeIncomplete
	}
}

// Finish ends the session and returns the partial result with the given reason. If the
// session already finished, it returns the result returned before.
func (s *Session) Finish(reason string) *Result {
	if s.finished {
		return s.final
	}
	s.res.Complete = false
	s.res.IncompleteReason = reason
	return s.done()
}

func (s *Session) done() *Result {
	s.finished = true
	s.dirs[0].rr = nil
	s.dirs[1].rr = nil
	r := s.res
	s.final = &r
	return s.final
}
