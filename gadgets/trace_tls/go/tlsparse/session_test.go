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
	"crypto/tls"
	"encoding/json"
	"math/rand"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

var t0 = time.Unix(1700000000, 0)

// splitChunks cuts stream into chunks of at most size bytes with increasing offsets.
func splitChunks(stream []byte, dir Direction, size int) []Chunk {
	var out []Chunk
	for off := 0; off < len(stream); off += size {
		end := min(off+size, len(stream))
		out = append(out, Chunk{Offset: uint64(off), Dir: dir, Data: stream[off:end]})
	}
	return out
}

// streamDirs returns the directions of the client and server streams for role.
func streamDirs(role Role) (client, server Direction) {
	if role == RoleClient {
		return DirSent, DirReceived
	}
	return DirReceived, DirSent
}

// runChunks feeds chunks then a final (empty) chunk with finalFlags, and returns the result.
func runChunks(t *testing.T, role Role, chunks []Chunk, finalFlags uint8) *Result {
	t.Helper()
	s := NewSession(role, false, t0)
	for i, c := range chunks {
		if r, done := s.Add(c, t0.Add(time.Duration(i)*time.Millisecond)); done {
			require.NotNil(t, r)
			return r
		}
	}
	r, done := s.Add(Chunk{Flags: FlagFinal | finalFlags}, t0.Add(time.Second))
	require.True(t, done, "FlagFinal must finish the session")
	require.NotNil(t, r)
	return r
}

// runStreams feeds the whole client stream, then the whole server stream, in chunks of size.
func runStreams(t *testing.T, role Role, c2s, s2c []byte, size int) *Result {
	t.Helper()
	cd, sd := streamDirs(role)
	chunks := append(splitChunks(c2s, cd, size), splitChunks(s2c, sd, size)...)
	return runChunks(t, role, chunks, 0)
}

func hybridHandshake(t *testing.T) (c2s, s2c []byte) {
	cc, sc := defaultConfigs(t)
	return recordHandshake(t, cc, sc)
}

func TestSessionTLS13Hybrid(t *testing.T) {
	c2s, s2c := hybridHandshake(t)
	r := runStreams(t, RoleClient, c2s, s2c, 1<<20)
	require.True(t, r.Complete, r.IncompleteReason)
	require.Empty(t, r.IncompleteReason)
	require.NotNil(t, r.Client)
	require.NotNil(t, r.Server)
	require.Nil(t, r.HRR)
	require.Equal(t, uint16(0x11ec), r.Server.KeyShareGroup)
	require.Equal(t, "encrypted_tls13", r.CertVisibility)

	f := BuildEventFields(RoleClient, r)
	require.Equal(t, "client", f.Role)
	require.True(t, f.PQKeyExchange)
	require.Equal(t, "X25519MLKEM768", f.KeyExchangeGroup)
	require.Equal(t, "[]", f.Certificates)
	require.Equal(t, "TLS 1.3", f.Version)
	require.Equal(t, "example.test", f.SNI)
	require.Contains(t, f.ClientKeyShareGroups, "X25519MLKEM768")
	require.False(t, f.HelloRetryRequest)
	require.False(t, f.Resumed)
	require.True(t, f.Complete)
}

func TestSessionServerRole(t *testing.T) {
	c2s, s2c := hybridHandshake(t)
	rc := runStreams(t, RoleClient, c2s, s2c, 1<<20)
	rs := runStreams(t, RoleServer, c2s, s2c, 1<<20)
	fc := BuildEventFields(RoleClient, rc)
	fs := BuildEventFields(RoleServer, rs)
	require.Equal(t, "server", fs.Role)
	fc.Role = "server"
	require.Equal(t, fc, fs)
}

func TestSessionHRRWithCompatCCS(t *testing.T) {
	// Go's client always sends a share for X25519MLKEM768 whenever it offers it, so an HRR
	// requesting the hybrid group cannot be forced with Go; use secp256r1 instead.
	cc, sc := defaultConfigs(t)
	cc.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256}
	sc.CurvePreferences = []tls.CurveID{tls.CurveP256}
	c2s, s2c := recordHandshake(t, cc, sc)

	// The server's stream is: HRR record, compat CCS record, final ServerHello record.
	var types []byte
	for rest := s2c; len(rest) >= 5 && len(types) < 3; {
		n := int(rest[3])<<8 | int(rest[4])
		types = append(types, rest[0])
		rest = rest[5+n:]
	}
	require.Equal(t, []byte{recordTypeHandshake, recordTypeCCS, recordTypeHandshake}, types)

	for _, size := range []int{1 << 20, 7} {
		r := runStreams(t, RoleClient, c2s, s2c, size)
		require.True(t, r.Complete, r.IncompleteReason)
		f := BuildEventFields(RoleClient, r)
		require.True(t, f.HelloRetryRequest)
		require.Equal(t, "secp256r1", f.HRRRequestedGroup)
		require.Equal(t, "secp256r1", f.KeyExchangeGroup)
		require.False(t, f.PQKeyExchange)
		require.Equal(t, "encrypted_tls13", f.CertVisibility)
	}
}

func tls12Configs(t testing.TB) (cc, sc *tls.Config) {
	cc, sc = defaultConfigs(t)
	cc.MaxVersion = tls.VersionTLS12
	sc.MaxVersion = tls.VersionTLS12
	return cc, sc
}

func TestSessionTLS12Cert(t *testing.T) {
	cc, sc := tls12Configs(t)
	c2s, s2c := recordHandshake(t, cc, sc)
	r := runStreams(t, RoleClient, c2s, s2c, 1<<20)
	require.True(t, r.Complete, r.IncompleteReason)
	require.NotZero(t, r.TLS12Group)

	f := BuildEventFields(RoleClient, r)
	require.Equal(t, "plaintext", f.CertVisibility)
	require.Equal(t, "TLS 1.2", f.Version)
	require.Equal(t, GroupName(r.TLS12Group), f.KeyExchangeGroup)
	require.Equal(t, "RSA", f.LeafPubkeyAlg)
	require.Equal(t, uint16(2048), f.LeafKeySize)
	require.NotEmpty(t, f.LeafSigAlg)
	require.False(t, f.Resumed)

	var certs []CertInfo
	require.NoError(t, json.Unmarshal([]byte(f.Certificates), &certs))
	require.Len(t, certs, 1)
	require.Equal(t, "RSA", certs[0].PublicKeyAlgorithm)
}

func TestSessionTLS12Resumed(t *testing.T) {
	cc, sc := tls12Configs(t)
	cc.ClientSessionCache = tls.NewLRUClientSessionCache(4)
	recordHandshake(t, cc, sc)
	c2s, s2c := recordHandshake(t, cc, sc)

	// Go resumes TLS 1.2 with a session ticket and echoes the client's random session ID.
	ch := firstMsg(t, c2s)
	sh := firstMsg(t, s2c)
	chp, err := ParseClientHello(ch.Body)
	require.NoError(t, err)
	shp, err := ParseServerHello(sh.Body)
	require.NoError(t, err)
	require.NotEmpty(t, chp.SessionID)
	require.Equal(t, chp.SessionID, shp.SessionID)

	r := runStreams(t, RoleClient, c2s, s2c, 1<<20)
	require.True(t, r.Complete, r.IncompleteReason)
	require.Empty(t, r.Certs)
	f := BuildEventFields(RoleClient, r)
	require.True(t, f.Resumed)
	require.Equal(t, "not_sent_resumed", f.CertVisibility)
	require.Equal(t, "[]", f.Certificates)
	require.Equal(t, "", f.LeafPubkeyAlg)
}

func TestSessionTLS13Resumed(t *testing.T) {
	cc, sc := defaultConfigs(t)
	cc.ClientSessionCache = tls.NewLRUClientSessionCache(4)
	recordHandshakeReadTicket(t, cc, sc)
	c2s, s2c := recordHandshake(t, cc, sc)
	r := runStreams(t, RoleClient, c2s, s2c, 1<<20)
	require.True(t, r.Complete, r.IncompleteReason)
	f := BuildEventFields(RoleClient, r)
	require.True(t, f.Resumed)
	require.Equal(t, "not_sent_resumed", f.CertVisibility)
}

// recordHandshakeReadTicket runs a TLS 1.3 handshake where the client reads one application
// byte, so it processes the server's post-handshake NewSessionTicket.
func recordHandshakeReadTicket(t *testing.T, cc, sc *tls.Config) {
	t.Helper()
	cp, sp, err := tcpPair()
	require.NoError(t, err)
	defer cp.Close()
	defer sp.Close()
	deadline := time.Now().Add(10 * time.Second)
	_ = cp.SetDeadline(deadline)
	_ = sp.SetDeadline(deadline)
	errc := make(chan error, 1)
	go func() {
		s := tls.Server(sp, sc)
		if err := s.Handshake(); err != nil {
			errc <- err
			return
		}
		_, err := s.Write([]byte{1})
		errc <- err
	}()
	c := tls.Client(cp, cc)
	require.NoError(t, c.Handshake())
	buf := make([]byte, 1)
	_, err = c.Read(buf)
	require.NoError(t, err)
	require.NoError(t, <-errc)
}

func firstMsg(t *testing.T, stream []byte) HandshakeMsg {
	t.Helper()
	var rr RecordReader
	rr.Write(stream)
	m, ok, err := rr.Next()
	require.NoError(t, err)
	require.True(t, ok)
	return m
}

func TestSessionOneByteChunks(t *testing.T) {
	for _, name := range []string{"tls13", "tls12"} {
		t.Run(name, func(t *testing.T) {
			var c2s, s2c []byte
			if name == "tls13" {
				c2s, s2c = hybridHandshake(t)
			} else {
				cc, sc := tls12Configs(t)
				c2s, s2c = recordHandshake(t, cc, sc)
			}
			whole := runStreams(t, RoleClient, c2s, s2c, 1<<20)
			single := runStreams(t, RoleClient, c2s, s2c, 1)
			require.Equal(t, whole, single)
			require.True(t, single.Complete)
		})
	}
}

func TestSessionOverlappingChunks(t *testing.T) {
	c2s, s2c := hybridHandshake(t)
	whole := runStreams(t, RoleClient, c2s, s2c, 1<<20)

	// Resend every chunk overlapping the previous one by a few bytes.
	var chunks []Chunk
	for _, st := range []struct {
		b []byte
		d Direction
	}{{c2s, DirSent}, {s2c, DirReceived}} {
		for _, c := range splitChunks(st.b, st.d, 10) {
			if c.Offset >= 3 {
				c.Offset -= 3
				c.Data = st.b[c.Offset : int(c.Offset)+3+len(c.Data)]
			}
			chunks = append(chunks, c)
		}
	}
	require.Equal(t, whole, runChunks(t, RoleClient, chunks, 0))
}

func TestSessionGap(t *testing.T) {
	c2s, s2c := hybridHandshake(t)
	chunks := splitChunks(c2s, DirSent, 16)
	require.Greater(t, len(chunks), 4)
	chunks = append(chunks[:2], chunks[3:]...) // drop a chunk inside the ClientHello
	chunks = append(chunks, splitChunks(s2c, DirReceived, 16)...)
	r := runChunks(t, RoleClient, chunks, 0)
	f := BuildEventFields(RoleClient, r)
	require.False(t, f.Complete)
	require.Equal(t, "chunks_lost", f.IncompleteReason)
}

func TestSessionFlagLost(t *testing.T) {
	c2s, _ := hybridHandshake(t)
	r := runChunks(t, RoleClient, splitChunks(c2s, DirSent, 64), FlagLost|FlagCapReached)
	require.False(t, r.Complete)
	require.Equal(t, "chunks_lost", r.IncompleteReason)
}

func TestSessionClosedBeforeServerHello(t *testing.T) {
	c2s, _ := hybridHandshake(t)
	for _, role := range []Role{RoleClient, RoleServer} {
		cd, _ := streamDirs(role)
		r := runChunks(t, role, splitChunks(c2s, cd, 100), 0)
		f := BuildEventFields(role, r)
		require.False(t, f.Complete)
		require.Equal(t, "server_hello_not_seen", f.IncompleteReason)
		require.NotEmpty(t, f.ClientKeyShareGroups)
		require.Equal(t, "example.test", f.SNI)
		require.Equal(t, "", f.Version)
		require.Equal(t, "", f.KeyExchangeGroup)
		require.Equal(t, "not_observed", f.CertVisibility)
		require.Equal(t, "[]", f.Certificates)
	}
}

func TestSessionGarbageAfter16(t *testing.T) {
	stream := []byte{0x16, 0x03, 0x01, 0xff, 0xff}
	junk := make([]byte, 300)
	rand.New(rand.NewSource(1)).Read(junk)
	stream = append(stream, junk...)
	r := runChunks(t, RoleClient, splitChunks(stream, DirSent, 50), 0)
	require.False(t, r.Complete)
	require.Equal(t, "parse_error", r.IncompleteReason)
}

func TestSessionCapReached(t *testing.T) {
	c2s, _ := hybridHandshake(t)
	partial := c2s[:200]
	r := runChunks(t, RoleClient, splitChunks(partial, DirSent, 64), FlagCapReached)
	require.False(t, r.Complete)
	require.Equal(t, "cap_reached", r.IncompleteReason)
	require.Nil(t, r.Client)
}

func TestSessionFinishAndLastSeen(t *testing.T) {
	c2s, _ := hybridHandshake(t)
	s := NewSession(RoleClient, false, t0)
	require.Equal(t, t0, s.LastSeen())
	t1 := t0.Add(5 * time.Second)
	_, done := s.Add(Chunk{Dir: DirSent, Data: c2s}, t1)
	require.False(t, done)
	require.Equal(t, t1, s.LastSeen())
	r := s.Finish("timeout")
	require.False(t, r.Complete)
	require.Equal(t, "timeout", r.IncompleteReason)
	require.NotNil(t, r.Client)

	// Further chunks are ignored after the session finished.
	r2, done := s.Add(Chunk{Flags: FlagFinal}, t1)
	require.False(t, done)
	require.Nil(t, r2)
}

func TestSessionIncludeDER(t *testing.T) {
	cc, sc := tls12Configs(t)
	c2s, s2c := recordHandshake(t, cc, sc)
	s := NewSession(RoleClient, true, t0)
	_, done := s.Add(Chunk{Dir: DirSent, Data: c2s}, t0)
	require.False(t, done)
	r, done := s.Add(Chunk{Dir: DirReceived, Data: s2c}, t0)
	require.True(t, done)
	require.Len(t, r.Certs, 1)
	require.NotEmpty(t, r.Certs[0].DER)
}

func FuzzSessionAdd(f *testing.F) {
	cc, sc := defaultConfigs(f)
	if c2s, s2c, cerr, serr := recordHandshakeErr(cc, sc); cerr == nil && serr == nil {
		f.Add(c2s, s2c, uint8(0), uint8(0))
		f.Add(c2s, s2c, uint8(13), uint8(3))
	}
	cc, sc = tls12Configs(f)
	if c2s, s2c, cerr, serr := recordHandshakeErr(cc, sc); cerr == nil && serr == nil {
		f.Add(c2s, s2c, uint8(0), uint8(0))
		f.Add(c2s, s2c, uint8(5), uint8(2))
	}
	f.Add([]byte{0x16, 0x03, 0x01, 0xff, 0xff, 1, 2, 3}, []byte{}, uint8(1), uint8(1))

	f.Fuzz(func(t *testing.T, c2s, s2c []byte, size, mode uint8) {
		role := Role(mode & 1)
		cd, sd := streamDirs(role)
		n := int(size)%64 + 1
		if size == 0 {
			n = 1 << 20
		}
		var chunks []Chunk
		a, b := splitChunks(c2s, cd, n), splitChunks(s2c, sd, n)
		for i := 0; i < len(a) || i < len(b); i++ {
			if i < len(a) {
				chunks = append(chunks, a[i])
			}
			if i < len(b) {
				chunks = append(chunks, b[i])
			}
		}
		if mode&2 != 0 {
			// Overlap and skew offsets.
			for i := range chunks {
				if i%3 == 1 && chunks[i].Offset > 0 {
					chunks[i].Offset--
				}
			}
		}
		if mode&4 != 0 && len(chunks) > 2 {
			chunks = append(chunks[:1], chunks[2:]...)
		}
		s := NewSession(role, mode&8 != 0, t0)
		var r *Result
		for _, c := range chunks {
			if res, done := s.Add(c, t0); done {
				r = res
				break
			}
		}
		if r == nil {
			r, _ = s.Add(Chunk{Flags: FlagFinal | (mode>>4)&7}, t0)
		}
		if r == nil {
			r = s.Finish("timeout")
		}
		f := BuildEventFields(role, r)
		if !json.Valid([]byte(f.Certificates)) {
			t.Fatalf("invalid certificates JSON: %q", f.Certificates)
		}
		_ = s.Finish("gadget_stopped")
	})
}

func TestSessionServerStreamFirst(t *testing.T) {
	// Directions may be delivered in any order: the result waits for the ClientHello.
	c2s, s2c := hybridHandshake(t)
	want := runStreams(t, RoleClient, c2s, s2c, 1<<20)
	chunks := append(splitChunks(s2c, DirReceived, 1<<20), splitChunks(c2s, DirSent, 1<<20)...)
	require.Equal(t, want, runChunks(t, RoleClient, chunks, 0))

	// Without any client bytes, the server-side data is kept and the reason says so.
	r := runChunks(t, RoleClient, splitChunks(s2c, DirReceived, 1<<20), 0)
	require.False(t, r.Complete)
	require.Equal(t, "client_hello_not_seen", r.IncompleteReason)
	require.NotNil(t, r.Server)
}

func TestSessionTLS12ClosedBeforeServerHelloDone(t *testing.T) {
	cc, sc := tls12Configs(t)
	c2s, s2c := recordHandshake(t, cc, sc)
	sh := firstMsg(t, s2c)
	cut := 5 + 4 + len(sh.Body) + 20 // ServerHello record plus part of the next record
	r := runStreams(t, RoleClient, c2s, s2c[:cut], 1<<20)
	require.False(t, r.Complete)
	require.Equal(t, "handshake_incomplete", r.IncompleteReason)
	require.NotNil(t, r.Server)
}

// alertRecord is a plaintext fatal handshake_failure alert.
var alertRecord = []byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28}

func TestSessionAlertReceived(t *testing.T) {
	c2s, _ := hybridHandshake(t)
	for _, role := range []Role{RoleClient, RoleServer} {
		cd, sd := streamDirs(role)
		// The server rejects the ClientHello with an alert and closes.
		chunks := append(splitChunks(c2s, cd, 100), splitChunks(alertRecord, sd, 100)...)
		r := runChunks(t, role, chunks, 0)
		require.False(t, r.Complete, role)
		require.Equal(t, ReasonAlertReceived, r.IncompleteReason, role)
		require.NotNil(t, r.Client, role)
	}
}

func TestSessionAlertAfterLossOrCap(t *testing.T) {
	c2s, _ := hybridHandshake(t)
	chunks := append(splitChunks(c2s, DirSent, 100), splitChunks(alertRecord, DirReceived, 100)...)
	require.Equal(t, ReasonChunksLost, runChunks(t, RoleClient, chunks, FlagLost).IncompleteReason)
	require.Equal(t, ReasonCapReached, runChunks(t, RoleClient, chunks, FlagCapReached).IncompleteReason)
}

func TestSessionAlertAfterServerHelloTLS12(t *testing.T) {
	cc, sc := tls12Configs(t)
	c2s, s2c := recordHandshake(t, cc, sc)
	sh := firstMsg(t, s2c)
	cut := 5 + 4 + len(sh.Body) // the ServerHello record alone
	server := append(append([]byte(nil), s2c[:cut]...), alertRecord...)
	r := runStreams(t, RoleClient, c2s, server, 1<<20)
	require.False(t, r.Complete)
	require.Equal(t, ReasonAlertReceived, r.IncompleteReason)
	require.NotNil(t, r.Server)
}
