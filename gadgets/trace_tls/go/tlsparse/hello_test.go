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
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
)

// messages returns all handshake messages parseable from stream.
func messages(t *testing.T, stream []byte) ([]HandshakeMsg, *RecordReader) {
	t.Helper()
	r := &RecordReader{}
	r.Write(stream)
	var out []HandshakeMsg
	for {
		m, ok, err := r.Next()
		require.NoError(t, err)
		if !ok {
			return out, r
		}
		out = append(out, m)
	}
}

func first(msgs []HandshakeMsg, typ uint8) (HandshakeMsg, bool) {
	for _, m := range msgs {
		if m.Type == typ {
			return m, true
		}
	}
	return HandshakeMsg{}, false
}

func TestClientHelloHybridDefault(t *testing.T) {
	cc, sc := defaultConfigs(t)
	c2s, _ := recordHandshake(t, cc, sc)
	msgs, _ := messages(t, c2s)
	m, ok := first(msgs, 1)
	require.True(t, ok)
	ch, err := ParseClientHello(m.Body)
	require.NoError(t, err)
	require.Contains(t, ch.KeyShareGroups, uint16(0x11EC))
	require.Contains(t, ch.SupportedVersions, uint16(0x0304))
	require.Equal(t, "example.test", ch.SNI)
	require.NotEmpty(t, ch.CipherSuites)
	require.NotEmpty(t, ch.SupportedGroups)
	require.NotEmpty(t, ch.SignatureAlgorithms)
}

func finalServerHello(t *testing.T, s2c []byte) *ServerHello {
	t.Helper()
	msgs, _ := messages(t, s2c)
	var last *ServerHello
	for _, m := range msgs {
		if m.Type != 2 {
			continue
		}
		sh, err := ParseServerHello(m.Body)
		require.NoError(t, err)
		if !sh.IsHRR {
			last = sh
		}
	}
	require.NotNil(t, last)
	return last
}

func TestServerHelloHybrid(t *testing.T) {
	cc, sc := defaultConfigs(t)
	_, s2c := recordHandshake(t, cc, sc)
	sh := finalServerHello(t, s2c)
	require.Equal(t, uint16(0x0304), sh.Version)
	require.Equal(t, uint16(0x11EC), sh.KeyShareGroup)
	require.False(t, sh.IsHRR)
}

func TestServerHelloClassical(t *testing.T) {
	cc, sc := defaultConfigs(t)
	sc.CurvePreferences = []tls.CurveID{tls.X25519}
	_, s2c := recordHandshake(t, cc, sc)
	sh := finalServerHello(t, s2c)
	require.Equal(t, uint16(0x001D), sh.KeyShareGroup)
}

func TestTLS12ECDHE(t *testing.T) {
	cc, sc := defaultConfigs(t)
	cc.MaxVersion = tls.VersionTLS12
	sc.MaxVersion = tls.VersionTLS12
	_, s2c := recordHandshake(t, cc, sc)
	msgs, _ := messages(t, s2c)
	var types []uint8
	for _, m := range msgs {
		types = append(types, m.Type)
	}
	require.True(t, slices.Contains(types, 11), "types=%v", types)
	require.True(t, slices.Contains(types, 14), "types=%v", types)
	m, _ := first(msgs, 2)
	sh, err := ParseServerHello(m.Body)
	require.NoError(t, err)
	require.Equal(t, uint16(0x0303), sh.Version)
	m, ok := first(msgs, 12)
	require.True(t, ok)
	curve, ok := ParseServerKeyExchangeCurve(m.Body)
	require.True(t, ok)
	require.Equal(t, uint16(0x001D), curve)
}

func TestRecordReaderSplitAcrossWrites(t *testing.T) {
	cc, sc := defaultConfigs(t)
	c2s, _ := recordHandshake(t, cc, sc)
	whole, _ := messages(t, c2s)
	want, ok := first(whole, 1)
	require.True(t, ok)

	r := &RecordReader{}
	for i, b := range c2s {
		r.Write([]byte{b})
		m, ok, err := r.Next()
		require.NoError(t, err)
		if ok {
			if m.Type == 1 {
				require.Equal(t, want.Body, m.Body)
				// ClientHello must complete exactly at the end of its record.
				require.Equal(t, 5+len(want.Body)+4, i+1)
				return
			}
		}
	}
	t.Fatal("client hello never completed")
}

func TestRecordReaderStopsAtAppData(t *testing.T) {
	cc, sc := defaultConfigs(t)
	_, s2c := recordHandshake(t, cc, sc)
	_, r := messages(t, s2c)
	require.True(t, r.SawAppData)
	_, ok, err := r.Next()
	require.NoError(t, err)
	require.False(t, ok)
}

func TestRecordReaderErrors(t *testing.T) {
	r := &RecordReader{}
	r.Write([]byte{0x99, 3, 3, 0, 1, 0})
	_, _, err := r.Next()
	require.Error(t, err)

	r = &RecordReader{}
	r.Write([]byte{0x16, 3, 3, 0xff, 0xff})
	_, _, err = r.Next()
	require.Error(t, err)
}

func TestParseShortInput(t *testing.T) {
	for i := 0; i < 5; i++ {
		_, err := ParseClientHello(make([]byte, i))
		require.Error(t, err)
		_, err = ParseServerHello(make([]byte, i))
		require.Error(t, err)
		_, ok := ParseServerKeyExchangeCurve(make([]byte, i))
		require.False(t, ok)
	}
}

func hsRecord(typ byte, payload []byte) []byte {
	return append([]byte{typ, 3, 3, byte(len(payload) >> 8), byte(len(payload))}, payload...)
}

func hsMsg(typ byte, body []byte) []byte {
	return append([]byte{typ, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
}

func TestHelloRetryRequest(t *testing.T) {
	cc, sc := defaultConfigs(t)
	// Go's client always sends a share for the hybrid group when it is offered, so the HRR is
	// forced with a classical group instead: only an x25519 share is sent, the server wants P-256.
	cc.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256}
	sc.CurvePreferences = []tls.CurveID{tls.CurveP256}
	_, s2c := recordHandshake(t, cc, sc)
	msgs, r := messages(t, s2c)
	var shs []*ServerHello
	for _, m := range msgs {
		if m.Type == 2 {
			sh, err := ParseServerHello(m.Body)
			require.NoError(t, err)
			shs = append(shs, sh)
		}
	}
	require.Len(t, shs, 2)
	require.True(t, shs[0].IsHRR)
	require.Equal(t, uint16(0x0017), shs[0].KeyShareGroup)
	require.False(t, shs[1].IsHRR)
	require.Equal(t, uint16(0x0017), shs[1].KeyShareGroup)
	// Middlebox-compat CCS between the two hellos must not stop parsing.
	require.True(t, r.SawCCS)
}

func TestCCSBetweenHandshakeRecords(t *testing.T) {
	sh1 := hsMsg(2, []byte{1})
	sh2 := hsMsg(2, []byte{2})
	var stream []byte
	stream = append(stream, hsRecord(0x16, sh1)...)
	stream = append(stream, hsRecord(0x14, []byte{1})...)
	stream = append(stream, hsRecord(0x16, sh2)...)
	msgs, r := messages(t, stream)
	require.Len(t, msgs, 2)
	require.Equal(t, []byte{2}, msgs[1].Body)
	require.True(t, r.SawCCS)
}

func TestMultipleMessagesInOneRecord(t *testing.T) {
	payload := append(hsMsg(11, []byte{1, 2, 3}), hsMsg(14, nil)...)
	msgs, _ := messages(t, hsRecord(0x16, payload))
	require.Len(t, msgs, 2)
	require.Equal(t, uint8(11), msgs[0].Type)
	require.Equal(t, []byte{1, 2, 3}, msgs[0].Body)
	require.Equal(t, uint8(14), msgs[1].Type)
	require.Empty(t, msgs[1].Body)
}

func TestMessageSpansRecords(t *testing.T) {
	m := hsMsg(11, []byte{1, 2, 3, 4, 5})
	stream := append(hsRecord(0x16, m[:3]), hsRecord(0x16, m[3:])...)
	msgs, _ := messages(t, stream)
	require.Len(t, msgs, 1)
	require.Equal(t, []byte{1, 2, 3, 4, 5}, msgs[0].Body)
}

// Builds a ServerHello body with the given extensions (each already type+len+data).
func serverHelloBody(version uint16, exts ...[]byte) []byte {
	b := []byte{byte(version >> 8), byte(version)}
	b = append(b, make([]byte, 32)...)
	b = append(b, 0)       // session id len
	b = append(b, 0x13, 1) // cipher
	b = append(b, 0)       // compression
	var e []byte
	for _, x := range exts {
		e = append(e, x...)
	}
	b = append(b, byte(len(e)>>8), byte(len(e)))
	return append(b, e...)
}

func ext(typ uint16, data ...byte) []byte {
	return append([]byte{byte(typ >> 8), byte(typ), byte(len(data) >> 8), byte(len(data))}, data...)
}

func TestPSKAccepted(t *testing.T) {
	sh, err := ParseServerHello(serverHelloBody(0x0303, ext(43, 0x03, 0x04), ext(41, 0, 0)))
	require.NoError(t, err)
	require.True(t, sh.PSKAccepted)
	require.Equal(t, uint16(0x0304), sh.Version)
	require.Equal(t, uint16(0x1301), sh.CipherSuite)

	sh, err = ParseServerHello(serverHelloBody(0x0303))
	require.NoError(t, err)
	require.False(t, sh.PSKAccepted)
	require.Equal(t, uint16(0x0303), sh.Version)
}

func TestECHFlag(t *testing.T) {
	b := []byte{3, 3}
	b = append(b, make([]byte, 32)...)
	b = append(b, 0)             // session id
	b = append(b, 0, 2, 0x13, 1) // suites
	b = append(b, 1, 0)          // compression
	e := ext(0xFE0D, 0, 0, 0)
	b = append(b, byte(len(e)>>8), byte(len(e)))
	b = append(b, e...)
	ch, err := ParseClientHello(b)
	require.NoError(t, err)
	require.True(t, ch.ECH)
	require.Equal(t, []uint16{0x1301}, ch.CipherSuites)
}

func TestNextFalseAfterAppDataAndMoreWrites(t *testing.T) {
	r := &RecordReader{}
	r.Write(hsRecord(0x17, []byte{1, 2, 3}))
	_, ok, err := r.Next()
	require.NoError(t, err)
	require.False(t, ok)
	require.True(t, r.SawAppData)
	r.Write(hsRecord(0x16, hsMsg(2, []byte{1})))
	_, ok, err = r.Next()
	require.NoError(t, err)
	require.False(t, ok)
}

func TestAlertSetsFlag(t *testing.T) {
	r := &RecordReader{}
	r.Write(hsRecord(0x15, []byte{2, 40}))
	_, ok, err := r.Next()
	require.NoError(t, err)
	require.False(t, ok)
	require.True(t, r.SawAlert)
}

func TestEncryptedAlertAfterCCSNotPlaintext(t *testing.T) {
	r := &RecordReader{}
	r.SetEncryptedAfterCCS()
	r.Write(hsRecord(0x14, []byte{1}))
	r.Write(hsRecord(0x15, make([]byte, 26))) // encrypted alert
	_, ok, err := r.Next()
	require.NoError(t, err)
	require.False(t, ok)
	require.True(t, r.SawCCS)
	require.False(t, r.SawAlert)
}

func TestSetEncryptedAfterCCSTLS12(t *testing.T) {
	cc, sc := defaultConfigs(t)
	cc.MaxVersion = tls.VersionTLS12
	sc.MaxVersion = tls.VersionTLS12
	_, s2c := recordHandshake(t, cc, sc)

	r := &RecordReader{}
	r.SetEncryptedAfterCCS()
	r.Write(s2c)
	var types []uint8
	for {
		m, ok, err := r.Next()
		require.NoError(t, err)
		if !ok {
			break
		}
		types = append(types, m.Type)
	}
	require.Contains(t, types, uint8(14))
	require.True(t, r.SawCCS)
	// Only plaintext messages before CCS: hello, certificate, key exchange, hello done.
	for _, ty := range types {
		require.Contains(t, []uint8{2, 4, 11, 12, 14}, ty, "types=%v", types)
	}
	_, ok, err := r.Next()
	require.NoError(t, err)
	require.False(t, ok)
	// Still stopped after more data.
	r.Write(hsRecord(0x16, hsMsg(2, nil)))
	_, ok, err = r.Next()
	require.NoError(t, err)
	require.False(t, ok)
}

func TestEncryptedAfterCCSNotSetKeepsParsing(t *testing.T) {
	var stream []byte
	stream = append(stream, hsRecord(0x14, []byte{1})...)
	stream = append(stream, hsRecord(0x16, hsMsg(2, []byte{9}))...)
	msgs, _ := messages(t, stream)
	require.Len(t, msgs, 1)
}

func TestMalformedExtensions(t *testing.T) {
	// Truncated extension bodies in a ServerHello.
	for _, e := range [][]byte{ext(43, 3), ext(51, 0)} {
		_, err := ParseServerHello(serverHelloBody(0x0303, e))
		require.Error(t, err)
	}
	// Extension length runs past the end.
	_, err := ParseServerHello(serverHelloBody(0x0303, []byte{0, 43, 0, 9, 3}))
	require.Error(t, err)

	base := func(e []byte) []byte {
		b := []byte{3, 3}
		b = append(b, make([]byte, 32)...)
		b = append(b, 0, 0, 2, 0x13, 1, 1, 0)
		b = append(b, byte(len(e)>>8), byte(len(e)))
		return append(b, e...)
	}
	for _, typ := range []uint16{0, 10, 13, 16, 43, 50, 51} {
		// Inner list length claims more bytes than present.
		_, err := ParseClientHello(base(ext(typ, 0xff, 0xff, 1)))
		require.Error(t, err, "ext %d", typ)
		// Odd-length u16 list.
		if typ == 43 {
			_, err = ParseClientHello(base(ext(typ, 3, 3, 4, 3)))
		} else {
			_, err = ParseClientHello(base(ext(typ, 0, 1, 1)))
		}
		require.Error(t, err, "ext %d odd", typ)
	}
}
