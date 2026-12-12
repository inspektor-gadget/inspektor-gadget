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

package tests

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	gadgettesting "github.com/inspektor-gadget/inspektor-gadget/gadgets/testing"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators"
	_ "github.com/inspektor-gadget/inspektor-gadget/pkg/operators/ebpf"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/testing/gadgetrunner"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/testing/utils"
)

// Values shared with program.bpf.c and go/tlsparse.
const (
	roleClient = 0
	roleServer = 1

	dirSent     = 0
	dirReceived = 1

	flagFinal = 1
	flagLost  = 2
	flagCap   = 4
)

// chunkEvent is an event of the raw chunks data source. Task 6 hides that data
// source behind the WASM module and rewrites these assertions.
type chunkEvent struct {
	Proc       utils.Process `json:"proc"`
	SocketID   uint64        `json:"socket_id"`
	Offset     uint64        `json:"offset"`
	Len        uint32        `json:"len"`
	Direction  uint8         `json:"direction"`
	Role       uint8         `json:"role"`
	Flags      uint8         `json:"flags"`
	Family     uint8         `json:"family"`
	LocalPort  uint16        `json:"local_port"`
	RemotePort uint16        `json:"remote_port"`
	Data       []int         `json:"data"`
}

// conn identifies the two sockets of a loopback connection by the ports seen
// from the client socket.
type conn struct {
	clientPort uint16
	serverPort uint16
}

func (c conn) clientChunks(events []chunkEvent) []chunkEvent {
	var out []chunkEvent
	for _, e := range events {
		if e.LocalPort == c.clientPort && e.RemotePort == c.serverPort {
			out = append(out, e)
		}
	}
	return out
}

func (c conn) serverChunks(events []chunkEvent) []chunkEvent {
	var out []chunkEvent
	for _, e := range events {
		if e.LocalPort == c.serverPort && e.RemotePort == c.clientPort {
			out = append(out, e)
		}
	}
	return out
}

type testDef struct {
	paramValues   map[string]string
	generateEvent func() (conn, error)
	validateEvent func(t *testing.T, info *utils.RunnerInfo, c conn, events []chunkEvent)
}

func TestTraceTLSGadget(t *testing.T) {
	gadgettesting.InitUnitTest(t)
	testCases := map[string]testDef{
		"tls13_loopback": {
			generateEvent: func() (conn, error) { return runTLS(tls.VersionTLS13) },
			validateEvent: func(t *testing.T, info *utils.RunnerInfo, c conn, events []chunkEvent) {
				chunks := c.clientChunks(events)
				require.NotEmpty(t, chunks, "no chunks for the client socket")

				var final bool
				nextOff := [2]uint64{}
				for _, e := range chunks {
					require.Equal(t, uint8(roleClient), e.Role, "role")
					require.Zero(t, e.Flags&flagLost, "lost flag")
					if e.Flags&flagFinal != 0 {
						require.Zero(t, e.Len, "final marker length")
						final = true
						continue
					}
					require.False(t, final, "chunk after final marker")
					require.Equal(t, uint32(info.Pid), e.Proc.Pid, "pid")
					require.LessOrEqual(t, int(e.Len), len(e.Data), "len")
					require.Less(t, e.Direction, uint8(2), "direction")
					require.Equal(t, nextOff[e.Direction], e.Offset, "offsets are contiguous per direction")
					if e.Direction == dirSent && e.Offset == 0 {
						require.GreaterOrEqual(t, e.Len, uint32(2))
						require.Equal(t, 0x16, e.Data[0], "handshake record")
						require.Equal(t, 0x03, e.Data[1], "TLS major version")
					}
					nextOff[e.Direction] += uint64(e.Len)
				}
				require.True(t, final, "no final marker")
				require.NotZero(t, nextOff[dirSent], "no sent bytes")
				require.NotZero(t, nextOff[dirReceived], "no received bytes")
			},
		},
		"server_role": {
			generateEvent: func() (conn, error) { return runTLS(tls.VersionTLS13) },
			validateEvent: func(t *testing.T, info *utils.RunnerInfo, c conn, events []chunkEvent) {
				chunks := c.serverChunks(events)
				require.NotEmpty(t, chunks, "no chunks for the server socket")
				for _, e := range chunks {
					require.Equal(t, uint8(roleServer), e.Role, "role")
				}
				for _, e := range chunks {
					if e.Direction == dirReceived && e.Offset == 0 && e.Len > 0 {
						require.Equal(t, 0x16, e.Data[0], "ClientHello record")
						return
					}
				}
				require.Fail(t, "no received chunk at offset 0 for the server socket")
			},
		},
		"plain_tcp_no_chunks": {
			generateEvent: runPlainTCP,
			validateEvent: func(t *testing.T, info *utils.RunnerInfo, c conn, events []chunkEvent) {
				require.Empty(t, c.clientChunks(events), "chunks for the plain TCP client")
				require.Empty(t, c.serverChunks(events), "chunks for the plain TCP server")
			},
		},
		"cap_reached": {
			paramValues: map[string]string{
				"operator.oci.ebpf.max-bytes-per-flow": "64",
			},
			generateEvent: func() (conn, error) { return runTLS(tls.VersionTLS13) },
			validateEvent: func(t *testing.T, info *utils.RunnerInfo, c conn, events []chunkEvent) {
				chunks := c.clientChunks(events)
				require.NotEmpty(t, chunks, "no chunks for the client socket")

				var sent uint64
				var capped bool
				for _, e := range chunks {
					if e.Direction == dirSent {
						sent += uint64(e.Len)
					}
					if e.Flags&flagFinal != 0 && e.Flags&flagCap != 0 {
						capped = true
					}
				}
				require.True(t, capped, "no final marker with the cap flag")
				require.LessOrEqual(t, sent, uint64(64), "bytes captured beyond the cap")
			},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var c conn
			runner := utils.NewRunnerWithTest(t, &utils.RunnerConfig{})
			onGadgetRun := func(gadgetCtx operators.GadgetContext) error {
				utils.RunWithRunner(t, runner, func() error {
					var err error
					c, err = testCase.generateEvent()
					return err
				})
				return nil
			}
			opts := gadgetrunner.GadgetRunnerOpts[chunkEvent]{
				Image:       "trace_tls",
				Timeout:     5 * time.Second,
				ParamValues: testCase.paramValues,
				OnGadgetRun: onGadgetRun,
			}
			gadgetRunner := gadgetrunner.NewGadgetRunner(t, opts)

			gadgetRunner.RunGadget()

			testCase.validateEvent(t, runner.Info, c, gadgetRunner.CapturedEvents)
		})
	}
}

func selfSignedCert() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "trace-tls.test"},
		DNSNames:     []string{"trace-tls.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

func portOf(addr net.Addr) uint16 {
	return uint16(addr.(*net.TCPAddr).Port)
}

// serve accepts one connection on ln and runs handle on it in the background.
func serve(ln net.Listener, handle func(net.Conn) error) <-chan error {
	done := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			done <- err
			return
		}
		defer c.Close()
		done <- handle(c)
	}()
	return done
}

// runTLS runs a TLS handshake and a short echo over loopback. The listening
// and the connecting sockets are created by the caller's thread, so they live
// in the runner's network namespace.
func runTLS(version uint16) (conn, error) {
	cert, err := selfSignedCert()
	if err != nil {
		return conn{}, fmt.Errorf("creating certificate: %w", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return conn{}, fmt.Errorf("listening: %w", err)
	}
	defer ln.Close()

	done := serve(ln, func(c net.Conn) error {
		s := tls.Server(c, &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   version,
			MaxVersion:   version,
		})
		buf := make([]byte, 5)
		if _, err := io.ReadFull(s, buf); err != nil {
			return fmt.Errorf("server reading: %w", err)
		}
		if _, err := s.Write(buf); err != nil {
			return fmt.Errorf("server writing: %w", err)
		}
		return s.Close()
	})

	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		return conn{}, fmt.Errorf("dialing: %w", err)
	}
	c := conn{clientPort: portOf(raw.LocalAddr()), serverPort: portOf(raw.RemoteAddr())}

	client := tls.Client(raw, &tls.Config{
		ServerName:         "trace-tls.test",
		InsecureSkipVerify: true,
		MinVersion:         version,
		MaxVersion:         version,
	})
	if _, err := client.Write([]byte("hello")); err != nil {
		client.Close()
		return c, fmt.Errorf("client writing: %w", err)
	}
	buf := make([]byte, 5)
	if _, err := io.ReadFull(client, buf); err != nil {
		client.Close()
		return c, fmt.Errorf("client reading: %w", err)
	}
	client.Close()

	if err := <-done; err != nil {
		return c, err
	}
	return c, nil
}

// runPlainTCP sends a cleartext HTTP request over loopback.
func runPlainTCP() (conn, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return conn{}, fmt.Errorf("listening: %w", err)
	}
	defer ln.Close()

	req := []byte("GET / HTTP/1.0\r\n\n")
	done := serve(ln, func(c net.Conn) error {
		buf := make([]byte, len(req))
		if _, err := io.ReadFull(c, buf); err != nil {
			return fmt.Errorf("server reading: %w", err)
		}
		_, err := c.Write([]byte("HTTP/1.0 200 OK\r\n\r\n"))
		return err
	})

	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		return conn{}, fmt.Errorf("dialing: %w", err)
	}
	c := conn{clientPort: portOf(raw.LocalAddr()), serverPort: portOf(raw.RemoteAddr())}
	defer raw.Close()

	if _, err := raw.Write(req); err != nil {
		return c, fmt.Errorf("client writing: %w", err)
	}
	if _, err := io.ReadAll(raw); err != nil {
		return c, fmt.Errorf("client reading: %w", err)
	}
	if err := <-done; err != nil {
		return c, err
	}
	return c, nil
}
