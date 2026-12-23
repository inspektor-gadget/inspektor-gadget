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
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"runtime"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	gadgettesting "github.com/inspektor-gadget/inspektor-gadget/gadgets/testing"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/container-utils/cgroups"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-service/api"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators"
	_ "github.com/inspektor-gadget/inspektor-gadget/pkg/operators/ebpf"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/testing/gadgetrunner"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/testing/utils"
)

// ExpectedTLSEvent holds the fields of a tls event the test checks.
type ExpectedTLSEvent struct {
	Comm                 string `json:"comm"`
	Pid                  uint32 `json:"pid"`
	Role                 string `json:"role"`
	SNI                  string `json:"sni"`
	Version              string `json:"version"`
	KeyExchangeGroup     string `json:"key_exchange_group"`
	PQKeyExchange        bool   `json:"pq_key_exchange"`
	CertVisibility       string `json:"cert_visibility"`
	Complete             bool   `json:"complete"`
	IncompleteReason     string `json:"incomplete_reason"`
	ClientKeyShareGroups string `json:"client_key_share_groups"`
	LeafPubkeyAlg        string `json:"leaf_pubkey_alg"`
}

// tlsEvent is a captured tls event. The ports tell the connections of the
// parallel test cases apart.
type tlsEvent struct {
	ExpectedTLSEvent
	ClientPort uint16 `json:"client_port"`
	ServerPort uint16 `json:"server_port"`
}

// conn identifies a loopback connection by its client and server ports.
type conn struct {
	clientPort uint16
	serverPort uint16
}

// events returns the tls events of the connection with the given role.
func (c conn) events(events []tlsEvent, role string) []ExpectedTLSEvent {
	var out []ExpectedTLSEvent
	for _, e := range events {
		if e.ClientPort == c.clientPort && e.ServerPort == c.serverPort && e.Role == role {
			out = append(out, e.ExpectedTLSEvent)
		}
	}
	return out
}

// event returns the only tls event of the connection with the given role.
func (c conn) event(t *testing.T, events []tlsEvent, role string) ExpectedTLSEvent {
	t.Helper()
	got := c.events(events, role)
	require.Len(t, got, 1, "%s events for %+v in %+v", role, c, events)
	return got[0]
}

type testDef struct {
	// paramValues are extra parameters of the gadget run.
	paramValues   map[string]string
	generateEvent func() (conn, error)
	validateEvent func(t *testing.T, info *utils.RunnerInfo, c conn, events []tlsEvent)
}

const serverName = "trace-tls.test"

// requirements skips the test on systems the gadget does not support.
func requirements(t *testing.T) {
	t.Helper()
	// tcp_recvmsg_locked exists since Linux 5.11. arm64 supports fentry and
	// fexit trampolines since Linux 6.0.
	if runtime.GOARCH == "arm64" {
		gadgettesting.MinimumKernelVersion(t, "6.0")
	} else {
		gadgettesting.MinimumKernelVersion(t, "5.11")
	}
	// The sock_ops program is attached to the cgroup v2 root.
	if _, err := cgroups.GetCgroupV2Mountpoint(); err != nil {
		t.Skipf("Skipping test: %v", err)
	}
}

func TestTraceTLSGadget(t *testing.T) {
	gadgettesting.InitUnitTest(t)
	requirements(t)
	testCases := map[string]testDef{
		"tls13_hybrid": {
			generateEvent: func() (conn, error) {
				return runTLS(&tls.Config{}, &tls.Config{})
			},
			validateEvent: func(t *testing.T, info *utils.RunnerInfo, c conn, events []tlsEvent) {
				client := c.event(t, events, "client")
				require.Equal(t, uint32(info.Pid), client.Pid, "pid")
				require.NotEmpty(t, client.Comm, "comm")
				require.Equal(t, serverName, client.SNI)
				require.Equal(t, "TLS 1.3", client.Version)
				require.Equal(t, "X25519MLKEM768", client.KeyExchangeGroup)
				require.True(t, client.PQKeyExchange, "pq_key_exchange")
				require.Equal(t, "encrypted_tls13", client.CertVisibility)
				require.True(t, client.Complete, "complete")
				require.Empty(t, client.IncompleteReason)
				require.Contains(t, client.ClientKeyShareGroups, "X25519MLKEM768")

				server := c.event(t, events, "server")
				require.Equal(t, uint32(info.Pid), server.Pid, "server pid")
				require.Equal(t, serverName, server.SNI)
				require.Equal(t, "TLS 1.3", server.Version)
				require.Equal(t, "X25519MLKEM768", server.KeyExchangeGroup)
				require.True(t, server.PQKeyExchange, "server pq_key_exchange")
				require.True(t, server.Complete, "server complete")
			},
		},
		"tls13_classical": {
			generateEvent: func() (conn, error) {
				curves := []tls.CurveID{tls.X25519}
				return runTLS(&tls.Config{CurvePreferences: curves}, &tls.Config{CurvePreferences: curves})
			},
			validateEvent: func(t *testing.T, info *utils.RunnerInfo, c conn, events []tlsEvent) {
				for _, role := range []string{"client", "server"} {
					e := c.event(t, events, role)
					require.Equal(t, "TLS 1.3", e.Version, role)
					require.Equal(t, "x25519", e.KeyExchangeGroup, role)
					require.False(t, e.PQKeyExchange, role)
					require.True(t, e.Complete, role)
				}
				require.Equal(t, "x25519", c.event(t, events, "client").ClientKeyShareGroups)
			},
		},
		"tls12_cert": {
			generateEvent: func() (conn, error) {
				return runTLS(&tls.Config{MaxVersion: tls.VersionTLS12}, &tls.Config{MaxVersion: tls.VersionTLS12})
			},
			validateEvent: func(t *testing.T, info *utils.RunnerInfo, c conn, events []tlsEvent) {
				for _, role := range []string{"client", "server"} {
					e := c.event(t, events, role)
					require.Equal(t, "TLS 1.2", e.Version, role)
					require.Equal(t, "plaintext", e.CertVisibility, role)
					require.Equal(t, "RSA", e.LeafPubkeyAlg, role)
					require.False(t, e.PQKeyExchange, role)
					require.True(t, e.Complete, role)
				}
			},
		},
		"client_only_peer_closes": {
			generateEvent: runPeerCloses,
			validateEvent: func(t *testing.T, info *utils.RunnerInfo, c conn, events []tlsEvent) {
				client := c.event(t, events, "client")
				require.Equal(t, uint32(info.Pid), client.Pid, "pid")
				require.Equal(t, serverName, client.SNI)
				require.False(t, client.Complete, "complete")
				require.Equal(t, "server_hello_not_seen", client.IncompleteReason)
				require.Empty(t, c.events(events, "server"), "the server never read the ClientHello")
			},
		},
		"cap_reached": {
			paramValues: map[string]string{
				"operator.oci.ebpf.max-bytes-per-flow": "64",
			},
			generateEvent: func() (conn, error) {
				return runTLS(&tls.Config{}, &tls.Config{})
			},
			validateEvent: func(t *testing.T, info *utils.RunnerInfo, c conn, events []tlsEvent) {
				for _, role := range []string{"client", "server"} {
					e := c.event(t, events, role)
					require.False(t, e.Complete, role)
					require.Equal(t, "cap_reached", e.IncompleteReason, role)
				}
			},
		},
		"interleaved_writers": {
			generateEvent: runInterleavedWriters,
			validateEvent: func(t *testing.T, info *utils.RunnerInfo, c conn, events []tlsEvent) {
				// Counting the bytes of the interrupted write twice would
				// reach the byte cap before the ServerHello.
				client := c.event(t, events, "client")
				require.Equal(t, serverName, client.SNI)
				require.Equal(t, "TLS 1.3", client.Version)
				require.True(t, client.Complete, "complete: %s", client.IncompleteReason)
			},
		},
		"msg_trunc_one_byte": {
			generateEvent: runMsgTrunc,
			validateEvent: func(t *testing.T, info *utils.RunnerInfo, c conn, events []tlsEvent) {
				server := c.event(t, events, "server")
				require.False(t, server.Complete, "complete")
				require.Equal(t, "chunks_lost", server.IncompleteReason)
			},
		},
		"fin_is_not_a_loss": {
			generateEvent: runDataAndFIN,
			validateEvent: func(t *testing.T, info *utils.RunnerInfo, c conn, events []tlsEvent) {
				for _, role := range []string{"client", "server"} {
					e := c.event(t, events, role)
					require.Equal(t, serverName, e.SNI, role)
					require.False(t, e.Complete, role)
					require.Equal(t, "server_hello_not_seen", e.IncompleteReason, role)
				}
			},
		},
		"plain_tcp_no_event": {
			generateEvent: runPlainTCP,
			validateEvent: func(t *testing.T, info *utils.RunnerInfo, c conn, events []tlsEvent) {
				require.Empty(t, c.events(events, "client"), "events for the plain TCP client")
				require.Empty(t, c.events(events, "server"), "events for the plain TCP server")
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
			// The runner does not fill in defaults for WASM params.
			paramValues := api.ParamValues{
				"operator.oci.wasm.include-raw-certificates": "true",
				"operator.oci.wasm.flow-timeout":             "10s",
			}
			for k, v := range testCase.paramValues {
				paramValues[k] = v
			}
			opts := gadgetrunner.GadgetRunnerOpts[tlsEvent]{
				Image:       "trace_tls",
				ParamValues: paramValues,
				Timeout:     5 * time.Second,
				OnGadgetRun: onGadgetRun,
			}
			gadgetRunner := gadgetrunner.NewGadgetRunner(t, opts)

			gadgetRunner.RunGadget()

			testCase.validateEvent(t, runner.Info, c, gadgetRunner.CapturedEvents)
		})
	}
}

// selfSignedCert returns an RSA certificate, so TLS 1.2 handshakes report an
// RSA leaf key.
func selfSignedCert() (tls.Certificate, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: serverName},
		DNSNames:     []string{serverName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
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

// runTLS runs a TLS handshake and a short echo over loopback with the given
// client and server configurations. The listening and the connecting sockets
// are created by the caller's thread, so they live in the runner's network
// namespace.
func runTLS(clientCfg, serverCfg *tls.Config) (conn, error) {
	cert, err := selfSignedCert()
	if err != nil {
		return conn{}, fmt.Errorf("creating certificate: %w", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return conn{}, fmt.Errorf("listening: %w", err)
	}
	defer ln.Close()

	serverCfg.Certificates = []tls.Certificate{cert}
	done := serve(ln, func(c net.Conn) error {
		s := tls.Server(c, serverCfg)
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

	clientCfg.ServerName = serverName
	clientCfg.InsecureSkipVerify = true
	client := tls.Client(raw, clientCfg)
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

// runPeerCloses sends a ClientHello to a server that closes the connection
// without reading it.
func runPeerCloses() (conn, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return conn{}, fmt.Errorf("listening: %w", err)
	}
	defer ln.Close()

	done := serve(ln, func(c net.Conn) error { return nil })

	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		return conn{}, fmt.Errorf("dialing: %w", err)
	}
	c := conn{clientPort: portOf(raw.LocalAddr()), serverPort: portOf(raw.RemoteAddr())}

	client := tls.Client(raw, &tls.Config{ServerName: serverName, InsecureSkipVerify: true})
	// The handshake fails: the server closes the connection.
	if err := client.Handshake(); err == nil {
		client.Close()
		return c, fmt.Errorf("handshake succeeded against a closing server")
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

// readRecord reads one TLS record.
func readRecord(r io.Reader) ([]byte, error) {
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return nil, fmt.Errorf("reading record header: %w", err)
	}
	body := make([]byte, int(hdr[3])<<8|int(hdr[4]))
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, fmt.Errorf("reading record: %w", err)
	}
	return append(hdr, body...), nil
}

// clientHello returns the record of a ClientHello.
func clientHello() ([]byte, error) {
	c, s := net.Pipe()
	defer s.Close()
	go func() {
		defer c.Close()
		// Fails once the other end is closed.
		_ = tls.Client(c, &tls.Config{ServerName: serverName}).Handshake()
	}()
	return readRecord(s)
}

// serverHello returns the record of the ServerHello that answers hello.
func serverHello(hello []byte) ([]byte, error) {
	cert, err := selfSignedCert()
	if err != nil {
		return nil, fmt.Errorf("creating certificate: %w", err)
	}
	c, s := net.Pipe()
	defer c.Close()
	go func() {
		defer s.Close()
		// Fails once the other end is closed.
		_ = tls.Server(s, &tls.Config{Certificates: []tls.Certificate{cert}}).Handshake()
	}()
	if _, err := c.Write(hello); err != nil {
		return nil, fmt.Errorf("writing ClientHello: %w", err)
	}
	return readRecord(c)
}

// blockingFile returns a duplicate of the connection's socket in blocking
// mode, so that each call is a single system call.
func blockingFile(c net.Conn) (*os.File, int, error) {
	f, err := c.(*net.TCPConn).File()
	if err != nil {
		return nil, -1, fmt.Errorf("duplicating socket: %w", err)
	}
	fd := int(f.Fd())
	if err := unix.SetNonblock(fd, false); err != nil {
		f.Close()
		return nil, -1, fmt.Errorf("making socket blocking: %w", err)
	}
	return f, fd, nil
}

// connPair returns both ends of a loopback connection.
func connPair(control func(network, address string, c syscall.RawConn) error) (client, server net.Conn, c conn, err error) {
	lc := net.ListenConfig{Control: control}
	ln, err := lc.Listen(context.Background(), "tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, nil, c, fmt.Errorf("listening: %w", err)
	}
	defer ln.Close()
	client, err = net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		return nil, nil, c, fmt.Errorf("dialing: %w", err)
	}
	server, err = ln.Accept()
	if err != nil {
		client.Close()
		return nil, nil, c, fmt.Errorf("accepting: %w", err)
	}
	c = conn{clientPort: portOf(client.LocalAddr()), serverPort: portOf(client.RemoteAddr())}
	return client, server, c, nil
}

// runMsgTrunc sends a ClientHello to a server that discards one byte in the
// middle of it with MSG_TRUNC.
func runMsgTrunc() (conn, error) {
	hello, err := clientHello()
	if err != nil {
		return conn{}, err
	}
	client, server, c, err := connPair(nil)
	if err != nil {
		return c, err
	}
	defer client.Close()
	defer server.Close()
	f, fd, err := blockingFile(server)
	if err != nil {
		return c, err
	}
	defer f.Close()

	if _, err := client.Write(hello); err != nil {
		return c, fmt.Errorf("client writing: %w", err)
	}
	if _, err := io.ReadFull(server, make([]byte, 20)); err != nil {
		return c, fmt.Errorf("server reading: %w", err)
	}
	n, _, err := unix.Recvfrom(fd, make([]byte, 1), unix.MSG_TRUNC)
	if err != nil || n != 1 {
		return c, fmt.Errorf("discarding a byte: n=%d: %w", n, err)
	}
	if _, err := io.ReadFull(server, make([]byte, len(hello)-21)); err != nil {
		return c, fmt.Errorf("server reading the rest: %w", err)
	}
	return c, nil
}

// runDataAndFIN sends a ClientHello to a server that answers with part of a
// record and closes. The client reads the data and the FIN in one call, and
// the server reads a FIN alone.
func runDataAndFIN() (conn, error) {
	hello, err := clientHello()
	if err != nil {
		return conn{}, err
	}
	client, server, c, err := connPair(nil)
	if err != nil {
		return c, err
	}
	defer client.Close()
	defer server.Close()

	if _, err := client.Write(hello); err != nil {
		return c, fmt.Errorf("client writing: %w", err)
	}
	if _, err := io.ReadFull(server, make([]byte, len(hello))); err != nil {
		return c, fmt.Errorf("server reading: %w", err)
	}
	if _, err := server.Write([]byte{0x16, 0x03, 0x03, 0x00, 0x50, 0x02}); err != nil {
		return c, fmt.Errorf("server writing: %w", err)
	}
	if err := server.(*net.TCPConn).CloseWrite(); err != nil {
		return c, fmt.Errorf("server closing: %w", err)
	}
	// Loopback delivers the FIN synchronously, so it is already queued.
	if _, err := client.Read(make([]byte, 4096)); err != nil {
		return c, fmt.Errorf("client reading: %w", err)
	}
	if err := client.(*net.TCPConn).CloseWrite(); err != nil {
		return c, fmt.Errorf("client closing: %w", err)
	}
	if _, err := server.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		return c, fmt.Errorf("server expected EOF, got %w", err)
	}
	return c, nil
}

// runInterleavedWriters makes two threads write to one socket whose send
// buffer is full, after the ClientHello and before the ServerHello, until the
// bytes of one land inside the write of the other.
func runInterleavedWriters() (conn, error) {
	hello, err := clientHello()
	if err != nil {
		return conn{}, err
	}
	reply, err := serverHello(hello)
	if err != nil {
		return conn{}, err
	}
	for range 20 {
		c, interleaved, err := tryInterleavedWriters(hello, reply)
		if err != nil || interleaved {
			return c, err
		}
	}
	return conn{}, errors.New("the writes never interleaved")
}

func tryInterleavedWriters(hello, reply []byte) (conn, bool, error) {
	const (
		// With the ClientHello, below the default cap of 32768 bytes
		// unless counted twice.
		bigLen   = 30000
		smallLen = 20
	)
	// A small window makes the writers wait for the reader.
	client, server, c, err := connPair(func(_, _ string, rc syscall.RawConn) error {
		var serr error
		if err := rc.Control(func(fd uintptr) {
			serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF, 4096)
		}); err != nil {
			return err
		}
		return serr
	})
	if err != nil {
		return c, false, err
	}
	defer client.Close()
	defer server.Close()
	if err := client.(*net.TCPConn).SetWriteBuffer(4096); err != nil {
		return c, false, fmt.Errorf("setting send buffer: %w", err)
	}
	f, fd, err := blockingFile(client)
	if err != nil {
		return c, false, err
	}
	defer f.Close()

	if _, err := unix.Write(fd, hello); err != nil {
		return c, false, fmt.Errorf("writing ClientHello: %w", err)
	}

	errs := make(chan error, 2)
	write := func(b byte, n int) {
		got, err := unix.Write(fd, bytes.Repeat([]byte{b}, n))
		if err == nil && got != n {
			err = fmt.Errorf("short write: %d of %d", got, n)
		}
		errs <- err
	}
	go write('A', bigLen)
	time.Sleep(50 * time.Millisecond) // let the big write fill the buffer
	go write('B', smallLen)
	time.Sleep(50 * time.Millisecond)

	got := make([]byte, len(hello)+bigLen+smallLen)
	if err := server.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		return c, false, err
	}
	if _, err := io.ReadFull(server, got); err != nil {
		return c, false, fmt.Errorf("server reading: %w", err)
	}
	for range 2 {
		if err := <-errs; err != nil {
			return c, false, fmt.Errorf("client writing: %w", err)
		}
	}
	data := got[len(hello):]
	if _, err := server.Write(reply); err != nil {
		return c, false, fmt.Errorf("server writing: %w", err)
	}
	if _, err := io.ReadFull(client, make([]byte, len(reply))); err != nil {
		return c, false, fmt.Errorf("client reading: %w", err)
	}
	first := bytes.IndexByte(data, 'B')
	last := bytes.LastIndexByte(data, 'B')
	return c, first > 0 && last < len(data)-1, nil
}
