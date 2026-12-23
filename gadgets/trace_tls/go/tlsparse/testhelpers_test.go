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
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"
)

type teeConn struct {
	net.Conn
	mu  sync.Mutex
	buf bytes.Buffer
}

func (c *teeConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.mu.Lock()
	c.buf.Write(p[:n])
	c.mu.Unlock()
	return n, err
}

func (c *teeConn) bytes() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]byte(nil), c.buf.Bytes()...)
}

// recordHandshake runs a handshake between cc and sc and fails the test on error.
func recordHandshake(t *testing.T, cc, sc *tls.Config) (c2s, s2c []byte) {
	t.Helper()
	c2s, s2c, cerr, serr := recordHandshakeErr(cc, sc)
	if cerr != nil || serr != nil {
		t.Fatalf("handshake failed: client=%v server=%v", cerr, serr)
	}
	return c2s, s2c
}

// recordHandshakeErr is like recordHandshake but returns handshake errors instead of failing,
// for configs that are expected to fail.
func recordHandshakeErr(cc, sc *tls.Config) (c2s, s2c []byte, clientErr, serverErr error) {
	// net.Pipe is unbuffered and deadlocks when both sides write at once (e.g. the compat CCS
	// after a HelloRetryRequest), so use a loopback TCP connection.
	cp, sp, err := tcpPair()
	if err != nil {
		return nil, nil, err, err
	}
	cconn := &teeConn{Conn: cp}
	sconn := &teeConn{Conn: sp}
	deadline := time.Now().Add(10 * time.Second)
	_ = cp.SetDeadline(deadline)
	_ = sp.SetDeadline(deadline)

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		c := tls.Client(cconn, cc)
		clientErr = c.Handshake()
		if clientErr != nil {
			cp.Close()
			sp.Close()
		}
	}()
	go func() {
		defer wg.Done()
		s := tls.Server(sconn, sc)
		serverErr = s.Handshake()
		if serverErr != nil {
			cp.Close()
			sp.Close()
		}
	}()
	wg.Wait()
	cp.Close()
	sp.Close()
	return cconn.bytes(), sconn.bytes(), clientErr, serverErr
}

func tcpPair() (client, server net.Conn, err error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, nil, err
	}
	defer ln.Close()
	type res struct {
		c   net.Conn
		err error
	}
	ch := make(chan res, 1)
	go func() {
		c, err := ln.Accept()
		ch <- res{c, err}
	}()
	client, err = net.Dial("tcp", ln.Addr().String())
	if err != nil {
		return nil, nil, err
	}
	r := <-ch
	if r.err != nil {
		client.Close()
		return nil, nil, r.err
	}
	return client, r.c, nil
}

func testCert(t testing.TB) tls.Certificate {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "example.test"},
		DNSNames:     []string{"example.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// defaultConfigs returns client/server configs that trust each other.
func defaultConfigs(t testing.TB) (cc, sc *tls.Config) {
	t.Helper()
	cert := testCert(t)
	return &tls.Config{ServerName: "example.test", InsecureSkipVerify: true},
		&tls.Config{Certificates: []tls.Certificate{cert}}
}
