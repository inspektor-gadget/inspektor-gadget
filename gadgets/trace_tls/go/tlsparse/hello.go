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
	"errors"
	"fmt"

	"golang.org/x/crypto/cryptobyte"
)

const (
	extServerName          = 0
	extSupportedGroups     = 10
	extSignatureAlgorithms = 13
	extALPN                = 16
	extPreSharedKey        = 41
	extSupportedVersions   = 43
	extKeyShare            = 51
	extSigAlgsCert         = 50
	extECH                 = 0xFE0D
)

// hrrRandom is the fixed ServerHello.random of a HelloRetryRequest (RFC 8446 4.1.3).
var hrrRandom = []byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

var errMalformed = errors.New("malformed")

// ClientHello holds the fields of a ClientHello relevant for crypto posture.
type ClientHello struct {
	LegacyVersion           uint16
	SessionID               []byte
	SupportedVersions       []uint16
	CipherSuites            []uint16
	SupportedGroups         []uint16
	KeyShareGroups          []uint16
	SignatureAlgorithms     []uint16
	SignatureAlgorithmsCert []uint16
	SNI                     string
	ALPN                    []string
	ECH                     bool
}

// ServerHello holds the fields of a ServerHello (or HelloRetryRequest).
type ServerHello struct {
	Version       uint16 // supported_versions ext if present, else legacy_version
	SessionID     []byte
	CipherSuite   uint16
	KeyShareGroup uint16 // for an HRR: the requested group
	IsHRR         bool
	PSKAccepted   bool
}

func readU16List(s cryptobyte.String) ([]uint16, error) {
	var out []uint16
	for !s.Empty() {
		var v uint16
		if !s.ReadUint16(&v) {
			return nil, errMalformed
		}
		out = append(out, v)
	}
	return out, nil
}

// ParseClientHello parses a ClientHello message body.
func ParseClientHello(body []byte) (*ClientHello, error) {
	ch, err := parseClientHello(body)
	if err != nil {
		return nil, fmt.Errorf("client hello: %w", err)
	}
	return ch, nil
}

func parseClientHello(body []byte) (*ClientHello, error) {
	s := cryptobyte.String(body)
	ch := &ClientHello{}
	var random, sessID, suites, comp cryptobyte.String
	if !s.ReadUint16(&ch.LegacyVersion) || !s.ReadBytes((*[]byte)(&random), 32) ||
		!s.ReadUint8LengthPrefixed(&sessID) ||
		!s.ReadUint16LengthPrefixed(&suites) || !s.ReadUint8LengthPrefixed(&comp) {
		return nil, errMalformed
	}
	ch.SessionID = append([]byte(nil), sessID...)
	var err error
	if ch.CipherSuites, err = readU16List(suites); err != nil {
		return nil, err
	}
	if s.Empty() {
		return ch, nil // no extensions
	}
	var exts cryptobyte.String
	if !s.ReadUint16LengthPrefixed(&exts) {
		return nil, errMalformed
	}
	for !exts.Empty() {
		var typ uint16
		var data cryptobyte.String
		if !exts.ReadUint16(&typ) || !exts.ReadUint16LengthPrefixed(&data) {
			return nil, errMalformed
		}
		if err := ch.parseExt(typ, data); err != nil {
			return nil, fmt.Errorf("extension 0x%04x: %w", typ, err)
		}
	}
	return ch, nil
}

func (ch *ClientHello) parseExt(typ uint16, data cryptobyte.String) error {
	switch typ {
	case extServerName:
		var list cryptobyte.String
		if !data.ReadUint16LengthPrefixed(&list) {
			return errMalformed
		}
		for !list.Empty() {
			var nameType uint8
			var name cryptobyte.String
			if !list.ReadUint8(&nameType) || !list.ReadUint16LengthPrefixed(&name) {
				return errMalformed
			}
			if nameType == 0 && ch.SNI == "" {
				ch.SNI = string(name)
			}
		}
	case extSupportedGroups, extSignatureAlgorithms, extSigAlgsCert:
		var list cryptobyte.String
		if !data.ReadUint16LengthPrefixed(&list) {
			return errMalformed
		}
		v, err := readU16List(list)
		if err != nil {
			return err
		}
		switch typ {
		case extSupportedGroups:
			ch.SupportedGroups = v
		case extSignatureAlgorithms:
			ch.SignatureAlgorithms = v
		default:
			ch.SignatureAlgorithmsCert = v
		}
	case extALPN:
		var list cryptobyte.String
		if !data.ReadUint16LengthPrefixed(&list) {
			return errMalformed
		}
		for !list.Empty() {
			var p cryptobyte.String
			if !list.ReadUint8LengthPrefixed(&p) {
				return errMalformed
			}
			ch.ALPN = append(ch.ALPN, string(p))
		}
	case extSupportedVersions:
		var list cryptobyte.String
		if !data.ReadUint8LengthPrefixed(&list) {
			return errMalformed
		}
		v, err := readU16List(list)
		if err != nil {
			return err
		}
		ch.SupportedVersions = v
	case extKeyShare:
		var list cryptobyte.String
		if !data.ReadUint16LengthPrefixed(&list) {
			return errMalformed
		}
		for !list.Empty() {
			var g uint16
			var key cryptobyte.String
			if !list.ReadUint16(&g) || !list.ReadUint16LengthPrefixed(&key) {
				return errMalformed
			}
			ch.KeyShareGroups = append(ch.KeyShareGroups, g)
		}
	case extECH:
		ch.ECH = true
	}
	return nil
}

// ParseServerHello parses a ServerHello (or HelloRetryRequest) message body.
func ParseServerHello(body []byte) (*ServerHello, error) {
	sh, err := parseServerHello(body)
	if err != nil {
		return nil, fmt.Errorf("server hello: %w", err)
	}
	return sh, nil
}

func parseServerHello(body []byte) (*ServerHello, error) {
	s := cryptobyte.String(body)
	sh := &ServerHello{}
	var random, sessID cryptobyte.String
	var comp uint8
	if !s.ReadUint16(&sh.Version) || !s.ReadBytes((*[]byte)(&random), 32) ||
		!s.ReadUint8LengthPrefixed(&sessID) || !s.ReadUint16(&sh.CipherSuite) ||
		!s.ReadUint8(&comp) {
		return nil, errMalformed
	}
	sh.SessionID = append([]byte(nil), sessID...)
	sh.IsHRR = bytes.Equal(random, hrrRandom)
	if s.Empty() {
		return sh, nil
	}
	var exts cryptobyte.String
	if !s.ReadUint16LengthPrefixed(&exts) {
		return nil, errMalformed
	}
	for !exts.Empty() {
		var typ uint16
		var data cryptobyte.String
		if !exts.ReadUint16(&typ) || !exts.ReadUint16LengthPrefixed(&data) {
			return nil, errMalformed
		}
		switch typ {
		case extSupportedVersions:
			if !data.ReadUint16(&sh.Version) {
				return nil, fmt.Errorf("extension supported_versions: %w", errMalformed)
			}
		case extKeyShare:
			// Both ServerHello and HRR start with the selected/requested group.
			if !data.ReadUint16(&sh.KeyShareGroup) {
				return nil, fmt.Errorf("extension key_share: %w", errMalformed)
			}
		case extPreSharedKey:
			sh.PSKAccepted = true
		}
	}
	return sh, nil
}

// ParseServerKeyExchangeCurve returns the named curve of a TLS 1.2 ECDHE ServerKeyExchange.
func ParseServerKeyExchangeCurve(body []byte) (uint16, bool) {
	s := cryptobyte.String(body)
	var curveType uint8
	var curve uint16
	if !s.ReadUint8(&curveType) || curveType != 3 || !s.ReadUint16(&curve) {
		return 0, false
	}
	return curve, true
}
