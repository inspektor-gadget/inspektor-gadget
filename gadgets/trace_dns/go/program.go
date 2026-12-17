// Copyright 2024 The Inspektor Gadget authors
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

package main

import (
	"encoding/hex"
	"fmt"
	"net/netip"
	"unsafe"

	"golang.org/x/net/dns/dnsmessage"

	api "github.com/inspektor-gadget/inspektor-gadget/wasmapi/go"
)

// Taken from
// https://cs.opensource.google/go/x/net/+/refs/tags/v0.27.0:dns/dnsmessage/message.go
// to trim Type and Rcode prefixes.
// More information about the DNS message format can be found in
// https://datatracker.ietf.org/doc/html/rfc1035 and
// https://datatracker.ietf.org/doc/html/rfc3596.

// A Type is a type of DNS request and response.
type Type uint16

const (
	// ResourceHeader.Type and Question.Type
	TypeA     Type = 1
	TypeNS    Type = 2
	TypeCNAME Type = 5
	TypeSOA   Type = 6
	TypePTR   Type = 12
	TypeMX    Type = 15
	TypeTXT   Type = 16
	TypeAAAA  Type = 28
	TypeSRV   Type = 33
	TypeOPT   Type = 41

	// Question.Type
	TypeWKS   Type = 11
	TypeHINFO Type = 13
	TypeMINFO Type = 14
	TypeAXFR  Type = 252
	TypeALL   Type = 255
)

var typeNames = map[Type]string{
	TypeA:     "A",
	TypeNS:    "NS",
	TypeCNAME: "CNAME",
	TypeSOA:   "SOA",
	TypePTR:   "PTR",
	TypeMX:    "MX",
	TypeTXT:   "TXT",
	TypeAAAA:  "AAAA",
	TypeSRV:   "SRV",
	TypeOPT:   "OPT",
	TypeWKS:   "WKS",
	TypeHINFO: "HINFO",
	TypeMINFO: "MINFO",
	TypeAXFR:  "AXFR",
	TypeALL:   "ALL",
}

// String implements fmt.Stringer.String.
func (t Type) String() string {
	if n, ok := typeNames[t]; ok {
		return n
	}
	return fmt.Sprintf("%d", t)
}

// An RCode is a DNS response status code.
type RCode uint16

// Header.RCode values.
const (
	RCodeSuccess        RCode = 0 // NoError
	RCodeFormatError    RCode = 1 // FormErr
	RCodeServerFailure  RCode = 2 // ServFail
	RCodeNameError      RCode = 3 // NXDomain
	RCodeNotImplemented RCode = 4 // NotImp
	RCodeRefused        RCode = 5 // Refused
)

var rCodeNames = map[RCode]string{
	RCodeSuccess:        "Success",
	RCodeFormatError:    "FormatError",
	RCodeServerFailure:  "ServerFailure",
	RCodeNameError:      "NameError",
	RCodeNotImplemented: "NotImplemented",
	RCodeRefused:        "Refused",
}

// String implements fmt.Stringer.String.
func (r RCode) String() string {
	if n, ok := rCodeNames[r]; ok {
		return n
	}
	return fmt.Sprintf("%d", r)
}

var (
	payload      []byte
	addressesBuf []byte
)

//go:wasmexport gadgetInit
func gadgetInit() int32 {
	ds, err := api.GetDataSource("dns")
	if err != nil {
		api.Warnf("failed to get datasource: %s", err)
		return 1
	}

	dataF, err := ds.GetField("data")
	if err != nil {
		api.Warnf("failed to get field: %s", err)
		return 1
	}

	lenF, err := ds.GetField("data_len")
	if err != nil {
		api.Warnf("failed to get field: %s", err)
		return 1
	}

	dnsOffF, err := ds.GetField("dns_off")
	if err != nil {
		api.Warnf("failed to get field: %s", err)
		return 1
	}

	idF, err := ds.AddField("id", api.Kind_String)
	if err != nil {
		api.Warnf("failed to add field: %s", err)
		return 1
	}

	qrRawF, err := ds.AddField("qr_raw", api.Kind_Bool)
	if err != nil {
		api.Warnf("failed to add field: %s", err)
		return 1
	}

	qrF, err := ds.AddField("qr", api.Kind_String)
	if err != nil {
		api.Warnf("failed to add field: %s", err)
		return 1
	}

	qtypeRawF, err := ds.AddField("qtype_raw", api.Kind_Uint16)
	if err != nil {
		api.Warnf("failed to add field: %s", err)
		return 1
	}

	qtypeF, err := ds.AddField("qtype", api.Kind_String)
	if err != nil {
		api.Warnf("failed to add field: %s", err)
		return 1
	}

	nameF, err := ds.AddField("name", api.Kind_String)
	if err != nil {
		api.Warnf("failed to add field: %s", err)
		return 1
	}

	rcodeRawF, err := ds.AddField("rcode_raw", api.Kind_Uint16)
	if err != nil {
		api.Warnf("failed to add field: %s", err)
		return 1
	}

	rcodeF, err := ds.AddField("rcode", api.Kind_String)
	if err != nil {
		api.Warnf("failed to add field: %s", err)
		return 1
	}

	numAnswersF, err := ds.AddField("num_answers", api.Kind_Int32)
	if err != nil {
		api.Warnf("failed to add field: %s", err)
		return 1
	}

	addressesF, err := ds.AddField("addresses", api.Kind_String)
	if err != nil {
		api.Warnf("failed to add field: %s", err)
		return 1
	}

	TruncatedF, err := ds.AddField("tc", api.Kind_Bool)
	if err != nil {
		api.Warnf("failed to add field: %s", err)
		return 1
	}

	RecursionAvailableF, err := ds.AddField("ra", api.Kind_Bool)
	if err != nil {
		api.Warnf("failed to add field: %s", err)
		return 1
	}

	RecursionDesiredF, err := ds.AddField("rd", api.Kind_Bool)
	if err != nil {
		api.Warnf("failed to add field: %s", err)
		return 1
	}

	payload = make([]byte, 65536) // UDP packets cannot be larger

	ds.Subscribe(func(source api.DataSource, data api.Data) {
		// Get all fields sent by ebpf
		payloadLen, err := lenF.Uint32(data)
		if err != nil {
			api.Warnf("failed to get data_len: %s", err)
			return
		}
		dnsOff, err := dnsOffF.Uint16(data)
		if err != nil {
			api.Warnf("failed to get dns_off: %s", err)
			return
		}

		if payloadLen < uint32(dnsOff) {
			api.Warnf("packet too short: dataLen: %d < dnsOff: %d", payloadLen, dnsOff)
			return
		}

		n, err := dataF.Bytes(data, payload)
		if err != nil {
			api.Warnf("failed to get data: %s", err)
			return
		}

		if n == 0 {
			api.Warnf("empty data")
			return
		}

		msg := message{addresses: addressesBuf[:0]}
		if err := msg.unpack(payload[dnsOff:n]); err != nil {
			api.Warnf("failed to unpack dns message: %s", err)
			return
		}
		addressesBuf = msg.addresses

		idF.SetString(data, bytesToString(msg.id[:]))

		qrRawF.SetBool(data, msg.Header.Response)
		if msg.Header.Response {
			rcodeRawF.SetUint16(data, uint16(msg.Header.RCode))
			rcodeF.SetString(data, RCode(msg.Header.RCode).String())
			qrF.SetString(data, "R")
		} else {
			qrF.SetString(data, "Q")
		}

		TruncatedF.SetBool(data, msg.Header.Truncated)

		RecursionAvailableF.SetBool(data, msg.Header.RecursionAvailable)

		RecursionDesiredF.SetBool(data, msg.Header.RecursionDesired)

		if msg.hasQuestion {
			question := msg.question
			qtypeRawF.SetUint16(data, uint16(question.Type))
			qtypeF.SetString(data, Type(question.Type).String())
			nameF.SetString(data, bytesToString(question.Name.Data[:question.Name.Length]))
		}

		numAnswersF.SetInt32(data, msg.numAnswers)

		addressesF.SetString(data, bytesToString(msg.addresses))
	}, 0)

	return 0
}

// message holds the fields of a DNS message that the gadget reports. Unlike
// dnsmessage.Message.Unpack, unpack doesn't allocate: the Go runtime only
// reclaims memory when the module yields, which a callback never does
// (https://github.com/inspektor-gadget/inspektor-gadget/issues/5917).
type message struct {
	dnsmessage.Header
	id          [4]byte
	question    dnsmessage.Question
	hasQuestion bool
	numAnswers  int32
	addresses   []byte // comma-separated A and AAAA answers
}

func (m *message) unpack(msg []byte) error {
	var p dnsmessage.Parser
	var err error
	if m.Header, err = p.Start(msg); err != nil {
		return err
	}
	hex.Encode(m.id[:], []byte{byte(m.ID >> 8), byte(m.ID)})

	m.question, err = p.Question()
	m.hasQuestion = err == nil
	if err != nil && err != dnsmessage.ErrSectionDone {
		return err
	}
	if err := p.SkipAllQuestions(); err != nil {
		return err
	}

	for {
		h, err := p.AnswerHeader()
		if err == dnsmessage.ErrSectionDone {
			break
		} else if err != nil {
			return err
		}
		m.numAnswers++

		var addr netip.Addr
		switch h.Type {
		case dnsmessage.TypeA:
			var r dnsmessage.AResource
			r, err = p.AResource()
			addr = netip.AddrFrom4(r.A)
		case dnsmessage.TypeAAAA:
			var r dnsmessage.AAAAResource
			r, err = p.AAAAResource()
			// Unmap to print IPv4-mapped addresses as net.IP.String() does
			addr = netip.AddrFrom16(r.AAAA).Unmap()
		default:
			err = p.SkipAnswer()
		}
		if err != nil {
			return err
		}
		if addr.IsValid() {
			if len(m.addresses) > 0 {
				m.addresses = append(m.addresses, ',')
			}
			m.addresses = addr.AppendTo(m.addresses)
		}
	}

	// Validate the rest of the message, as Message.Unpack did
	if err := p.SkipAllAuthorities(); err != nil {
		return err
	}
	return p.SkipAllAdditionals()
}

// bytesToString returns a string sharing b's memory. It is only valid while
// b is not modified; SetString copies it to the host.
func bytesToString(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	return unsafe.String(&b[0], len(b))
}

func main() {}
