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

// The WASM module of trace_tls reassembles the per-socket byte streams of the
// chunks data source, parses the TLS handshake and emits one tls event per
// handshake.
package main

import (
	"net/netip"
	"runtime/debug"
	"strconv"
	"time"

	api "github.com/inspektor-gadget/inspektor-gadget/wasmapi/go"

	"trace_tls/tlsparse"
)

const (
	// maxEntries bounds the number of sockets with a handshake in progress
	// (and, separately, of reported sockets awaiting their final marker).
	// When the map is full, the session idle the longest is reported with
	// reason "evicted".
	maxEntries = 8192

	// maxBufferedBytes bounds the buffers of all the sessions in progress;
	// over it, the sessions idle the longest are evicted. The module has
	// 16 MiB of memory (WithMemoryLimitPages(256) in the wasm operator),
	// shared with the Go runtime, the per-session state (a few hundred
	// bytes each, at most maxEntries sessions) and the garbage left behind
	// until the next collection, which gadgetInit bounds with a soft memory
	// limit (tlsparse.MemoryLimit). A single session buffers at most twice
	// max-bytes-per-flow, which eBPF clamps to 64 KiB.
	maxBufferedBytes = tlsparse.DefaultMaxBufferedBytes

	// chunkSize matches TLS_CHUNK_SIZE in program.bpf.c.
	chunkSize = 4096
	commSize  = 16

	afInet  = 2
	afInet6 = 10
)

type procInfo struct {
	mntnsID  uint64
	pid, tid uint32
	uid, gid uint32
	comm     string
}

// sessionEntry is the per-socket metadata the tls event carries.
type sessionEntry struct {
	// timestampRaw is the boot time of the first chunk of the socket.
	timestampRaw uint64
	netnsID      uint32
	// proc is the last non-zero process seen on the socket. Final markers
	// emitted by sock_ops carry no process.
	proc procInfo

	localAddr, remoteAddr string
	localPort, remotePort uint16
}

// chunkFields are the fields of the chunks data source.
type chunkFields struct {
	timestampRaw api.Field
	netnsID      api.Field
	mntnsID      api.Field
	pid          api.Field
	tid          api.Field
	uid          api.Field
	gid          api.Field
	comm         api.Field
	socketID     api.Field
	offset       api.Field
	length       api.Field
	direction    api.Field
	role         api.Field
	flags        api.Field
	family       api.Field
	localPort    api.Field
	remotePort   api.Field
	localAddr    api.Field
	remoteAddr   api.Field
	data         api.Field
}

// tlsFields are the fields of the tls data source.
type tlsFields struct {
	timestampRaw api.Field
	netnsID      api.Field
	mntnsID      api.Field
	pid          api.Field
	tid          api.Field
	uid          api.Field
	gid          api.Field
	comm         api.Field
	clientAddr   api.Field
	serverAddr   api.Field
	clientPort   api.Field
	serverPort   api.Field

	role                          api.Field
	sni                           api.Field
	alpn                          api.Field
	clientLegacyVersion           api.Field
	clientSupportedVersions       api.Field
	clientCipherSuites            api.Field
	clientSupportedGroups         api.Field
	clientKeyShareGroups          api.Field
	clientSignatureAlgorithms     api.Field
	clientSignatureAlgorithmsCert api.Field
	echPresent                    api.Field
	version                       api.Field
	cipherSuite                   api.Field
	keyExchangeGroup              api.Field
	helloRetryRequest             api.Field
	hrrRequestedGroup             api.Field
	resumed                       api.Field
	certVisibility                api.Field
	certificates                  api.Field
	leafPubkeyAlg                 api.Field
	leafKeySize                   api.Field
	leafSigAlg                    api.Field
	pqKeyExchange                 api.Field
	complete                      api.Field
	incompleteReason              api.Field
}

var (
	dsTLS api.DataSource
	in    chunkFields
	out   tlsFields

	// tracker is created in gadgetStart, once the params are known.
	tracker *tlsparse.Tracker[sessionEntry]

	// now is the latest chunk timestamp. The WASM runtime provides no wall
	// clock (wazero's default clock is fake), so the time is derived from the
	// eBPF boot-time timestamps.
	now time.Time

	// dataBuf receives the data field of a chunk. Callbacks are serialized,
	// and the session copies the bytes it keeps.
	dataBuf [chunkSize]byte
	addrBuf [16]byte
)

func getFields(ds api.DataSource, fields map[string]*api.Field) bool {
	for name, f := range fields {
		var err error
		*f, err = ds.GetField(name)
		if err != nil {
			api.Errorf("getting field %s: %v", name, err)
			return false
		}
	}
	return true
}

func addFields(ds api.DataSource, fields []struct {
	name string
	kind api.FieldKind
	f    *api.Field
},
) bool {
	for _, fi := range fields {
		var err error
		*fi.f, err = ds.AddField(fi.name, fi.kind)
		if err != nil {
			api.Errorf("adding field %s: %v", fi.name, err)
			return false
		}
	}
	return true
}

//go:wasmexport gadgetInit
func gadgetInit() int32 {
	// Make the GC run before the module reaches its hard memory limit,
	// see tlsparse.MemoryLimit.
	debug.SetMemoryLimit(tlsparse.MemoryLimit)

	dsChunks, err := api.GetDataSource("chunks")
	if err != nil {
		api.Errorf("getting data source chunks: %v", err)
		return 1
	}
	if !getFields(dsChunks, map[string]*api.Field{
		"timestamp_raw":  &in.timestampRaw,
		"netns_id":       &in.netnsID,
		"proc.mntns_id":  &in.mntnsID,
		"proc.pid":       &in.pid,
		"proc.tid":       &in.tid,
		"proc.creds.uid": &in.uid,
		"proc.creds.gid": &in.gid,
		"proc.comm":      &in.comm,
		"socket_id":      &in.socketID,
		"offset":         &in.offset,
		"len":            &in.length,
		"direction":      &in.direction,
		"role":           &in.role,
		"flags":          &in.flags,
		"family":         &in.family,
		"local_port":     &in.localPort,
		"remote_port":    &in.remotePort,
		"local_addr":     &in.localAddr,
		"remote_addr":    &in.remoteAddr,
		"data":           &in.data,
	}) {
		return 1
	}
	if err := dsChunks.Unreference(); err != nil {
		api.Errorf("unreferencing data source chunks: %v", err)
		return 1
	}

	dsTLS, err = api.NewDataSource("tls", api.DataSourceTypeSingle)
	if err != nil {
		api.Errorf("creating data source tls: %v", err)
		return 1
	}
	if !addFields(dsTLS, []struct {
		name string
		kind api.FieldKind
		f    *api.Field
	}{
		{"timestamp_raw", api.Kind_Uint64, &out.timestampRaw},
		{"netns_id", api.Kind_Uint32, &out.netnsID},
		{"mntns_id", api.Kind_Uint64, &out.mntnsID},
		{"pid", api.Kind_Uint32, &out.pid},
		{"tid", api.Kind_Uint32, &out.tid},
		{"uid", api.Kind_Uint32, &out.uid},
		{"gid", api.Kind_Uint32, &out.gid},
		{"comm", api.Kind_String, &out.comm},
		{"client_addr", api.Kind_String, &out.clientAddr},
		{"server_addr", api.Kind_String, &out.serverAddr},
		{"client_port", api.Kind_Uint16, &out.clientPort},
		{"server_port", api.Kind_Uint16, &out.serverPort},

		{"role", api.Kind_String, &out.role},
		{"sni", api.Kind_String, &out.sni},
		{"alpn", api.Kind_String, &out.alpn},
		{"client_legacy_version", api.Kind_String, &out.clientLegacyVersion},
		{"client_supported_versions", api.Kind_String, &out.clientSupportedVersions},
		{"client_cipher_suites", api.Kind_String, &out.clientCipherSuites},
		{"client_supported_groups", api.Kind_String, &out.clientSupportedGroups},
		{"client_key_share_groups", api.Kind_String, &out.clientKeyShareGroups},
		{"client_signature_algorithms", api.Kind_String, &out.clientSignatureAlgorithms},
		{"client_signature_algorithms_cert", api.Kind_String, &out.clientSignatureAlgorithmsCert},
		{"ech_present", api.Kind_Bool, &out.echPresent},
		{"version", api.Kind_String, &out.version},
		{"cipher_suite", api.Kind_String, &out.cipherSuite},
		{"key_exchange_group", api.Kind_String, &out.keyExchangeGroup},
		{"hello_retry_request", api.Kind_Bool, &out.helloRetryRequest},
		{"hrr_requested_group", api.Kind_String, &out.hrrRequestedGroup},
		{"resumed", api.Kind_Bool, &out.resumed},
		{"cert_visibility", api.Kind_String, &out.certVisibility},
		{"certificates", api.Kind_String, &out.certificates},
		{"leaf_pubkey_alg", api.Kind_String, &out.leafPubkeyAlg},
		{"leaf_key_size", api.Kind_Uint16, &out.leafKeySize},
		{"leaf_sig_alg", api.Kind_String, &out.leafSigAlg},
		{"pq_key_exchange", api.Kind_Bool, &out.pqKeyExchange},
		{"complete", api.Kind_Bool, &out.complete},
		{"incomplete_reason", api.Kind_String, &out.incompleteReason},
	}) {
		return 1
	}
	if err := out.mntnsID.AddTag("type:gadget_mntns_id"); err != nil {
		api.Errorf("adding tag to mntns_id: %v", err)
		return 1
	}
	// Lets the formatters operator add a human-readable timestamp.
	if err := out.timestampRaw.AddTag("type:gadget_timestamp"); err != nil {
		api.Errorf("adding tag to timestamp_raw: %v", err)
		return 1
	}

	// handleChunk reads timestamp_raw as boot time, and copies it to the tls
	// event, whose type:gadget_timestamp tag makes the formatters operator
	// convert it to wall-clock time. If the formatters operator also handles
	// the chunks data source, it rewrites timestamp_raw in place, with
	// priority 0 as well. This subscription must run before it: it does
	// because it is made now, while the oci handler instantiates the gadget,
	// before the formatters operator subscribes in PreStart, and
	// subscriptions of equal priority run in the order they were made.
	if err := dsChunks.Subscribe(handleChunk, 0); err != nil {
		api.Errorf("subscribing to chunks: %v", err)
		return 1
	}
	return 0
}

//go:wasmexport gadgetStart
func gadgetStart() int32 {
	v, err := api.GetParamValue("include-raw-certificates", 32)
	if err != nil {
		api.Errorf("getting param include-raw-certificates: %v", err)
		return 1
	}
	includeDER, err := strconv.ParseBool(v)
	if err != nil {
		api.Errorf("parsing include-raw-certificates %q: %v", v, err)
		return 1
	}

	v, err = api.GetParamValue("flow-timeout", 64)
	if err != nil {
		api.Errorf("getting param flow-timeout: %v", err)
		return 1
	}
	flowTimeout, err := time.ParseDuration(v)
	if err != nil {
		api.Errorf("parsing flow-timeout %q: %v", v, err)
		return 1
	}
	if flowTimeout <= 0 {
		api.Errorf("flow-timeout must be positive, got %s", v)
		return 1
	}
	tracker = tlsparse.NewTracker(maxEntries, maxBufferedBytes, flowTimeout, includeDER, emit)
	return 0
}

//go:wasmexport gadgetStop
func gadgetStop() int32 {
	if tracker != nil {
		tracker.Stop()
	}
	return 0
}

func handleChunk(source api.DataSource, data api.Data) {
	if tracker == nil {
		return
	}
	socketID, err := in.socketID.Uint64(data)
	if err != nil {
		api.Warnf("getting socket_id: %v", err)
		return
	}
	ts, _ := in.timestampRaw.Uint64(data)
	if t := time.Unix(0, int64(ts)); t.After(now) {
		now = t
	}
	role, _ := in.role.Uint8(data)
	dir, _ := in.direction.Uint8(data)

	// A final marker ends the socket whatever its direction: the sock_ops
	// close marker is always sent with DIR_SENT, and Session.Add handles
	// FlagFinal independently of Dir.
	chunk := tlsparse.Chunk{Dir: tlsparse.Direction(dir)}
	chunk.Flags, _ = in.flags.Uint8(data)
	chunk.Offset, _ = in.offset.Uint64(data)
	if length, _ := in.length.Uint32(data); length > 0 {
		n, err := in.data.Bytes(data, dataBuf[:])
		if err != nil {
			api.Warnf("getting data: %v", err)
			n = 0
		}
		chunk.Data = dataBuf[:min(n, length)]
	}

	tracker.Add(socketID, tlsparse.Role(role), chunk, now, func(e *sessionEntry, created bool) {
		if created {
			initEntry(e, data, ts)
		}
		if p, ok := readProc(data); ok {
			e.proc = p
		}
	})
}

func initEntry(e *sessionEntry, data api.Data, ts uint64) {
	e.timestampRaw = ts
	e.netnsID, _ = in.netnsID.Uint32(data)
	e.localPort, _ = in.localPort.Uint16(data)
	e.remotePort, _ = in.remotePort.Uint16(data)
	family, _ := in.family.Uint8(data)
	e.localAddr = readAddr(in.localAddr, data, family)
	e.remoteAddr = readAddr(in.remoteAddr, data, family)
}

func readAddr(f api.Field, data api.Data, family uint8) string {
	n, err := f.Bytes(data, addrBuf[:])
	if err != nil {
		return ""
	}
	switch {
	case family == afInet && n >= 4:
		return netip.AddrFrom4([4]byte(addrBuf[:4])).String()
	case family == afInet6 && n >= 16:
		// A dual-stack listener sees IPv4 peers as ::ffff:a.b.c.d;
		// unmap them so both ends of a connection report the same
		// addresses.
		return netip.AddrFrom16(addrBuf).Unmap().String()
	}
	return ""
}

// readProc returns the process of the chunk, if any.
func readProc(data api.Data) (procInfo, bool) {
	var p procInfo
	p.pid, _ = in.pid.Uint32(data)
	if p.pid == 0 {
		return p, false
	}
	p.tid, _ = in.tid.Uint32(data)
	p.mntnsID, _ = in.mntnsID.Uint64(data)
	p.uid, _ = in.uid.Uint32(data)
	p.gid, _ = in.gid.Uint32(data)
	p.comm, _ = in.comm.String(data, commSize)
	return p, true
}

func emit(e *sessionEntry, role tlsparse.Role, r *tlsparse.Result) {
	if r == nil {
		return
	}
	packet, err := dsTLS.NewPacketSingle()
	if err != nil {
		api.Warnf("creating tls packet: %v", err)
		return
	}
	d := api.Data(packet)

	out.timestampRaw.SetUint64(d, e.timestampRaw)
	out.netnsID.SetUint32(d, e.netnsID)
	out.mntnsID.SetUint64(d, e.proc.mntnsID)
	out.pid.SetUint32(d, e.proc.pid)
	out.tid.SetUint32(d, e.proc.tid)
	out.uid.SetUint32(d, e.proc.uid)
	out.gid.SetUint32(d, e.proc.gid)
	out.comm.SetString(d, e.proc.comm)

	// The client is the local end of a client socket.
	clientAddr, clientPort, serverAddr, serverPort := e.localAddr, e.localPort, e.remoteAddr, e.remotePort
	if role == tlsparse.RoleServer {
		clientAddr, clientPort, serverAddr, serverPort = serverAddr, serverPort, clientAddr, clientPort
	}
	out.clientAddr.SetString(d, clientAddr)
	out.clientPort.SetUint16(d, clientPort)
	out.serverAddr.SetString(d, serverAddr)
	out.serverPort.SetUint16(d, serverPort)

	f := tlsparse.BuildEventFields(role, r)
	out.role.SetString(d, f.Role)
	out.sni.SetString(d, f.SNI)
	out.alpn.SetString(d, f.ALPN)
	out.clientLegacyVersion.SetString(d, f.ClientLegacyVersion)
	out.clientSupportedVersions.SetString(d, f.ClientSupportedVersions)
	out.clientCipherSuites.SetString(d, f.ClientCipherSuites)
	out.clientSupportedGroups.SetString(d, f.ClientSupportedGroups)
	out.clientKeyShareGroups.SetString(d, f.ClientKeyShareGroups)
	out.clientSignatureAlgorithms.SetString(d, f.ClientSignatureAlgorithms)
	out.clientSignatureAlgorithmsCert.SetString(d, f.ClientSignatureAlgorithmsCert)
	out.echPresent.SetBool(d, f.ECHPresent)
	out.version.SetString(d, f.Version)
	out.cipherSuite.SetString(d, f.CipherSuite)
	out.keyExchangeGroup.SetString(d, f.KeyExchangeGroup)
	out.helloRetryRequest.SetBool(d, f.HelloRetryRequest)
	out.hrrRequestedGroup.SetString(d, f.HRRRequestedGroup)
	out.resumed.SetBool(d, f.Resumed)
	out.certVisibility.SetString(d, f.CertVisibility)
	out.certificates.SetString(d, f.Certificates)
	out.leafPubkeyAlg.SetString(d, f.LeafPubkeyAlg)
	out.leafKeySize.SetUint16(d, f.LeafKeySize)
	out.leafSigAlg.SetString(d, f.LeafSigAlg)
	out.pqKeyExchange.SetBool(d, f.PQKeyExchange)
	out.complete.SetBool(d, f.Complete)
	out.incompleteReason.SetString(d, f.IncompleteReason)

	if err := dsTLS.EmitAndRelease(api.Packet(packet)); err != nil {
		api.Warnf("emitting tls event: %v", err)
	}
}

func main() {}
