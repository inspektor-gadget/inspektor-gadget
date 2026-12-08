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
	"unsafe"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/trace_exec/consts"
	api "github.com/inspektor-gadget/inspektor-gadget/wasmapi/go"
)

// Keep in sync with FULL_MAX_ARGS_ARR in program.bpf.c
const fullMaxArgsArr = 256 * 20

var (
	payload []byte
	argsBuf []byte
)

//go:wasmexport gadgetInit
func gadgetInit() int32 {
	ds, err := api.GetDataSource("exec")
	if err != nil {
		api.Warnf("failed to get datasource: %s", err)
		return 1
	}

	argsF, err := ds.GetField("args")
	if err != nil {
		api.Warnf("failed to get field: %s", err)
		return 1
	}

	argsSize, err := ds.GetField("args_size")
	if err != nil {
		api.Warnf("failed to get field: %s", err)
		return 1
	}

	payload = make([]byte, fullMaxArgsArr)
	// Big enough for the worst case (every byte is a NUL), so that append
	// never grows it.
	argsBuf = make([]byte, 0, fullMaxArgsArr*len(consts.ArgsSeparator))

	ds.Subscribe(func(source api.DataSource, data api.Data) {
		// Get all fields sent by ebpf
		n, err := argsF.Bytes(data, payload)
		if err != nil {
			api.Warnf("failed to get args: %s", err)
			return
		}

		if n == 0 {
			api.Warnf("empty args")
			return
		}

		argsSize, _ := argsSize.Uint32(data)
		if argsSize > n {
			argsSize = n
		}
		// TODO: The datasource doesn't support arrays yet, hence we have to
		// join the args in a single string. We are using a non-breaking space
		// as separator to avoid collisions with arguments that contain spaces.
		// Bytes after the last NUL are an incomplete argument and are dropped.
		args := argsBuf[:0]
		start := 0
		for i, c := range payload[:argsSize] {
			if c != 0 {
				continue
			}
			if start > 0 {
				args = append(args, consts.ArgsSeparator...)
			}
			args = append(args, payload[start:i]...)
			start = i + 1
		}

		// SetString copies the string on the host side, so argsBuf can be
		// reused for the next event.
		argsF.SetString(data, unsafe.String(unsafe.SliceData(args), len(args)))
	}, 0)

	return 0
}

func main() {}
