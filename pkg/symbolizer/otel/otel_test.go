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

package otel

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/ebpf-profiler/libpf"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/symbolizer"
)

func mappingFrame(fileName string, addr libpf.AddressOrLineno) libpf.Frame {
	file := libpf.NewFrameMappingFile(libpf.FrameMappingFileData{FileName: libpf.Intern(fileName)})
	return libpf.Frame{
		Type:            libpf.NativeFrame,
		AddressOrLineno: addr,
		Mapping:         libpf.NewFrameMapping(libpf.FrameMappingData{File: file}),
	}
}

func TestResolve(t *testing.T) {
	tests := []struct {
		name        string
		frames      func() libpf.Frames
		native      []symbolizer.StackItemResponse
		want        []symbolizer.StackItemResponse
		wantInPlace []symbolizer.StackItemResponse
	}{
		{
			name:   "longer otel stack replaces native",
			frames: func() libpf.Frames { return makeFrames("java.App.main", "java.App.work", "java.App.leaf") },
			native: []symbolizer.StackItemResponse{{Found: false, Symbol: "native_placeholder"}},
			want: []symbolizer.StackItemResponse{
				{Found: true, Symbol: "java.App.main"},
				{Found: true, Symbol: "java.App.work"},
				{Found: true, Symbol: "java.App.leaf"},
			},
		},
		{
			name:   "shorter otel stack replaces native without trailing garbage",
			frames: func() libpf.Frames { return makeFrames("java.App.main", "java.App.leaf") },
			native: []symbolizer.StackItemResponse{
				{Found: true, Symbol: "old_native_0"},
				{Found: true, Symbol: "old_native_1"},
				{Found: true, Symbol: "trailing_garbage"},
			},
			want: []symbolizer.StackItemResponse{
				{Found: true, Symbol: "java.App.main"},
				{Found: true, Symbol: "java.App.leaf"},
			},
		},
		{
			name: "mixed replacement skips kernel and error frames and marks all Found",
			frames: func() libpf.Frames {
				var fs libpf.Frames
				k := libpf.Frame{Type: libpf.KernelFrame, FunctionName: libpf.Intern("do_syscall_64")}
				e := libpf.Frame{Type: libpf.UnknownFrame.Error()}
				e2 := libpf.Frame{Type: libpf.NativeFrame.Error()}
				fn := libpf.Frame{Type: libpf.HotSpotFrame, FunctionName: libpf.Intern("java.App.main")}
				mp := mappingFrame("libc.so.6", 0x2000)
				uAddr := mappingFrame("", 0xdeadbeef)
				uZero := libpf.Frame{Type: libpf.NativeFrame}
				fs.Append(&k)
				fs.Append(&e)
				fs.Append(&e2)
				fs.Append(&fn)
				fs.Append(&mp)
				fs.Append(&uAddr)
				fs.Append(&uZero)
				return fs
			},
			native: []symbolizer.StackItemResponse{
				{Found: false, Symbol: "native_0"},
				{Found: false, Symbol: "native_1"},
			},
			want: []symbolizer.StackItemResponse{
				{Found: true, Symbol: "java.App.main"},
				{Found: true, Symbol: "libc.so.6+0x2000"},
				{Found: true, Symbol: "0xdeadbeef"},
				{Found: true, Symbol: "[unknown]"},
			},
		},
		{
			name: "native mapping-only short stack lets symtab/debuginfod run",
			frames: func() libpf.Frames {
				var fs libpf.Frames
				f := mappingFrame("app.bin", 0x1234)
				fs.Append(&f)
				return fs
			},
			native: []symbolizer.StackItemResponse{{}, {}},
			want:   nil,
			wantInPlace: []symbolizer.StackItemResponse{
				{Found: true, Symbol: "app.bin+0x1234"},
				{},
			},
		},
		{
			name: "native mapping-only equal length fills mapped slots and leaves unmapped empty",
			frames: func() libpf.Frames {
				var fs libpf.Frames
				f1 := mappingFrame("libc.so.6", 0x2000)
				f2 := libpf.Frame{Type: libpf.NativeFrame, AddressOrLineno: 0xdeadbeef}
				fs.Append(&f1)
				fs.Append(&f2)
				return fs
			},
			native: []symbolizer.StackItemResponse{{}, {}},
			want:   nil,
			wantInPlace: []symbolizer.StackItemResponse{
				{Found: true, Symbol: "libc.so.6+0x2000"},
				{},
			},
		},
		{
			name: "native mapping-only longer stack replaces native",
			frames: func() libpf.Frames {
				var fs libpf.Frames
				f1 := mappingFrame("app.bin", 0x100)
				f2 := libpf.Frame{Type: libpf.NativeFrame, AddressOrLineno: 0xdeadbeef}
				fs.Append(&f1)
				fs.Append(&f2)
				return fs
			},
			native: []symbolizer.StackItemResponse{{Found: false, Symbol: "native_0"}},
			want: []symbolizer.StackItemResponse{
				{Found: true, Symbol: "app.bin+0x100"},
				{Found: true, Symbol: "0xdeadbeef"},
			},
		},
		{
			name: "empty or unresolved stack returns nil",
			frames: func() libpf.Frames {
				var fs libpf.Frames
				f1 := mappingFrame("", 0xdeadbeef)
				f2 := libpf.Frame{Type: libpf.NativeFrame}
				fs.Append(&f1)
				fs.Append(&f2)
				return fs
			},
			native: []symbolizer.StackItemResponse{{Found: true, Symbol: "native_0"}},
			want:   nil,
		},
		{
			name: "kernel and error frames only return nil",
			frames: func() libpf.Frames {
				var fs libpf.Frames
				k := libpf.Frame{Type: libpf.KernelFrame, FunctionName: libpf.Intern("do_syscall_64")}
				e := libpf.Frame{Type: libpf.UnknownFrame.Error()}
				fs.Append(&k)
				fs.Append(&e)
				return fs
			},
			native: []symbolizer.StackItemResponse{{Found: true, Symbol: "native_0"}},
			want:   nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			o := newTestInstance()
			o.correlationMap[1] = tc.frames()
			orig := append([]symbolizer.StackItemResponse(nil), tc.native...)

			got, err := o.Resolve(symbolizer.Task{CorrelationID: 1}, nil, tc.native)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
			if tc.wantInPlace != nil {
				assert.Equal(t, tc.wantInPlace, tc.native)
			} else {
				assert.Equal(t, orig, tc.native, "stackResponses must not be mutated")
			}
		})
	}

	t.Run("zero correlation ID returns nil", func(t *testing.T) {
		o := newTestInstance()
		o.correlationMap[0] = makeFrames("should_not_resolve")
		native := []symbolizer.StackItemResponse{{Found: true, Symbol: "native_0"}}
		got, err := o.Resolve(symbolizer.Task{CorrelationID: 0}, nil, native)
		require.NoError(t, err)
		assert.Nil(t, got)
		assert.Equal(t, []symbolizer.StackItemResponse{{Found: true, Symbol: "native_0"}}, native)
	})

	t.Run("missing correlation ID returns nil", func(t *testing.T) {
		o := newTestInstance()
		native := []symbolizer.StackItemResponse{{Found: true, Symbol: "native_0"}}
		got, err := o.Resolve(symbolizer.Task{CorrelationID: 42, EventBootTimestamp: 1}, nil, native)
		require.NoError(t, err)
		assert.Nil(t, got)
		assert.Equal(t, []symbolizer.StackItemResponse{{Found: true, Symbol: "native_0"}}, native)
	})
}
