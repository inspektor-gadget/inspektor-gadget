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

package formatters

// Open flags whose values depend on the architecture, see
// arch/arm64/include/uapi/asm/fcntl.h in the Linux kernel.
const (
	O_DIRECT    = 0o200000
	O_LARGEFILE = 0o400000
	O_DIRECTORY = 0o40000
	O_NOFOLLOW  = 0o100000
)
