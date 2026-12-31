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

package kfilefields

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/testing/utils"
)

// TestReadRealInodeFromFdDistinctOnOverlayfs checks the file identity used by
// uprobe deduplication. TMPDIR must be on overlayfs for this test to run.
func TestReadRealInodeFromFdDistinctOnOverlayfs(t *testing.T) {
	utils.RequireRoot(t)

	dir := t.TempDir()
	var dirFS unix.Statfs_t
	if err := unix.Statfs(dir, &dirFS); err != nil {
		t.Fatalf("checking filesystem for %q: %v", dir, err)
	}
	if int64(dirFS.Type) != unix.OVERLAYFS_SUPER_MAGIC {
		t.Skipf("temporary directory %q is not on overlayfs; set TMPDIR to an overlayfs directory", dir)
	}

	pathA := filepath.Join(dir, "file-a")
	pathB := filepath.Join(dir, "file-b")
	for _, path := range []string{pathA, pathB} {
		if err := os.WriteFile(path, []byte("test"), 0o600); err != nil {
			t.Fatalf("creating %q: %v", path, err)
		}
	}

	openFile := func(path string) *os.File {
		t.Helper()
		f, err := os.Open(path)
		if err != nil {
			t.Fatalf("opening %q: %v", path, err)
		}
		t.Cleanup(func() { f.Close() })
		var fileFS unix.Statfs_t
		if err := unix.Fstatfs(int(f.Fd()), &fileFS); err != nil {
			t.Fatalf("checking filesystem for %q: %v", path, err)
		}
		if int64(fileFS.Type) != unix.OVERLAYFS_SUPER_MAGIC {
			t.Fatalf("%q is not on overlayfs", path)
		}
		return f
	}

	fdA1 := openFile(pathA)
	fdA2 := openFile(pathA)
	fdB := openFile(pathB)

	readInode := func(f *os.File) uint64 {
		t.Helper()
		inode, err := ReadRealInodeFromFd(int(f.Fd()))
		if err != nil {
			t.Fatalf("reading real inode for %q: %v", f.Name(), err)
		}
		return inode
	}

	// Two opens of one file must have the same identity; a different file
	// must have a different identity.
	inodeA1 := readInode(fdA1)
	inodeA2 := readInode(fdA2)
	inodeB := readInode(fdB)
	if inodeA1 == 0 || inodeA2 == 0 || inodeB == 0 {
		t.Fatal("an overlayfs file resolved to a zero real inode")
	}
	if inodeA1 != inodeA2 {
		t.Fatalf("two fds for %q resolved to different real inodes", pathA)
	}
	if inodeA1 == inodeB {
		t.Fatalf("distinct files %q and %q resolved to the same real inode", pathA, pathB)
	}
}
