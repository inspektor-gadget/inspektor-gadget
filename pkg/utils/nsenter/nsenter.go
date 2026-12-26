// Copyright 2021 The Inspektor Gadget authors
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

package nsenter

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/utils/host"
	netnsig "github.com/inspektor-gadget/inspektor-gadget/pkg/utils/netns"
)

type nsOps struct {
	openOrig   func() (int, error)
	openTarget func() (int, error)
	setNS      func(int) error
	closeNS    func(int) error
}

type nsResult struct {
	err        error
	panicked   bool
	panicValue any
	goexited   bool
}

func runInNamespace(ops nsOps, f func() error) error {
	done := make(chan nsResult, 1)

	go func() {
		var res nsResult
		entered := false
		restored := false
		inFunc := false
		origFD := -1
		targetFD := -1

		// Lock this helper goroutine to its OS thread so setns only affects
		// this thread. If restoring the original namespace fails, we
		// deliberately skip runtime.UnlockOSThread() so the Go runtime
		// terminates the tainted OS thread when this goroutine exits instead
		// of returning it to the thread pool.
		runtime.LockOSThread()

		defer func() {
			if r := recover(); r != nil {
				res.panicked = true
				res.panicValue = r
			} else if inFunc {
				res.goexited = true
			}

			if entered {
				if err := ops.setNS(origFD); err != nil {
					restoreErr := fmt.Errorf("restoring original namespace: %w", err)
					if res.err != nil {
						res.err = errors.Join(res.err, restoreErr)
					} else {
						res.err = restoreErr
					}
				} else {
					restored = true
				}
			}

			if targetFD >= 0 {
				_ = ops.closeNS(targetFD)
			}
			if origFD >= 0 {
				_ = ops.closeNS(origFD)
			}

			if !entered || restored {
				runtime.UnlockOSThread()
			}

			done <- res
		}()

		var err error
		origFD, err = ops.openOrig()
		if err != nil {
			origFD = -1
			res.err = fmt.Errorf("getting current namespace: %w", err)
			return
		}

		targetFD, err = ops.openTarget()
		if err != nil {
			targetFD = -1
			res.err = err
			return
		}

		if err = ops.setNS(targetFD); err != nil {
			res.err = err
			return
		}
		entered = true

		inFunc = true
		res.err = f()
		inFunc = false
	}()

	res := <-done
	if res.panicked {
		panic(res.panicValue)
	}
	if res.goexited {
		runtime.Goexit()
	}
	return res.err
}

// NetnsEnter enters the network namespace of a process and executes the provided function
func NetnsEnter(pid int, f func() error) error {
	if pid == 0 {
		return f()
	}

	return runInNamespace(nsOps{
		openOrig: func() (int, error) {
			h, err := netns.Get()
			return int(h), err
		},
		openTarget: func() (int, error) {
			h, err := netnsig.GetFromPidWithAltProcfs(pid, host.HostProcFs)
			return int(h), err
		},
		setNS: func(fd int) error {
			return netns.Set(netns.NsHandle(fd))
		},
		closeNS: func(fd int) error {
			h := netns.NsHandle(fd)
			return h.Close()
		},
	}, f)
}

// CgroupnsEnter enters the cgroup namespace of a process and executes the provided function
func CgroupnsEnter(pid int, f func() error) error {
	if pid == 0 {
		return f()
	}

	return runInNamespace(nsOps{
		openOrig: func() (int, error) {
			origCgroupPath := filepath.Join("/proc", fmt.Sprint(os.Getpid()), "task", fmt.Sprint(unix.Gettid()), "ns", "cgroup")
			return unix.Open(origCgroupPath, unix.O_RDONLY|unix.O_CLOEXEC, 0)
		},
		openTarget: func() (int, error) {
			newCgroupPath := filepath.Join(host.HostProcFs, fmt.Sprint(pid), "ns", "cgroup")
			return unix.Open(newCgroupPath, unix.O_RDONLY|unix.O_CLOEXEC, 0)
		},
		setNS: func(fd int) error {
			return unix.Setns(fd, unix.CLONE_NEWCGROUP)
		},
		closeNS: unix.Close,
	}, f)
}
