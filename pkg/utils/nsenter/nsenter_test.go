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

package nsenter

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func assertThreadRetired(t *testing.T, tid int) {
	t.Helper()

	if tid != os.Getpid() {
		taskPath := fmt.Sprintf("/proc/%d/task/%d", os.Getpid(), tid)
		require.Eventually(t, func() bool {
			_, err := os.Stat(taskPath)
			return errors.Is(err, os.ErrNotExist)
		}, 2*time.Second, 10*time.Millisecond, "tainted OS thread %d was not terminated", tid)
		return
	}

	// On Linux, Go's mexit() cannot exit the main thread (m0, tid == pid) without
	// putting the process into a zombie state; instead it permanently wedges m0
	// via mPark(). Verify no subsequently scheduled goroutine runs on it.
	const workers = 32
	tids := make(chan int, workers)
	var wg sync.WaitGroup
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			tids <- unix.Gettid()
		}()
	}
	wg.Wait()
	close(tids)

	for got := range tids {
		require.NotEqual(t, tid, got, "tainted main OS thread %d was reused", tid)
	}
}

func TestRunInNamespaceSuccess(t *testing.T) {
	var setCalls []int
	var closed []int
	ran := false

	err := runInNamespace(nsOps{
		openOrig:   func() (int, error) { return 10, nil },
		openTarget: func() (int, error) { return 20, nil },
		setNS: func(fd int) error {
			setCalls = append(setCalls, fd)
			return nil
		},
		closeNS: func(fd int) error {
			closed = append(closed, fd)
			return nil
		},
	}, func() error {
		ran = true
		return nil
	})

	require.NoError(t, err)
	require.True(t, ran)
	require.Equal(t, []int{20, 10}, setCalls)
	require.Equal(t, []int{20, 10}, closed)
}

func TestRunInNamespaceOpenOrigError(t *testing.T) {
	origErr := errors.New("open orig failed")
	targetCalled := false
	setCalled := false
	closeCalled := false
	fnCalled := false

	err := runInNamespace(nsOps{
		openOrig: func() (int, error) { return 0, origErr },
		openTarget: func() (int, error) {
			targetCalled = true
			return 20, nil
		},
		setNS: func(int) error {
			setCalled = true
			return nil
		},
		closeNS: func(int) error {
			closeCalled = true
			return nil
		},
	}, func() error {
		fnCalled = true
		return nil
	})

	require.ErrorIs(t, err, origErr)
	require.False(t, targetCalled)
	require.False(t, setCalled)
	require.False(t, closeCalled)
	require.False(t, fnCalled)
}

func TestRunInNamespaceOpenTargetError(t *testing.T) {
	var closed []int
	setCalled := false
	fnCalled := false

	err := runInNamespace(nsOps{
		openOrig:   func() (int, error) { return 10, nil },
		openTarget: func() (int, error) { return 0, unix.ENOENT },
		setNS: func(int) error {
			setCalled = true
			return nil
		},
		closeNS: func(fd int) error {
			closed = append(closed, fd)
			return nil
		},
	}, func() error {
		fnCalled = true
		return nil
	})

	require.ErrorIs(t, err, os.ErrNotExist)
	require.False(t, setCalled)
	require.False(t, fnCalled)
	require.Equal(t, []int{10}, closed)
}

func TestRunInNamespaceEnterError(t *testing.T) {
	enterErr := errors.New("enter failed")
	var setCalls []int
	var closed []int
	fnCalled := false

	err := runInNamespace(nsOps{
		openOrig:   func() (int, error) { return 10, nil },
		openTarget: func() (int, error) { return 20, nil },
		setNS: func(fd int) error {
			setCalls = append(setCalls, fd)
			return enterErr
		},
		closeNS: func(fd int) error {
			closed = append(closed, fd)
			return nil
		},
	}, func() error {
		fnCalled = true
		return nil
	})

	require.ErrorIs(t, err, enterErr)
	require.False(t, fnCalled)
	require.Equal(t, []int{20}, setCalls)
	require.Equal(t, []int{20, 10}, closed)
}

func TestRunInNamespaceRestoreErrorReturnsErrorAndTerminatesThread(t *testing.T) {
	restoreErr := errors.New("restore failed")
	var closed []int
	var workerTID int

	err := runInNamespace(nsOps{
		openOrig:   func() (int, error) { return 10, nil },
		openTarget: func() (int, error) { return 20, nil },
		setNS: func(fd int) error {
			if fd == 10 {
				return restoreErr
			}
			return nil
		},
		closeNS: func(fd int) error {
			closed = append(closed, fd)
			return nil
		},
	}, func() error {
		workerTID = unix.Gettid()
		return nil
	})

	require.ErrorIs(t, err, restoreErr)
	require.Equal(t, []int{20, 10}, closed)
	require.NotZero(t, workerTID)
	assertThreadRetired(t, workerTID)
}

func TestRunInNamespaceFuncAndRestoreErrorJoined(t *testing.T) {
	fnErr := errors.New("callback failed")
	restoreErr := errors.New("restore failed")
	var workerTID int

	err := runInNamespace(nsOps{
		openOrig:   func() (int, error) { return 10, nil },
		openTarget: func() (int, error) { return 20, nil },
		setNS: func(fd int) error {
			if fd == 10 {
				return restoreErr
			}
			return nil
		},
		closeNS: func(int) error { return nil },
	}, func() error {
		workerTID = unix.Gettid()
		return fnErr
	})

	require.ErrorIs(t, err, fnErr)
	require.ErrorIs(t, err, restoreErr)
	require.NotZero(t, workerTID)
	assertThreadRetired(t, workerTID)
}

func TestRunInNamespacePanicRestoresAndPropagates(t *testing.T) {
	t.Run("restore succeeds", func(t *testing.T) {
		var setCalls []int
		var closed []int

		require.PanicsWithValue(t, "boom", func() {
			_ = runInNamespace(nsOps{
				openOrig:   func() (int, error) { return 10, nil },
				openTarget: func() (int, error) { return 20, nil },
				setNS: func(fd int) error {
					setCalls = append(setCalls, fd)
					return nil
				},
				closeNS: func(fd int) error {
					closed = append(closed, fd)
					return nil
				},
			}, func() error {
				panic("boom")
			})
		})

		require.Equal(t, []int{20, 10}, setCalls)
		require.Equal(t, []int{20, 10}, closed)
	})

	t.Run("restore fails terminates thread", func(t *testing.T) {
		var closed []int
		var workerTID int

		require.PanicsWithValue(t, "boom", func() {
			_ = runInNamespace(nsOps{
				openOrig:   func() (int, error) { return 10, nil },
				openTarget: func() (int, error) { return 20, nil },
				setNS: func(fd int) error {
					if fd == 10 {
						return errors.New("restore failed")
					}
					return nil
				},
				closeNS: func(fd int) error {
					closed = append(closed, fd)
					return nil
				},
			}, func() error {
				workerTID = unix.Gettid()
				panic("boom")
			})
		})

		require.Equal(t, []int{20, 10}, closed)
		require.NotZero(t, workerTID)
		assertThreadRetired(t, workerTID)
	})
}

func TestRunInNamespaceGoexitRestores(t *testing.T) {
	var setCalls []int
	var closed []int
	afterCall := false
	done := make(chan struct{})

	go func() {
		defer close(done)
		_ = runInNamespace(nsOps{
			openOrig:   func() (int, error) { return 10, nil },
			openTarget: func() (int, error) { return 20, nil },
			setNS: func(fd int) error {
				setCalls = append(setCalls, fd)
				return nil
			},
			closeNS: func(fd int) error {
				closed = append(closed, fd)
				return nil
			},
		}, func() error {
			runtime.Goexit()
			return nil
		})
		afterCall = true
	}()

	<-done
	require.False(t, afterCall)
	require.Equal(t, []int{20, 10}, setCalls)
	require.Equal(t, []int{20, 10}, closed)
}

func TestEnterPidZeroRunsDirectly(t *testing.T) {
	called := false
	require.NoError(t, NetnsEnter(0, func() error {
		called = true
		return nil
	}))
	require.True(t, called)

	called = false
	require.NoError(t, CgroupnsEnter(0, func() error {
		called = true
		return nil
	}))
	require.True(t, called)
}
