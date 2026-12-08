---
title: Container hook exec arguments
sidebar_position: 300
description: >
  How the container hook records the container runtime's exec arguments
---

# Container hook: how the runtime's exec arguments are recorded

The container hook (`pkg/container-hook`) detects a new container when the
container runtime (runc, crun, conmon) is executed. fanotify reports the exec
with `FAN_OPEN_EXEC_PERM` but not its arguments, and the hook needs them: it
parses `create`, `--bundle` and `--pid-file` from runc's command line. An eBPF
program records the arguments, and the hook reads that record when it takes the
fanotify event.

## Programs

All in `pkg/container-hook/bpf/execruntime.bpf.c`, attached in
`installEbpf` in `pkg/container-hook/tracer.go`:

| Program | Attached to | Role |
|---|---|---|
| `ig_execve_e` | kprobe on the execve syscall (`ksyscall/execve`, `attachExecveEntry`) | Stores the caller's mount namespace, tgid, euid, comm and argv in `exec_args`, keyed by thread id. |
| `ig_fa_pick_e` / `ig_fa_pick_x` | kprobe and kretprobe on `fsnotify_remove_first_event` | When the hook's fanotify group dequeues an event, push the `exec_args` record of the thread that caused it to `ig_fa_records`, or an empty record if there is none. |
| `ig_sched_exec` | tracepoint `sched/sched_process_exec` | Deletes the entry after a successful execve. |
| `ig_execve_x` | tracepoint `syscalls/sys_exit_execve` | Deletes the entry after a failed execve. |

An empty record makes the hook skip the event. It logs
`fanotify: skip event from "<path>" (pid <pid>) without args (mntns=0)` at
debug level, and the container is not added.

## Why `ig_execve_e` is a kprobe and not a `sys_enter_execve` tracepoint

`ig_execve_e` used to be a `tracepoint/syscalls/sys_enter_execve` program. On
linux-7.1.y v7.1.6 and later, and on Ubuntu 7.0 kernels from `7.0.0-38` (for
example `7.0.0-1017-azure` on GitHub's Ubuntu 24.04 runners), `perf_syscall_enter()` returns before it runs BPF
programs on CPUs where the syscall tracepoint has no perf event. That comes
from stable commit `be94a3a77e7e`, a backport of `2c2b322acdcc` without
`57918341dd19`, and it affects syscalls whose enter event reads user memory,
such as execve. cilium/ebpf opens a tracepoint's perf event on CPU 0 only, so
the program saw only the execve calls on CPU 0. Every `runc create` on another
CPU got an empty record, and the hook missed that container. With N CPUs, about
1 new container in N was detected.

A kprobe on the syscall entry does not use per-CPU perf event lists, so it runs
on every CPU. It also fires only for execve, and, like the tracepoint, it does
not run when seccomp blocks the call. The `sys_exit_execve` tracepoint is not
affected (`perf_syscall_exit()` has no such return), so `ig_execve_x` stays a
tracepoint.

Kernel report:
https://lore.kernel.org/r/CAJr6hDSfRsU7vT3qyO-EzWLQAiFTet6VTrAJDY8F2E8Ur4dkww@mail.gmail.com

## Test

`TestExecveEntryRecordsOnEveryCPU` (`pkg/container-hook/execve_entry_test.go`,
root only) attaches `ig_execve_e` through `attachExecveEntry`, runs an execve
pinned to the last CPU, and checks that `exec_args` holds its record. On an
affected kernel it fails if `ig_execve_e` is attached to `sys_enter_execve`
again. On a kernel without the regression it passes either way.
