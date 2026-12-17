---
title: 'eBPF Program Types'
sidebar_position: 310
description: 'Different eBPF programs supported by Inspektor Gadget'
---

Inspektor Gadget automatically loads and attaches the eBPF programs contained in a gadget. This
document describes the different types that are supported and specific details about them.
The section name specifies the type of the program and the target they should be attached to.

## Program Types

### Kprobes / Kretprobes

The section name must use the `kprobe/<function_name>` or `kretprobe/<function_name>` formats.
`<function_name>` is the kernel function that the kprobe will be attached to.

### Tracepoints

The section name must use the `tracepoint/<tracepoint_name>`. `<tracepoint_name>` is one of the
available tracepoints on `/sys/kernel/debug/tracing/events`.

### Socket Filter

The section name must start with `socket`. Socket programs are attached to all network namespaces
matching the filter configuration when running the gadget.

### SockOps

The section name must be `sockops`. Socket operation programs are attached once
to the host's cgroup-v2 root and therefore apply to all sockets on the host.

### SkSKB / SkMsg

Socket map programs use `sk_skb/stream_parser`, `sk_skb/stream_verdict`, or
`sk_msg` section names. Each program must name the `BPF_MAP_TYPE_SOCKMAP` or
`BPF_MAP_TYPE_SOCKHASH` where it will be attached:

```c
GADGET_SK_TARGET_MAP(parse, sockets);
GADGET_SK_TARGET_MAP(verdict, sockets);

SEC("sk_skb/stream_parser")
int parse(struct __sk_buff *skb) { /* ... */ }

SEC("sk_skb/stream_verdict")
int verdict(struct __sk_buff *skb) { /* ... */ }
```

See [Socket map programs](gadget-ebpf-api.md#socket-map-programs) for the full
map declaration and attachment details.

### Tracing

Currently we support some iterators and fentry/fexit programs.

#### Iterators

The section name must use `iter/<iter_type>`. ig supports the following `<iter_type>`:
- `ksym`
- `task`
- `task_file`
- `task_vma`
- `tcp`
- `udp`
- `bpf_map_elem`

`tcp` and `udp` iterators are invoked in different network namespaces matching
the filter configuration when running the gadget.

`task`, `task_file`, and `task_vma` iterators run in the host PID namespace
so they can enumerate processes across the node, including when ig runs
inside a container. `task_vma` iterates over processes' virtual memory areas.
`iter/task_vma` requires Linux 5.12 or later, and `iter/task_file` requires
Linux 5.8 or later. These iterators cannot attach on older kernels.

Inspektor Gadget reads the entire iterator output into memory before copying
the records into a packet array. A `task_vma` gadget that emits one record
per virtual memory area can therefore use substantial memory per snapshot,
especially with large records (for example, records with a 4 KiB path buffer)
or on nodes with many mappings.

`bpf_map_elem` iterators run over the entries of a BPF map (any map type) and
are non-destructive — entries remain in the map after iteration. Because the
kernel requires the target map's file descriptor at attach time, the iter
program must be associated with its map via the `GADGET_ITER_TARGET_MAP`
macro. This is particularly useful when consuming maps pinned by an external
producer (e.g. a userspace daemon writing to a `LIBBPF_PIN_BY_NAME` map):

```c
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, struct mykey);
	__type(value, struct myval);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} my_map SEC(".maps");

struct my_event { /* ... */ };

GADGET_ITER(my_iter, my_event, dump_my_map);
GADGET_ITER_TARGET_MAP(dump_my_map, my_map);

SEC("iter/bpf_map_elem")
int dump_my_map(struct bpf_iter__bpf_map_elem *ctx)
{
	struct mykey *key = ctx->key;
	struct myval *val = ctx->value;
	if (!key || !val)
		return 0;
	/* ... build event ... */
	bpf_seq_write(ctx->meta->seq, &ev, sizeof(ev));
	return 0;
}
```

This is the right primitive for any iter-style topper or snapshot gadget that
needs to read map contents without modifying them. For periodic
*destructive* draining of a `BPF_MAP_TYPE_HASH` (e.g. counters that should
be reset on every fetch), use `GADGET_MAPITER` instead.

You can find the list of iterator types supported by Linux with:
- `git grep -w ^DEFINE_BPF_ITER_FUNC` in the Linux sources (16 types as of Linux 6.9)
- `sudo bpftool btf dump id 1 format c |grep 'struct bpf_iter__'` in the current kernel

#### Fentry / Fexit

The section name must use the `fentry/<function_name>` or `fexit/<function_name>`. As in kprobes,
`<function_name>` is the kernel function that the program will be attached to.

### PerfEvents

The section name must be `perf_event/<name>`, where `<name>` is used to apply parameters to the
program using the `gadget.yaml` file.

Currently, we only support the following settings (`<name>` is `myPerfEvent` in this case):

```yaml
programs:
  myPerfEvent:
    perf:
      type: software
      config: count_sw_cpu_clock
      sampleType: sample_raw
    sampler:
      frequency: 49
```

All parameters are mandatory for now.

### Raw Tracepoints

TODO!

### SchedCLS

The section name must use the `classifier/<ingress|egress>/<program_name>` format. SchedCLS programs
are attached to the peer of the networking interface of the containers on the host according to the
filtering configuration.

Inspektor Gadget supports running multiple gadgets that use SchedCLS programs at the same time.
Programs must return `TC_ACT_UNSPEC` in order to allow the packet to be processed by other gadgets.
The order of execution of the programs is not deterministic, this is something we could visit later
on.

### Uprobes / Uretprobes

The section name must use the `<prog_type>/<file_path>:<symbol>` format.
`<prog_type>` must be either `uprobe` or `uretprobe`.
`<file_path>` is the absolute path of an executable or a library, that the uprobe will be attached to.
For common libraries, `<file_path>` can also be the library's name, such as `libc`.
`<symbol>` is a debugging symbol that can be found in the file mentioned above.

### User-Level Statically Defined Tracing (USDT)

The section name must use the `usdt/<file_path>:<providerName>:<probeName>` format.
`<file_path>` can be either an absolute path or a library name, same as the field in Uprobe.
`<providerName>` and `<probeName>` are two fields that can jointly identify a USDT trace point.

### Tracing with Linux Security Modules (LSM)

The section name must use the `lsm/<hook>` format.
The hook points could be found in [`<include/linux/lsm_hook_defs.h>`](https://github.com/torvalds/linux/blob/master/include/linux/lsm_hook_defs.h).

## Disabling Programs

You can disable a program by using `gadget_program_disabled` as the program
target. For example:

```c
SEC("kprobe/gadget_program_disabled")
int BPF_KPROBE(foo, args...)
{
	return 0;
}
```
