// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
/* Copyright (c) 2026 The Inspektor Gadget authors */

/*
 * CI gadget exercising the gpu-ebpf-bridge four-map contract
 * end-to-end. Declares the bridge's gpu_device map with
 * LIBBPF_PIN_BY_NAME, iterates it non-destructively via
 * SEC("iter/bpf_map_elem") + GADGET_ITER_TARGET_MAP, and emits
 * one event per populated device slot.
 *
 * The integration test starts an out-of-tree gpu-ebpf-bridge
 * subprocess in --mode=mock, waits for the pinned maps to exist,
 * runs this gadget, and asserts the emitted events match the mock
 * backend's deterministic output. That flow validates:
 *
 *   1. The bridge creates the four maps and pins them at
 *      /sys/fs/bpf/gpu_* with correct BTF-typed values.
 *   2. LIBBPF_PIN_BY_NAME on the consumer side reuses the
 *      externally-pinned map instead of creating a fresh one.
 *   3. SEC("iter/bpf_map_elem") + GADGET_ITER_TARGET_MAP wires
 *      the iter program to the external map correctly and reads
 *      it non-destructively.
 *
 * The gpu_device map and struct gpu_device_metrics come from the
 * shared <gadget/gpu_bridge_maps.h> / <gadget/gpu_types.h> headers, so
 * this gadget cannot drift from the bridge's schema.
 */

#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

#include <gadget/macros.h>
#include <gadget/types.h>

#define GPU_BRIDGE_WANT_DEVICE
#include <gadget/gpu_bridge_maps.h>

struct gpu_event {
	__u32 device;
	__u32 sm_util_pct;
	__u32 mem_util_pct;
	__u32 temp_c;
	__u32 power_mw;
	__u32 _pad;
	__u64 mem_used;
	__u64 mem_total;
	__u64 timestamp_ns;
};

GADGET_ITER(gpu_devices, gpu_event, dump_gpu_devices);
GADGET_ITER_TARGET_MAP(dump_gpu_devices, gpu_device);

SEC("iter/bpf_map_elem")
int dump_gpu_devices(struct bpf_iter__bpf_map_elem *ctx)
{
	struct seq_file *seq = ctx->meta->seq;
	__u32 *key = ctx->key;
	struct gpu_device_metrics *val = ctx->value;

	if (!key || !val)
		return 0;

	/* Skip unpopulated ARRAY slots (the bridge writes timestamp_ns
	 * on every update; a zero value means the slot was never
	 * touched). */
	if (!bpf_core_field_exists(val->timestamp_ns))
		return 0;
	__u64 timestamp_ns = BPF_CORE_READ(val, timestamp_ns);
	if (timestamp_ns == 0)
		return 0;

	struct gpu_event ev;
	__builtin_memset(&ev, 0, sizeof(ev));
	ev.device = *key;
	if (bpf_core_field_exists(val->sm_util_pct))
		ev.sm_util_pct = BPF_CORE_READ(val, sm_util_pct);
	if (bpf_core_field_exists(val->mem_util_pct))
		ev.mem_util_pct = BPF_CORE_READ(val, mem_util_pct);
	if (bpf_core_field_exists(val->temp_c))
		ev.temp_c = BPF_CORE_READ(val, temp_c);
	if (bpf_core_field_exists(val->power_mw))
		ev.power_mw = BPF_CORE_READ(val, power_mw);
	if (bpf_core_field_exists(val->mem_used))
		ev.mem_used = BPF_CORE_READ(val, mem_used);
	if (bpf_core_field_exists(val->mem_total))
		ev.mem_total = BPF_CORE_READ(val, mem_total);
	ev.timestamp_ns = timestamp_ns;

	bpf_seq_write(seq, &ev, sizeof(ev));
	return 0;
}

char __license[] SEC("license") = "GPL";
