// SPDX-License-Identifier: GPL-2.0
/* Copyright (c) 2026 The Inspektor Gadget authors */

// trace_tls copies the cleartext TLS handshake of TCP sockets to user space.
//
// A sock_ops program enrols every TCP socket established while the gadget
// runs, keeping its state in socket local storage. fexit probes on
// tcp_sendmsg_locked and tcp_recvmsg_locked then copy the bytes the
// application sends and receives into the chunks tracer, until the handshake
// goes encrypted (the first application data record in either direction) or
// the per-direction byte cap is reached. Sockets whose client stream does not
// start with a TLS handshake record are dropped on their first transfer.
//
// The chunks are reassembled and parsed in user space (WASM).

#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_endian.h>

#define GADGET_NO_BUF_RESERVE
#include <gadget/buffer.h>
#include <gadget/common.h>
#include <gadget/filter.h>
#include <gadget/macros.h>
#include <gadget/types.h>

// Available since Linux 6.10; see handle_transfer.
extern void bpf_preempt_disable(void) __weak __ksym;
extern void bpf_preempt_enable(void) __weak __ksym;

#define TLS_CHUNK_SIZE 4096

// A single transfer is split into at most this many chunks. Larger transfers
// are truncated and marked as lost. The default cap (32 KiB) fits in 8 chunks.
#define MAX_CHUNKS_PER_TRANSFER 16
// Upper bound of max-bytes-per-flow: a larger cap would let a single transfer
// go past what emit_chunks can send.
#define MAX_CAPTURE_BYTES (MAX_CHUNKS_PER_TRANSFER * TLS_CHUNK_SIZE)
// Record headers walked inside a single transfer.
#define MAX_RECORDS_PER_TRANSFER 16
// iovec segments a transfer may span. Transfers over more segments are lost.
#define MAX_IOV_SEGS 4

#define TLS_RECORD_HEADER_LEN 5
#define TLS_CONTENT_TYPE_HANDSHAKE 0x16
#define TLS_CONTENT_TYPE_APPLICATION_DATA 0x17
#define TLS_MAJOR_VERSION 0x03

#define AF_INET 2
#define AF_INET6 10

enum { ROLE_CLIENT = 0, ROLE_SERVER = 1 };
enum { DIR_SENT = 0, DIR_RECEIVED = 1 };

#define CHUNK_F_FINAL 1
#define CHUNK_F_LOST 2
#define CHUNK_F_CAP 4

struct chunk_event {
	gadget_timestamp timestamp_raw;
	struct gadget_process proc; /* zero in sock_ops-emitted final markers */
	gadget_netns_id netns_id;
	__u64 socket_id; /* bpf_get_socket_cookie at enrolment */
	__u64 offset; /* stream offset of data[0] in this direction */
	__u32 len;
	__u8 direction, role, flags, family; /* family: AF_INET / AF_INET6 */
	__u16 local_port, remote_port; /* host order */
	__u8 local_addr[16], remote_addr[16];
	__u8 data[TLS_CHUNK_SIZE];
};

GADGET_TRACER_MAP(chunks, 1024 * 1024 * 4);
GADGET_TRACER(chunks, chunks, chunk_event);

// Clamped to MAX_CAPTURE_BYTES, see capture_cap().
const volatile __u32 max_bytes = 32768;
GADGET_PARAM(max_bytes);

#define CHUNK_HEADER_SIZE offsetof(struct chunk_event, data)

enum sock_state {
	STATE_UNKNOWN = 0,
	STATE_CAPTURING = 1,
};

struct tls_sock {
	__u64 socket_id;
	// Stream offset of the next byte per direction.
	__u64 next_off[2];
	// Stream offset of the next TLS record header per direction.
	__u64 rec_off[2];
	gadget_netns_id netns_id;
	// tcp_sock.copied_seq after the last observed receive. It tells consumed
	// bytes apart from MSG_PEEK copies on every kernel; see trace_tls_recvmsg.
	__u32 rcv_seq;
	// tcp_sock.write_seq after the last observed send. It reveals sends the
	// fexit program missed; see trace_tls_sendmsg.
	__u32 snd_seq;
	// tcp_sock.write_seq when the last send started and the thread that
	// started it; see trace_tls_sendmsg_entry.
	__u32 snd_start_seq;
	__u32 snd_tid;
	__u16 local_port, remote_port;
	__u8 role, state, family;
	// CHUNK_F_LOST pending for the next emitted chunk.
	__u8 flags;
	// Whether record headers are still tracked per direction.
	__u8 rec_track[2];
	__u8 local_addr[16], remote_addr[16];
};

struct {
	__uint(type, BPF_MAP_TYPE_SK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct tls_sock);
} tls_socks SEC(".maps");

// The user memory behind one transfer. Segments are stored last to first,
// the order in which the iterator is rewound.
struct xfer {
	__u64 base[MAX_IOV_SEGS];
	__u64 len[MAX_IOV_SEGS];
	__u32 nsegs;
};

// Per-CPU scratch space for the fexit programs. It lives in a map rather than
// on the stack so that segments can be indexed with a variable on kernels
// older than 5.12. Chunks are built in ev and sent with bpf_ringbuf_output()
// so that only the copied bytes use ring buffer space. The bpf_ringbuf_*
// helpers are called directly rather than through gadget_output_buf() and
// gadget_reserve_buf() because a failed output must mark the socket's next
// chunk as lost, and gadget_output_buf() does not report ring buffer
// failures (the gadget needs Linux >= 5.11, so ring buffers always exist).
// The slack after ev lets the verifier accept copies at a variable offset into
// data.
//
// fentry/fexit programs run with migration disabled, not preemption disabled,
// so on any kernel with CONFIG_PREEMPTION (PREEMPT_RT, but also full or lazy
// preemption, the default of several distribution kernels) the send and
// receive programs can interleave on one CPU. Each program therefore has its
// own entry, indexed by direction: an interleaved run of the other program
// cannot overwrite a chunk being built. A second run of the same program on
// the CPU is skipped by the trampoline's per-program recursion guard; the
// sequence checks in trace_tls_sendmsg and trace_tls_recvmsg report the
// skipped bytes as lost at the socket's next send or receive. On kernels that
// have bpf_preempt_disable() (6.10+), handle_transfer runs with preemption
// disabled, which makes such skips rare.
struct chunk_scratch {
	struct xfer x;
	struct chunk_event ev;
	__u8 slack[TLS_CHUNK_SIZE];
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	/* One entry per program, indexed by direction. */
	__uint(max_entries, 2);
	__type(key, __u32);
	__type(value, struct chunk_scratch);
} chunk_scratch SEC(".maps");

// iov_iter layouts before Linux 6.4, where iov was renamed to __iov, and
// before Linux 5.14, where the iterator type moved from type, which also held
// the direction bit, to iter_type.
struct iov_iter___pre_6_4 {
	const struct iovec *iov;
};

struct iov_iter___pre_5_14 {
	unsigned int type;
};

static __always_inline void count_lost_sample(void)
{
	const __u32 zero = 0;
	__u64 *cnt = bpf_map_lookup_elem(&chunks_lost_samples, &zero);
	if (cnt)
		__sync_fetch_and_add(cnt, 1);
}

static __always_inline void fill_header(struct chunk_event *ev,
					const struct tls_sock *st, __u8 dir,
					bool with_proc)
{
	ev->timestamp_raw = bpf_ktime_get_boot_ns();
	if (with_proc)
		gadget_process_populate(&ev->proc);
	ev->netns_id = st->netns_id;
	ev->socket_id = st->socket_id;
	ev->direction = dir;
	ev->role = st->role;
	ev->family = st->family;
	ev->local_port = st->local_port;
	ev->remote_port = st->remote_port;
	__builtin_memcpy(ev->local_addr, st->local_addr,
			 sizeof(ev->local_addr));
	__builtin_memcpy(ev->remote_addr, st->remote_addr,
			 sizeof(ev->remote_addr));
}

// emit_final sends an end-of-stream marker: len=0, CHUNK_F_FINAL plus the
// given flags and any pending loss.
static __always_inline void emit_final(struct tls_sock *st, __u8 dir,
				       __u8 flags, bool with_proc)
{
	struct chunk_event *ev;

	// Only the header is reserved; user space zero-fills the rest.
	ev = bpf_ringbuf_reserve(&chunks, CHUNK_HEADER_SIZE, 0);
	if (!ev) {
		count_lost_sample();
		return;
	}
	__builtin_memset(ev, 0, CHUNK_HEADER_SIZE);
	fill_header(ev, st, dir, with_proc);
	ev->offset = st->next_off[dir & 1];
	ev->len = 0;
	ev->flags = CHUNK_F_FINAL | flags | (st->flags & CHUNK_F_LOST);
	bpf_ringbuf_submit(ev, 0);
}

static __always_inline __u8 iter_type_of(struct iov_iter *it)
{
	if (bpf_core_field_exists(it->iter_type))
		return BPF_CORE_READ(it, iter_type);
	// iov_iter_type() before Linux 5.14: strip the READ/WRITE bit.
	return BPF_CORE_READ((struct iov_iter___pre_5_14 *)it, type) & ~1u;
}

// resolve_xfer finds the user memory of the last n bytes moved through the
// iterator. At fexit the iterator has already advanced past them, so a
// private cursor is rewound; the application's iterator is not modified.
static __always_inline bool resolve_xfer(struct msghdr *msg, __u64 size,
					 __u32 n, struct xfer *x)
{
	struct iov_iter *it = &msg->msg_iter;
	__u64 iov_off = BPF_CORE_READ(it, iov_offset);
	__u64 count = BPF_CORE_READ(it, count);
	__u8 type = iter_type_of(it);

	x->nsegs = 0;
	if (n == 0 || size < n || size - n != count)
		return false;

	// ITER_UBUF exists since Linux 6.0; single-buffer read() and write() use
	// it from then on.
	if (bpf_core_enum_value_exists(enum iter_type, ITER_UBUF) &&
	    type == bpf_core_enum_value(enum iter_type, ITER_UBUF)) {
		void *ubuf = BPF_CORE_READ(it, ubuf);
		if (iov_off < n)
			return false;
		x->base[0] = (__u64)ubuf + iov_off - n;
		x->len[0] = n;
		x->nsegs = 1;
		return true;
	}

	if (type != bpf_core_enum_value(enum iter_type, ITER_IOVEC))
		return false;

	const struct iovec *iov;
	if (bpf_core_field_exists(it->__iov))
		iov = BPF_CORE_READ(it, __iov);
	else
		iov = BPF_CORE_READ((struct iov_iter___pre_6_4 *)it, iov);

	// Walk backwards from the current segment, of which iov_off bytes were
	// consumed. When the iterator is exhausted, iov points one past the last
	// segment and iov_off is 0, so it is never dereferenced.
	__u64 remaining = n;
	__u32 found = 0;
	struct iovec v;

	if (iov_off) {
		if (bpf_probe_read_kernel(&v, sizeof(v), iov))
			return false;
		__u64 take = iov_off < remaining ? iov_off : remaining;
		x->base[0] = (__u64)v.iov_base + iov_off - take;
		x->len[0] = take;
		remaining -= take;
		found = 1;
	}

	for (int i = 0; i < MAX_IOV_SEGS; i++) {
		if (!remaining || found >= MAX_IOV_SEGS)
			break;
		iov--;
		if (bpf_probe_read_kernel(&v, sizeof(v), iov))
			return false;
		__u64 take = v.iov_len < remaining ? v.iov_len : remaining;
		__u32 k = found & (MAX_IOV_SEGS - 1);
		x->base[k] = (__u64)v.iov_base + v.iov_len - take;
		x->len[k] = take;
		remaining -= take;
		found++;
	}
	if (remaining)
		return false;

	x->nsegs = found;
	return true;
}

// Segment number i in stream order. Callers guarantee i < x->nsegs.
#define XFER_SEG(x, i) (((x)->nsegs - 1 - (i)) & (MAX_IOV_SEGS - 1))

// xfer_copy copies n (<= TLS_CHUNK_SIZE) bytes at transfer offset pos into
// dst, which must have room for 2 * TLS_CHUNK_SIZE bytes.
static __always_inline int xfer_copy(const struct xfer *x, __u64 pos, __u8 *dst,
				     __u32 n)
{
	__u64 seg_start = 0;
	__u32 done = 0;

	for (int i = 0; i < MAX_IOV_SEGS; i++) {
		if (i >= x->nsegs || done >= n)
			break;
		__u32 k = XFER_SEG(x, i);
		__u64 seg_len = x->len[k];
		__u64 at = pos + done;
		if (at >= seg_start && at < seg_start + seg_len) {
			__u64 in_seg = at - seg_start;
			__u64 cnt = seg_len - in_seg;
			if (cnt > n - done)
				cnt = n - done;
			if (done >= TLS_CHUNK_SIZE || cnt > TLS_CHUNK_SIZE)
				return -1;
			// done < n <= TLS_CHUNK_SIZE here, so the mask changes
			// nothing; it gives the verifier a bound on dst + done
			// that clang cannot hoist away.
			__u32 off = done;
			barrier_var(off);
			off &= TLS_CHUNK_SIZE - 1;
			if (bpf_probe_read_user(dst + off, cnt,
						(void *)(x->base[k] + in_seg)))
				return -1;
			done += cnt;
		}
		seg_start += seg_len;
	}
	return done == n ? 0 : -1;
}

// xfer_read reads size (<= TLS_RECORD_HEADER_LEN) bytes at transfer offset
// pos. Bytes split across iovec segments are reported as unreadable.
static __always_inline int xfer_read(const struct xfer *x, __u64 pos, __u8 *dst,
				     __u32 size)
{
	__u64 seg_start = 0;

	for (int i = 0; i < MAX_IOV_SEGS; i++) {
		if (i >= x->nsegs)
			break;
		__u32 k = XFER_SEG(x, i);
		__u64 seg_len = x->len[k];
		if (pos >= seg_start && pos < seg_start + seg_len) {
			__u64 in_seg = pos - seg_start;
			if (seg_len - in_seg < size)
				return -1;
			return bpf_probe_read_user(
				dst, size, (void *)(x->base[k] + in_seg));
		}
		seg_start += seg_len;
	}
	return -1;
}

// emit_chunks sends the first n bytes of the transfer, which starts at stream
// offset start, as chunks of up to TLS_CHUNK_SIZE bytes.
static __always_inline void emit_chunks(struct chunk_scratch *s,
					struct tls_sock *st, __u64 start,
					__u32 n, __u8 dir)
{
	fill_header(&s->ev, st, dir, true);

	for (int c = 0; c < MAX_CHUNKS_PER_TRANSFER; c++) {
		__u32 pos = c * TLS_CHUNK_SIZE;
		if (pos >= n)
			break;
		__u32 len = n - pos;
		if (len > TLS_CHUNK_SIZE)
			len = TLS_CHUNK_SIZE;

		if (xfer_copy(&s->x, pos, s->ev.data, len)) {
			st->flags |= CHUNK_F_LOST;
			continue;
		}
		s->ev.offset = start + pos;
		s->ev.len = len;
		s->ev.flags = st->flags & CHUNK_F_LOST;
		if (bpf_ringbuf_output(&chunks, &s->ev, CHUNK_HEADER_SIZE + len,
				       0)) {
			count_lost_sample();
			st->flags |= CHUNK_F_LOST;
			continue;
		}
		st->flags &= ~CHUNK_F_LOST;
	}

	if (n > MAX_CHUNKS_PER_TRANSFER * TLS_CHUNK_SIZE)
		st->flags |= CHUNK_F_LOST;
}

// track_records walks the record headers that start inside the transfer
// [start, start + n) and reports whether one is application data. Tracking
// stops for the direction when a header straddles transfers or does not look
// like TLS; the byte cap then bounds the capture.
static __always_inline bool track_records(struct tls_sock *st,
					  const struct xfer *x, __u64 start,
					  __u32 n, __u8 dir)
{
	__u8 d = dir & 1;
	__u64 end = start + n;
	__u64 rec = st->rec_off[d];
	bool app_data = false;

	if (!st->rec_track[d])
		return false;

	for (int i = 0; i < MAX_RECORDS_PER_TRANSFER; i++) {
		__u8 hdr[TLS_RECORD_HEADER_LEN];

		if (rec >= end)
			break;
		if (rec < start || end - rec < TLS_RECORD_HEADER_LEN ||
		    xfer_read(x, rec - start, hdr, TLS_RECORD_HEADER_LEN) ||
		    hdr[1] != TLS_MAJOR_VERSION) {
			st->rec_track[d] = 0;
			break;
		}
		if (hdr[0] == TLS_CONTENT_TYPE_APPLICATION_DATA) {
			app_data = true;
			break;
		}
		rec += TLS_RECORD_HEADER_LEN + (((__u32)hdr[3] << 8) | hdr[4]);
	}
	st->rec_off[d] = rec;
	return app_data;
}

// capture_cap returns max-bytes-per-flow clamped to MAX_CAPTURE_BYTES.
static __always_inline __u32 capture_cap(void)
{
	return max_bytes < MAX_CAPTURE_BYTES ? max_bytes : MAX_CAPTURE_BYTES;
}

// handle_transfer processes n bytes moved through msg in direction dir. When
// resolved is false the bytes could not be located (unsupported iterator or
// inconsistent counters) and are accounted as lost.
static __always_inline int __handle_transfer(struct sock *sk,
					     struct tls_sock *st,
					     struct msghdr *msg, __u64 size,
					     __u32 n, __u8 dir, bool resolved)
{
	struct chunk_scratch *s;
	__u8 d = dir & 1;
	const __u32 slot = d; /* each program handles a single direction */

	if (gadget_should_discard_data_current()) {
		bpf_sk_storage_delete(&tls_socks, sk);
		return 0;
	}

	s = bpf_map_lookup_elem(&chunk_scratch, &slot);
	if (!s)
		return 0;
	if (resolved)
		resolved = resolve_xfer(msg, size, n, &s->x);

	if (st->state == STATE_UNKNOWN) {
		__u8 client_dir = st->role == ROLE_CLIENT ? DIR_SENT :
							    DIR_RECEIVED;
		__u8 b0 = 0, b1 = TLS_MAJOR_VERSION;

		// The client stream must start with a handshake record.
		if (dir != client_dir || !resolved ||
		    xfer_read(&s->x, 0, &b0, 1) ||
		    (n >= 2 && xfer_read(&s->x, 1, &b1, 1)) ||
		    b0 != TLS_CONTENT_TYPE_HANDSHAKE ||
		    b1 != TLS_MAJOR_VERSION) {
			bpf_sk_storage_delete(&tls_socks, sk);
			return 0;
		}
		st->state = STATE_CAPTURING;
		st->netns_id =
			BPF_CORE_READ(sk, __sk_common.skc_net.net, ns.inum);
	}

	__u32 cap = capture_cap();
	__u64 start = st->next_off[d];
	__u64 room = cap > start ? cap - start : 0;
	__u32 emit = n < room ? n : (__u32)room;
	bool app_data = false;

	if (resolved) {
		emit_chunks(s, st, start, emit, dir);
		app_data = track_records(st, &s->x, start, n, dir);
	} else {
		st->flags |= CHUNK_F_LOST;
		st->rec_track[d] = 0;
	}
	st->next_off[d] = start + n;

	if (app_data || start + n >= cap) {
		bool capped = !app_data || emit < n;
		emit_final(st, dir, capped ? CHUNK_F_CAP : 0, true);
		bpf_sk_storage_delete(&tls_socks, sk);
	}
	return 0;
}

// handle_transfer runs __handle_transfer with preemption disabled where the
// kernel allows it (see chunk_scratch).
static __always_inline int handle_transfer(struct sock *sk, struct tls_sock *st,
					   struct msghdr *msg, __u64 size,
					   __u32 n, __u8 dir, bool resolved)
{
	bool preempt_off = bpf_ksym_exists(bpf_preempt_disable) &&
			   bpf_ksym_exists(bpf_preempt_enable);
	int ret;

	if (preempt_off)
		bpf_preempt_disable();
	ret = __handle_transfer(sk, st, msg, size, n, dir, resolved);
	if (preempt_off)
		bpf_preempt_enable();
	return ret;
}

SEC("sockops")
int trace_tls_sockops(struct bpf_sock_ops *skops)
{
	__u32 op = skops->op;
	struct bpf_sock *sk;
	struct tls_sock *st;

	if (op != BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB &&
	    op != BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB &&
	    op != BPF_SOCK_OPS_STATE_CB)
		return 1;

	sk = skops->sk;
	if (!sk)
		return 1;

	if (op == BPF_SOCK_OPS_STATE_CB) {
		if (skops->args[1] != BPF_TCP_CLOSE)
			return 1;
		st = bpf_sk_storage_get(&tls_socks, sk, 0, 0);
		if (!st)
			return 1;
		// No process context here: proc stays zero.
		if (st->state == STATE_CAPTURING)
			emit_final(st, DIR_SENT, 0, false);
		bpf_sk_storage_delete(&tls_socks, sk);
		return 1;
	}

	__u32 family = skops->family;
	if (family != AF_INET && family != AF_INET6)
		return 1;

	st = bpf_sk_storage_get(&tls_socks, sk, 0, BPF_SK_STORAGE_GET_F_CREATE);
	if (!st)
		return 1;

	st->socket_id = bpf_get_socket_cookie(skops);
	st->role = op == BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB ? ROLE_CLIENT :
							      ROLE_SERVER;
	st->state = STATE_UNKNOWN;
	st->family = family;
	st->rcv_seq = skops->rcv_nxt;
	// No data is queued yet when the connection is established, so snd_nxt
	// equals write_seq (bpf_sock_ops does not expose write_seq). Data sent in
	// a TCP Fast Open SYN is not captured anyway.
	st->snd_seq = skops->snd_nxt;
	st->rec_track[DIR_SENT] = 1;
	st->rec_track[DIR_RECEIVED] = 1;
	st->local_port = skops->local_port;
	st->remote_port = bpf_ntohl(skops->remote_port);
	if (family == AF_INET) {
		__u32 local = skops->local_ip4, remote = skops->remote_ip4;
		__builtin_memcpy(st->local_addr, &local, 4);
		__builtin_memcpy(st->remote_addr, &remote, 4);
	} else {
		// Context fields must be loaded at constant offsets from the
		// ctx pointer: a loop, even unrolled, lets clang advance the
		// pointer itself, which the verifier rejects.
		__u32 local[4] = { skops->local_ip6[0], skops->local_ip6[1],
				   skops->local_ip6[2], skops->local_ip6[3] };
		__u32 remote[4] = { skops->remote_ip6[0], skops->remote_ip6[1],
				    skops->remote_ip6[2],
				    skops->remote_ip6[3] };
		__builtin_memcpy(st->local_addr, local, 16);
		__builtin_memcpy(st->remote_addr, remote, 16);
	}

	bpf_sock_ops_cb_flags_set(skops, skops->bpf_sock_ops_cb_flags |
						 BPF_SOCK_OPS_STATE_CB_FLAG);
	return 1;
}

// trace_tls_sendmsg_entry records where a send starts in the stream.
// tcp_sendmsg_locked is entered and left with the socket lock held, but drops
// it while waiting for send buffer space, so another thread can send in
// between. That thread overwrites snd_tid, which tells the interrupted send
// that its start is gone.
SEC("fentry/tcp_sendmsg_locked")
int BPF_PROG(trace_tls_sendmsg_entry, struct sock *sk)
{
	struct tls_sock *st = bpf_sk_storage_get(&tls_socks, sk, 0, 0);

	if (!st)
		return 0;
	st->snd_start_seq = BPF_CORE_READ((struct tcp_sock *)sk, write_seq);
	st->snd_tid = (__u32)bpf_get_current_pid_tgid();
	return 0;
}

// tcp_sendmsg_locked advances tcp_sock.write_seq by the bytes it queues. The
// sent buffer is contiguous in the stream only if write_seq advanced by
// exactly ret since this send started; otherwise another thread's bytes are
// in the middle, and everything since the last observed send is a gap.
//
// A contiguous send can still follow bytes that were not observed: those of
// an interrupted send, or of a send the fexit program did not run for because
// it was already running on the CPU (see chunk_scratch). They are skipped and
// reported as lost.
SEC("fexit/tcp_sendmsg_locked")
int BPF_PROG(trace_tls_sendmsg, struct sock *sk, struct msghdr *msg,
	     size_t size, int ret)
{
	struct tcp_sock *tp = (struct tcp_sock *)sk;
	struct tls_sock *st;

	if (ret <= 0)
		return 0;
	st = bpf_sk_storage_get(&tls_socks, sk, 0, 0);
	if (!st)
		return 0;

	__u32 seq = BPF_CORE_READ(tp, write_seq);
	__u32 advanced = seq - st->snd_seq;
	bool contiguous = st->snd_tid == (__u32)bpf_get_current_pid_tgid() &&
			  seq - st->snd_start_seq == (__u32)ret &&
			  advanced >= (__u32)ret;
	st->snd_seq = seq;
	if (!contiguous)
		return handle_transfer(sk, st, msg, size, advanced, DIR_SENT,
				       false);
	if (advanced != (__u32)ret) {
		st->next_off[DIR_SENT] += advanced - (__u32)ret;
		st->flags |= CHUNK_F_LOST;
		// The record boundaries in the missed bytes are unknown.
		st->rec_track[DIR_SENT] = 0;
	}
	return handle_transfer(sk, st, msg, size, ret, DIR_SENT, true);
}

// fin_consumed reports whether a receive that moved copied_seq to seq consumed
// the peer's FIN. Only tcp_fin() sets SOCK_DONE, after advancing rcv_nxt over
// the FIN, so the FIN is consumed once copied_seq reaches rcv_nxt.
static __always_inline bool fin_consumed(struct sock *sk, __u32 seq)
{
	unsigned long flags = BPF_CORE_READ(sk, __sk_common.skc_flags);
	__u32 rcv_nxt = BPF_CORE_READ((struct tcp_sock *)sk, rcv_nxt);

	return (flags &
		(1UL << bpf_core_enum_value(enum sock_flags, SOCK_DONE))) &&
	       seq == rcv_nxt;
}

// The arguments after len are not declared: Linux 5.19 removed the nonblock
// argument (commit ec095263a965 "net: remove noblock parameter from recvmsg()
// entities"), which moved flags and the return value. Instead of the return
// value, the number of copied bytes is taken from the iterator, and
// tcp_sock.copied_seq tells consumed bytes from MSG_PEEK copies, which leave
// it untouched.
SEC("fexit/tcp_recvmsg_locked")
int BPF_PROG(trace_tls_recvmsg, struct sock *sk, struct msghdr *msg, size_t len)
{
	struct tcp_sock *tp = (struct tcp_sock *)sk;
	struct tls_sock *st;

	st = bpf_sk_storage_get(&tls_socks, sk, 0, 0);
	if (!st)
		return 0;

	__u32 seq = BPF_CORE_READ(tp, copied_seq);
	__u32 consumed = seq - st->rcv_seq;
	if (!consumed)
		return 0; // MSG_PEEK, or nothing was received
	st->rcv_seq = seq;

	__u64 left = BPF_CORE_READ(msg, msg_iter.count);
	__u64 copied = left <= len ? len - left : 0;

	// Consuming the FIN, the last unit of the stream, advances copied_seq by
	// one more.
	if (fin_consumed(sk, seq) && --consumed == 0)
		return 0;
	if (copied == consumed)
		return handle_transfer(sk, st, msg, len, copied, DIR_RECEIVED,
				       true);
	// Bytes consumed without being copied here, e.g. MSG_TRUNC or a
	// concurrent reader.
	return handle_transfer(sk, st, msg, len, consumed, DIR_RECEIVED, false);
}

char LICENSE[] SEC("license") = "GPL";
