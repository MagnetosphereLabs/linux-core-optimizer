/* SPDX-License-Identifier: GPL-2.0-only
 * Original Linux Core Optimizer policy. No scheduler implementation is embedded.
 * Kernel dispatch queues own task references and dequeue synchronization.
 */
#define BPF_NO_KFUNC_PROTOTYPES
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wmissing-declarations"
#include "vmlinux.h"
#pragma clang diagnostic pop
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "engine.h"

#include "compat.h"

_Static_assert(SCX_DSQ_FLAG_BUILTIN == (1ULL<<63), "BTF tooling truncated a 64-bit scheduler enum");
char LICENSE[] SEC("license") = "GPL";
extern void bpf_rcu_read_lock(void) __ksym;
extern void bpf_rcu_read_unlock(void) __ksym;


/* Dispatch accounting first, less frequently inspected relationship state
 * last. Adding history must not put hundreds of cold bytes between the fields
 * read on every run/stop transition. Task storage owns the allocation. */
struct resolver_record { u64 out; u32 kind, active; };
struct task_state {
    u64 reserve_mask, reserved, run_start, ready_start;
    u64 burst, burst_slow, burst_deviation, last_stop;
    u64 last_generation, placement, burst_used, last_moved;
    u64 unlimited_cert, vtime, share;
    s64 sleep_lag;
    s32 last_cpu, queue_cpu, selected_cpu, rebalance_cpu;
    s32 home_cpu, peer_cpu;
    u32 weight, depth, active, sleeping, direct, ran, idle, identity_ready;
    u64 cg[LCO_MAX_DEPTH];
    u64 executable, executable_device, exec_id;
    struct lco_residency residency;
    u64 peer_until;
    struct lco_frame_sample frame;
    u64 frame_contention_since, vr_seen, frame_reported;
    s32 frame_cpu;
    struct lco_frame_hint frame_peer, frame_hint;
    u64 resolve_last_address, resolve_last_seen;
    u32 resolve_depth, resolve_overflow, resolve_last_kind;
    struct resolver_record resolve[4];
    struct lco_peer incoming[LCO_PEER_SLOTS];
    struct lco_peer outgoing[LCO_PEER_SLOTS];
    /* Cold tail: none of the existing hot-field offsets change. */
    struct lco_private_home private_home;
#if LCO_VM
    struct lco_vm_thread recurring;
    u64 vm_start;
#endif
};
struct group_state {
    struct bpf_spin_lock lock;
    u32 weight;
    u64 parent;
    struct lco_bucket bucket;
    u64 active_weight;
    u64 runnable;
    u64 used;
    u64 blocks;
    u32 idle;
    u32 pad;
};
/* Each slot starts on two cache lines. Local execution updates occupy the
 * first line; remote queue accounting occupies the second. The mmap-capable
 * array below page-aligns the values, not merely the C type. */
struct cpu_state {
    u64 vclock, run_started, estimate_started, generation;
    u64 running_deadline, grant_started;
    u32 pid, publish_seq;
    u64 execution_meta;
    u64 queued_work, assigned, pressure_since;
    u64 local_handoffs, handoff_generation;
    u32 handoff_prev, handoff_cost;
    u64 padding[2];
#if LCO_VM
    /* Keep optional local clock publications off the remote queue cache
     * line. Native builds retain the exact original two-line layout. */
    u64 vm_estimate_steal,vm_grant_steal;
    u64 vm_padding[6];
#endif
} __attribute__((aligned(64)));
#if LCO_VM
_Static_assert(sizeof(struct cpu_state)==192,"VM CPU state stride");
_Static_assert(__builtin_offsetof(struct cpu_state,vm_estimate_steal)==128,"VM clock cache line");
#else
_Static_assert(sizeof(struct cpu_state)==128, "CPU state stride");
#endif
_Static_assert(__builtin_offsetof(struct cpu_state,queued_work)==64, "queue cache line");
struct decision_context {
    u64 now, request, away, intervening;
    u32 rank_max, capacity_varies, tid, ran;
    s32 last_cpu, old_core, old_l2, old_llc;
};
struct placement_estimate { u64 work, cost; };
struct execution_snapshot {
    u64 run_started, estimate_started, generation, running_deadline;
    u64 grant_started, meta;
    u32 pid, sequence;
#if LCO_VM
    u64 vm_estimate_steal,vm_grant_steal;
#endif
};
/* Writers hold their logical CPU's rq lock. Verified sibling readers combine
 * two records without a shared-core writer lock. Active fields fit one line. */
struct cache_resident {
    u64 start, exec, executable, device, generation, stamp, credit;
    u32 pid, sequence;
    u64 padding[8];
} __attribute__((aligned(64)));
_Static_assert(sizeof(struct cache_resident)==128,"resident record budget");
u64 quota_epoch, quota_writers;
u32 possible_rank_ceiling;
struct wake_timer {
    struct bpf_timer timer;
    u64 next;
    u32 cpu;
    u32 initialized;
};
/* A request belongs to one CPU execution generation, not to a waiter. Only
 * rq-serialized callbacks publish requests. A callback can consume its token
 * with CAS but cannot erase a newer request. Invalidating never waits for a
 * softirq and never detaches a timer's callback. */
struct preempt_timer {
    struct bpf_timer timer;
    u64 serial, token, due, generation;
    u32 pid, initialized;
    /* Zero grant_started denotes the original protection-boundary request.
     * Additional fair-boundary arms share one per-CPU minimum-slice budget.
     * Reuse padding: the timer map's size and allocation remain unchanged. */
    u64 grant_started, fair_next;
    u64 padding[7];
};
_Static_assert(sizeof(struct preempt_timer)==128, "preemption timer stride");

#define ARRAY_MAP(name, value_type, size) \
    struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, size); \
             __type(key, u32); __type(value, value_type); } name SEC(".maps")

ARRAY_MAP(settings_map, struct lco_config, 1);
ARRAY_MAP(topology, struct lco_cpu, LCO_CPU_SLOTS);
ARRAY_MAP(order, struct lco_order, LCO_CPU_SLOTS);
struct {
    __uint(type,BPF_MAP_TYPE_ARRAY);
    __uint(map_flags,BPF_F_MMAPABLE);
    __uint(max_entries,LCO_CPU_SLOTS);
    __type(key,u32); __type(value,struct cpu_state);
} cpus SEC(".maps");
#if LCO_VM
ARRAY_MAP(vm_configuration,u32,1);
struct {
    __uint(type,BPF_MAP_TYPE_ARRAY);__uint(max_entries,LCO_CPU_SLOTS);
    __uint(map_flags,BPF_F_MMAPABLE);__type(key,u32);
    __type(value,struct lco_vm_cpu);
} vm_cpus SEC(".maps");
bool vm_steal_active;
#if LCO_KVM_STEAL
extern struct kvm_steal_time steal_time __ksym;
#endif
#endif
ARRAY_MAP(timers, struct wake_timer, LCO_CPU_SLOTS);
ARRAY_MAP(preempt_timers, struct preempt_timer, LCO_CPU_SLOTS);
struct {
    __uint(type,BPF_MAP_TYPE_ARRAY); __uint(max_entries,LCO_CPU_SLOTS);
    __uint(map_flags,BPF_F_MMAPABLE); __type(key,u32);
    __type(value,struct cache_resident);
} cache_residents SEC(".maps");
ARRAY_MAP(exit_info, struct lco_exit, 1);
ARRAY_MAP(frame_cores, struct lco_frame_hint, LCO_CPU_SLOTS);
ARRAY_MAP(frame_llcs, struct lco_frame_hint, LCO_CPU_SLOTS);
ARRAY_MAP(mapping_faults, u64, 1);
struct {
    __uint(type,BPF_MAP_TYPE_HASH);
    __uint(max_entries,LCO_MAPPING_SLOTS);
    __type(key,u32); __type(value,struct lco_mapping_stamp);
} mapping_changes SEC(".maps");
u64 frame_activity_until;
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 65536);
} frame_resolved SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 256);
    __type(key, u32);
    __type(value, struct lco_frame_public);
} frame_sources SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, u32);
    __type(value, struct lco_stats);
} statistics SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_TASK_STORAGE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, int);
    __type(value, struct task_state);
} tasks SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, u64);
    __type(value, struct group_state);
} groups SEC(".maps");

static __always_inline struct task_state *task(struct task_struct *p)
{ return bpf_task_storage_get(&tasks, p, 0, 0); }

/* Modern non-sleepable BPF trampolines use rcu_read_lock_dont_migrate().
 * With PREEMPT_RCU this temporarily adds one to current->migration_disabled.
 * The PREEMPT_RCU-only field identifies that configuration through BTF, even
 * on machines that do not expose /proc/config.gz or a /boot/config file. */
struct task_struct___lco_rcu { int rcu_read_lock_nesting; } __attribute__((preserve_access_index));
struct scx_task_group___lco_idle { bool idle; } __attribute__((preserve_access_index));
struct task_group___lco_idle { struct scx_task_group___lco_idle scx; } __attribute__((preserve_access_index));
struct scx_cgroup_init_args___lco_idle { bool sched_idle; } __attribute__((preserve_access_index));
static __always_inline bool migration_locked(struct task_struct *p)
{
    u32 depth=p->migration_disabled;
    if (!depth) return false;
    if (depth!=1) return true;
    if (bpf_core_field_exists(((struct task_struct___lco_rcu *)p)->rcu_read_lock_nesting) &&
        p==bpf_get_current_task_btf()) return false;
    return true;
}

static __always_inline void count(u32 index, u64 value)
{
    u32 zero=0;
    struct lco_stats *s=bpf_map_lookup_elem(&statistics,&zero);
    if (s && index<LCO_COUNTERS) __sync_fetch_and_add(&s->v[index],value);
}

#if LCO_VM
/* Optional KVM data: at most two sequence-checked reads, never a spin loop.
 * Feature detection is repeated by the loader; a native host with KVM/VMX
 * support does not enable this path. The BTF variable is compiled in only
 * when the detected guest kernel actually supplies it. */
static __always_inline bool vm_steal_read(u32 cpu,u64 *value)
{
    if (!value) return false;
    *value=LCO_VM_NO_STEAL;
#if LCO_KVM_STEAL
    if (!vm_steal_active || cpu>=LCO_CPU_SLOTS) return false;
    struct kvm_steal_time *s=bpf_per_cpu_ptr(&steal_time,cpu);
    if (!s) return false;
    for (u32 attempt=0;attempt<2;attempt++) {
        u32 seq=*(volatile u32 *)&s->version;
        asm volatile("" ::: "memory");
        if (seq&1) continue;
        u64 current=*(volatile u64 *)&s->steal;
        asm volatile("" ::: "memory");
        u32 after=*(volatile u32 *)&s->version;
        if (seq==after) { *value=current;return true; }
    }
    count(LCO_VM_SIGNAL_FAILURES,1);
#endif
    return false;
}

/* A host can deschedule this vCPU in the middle of a scheduling callback.
 * Pair the publication timestamp with an unchanged steal reading on both
 * sides. Bounded retries avoid pairing an old entry timestamp with a counter
 * that already includes an intervening host pause. */
#if LCO_KVM_STEAL
__noinline int vm_clock_stamp(u32 cpu,u64 *wall,u64 *stolen)
{
    if (cpu>=LCO_CPU_SLOTS || !wall || !stolen) return 0;
    *stolen=LCO_VM_NO_STEAL;
    if (!vm_steal_active) return 0;
    for (u32 attempt=0;attempt<2;attempt++) {
        u64 before,after;
        if (!vm_steal_read(cpu,&before)) break;
        u64 stamp=bpf_ktime_get_ns();
        if (vm_steal_read(cpu,&after) && before==after) {
            *wall=stamp;*stolen=before;return 0;
        }
    }
    *wall=bpf_ktime_get_ns();
    return 0;
}
#else
static __always_inline int vm_clock_stamp(u32 cpu,u64 *wall,u64 *stolen)
{
    (void)cpu;(void)wall;
    if (stolen) *stolen=LCO_VM_NO_STEAL;
    return 0;
}
#endif

/* Only the CPU owning this rq writes its observation record. Delivered CPU
 * runtime and host-reported stolen time form the denominator: a long guest
 * idle interval cannot make an untested vCPU appear fast. Publish no faster
 * than once per millisecond, using existing runtime-accounting callbacks. */
__noinline int vm_service_observe(u32 cpu,u64 used,u64 now)
{
    if (!vm_steal_active || !used) return 0;
    struct lco_vm_cpu *v=bpf_map_lookup_elem(&vm_cpus,&cpu);
    if (!v) return 0;
    v->busy+=used;
    if (now<v->next_probe) return 0;
    v->next_probe=now+LCO_VM_SAMPLE_NS;
    u64 stolen;
    if (!vm_steal_read(cpu,&stolen)) return 0;
    now=bpf_ktime_get_ns();
    v->next_probe=now+LCO_VM_SAMPLE_NS;
    if (!v->sample_wall || now<v->sample_wall || stolen<v->last_steal || v->busy<v->last_busy) {
        v->last_steal=stolen;v->last_busy=v->busy;v->sample_wall=now;v->service=0;return 0;
    }
    u64 busy=lco_min(v->busy-v->last_busy,10000000000ULL);
    u64 raw_lost=stolen-v->last_steal;
    u64 lost=lco_min(raw_lost,10000000000ULL);
    if (busy+lost<LCO_VM_SAMPLE_NS) return 0;
    u64 old=v->service,samples=(old>>10)&63;
    u64 loss=lco_min(896,lost*1024/(busy+lost));
    if (samples && now/LCO_NS_PER_MS>=(old>>16) && now/LCO_NS_PER_MS-(old>>16)<250)
        loss=(3*(old&1023)+loss)/4;
    samples=lco_min(samples+1,63);
    *(volatile u64 *)&v->service=((now/LCO_NS_PER_MS)<<16)|(samples<<10)|loss;
    v->last_steal=stolen;v->last_busy=v->busy;v->sample_wall=now;
    count(LCO_VM_SERVICE_SAMPLES,1);
    if (raw_lost) count(LCO_VM_STEAL_NS,raw_lost);
    return 0;
}

/* A short lease discourages substantial newcomers from using a recurring
 * worker's idle home when equally useful capacity exists. It cannot withhold
 * a CPU, grant priority, or change weighted dispatch or CPU limits. */
__noinline int vm_recurring_publish(struct task_state *t,u32 cpu,u32 tid,u64 now)
{
    if (!t || t->recurring.until<=now || t->idle || !t->identity_ready) return 0;
    struct lco_vm_cpu *v=bpf_map_lookup_elem(&vm_cpus,&cpu);
    if (!v || (v->owner_tid==tid && v->owner_start==t->vm_start &&
        v->owner_exec==t->exec_id && v->owner_until>=t->recurring.until)) return 0;
    *(volatile u32 *)&v->owner_sequence=v->owner_sequence+1;
#ifndef __TARGET_ARCH_x86
    __sync_val_compare_and_swap(&v->owner_until,0,0);
#else
    asm volatile("" ::: "memory");
#endif
    v->owner_tid=tid;v->owner_start=t->vm_start;v->owner_exec=t->exec_id;
    v->owner_until=t->recurring.until;
#ifndef __TARGET_ARCH_x86
    __sync_val_compare_and_swap(&v->owner_until,0,0);
#else
    asm volatile("" ::: "memory");
#endif
    *(volatile u32 *)&v->owner_sequence=v->owner_sequence+1;
    return 0;
}

/* A scalar return isolates advisory history from the placement iterators.
 * Bits 0..9: recent lost-service fraction. Bit 10: a foreign active lease.
 * Conflicting or stale history adds no preference. */
__noinline u32 vm_cpu_hint(struct task_state *t,u32 cpu,u32 tid,u64 now)
{
    struct lco_vm_cpu *v=bpf_map_lookup_elem(&vm_cpus,&cpu);
    if (!v) return 0;
    u32 loss=lco_vm_loss(*(volatile u64 *)&v->service,now);
    if (!t) return loss;
    /* Do not chase host timeslices. For ten milliseconds after a move,
     * ordinary guest load balancing still works while host-service-only
     * placement advice remains neutral. Observations continue accumulating. */
    if (t->last_moved && now>=t->last_moved && now-t->last_moved<LCO_VM_ROUTE_HOLD) loss=0;
    u32 seq=*(volatile u32 *)&v->owner_sequence;
#ifndef __TARGET_ARCH_x86
    __sync_val_compare_and_swap(&v->owner_until,0,0);
#else
    asm volatile("" ::: "memory");
#endif
    if (seq&1) return loss;
    u64 until=v->owner_until,start=v->owner_start,exec=v->owner_exec;
    u32 owner=v->owner_tid;
#ifndef __TARGET_ARCH_x86
    __sync_val_compare_and_swap(&v->owner_until,0,0);
#else
    asm volatile("" ::: "memory");
#endif
    if (seq!=*(volatile u32 *)&v->owner_sequence || until<=now ||
        (owner==tid && start==t->vm_start && exec==t->exec_id)) return loss;
    return loss|LCO_VM_FOREIGN;
}

static __always_inline u64 vm_service_elapsed(u32 cpu,u64 now,u64 stamp,u64 baseline)
{
    u64 current;
    bool valid=vm_steal_read(cpu,&current);
    return lco_vm_elapsed(now,stamp,baseline,current,valid);
}

static __always_inline u64 vm_placement_extra(u32 hint,u64 service,u64 request,bool idle)
{
    u64 cost=lco_vm_delay(service,hint&1023);
    if (idle && (hint&LCO_VM_FOREIGN) && request>=LCO_MIN_SLICE)
        cost+=lco_min(LCO_MIN_SLICE,lco_min(request,LCO_MAX_SLICE)/4);
    return cost;
}

__noinline u32 vm_idle_search(struct task_state *t,u32 cpu,u32 tid,u64 now,u64 service)
{
    if (!t) return 0;
    u32 hint=vm_cpu_hint(t,cpu,tid,now),search=0;
    u64 extra=lco_vm_delay(service,hint&1023);
    if (extra>20000 && !lco_balance_held(now,t->last_moved,extra,0)) search|=1;
    if ((hint&LCO_VM_FOREIGN) && lco_predict(t->burst,t->burst_slow,t->burst_used)>=LCO_MIN_SLICE &&
        !t->idle) search|=2;
    return search;
}
#endif

/* Keep the error message off every caller's stack. BPF limits cumulative
 * stack use across calls, including storage used only on an error path. */
__noinline int fatal(void)
{
    char message[]="LCO: missing task/group state or invalid topology; see service journal";
    unsigned long long empty=0;
    scx_bpf_error_bstr(message,&empty,0);
    return 0;
}

/* The only execution-state writers hold this CPU's rq lock. x86 TSO plus
 * compiler barriers orders the aligned sequence/data stores and loads without
 * turning remote readers into cache-line writers. Other JIT targets use atomic
 * barriers. No helper is called inside an odd publication interval. */
static __always_inline void execution_begin(struct cpu_state *c)
{
#ifdef __TARGET_ARCH_x86
    *(volatile u32 *)&c->publish_seq=c->publish_seq+1;
    asm volatile("" ::: "memory");
#else
    *(volatile u32 *)&c->publish_seq=c->publish_seq+1;
    __sync_val_compare_and_swap(&c->execution_meta,0,0);
#endif
}
static __always_inline void execution_end(struct cpu_state *c)
{
#ifdef __TARGET_ARCH_x86
    asm volatile("" ::: "memory");
    *(volatile u32 *)&c->publish_seq=c->publish_seq+1;
#else
    __sync_val_compare_and_swap(&c->execution_meta,0,0);
    *(volatile u32 *)&c->publish_seq=c->publish_seq+1;
#endif
}
static __always_inline bool execution_read(struct cpu_state *c, struct execution_snapshot *s)
{
    if (!c || !s) return false;
    for (u32 attempt=0;attempt<2;attempt++) {
        u32 seq=*(volatile u32 *)&c->publish_seq;
#ifdef __TARGET_ARCH_x86
        asm volatile("" ::: "memory");
#else
        __sync_val_compare_and_swap(&c->execution_meta,0,0);
#endif
        if (seq&1) continue;
        s->run_started=c->run_started;s->estimate_started=c->estimate_started;
        s->generation=c->generation;s->running_deadline=c->running_deadline;
        s->grant_started=c->grant_started;s->meta=c->execution_meta;s->pid=c->pid;
#if LCO_VM
        s->vm_estimate_steal=c->vm_estimate_steal;s->vm_grant_steal=c->vm_grant_steal;
#endif
#ifdef __TARGET_ARCH_x86
        asm volatile("" ::: "memory");
        u32 after=*(volatile u32 *)&c->publish_seq;
#else
        __sync_val_compare_and_swap(&c->execution_meta,0,0);
        u32 after=*(volatile u32 *)&c->publish_seq;
#endif
        if (seq==after) { s->sequence=seq;return true; }
    }
    count(LCO_SNAPSHOT_RETRY,1);
    return false;
}

#define LCO_META_PENDING (1ULL << 62)
static __always_inline void preempt_clear(u32 cpu, struct cpu_state *c)
{
    if (!c || !(c->execution_meta&LCO_META_PENDING)) return;
    c->execution_meta&=~LCO_META_PENDING;
    struct preempt_timer *w=bpf_map_lookup_elem(&preempt_timers,&cpu);
    if (w) __sync_lock_test_and_set(&w->token,0);
}

/* Called only under the target rq lock. Same-window wakeups share one timer.
 * The serial is independent of token, so consuming token cannot cause ABA. */
static __noinline void preempt_arm(u32 cpu, struct cpu_state *c, u64 due,
                                   u64 now, bool fair)
{
    struct preempt_timer *w=bpf_map_lookup_elem(&preempt_timers,&cpu);
    if (!w || !w->initialized) { count(LCO_PREEMPT_UNAVAILABLE,1);return; }
    if (w->token && w->pid==c->pid && w->generation==c->generation &&
        (!w->grant_started || w->grant_started==c->grant_started) && w->due<=due) {
        count(LCO_PREEMPT_COALESCED,1);return;
    }
    /* Existing immediate/protection preemption is never rate limited.
     * Bound timer-start work too, including requests cancelled before firing. */
    if (fair && now<w->fair_next) return;
    __sync_lock_test_and_set(&w->token,0);
    u64 token=++w->serial;
    if (!token) token=++w->serial;
    w->pid=c->pid;w->generation=c->generation;w->due=due;
    w->grant_started=fair ? c->grant_started : 0;
    __sync_lock_test_and_set(&w->token,token);
    c->execution_meta|=LCO_META_PENDING;
    if (bpf_timer_start(&w->timer,due,BPF_F_TIMER_ABS)) {
        __sync_val_compare_and_swap(&w->token,token,0);
        c->execution_meta&=~LCO_META_PENDING;
        count(LCO_PREEMPT_UNAVAILABLE,1);
    } else {
        /* Start the budget at the actual arm, not an enqueue timestamp that
         * could have aged while processing the request. */
        if (fair) w->fair_next=bpf_ktime_get_ns()+LCO_MIN_SLICE;
        count(LCO_PREEMPT_ARMED,1);
    }
}

/* Rq-owned, event-driven extension of the existing reconsideration timer.
 * Never scan a queue here: enqueue/dispatch already supplies an eligible
 * waiter's deadline. Only seek savings of at least one minimum slice, before
 * this grant's expected end, and retain the original initial protection.
 * An independent scalar-return boundary keeps iterator verification bounded. */
__noinline int preempt_fair(u32 cpu, struct cpu_state *c, u64 waiter_deadline, u64 now)
{
    if (!c || !c->pid || !(c->execution_meta&LCO_META_VALID) ||
        (c->execution_meta&LCO_META_IDLE) || now<c->grant_started ||
        now<c->estimate_started || now<c->run_started) return 0;
    u64 meta=c->execution_meta,grant=lco_meta_grant(meta);
    u64 consumed=now-c->grant_started;
#if LCO_VM
    consumed=vm_service_elapsed(cpu,now,c->grant_started,c->vm_grant_steal);
#endif
    if (consumed>=grant || grant-consumed<=LCO_MIN_SLICE) return 0;
    struct preempt_timer *w=bpf_map_lookup_elem(&preempt_timers,&cpu);
    if (!w || !w->initialized || now<w->fair_next) return 0;
    u64 elapsed=now-c->estimate_started,share=lco_meta_share(meta);
#if LCO_VM
    elapsed=vm_service_elapsed(cpu,now,c->estimate_started,c->vm_estimate_steal);
#endif
    u64 deadline=c->running_deadline+lco_service(elapsed,share);
    if (lco_before(waiter_deadline,deadline)) return 0;
    u64 horizon=grant-consumed-LCO_MIN_SLICE;
    u64 delay=lco_fair_delay(waiter_deadline-deadline,elapsed,share,horizon);
    if (!delay) return 0;
    u64 age=now-c->run_started,protection=lco_protected_run(lco_meta_request(meta));
    if (age<protection) delay=lco_max(delay,protection-age);
    if (delay>horizon) return 0;
    preempt_arm(cpu,c,now+delay,now,true);
    return 0;
}

/* These hints affect placement only. Deadlines, weights, reservations and
 * quotas are identical to 1.1.2. There is no reserved cpuset or idle capacity
 * ceiling. The common no-rendering path performs no extra topology scan. */
#ifndef __arg_trusted
#define __arg_trusted __attribute__((btf_decl_tag("arg:trusted")))
#endif
__noinline bool frame_refresh(struct task_struct *p __arg_trusted, struct task_state *t, u64 now)
{
    if (!p || !t) return false;
    if (now>=frame_activity_until) return false;
    struct task_struct *leader=p->group_leader;
    u64 start=leader->start_boottime,exec=leader->self_exec_id;
    if (t->frame.until>now && t->frame.exec==p->self_exec_id) {
        t->frame_hint=(struct lco_frame_hint){.until=t->frame.until,.start=start,
            .exec=exec,.tgid=p->tgid,.tid=p->pid,.cpu=t->last_cpu};
        return true;
    }
    if (t->identity_ready && t->exec_id==p->self_exec_id && t->frame_peer.until>now) {
        t->frame_hint=t->frame_peer;
        return true;
    }
    t->frame_hint.until=0;
    return false;
}

__noinline u32 frame_guard(struct task_state *t, u32 cpu, u64 now)
{
    if (!t || now>=frame_activity_until) return 0;
    struct lco_cpu *info=bpf_map_lookup_elem(&topology,&cpu);
    if (!info) return 0;
    u32 core=info->core,llc=info->llc;
    struct lco_frame_hint *g=bpf_map_lookup_elem(&frame_cores,&core);
    bool active=t->frame_hint.until>now;
    /* Even related helpers prefer another physical core over the presenter's
     * own core. Sharing an LLC is useful; competing for execution ports is not. */
    if (g && g->until>now && !(active && t->frame.until>now &&
        lco_frame_related(g,&t->frame_hint) && g->tid==t->frame_hint.tid)) return 2;
    /* Several rendering applications may already share an LLC. Keep their
     * own stable homes; the most recent presenter must not evict the others. */
    if (active) return 0;
    u32 zero=0;
    struct lco_config *cfg=bpf_map_lookup_elem(&settings_map,&zero);
    if (!cfg || cfg->llc_count<2) return 0;
    g=bpf_map_lookup_elem(&frame_llcs,&llc);
    if (g && g->until>now) {
        /* A short, predictable task can keep its warm idle core in this LLC.
         * The physical-core guard above remains authoritative. No new task or
         * uncertain/large burst receives this relaxation. */
        u64 predicted=lco_predict(t->burst,t->burst_slow,t->burst_used);
        if (t->ran && t->last_cpu==(s32)cpu && t->last_stop && now>=t->last_stop &&
            now-t->last_stop<LCO_WARM_WINDOW && predicted<=LCO_MIN_SLICE &&
            t->burst_deviation<=predicted/4) {
            struct cpu_state *local=bpf_map_lookup_elem(&cpus,&cpu);
            u32 presenter=g->cpu;
            struct cpu_state *render=bpf_map_lookup_elem(&cpus,&presenter);
            if (local && !local->pid && !local->queued_work && render &&
                render->queued_work<=LCO_MIN_SLICE && !render->pressure_since) {
                count(LCO_FRAME_LLC_RETAIN,1);
                return 0;
            }
        }
        return 1;
    }
    return 0;
}

static __always_inline u64 cgid(struct cgroup *g)
{ return g ? BPF_CORE_READ(g,kn,id) : 0; }

static __noinline int set_chain(struct task_state *t, u64 id)
{
    /* The task's rq serializes chain replacement and reservation. Remote
     * eligibility readers can also see this certificate. */
    *(volatile u64 *)&t->unlimited_cert=0;
    asm volatile("" ::: "memory");
    t->depth=0;
    int i;
    bpf_for(i,0,LCO_MAX_DEPTH) {
        if (!id) return 0;
        struct group_state *g=bpf_map_lookup_elem(&groups,&id);
        if (!g) return -2;
        t->cg[i]=id;
        t->depth=i+1;
        id=g->parent;
    }
    return id ? -7 : 0;
}

/* Count active task weights and each active child's weight separately. A
 * group's share is therefore independent of the number of threads it creates.
 * Locks are never nested; no helper executes while a group lock is held. */
static __noinline void active_change(struct task_state *t, int delta)
{
    s64 carried=(s64)t->weight*delta;
    int i;
    bpf_for(i,0,LCO_MAX_DEPTH) {
        if (i>=t->depth) break;
        u64 id=t->cg[i];
        struct group_state *g=bpf_map_lookup_elem(&groups,&id);
        if (!g) { fatal(); return; }
        bpf_spin_lock(&g->lock);
        u64 before=g->runnable;
        g->active_weight=(u64)((s64)g->active_weight+carried);
        g->runnable=(u64)((s64)before+delta);
        carried=0;
        if (!before && g->runnable) carried=g->idle ? 1 : g->weight;
        if (before && !g->runnable) carried=-(s64)(g->idle ? 1 : g->weight);
        bpf_spin_unlock(&g->lock);
        /* An ancestor accounts for an active child once, not once for every
         * runnable descendant. Avoid bouncing root-group cache lines on each
         * short wakeup when this group's membership has not changed. */
        if (!carried) break;
    }
}

#if LCO_NATIVE_REENQ
static __noinline u64 task_share(struct task_state *t)
{
    u64 share=LCO_SHARE_SCALE, numerator=t->weight;
    t->idle=0;
    int i;
    bpf_for(i,0,LCO_MAX_DEPTH) {
        if (i>=t->depth) break;
        u64 id=t->cg[i];
        struct group_state *g=bpf_map_lookup_elem(&groups,&id);
        if (!g) { fatal(); return 1; }
        u64 denominator=g->active_weight;
        if (denominator<numerator) denominator=numerator;
        if (!denominator) denominator=1;
        share=lco_max(1,share*numerator/denominator);
        numerator=g->idle ? 1 : g->weight;
        if (g->idle) t->idle=1;
    }
    return share;
}

#else
static __always_inline u64 share_value(struct task_state *t, u32 *idle)
{
    u64 share=LCO_SHARE_SCALE, numerator=t->weight;
    *idle=0;
    int i;
    bpf_for(i,0,LCO_MAX_DEPTH) {
        if (i>=t->depth) break;
        u64 id=t->cg[i];
        struct group_state *g=bpf_map_lookup_elem(&groups,&id);
        if (!g) { fatal(); return 1; }
        u64 denominator=g->active_weight;
        if (denominator<numerator) denominator=numerator;
        if (!denominator) denominator=1;
        share=lco_max(1,share*numerator/denominator);
        numerator=g->idle ? 1 : g->weight;
        if (g->idle) *idle=1;
    }
    return share;
}

static __noinline u64 task_share(struct task_state *t)
{ return share_value(t,&t->idle); }

__noinline u64 compat_share(struct task_state *t)
{
    if (!t) return 1;
    u32 idle=0;
    return share_value(t,&idle);
}

#endif

/* On x86, validate the same epoch as the full hierarchy walk. A writer
 * publishes its new epoch before leaving the writers count. Read writers
 * first, then epoch: a completed overlapping write cannot slip between an
 * old epoch read and a subsequent zero writer count. */
static __always_inline bool verified_unlimited(struct task_state *t)
{
#ifdef __TARGET_ARCH_x86
    u64 cert=*(volatile u64 *)&t->unlimited_cert;
    if (!cert || t->reserve_mask) return false;
    asm volatile("" ::: "memory");
    if (*(volatile u64 *)&quota_writers || *(volatile u64 *)&quota_epoch!=cert-1) return false;
    asm volatile("" ::: "memory");
    return cert==*(volatile u64 *)&t->unlimited_cert;
#else
    return false;
#endif
}

/* Verify the quota walkers once for both kernel queue APIs. This keeps their
 * branch histories out of nested dispatch iterators. They were already
 * out-of-line calls on the native queue path. */
__noinline u64 eligible_at(struct task_state *t, u64 now)
{
    if (!t) return now+LCO_NS_PER_MS;
    if (verified_unlimited(t)) return now;
    u64 ready=now;
    int i;
    bpf_for(i,0,LCO_MAX_DEPTH) {
        if (i>=t->depth) break;
        u64 id=t->cg[i];
        struct group_state *g=bpf_map_lookup_elem(&groups,&id);
        if (!g) { fatal(); return now+LCO_NS_PER_MS; }
        if (!g->bucket.quota) continue;
        bpf_spin_lock(&g->lock);
        u64 next=lco_ready_at(&g->bucket,now);
        bpf_spin_unlock(&g->lock);
        ready=lco_max(ready,next);
    }
    return ready;
}

__noinline int settle(struct task_state *t, u64 used)
{
    if (!t) return 0;
    if (verified_unlimited(t)) {
        t->reserved=0;
        return 0;
    }
    int i;
    bpf_for(i,0,LCO_MAX_DEPTH) {
        if (i>=t->depth) break;
        u64 id=t->cg[i];
        struct group_state *g=bpf_map_lookup_elem(&groups,&id);
        if (!g) { fatal(); continue; }
        u64 reserved=(t->reserve_mask & (1ULL<<i)) ? t->reserved : 0;
        if (!reserved && !g->bucket.quota) continue;
        bpf_spin_lock(&g->lock);
        lco_settle(&g->bucket,reserved,used);
        g->used+=used;
        bpf_spin_unlock(&g->lock);
    }
    t->reserve_mask=0;
    t->reserved=0;
    return 0;
}

/* Reservations are acquired only in running(), which is serialized against
 * stopping/move/exit for this task. No reservation is attached to a task merely
 * observed by a concurrent DSQ iterator. Losers of a quota race are preempted,
 * and actual runtime (including that small overrun) is charged as debt. */
__noinline u64 reserve(struct task_state *t, u64 request, u64 now)
{
    if (!t) return 0;
    if (verified_unlimited(t)) {
        t->reserved=request;
        count(LCO_QUOTA_UNLIMITED,1);
        return request;
    }
#ifdef __TARGET_ARCH_x86
    if (t->unlimited_cert) t->unlimited_cert=0;
#endif
    u64 grant=request;
    /* x86's ordered loads plus compiler barriers validate the unlimited
     * observation. Other architectures retain the locked path. */
#ifdef __TARGET_ARCH_x86
    u64 epoch=*(volatile u64 *)&quota_epoch;
    u64 writers=*(volatile u64 *)&quota_writers;
    asm volatile("" ::: "memory");
    bool unlimited=true;
#endif
    t->reserve_mask=0;
    t->reserved=0;
    int i;
    bpf_for(i,0,LCO_MAX_DEPTH) {
        if (i>=t->depth) break;
        u64 id=t->cg[i];
        struct group_state *g=bpf_map_lookup_elem(&groups,&id);
        if (!g) { fatal(); return 0; }
        if (!*(volatile u64 *)&g->bucket.quota) continue;
#ifdef __TARGET_ARCH_x86
        unlimited=false;
#endif
        bpf_spin_lock(&g->lock);
        u64 available=lco_available(&g->bucket,now);
        bpf_spin_unlock(&g->lock);
        grant=lco_min(grant,available);
    }
    if (!grant) return 0;
    t->reserved=grant;
#ifdef __TARGET_ARCH_x86
    asm volatile("" ::: "memory");
    u64 writers_after=*(volatile u64 *)&quota_writers;
    u64 epoch_after=*(volatile u64 *)&quota_epoch;
    if (unlimited && !writers && !writers_after && epoch==epoch_after) {
        *(volatile u64 *)&t->unlimited_cert=epoch+1;
        count(LCO_QUOTA_UNLIMITED,1);
        return grant;
    }
#endif
    bpf_for(i,0,LCO_MAX_DEPTH) {
        if (i>=t->depth) break;
        u64 id=t->cg[i];
        struct group_state *g=bpf_map_lookup_elem(&groups,&id);
        if (!g) { fatal(); settle(t,0); return 0; }
        int limited,ok;
        bpf_spin_lock(&g->lock);
        limited=g->bucket.quota!=0;
        ok=lco_reserve(&g->bucket,grant,now);
        bpf_spin_unlock(&g->lock);
        if (!ok) { settle(t,0); return 0; }
        if (limited) t->reserve_mask|=1ULL<<i;
    }
    return grant;
}

static int wake_callback(void *map, u32 *key, struct wake_timer *timer)
{
    u64 now=bpf_ktime_get_ns(), expected=timer->next;
    if (expected && expected<=now)
        __sync_val_compare_and_swap(&timer->next,expected,0);
    struct lco_cpu *c=bpf_map_lookup_elem(&topology,key);
    if (c && c->online) scx_bpf_kick_cpu(*key,0);
    count(LCO_TIMER_WAKES,1);
    return 0;
}

/* Called under this CPU's rq lock (enqueue or dispatch). The timer callback
 * clears only the expired timestamp it observed, never a newer rearm. */
static __always_inline void arm(u32 cpu, u64 deadline)
{
    struct wake_timer *w=bpf_map_lookup_elem(&timers,&cpu);
    if (!w || !w->initialized) { fatal(); return; }
    u64 old=w->next;
    if (!old || deadline<old) {
        __sync_lock_test_and_set(&w->next,deadline);
        if (bpf_timer_start(&w->timer,deadline,BPF_F_TIMER_ABS)) fatal();
    }
}

__noinline unsigned locality(s32 from, s32 to)
{
    u32 a=from,b=to;
    struct lco_cpu *x=bpf_map_lookup_elem(&topology,&a);
    struct lco_cpu *y=bpf_map_lookup_elem(&topology,&b);
    if (!x || !y) return 4;
    return lco_locality(from,to,x->core,y->core,x->l2,y->l2,x->llc,y->llc);
}

/* An interrupt can wake a task while an unrelated user process happens to be
 * current. Never mistake that process for a cooperating peer. This covers the
 * old and new Linux IRQ counter layouts conservatively. An IRQ-disabled
 * context may also be excluded on newer layouts; that loses a hint instead of
 * treating an interrupted process as the cause of another process waking. */
#ifndef LCO_IRQ_CONTEXT_MASK
#ifdef __TARGET_ARCH_x86
#define LCO_IRQ_CONTEXT_MASK 0x7fff0000U
#else
#define LCO_IRQ_CONTEXT_MASK 0xffff0000U
#endif
#endif
#ifdef __TARGET_ARCH_x86
extern const int __preempt_count __ksym __weak;
struct pcpu_hot___lco { int preempt_count; } __attribute__((preserve_access_index));
extern struct pcpu_hot___lco pcpu_hot __ksym __weak;
#endif
struct task_struct___lco_rt { int softirq_disable_cnt; } __attribute__((preserve_access_index));

static __always_inline bool user_wakeup_context(void)
{
    u32 preempt;
#ifdef __TARGET_ARCH_x86
    if (bpf_ksym_exists(&__preempt_count))
        preempt=*(const int *)bpf_this_cpu_ptr(&__preempt_count);
    else if (bpf_ksym_exists(&pcpu_hot) && bpf_core_field_exists(pcpu_hot.preempt_count))
        preempt=((struct pcpu_hot___lco *)bpf_this_cpu_ptr(&pcpu_hot))->preempt_count;
    else { count(LCO_CONTEXT_UNKNOWN,1); return false; }
#elif defined(__TARGET_ARCH_arm64)
    preempt=bpf_get_current_task_btf()->thread_info.preempt.count;
#else
    count(LCO_CONTEXT_UNKNOWN,1); return false;
#endif
    struct task_struct___lco_rt *rt=(void *)bpf_get_current_task_btf();
    u32 soft=preempt;
    if (bpf_core_field_exists(rt->softirq_disable_cnt)) soft=rt->softirq_disable_cnt;
    return !(preempt&LCO_IRQ_CONTEXT_MASK) && !(soft&0x100);
}

/* Only soft placement hints are inherited. Same address space is strong
 * evidence; a direct fork parent with the same executable is a family hint.
 * A shell, service manager, or unrelated exec does not merge its children.
 * Names, arguments, file contents and application payloads are not inspected. */
static __noinline s32 family_home(struct task_struct *p, struct task_state *t, s32 previous)
{
    u64 exec=p->self_exec_id;
    if (!t->identity_ready || exec!=t->exec_id) {
        u64 inode=BPF_CORE_READ(p,mm,exe_file,f_inode,i_ino);
        u64 device=BPF_CORE_READ(p,mm,exe_file,f_inode,i_sb,s_dev);
        if (!inode || inode!=t->executable || device!=t->executable_device) t->home_cpu=-1;
        t->executable=inode; t->executable_device=device;
        t->exec_id=exec; t->identity_ready=1;
#if LCO_VM
        t->recurring=(struct lco_vm_thread){};t->vm_start=p->start_boottime;
#endif
        for (int i=0;i<LCO_PEER_SLOTS;i++) {
            t->incoming[i]=(struct lco_peer){};
            t->outgoing[i]=(struct lco_peer){};
        }
        t->peer_cpu=-1; t->peer_until=0;
        t->residency=(struct lco_residency){.home_cpu=-1,.home_llc=-1,
                                            .other_cpu=-1,.other_llc=-1};
        t->private_home=(struct lco_private_home){.home_cpu=-1,.home_core=-1,
            .home_l2=-1,.home_llc=-1,.other_core=-1};
        t->frame_peer.until=0; t->frame_hint.until=0; t->vr_seen=0;
        t->resolve_depth=0; t->resolve_overflow=0;
        for (int i=0;i<4;i++) t->resolve[i].active=0;
        t->resolve_last_address=0; t->resolve_last_seen=0; t->resolve_last_kind=0;
    }
    if (t->home_cpu<0 && p->mm) {
        struct task_struct *leader=p->group_leader;
        struct task_state *group=leader!=p ? task(leader) : 0;
        if (group && group->home_cpu>=0 && group->exec_id==leader->self_exec_id) {
            t->home_cpu=group->home_cpu; count(LCO_FAMILY_HINT,1);
        } else {
            struct task_struct *parent=p->real_parent;
            struct task_state *pt=parent ? task(parent) : 0;
            if (pt && pt->home_cpu>=0 && pt->identity_ready &&
                pt->exec_id==parent->self_exec_id && t->executable &&
                t->executable==pt->executable && t->executable_device==pt->executable_device) {
                t->home_cpu=pt->home_cpu; count(LCO_FAMILY_HINT,1);
            }
        }
    }
    if (t->home_cpu<0) t->home_cpu=previous;
    return t->home_cpu;
}

static __noinline void observe_waker(struct task_struct *p, struct task_state *t, u64 now)
{
    if (!p->mm) return;
    struct task_struct *w=bpf_get_current_task_btf();
    if (!w || w==p || !w->mm || !user_wakeup_context()) return;
    struct task_state *wt=task(w);
    if (!wt || !wt->identity_ready || wt->exec_id!=w->self_exec_id) return;
    u64 ws=w->start_boottime,ps=p->start_boottime;
    s32 wc=scx_bpf_task_cpu(w),pc=scx_bpf_task_cpu(p);
    int in=lco_peer_slot(t->incoming,w->pid,ws,w->self_exec_id,now);
    int out=lco_peer_slot(wt->outgoing,p->pid,ps,p->self_exec_id,now);
    if (in<0 || in>=LCO_PEER_SLOTS || out<0 || out>=LCO_PEER_SLOTS) return;
    struct lco_peer *a=&t->incoming[in],*b=&wt->outgoing[out];
    lco_peer_record(a,w->pid,ws,w->self_exec_id,wc,now);
    lco_peer_record(b,p->pid,ps,p->self_exec_id,pc,now);
    count(LCO_PEER_OBSERVED,1);
    /* The two endpoints must retain this direct relationship. Thread IDs,
     * start times and exec identities prevent unrelated same-process workers
     * from inheriting a presenter's strongest treatment. */
    if (lco_peer_ready(a,now) && lco_peer_ready(b,now)) {
        if (t->peer_until<=now) count(LCO_PEER_CONFIRMED,1);
        t->peer_cpu=wc; t->peer_until=now+LCO_PEER_TTL;
        if (wt->frame.until>now && wt->frame.exec==w->self_exec_id) {
            struct task_struct *wl=w->group_leader;
            t->frame_peer=(struct lco_frame_hint){.until=wt->frame.until,
                .start=wl->start_boottime,.exec=wl->self_exec_id,
                .tgid=w->tgid,.tid=w->pid,.cpu=wc};
            count(LCO_FRAME_HELPER,1);
        }
        if (t->frame.until>now && t->frame.exec==p->self_exec_id) {
            struct task_struct *pl=p->group_leader;
            wt->frame_peer=(struct lco_frame_hint){.until=t->frame.until,
                .start=pl->start_boottime,.exec=pl->self_exec_id,
                .tgid=p->tgid,.tid=p->pid,.cpu=pc};
            count(LCO_FRAME_HELPER,1);
        }
    }
}

static __always_inline s32 preferred_anchor(struct task_state *t, s32 previous, u64 now)
{
    s32 anchor=t->residency.home_cpu>=0 ? t->residency.home_cpu : t->home_cpu;
    if (t->peer_cpu>=0 && t->peer_until>now) anchor=t->peer_cpu;
    if (now<frame_activity_until && t->frame_hint.until>now && t->frame_hint.cpu>=0)
        anchor=t->frame_hint.cpu;
    u32 key=anchor;
    struct lco_cpu *c=bpf_map_lookup_elem(&topology,&key);
    return c && c->online ? anchor : previous;
}

static __always_inline u64 request_ns(struct task_state *t)
{ return lco_predict(t->burst,t->burst_slow,t->burst_used); }

static __always_inline u32 capacity_class(struct lco_cpu *cpu, struct lco_config *cfg,
                                          u64 request, bool frame)
{
    if (cfg->has_pcores && cpu->core_type==0x20 && (frame || request>=LCO_MIN_SLICE)) return 1;
    return lco_capacity_class(cpu->rank,cfg->rank_max,cfg->hybrid,request,frame);
}

/* One ticket owns both the count and the cost. Bits 0..9 store CPU+1,
 * 10..29 the predicted work (WAIT contributes neither count nor work).
 * The rq advances the era on each authoritative publication.
 * Iterator transfers claim BUSY across the kernel move. A new rq
 * publication supersedes the claim without waiting or spinning. */
#define Q_OWNER 1023ULL
#define Q_WAIT ((1U<<20)-1)
#define Q_LOCAL (1ULL<<30)
#define Q_BUSY (1ULL<<31)
#define Q_EVAC (1ULL<<32) /* Linux 7.0 offline queue evacuation */
#define Q_ERA (1ULL<<33)
_Static_assert(LCO_CPU_SLOTS<=Q_OWNER && LCO_MAX_SLICE<Q_WAIT,"queue ticket bounds");
static __always_inline u64 queue_value(u32 cpu,u32 work)
{ return ((u64)work<<10)|(cpu+1); }
static __always_inline u32 queue_cost(u64 v)
{ return (v>>10)&Q_WAIT; }
static __always_inline bool queue_assigned(u64 v)
{ return (v&Q_OWNER) && queue_cost(v)!=Q_WAIT; }

static __always_inline void queue_delta(u32 cpu,u64 from,u64 to)
{
    bool was=queue_assigned(from),is=queue_assigned(to);
    u32 a=was ? queue_cost(from) : 0,b=is ? queue_cost(to) : 0;
    if (was==is && a==b && !((from^to)&Q_LOCAL)) return;
    struct cpu_state *c=bpf_map_lookup_elem(&cpus,&cpu);
    if (!c) return;
    if (was!=is) __sync_fetch_and_add(&c->assigned,is ? 1 : -1);
    if ((from^to)&Q_LOCAL) __sync_fetch_and_add(&c->local_handoffs,(to&Q_LOCAL) ? 1 : -1);
    if (a!=b) {
        u64 old=__sync_fetch_and_add(&c->queued_work,(u64)b-a);
        if (a>b && old<=a-b) c->pressure_since=0;
        if (b>a && old && !c->pressure_since) c->pressure_since=bpf_ktime_get_ns();
    }
}

__noinline int queue_deltas(u64 from,u64 to)
{
    u32 old=from&Q_OWNER,next=to&Q_OWNER;
    if (old==next) {
        if (old) queue_delta(old-1,from,to);
    } else {
        if (old) queue_delta(old-1,from,0);
        if (next) queue_delta(next-1,0,to);
    }
    return 0;
}

__noinline int queue_publish(struct task_state *t,u64 value)
{
    if (!t) return 0;
    u64 era=(*(volatile u64 *)&t->placement & ~(Q_ERA-1))+Q_ERA;
    u64 old=__sync_lock_test_and_set(&t->placement,era|value);
    if ((u32)(old&~Q_BUSY)!=(u32)value) queue_deltas(old,value);
    return 0;
}

/* Only this task's rq advances its era. A failed kernel move has no
 * accounting side effect. A delayed iterator cannot resurrect a task
 * that has already run, slept, exited or been re-enqueued. */
__noinline int queue_commit(struct task_state *t,u64 expected,u64 value)
{
    if (!t) return false;
    u64 next=(expected&~(Q_ERA-1))|value;
    if (__sync_val_compare_and_swap(&t->placement,expected,next)!=expected) return false;
    if ((u32)(expected&~Q_BUSY)!=(u32)(next&~Q_BUSY)) queue_deltas(expected,next);
    return true;
}

static __always_inline u64 demand(struct cpu_state *state, u32 cpu)
{
    u64 assigned=state ? state->assigned : 0;
    if (assigned>(1ULL<<63)) assigned=0;
    s32 queued=scx_bpf_dsq_nr_queued(LCO_DSQ_NORMAL(cpu));
    return lco_max(assigned,(queued>0 ? (u64)queued : 0)+(state && state->pid ? 1 : 0));
}

/* An independent verifier boundary keeps the witness branches out of the
 * candidate scan. Only a source requeue with exactly one missing assignment
 * reaches this function. */
__noinline u32 covered_handoff(struct task_state *t,struct cpu_state *state,u32 tid,u64 queued)
{
    if (!t || !state || !queued) return 0;
    return state->local_handoffs==1 && state->handoff_prev==tid &&
           state->handoff_cost==queued && state->handoff_generation==state->generation &&
           t->last_generation==state->generation;
}

/* Work excludes this task exactly once. Queue sums are authoritative for
 * estimates, counts only fill advisory gaps during the dispatch handoff. */
/* placement_estimate remains an independent verifier boundary. Inlining this
 * leaf reuses snapshot temporaries instead of adding another BPF stack frame. */
static __always_inline u64 cpu_work(struct task_state *t, u32 cpu,
                       const struct decision_context *ctx, u32 flags, u32 rank)
{
    bool idle=flags&1;
    if (!t || !ctx) return LCO_WORK_LIMIT;
    struct cpu_state *state=bpf_map_lookup_elem(&cpus,&cpu);
    if (!state) return LCO_WORK_LIMIT;
    u64 queued=state->queued_work;
    if (queued>(1ULL<<63)) queued=0;
    u64 ticket=*(volatile u64 *)&t->placement;
    bool own=(ticket&Q_OWNER)==cpu+1 && queue_cost(ticket)!=Q_WAIT;
    u32 cost=own ? queue_cost(ticket) : 0;
    bool tracked=cost!=0;
    if (tracked) queued=queued>cost ? queued-cost : 0;
    queued=lco_min(queued,LCO_WORK_LIMIT);
    u32 running=state->pid;
    s32 nr=(!queued || (!idle && !running)) ? scx_bpf_dsq_nr_queued(LCO_DSQ_NORMAL(cpu)) : 0;
    if (tracked && nr>0) nr--;
    if (nr>0 && !queued) queued=lco_min((u64)nr,1024)*LCO_MIN_SLICE;
    u64 remaining=0;
    if (!idle && running && running!=ctx->tid) {
        struct execution_snapshot snap={};
        if (!execution_read(state,&snap)) remaining=LCO_MAX_SLICE;
        else if (snap.pid && snap.pid!=ctx->tid) {
            bool fresh=snap.meta&LCO_META_VALID;
            u64 stamp=fresh ? snap.grant_started : snap.estimate_started;
            u64 elapsed=ctx->now>=stamp ? ctx->now-stamp : 0;
#if LCO_VM
            elapsed=vm_service_elapsed(cpu,ctx->now,stamp,
                        fresh ? snap.vm_grant_steal : snap.vm_estimate_steal);
#endif
            u64 grant=lco_meta_grant(snap.meta),request=lco_meta_request(snap.meta);
            if (ctx->capacity_varies) {
                elapsed=lco_capacity_work(elapsed,rank,ctx->rank_max);
                grant=lco_capacity_work(grant,rank,ctx->rank_max);
            }
            remaining=fresh ? lco_remaining_service(request,grant,elapsed) :
                        (request>elapsed ? request-elapsed : LCO_MIN_SLICE);
            remaining=lco_min(remaining,LCO_MAX_SLICE);
        }
    } else if (!idle && !running) {
        u64 assigned=demand(state,cpu);
        if (own && assigned) assigned--;
        /* A selected task may have left its DSQ before running() publishes
         * its estimate. Never mistake that short handoff for spare capacity. */
        if (assigned>(nr>0 ? (u64)nr : 0)) {
            bool covered=(flags&4) && own && !tracked &&
                nr==0 && assigned==1 && covered_handoff(t,state,ctx->tid,queued);
            if (!covered) remaining=LCO_MAX_SLICE;
        }
    }
    return lco_min(queued+remaining,LCO_WORK_LIMIT);
}

static __always_inline u64 placement_sibling(struct task_state *t,
    const struct lco_cpu *c, const struct decision_context *ctx)
{
    u64 sibling=0;
    if (c->sibling>=0) {
        u32 key=c->sibling;
        struct lco_cpu *other=bpf_map_lookup_elem(&topology,&key);
        if (other && other->online && other->core==c->core)
            sibling=lco_capacity_time(cpu_work(t,key,ctx,false,other->rank),other->rank,ctx->rank_max);
    }
    return sibling;
}

static __always_inline u64 placement_move(u32 cpu, const struct lco_cpu *c,
                                          const struct decision_context *ctx)
{
    u64 move=0;
    if (ctx->ran && ctx->last_cpu!=(s32)cpu)
        move=lco_move_cost(lco_locality(ctx->last_cpu,cpu,ctx->old_core,c->core,
                            ctx->old_l2,c->l2,ctx->old_llc,c->llc),ctx->away,ctx->intervening);
    return move;
}

/* One context supplies time, work and capacity units to every candidate.
 * Flags: bit 0 idle CPU, bit 1 idle physical core, bit 2 this rq's requeue. */
__noinline int placement_estimate(struct task_state *t, u32 cpu, u32 flags,
                                 const struct decision_context *ctx,
                                 struct placement_estimate *result)
{
    if (!result) return 0;
    result->work=LCO_WORK_LIMIT; result->cost=~0ULL;
    if (!t || !ctx) return 0;
    struct lco_cpu *c=bpf_map_lookup_elem(&topology,&cpu);
    if (!c) return 0;
    result->work=cpu_work(t,cpu,ctx,flags&5,c->rank);
    u64 ahead=lco_capacity_time(result->work,c->rank,ctx->rank_max);
    u64 execution=lco_capacity_time(ctx->request,c->rank,ctx->rank_max);
    u64 sibling=(flags&2) ? 0 : placement_sibling(t,c,ctx);
    u64 move=placement_move(cpu,c,ctx);
    result->cost=lco_smt_finish_cost(ahead,execution,sibling,move);
#if LCO_VM
    u32 hint=flags>>4; /* Caller reads each advisory hint once. */
    result->cost+=vm_placement_extra(hint,ahead+execution,ctx->request,flags&1);
#endif
    return 1;
}

#if LCO_VM
/* Keep the temporary result out of the idle iterator's live stack. */
__noinline u64 vm_idle_cost(struct task_state *t,u32 cpu,u32 flags,
                           const struct decision_context *ctx)
{
    if (!t || !ctx) return ~0ULL;
    u32 hint=vm_cpu_hint(t,cpu,ctx->tid,ctx->now);
    struct placement_estimate result={};
    placement_estimate(t,cpu,flags|(hint<<4),ctx,&result);
    return result.cost;
}
#endif

struct busy_choice {
    u64 source_work,cost;
    u32 source_rank,reenqueue;
    s32 cpu;
};

/* Preserve the existing strict cost/tie order. Read candidate work once,
 * reject it with the SAME balance predicate, then use the exact non-SMT
 * lower bound before reading the sibling's execution state. The ordinary
 * idle selector retains its separate cache-aware equal-cost tie handling. */
__noinline int busy_consider(struct task_state *t, u32 cpu,
    const struct decision_context *ctx, struct busy_choice *best)
{
    if (!t || !ctx || !best) return 0;
    struct lco_cpu *c=bpf_map_lookup_elem(&topology,&cpu);
    if (!c || !c->online) return 0;
    u64 work=cpu_work(t,cpu,ctx,false,c->rank);
#if LCO_VM
    u32 hint=vm_cpu_hint(t,cpu,ctx->tid,ctx->now);
    u32 effective_rank=lco_vm_capacity(c->rank,hint&1023);
#endif
    if (best->reenqueue && !lco_work_move_improves(best->source_work,work,
                lco_min(ctx->request,LCO_MAX_SLICE),best->source_rank,
#if LCO_VM
                effective_rank
#else
                c->rank
#endif
                )) return 1;
    u64 ahead=lco_capacity_time(work,c->rank,ctx->rank_max);
    u64 execution=lco_capacity_time(ctx->request,c->rank,ctx->rank_max);
    u64 move=placement_move(cpu,c,ctx);
#if LCO_VM
    u64 extra=vm_placement_extra(hint,ahead+execution,ctx->request,false);
    if (lco_smt_min_cost(ahead,execution,move)+extra>=best->cost) return 1;
#else
    if (lco_smt_min_cost(ahead,execution,move)>=best->cost) return 1;
#endif
    u64 sibling=placement_sibling(t,c,ctx);
    u64 cost=lco_smt_finish_cost(ahead,execution,sibling,move);
#if LCO_VM
    cost+=extra;
#endif
    if (cost<best->cost) { best->cost=cost;best->cpu=cpu; }
    return 0;
}

static __always_inline void decision_init(struct decision_context *ctx,
    struct task_state *t, struct lco_config *cfg, u32 tid, u64 now, u64 request)
{
    *ctx=(struct decision_context){.now=now,.request=request,
        .rank_max=cfg->rank_max,.capacity_varies=cfg->capacity_varies,.tid=tid,
        .ran=t->ran,.last_cpu=t->last_cpu,.old_core=-1,.old_l2=-1,.old_llc=-1};
    if (!t->ran) return;
    u32 old=t->last_cpu;
    struct lco_cpu *info=bpf_map_lookup_elem(&topology,&old);
    struct cpu_state *state=bpf_map_lookup_elem(&cpus,&old);
    if (info) { ctx->old_core=info->core;ctx->old_l2=info->l2;ctx->old_llc=info->llc; }
    if (state && state->generation>=t->last_generation)
        ctx->intervening=state->generation-t->last_generation;
    if (t->last_stop && now>=t->last_stop) ctx->away=now-t->last_stop;
}

/* Keep the rank's branches outside the open-coded iterator on every kernel.
 * A native queue-update helper does not imply a different verifier budget.
 * The global functions are verified independently. Updating the scalar choice
 * through this boundary also prevents candidate histories from multiplying
 * across iterator states. These are the same 1.3 comparison rules. */
/* These helpers inspect advisory cache history only on the idle slow path.
 * A sequence conflict or uncertain topology simply supplies no hint. */
__noinline u32 cache_foreign_one(struct task_state *t, u32 cpu, u64 now)
{
    if (!t || !t->executable || cpu>=LCO_CPU_SLOTS) return 0;
    struct cache_resident *r=bpf_map_lookup_elem(&cache_residents,&cpu);
    struct cpu_state *c=bpf_map_lookup_elem(&cpus,&cpu);
    if (!r || !c || c->pid) return 0;
    u32 sequence=*(volatile u32 *)&r->sequence;
    if (sequence&1) return 0;
#ifdef __TARGET_ARCH_x86
    asm volatile("" ::: "memory");
#else
    __sync_val_compare_and_swap(&r->credit,0,0);
#endif
    u64 generation=r->generation,stamp=r->stamp,credit=r->credit;
    u64 executable=r->executable,device=r->device;
    u32 pid=r->pid;
#ifdef __TARGET_ARCH_x86
    asm volatile("" ::: "memory");
#else
    __sync_val_compare_and_swap(&r->credit,0,0);
#endif
    if (sequence!=*(volatile u32 *)&r->sequence || !pid || !stamp || now<stamp ||
        c->pid || c->generation<generation) return 0;
    /* Same-process threads, fork relatives and separate instances of known
     * identical code can share instructions. Reuse the executable identity
     * already validated by family_home(), with no process-group probe reads. */
    if (executable==t->executable && device==t->executable_device) return 0;
    return lco_cache_evidence(credit,now-stamp,c->generation-generation);
}

static __always_inline u32 cache_foreign(struct task_state *t, u32 cpu, u64 now)
{
    struct lco_cpu *here=bpf_map_lookup_elem(&topology,&cpu);
    if (!here || !here->online || !here->reserved) return 0;
    u32 result=cache_foreign_one(t,cpu,now);
    if (here->reserved==LCO_CORE_PAIR && here->sibling>=0 &&
        (u32)here->sibling<LCO_CPU_SLOTS && here->sibling!=(s32)cpu) {
        u32 sibling=here->sibling;
        struct lco_cpu *other=bpf_map_lookup_elem(&topology,&sibling);
        if (!other || !other->online || other->reserved!=LCO_CORE_PAIR ||
            other->core!=here->core || other->sibling!=(s32)cpu) return 0;
        /* Shared physical caches must not double-count one owner's history. */
        u32 score=cache_foreign_one(t,sibling,now);
        if (score>result) result=score;
    } else if (here->reserved!=LCO_CORE_SINGLE) return 0;
    return result;
}

/* A returning CPU has no useful private-cache residency from its previous
 * online interval. CPU admission serializes this with its stopping writer. */
static __always_inline void cache_forget(u32 cpu)
{
    struct cache_resident *r=bpf_map_lookup_elem(&cache_residents,&cpu);
    if (!r) return;
    *(volatile u32 *)&r->sequence=r->sequence+1;
#ifdef __TARGET_ARCH_x86
    asm volatile("" ::: "memory");
#else
    __sync_val_compare_and_swap(&r->credit,0,0);
#endif
    r->pid=0;r->stamp=0;r->credit=0;
#ifdef __TARGET_ARCH_x86
    asm volatile("" ::: "memory");
#else
    __sync_val_compare_and_swap(&r->credit,0,0);
#endif
    *(volatile u32 *)&r->sequence=r->sequence+1;
}

/* A scalar result also supports Linux 7.0 global-subprogram verification. */
__noinline u32 cache_publish(struct task_struct *p __arg_trusted, struct task_state *t,
                              u32 cpu, struct cpu_state *c)
{
    if (!p || !t || !c || !p->mm || !t->executable || t->idle || p->policy==5 ||
        !t->identity_ready || t->exec_id!=p->self_exec_id ||
        c->pid!=(u32)p->pid || cpu>=LCO_CPU_SLOTS) return 0;
    struct lco_private_home *h=&t->private_home;
    if (h->home_cpu<0 || (!h->confirmed && t->burst_used<LCO_MIN_SLICE)) return 0;
    if (h->home_cpu!=(s32)cpu) {
        struct lco_cpu *info=bpf_map_lookup_elem(&topology,&cpu);
        if (!info || !info->reserved || info->core!=h->home_core) return 0;
    }
    struct cache_resident *r=bpf_map_lookup_elem(&cache_residents,&cpu);
    if (!r) return 0;
    u64 credit=lco_min(lco_max(h->home_work,t->burst_used),LCO_HOME_MIN_WORK*16);
    if (credit<LCO_MIN_SLICE) return 0;
    u64 now=t->last_stop,generation=c->generation;
    bool changed=r->pid!=(u32)p->pid || r->start!=p->start_boottime || r->exec!=p->self_exec_id;
    if (!changed && now>=r->stamp && now-r->stamp<LCO_HOME_WINDOW) {
        /* Only the execution epoch changes while this exact resident stays
         * the same. An aligned epoch store cannot mix identities; a later
         * owner change still uses the sequence protocol below. Leaving age
         * and evidence up to one observation window old is conservative and
         * avoids republishing five fields on every tiny execution burst. */
        *(volatile u64 *)&r->generation=generation;
        return 0;
    }
    *(volatile u32 *)&r->sequence=r->sequence+1;
#ifdef __TARGET_ARCH_x86
    asm volatile("" ::: "memory");
#else
    __sync_val_compare_and_swap(&r->credit,0,0);
#endif
    if (changed) {
        r->start=p->start_boottime;r->pid=p->pid;r->exec=p->self_exec_id;
        r->executable=t->executable;r->device=t->executable_device;
    }
    r->generation=generation;r->stamp=now;r->credit=credit;
#ifdef __TARGET_ARCH_x86
    asm volatile("" ::: "memory");
#else
    __sync_val_compare_and_swap(&r->credit,0,0);
#endif
    *(volatile u32 *)&r->sequence=r->sequence+1;
    return 0;
}

#if LCO_VM
/* Exact bounded fields: capacity <=3, locality <=11, cache score <=66.
 * Packing the VM decision result keeps the complete call chain within the
 * kernel's 512-byte BPF stack without discarding any ranking information. */
struct idle_choice {
    u64 cost;s32 cpu;
    u32 whole:1,capacity:4,locality:4,cache_rank:7,cache_known:1,reserved:15;
};
_Static_assert(sizeof(struct idle_choice)==16,"VM idle decision budget");
#else
struct idle_choice { u64 cost; u32 whole, capacity, locality; s32 cpu; u32 cache_rank, cache_known; };
#endif
struct idle_context {
    struct decision_context decision;
    s32 previous_core, near_l2, home_llc;
#if LCO_VM
    u16 vm_previous;
    u8 vm_search;
    u8 hybrid:1,has_pcores:1,frame:1,pad:5;
#else
    u32 hybrid, has_pcores, frame;
#endif
};
#if LCO_VM
_Static_assert(LCO_CPU_SLOTS<=65536,"VM CPU index encoding");
_Static_assert(sizeof(struct idle_context)==80,"VM idle context budget");
#endif

static __always_inline u32 cache_rank(struct task_state *t, u32 cpu, const struct idle_context *ctx)
{
    if (!t || !ctx) return 2;
    struct lco_cpu *info=bpf_map_lookup_elem(&topology,&cpu);
    if (!info || !info->reserved) return 2;
    u32 home=2;
    struct lco_private_home *h=&t->private_home;
    if (h->confirmed && h->home_llc==info->llc) {
        if (h->home_core==info->core) home=0;
        else if (h->home_l2==info->l2) home=1;
    }
    /* Fresh unrelated residency outranks an old personal home. The stable
     * home then breaks equal-residency ties, preventing cache ping-pong. */
    return (cache_foreign(t,cpu,ctx->decision.now)<<2)+home;
}
/* One independently verified candidate evaluation keeps its branch history
 * out of the iterator. The snapshot contains only scalar decision inputs.
 * Return one precisely when the original pruning rules skip a candidate. */
__noinline int idle_consider(struct task_state *t, u32 cpu, u32 whole,
                             const struct idle_context *ctx, struct idle_choice *best)
{
    if (!t || !ctx || !best) return 0;
    if (best->cpu>=0 && best->whole && !whole) return 1;
    struct lco_cpu *c=bpf_map_lookup_elem(&topology,&cpu);
    if (!c || !c->online) return 0;
    u32 candidate_class=lco_capacity_class(c->rank,ctx->decision.rank_max,
        ctx->hybrid,ctx->decision.request,ctx->frame);
    if (ctx->has_pcores && c->core_type==0x20 &&
        (ctx->frame || ctx->decision.request>=LCO_MIN_SLICE)) candidate_class=1;
    u32 local=c->core==ctx->previous_core ? 0 :
              c->llc==ctx->home_llc ? (c->l2==ctx->near_l2 ? 1 : 2) : 3;
    if (ctx->decision.now<frame_activity_until) {
        u32 guard=frame_guard(t,cpu,ctx->decision.now);
        if (guard==2) candidate_class+=2;
        if (guard==1) local+=4;
    }
#if LCO_VM
    u32 vm_hint=vm_cpu_hint(t,cpu,ctx->decision.tid,ctx->decision.now);
    if (lco_vm_delay(lco_capacity_time(ctx->decision.request,c->rank,
            ctx->decision.rank_max),vm_hint&1023)>20000 && !ctx->vm_search) local+=4;
#endif
    if (!lco_idle_can_win(best->cpu>=0,whole,candidate_class,local,
                          best->whole,best->capacity,best->locality)) return 1;
    struct placement_estimate estimate={};
    placement_estimate(t,cpu,1|(whole ? 2 : 0)
#if LCO_VM
        |(vm_hint<<4)
#endif
        ,&ctx->decision,&estimate);
#if LCO_VM
    /* Express the ordinary 20 us movement margin in the candidate score,
     * instead of recomputing a second original-CPU estimate after scanning.
     * If the old CPU is unavailable this is a common offset for all choices. */
    if (ctx->vm_search && cpu!=ctx->vm_previous) estimate.cost+=20000;
#endif
    bool better=lco_idle_better(best->cpu>=0,whole,candidate_class,local,estimate.cost,
                        best->whole,best->capacity,best->locality,best->cost);
    if (!better && best->cpu>=0 && whole==best->whole && candidate_class==best->capacity &&
        local==best->locality && estimate.cost==best->cost && t->executable) {
        if (!best->cache_known) {
            best->cache_rank=cache_rank(t,best->cpu,ctx);best->cache_known=1;
        }
        u32 rank=cache_rank(t,cpu,ctx);
        if (rank<best->cache_rank) {
            if ((rank>>2)<(best->cache_rank>>2)) count(LCO_CACHE_RESIDENT_CHOICE,1);
            else count(LCO_PRIVATE_HOME_CHOICE,1);
            *best=(struct idle_choice){.cost=estimate.cost,.whole=whole,
                .capacity=candidate_class,.locality=local,.cpu=(s32)cpu,
                .cache_rank=rank,.cache_known=1};
        }
    }
    if (better)
        *best=(struct idle_choice){.cost=estimate.cost,.whole=whole,
            .capacity=candidate_class,.locality=local,.cpu=(s32)cpu};
    return 0;
}

__noinline s32 choose_idle(struct task_struct *p __arg_trusted, s32 previous)
{
    if (!p || previous<0 || previous>=LCO_CPU_SLOTS || migration_locked(p)) return -1;
    u32 zero=0,key=previous;
    struct lco_config *cfg=bpf_map_lookup_elem(&settings_map,&zero);
    struct lco_order *row=bpf_map_lookup_elem(&order,&key);
    struct lco_cpu *here=bpf_map_lookup_elem(&topology,&key);
    struct task_state *t=task(p);
    if (!cfg || !row || !here || !t) return -1;
#if LCO_VM
    /* Calculate this before acquiring two mask pointers, keeping those
     * pointers out of the optional helper's live register/stack set. */
    u64 now=bpf_ktime_get_ns(),request=request_ns(t);
    u32 vm_search=vm_idle_search(t,previous,p->pid,now,
                               lco_capacity_time(request,here->rank,cfg->rank_max));
#endif
    const struct cpumask *full=scx_bpf_get_idle_smtmask();
    const struct cpumask *idle=scx_bpf_get_idle_cpumask();
    s32 found=-1;
#if !LCO_VM
    u64 now=bpf_ktime_get_ns(), request=request_ns(t);
#endif
    u64 pruned=0;
    struct idle_context context;
    bool cold_search=false;
    bool frame=now<frame_activity_until && frame_refresh(p,t,now);
    u32 prior_guard=now<frame_activity_until ? frame_guard(t,previous,now) : 0;
    /* The common case takes no topology scan. A short wakeup retains a warm
     * slower core too; long work may benefit from a higher capacity class. */
    if (bpf_cpumask_test_cpu(previous,full) && bpf_cpumask_test_cpu(previous,p->cpus_ptr) &&
        !capacity_class(here,cfg,request,frame) &&
        !prior_guard
#if LCO_VM
        && !vm_search
#endif
        ) {
        /* Established threads keep the exact fast path without a residency
         * map lookup. An unseeded application may compare equally suitable
         * cores before overwriting unrelated recent private-cache residency. */
        if (!t->ran && p->mm && here->reserved)
            cold_search=cache_foreign(t,previous,now)>0;
        if (!cold_search && scx_bpf_test_and_clear_cpu_idle(previous)) {
            found=previous;
            count(LCO_IDLE_FAST,1);
            goto out;
        }
    }
    s32 anchor=preferred_anchor(t,previous,now);
    u32 home_key=anchor;
    struct lco_cpu *home=bpf_map_lookup_elem(&topology,&home_key);
    if (!home) home=here;
    context.previous_core=here->core;
    context.near_l2=here->llc==home->llc ? here->l2 : home->l2;
    context.home_llc=home->llc;
#if LCO_VM
    context.hybrid=!!cfg->hybrid;context.has_pcores=!!cfg->has_pcores;context.frame=frame;
#else
    context.hybrid=cfg->hybrid;
    context.has_pcores=cfg->has_pcores;context.frame=frame;
#endif
    decision_init(&context.decision,t,cfg,p->pid,now,request);
#if LCO_VM
    context.vm_search=vm_search;
    context.vm_previous=previous;
    if (vm_search) {
        /* While reliable host-service evidence matters, compare measured
         * service plus the existing movement costs, rather than allowing a
         * synthetic guest cache boundary to override a much healthier vCPU.
         * A recurring lease alone retains the existing LLC preference. */
        context.previous_core=-1;context.near_l2=-1;
        if (vm_search&1) context.home_llc=-1;
    }
#endif
    if (cold_search) {
        /* A CPU inherited by a never-executed thread is not evidence that
         * this executable has a warm private cache there. Keep its family,
         * peer/frame LLC anchor and all capacity/physical-idle rules. */
        context.previous_core=-1;context.near_l2=-1;context.decision.ran=0;
        count(LCO_CACHE_COLD_SEARCH,1);
    }
    /* Compare candidates before claiming one. A failed atomic claim is a
     * concurrent placement, not a reason to hold up this waking task. */
    int attempt;
    bpf_for(attempt,0,2) {
#if LCO_VM
        struct idle_choice best={.cost=~0ULL,.capacity=15,.locality=15,.cpu=-1};
#else
        struct idle_choice best={.cost=~0ULL,.capacity=~0U,.locality=~0U,.cpu=-1};
#endif
        int i;
        bpf_for(i,0,LCO_CPU_SLOTS) {
            if (i>=cfg->count) break;
            u32 cpu=row->cpu[i];
            if (cpu>=LCO_CPU_SLOTS || !bpf_cpumask_test_cpu(cpu,p->cpus_ptr) ||
                !bpf_cpumask_test_cpu(cpu,idle)) continue;
            bool whole=bpf_cpumask_test_cpu(cpu,full);
            pruned+=idle_consider(t,cpu,whole,&context,&best);
        }
        /* Global verification intentionally treats the selected scalar as
         * unknown. Validate it at the boundary before claiming the CPU. */
        s32 selected=best.cpu;
        if (selected<0 || selected>=LCO_CPU_SLOTS) break;
        if (scx_bpf_test_and_clear_cpu_idle(selected)) {
            found=selected;
            if (locality(anchor,selected)<=3) count(LCO_PREFERRED_LLC,1);
            if (!best.whole) {
                count(LCO_SELECT_SMT,1);
                if (locality(previous,selected)<=3) count(LCO_LOCAL_SMT,1);
            }
            break;
        }
    }
out:
#if LCO_VM
    if (found>=0 && found!=previous && vm_search) {
        if (vm_search&1) count(LCO_VM_PLACEMENTS,1);
        if (vm_search&2) count(LCO_VM_RECURRING_AVOID,1);
    }
#endif
    if (pruned) count(LCO_COST_PRUNED,pruned);
    if (found>=0 && frame) count(LCO_FRAME_CHOICES,1);
    if (found>=0 && found!=previous && prior_guard &&
        frame_guard(t,found,now)<prior_guard)
        count(prior_guard==2 ? LCO_FRAME_AVOID_CORE : LCO_FRAME_AVOID_LLC,1);
    scx_bpf_put_idle_cpumask(idle);
    scx_bpf_put_idle_cpumask(full);
    return found;
}

static __noinline s32 choose_busy(struct task_struct *p, s32 previous, u64 now, bool reenqueue)
{
    if (migration_locked(p)) return previous;
    u32 key=previous,zero=0;
    struct task_state *t=task(p);
    struct lco_config *cfg=bpf_map_lookup_elem(&settings_map,&zero);
    struct lco_order *row=bpf_map_lookup_elem(&order,&key);
    if (!t || !cfg || !row) return previous;
    struct cpu_state *state=bpf_map_lookup_elem(&cpus,&key);
    struct lco_cpu *source=bpf_map_lookup_elem(&topology,&key);
    if (!state || !source) return previous;
    u64 old_other=demand(state,key);
    u64 ticket=*(volatile u64 *)&t->placement;
    if ((ticket&Q_OWNER)==key+1 && queue_assigned(ticket) && old_other) old_other--;
    if (reenqueue && !old_other
#if LCO_VM
        && !(vm_cpu_hint(t,key,p->pid,now)&1023)
#endif
        ) return previous;
    u64 request=request_ns(t);
    struct decision_context context;
    decision_init(&context,t,cfg,p->pid,now,request);
    struct placement_estimate original={};
    u32 flags=reenqueue ? 4 : 0;
#if LCO_VM
    flags|=vm_cpu_hint(t,key,p->pid,now)<<4;
#endif
    placement_estimate(t,key,flags,&context,&original);
    u64 old_cost=original.cost,pruned=0;
    struct busy_choice best={.source_work=original.work,.cost=old_cost,
        .source_rank=source->rank,.reenqueue=reenqueue,.cpu=previous};
#if LCO_VM
    best.source_rank=lco_vm_capacity(source->rank,vm_cpu_hint(t,key,p->pid,now)&1023);
#endif
    int i;
    bpf_for(i,0,LCO_CPU_SLOTS) {
        if (i>=cfg->count) break;
        u32 cpu=row->cpu[i];
        if (cpu==key || cpu>=LCO_CPU_SLOTS || !bpf_cpumask_test_cpu(cpu,p->cpus_ptr)) continue;
        pruned+=busy_consider(t,cpu,&context,&best);
    }
    if (pruned) count(LCO_COST_PRUNED,pruned);
    u64 uncertainty=lco_max(lco_min(t->burst_deviation/4,50000),
                            reenqueue ? lco_min(request,LCO_MAX_SLICE)/2 : 20000);
    bool pressured=state && state->pressure_since && now>=state->pressure_since &&
                   now-state->pressure_since>=LCO_PRESSURE_DELAY;
    if (pressured) uncertainty=lco_max(20000,uncertainty/2);
    /* This hold applies only between BUSY CPUs. Idle cores are used at once.
     * A full slice of avoidable queueing overrides it, so stability cannot
     * trap badly misplaced work. */
    if (best.cpu!=previous && lco_balance_held(now,t->last_moved,old_cost,best.cost)) {
        count(LCO_MOVE_HELD,1); return previous;
    }
    if (best.cpu!=previous && lco_worth_moving(old_cost,best.cost,uncertainty)) {
#if LCO_VM
        if (vm_cpu_hint(t,key,p->pid,now)&1023) count(LCO_VM_PLACEMENTS,1);
#endif
        count(LCO_COST_BALANCE,1);
        if (pressured) count(LCO_PRESSURE_BALANCE,1);
        return best.cpu;
    }
    return previous;
}

SEC("struct_ops/lco_select")
s32 BPF_PROG(lco_select, struct task_struct *p, s32 previous, u64 flags)
{
    struct task_state *t=task(p);
    if (!t) { fatal(); return previous; }
    t->direct=0;
    u32 previous_key=previous;
    struct lco_cpu *previous_info=bpf_map_lookup_elem(&topology,&previous_key);
    bool valid_previous=previous_info && previous_info->online &&
                        bpf_cpumask_test_cpu(previous,p->cpus_ptr);
    u64 now=bpf_ktime_get_ns();
    family_home(p,t,previous);
    if (flags&SCX_WAKE_TTWU) observe_waker(p,t,now);
    /* Do not claim an idle core for work which cannot yet spend CPU quota. */
    if (valid_previous && eligible_at(t,now)>now) return previous;
    s32 cpu=choose_idle(p,previous);
    if (cpu>=0) {
        u64 distance=locality(previous,cpu);
        /* The compiler knows locality's return range, but independent BPF
         * verification does not. Retain count()'s index bound for the verifier. */
        asm volatile("" : "+r"(distance));
        if (distance<=4) count(LCO_SELECT_SAME+(u32)distance,1);
        t->direct=1;t->selected_cpu=cpu;
        return cpu;
    }
    count(LCO_SELECT_BUSY,1);
    if (valid_previous)
        return choose_busy(p,previous,now,false);
    bool idle=false;
    cpu=scx_bpf_select_cpu_dfl(p,previous,flags,&idle);
    t->direct=idle;t->selected_cpu=cpu;
    return cpu;
}

static __always_inline void rebase(struct task_state *t, u32 destination)
{
    struct cpu_state *dst=bpf_map_lookup_elem(&cpus,&destination);
    if (!dst) { fatal(); return; }
    if (!t->ran) t->vtime=dst->vclock;
    else if (t->sleeping) {
        t->vtime=dst->vclock+lco_limit_lag(t->sleep_lag,t->share);
        t->sleeping=0;
    } else if (t->queue_cpu!=(s32)destination) {
        u32 old=t->queue_cpu;
        struct cpu_state *src=bpf_map_lookup_elem(&cpus,&old);
        s64 lag=src ? (s64)(t->vtime-src->vclock) : 0;
        t->vtime=dst->vclock+lco_limit_lag(lag,t->share);
    }
    t->queue_cpu=destination;
}

static __always_inline u64 task_deadline(struct task_state *t)
{ return t->vtime+lco_service(lco_min(request_ns(t),LCO_MAX_SLICE),t->share); }

/* Keep candidate branch histories outside the iterator's verifier state,
 * as in idle_consider(). The result is scalar and holds no task reference. */
__noinline bool preempt_consider(struct task_struct *p __arg_trusted,
                                u64 deadline, bool idle_current)
{
    if (!p || p->policy==5) return false;
    struct task_state *t=task(p);
    if (!t || t->idle) return false;
#if LCO_NATIVE_REENQ
    u64 next=task_deadline(t);
#else
    u64 next=p->scx.dsq_vtime;
#endif
    return idle_current || lco_before(next,deadline);
}

/* Read-only queue inspection. There is no allocation, reservation, dequeue,
 * or task pointer retained after the iterator. The ordinary dispatch path
 * remains the authority on quota eligibility and final weighted ordering. */
__noinline bool preempt_waiter(u32 cpu, u64 deadline, bool idle_current)
{
    /* Timer callbacks do not inherit struct_ops' implicit RCU context. */
    bpf_rcu_read_lock();
    struct bpf_iter_scx_dsq it;
    /* As in dispatch_queue(), every initialized iterator reaches destroy,
     * including an empty/error iterator. Its verifier reference is acquired
     * by new() irrespective of the integer return value. */
    bpf_iter_scx_dsq_new(&it,LCO_DSQ_NORMAL(cpu),0);
    struct task_struct *p;
    bool found=false;
    u32 seen=0;
    while ((p=bpf_iter_scx_dsq_next(&it))) {
        if (++seen>LCO_SCAN) break;
        /* Keep this RCU-protected field access in the explicit critical
         * section. A separately verified global callee has no implicit RCU. */
        if (!bpf_cpumask_test_cpu(cpu,p->cpus_ptr)) continue;
        if (preempt_consider(p,deadline,idle_current)) { found=true;break; }
    }
    bpf_iter_scx_dsq_destroy(&it);
    bpf_rcu_read_unlock();
    return found;
}

static int preempt_callback(void *map, u32 *key, struct preempt_timer *w)
{
    u64 token=__sync_fetch_and_add(&w->token,0);
    if (!token) return 0;
    u64 due=w->due,generation=w->generation,grant_started=w->grant_started;
    u32 pid=w->pid,cpu=*key;
    u64 now=bpf_ktime_get_ns();
    if (now<due) return 0; /* A newer rq-owned arm supplies the future expiry. */
    struct lco_cpu *info=bpf_map_lookup_elem(&topology,&cpu);
    struct cpu_state *c=bpf_map_lookup_elem(&cpus,&cpu);
    struct execution_snapshot snap={};
    if (!info || !info->online || !c || !execution_read(c,&snap) || !snap.pid ||
        snap.pid!=pid || snap.generation!=generation ||
        (grant_started && snap.grant_started!=grant_started) || now<snap.run_started ||
        now-snap.run_started<lco_protected_run(lco_meta_request(snap.meta))) goto stale;
    u64 elapsed=now>=snap.estimate_started ? now-snap.estimate_started : 0;
#if LCO_VM
    elapsed=vm_service_elapsed(cpu,now,snap.estimate_started,snap.vm_estimate_steal);
#endif
    u64 deadline=snap.running_deadline+lco_service(elapsed,lco_meta_share(snap.meta));
    if (!preempt_waiter(cpu,deadline,!!(snap.meta&LCO_META_IDLE))) goto stale;
#ifdef __TARGET_ARCH_x86
    asm volatile("" ::: "memory");
    u32 sequence=*(volatile u32 *)&c->publish_seq;
#else
    __sync_val_compare_and_swap(&c->execution_meta,0,0);
    u32 sequence=*(volatile u32 *)&c->publish_seq;
#endif
    if (sequence!=snap.sequence || (sequence&1)) goto stale;
    if (__sync_val_compare_and_swap(&w->token,token,0)==token) {
        scx_bpf_kick_cpu(cpu,SCX_KICK_PREEMPT);
        count(LCO_PREEMPT_FIRED,1);
    }
    return 0;
stale:
    if (__sync_val_compare_and_swap(&w->token,token,0)==token) count(LCO_PREEMPT_STALE,1);
    return 0;
}

static __always_inline void queue_normal(struct task_struct *p, struct task_state *t,
                                         u32 cpu, u64 flags)
{
    queue_publish(t,queue_value(cpu,lco_min(request_ns(t),LCO_MAX_SLICE)));
    scx_bpf_dsq_insert_vtime(p,LCO_DSQ_NORMAL(cpu),lco_slice(request_ns(t)),task_deadline(t),flags);
}

SEC("struct_ops/lco_enqueue")
void BPF_PROG(lco_enqueue, struct task_struct *p, u64 flags)
{
    struct task_state *t=task(p);
    u32 cpu=scx_bpf_task_cpu(p);
    if (!t || cpu>=LCO_CPU_SLOTS) { fatal(); return; }
    /* enqueue owns the task's rq. A busy rebalance may choose another DSQ,
     * but it does not acquire that CPU's rq or execution-publication lock. */
    u32 owner=cpu;
    u64 ticket=*(volatile u64 *)&t->placement;
    if (queue_cost(ticket) || (ticket&Q_BUSY))
        queue_publish(t,queue_assigned(ticket) ? ticket&Q_OWNER : 0);
    if (migration_locked(p)) t->rebalance_cpu=-1;
    u64 now=bpf_ktime_get_ns();
    if (!t->ready_start) t->ready_start=now;
    t->share=task_share(t);
    if (p->policy==5) t->idle=1; /* Linux SCHED_IDLE */
    rebase(t,cpu);
    u64 due=eligible_at(t,now);
    if (due>now) {
        queue_publish(t,queue_value(cpu,Q_WAIT));
        count(LCO_QUOTA_BLOCKS,1);
        scx_bpf_dsq_insert_vtime(p,LCO_DSQ_WAIT(cpu),lco_slice(request_ns(t)),due,flags);
        arm(cpu,due);
    } else if (t->rebalance_cpu>=0) {
        s32 target=t->rebalance_cpu;
        const struct cpumask *full=scx_bpf_get_idle_smtmask();
        bool available=bpf_cpumask_test_cpu(target,p->cpus_ptr) &&
                       bpf_cpumask_test_cpu(target,full) &&
                       scx_bpf_test_and_clear_cpu_idle(target);
        scx_bpf_put_idle_cpumask(full);
        if (available) {
            rebase(t,target);
            queue_normal(p,t,target,flags);
            scx_bpf_kick_cpu(target,SCX_KICK_IDLE);
        } else {
            queue_normal(p,t,cpu,flags);
            scx_bpf_kick_cpu(cpu,SCX_KICK_IDLE);
        }
    } else if (t->direct && t->selected_cpu==(s32)cpu && !t->idle &&
               !scx_bpf_dsq_nr_queued(LCO_DSQ_NORMAL(cpu))) {
        queue_publish(t,queue_value(cpu,0));
        scx_bpf_dsq_insert(p,SCX_DSQ_LOCAL,lco_slice(request_ns(t)),flags);
    } else {
        /* Also rebalance already-runnable work after contention changes.
         * Idle stealing alone cannot fix uneven queues when every CPU runs. */
        s32 target=(t->idle || (flags&SCX_ENQ_WAKEUP)) ? (s32)cpu : choose_busy(p,cpu,now,true);
        if (target>=0 && target!=(s32)cpu) {
            cpu=target;
            rebase(t,cpu);
        }
        queue_normal(p,t,cpu,flags);
        struct cpu_state *c=bpf_map_lookup_elem(&cpus,&cpu);
        u64 elapsed=c && now>=c->run_started ? now-c->run_started : 0;
        u64 estimate_elapsed=c && now>=c->estimate_started ? now-c->estimate_started : 0;
#if LCO_VM
        if (c) estimate_elapsed=vm_service_elapsed(cpu,now,c->estimate_started,c->vm_estimate_steal);
#endif
        u64 meta=c ? c->execution_meta : 0;
        u64 protected_run=c ? lco_protected_run(lco_meta_request(meta)) : LCO_MIN_SLICE;
        u64 waiter_deadline=task_deadline(t);
        bool earlier=c && c->pid && !t->idle && !(meta&LCO_META_IDLE) && lco_before(waiter_deadline,
                     c->running_deadline+lco_service(estimate_elapsed,lco_meta_share(meta)));
        if (c && c->pid && !t->idle && ((meta&LCO_META_IDLE) || (elapsed>=protected_run && earlier))) {
            scx_bpf_kick_cpu(cpu,SCX_KICK_PREEMPT);
            count(LCO_LATENCY_PREEMPT,1);
        } else {
            /* Genuine wakeups enqueue on the selected CPU and reach this
             * rq-owned path. Remote non-wakeup rebalances keep the existing
             * kick behavior; they must not publish another CPU's timer state. */
            if (cpu==owner && c && c->pid && !t->idle && earlier && elapsed<protected_run)
                preempt_arm(cpu,c,c->run_started+protected_run,now,false);
            else if (cpu==owner && c && c->pid && c->pid!=(u32)p->pid && !t->idle && !earlier)
                preempt_fair(cpu,c,waiter_deadline,now);
            scx_bpf_kick_cpu(cpu,SCX_KICK_IDLE);
        }
    }
    t->direct=0;
    t->rebalance_cpu=-1;
}

/* dispatch() can inspect the running task before stopping() is called.
 * Settle that interval once, so retaining the current task preserves weighted
 * service ordering instead of degenerating into two-task round robin. */
static __noinline void account_runtime(struct task_struct *p, struct task_state *t, u64 now)
{
    u64 runtime=p->se.sum_exec_runtime;
    u64 used=runtime>=t->run_start ? runtime-t->run_start : 0;
    if (t->reserve_mask && used>t->reserved) count(LCO_QUOTA_OVERRUN,used-t->reserved);
    settle(t,used);
#if LCO_VM
    vm_service_observe(scx_bpf_task_cpu(p),used,now);
#endif
    count(LCO_RUNTIME,used);
    t->vtime+=lco_service(used,t->share);
    /* Burst prediction compares work, not raw time spent on unequal cores.
     * Fairness and CPU quotas above still charge ACTUAL execution time. */
    u64 work=used;
    u32 zero=0,cpu=scx_bpf_task_cpu(p);
    struct lco_config *cfg=bpf_map_lookup_elem(&settings_map,&zero);
    struct lco_cpu *info=bpf_map_lookup_elem(&topology,&cpu);
    if (cfg && cfg->capacity_varies && info)
        work=lco_capacity_work(used,info->rank,cfg->rank_max);
    if (info && lco_residency_observe(&t->residency,cpu,info->llc,work,now))
        count(LCO_HOME_CHANGED,1);
    if (info && info->reserved && p->mm && !t->idle && p->policy!=5 &&
        t->identity_ready && t->exec_id==p->self_exec_id) {
        struct lco_cache_location location={.cpu=cpu,.core=info->core,.l2=info->l2,.llc=info->llc};
        if (lco_private_observe(&t->private_home,&location,work,now))
            count(LCO_PRIVATE_HOME_CHANGED,1);
    }
    t->burst_used=lco_min(t->burst_used+work,10000000000ULL);
    t->run_start=runtime;
}

/* A scalar result boundary also keeps reservation/prediction branch histories
 * out of the DSQ iterator's state. Prediction is invariant during this task's
 * rq-serialized callback, so calculate it once for ordering and publication. */
__noinline bool keep_previous(struct task_struct *p __arg_trusted, u64 next_vtime,
                              bool has_next, u64 now)
{
    if (!p || !(p->scx.flags&SCX_TASK_QUEUED)) return false;
    struct task_state *t=task(p);
    if (!t || t->rebalance_cpu>=0) return false;
    u64 predicted=request_ns(t),request=lco_min(predicted,LCO_MAX_SLICE);
    u64 deadline=0;
    if (has_next) {
        deadline=t->vtime+lco_service(request,t->share);
        if (lco_before(next_vtime,deadline)) return false;
    }
    u64 grant=reserve(t,lco_slice(predicted),now);
    if (!grant) return false;
    bool accepted=scx_bpf_task_set_slice(p,grant);
    u64 actual=accepted ? lco_min(grant,p->scx.slice) : 0;
    u32 cpu=scx_bpf_task_cpu(p);
    struct cpu_state *state=bpf_map_lookup_elem(&cpus,&cpu);
    if (state) {
        if (lco_before(state->vclock,t->vtime)) state->vclock=t->vtime;
        u64 prior=state->execution_meta;
        bool changed=lco_meta_request(prior)!=request || lco_meta_share(prior)!=t->share;
        u64 meta=lco_execution_meta(t->share,request,actual,!!(prior&LCO_META_IDLE),accepted && actual);
#if LCO_VM
        u64 vm_steal=LCO_VM_NO_STEAL,vm_wall=now;
        vm_clock_stamp(cpu,&vm_wall,&vm_steal);
        /* Re-anchor an estimate when telemetry appears or its cumulative
         * counter restarts (for example after a host transition). The actual
         * runtime checkpoint already settled service; do not let an obsolete
         * steal baseline freeze the advisory deadline indefinitely. */
        if (vm_steal!=LCO_VM_NO_STEAL && (state->vm_estimate_steal==LCO_VM_NO_STEAL ||
            vm_steal<state->vm_estimate_steal)) changed=true;
#endif
        /* Renew the weighted deadline from settled execution. Preserve the
         * independent protection origin and the actual grant timestamp. */
        u64 stamp=now;
#if LCO_VM
        stamp=vm_wall;
#endif
        if (actual && (has_next || (stamp>=state->estimate_started &&
            stamp-state->estimate_started>=LCO_SERVICE_LIMIT-LCO_MAX_SLICE))) changed=true;
        if (changed && !has_next) deadline=t->vtime+lco_service(request,t->share);
        execution_begin(state);
        if (changed) {
            state->estimate_started=now;
#if LCO_VM
            state->estimate_started=vm_wall;
#endif
            state->running_deadline=deadline;
#if LCO_VM
            state->vm_estimate_steal=vm_steal;
#endif
        }
        state->grant_started=now;
#if LCO_VM
        state->grant_started=vm_wall;
        state->vm_grant_steal=vm_steal;
#endif
        state->execution_meta=meta;
        execution_end(state);
        if (has_next && actual) preempt_fair(cpu,state,next_vtime,
#if LCO_VM
            vm_wall
#else
            now
#endif
            );
    }
    return true;
}

/* Idle stealing must respect the same quiet-core preference as wakeup
 * placement. Hand queued work directly to a clean, fully idle core when one
 * exists; otherwise use this core immediately. No task waits for a lease. */
__noinline s32 frame_spare(struct task_struct *p __arg_trusted,
                           struct task_state *t, u32 cpu, u64 now)
{
    if (!p || !t || now>=frame_activity_until || migration_locked(p)) return -1;
    frame_refresh(p,t,now);
    if (frame_guard(t,cpu,now)!=2) return -1;
    u32 zero=0;
    struct lco_config *cfg=bpf_map_lookup_elem(&settings_map,&zero);
    struct lco_order *row=bpf_map_lookup_elem(&order,&cpu);
    if (!cfg || !row) return -1;
    const struct cpumask *full=scx_bpf_get_idle_smtmask();
    s32 best=-1;
    u32 best_class=~0U,best_guard=~0U;
    bool frame=t->frame_hint.until>now;
    u64 request=request_ns(t);
    int i;
    bpf_for(i,0,LCO_CPU_SLOTS) {
        if (i>=cfg->count) break;
        u32 other=row->cpu[i];
        if (other==cpu || other>=LCO_CPU_SLOTS || !bpf_cpumask_test_cpu(other,full) ||
            !bpf_cpumask_test_cpu(other,p->cpus_ptr)) continue;
        struct lco_cpu *info=bpf_map_lookup_elem(&topology,&other);
        if (!info || !info->online) continue;
        u32 guard=frame_guard(t,other,now);
        if (guard==2) continue;
        u32 cls=capacity_class(info,cfg,request,frame);
        if (best<0 || cls<best_class || (cls==best_class && guard<best_guard)) {
            best=other;best_class=cls;best_guard=guard;
        }
    }
    if (best>=0 && !scx_bpf_test_and_clear_cpu_idle(best)) best=-1;
    scx_bpf_put_idle_cpumask(full);
    return best;
}

/* A DSQ iterator can observe a task concurrently with another CPU. Claim
 * only a quota transfer, never an ordinary steal. The rq can always make
 * progress. BUSY leaves the original cost visible until the kernel commits. */
__noinline u64 queue_claim(struct task_state *t)
{
    if (!t) return 0;
    u64 old=*(volatile u64 *)&t->placement;
    if (old&(Q_BUSY|Q_EVAC)) return 0;
    u64 claim=old|Q_BUSY;
    return __sync_val_compare_and_swap(&t->placement,old,claim)==old ? claim : 0;
}

static __always_inline int transfer_quota(struct bpf_iter_scx_dsq *it,struct task_struct *p,
                                           struct task_state *t,u32 owner,bool waiting)
{
    u64 claim=queue_claim(t);
    if (!claim) return -1;
    u32 cost=waiting ? Q_WAIT : lco_min(request_ns(t),LCO_MAX_SLICE);
    bool moved=scx_bpf_dsq_move_vtime(it,p,waiting ? LCO_DSQ_WAIT(owner) : LCO_DSQ_NORMAL(owner),0);
    u64 value=moved ? queue_value(owner,cost) : claim&(Q_BUSY-1);
    if (!queue_commit(t,claim,value)) {
#if !LCO_NATIVE_REENQ
        /* Hotplug may mark a claim while its move is in flight. Preserve
         * that mark. If hotplug already released it after a failed move,
         * finish the original claim. A new rq era rejects both attempts. */
        if (!queue_commit(t,claim|Q_EVAC,value|Q_EVAC))
            queue_commit(t,claim,value);
#endif
    }
    return moved;
}

/* The witness is useful only when this rq just chose a counted local
 * successor ahead of its still-runnable previous task. The successor's
 * ticket retires the witness count on dequeue or on any new rq publication. */
static __noinline void note_handoff(struct task_state *t,u32 cpu,u32 previous)
{
    u64 old=*(volatile u64 *)&t->placement;
    u32 cost=queue_cost(old);
    if ((old&Q_OWNER)!=cpu+1 || old&(Q_BUSY|Q_LOCAL|Q_EVAC) || !cost || cost==Q_WAIT) return;
    struct cpu_state *state=bpf_map_lookup_elem(&cpus,&cpu);
    /* Only a lone, already-counted successor can eliminate the fallback.
     * Long run queues do not acquire a witness or pay its two atomics. */
    if (!state || state->pid!=previous || state->assigned!=2 || state->queued_work!=cost) return;
    if (__sync_val_compare_and_swap(&t->placement,old,old|Q_LOCAL)!=old) return;
    __sync_fetch_and_add(&state->local_handoffs,1);
    state->handoff_cost=cost;
    state->handoff_generation=state->generation;
    state->handoff_prev=previous;
}

static __noinline bool dispatch_queue(u32 cpu, u32 owner, u32 kind, u64 now, struct task_struct *previous)
{
    u64 dsq=kind==2 ? LCO_DSQ_WAIT(owner) :
            LCO_DSQ_NORMAL(owner);
    if (!scx_bpf_dsq_nr_queued(dsq)) return false;
    struct bpf_iter_scx_dsq it;
    bpf_iter_scx_dsq_new(&it,dsq,0);
    struct task_struct *p;
    bool moved=false;
    u32 seen=0;
    while ((p=bpf_iter_scx_dsq_next(&it))) {
        if (++seen>LCO_SCAN) { arm(cpu,now+LCO_NS_PER_MS); break; }
        if (migration_locked(p) && scx_bpf_task_cpu(p)!=(s32)cpu) continue;
        if (!bpf_cpumask_test_cpu(cpu,p->cpus_ptr)) continue;
        struct task_state *t=task(p);
        if (!t) { fatal(); break; }
        u64 due=eligible_at(t,now);
        if (due>now) {
            if (kind!=2) {
                scx_bpf_dsq_move_set_vtime(&it,due);
                transfer_quota(&it,p,t,owner,true);
            }
            arm(cpu,due);
            continue;
        }
        if (kind==2) {
            /* Return eligible tasks to fair ordering instead of allowing a
             * replenished quota to jump ahead of every other runnable task. */

#if LCO_NATIVE_REENQ
            scx_bpf_dsq_move_set_vtime(&it,task_deadline(t));
#else
            u64 share=compat_share(t);
            scx_bpf_dsq_move_set_vtime(&it,t->vtime+
                lco_service(lco_min(request_ns(t),LCO_MAX_SLICE),share));
#endif
            int transfer=transfer_quota(&it,p,t,owner,false);
            if (transfer>0) {
                if (owner!=cpu) scx_bpf_kick_cpu(owner,SCX_KICK_IDLE);
            } else if (transfer<0) arm(cpu,now+LCO_MIN_SLICE);
            continue;
        }
#if LCO_NATIVE_REENQ
        if (owner==cpu && previous && keep_previous(previous,task_deadline(t),true,now)) {
#else
        /* A compatibility refresh changes the queue key under the kernel
         * lock. Per-task state is refreshed only by its own callbacks. */
        if (owner==cpu && previous && keep_previous(previous,p->scx.dsq_vtime,true,now)) {
#endif
            moved=true;
            break;
        }
        scx_bpf_dsq_move_set_slice(&it,lco_slice(request_ns(t)));
        s32 spare=now<frame_activity_until ? frame_spare(p,t,cpu,now) : -1;
        u32 destination=spare>=0 ? (u32)spare : cpu;
        if (scx_bpf_dsq_move(&it,p,spare>=0 ? SCX_DSQ_LOCAL_ON|destination : SCX_DSQ_LOCAL,0)) {
            if (spare>=0) {
                /* running() rebases before charging service on that CPU.
                 * Do not modify task state after a remote handoff. */
                scx_bpf_kick_cpu(destination,SCX_KICK_IDLE);
                count(LCO_FRAME_REBALANCE,1);
            } else {
                if (owner==cpu && previous) note_handoff(t,cpu,previous->pid);
                rebase(t,cpu);
            }
            if (owner!=destination) {
                unsigned distance=locality(owner,destination);
                count(distance<=1 ? LCO_STEAL_LOCAL : distance==2 ? LCO_STEAL_L2 :
                      distance==3 ? LCO_STEAL_LLC : LCO_STEAL_REMOTE,1);
            }
            moved=true;
            break;
        }
    }
    bpf_iter_scx_dsq_destroy(&it);
    return moved;
}

SEC("struct_ops/lco_dispatch")
void BPF_PROG(lco_dispatch, s32 cpu_id, struct task_struct *previous)
{
    u32 cpu=cpu_id,zero=0;
    struct cpu_state *state=bpf_map_lookup_elem(&cpus,&cpu);
    preempt_clear(cpu,state);
    struct lco_config *cfg=bpf_map_lookup_elem(&settings_map,&zero);
    struct lco_order *row=bpf_map_lookup_elem(&order,&cpu);
    if (!cfg || !row) { fatal(); return; }
    u64 now=bpf_ktime_get_ns();
    if (previous && (previous->scx.flags&SCX_TASK_QUEUED)) {
        struct task_state *prior=task(previous);
        if (prior && state && state->pid==(u32)previous->pid) {
            account_runtime(previous,prior,now);
            prior->share=task_share(prior);
        } else previous=0;
    } else previous=0;
    dispatch_queue(cpu,cpu,2,now,0);
    if (dispatch_queue(cpu,cpu,0,now,previous)) return;
    /* A slice expiration is not an idle CPU. Keep eligible local work before
     * stealing: otherwise fully useful cores exchange tasks needlessly. */
    if (previous) {
        struct task_state *prior=task(previous);
        if (prior && keep_previous(previous,0,false,now)) return;
    }
    /* Local weighted work first, then nearby queues. Idle-policy groups have
     * very low weight, not a strict starvation-prone second scheduling class.
     * Affinity is checked on every candidate, including stolen tasks. */
    int i;
    bpf_for(i,0,LCO_CPU_SLOTS) {
        if (i>=cfg->count) break;
        u32 other=row->cpu[i];
        if (other==cpu || other>=LCO_CPU_SLOTS) continue;
        dispatch_queue(cpu,other,2,now,0);
        if (dispatch_queue(cpu,other,0,now,0)) return;
    }
    if (dispatch_queue(cpu,cpu,0,now,previous)) return;
    if (previous) keep_previous(previous,0,false,now);
}

SEC("struct_ops/lco_runnable")
void BPF_PROG(lco_runnable, struct task_struct *p, u64 flags)
{
    struct task_state *t=task(p);
    if (!t) { fatal(); return; }
    if (!t->active) { active_change(t,1); t->active=1; }
    t->ready_start=bpf_ktime_get_ns();
#if LCO_VM
    if ((flags&SCX_ENQ_WAKEUP) && p->mm && p->policy!=5 && !t->idle &&
        lco_vm_wake(&t->recurring,t->ready_start)) count(LCO_VM_RECURRING_STREAMS,1);
#endif
}

SEC("struct_ops/lco_running")
void BPF_PROG(lco_running, struct task_struct *p)
{
    struct task_state *t=task(p);
    u32 cpu=scx_bpf_task_cpu(p),zero=0;
    struct cpu_state *c=bpf_map_lookup_elem(&cpus,&cpu);
    if (!t || !c) { fatal(); return; }
    preempt_clear(cpu,c);
    queue_publish(t,queue_value(cpu,0));
    u64 now=bpf_ktime_get_ns();
    if (t->reserved) account_runtime(p,t,now);
    if (!t->identity_ready || t->exec_id!=p->self_exec_id) family_home(p,t,cpu);
    rebase(t,cpu);
    t->share=task_share(t);
    t->run_start=p->se.sum_exec_runtime;
    if (t->ran && t->last_cpu!=(s32)cpu) {
        t->last_moved=now;
        count(LCO_MIGRATIONS,1);
        if (locality(t->last_cpu,cpu)==4) count(LCO_LLC_MIGRATIONS,1);
    }
    t->last_cpu=cpu;
    t->ran=1;
    if (lco_before(c->vclock,t->vtime)) c->vclock=t->vtime;
    struct lco_stats *stats=bpf_map_lookup_elem(&statistics,&zero);
    if (stats) __sync_fetch_and_add(&stats->v[LCO_RUNS],1);
    if (stats && t->ready_start && now>=t->ready_start) {
        u64 wait=now-t->ready_start, us=wait/1000;
        u32 bin=0;
        for (u32 i=0;i<23;i++) { if (us<(1ULL<<i)) break; bin=i+1; }
        __sync_fetch_and_add(&stats->v[LCO_WAIT_TOTAL],wait);
        __sync_fetch_and_add(&stats->v[LCO_WAIT_COUNT],1);
        __sync_fetch_and_add(&stats->v[LCO_HIST_BASE+bin],1);
        if (stats->v[LCO_WAIT_MAX]<wait) stats->v[LCO_WAIT_MAX]=wait;
    }
    t->ready_start=0;
    u64 predicted=request_ns(t),request=lco_min(predicted,LCO_MAX_SLICE);
    u64 grant=reserve(t,lco_slice(predicted),now);
    bool accepted=scx_bpf_task_set_slice(p,grant);
    u64 actual=accepted ? lco_min(grant,p->scx.slice) : 0;
    u64 meta=lco_execution_meta(t->share,request,actual,
                                t->idle || p->policy==5,accepted && actual);
    u64 deadline=t->vtime+lco_service(request,t->share);
#if LCO_VM
    u64 vm_steal=LCO_VM_NO_STEAL,vm_wall=now;
    vm_clock_stamp(cpu,&vm_wall,&vm_steal);
    vm_recurring_publish(t,cpu,p->pid,vm_wall);
#endif
    execution_begin(c);
    c->pid=p->pid;
    c->run_started=now;
    c->estimate_started=now;
    c->running_deadline=deadline;
    c->grant_started=now;
#if LCO_VM
    c->estimate_started=vm_wall;c->grant_started=vm_wall;
    c->vm_estimate_steal=vm_steal;c->vm_grant_steal=vm_steal;
#endif
    c->execution_meta=meta;
    c->generation++;
    execution_end(c);
    if (!grant) {
        count(LCO_QUOTA_RACES,1);
        scx_bpf_kick_cpu(cpu,SCX_KICK_PREEMPT);
    }
}

SEC("struct_ops/lco_stopping")
void BPF_PROG(lco_stopping, struct task_struct *p, bool runnable)
{
    struct task_state *t=task(p);
    u32 cpu=scx_bpf_task_cpu(p);
    struct cpu_state *c=bpf_map_lookup_elem(&cpus,&cpu);
    if (!t || !c) { fatal(); return; }
    preempt_clear(cpu,c);
    u64 now=bpf_ktime_get_ns();
    account_runtime(p,t,now);
    t->run_start=0;
    t->last_stop=now;
    t->last_generation=c->generation;
    t->ready_start=runnable ? now : 0;
    cache_publish(p,t,cpu,c);
    execution_begin(c);
    c->pid=0;
    c->execution_meta&=~LCO_META_VALID;
    execution_end(c);
}

SEC("struct_ops/lco_quiescent")
void BPF_PROG(lco_quiescent, struct task_struct *p, u64 flags)
{
    struct task_state *t=task(p);
    if (!t) return;
    queue_publish(t,0);
    if (t->active) { active_change(t,-1); t->active=0; }
    if (flags&SCX_DEQ_SLEEP) {
#if LCO_VM
        t->recurring.work=t->burst_used;
#endif
        u32 cpu=t->queue_cpu;
        struct cpu_state *c=bpf_map_lookup_elem(&cpus,&cpu);
        t->sleep_lag=c ? lco_limit_lag((s64)(t->vtime-c->vclock),t->share) : 0;
        t->sleeping=1;
        if (t->burst_used) {
            u64 old=t->burst,observed=t->burst_used;
            u64 deviation=old>observed ? old-observed : observed-old;
            t->burst_deviation=(t->burst_deviation*3+deviation)/4;
            t->burst=old ? (old+observed)/2 : observed;
            t->burst_slow=t->burst_slow ? (t->burst_slow*7+observed)/8 : observed;
        }
        t->burst_used=0;
    }
    t->ready_start=0;
}

#if LCO_VM && LCO_KVM_STEAL
struct vm_spare_choice { u64 cost;s32 cpu;u32 pad; };
__noinline int vm_spare_consider(struct task_state *t,u32 cpu,
                                const struct decision_context *ctx,struct vm_spare_choice *best)
{
    if (!t || !ctx || !best) return 0;
    struct placement_estimate estimate={};
    placement_estimate(t,cpu,3|(vm_cpu_hint(t,cpu,ctx->tid,ctx->now)<<4),ctx,&estimate);
    if (estimate.cost<best->cost) { best->cost=estimate.cost;best->cpu=cpu; }
    return 0;
}

/* A continuously runnable task also gets a chance to leave a persistently
 * poorly served vCPU after that vCPU resumes. No remote task is pulled off
 * a host-paused processor. Reuse normal slice-ending and idle handoff, with
 * the existing uncertainty/migration hold and no extra timer or interrupt. */
__noinline s32 vm_tick_spare(struct task_struct *p __arg_trusted,
                            struct task_state *t,u32 cpu,u64 now)
{
    if (!p || !t || !(vm_cpu_hint(t,cpu,p->pid,now)&1023)) return -1;
    u32 zero=0;
    struct lco_config *cfg=bpf_map_lookup_elem(&settings_map,&zero);
    struct lco_cpu *here=bpf_map_lookup_elem(&topology,&cpu);
    struct lco_order *row=bpf_map_lookup_elem(&order,&cpu);
    if (!cfg || !here || !row) return -1;
    u64 request=request_ns(t);
    struct decision_context ctx;
    decision_init(&ctx,t,cfg,p->pid,now,request);
    u64 original=vm_idle_cost(t,cpu,0,&ctx);
    struct vm_spare_choice best={.cpu=(s32)cpu,.cost=original};
    bool frame=t->frame_hint.until>now;
    u32 source_class=capacity_class(here,cfg,request,frame);
    const struct cpumask *full=scx_bpf_get_idle_smtmask();
    int i;
    bpf_for(i,0,LCO_CPU_SLOTS) {
        if (i>=cfg->count) break;
        u32 other=row->cpu[i];
        if (other==cpu || other>=LCO_CPU_SLOTS || !bpf_cpumask_test_cpu(other,full) ||
            !bpf_cpumask_test_cpu(other,p->cpus_ptr)) continue;
        struct lco_cpu *info=bpf_map_lookup_elem(&topology,&other);
        if (!info || !info->online || capacity_class(info,cfg,request,frame)>source_class ||
            (now<frame_activity_until && frame_guard(t,other,now))) continue;
        vm_spare_consider(t,other,&ctx,&best);
    }
    scx_bpf_put_idle_cpumask(full);
    u64 uncertainty=lco_max(20000,lco_min(t->burst_deviation/4,50000));
    if (best.cpu==(s32)cpu || lco_balance_held(now,t->last_moved,original,best.cost) ||
        !lco_worth_moving(original,best.cost,uncertainty)) return -1;
    count(LCO_VM_PLACEMENTS,1);
    return best.cpu;
}
#endif

SEC("struct_ops/lco_tick")
void BPF_PROG(lco_tick, struct task_struct *p)
{
    if (migration_locked(p)) return;
    struct task_state *t=task(p);
    if (!t) return;
    u32 cpu=scx_bpf_task_cpu(p),zero=0;
    struct cpu_state *running=bpf_map_lookup_elem(&cpus,&cpu);
    u64 now=bpf_ktime_get_ns();
    if (!running || now<running->run_started || now-running->run_started<LCO_MIN_SLICE) return;
    bool frame=now<frame_activity_until && frame_refresh(p,t,now);
    bool noisy=now<frame_activity_until && frame_guard(t,cpu,now)==2;
    struct lco_config *cfg=bpf_map_lookup_elem(&settings_map,&zero);
    const struct cpumask *full=scx_bpf_get_idle_smtmask();
    const struct cpumask *idle=scx_bpf_get_idle_cpumask();
    /* If this physical core is shared, a fully idle physical core can be a
     * better home. A never-sleeping task must not be excluded from balancing. */
    s32 target=-1;
    struct lco_order *row=bpf_map_lookup_elem(&order,&cpu);
    struct lco_cpu *here=bpf_map_lookup_elem(&topology,&cpu);
    if (cfg && row && here) {
        bool shared=false,verified=false;
        if (here->reserved==LCO_CORE_SINGLE) verified=true;
        else if (here->reserved==LCO_CORE_PAIR && here->sibling>=0 &&
                 (u32)here->sibling<LCO_CPU_SLOTS && (u32)here->sibling!=cpu) {
            u32 other=here->sibling;
            struct lco_cpu *s=bpf_map_lookup_elem(&topology,&other);
            if (s && s->reserved==LCO_CORE_PAIR && s->core==here->core && s->sibling==(s32)cpu) {
                verified=true;
                shared=s->online && !bpf_cpumask_test_cpu(other,idle);
            }
        }
        if (!verified) {
        int i;
    bpf_for(i,0,LCO_CPU_SLOTS) {
            if (i>=cfg->count) break;
            u32 sibling=row->cpu[i];
            if (sibling==cpu || sibling>=LCO_CPU_SLOTS) continue;
            struct lco_cpu *s=bpf_map_lookup_elem(&topology,&sibling);
            if (!s || s->core!=here->core) break;
            if (s->online && !bpf_cpumask_test_cpu(sibling,idle)) shared=true;
        }
        }
        /* Leave the established rendering core in place and move a competing
         * background task first. If no clean idle core exists, ordinary fair
         * scheduling continues; no CPU is held unused. */
        bool protected_presenter=frame && t->frame.until>now;
        if (!shared) t->frame_contention_since=0;
        else if (protected_presenter && !t->frame_contention_since) t->frame_contention_since=now;
        bool escape=protected_presenter && shared && now>=t->frame_contention_since &&
                    now-t->frame_contention_since>=LCO_BALANCE_HOLD;
        bool faster=cfg->hybrid && (t->burst_used>=LCO_MAX_SLICE || frame);
        if (faster && verified && !shared && !noisy && possible_rank_ceiling &&
            here->rank==possible_rank_ceiling) faster=false;
        if ((shared && (!protected_presenter || escape)) || noisy || faster) {
            s32 spare=-1;
            int i;
    bpf_for(i,0,LCO_CPU_SLOTS) {
                if (i>=cfg->count) break;
                u32 other=row->cpu[i];
                if (other==cpu || other>=LCO_CPU_SLOTS) continue;
                struct lco_cpu *info=bpf_map_lookup_elem(&topology,&other);
                if (!info || !info->online || (!shared && !noisy && info->rank<=here->rank)) continue;
                if (now<frame_activity_until && frame_guard(t,other,now)) continue;
                if (bpf_cpumask_test_cpu(other,p->cpus_ptr) && bpf_cpumask_test_cpu(other,full)) {
                    if (frame && capacity_class(info,cfg,request_ns(t),true)) {
                        if (spare<0) spare=other;
                        continue;
                    }
                    target=other; break;
                }
            }
            if (target<0 && (shared || noisy)) target=spare;
        }
    }
    scx_bpf_put_idle_cpumask(idle);
    scx_bpf_put_idle_cpumask(full);
#if LCO_VM && LCO_KVM_STEAL
    if (target<0 && vm_steal_active) target=vm_tick_spare(p,t,cpu,now);
#endif
    if (target>=0) {
        t->rebalance_cpu=target;
        scx_bpf_task_set_slice(p,0);
        scx_bpf_kick_cpu(target,SCX_KICK_IDLE);
        count(LCO_ACTIVE_REBALANCE,1);
        if (noisy) count(LCO_FRAME_REBALANCE,1);
    }
}

/* Optional userspace API observations. Only function identity/timing is
 * observed; no frame, command buffer, shader or application payload is read. */
SEC("uprobe")
int lco_frame_present(struct pt_regs *ctx)
{
    bool vr=bpf_get_attach_cookie(ctx)==LCO_FRAME_OPENVR;
    if (vr) {
        /* WaitGetPoses returns once per scene frame, including both eyes.
         * A failed/no-focus result must not create a frame-protection lease. */
        if ((u32)PT_REGS_RC(ctx)) return 0;
        count(LCO_OPENVR_CALLS,1);
    }
    struct task_struct *p=bpf_get_current_task_btf();
    struct task_state *t=task(p);
    if (!t || !p->mm) return 0;
    u64 now=bpf_ktime_get_ns(),prior=t->frame.until;
    bool recent_vr=t->vr_seen && now>=t->vr_seen && now-t->vr_seen<LCO_FRAME_MAX_PERIOD;
    if (!vr && recent_vr) return 0; /* Companion-window presentation is the same VR cycle. */
    if (vr) {
        if (!recent_vr) t->frame=(struct lco_frame_sample){};
        t->vr_seen=now;
    }
    count(LCO_FRAME_CALLS,1);
    if (!lco_frame_observe(&t->frame,now,p->se.sum_exec_runtime,p->self_exec_id)) return 0;
    if (prior<=now) count(LCO_FRAME_STREAMS,1);
    struct task_struct *leader=p->group_leader;
    struct lco_frame_hint hint={.until=t->frame.until,.start=leader->start_boottime,
        .exec=leader->self_exec_id,.tgid=p->tgid,.tid=p->pid,.cpu=bpf_get_smp_processor_id()};
    t->frame_hint=hint;
    u32 cpu=hint.cpu;
    struct lco_cpu *info=bpf_map_lookup_elem(&topology,&cpu);
    if (info) {
        if (t->frame_cpu>=0 && t->frame_cpu!=(s32)cpu) {
            u32 old_cpu=t->frame_cpu;
            struct lco_cpu *old=bpf_map_lookup_elem(&topology,&old_cpu);
            if (old) {
                u32 key=old->core;
                struct lco_frame_hint *g=bpf_map_lookup_elem(&frame_cores,&key);
                if (old->core!=info->core && g && g->tid==hint.tid && lco_frame_related(g,&hint)) g->until=0;
                key=old->llc;g=bpf_map_lookup_elem(&frame_llcs,&key);
                if (old->llc!=info->llc && g && g->tid==hint.tid && lco_frame_related(g,&hint)) g->until=0;
            }
        }
        t->frame_cpu=cpu;
        u32 core=info->core,llc=info->llc;
        struct lco_frame_hint *guard=bpf_map_lookup_elem(&frame_cores,&core);
        if (guard) *guard=hint;
        guard=bpf_map_lookup_elem(&frame_llcs,&llc);
        if (guard) *guard=hint;
    }
    /* Advisory expiry only; concurrent writers can shorten it by at most one
     * frame. Never taking a global lock on the frame or scheduler hot paths. */
    if (frame_activity_until<hint.until) frame_activity_until=hint.until;
    if (now>=t->frame_reported && now-t->frame_reported>=250000000ULL) {
        struct lco_frame_public status={.seen=now,.start=hint.start,.period=t->frame.period,
            .work=t->frame.work,.tgid=hint.tgid,.tid=hint.tid,.cpu=cpu};
        u32 key=p->pid;
        bpf_map_update_elem(&frame_sources,&key,&status,BPF_ANY);
        t->frame_reported=now;
    }
    return 0;
}

static __always_inline bool presentation_name(const char *s)
{
    return !__builtin_memcmp(s,"vkQueuePresentKHR",18) ||
           !__builtin_memcmp(s,"xrEndFrame",11) ||
           !__builtin_memcmp(s,"glXSwapBuffers",15) ||
           !__builtin_memcmp(s,"eglSwapBuffers",15) ||
           !__builtin_memcmp(s,"eglSwapBuffersWithDamageKHR",28) ||
           !__builtin_memcmp(s,"eglSwapBuffersWithDamageEXT",28);
}

SEC("uprobe")
int lco_frame_resolve_enter(struct pt_regs *ctx)
{
    struct task_state *t=task(bpf_get_current_task_btf());
    if (!t) return 0;
    if (t->resolve_depth>=32) { t->resolve_overflow++; return 0; }
    u32 index=t->resolve_depth++;
    if (index>=4) return 0;
    t->resolve[index].active=0;
    u64 kind=bpf_get_attach_cookie(ctx);
#if LCO_NATIVE_REENQ
    const void *name=(const void *)((kind==1 || kind==4 || kind==LCO_RESOLVE_OPENVR_FACTORY) ? PT_REGS_PARM1(ctx) : PT_REGS_PARM2(ctx));
#else
    /* Older verifiers require fixed-offset context loads. Keep the compiler
     * from selecting a register offset before dereferencing the context. */
    volatile struct pt_regs *registers=ctx;
    u64 first=PT_REGS_PARM1(registers),second=PT_REGS_PARM2(registers);
    const void *name=(const void *)((kind==1 || kind==4 || kind==LCO_RESOLVE_OPENVR_FACTORY) ? first : second);
#endif
    char symbol[32]={0};
    if (bpf_probe_read_user_str(symbol,sizeof(symbol),name)<0) return 0;
    u32 resolved_kind=0;
    if (kind==LCO_RESOLVE_OPENVR_FACTORY) {
        if (__builtin_memcmp(symbol,"IVRClientCore_002",sizeof("IVRClientCore_002")) &&
            __builtin_memcmp(symbol,"IVRClientCore_003",sizeof("IVRClientCore_003"))) return 0;
        resolved_kind=3;
    } else if (kind==4 || kind==LCO_RESOLVE_OPENVR_MEMBER) {
        /* Verified native 64-bit SDK interfaces. Never infer a future ABI.
         * The C function table and C++ vtable both put WaitGetPoses at slot 2. */
        bool table=!__builtin_memcmp(symbol,"FnTable:",8);
        const char *version=table ? symbol+8 : symbol;
        if (__builtin_memcmp(version,"IVRCompositor_",14) || version[17] ||
            version[14]!='0' || version[15]!='2' ||
            (version[16]!='2' && version[16]!='6' && version[16]!='7' && version[16]!='8' && version[16]!='9')) return 0;
        resolved_kind=table ? 2 : 1;
    } else if (!presentation_name(symbol)) return 0;
    t->resolve[index]=(struct resolver_record){.kind=resolved_kind,.active=1,
        .out=kind==3 ? PT_REGS_PARM3(ctx) : 0};
    return 0;
}

SEC("uretprobe")
int lco_frame_resolve_exit(struct pt_regs *ctx)
{
    struct task_struct *p=bpf_get_current_task_btf();
    struct task_state *t=task(p);
    if (!t) return 0;
    if (t->resolve_overflow) { t->resolve_overflow--; return 0; }
    if (!t->resolve_depth) return 0;
    u32 index=--t->resolve_depth;
    if (index>=4) return 0;
    struct resolver_record resolution=t->resolve[index];
    t->resolve[index].active=0;
    if (!resolution.active) return 0;
    u64 address=PT_REGS_RC(ctx);
    if (resolution.out) {
        if ((s32)address<0) return 0; /* XrResult is a signed 32-bit value. */
        address=0;
        bpf_probe_read_user(&address,sizeof(address),(const void *)resolution.out);
    }
    u32 event_kind=0;
    if (resolution.kind) {
        u64 table=address, target=0;
        if (!table) return 0;
        if (resolution.kind!=2 && bpf_probe_read_user(&table,sizeof(table),(void *)address)) return 0;
        u64 slot=resolution.kind==3 ? 3 : 2;
        if (!table || bpf_probe_read_user(&target,sizeof(target),(void *)(table+slot*sizeof(u64)))) return 0;
        address=target;
        event_kind=resolution.kind==3 ? LCO_RESOLVE_OPENVR_MEMBER : LCO_FRAME_OPENVR;
    }
    if (!address) return 0;
    u64 now=bpf_ktime_get_ns();
    if (address==t->resolve_last_address && event_kind==t->resolve_last_kind && now>=t->resolve_last_seen &&
        now-t->resolve_last_seen<1000000000ULL) return 0;
    t->resolve_last_address=address; t->resolve_last_seen=now; t->resolve_last_kind=event_kind;
    struct lco_resolved_frame *event=bpf_ringbuf_reserve(&frame_resolved,sizeof(*event),0);
    if (!event) { count(LCO_FRAME_RESOLVE_LOST,1); return 0; }
    event->address=address; event->pid=p->tgid;
    event->start=p->group_leader->start_boottime; event->kind=event_kind;
    bpf_ringbuf_submit(event,0);
    return 0;
}

/* Optional mapping notifications. The loader attaches only to successful
 * memory-map-changing syscall exits and exec, never to all syscalls. Sequence
 * values are retained until process exit, so reads cannot consume a racing
 * update. Exhaustion explicitly forces the complete procfs discovery path. */
static __always_inline int mapping_changed(void)
{
    struct task_struct *p=bpf_get_current_task_btf();
    if (!p || !p->mm) return 0;
    struct task_struct *leader=p->group_leader;
    u32 key=p->tgid;
    u64 start=leader->start_boottime,exec=leader->self_exec_id;
    struct lco_mapping_stamp *stamp=bpf_map_lookup_elem(&mapping_changes,&key);
    if (stamp && stamp->start==start && stamp->exec==exec) {
        __sync_fetch_and_add(&stamp->sequence,1);
    } else {
        struct lco_mapping_stamp initial={.start=start,.exec=exec,.sequence=1};
        int error=bpf_map_update_elem(&mapping_changes,&key,&initial,
                                      stamp ? BPF_ANY : BPF_NOEXIST);
        if (error && !stamp) {
            /* Two threads can produce their first event together. The
             * second must increment the new entry, not reset its sequence. */
            stamp=bpf_map_lookup_elem(&mapping_changes,&key);
            if (stamp && stamp->start==start && stamp->exec==exec) {
                __sync_fetch_and_add(&stamp->sequence,1);error=0;
            }
        }
        if (error) {
            u32 zero=0;
            u64 *lost=bpf_map_lookup_elem(&mapping_faults,&zero);
            if (lost) __sync_fetch_and_add(lost,1);
            count(LCO_MAPPING_LOST,1);
        }
    }
    count(LCO_MAPPING_EVENTS,1);
    return 0;
}
struct lco_sys_exit { u64 common; s64 id, result; };
SEC("tracepoint/syscalls/sys_exit_mmap")
int lco_mapping_exit(struct lco_sys_exit *ctx)
{ return ctx->result>=0 ? mapping_changed() : 0; }
SEC("tracepoint/sched/sched_process_exec")
int lco_mapping_exec(void *ctx)
{ return mapping_changed(); }

SEC("struct_ops/lco_weight")
void BPF_PROG(lco_weight, struct task_struct *p, u32 weight)
{
    struct task_state *t=task(p);
    if (!t) return;
    if (t->active && t->depth) {
        u64 id=t->cg[0];
        struct group_state *g=bpf_map_lookup_elem(&groups,&id);
        if (g) {
            bpf_spin_lock(&g->lock);
            g->active_weight=(u64)((s64)g->active_weight+(s64)weight-t->weight);
            bpf_spin_unlock(&g->lock);
        }
    }
    t->weight=weight ? weight : 1;
}

SEC("struct_ops.s/lco_task_init")
s32 BPF_PROG(lco_task_init, struct task_struct *p, struct scx_init_task_args *args)
{
    struct task_state *t=bpf_task_storage_get(&tasks,p,0,BPF_LOCAL_STORAGE_GET_F_CREATE);
    if (!t) { count(LCO_ALLOC_FAILURES,1); fatal(); return -12; }
    t->last_cpu=-1;
    t->frame_cpu=-1;
    t->home_cpu=-1;
    t->peer_cpu=-1;
    t->residency.home_cpu=-1; t->residency.home_llc=-1;
    t->residency.other_cpu=-1; t->residency.other_llc=-1;
    t->private_home=(struct lco_private_home){.home_cpu=-1,.home_core=-1,
        .home_l2=-1,.home_llc=-1,.other_core=-1};
    t->rebalance_cpu=-1;
    t->queue_cpu=scx_bpf_task_cpu(p);
    t->weight=p->scx.weight ? p->scx.weight : 100;
    t->share=LCO_SHARE_SCALE;
    return set_chain(t,cgid(args->cgroup));
}

SEC("struct_ops/lco_disable")
void BPF_PROG(lco_disable, struct task_struct *p)
{
    struct task_state *t=task(p);
    if (t) queue_publish(t,0);
    if (t && t->active) { active_change(t,-1); t->active=0; }
}

SEC("struct_ops.s/lco_group_init")
s32 BPF_PROG(lco_group_init, struct cgroup *g, struct scx_cgroup_init_args *args)
{
    u64 id=cgid(g);
    struct cgroup_subsys_state *css=BPF_CORE_READ(g,subsys[cpu_cgrp_id]);
    struct cgroup *parent=BPF_CORE_READ(g,self.parent,cgroup);
    struct group_state initial={};
    /* During cgroup creation the CPU css is not yet published in g->subsys.
     * Walk the already-linked cgroup hierarchy to the nearest initialized
     * CPU-controller group; directories without that controller are skipped. */
    int level;
    bpf_for(level,0,LCO_MAX_DEPTH) {
        if (!parent) break;
        u64 parent_id=cgid(parent);
        if (bpf_map_lookup_elem(&groups,&parent_id)) {
            initial.parent=parent_id;
            break;
        }
        parent=BPF_CORE_READ(parent,self.parent,cgroup);
    }
    if (parent && !initial.parent) return -7;
    initial.weight=args->weight ? args->weight : 1;
    if (bpf_core_field_exists(((struct scx_cgroup_init_args___lco_idle *)args)->sched_idle)) {
        initial.idle=BPF_CORE_READ((struct scx_cgroup_init_args___lco_idle *)args,sched_idle);
    } else if (css) {
        struct task_group *tg=(void *)css-bpf_core_field_offset(struct task_group,css);
        initial.idle=BPF_CORE_READ((struct task_group___lco_idle *)tg,scx.idle);
    }
    u64 quota=args->bw_quota_us;
    if (quota==~0ULL) quota=0;
    lco_configure(&initial.bucket,args->bw_period_us*1000,quota*1000,
                  args->bw_burst_us*1000,bpf_ktime_get_ns());
    return bpf_map_update_elem(&groups,&id,&initial,BPF_NOEXIST);
}

SEC("struct_ops.s/lco_group_exit")
void BPF_PROG(lco_group_exit, struct cgroup *g)
{
    u64 id=cgid(g);
    bpf_map_delete_elem(&groups,&id);
}

SEC("struct_ops.s/lco_group_prepare")
s32 BPF_PROG(lco_group_prepare, struct task_struct *p, struct cgroup *from, struct cgroup *to)
{
    u64 id=cgid(to);
    int i;
    bpf_for(i,0,LCO_MAX_DEPTH) {
        if (!id) return 0;
        struct group_state *g=bpf_map_lookup_elem(&groups,&id);
        if (!g) return -2;
        id=g->parent;
    }
    return id ? -7 : 0;
}

SEC("struct_ops/lco_group_move")
void BPF_PROG(lco_group_move, struct task_struct *p, struct cgroup *from, struct cgroup *to)
{
    struct task_state *t=task(p);
    if (!t) { fatal(); return; }
    /* A reservation belongs to the old chain. Usually stopping() already
     * checkpointed it; settle once here if a live grant is still present. */
    if (t->reserved || t->reserve_mask) account_runtime(p,t,bpf_ktime_get_ns());
    bool active=t->active;
    if (active) active_change(t,-1);
    if (set_chain(t,cgid(to))) { fatal(); return; }
    if (active) active_change(t,1);
}

static __noinline void group_weight(u64 id, u32 weight, int idle)
{
    struct group_state *g=bpf_map_lookup_elem(&groups,&id);
    if (!g) { fatal(); return; }
    s64 change=0;
    u64 parent;
    bpf_spin_lock(&g->lock);
    u32 previous=g->idle ? 1 : g->weight;
    if (weight) g->weight=weight;
    if (idle>=0) g->idle=idle;
    if (g->runnable) change=(s64)(g->idle ? 1 : g->weight)-previous;
    parent=g->parent;
    bpf_spin_unlock(&g->lock);
    if (change && parent) {
        struct group_state *pg=bpf_map_lookup_elem(&groups,&parent);
        if (!pg) { fatal(); return; }
        bpf_spin_lock(&pg->lock);
        pg->active_weight=(u64)((s64)pg->active_weight+change);
        bpf_spin_unlock(&pg->lock);
    }
}

SEC("struct_ops/lco_group_weight")
void BPF_PROG(lco_group_weight, struct cgroup *g, u32 weight)
{ group_weight(cgid(g),weight,-1); }

#if !LCO_NATIVE_REENQ
/* Linux 7.0 has no bulk DSQ re-enqueue helper. Refresh a snapshot using its
 * locked DSQ move API. Read task state without modifying it: another CPU can
 * consume a task concurrently, and move_vtime() detects that race itself.
 * The iterator excludes entries reinserted after it started, so each task is
 * visited at most once. This runs only on administrative cgroup changes. */
__noinline int refresh_queue(u32 owner, bool waiting)
{
    u64 dsq=waiting ? LCO_DSQ_WAIT(owner) : LCO_DSQ_NORMAL(owner);
    struct bpf_iter_scx_dsq it;
    bpf_iter_scx_dsq_new(&it,dsq,0);
    struct task_struct *p;
    u64 now=bpf_ktime_get_ns();
    while ((p=bpf_iter_scx_dsq_next(&it))) {
        struct task_state *t=task(p);
        if (!t) { fatal(); break; }
        u64 share=compat_share(t);
        u64 key=waiting ? eligible_at(t,now) :
                t->vtime+lco_service(lco_min(request_ns(t),LCO_MAX_SLICE),share);
        scx_bpf_dsq_move_set_vtime(&it,key);
        scx_bpf_dsq_move_vtime(&it,p,dsq,0);
    }
    bpf_iter_scx_dsq_destroy(&it);
    return 0;
}

/* Offline queues cannot wait for idle stealing when all surviving CPUs are
 * busy. Transfer custody to a surviving queue while preserving its ordering. */
__noinline int evacuate_queue(u32 owner, bool waiting)
{
    u32 zero=0,cursor=0;
    struct lco_config *cfg=bpf_map_lookup_elem(&settings_map,&zero);
    struct lco_order *row=bpf_map_lookup_elem(&order,&owner);
    struct cpu_state *old=bpf_map_lookup_elem(&cpus,&owner);
    if (!cfg || !row || !old) { fatal(); return 0; }
    u64 dsq=waiting ? LCO_DSQ_WAIT(owner) : LCO_DSQ_NORMAL(owner);
    struct bpf_iter_scx_dsq it;
    bpf_iter_scx_dsq_new(&it,dsq,0);
    struct task_struct *p;
    while ((p=bpf_iter_scx_dsq_next(&it))) {
        struct task_state *t=task(p);
        if (!t) { fatal(); break; }
        s32 target=-1;
        int i;
        bpf_for(i,0,LCO_CPU_SLOTS) {
            if (i>=cfg->count) break;
            u64 at=((u64)cursor+(u32)i)%cfg->count;
            if (at>=LCO_CPU_SLOTS) break;
            u32 candidate=row->cpu[at];
            struct lco_cpu *info=bpf_map_lookup_elem(&topology,&candidate);
            if (info && info->online && bpf_cpumask_test_cpu(candidate,p->cpus_ptr)) {
                target=candidate; cursor=(at+1)%cfg->count; break;
            }
        }
        /* A per-CPU kernel thread may be parking as its CPU goes offline.
         * Its kernel dequeue owns that transition. Never break its affinity. */
        if (target<0) continue;
        u32 destination=target;
        struct cpu_state *next=bpf_map_lookup_elem(&cpus,&destination);
        if (!next) { fatal(); break; }
        u64 key=p->scx.dsq_vtime;
        if (!waiting) key=next->vclock+(s64)(key-old->vclock);
        scx_bpf_dsq_move_set_vtime(&it,key);
        /* Hotplug cannot wait for another dispatcher. Mark the ticket
         * before the physical move, so no new quota transfer can start
         * until the destination is visible. An existing transfer may
         * finish once. Authoritative rq callbacks can supersede both. */
        u64 prior=__sync_fetch_and_or(&t->placement,Q_EVAC);
        u64 era=prior&~(Q_ERA-1);
        u32 cost=waiting ? Q_WAIT : lco_min(request_ns(t),LCO_MAX_SLICE);
        bool moved=scx_bpf_dsq_move_vtime(&it,p,waiting ? LCO_DSQ_WAIT(destination) :
                                          LCO_DSQ_NORMAL(destination),0);
        for (int attempt=0;attempt<2;attempt++) {
            u64 old=*(volatile u64 *)&t->placement;
            if ((old&~(Q_ERA-1))!=era || !(old&Q_EVAC)) break;
            u64 value=moved ? queue_value(destination,cost) : (u32)old;
            if (queue_commit(t,old,value)) break;
        }
        if (moved) scx_bpf_kick_cpu(destination,SCX_KICK_PREEMPT);
    }
    bpf_iter_scx_dsq_destroy(&it);
    return 0;
}
#endif

static __noinline void reenqueue_all(void)
{
    u32 zero=0;
    struct lco_config *cfg=bpf_map_lookup_elem(&settings_map,&zero);
    if (!cfg) return;
    int cpu;
    bpf_for(cpu,0,LCO_CPU_SLOTS) {
        struct lco_cpu *c=bpf_map_lookup_elem(&topology,&cpu);
        if (!c || !c->online) continue;
#if LCO_NATIVE_REENQ
        scx_bpf_dsq_reenq(LCO_DSQ_NORMAL(cpu),0);
        scx_bpf_dsq_reenq(LCO_DSQ_WAIT(cpu),0);
#else
        refresh_queue(cpu,false);
        refresh_queue(cpu,true);
#endif
        scx_bpf_kick_cpu(cpu,SCX_KICK_PREEMPT);
    }
}

SEC("struct_ops/lco_group_idle")
void BPF_PROG(lco_group_idle, struct cgroup *g, bool idle)
{ group_weight(cgid(g),0,idle); reenqueue_all(); }

SEC("struct_ops/lco_bandwidth")
void BPF_PROG(lco_bandwidth, struct cgroup *g, u64 period_us, u64 quota_us, u64 burst_us)
{
    u64 id=cgid(g),now=bpf_ktime_get_ns();
    struct group_state *state=bpf_map_lookup_elem(&groups,&id);
    if (!state) { fatal(); return; }
    if (quota_us==~0ULL) quota_us=0;
    __sync_fetch_and_add(&quota_writers,1);
    bpf_spin_lock(&state->lock);
    lco_configure(&state->bucket,period_us*1000,quota_us*1000,burst_us*1000,now);
    bpf_spin_unlock(&state->lock);
    __sync_fetch_and_add(&quota_epoch,1);
    __sync_fetch_and_sub(&quota_writers,1);
    reenqueue_all();
}

SEC("struct_ops/lco_online")
void BPF_PROG(lco_online, s32 cpu_id)
{
    u32 cpu=cpu_id;
    struct lco_cpu *c=bpf_map_lookup_elem(&topology,&cpu);
    if (!c || c->core<0) { fatal(); return; }
    cache_forget(cpu);
#if LCO_VM
    struct lco_vm_cpu *v=bpf_map_lookup_elem(&vm_cpus,&cpu);
    if (v) {
        v->service=0;v->owner_until=0;v->busy=0;v->last_busy=0;
        v->last_steal=0;v->sample_wall=0;v->next_probe=0;
    }
#endif
    c->online=1;
}

SEC("struct_ops/lco_offline")
void BPF_PROG(lco_offline, s32 cpu_id)
{
    u32 cpu=cpu_id;
    struct cpu_state *state=bpf_map_lookup_elem(&cpus,&cpu);
    preempt_clear(cpu,state);
    if (state) state->handoff_prev=0;
    struct lco_cpu *c=bpf_map_lookup_elem(&topology,&cpu);
    if (c) c->online=0;
#if LCO_VM
    struct lco_vm_cpu *v=bpf_map_lookup_elem(&vm_cpus,&cpu);
    if (v) { v->service=0;v->owner_until=0; }
#endif
#if LCO_NATIVE_REENQ
    scx_bpf_dsq_reenq(LCO_DSQ_NORMAL(cpu),0);
    scx_bpf_dsq_reenq(LCO_DSQ_WAIT(cpu),0);
#else
    evacuate_queue(cpu,false);
    evacuate_queue(cpu,true);
#endif
}

SEC("struct_ops.s/lco_init")
s32 BPF_PROG(lco_init)
{
    u32 zero=0;
    struct lco_config *cfg=bpf_map_lookup_elem(&settings_map,&zero);
    if (!cfg || cfg->abi!=LCO_ABI || cfg->slots!=LCO_CPU_SLOTS || !cfg->count || cfg->count>LCO_CPU_SLOTS)
        return -22;
#if LCO_VM
    u32 *vm_flags=bpf_map_lookup_elem(&vm_configuration,&zero);
    vm_steal_active=LCO_KVM_STEAL && vm_flags && (*vm_flags&1);
#endif
    u32 ceiling=0;
    bool complete=true;
    int cpu;
    bpf_for(cpu,0,LCO_CPU_SLOTS) {
        struct lco_cpu *info=bpf_map_lookup_elem(&topology,&cpu);
        if (!info) complete=false;
        else if (info->core>=0) {
            if (!info->capacity_known || !info->rank) complete=false;
            if (info->rank>ceiling) ceiling=info->rank;
        }
        int result=scx_bpf_create_dsq(LCO_DSQ_NORMAL(cpu),-1);
        if (result) return result;
        result=scx_bpf_create_dsq(LCO_DSQ_WAIT(cpu),-1);
        if (result) return result;
        struct wake_timer *w=bpf_map_lookup_elem(&timers,&cpu);
        if (!w) return -12;
        w->cpu=cpu;
        result=bpf_timer_init(&w->timer,&timers,1); /* CLOCK_MONOTONIC */
        if (result) return result;
        result=bpf_timer_set_callback(&w->timer,wake_callback);
        if (result) return result;
        w->initialized=1;
        struct preempt_timer *pending=bpf_map_lookup_elem(&preempt_timers,&cpu);
        if (!pending) return -12;
        /* Optional latency improvement: a resource error must not disable
         * otherwise working scheduling or alter quota-timer initialization. */
        if (!bpf_timer_init(&pending->timer,&preempt_timers,1) &&
            !bpf_timer_set_callback(&pending->timer,preempt_callback)) pending->initialized=1;
        else count(LCO_PREEMPT_UNAVAILABLE,1);
    }
    possible_rank_ceiling=complete ? ceiling : 0;
    return 0;
}

SEC("struct_ops/lco_exit")
void BPF_PROG(lco_exit, struct scx_exit_info *info)
{
    u32 zero=0;
    struct lco_exit *out=bpf_map_lookup_elem(&exit_info,&zero);
    if (!out) return;
    out->kind=info->kind;
    out->code=info->exit_code;
    bpf_probe_read_kernel_str(out->reason,sizeof(out->reason),info->reason);
    bpf_probe_read_kernel_str(out->message,sizeof(out->message),info->msg);
    out->valid=1;
}

SEC(".struct_ops.link")
struct sched_ext_ops core_optimizer={
    .select_cpu=(void *)lco_select,
    .enqueue=(void *)lco_enqueue,
    .dispatch=(void *)lco_dispatch,
    .runnable=(void *)lco_runnable,
    .running=(void *)lco_running,
    .stopping=(void *)lco_stopping,
    .quiescent=(void *)lco_quiescent,
    .tick=(void *)lco_tick,
    .set_weight=(void *)lco_weight,
    .init_task=(void *)lco_task_init,
    .disable=(void *)lco_disable,
    .cgroup_init=(void *)lco_group_init,
    .cgroup_exit=(void *)lco_group_exit,
    .cgroup_prep_move=(void *)lco_group_prepare,
    .cgroup_move=(void *)lco_group_move,
    .cgroup_set_weight=(void *)lco_group_weight,
    .cgroup_set_bandwidth=(void *)lco_bandwidth,
    .cgroup_set_idle=(void *)lco_group_idle,
    .cpu_online=(void *)lco_online,
    .cpu_offline=(void *)lco_offline,
    .init=(void *)lco_init,
    .exit=(void *)lco_exit,
    .dispatch_max_batch=LCO_SCAN*4,
    .flags=SCX_OPS_KEEP_BUILTIN_IDLE|SCX_OPS_ENQ_LAST|SCX_OPS_ENQ_EXITING|SCX_OPS_ENQ_MIGRATION_DISABLED,
    .timeout_ms=30000,
    .name=LCO_OPS_NAME,
};
