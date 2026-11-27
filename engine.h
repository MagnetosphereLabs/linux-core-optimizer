/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef LCO_ENGINE_H
#define LCO_ENGINE_H
#include "policy.h"

#ifndef LCO_CPU_SLOTS
#define LCO_CPU_SLOTS 256
#endif
#define LCO_VERSION "1.4.4"
#define LCO_OPS_NAME "core_optimizer"
#define LCO_ABI 3
#define LCO_SCAN 32
#define LCO_CORE_SINGLE 1U
#define LCO_CORE_PAIR 2U
#define LCO_DSQ_NORMAL(cpu) (1ULL + (__u64)(cpu) * 2)
#define LCO_DSQ_WAIT(cpu) (2ULL + (__u64)(cpu) * 2)

struct lco_cpu {
    __s32 core;
    __s32 l2;
    __s32 llc;
    __s32 node;
    __u32 rank;
    __u32 online;
    __u32 capacity_known;
    __u32 core_type;
    __s32 sibling;
    __u32 l2_kib;
    __u32 llc_kib;
    __u32 reserved;
};
struct lco_order { __u32 cpu[LCO_CPU_SLOTS]; };
struct lco_config {
    __u32 abi;
    __u32 slots;
    __u32 count;
    __u32 rank_max;
    __u32 hybrid;
    __u32 llc_count;
    __u32 has_pcores;
    __u32 capacity_varies;
};
enum lco_counter {
    LCO_SELECT_SAME, LCO_SELECT_CORE, LCO_SELECT_L2, LCO_SELECT_LLC,
    LCO_SELECT_REMOTE, LCO_SELECT_SMT, LCO_SELECT_BUSY,
    LCO_RUNS, LCO_RUNTIME, LCO_MIGRATIONS, LCO_LLC_MIGRATIONS,
    LCO_STEAL_LOCAL, LCO_STEAL_L2, LCO_STEAL_LLC, LCO_STEAL_REMOTE,
    LCO_QUOTA_BLOCKS, LCO_QUOTA_RACES, LCO_QUOTA_OVERRUN,
    LCO_TIMER_WAKES, LCO_ACTIVE_REBALANCE, LCO_ALLOC_FAILURES,
    LCO_WAIT_TOTAL, LCO_WAIT_MAX, LCO_WAIT_COUNT,
    LCO_LOCAL_SMT, LCO_COST_BALANCE, LCO_LATENCY_PREEMPT,
    LCO_FAMILY_HINT, LCO_PEER_OBSERVED, LCO_PEER_CONFIRMED,
    LCO_PREFERRED_LLC, LCO_IDLE_FAST, LCO_MOVE_HELD, LCO_PRESSURE_BALANCE,
    LCO_CONTEXT_UNKNOWN,
    LCO_FRAME_CALLS, LCO_FRAME_STREAMS, LCO_FRAME_CHOICES,
    LCO_FRAME_AVOID_CORE, LCO_FRAME_AVOID_LLC, LCO_FRAME_REBALANCE,
    LCO_FRAME_RESOLVE_LOST,
    LCO_COST_PRUNED,LCO_HOME_CHANGED,LCO_QUOTA_UNLIMITED,LCO_FRAME_LLC_RETAIN,
    LCO_FRAME_HELPER,LCO_MAPPING_EVENTS,LCO_MAPPING_LOST,LCO_OPENVR_CALLS,
    LCO_SNAPSHOT_RETRY,LCO_PREEMPT_ARMED,LCO_PREEMPT_COALESCED,
    LCO_PREEMPT_FIRED,LCO_PREEMPT_STALE,LCO_PREEMPT_UNAVAILABLE,
    LCO_PRIVATE_HOME_CHANGED,LCO_PRIVATE_HOME_CHOICE,LCO_CACHE_RESIDENT_CHOICE,
    LCO_CACHE_COLD_SEARCH,
#if LCO_VM
    LCO_VM_SERVICE_SAMPLES,LCO_VM_STEAL_NS,LCO_VM_PLACEMENTS,
    LCO_VM_RECURRING_STREAMS,LCO_VM_RECURRING_AVOID,LCO_VM_SIGNAL_FAILURES,
#endif
    LCO_HIST_BASE, LCO_COUNTERS = LCO_HIST_BASE + 24
};
struct lco_stats { __u64 v[LCO_COUNTERS]; };
#if LCO_VM
/* Busy-service samples are rq-owned. Remote readers use one packed service
 * publication and a separately versioned, advisory recurring-thread lease. */
struct lco_vm_cpu {
    __u64 busy,last_busy,last_steal,sample_wall,service;
    __u64 owner_until,owner_start,owner_exec;
    __u32 owner_tid,owner_sequence;
    __u64 next_probe,padding[6];
} __attribute__((aligned(64)));
_Static_assert(sizeof(struct lco_vm_cpu)==128,"VM record budget");
#endif
struct lco_resolved_frame {
    __u64 address, start;
    __u32 pid, kind;
};
struct lco_mapping_stamp { __u64 start, exec, sequence; };
#define LCO_FRAME_OPENVR 5
#define LCO_RESOLVE_OPENVR_MEMBER 6
#define LCO_RESOLVE_OPENVR_FACTORY 7
#define LCO_MAPPING_SLOTS 8192
struct lco_frame_public {
    __u64 seen, start, period, work;
    __u32 tgid, tid, cpu, pad;
};
struct lco_exit {
    __u32 kind;
    __u32 valid;
    __s64 code;
    char reason[256];
    char message[512];
};
#endif
