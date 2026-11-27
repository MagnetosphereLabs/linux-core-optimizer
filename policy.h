/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef LCO_POLICY_H
#define LCO_POLICY_H

/* These optional paths are absent from native scheduler builds. */
#ifndef LCO_VM
#define LCO_VM 0
#endif
#ifndef LCO_KVM_STEAL
#define LCO_KVM_STEAL 0
#endif

/* Arithmetic shared verbatim by the kernel program and native tests.
 * Callers serialize a bucket; these routines never acquire a lock or allocate.
 * Times are nanoseconds. A reservation is credit for a dispatched time slice;
 * settlement charges actual runtime, including preemption overshoot. */
#ifndef __VMLINUX_H__
#include <linux/types.h>
#endif
#ifndef LCO_INLINE
#define LCO_INLINE static inline __attribute__((always_inline))
#endif

#define LCO_NS_PER_US 1000ULL
#define LCO_NS_PER_MS 1000000ULL
#define LCO_SHARE_SCALE (1ULL << 20)
#define LCO_MIN_SLICE 125000ULL
#define LCO_MAX_SLICE 1000000ULL
#define LCO_MAX_DEPTH 32
#define LCO_SERVICE_LIMIT 10000000000ULL

/* Placement estimates are bounded hints, not measurements of cache contents.
 * Units are nanoseconds at the best advertised CPU capacity. */
#define LCO_PREDICT_MAX 4000000ULL
#define LCO_WARM_WINDOW 5000000ULL
#define LCO_PEER_TTL 2000000000ULL
#define LCO_BALANCE_HOLD 2000000ULL
#define LCO_PRESSURE_DELAY 250000ULL
#define LCO_WORK_LIMIT 1000000000ULL
#define LCO_PEER_SLOTS 4
#define LCO_PEER_HALF_LIFE 30000000000ULL
#define LCO_HOME_WINDOW 1000000000ULL
#define LCO_HOME_MIN_WORK 4000000ULL

/* Presentation is an observed workload signal, not an application-name rule.
 * A lease follows a continuing frame stream, but expires after a few frames
 * when it stops. It never withholds an otherwise usable CPU. */
#define LCO_FRAME_MIN_PERIOD 500000ULL
#define LCO_FRAME_MAX_PERIOD 100000000ULL
#define LCO_FRAME_MIN_WORK 250000ULL
struct lco_frame_sample {
    __u64 stamp, runtime, period, work, until, exec;
    __u32 streak;
    __u32 pad;
};
struct lco_frame_hint {
    __u64 until, start, exec;
    __u32 tgid, tid;
    __s32 cpu;
    __u32 pad;
};

LCO_INLINE int lco_capacity_class(__u32 rank, __u32 best, int hybrid,
                                   __u64 request, int frame)
{
    return hybrid && (frame || request>=LCO_MIN_SLICE) &&
           (__u64)rank*100<(__u64)best*85;
}

LCO_INLINE int lco_frame_observe(struct lco_frame_sample *s, __u64 now,
                                __u64 runtime, __u64 exec)
{
    if (s->exec!=exec || !s->stamp || now<s->stamp || runtime<s->runtime ||
        now-s->stamp>LCO_FRAME_MAX_PERIOD) {
        *s=(struct lco_frame_sample){.stamp=now,.runtime=runtime,.exec=exec};
        return 0;
    }
    __u64 period=now-s->stamp;
    if (period<LCO_FRAME_MIN_PERIOD) return 0; /* Nested loader/driver hooks. */
    __u64 work=runtime-s->runtime;
    s->period=s->period ? (s->period*3+period)/4 : period;
    s->work=s->work ? (s->work*3+work)/4 : work;
    s->stamp=now; s->runtime=runtime;
    if (s->streak<8) s->streak++;
    if (s->streak<8 || s->work<LCO_FRAME_MIN_WORK) return 0;
    __u64 lease=s->period*3;
    if (lease<20000000ULL) lease=20000000ULL;
    if (lease>LCO_FRAME_MAX_PERIOD) lease=LCO_FRAME_MAX_PERIOD;
    s->until=now+lease;
    return 1;
}

LCO_INLINE int lco_frame_related(const struct lco_frame_hint *a,
                                  const struct lco_frame_hint *b)
{ return a->tgid && a->tgid==b->tgid && a->start==b->start && a->exec==b->exec; }

/* A small, decaying dominant-peer filter. Identity includes start time and
 * exec generation: recycled PIDs and a program replaced by exec are not peers.
 * A competing peer subtracts two votes; three consecutive observations are
 * needed to establish a new relationship. No graph, allocation or sorting. */
struct lco_peer {
    __u64 start;
    __u64 seen;
    __u64 exec;
    __u32 pid;
    __u32 votes;
    __s32 cpu;
    __u32 confidence;
    __u64 decayed;
};

/* A home is a preference, never an affinity. Two work-weighted candidates
 * summarize residency without an array proportional to the number of LLCs. */
struct lco_residency {
    __u64 since, home_work, other_work;
    __s32 home_cpu, home_llc, other_cpu, other_llc;
};

/* Independent of the most recent CPU and the existing LLC home. Identity
 * survives sleeps; evidence changes only when actual normalized work runs.
 * No per-task timer, allocation, cache-line list or CPU-sized vector. */
struct lco_private_home {
    __u64 since, home_work, other_work;
    __s32 home_cpu, home_core, home_l2, home_llc;
    __s32 other_core;
    __u32 confirmed;
};
_Static_assert(sizeof(struct lco_private_home)==48,"private home budget");
struct lco_cache_location { __s32 cpu, core, l2, llc; };

LCO_INLINE int lco_private_observe(struct lco_private_home *r,
                                   const struct lco_cache_location *at,
                                   __u64 work, __u64 now)
{
    if (!work || at->core<0 || at->l2<0 || at->llc<0) return 0;
    if (!r->since || now<r->since) r->since=now;
    if (r->home_cpu<0) {
        r->home_cpu=at->cpu;r->home_core=at->core;
        r->home_l2=at->l2;r->home_llc=at->llc;
    }
    if (work>LCO_WORK_LIMIT) work=LCO_WORK_LIMIT;
    if (at->core==r->home_core) {
        r->home_work+=work;
    } else if (at->core==r->other_core) {
        r->other_work+=work;
    } else if (work>=r->other_work) {
        r->other_work=work-r->other_work;
        r->other_core=at->core;
    } else r->other_work-=work;
    if (r->home_work>=LCO_HOME_MIN_WORK) r->confirmed=1;
    if (r->home_work>LCO_WORK_LIMIT || r->other_work>LCO_WORK_LIMIT) {
        r->home_work/=2;r->other_work/=2;
    }
    if (now-r->since<LCO_HOME_WINDOW) return 0;
    int changed=0;
    if (r->other_work>=LCO_HOME_MIN_WORK && r->other_work>3*r->home_work &&
        at->core==r->other_core) {
        r->home_cpu=at->cpu;r->home_core=at->core;
        r->home_l2=at->l2;r->home_llc=at->llc;
        r->confirmed=1;
        r->home_work=r->other_work;r->other_work=0;
        r->other_core=-1;changed=1;
    }
    r->home_work/=2;r->other_work/=2;r->since=now;
    return changed;
}

/* This is weak residency evidence, not a cache-occupancy measurement. Reuse
 * the existing 30-second decay scale; subsequent execution generations also
 * reduce confidence. Old identities alone never create a reservation. */
LCO_INLINE unsigned lco_cache_evidence(__u64 work, __u64 age, __u64 intervening)
{
    if (work<LCO_MIN_SLICE) return 0;
    __u64 periods=age/LCO_PEER_HALF_LIFE;
    if (periods>=5 || intervening>=5) return 0;
    __u64 score=work/LCO_HOME_MIN_WORK+1;
    if (score>16) score=16;
    return (unsigned)(score>>(periods+intervening));
}

LCO_INLINE int lco_peer_same(const struct lco_peer *r, __u32 pid,
                            __u64 start, __u64 exec)
{ return r->pid==pid && r->start==start && r->exec==exec; }

LCO_INLINE void lco_peer_observe(struct lco_peer *r, __u32 pid, __u64 start,
                                __u64 exec, int cpu, __u64 now)
{
    if (!r->seen || now-r->seen>LCO_PEER_TTL) r->votes=0;
    if (!r->votes) {
        r->pid=pid; r->start=start; r->exec=exec; r->votes=1; r->cpu=cpu;
    } else if (lco_peer_same(r,pid,start,exec)) {
        if (r->votes<8) r->votes++;
        r->cpu=cpu;
    } else {
        r->votes=r->votes>2 ? r->votes-2 : 0;
    }
    r->seen=now;
}

LCO_INLINE int lco_peer_ready(const struct lco_peer *r, __u64 now)
{ return r->votes>=3 && now>=r->seen && now-r->seen<=LCO_PEER_TTL; }

/* Confidence has a 30-second half-life. Decay is lazy and quantized to whole
 * half-lives; repeated observations never postpone a pending decay. Active
 * cooperation still requires fresh evidence within the short peer window. */
LCO_INLINE void lco_peer_decay(struct lco_peer *r, __u64 now)
{
    if (!r->decayed || now<r->decayed) { r->decayed=now; return; }
    __u64 periods=(now-r->decayed)/LCO_PEER_HALF_LIFE;
    if (!periods) return;
    r->confidence >>= periods<16 ? periods : 16;
    r->decayed+=periods*LCO_PEER_HALF_LIFE;
}

LCO_INLINE int lco_peer_slot(struct lco_peer *peers, __u32 pid,
                            __u64 start, __u64 exec, __u64 now)
{
    int oldest=0;
    for (int i=0;i<LCO_PEER_SLOTS;i++) {
        lco_peer_decay(&peers[i],now);
        if (lco_peer_same(&peers[i],pid,start,exec)) return i;
        /* Prefer unused and inactive entries, then the weakest retained
         * relationship. Every observed peer remains eligible for replacement. */
        int active=lco_peer_ready(&peers[i],now);
        int prior=lco_peer_ready(&peers[oldest],now);
        if (active<prior || (active==prior &&
            (peers[i].confidence<peers[oldest].confidence ||
             (peers[i].confidence==peers[oldest].confidence &&
              peers[i].seen<peers[oldest].seen)))) oldest=i;
    }
    return oldest;
}

LCO_INLINE void lco_peer_record(struct lco_peer *r, __u32 pid, __u64 start,
                               __u64 exec, int cpu, __u64 now)
{
    if (!lco_peer_same(r,pid,start,exec)) {
        *r=(struct lco_peer){.pid=pid,.start=start,.exec=exec,.decayed=now};
    }
    if (!r->seen || now<r->seen || now-r->seen>LCO_PEER_TTL) r->votes=0;
    if (r->votes<8) r->votes++;
    if (r->confidence<65535) r->confidence++;
    r->cpu=cpu; r->seen=now;
}

LCO_INLINE int lco_residency_observe(struct lco_residency *r, int cpu,
                                    int llc, __u64 work, __u64 now)
{
    if (!work) return 0;
    if (!r->since || now<r->since) r->since=now;
    if (r->home_cpu<0) { r->home_cpu=cpu; r->home_llc=llc; }
    work=work<LCO_WORK_LIMIT ? work : LCO_WORK_LIMIT;
    if (llc==r->home_llc) {
        r->home_work+=work; r->home_cpu=cpu;
    } else if (llc==r->other_llc) {
        r->other_work+=work; r->other_cpu=cpu;
    } else if (work>=r->other_work) {
        r->other_work=work-r->other_work;
        r->other_cpu=cpu; r->other_llc=llc;
    } else r->other_work-=work;
    /* Continuous tasks can account many times between sleeps. Keep sums
     * bounded without a timer or a full task scan. */
    if (r->home_work>LCO_WORK_LIMIT || r->other_work>LCO_WORK_LIMIT) {
        r->home_work/=2; r->other_work/=2;
    }
    if (now-r->since<LCO_HOME_WINDOW) return 0;
    int changed=0;
    if (r->other_work>=LCO_HOME_MIN_WORK && r->other_work>3*r->home_work) {
        r->home_cpu=r->other_cpu; r->home_llc=r->other_llc;
        r->home_work=r->other_work; r->other_work=0;
        r->other_cpu=-1; r->other_llc=-1; changed=1;
    }
    r->home_work/=2; r->other_work/=2; r->since=now;
    return changed;
}

struct lco_bucket {
    __u64 period;
    __u64 quota;             /* zero denotes unlimited; kernel quota -1 maps here */
    __u64 burst;
    __u64 next;
    __u64 outstanding;
    __s64 credit;
};

LCO_INLINE __u64 lco_min(__u64 a, __u64 b) { return a < b ? a : b; }
LCO_INLINE __u64 lco_max(__u64 a, __u64 b) { return a > b ? a : b; }
LCO_INLINE __s64 lco_smin(__s64 a, __s64 b) { return a < b ? a : b; }
LCO_INLINE int lco_before(__u64 a, __u64 b) { return (__s64)(a - b) < 0; }

LCO_INLINE void lco_refill(struct lco_bucket *b, __u64 now)
{
    if (!b->quota || !b->period || now < b->next)
        return;
    __u64 periods = (now - b->next) / b->period + 1;
    __s64 ceiling = (__s64)(b->quota + b->burst) - (__s64)b->outstanding;
    /* Bound multiplication after long idle intervals; any extra refill would
     * be capped anyway. Preserve debt instead of forgiving excess runtime. */
    __u64 needed = b->credit < ceiling ? (__u64)(ceiling - b->credit) : 0;
    if (periods > needed / b->quota)
        b->credit = ceiling;
    else
        b->credit = lco_smin(ceiling, b->credit + (__s64)(periods * b->quota));
    b->next += periods * b->period;
}

LCO_INLINE void lco_configure(struct lco_bucket *b, __u64 period,
                              __u64 quota, __u64 burst, __u64 now)
{
    lco_refill(b, now);
    int was_limited = b->quota != 0;
    b->period = period;
    b->quota = quota;
    b->burst = burst;
    b->next = now + period;
    if (!quota) {
        b->credit = 0;
        return;
    }
    __s64 ceiling = (__s64)(quota + burst) - (__s64)b->outstanding;
    if (!was_limited)
        b->credit = (__s64)quota - (__s64)b->outstanding;
    else
        b->credit = lco_smin(b->credit, ceiling);
}

LCO_INLINE __u64 lco_available(struct lco_bucket *b, __u64 now)
{
    lco_refill(b, now);
    if (!b->quota)
        return ~0ULL;
    return b->credit > 0 ? (__u64)b->credit : 0;
}

LCO_INLINE __u64 lco_ready_at(struct lco_bucket *b, __u64 now)
{
    if (lco_available(b, now))
        return now;
    __u64 periods = (__u64)(-b->credit) / b->quota;
    return b->next + periods * b->period;
}

LCO_INLINE int lco_reserve(struct lco_bucket *b, __u64 amount, __u64 now)
{
    if (!b->quota)
        return 1;
    if (lco_available(b, now) < amount)
        return 0;
    b->credit -= amount;
    b->outstanding += amount;
    return 1;
}

LCO_INLINE void lco_settle(struct lco_bucket *b, __u64 reserved, __u64 used)
{
    b->outstanding = b->outstanding >= reserved ? b->outstanding - reserved : 0;
    if (!b->quota)
        return;
    b->credit += (__s64)reserved - (__s64)used;
    __s64 ceiling = (__s64)(b->quota + b->burst) - (__s64)b->outstanding;
    b->credit = lco_smin(b->credit, ceiling);
}

/* No benefit is granted for merely waking often. Burst size affects the
 * maximum contended run; actual elapsed service is always charged. */
LCO_INLINE __u64 lco_slice(__u64 burst)
{
    if (!burst)
        return LCO_MAX_SLICE;
    return lco_min(LCO_MAX_SLICE, lco_max(LCO_MIN_SLICE, burst * 2));
}

LCO_INLINE __u64 lco_service(__u64 runtime, __u64 share)
{
    share = lco_max(1, lco_min(share, LCO_SHARE_SCALE));
    /* Kernel slices are small. Clamp corrupted/outlier intervals so unsigned
     * wrap cannot turn a very old task into the highest-priority task. */
    runtime = lco_min(runtime, LCO_SERVICE_LIMIT);
    return runtime * LCO_SHARE_SCALE / share;
}

LCO_INLINE __s64 lco_limit_lag(__s64 lag, __u64 share)
{
    __s64 bound = (__s64)lco_service(2 * LCO_MAX_SLICE, share);
    if (lag > bound) return bound;
    if (lag < -bound) return -bound;
    return lag;
}

LCO_INLINE __u64 lco_predict(__u64 fast, __u64 slow, __u64 current)
{
    __u64 history = fast ? fast : (slow ? slow : LCO_MAX_SLICE);
    /* Retain a small uncertainty margin after a change of phase. The fast
     * estimate still dominates; old startup work cannot dictate future slices. */
    if (fast && slow>fast) history += lco_min(slow-fast,fast)/4;
    /* A growing burst must not continue to masquerade as an old short burst. */
    return lco_min(LCO_PREDICT_MAX, lco_max(1000, lco_max(history, current)));
}

LCO_INLINE __u64 lco_capacity_time(__u64 work, __u32 capacity, __u32 best)
{
    capacity = capacity ? capacity : 1;
    best = best < capacity ? capacity : best;
    work = lco_min(work, 1000000000ULL);
    if (capacity == best) return work;
    return work * best / capacity;
}

LCO_INLINE __u64 lco_capacity_work(__u64 elapsed, __u32 capacity, __u32 best)
{
    capacity=capacity ? capacity : 1;
    best=best<capacity ? capacity : best;
    /* One second already exceeds the predictor's 4 ms ceiling; limiting the
     * intermediate also prevents overflow with any u32 capacity value. */
    elapsed=lco_min(elapsed,1000000000ULL);
    if (capacity==best) return elapsed;
    return elapsed*capacity/best;
}

/* Exact packing of bounded execution metadata. A share of 2^20 needs only
 * 20 bits when stored as share-1. Fair clocks and task accounting stay u64. */
#define LCO_META_MASK ((1ULL << 20) - 1)
#define LCO_META_IDLE (1ULL << 60)
#define LCO_META_VALID (1ULL << 61)
LCO_INLINE __u64 lco_execution_meta(__u64 share, __u64 request, __u64 grant,
                                    int idle, int valid)
{
    share=lco_max(1,lco_min(share,LCO_SHARE_SCALE));
    request=lco_min(request,LCO_MAX_SLICE);
    grant=lco_min(grant,LCO_MAX_SLICE);
    return (share-1) | (request<<20) | (grant<<40) |
           (idle ? LCO_META_IDLE : 0) | (valid ? LCO_META_VALID : 0);
}
LCO_INLINE __u64 lco_meta_share(__u64 meta)
{ return (meta&LCO_META_MASK)+1; }
LCO_INLINE __u64 lco_meta_request(__u64 meta)
{ return (meta>>20)&LCO_META_MASK; }
LCO_INLINE __u64 lco_meta_grant(__u64 meta)
{ return (meta>>40)&LCO_META_MASK; }

/* Inputs are work at the common capacity scale. A grant is an allocation,
 * not a prediction that the task will finish. An expired allocation cannot
 * make a still-running task appear idle. */
LCO_INLINE __u64 lco_remaining_service(__u64 request, __u64 grant, __u64 elapsed)
{
    __u64 g=grant>elapsed ? grant-elapsed : 0;
    __u64 b=request>elapsed ? request-elapsed : 0;
    return g ? lco_min(g,b ? b : LCO_MIN_SLICE) : LCO_MIN_SLICE;
}

LCO_INLINE __u64 lco_protected_run(__u64 request)
{ return lco_min(LCO_MIN_SLICE,lco_max(20000,request/2)); }

/* First future nanosecond at which the running deadline advances strictly
 * beyond a waiter's nonnegative virtual-time gap. Use the SAME flooring as
 * lco_service(), including the division remainder at the observation time.
 * A zero result means no crossing within this allocation's useful horizon.
 * The reachability check bounds (gap+1)*share before that multiplication. */
LCO_INLINE __u64 lco_fair_delay(__u64 gap, __u64 elapsed, __u64 share,
                               __u64 horizon)
{
    share=lco_max(1,lco_min(share,LCO_SHARE_SCALE));
    elapsed=lco_min(elapsed,10000000000ULL);
    horizon=lco_min(horizon,lco_min(LCO_MAX_SLICE,10000000000ULL-elapsed));
    if (!horizon) return 0;
    __u64 numerator=elapsed*LCO_SHARE_SCALE;
    __u64 served=numerator/share;
    __u64 remainder=numerator-served*share;
    __u64 reachable=(remainder+horizon*LCO_SHARE_SCALE)/share;
    if (gap>=reachable) return 0;
    __u64 needed=(gap+1)*share-remainder;
    return (needed+LCO_SHARE_SCALE-1)/LCO_SHARE_SCALE;
}

LCO_INLINE __u64 lco_move_cost(unsigned distance, __u64 away, __u64 intervening)
{
    if (distance < 2 || away >= LCO_WARM_WINDOW) return 0;
    __u64 cost = distance == 2 ? 6000 : distance == 3 ? 16000 : 50000;
    cost = cost * (LCO_WARM_WINDOW - away) / LCO_WARM_WINDOW;
    /* Intervening dispatches weaken the private-cache preference. */
    if (distance < 4) cost /= 1 + lco_min(intervening, 15);
    return cost;
}

LCO_INLINE __u64 lco_finish_cost(__u64 queued, __u64 running,
                                __u64 request, __u32 capacity, __u32 best,
                                int smt_busy, __u64 move_cost)
{
    __u64 execution = lco_capacity_time(request, capacity, best);
    /* SMT contention varies by instruction mix. This conservative prior is
     * used only as a placement estimate; it never limits CPU capacity. */
    if (smt_busy) execution += execution / 4;
    return lco_capacity_time(lco_min(queued + running, 1000000000ULL), capacity, best)
           + execution + move_cost;
}

/* X and Y are solo execution time on the two logical CPUs of one core.
 * The existing 25% prior applies only while both sides have work. Including
 * marginal sibling delay avoids improving a newcomer at a peer's expense. */
LCO_INLINE __u64 lco_smt_finish_cost(__u64 ahead, __u64 request,
                                    __u64 sibling, __u64 move)
{
    ahead=lco_min(ahead,LCO_WORK_LIMIT);
    request=lco_min(request,LCO_PREDICT_MAX*1024ULL);
    sibling=lco_min(sibling,LCO_WORK_LIMIT);
    __u64 total=ahead+request;
    __u64 overlap=lco_min(total,sibling);
    __u64 additional=overlap-lco_min(ahead,sibling);
    return total+overlap/4+additional/4+move;
}

/* The remaining SMT terms are nonnegative. Mirror finish_cost's bounds so
 * this remains a lower bound even with unusual advertised CPU capacities. */
LCO_INLINE __u64 lco_smt_min_cost(__u64 ahead, __u64 request, __u64 move)
{
    return lco_min(ahead,LCO_WORK_LIMIT)+
           lco_min(request,LCO_PREDICT_MAX*1024ULL)+move;
}

/* Compare the higher-priority ranking fields before looking up queue and
 * execution estimates. Equality must proceed to the cost comparison. */
LCO_INLINE int lco_idle_can_win(int have_best, int whole, unsigned cls,
                               unsigned local, int best_whole,
                               unsigned best_cls, unsigned best_local)
{
    if (!have_best || whole!=best_whole) return !have_best || whole>best_whole;
    if (cls!=best_cls) return cls<best_cls;
    return local<=best_local;
}

LCO_INLINE int lco_worth_moving(__u64 old_cost, __u64 new_cost, __u64 uncertainty)
{
    return old_cost > new_cost && old_cost - new_cost > lco_max(2000, uncertainty);
}

/* Lexicographic idle placement implements the placement table. Queue cost
 * only breaks ties after physical availability, capacity class and locality. */
LCO_INLINE int lco_idle_better(int have_best, int whole, unsigned capacity_class,
                              unsigned locality, __u64 cost, int best_whole,
                              unsigned best_class, unsigned best_locality, __u64 best_cost)
{
    if (!have_best || whole>best_whole) return 1;
    if (whole<best_whole) return 0;
    if (capacity_class!=best_class) return capacity_class<best_class;
    if (locality!=best_locality) return locality<best_locality;
    return cost<best_cost;
}

LCO_INLINE int lco_balance_held(__u64 now, __u64 last_move,
                               __u64 old_cost, __u64 new_cost)
{
    return last_move && now>=last_move && now-last_move<LCO_BALANCE_HOLD &&
           old_cost>=new_cost && old_cost-new_cost<LCO_MAX_SLICE;
}

/* Removing one task and adding it elsewhere must reduce squared demand per
 * unit of capacity. In particular, 3:1 becomes 2:2, whereas 2:1 must not merely
 * become 1:2. This also admits useful exchanges between unequal core classes.
 * src_other excludes the task being considered; dst includes running work. */
LCO_INLINE int lco_queue_move_improves(__u64 src_other, __u64 dst,
                                      __u32 src_capacity, __u32 dst_capacity)
{
    src_other=lco_min(src_other,65536); dst=lco_min(dst,65536);
    src_capacity=src_capacity ? src_capacity : 1;
    dst_capacity=dst_capacity ? dst_capacity : 1;
    return (2*src_other+1)*dst_capacity>(2*dst+1)*src_capacity;
}

/* Exact decrease of sum(work^2 / capacity), with the moving dispatch's
 * work removed from src_other. Products fit u64 for bounded work/u32 ranks. */
LCO_INLINE int lco_work_move_improves(__u64 src_other, __u64 dst,
                                     __u64 request, __u32 src_capacity,
                                     __u32 dst_capacity)
{
    src_other=lco_min(src_other,LCO_WORK_LIMIT);
    dst=lco_min(dst,LCO_WORK_LIMIT);
    request=lco_min(lco_max(request,1),LCO_MAX_SLICE);
    src_capacity=src_capacity ? src_capacity : 1;
    dst_capacity=dst_capacity ? dst_capacity : 1;
    return (2*src_other+request)*dst_capacity>(2*dst+request)*src_capacity;
}

/* Locality order is independent of CPU number, clock frequency and SMT
 * numbering. Physical-idle selection is a separate pass BEFORE SMT selection. */
LCO_INLINE unsigned lco_locality(int previous, int candidate,
                                 int previous_core, int candidate_core,
                                 int previous_l2, int candidate_l2,
                                 int previous_llc, int candidate_llc)
{
    if (previous == candidate) return 0;
    if (previous_core >= 0 && previous_core == candidate_core) return 1;
    if (previous_l2 >= 0 && previous_l2 == candidate_l2) return 2;
    if (previous_llc >= 0 && previous_llc == candidate_llc) return 3;
    return 4;
}

#if LCO_VM
#define LCO_VM_NO_STEAL (~0ULL)
#define LCO_VM_SAMPLE_NS 1000000ULL
#define LCO_VM_ROUTE_HOLD 10000000ULL
#define LCO_VM_FOREIGN (1U << 10)

/* A host stall is elapsed wall time, not completed guest CPU work. Missing
 * telemetry keeps the original estimate; an inconsistent supported sample
 * conservatively supplies zero progress until the next publication. */
LCO_INLINE __u64 lco_vm_elapsed(__u64 now, __u64 stamp, __u64 baseline,
                                __u64 current, int valid)
{
    __u64 elapsed=now>=stamp ? now-stamp : 0;
    if (baseline==LCO_VM_NO_STEAL) return elapsed;
    if (!valid || current<baseline) return 0;
    return elapsed-lco_min(elapsed,current-baseline);
}

/* One atomic scalar publishes a millisecond timestamp, six confidence bits,
 * and a 10-bit lost-service fraction. Idle time is never a healthy sample.
 * Unknown and old observations are neutral; recent evidence fades between
 * 50 and 250 ms. The 1/8 service floor bounds estimates, not CPU eligibility. */
LCO_INLINE __u32 lco_vm_loss(__u64 packed, __u64 now)
{
    __u64 stamp=packed>>16,ms=now/LCO_NS_PER_MS;
    if (!stamp || ms<stamp || ms-stamp>=250 || ((packed>>10)&63)<3) return 0;
    __u64 loss=lco_min(packed&1023,896),age=ms-stamp;
    if (age>50) loss=loss*(250-age)/200;
    return loss>=64 ? (__u32)loss : 0;
}

LCO_INLINE __u64 lco_vm_delay(__u64 service, __u32 loss)
{
    loss=loss>896 ? 896 : loss;
    return loss ? lco_min(service,10000000000ULL)*loss/(1024-loss) : 0;
}

LCO_INLINE __u32 lco_vm_capacity(__u32 capacity, __u32 loss)
{
    loss=loss>896 ? 896 : loss;
    return (__u32)lco_max(1,(__u64)(capacity ? capacity : 1)*(1024-loss)/1024);
}

struct lco_vm_thread {
    __u64 release,period,deviation,work,until;
    __u32 streak,pad;
};

/* Behavioral evidence is deliberately a placement hint, never a priority or
 * a claim to know an application's deadline. Actual CPU work and repeated
 * cadence distinguish substantial recurring work from timer-only wakeups.
 * Multiple independent threads can qualify. No thread is visited asleep. */
LCO_INLINE int lco_vm_wake(struct lco_vm_thread *s, __u64 now)
{
    __u64 old_until=s->until;
    if (!s->release || now<s->release || now-s->release>1000000000ULL) {
        *s=(struct lco_vm_thread){.release=now};return 0;
    }
    __u64 interval=now-s->release,work=s->work;
    s->release=now;s->work=0;
    if (interval<LCO_NS_PER_MS || work<LCO_MIN_SLICE || work>=interval) {
        if (s->streak) s->streak--;
        return 0;
    }
    __u64 error=s->period>interval ? s->period-interval : interval-s->period;
    int stable=!s->period || error<=lco_max(s->period/4,250000);
    s->period=s->period ? (3*s->period+interval)/4 : interval;
    s->deviation=(3*s->deviation+error)/4;
    if (stable) { if (s->streak<16) s->streak++; }
    else s->streak=s->streak>2 ? s->streak-2 : 0;
    if (s->streak<8) return 0;
    __u64 lease=lco_min(250000000,lco_max(20000000,3*s->period));
    s->until=now>~0ULL-lease ? ~0ULL : now+lease;
    return old_until<=now;
}
#endif

#endif
