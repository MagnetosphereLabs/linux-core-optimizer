<div align="center">

# ◈ Linux Core Optimizer

### Adaptive CPU scheduling for Linux desktops and servers.

<img src="https://img.shields.io/badge/Linux-sched__ext-5D8CFF?style=for-the-badge&amp;labelColor=090D18" alt="Linux sched_ext">
<img src="https://img.shields.io/badge/systemd-managed-70B5FF?style=for-the-badge&amp;labelColor=090D18" alt="Managed by systemd">
<img src="https://img.shields.io/badge/version-1.4.4-9B73FF?style=for-the-badge&amp;labelColor=090D18" alt="Version 1.4.4">

<br>

[Install](#install) · [Update](#update) · [Uninstall](#uninstall) · [Status](#status) · [How it works](#how-it-works) · [Test results](#what-the-tests-show) · [Technical reference](#technical-reference)

</div>

**Linux Core Optimizer (LCO) decides which CPU core runs each piece of work and when it gets a turn.** A core is the part of the processor that runs instructions. LCO watches how your programs use those cores and adjusts as the work changes.

Say you start compressing a large folder, then go back to typing an email while the archive is being made. The compression program can use a core for a long stretch. Your browser needs brief turns to respond to your keystrokes. If another core is free, both programs can run at once. If the cores are busy, LCO can give the browser a short turn, then let compression carry on. You can keep working while the longer job gets its share of the processor.

![Two possible schedules while you type an email during compression. If another core is free, the browser can use it. If the cores are busy, the browser can take a turn between two stretches of compression.](docs/figures/typing-and-compression.png)

LCO also pays attention to **where** a program runs. A core may still have data from the last time it worked on the same job. Another core might be free sooner. LCO weighs the cost of waiting against the cost of fetching that data again. It makes these choices automatically across desktop applications, games, and services.

## Get started

### Install

```bash
git clone https://github.com/MagnetosphereLabs/linux-core-optimizer ~/lco && sudo python3 ~/lco/linux-core-optimizer-*/linux-core-optimizer install
```

Git downloads the project into a folder named `lco` in your home directory. If the download succeeds, `sudo` runs the project’s installer with administrator privileges. The `*` matches the release folder inside the download. On a compatible kernel, the installer builds LCO, starts it, and enables it at boot.

**Ubuntu and Linux Mint used their standard kernels in testing.** As of November 26, 2026, only certain **Pop!_OS COSMIC** builds have needed an additional kernel build. Those kernels include Linux’s scheduling interface, but list an extra internal argument on functions LCO needs to call. On those systems the installer asks whether to build a compatible copy of the Pop kernel. [How the Pop!_OS compatibility build works](#the-pop-kernel-compatibility-build)

### Update

```bash
git -C ~/lco pull --ff-only && sudo python3 ~/lco/linux-core-optimizer-*/linux-core-optimizer update
```

Git brings the same folder up to date, then LCO installs that copy. The `--ff-only` option makes Git stop if your local history has diverged. Keep `~/lco` for the next update. You can run both commands from any directory.

### Uninstall

```bash
sudo linux-core-optimizer uninstall
```

Stops LCO, removes its installed files, and restores eligible scheduler services it paused. If you are running the optional Pop kernel, the uninstaller guides you through booting the distribution kernel first.

### Status

```bash
linux-core-optimizer status
```

Look for **`ACTIVE — kernel identity and live loader verified`**. That means Linux is using LCO right now. The boot setting tells you whether it will start automatically next time.

## How it works

Linux runs programs in pieces called **threads**. A thread can run on a core, wait for its turn, or sleep until something happens, such as a keypress or a reply from another program. When a thread becomes ready, Linux asks LCO where to put it. LCO supplies its own rules for choosing a core, ordering the waiting threads, and dividing CPU time. Linux runs those rules through an interface called `sched_ext`.

### Why a brief job can get a turn

Think of the email example again. After the browser handles one keypress, that piece of work usually goes back to waiting. LCO measures how much CPU time the thread used between waits. When it wakes again, that history helps LCO estimate how much time it needs.

On a busy core, LCO considers both the size of the next job and how much CPU time each thread has already received. A short job can get an early turn. The compression program can use successive turns while it has the core to itself, and keeps receiving its share when other work arrives. If the browser starts doing something more demanding, its estimate grows as it runs.

### Why the choice of core matters

A **cache** is fast memory built into the processor. Some cache belongs to one core. Some is shared by a group of cores. When two threads repeatedly hand work to each other, running them on separate cores that share a cache can let the second thread pick up data the first one just used.

The Ryzen 9 3900X used for testing has 12 physical cores arranged in four groups of three that share an L3 cache. The diagram shows two real runs on that processor. One thread signaled another, and the test timed how long the handoff took. **The only placement change was which core ran the receiver.**

![Two measured thread placements on a Ryzen 9 3900X. With CPUs 0 and 1 sharing L3, 99% of handoffs took at most 8.830 microseconds. With CPUs 0 and 3 using different L3 caches, that value rose to 10.791 microseconds.](docs/figures/cache-handoffs.png)

With a shared cache, 99 out of 100 handoffs took about 9 microseconds or less. Across cache groups, the same measure was about 11 microseconds. A microsecond (µs) is a millionth of a second. That small difference is worth considering for threads that hand work back and forth thousands of times. If the nearby cores have a long queue, moving farther away can still finish the job sooner.

### What changes on an Intel processor

The **Intel Core i7 used in testing** has two kinds of cores. **Performance cores**, or P-cores, are designed for high speed on a demanding thread. **Efficiency cores**, or E-cores, are designed to do work efficiently. LCO reads the layout of the processor it is actually running on.

A thread doing a little work can go back to an idle E-core it used recently. A longer job or a thread submitting frames gets a preference for a P-core when the idle choices are otherwise similar. A completely free E-core can still be a better choice than sharing a busy physical core. [Intel’s explanation of the two core types](https://www.intel.com/content/www/us/en/support/articles/000091896/processors.html)

### Games and virtual servers

**In a game**, LCO can observe the calls a program makes when it submits frames. When the same thread repeatedly makes those calls and does CPU work between them, LCO can favor a physical core for that thread and steer a competing worker elsewhere. If another thread repeatedly wakes the presenter, it can favor a nearby core. This works from what the game actually does and requires no per-game profile.

**On a virtual server**, the hosting machine decides when each virtual CPU gets to run. On supported KVM guests, Linux reports time the host took away. LCO uses that information when it estimates when a virtual CPU can finish its current job. The project has also been tested on an Ubuntu VPS.

## What the tests show

These measurements come from LCO 1.4.4 on the **Ryzen 9 3900X and GeForce RTX 3090**, on November 18, 2026. Most phases reserved one physical core for recording. That left 22 logical CPUs for the workload.

### Did frames finish on time under load?

At 60 Hz, a new frame is due about every **16.67 milliseconds**. The test released a frame on that schedule, ran the scene simulation, submitted the drawing commands, and timed the return from the application’s swap call. Every dot below represents one completed frame. A dot above the dashed line would mean the application ran into the next frame’s time.

![Six seconds of a 60 Hz scene with 22 background CPU workers. All 360 completed frames came in below the 16.67 ms budget. The slowest took 8.936 ms.](docs/benchmarks/frame-times.svg)

With **22 background CPU workers** running, the slowest of the **360 completed frames** took **8.936 ms**. Even that frame had more than **7.7 ms** left before the next one was due. This measures the application’s part of delivering a frame, up to the return from swap. The display scans it out separately.

### How long did ready work wait to start?

The test set a timer for a worker and measured how late it actually began running. The **median** is the middle wait. The **99th percentile (p99)** is the time that covers 99 out of every 100 recorded waits. Looking at both tells you whether the occasional long wait was much different from a typical one.

![Median and 99th-percentile waits for six workloads. A single worker started within 8.565 microseconds at p99. With 21 CPU-bound competitors the probe had an 8.099 microsecond median and a 900.353 microsecond p99.](docs/benchmarks/wakeup-latency.svg)

With one worker doing 10 microseconds of work every 250 microseconds, **99% of starts were within 8.565 µs** of their scheduled time. There are 1,000 µs in one millisecond. In the bottom row, a different worker competed with 21 threads that were always ready to run. Its typical wait was still about **8 µs**, but its p99 reached **0.900 ms**. Heavy competition showed up in the longer waits. All 1,500 jobs in that phase still finished before the next job was due, two milliseconds later.

### Did the long-running work still get its share?

In a separate phase, 44 workers competed for 22 logical CPUs over two seconds. Together they used **43.653 of the 44 CPU-seconds available**. A one-CPU test gave two competing workers weights of 1 and 3. Across three seconds they received **0.748 and 2.251 CPU-seconds**, close to the requested one-quarter and three-quarters split.


## Kernel updates

Updating **LCO** downloads a new version of the scheduler. Updating **Linux** is still handled by your distribution. When a new kernel package arrives, LCO’s package hook records the version and a background service checks the scheduling functions it provides. For a compatible kernel, the only local build products LCO needs are its BPF scheduler (`engine.bpf.o`) and its loader (`engine`). It reuses them when the source, kernel type information, CPU slot count, architecture, and guest mode still match.

After booting the new kernel, you can confirm compatibility and live attachment with one command.

```bash
linux-core-optimizer verify
```

### The Pop kernel compatibility build

The affected Pop!_OS COSMIC kernels already schedule applications normally. What differs is the **description the kernel gives an external scheduler**. Linux uses a type table called BTF to check the functions an external scheduler calls. On certain Pop builds, some entries still list a trailing internal argument named `aux`. Linux therefore rejects LCO when it tries to attach. A Pop kernel with the expected signatures can run LCO directly.

For a build with the extra argument, LCO offers to compile a **separately named kernel** from the matching Pop source and configuration, using tooling that generates the correct type information. The distribution kernel remains a boot option. At the prompt, **`once` approves the current build**. **`yes` also authorizes future automatic builds**. Unattended builds and trial boots across successive Pop updates are still being tested.

The build uses a checksum-pinned copy of `pahole` 1.31 and needs 40 GiB of working space, including reusable build files. It checks the type table in the finished image, compiles LCO against it, checks external drivers, and prepares the image and headers. On supported Pop systems using `kernelstub`, it preserves a stock boot entry and stages the new image for a trial boot. The GRUB path uses a saved fallback. With Secure Boot enabled, a local build requires a supported signing path and an enrolled key.

Use `linux-core-optimizer kernel-progress` to follow a build, or `linux-core-optimizer status --details` to see whether it is waiting for approval or a reboot. The command named `sudo linux-core-optimizer repair` starts an approved compatibility build or retries a pending one. When status reports `reboot_required`, restart when ready and run `linux-core-optimizer verify`. The health service checks the running kernel and continued scheduler attachment before promoting the trial.

On older **Ubuntu 24.04 or Linux Mint 22.x** systems where the kernel is missing a required interface altogether, there is another option. On a supported x86-64 GRUB setup, LCO can offer Ubuntu’s **prebuilt, signed Hardware Enablement kernel**. The installer checks the candidate and asks for confirmation before installing the distribution package.

## Technical reference

### What happens when a thread wakes

The userspace loader attaches a table of BPF functions called `core_optimizer`. Linux calls those functions when a task wakes, joins a queue, starts, stops, or sleeps. A wakeup can trigger an immediate placement decision between the regular scheduler ticks. The loader’s roughly one-second status interval has no bearing on how quickly the kernel can respond.

```mermaid
flowchart TD
    W["Ordinary thread wakes"] --> C{"CPU quota available?"}
    C -->|No| H["Wait for quota credit"]
    C -->|Yes| I{"Suitable idle CPU and empty queue?"}
    I -->|Yes| R["Run on the chosen CPU"]
    I -->|No| Q["Queue by weighted deadline"]
    H -->|Credit returns| Q
    Q -->|Wins dispatch| R
```

In a separate five-second diagnostic run on the 3900X, Linux timed the BPF callbacks themselves. **Choosing a CPU averaged 2.761 µs over 17,433 calls.** Supplying the next task to a CPU averaged **1.654 µs over 80,986 calls**. Each bar is the kernel’s total time in that function divided by its call count. Different wakeups can take different paths through these functions.

![Average kernel callback time during the replay. Choosing a CPU took 2.761 µs, enqueuing took 1.360 µs, dispatch took 1.654 µs, marking a run took 0.749 µs, and settling a run took 0.329 µs.](docs/benchmarks/callback-cost.svg)

The main frame and wakeup tests ran with callback timing switched off. Across the first and last loader samples, the userspace loader averaged 2.42% of one logical CPU.

### CPU topology and capacity

LCO builds a neighbor list for every logical CPU. In order of increasing distance it considers the same CPU, a hardware thread on the same physical core, cores sharing L2, cores sharing the last-level cache (usually L3), and other cache groups. Ties favor the same NUMA node. The thread’s affinity, its cgroup’s cpuset, online state, and any migration restrictions determine where it can actually run.

To compare core speeds, LCO tries Linux’s `cpu_capacity`, then ACPI CPPC `highest_perf`, then known core types. On x86 it can identify Intel P-cores and E-cores with CPUID leaf `0x1a`. If core type supplies the scale, a P-core ranks 1024 and an E-core ranks 512. A flat generic reading yields to a known P/E split. If no single source covers every online CPU, all cores receive an equal rank.

Mixed P/E types, or a highest rank at least 1.2 times the lowest, enable the extra core-type preference. For a frame thread or a predicted burst of at least **125 µs**, a known E-core or a CPU below 85% of the best rank has lower preference among otherwise comparable idle CPUs. LCO compares whole-core availability before capacity class, then locality, and finally expected finish time. An idle hardware thread on a busy core therefore differs from a wholly idle physical core.

### Burst prediction and time slices

A **burst** is the CPU work a thread does between sleeps. Linux’s per-thread counter `sum_exec_runtime` lets LCO add up all the pieces if the thread was interrupted. For prediction, it scales each piece of execution by the capacity of the core that ran it. For example, 80 µs at full rank and 160 µs at half rank contribute the same amount of estimated work. Fairness and quota accounting charge the actual 80 or 160 µs used.

The first completed burst seeds a fast and a slow average. Later bursts update both, along with an estimate of the recent prediction error. The arithmetic uses integer nanoseconds.

```text
work for one run = elapsed_cpu_time × core_rank / best_rank
fast             = (old_fast + observed_burst_work) / 2
slow             = (7 × old_slow + observed_burst_work) / 8
deviation        = (3 × old_deviation + abs(observed_burst_work − old_fast)) / 4
```

The prediction starts at the fast average. If the slow average is larger, LCO adds one quarter of the gap, capped at one quarter of the fast average. It then takes the larger of that result and the work already done in the current burst. A new thread starts with a 1 ms prediction. Predictions are bounded to **1 µs through 4 ms**.

The ordinary requested slice is twice the prediction, bounded to **125 µs through 1 ms**. For example, fast and slow averages of 40 and 100 µs give a 50 µs prediction and a 125 µs slice. If the thread sleeps after 40 µs, it spends only 40 µs. If it has already consumed 180 µs without sleeping, its next prediction rises to at least 180 µs.

### When moving to another core pays

LCO can claim the previous CPU quickly when its entire physical core is idle and the placement suits the task. If it searches other idle CPUs, a known wakeup partner, a frame relationship, or the thread’s own history can supply the preferred cache group. When LCO compares busy CPUs, the previous CPU is its starting choice. A destination has to offer enough improvement to justify a move.

For each candidate, `A` is time needed to clear work ahead, `X` the incoming thread’s predicted run time there, and `S` the outstanding time on the other hardware thread of the same core. LCO converts work to time at the candidate’s rank and excludes the incoming thread from its own queue estimate.

```text
overlap        = min(A + X, S)
extra_overlap  = overlap − min(A, S)
estimated_time = A + X + overlap / 4 + extra_overlap / 4 + cost_of_moving
```

The first quarter estimates the slowdown while both hardware threads share resources. The second accounts for the extra contention imposed on the sibling. The initial move costs are **0 µs** within a physical core, **6 µs** between cores sharing L2, **16 µs** across L2 caches within one last-level cache, and **50 µs** across last-level caches. These are policy estimates. The handoff chart above measures a different quantity. Move costs fade to zero over 5 ms away from the old CPU. Intervening runs weaken same-L2 and same-L3 preferences sooner.

A wakeup move between busy CPUs normally needs to save more than `max(20 µs, min(deviation / 4, 50 µs))`. Queue pressure lasting 250 µs can halve the margin with a 20 µs floor. For 2 ms after a move, LCO holds another busy-to-busy move unless the expected gain is at least 1 ms.

When requeuing a runnable task, LCO also checks whether moving reduces the combined imbalance. If `q` is the moving thread’s predicted work capped at 1 ms, the condition below compares work left at the source with work already at the destination. On equal cores with equal-sized jobs, turning a 3-to-1 split into 2-to-2 helps. Moving from 2-to-1 to 1-to-2 just moves the queue.

```text
(2 × source_other + q) × destination_rank > (2 × destination_work + q) × source_rank
```

### Fair turns, preemption, and CPU quotas

Each logical CPU has a queue of runnable tasks ordered by **virtual deadline** and a second queue for tasks waiting on group quota. A virtual deadline expresses a place in line based on CPU service already received and the cost of the next request. It is separate from a real-world deadline such as the time of the next frame.

A thread’s share depends on its weight among active competitors and its group’s share at each level of the cgroup hierarchy, up to 32 levels. A group contributes its weight to its parent once when it becomes active. Adding more threads divides the group’s existing share. LCO represents a full share as `2²⁰`.

```text
weighted_service(t) = floor(t × 2²⁰ / share)
virtual_deadline    = task_virtual_time + weighted_service(min(prediction, 1 ms))
```

Actual execution advances the thread’s virtual clock. For two threads sharing one core at weights 1 and 3, 100 µs of execution advances their clocks by about 400 and 133 µs respectively. The heavier thread can therefore use more CPU while both compete. A thread waking or moving carries its lead or debt to the destination, bounded by the weighted equivalent of 2 ms of service in either direction.

An ordinary running task gets a short protected interval of `clamp(request / 2, 20 µs, 125 µs)`. After it ends, a non-idle waiter with an earlier deadline can request preemption. If it arrives during the interval, LCO can arm a one-shot timer to check again at the end. If the current task still has the earlier deadline, LCO can calculate when that order will reverse and arm a check if it can save at least one minimum slice. These additional arms are limited to one per CPU per 125 µs. The timer rechecks the running thread, its execution generation, and the queue before requesting a switch. Non-idle work can displace idle-policy work immediately.

At dispatch LCO first releases newly eligible quota waiters. A still-runnable task can receive another slice if it wins against the local queue. An idle CPU can take eligible work from nearby queues. The ordinary dispatch scan examines up to 32 entries per queue visit and schedules a retry when it reaches the limit.

Weights divide time among competitors. A **quota** imposes a limit. If a group has 50 ms of quota per 100 ms, its threads share those 50 ms even when running on different cores. LCO reserves credit from every limited ancestor before a run, returns unused credit, and settles the actual execution when the task stops or is checkpointed. Any overrun becomes debt. Refill credit is capped at `quota + burst − outstanding reservations`. The thread waits until every limiting ancestor can fund it again. On x86, an unlimited ancestor chain can be cached until a quota change or cgroup move invalidates it.

### Cache history, wakeup partners, and frame detection

LCO tracks the last CPU a thread used, the last-level cache where it has done sustained work, and its preferred physical core. A brief move immediately updates the last CPU. To displace an established cache home, a challenger needs at least 4 ms of normalized work and more than three times the old home’s work at a review at least one second later. Work totals are halved at review. On a verified core topology, 4 ms of accumulated work establishes a private-cache home.

Each task keeps four incoming and four outgoing wakeup-partner slots. Both ends need three observations to confirm a relationship. A gap over two seconds resets the vote count. Confirmation renews the placement hint for two seconds. Longer-term confidence decays with a 30-second half-life. LCO checks thread identities and start times so a newly reused ID cannot inherit an old relationship.

For graphics, the loader looks for Vulkan `vkQueuePresentKHR`, GLX `glXSwapBuffers`, EGL swaps, OpenXR `xrEndFrame`, and supported OpenVR `WaitGetPoses` returns. The probes observe the timing of presentation calls and CPU time used between them. Intervals below 0.5 ms are ignored as possible duplicate hooks. A gap above 100 ms restarts recognition. Period and CPU work are smoothed using three parts previous value to one part new observation.

After **eight qualifying intervals** with at least **250 µs of smoothed CPU work per interval**, the preference lasts three estimated frame periods, bounded to 20–100 ms. At 60 Hz that is about 50 ms. If a competitor is sharing the presenter’s physical core, LCO tries moving the competitor first. After 2 ms of continuing contention, the presenter can also look for another core. CPU weights, affinity, and quotas still apply.

Graphics-library discovery happens outside the scheduler callbacks. The loader checks processes roughly every five seconds, prioritizes changed mappings, and divides scanning into batches with a 2 ms budget. Scheduling history stays on the machine. The local status report can include recent frame-thread names. Reloading LCO starts a fresh history. There is no telemetry or background upload.

### Scheduling a virtual CPU

On a supported x86-64 KVM guest, LCO can read the kernel’s per-CPU *steal time* counter. It subtracts host-reported lost time from estimates of work a virtual CPU has completed. While accounting for busy time, it samples at most once per millisecond. After three observations it can use a smoothed loss estimate. Fractions below 1/16 are ignored and the estimate is capped at 7/8. The signal keeps its strength for 50 ms, fades by 250 ms, and pauses movement advice for 10 ms after a migration.

A separate hint recognizes recurring guest workers. Qualifying intervals lie between 1 ms and 1 second, with at least 125 µs of CPU work. Eight consistent observations can establish a home preference for three periods, bounded to 20–250 ms. This hint can operate even if steal-time counters are unavailable.

## Benchmark notes and comparisons

Test suite 1.2.1 recorded 55 phases in about 162 seconds on kernel `7.2.15-76070215-generic-lco1-24efbcb6`. Every sampled scheduler state showed LCO active. The OpenGL scene used a 960 × 540 window, 768 simulated bodies, up to 512 visible instances, and swap interval zero.

| Scene | p99 from scheduled release to swap return | Completed frames |
| :--- | ---: | ---: |
| Quiet | 4.137 ms | 240 |
| 22 CPU-bound background workers | 6.921 ms | 360 |
| Physics with two helper workers | 4.035 ms | 480 |
| Heavier CPU physics | 4.396 ms | 360 |
| Bursty background work | 2.338 ms | 360 |

Across these scenes and a 240-frame hardware-counter replay, all **2,040 completed frames** returned from swap within 16.67 ms. The suite separately recorded seven frame waits still open at phase boundaries. The underlying records are in `scene-3d-frames.csv`, `censored-waits.csv`, `summary.json`, and `bpf-runtime.csv`.

**Linux EEVDF** tracks how much CPU time a task is owed and selects the earliest virtual deadline among eligible tasks. **LCO** also uses weighted deadlines. It sizes each request from measured CPU bursts and uses cache history, wakeup partners, and frame presentation when choosing a core. [Linux EEVDF documentation](https://kernel.org/doc/html/latest/scheduler/sched-eevdf.html)

**scx_lavd** estimates how latency-sensitive a task is and uses that estimate for decisions including deadlines and slices. In a published Steam Deck OLED test of *Forza Horizon 5* with background recording, LAVD scored 60 FPS and EEVDF scored 59 FPS. The LCO scene had a fixed 60 Hz release rate, which measures success in meeting a frame budget. [LAVD design](https://github.com/sched-ext/scx/blob/main/scheds/rust/scx_lavd/README.md) · [Forza benchmark, slide 17](https://lpc.events/event/18/contributions/1713/attachments/1425/3058/scx_lavd-lpc-mc-24.pdf#page=17)

**scx_pandemonium** published an interactive wakeup test on a Ryzen 5 3600 with 12 logical CPUs. Under saturation, that probe recorded p99 waits of 1,740 µs for EEVDF and 67 µs in both PANDEMONIUM 5.18.0 modes. LCO’s 900.353 µs figure came from a different probe on the 3900X with 21 CPU-bound competitors. A head-to-head ranking would require the same workload on the same machine. [Published wakeup test](https://docs.rs/crate/scx_pandemonium/5.18.1)

## Commands and system requirements

| To do this | Run |
| :--- | :--- |
| Inspect core layout, migrations, waits, and recent frame threads | `linux-core-optimizer status --details` |
| Check kernel and tool compatibility | `linux-core-optimizer doctor` |
| See which cores share a cache | `linux-core-optimizer topology` |
| Stop LCO for the current session | `sudo linux-core-optimizer stop` |
| Start it again | `sudo linux-core-optimizer start` |
| Stop LCO and disable it at boot | `sudo linux-core-optimizer disable` |
| Start LCO and enable it at boot | `sudo linux-core-optimizer enable` |
| Print machine-readable status | `linux-core-optimizer status --json` |

Live verification checks that the kernel reports `core_optimizer`, the status record is less than five seconds old, and the recorded PID belongs to a live loader named `engine`. In JSON, `verified_active` reports live attachment and `service_enabled` reports boot activation. `status` exits with code 0 for verified active and 1 otherwise. Stopping LCO returns ordinary tasks to the built-in fair scheduler. Linux handles real-time and deadline tasks in their own classes throughout. [Linux sched_ext documentation](https://docs.kernel.org/7.0/scheduler/sched-ext.html)

The managed install requires systemd, unified cgroup v2, and a little-endian, single-socket x86-64 or AArch64 system that exposes the required scheduling callbacks and kernel BTF. LCO 1.4.4 supports CPU IDs 0–511 and ordinary affinity and cpusets. Explicit kernel CPU isolation is outside this release’s supported configurations. APT can install missing build tools, including Clang 18 or newer with BPF support, a C compiler, `bpftool`, `pkg-config`, libbpf 1.3 or newer, libelf, and zlib development files.

The repository’s `linux-core-optimizer` command handles topology, builds, installation, and services. The scheduling callbacks are in `engine.bpf.c`, their arithmetic in `policy.h`, and their shared types in `engine.h`. The loader and graphics discovery are in `engine.c`. Distribution kernel updates and boot checks are in `kernel_support.py`. Installed releases live under `/opt/linux-core-optimizer/`, build products under `/var/cache/linux-core-optimizer/`, and live status under `/run/linux-core-optimizer/`.

Linux Core Optimizer is released under the GNU General Public License, version 2 only. [Project source](https://github.com/MagnetosphereLabs/linux-core-optimizer)
