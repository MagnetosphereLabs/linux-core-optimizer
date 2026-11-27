/* SPDX-License-Identifier: GPL-2.0-only */
#define _GNU_SOURCE
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include <errno.h>
#include <ctype.h>
#include <dirent.h>
#include <gelf.h>
#include <glob.h>
#include <sys/sysmacros.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>
#ifdef __x86_64__
#include <cpuid.h>
#endif
#include "engine.h"
#if LCO_VM
#include <sys/mman.h>
#endif

static const char *counter_names[]={
    "select_previous_cpu","select_same_core","select_shared_l2","select_shared_llc",
    "select_other_llc","select_smt","select_busy",
    "running_callbacks","task_runtime_ns","cpu_migrations","llc_migrations",
    "steal_same_core","steal_shared_l2","steal_shared_llc","steal_other_llc",
    "quota_deferrals","quota_reservation_races","quota_overrun_charged_ns",
    "quota_timer_wakeups","active_rebalance_requests","allocation_failures",
    "runnable_wait_ns","runnable_wait_max_ns","runnable_wait_count",
    "warm_local_smt_choices","estimated_work_rebalances","latency_preemptions",
    "family_home_hints","peer_wakeup_observations","peer_relationship_confirmations",
    "preferred_llc_choices","previous_core_fast_paths","busy_migrations_held",
    "backlog_pressure_rebalances","unknown_wakeup_contexts",
    "frame_api_calls","frame_stream_activations","frame_guided_choices",
    "frame_core_avoidances","frame_llc_avoidances","frame_background_rebalances",
    "frame_resolution_events_lost",
    "placement_costs_skipped","learned_home_changes","unlimited_quota_fast_paths",
    "warm_frame_llc_relaxations","direct_frame_helper_hints","mapping_change_events",
    "mapping_change_failures","openvr_frame_boundaries",
    "execution_snapshot_fallbacks","deferred_preempt_armed","deferred_preempt_coalesced",
    "deferred_preempt_requests","deferred_preempt_stale","deferred_preempt_unavailable",
    "private_cache_home_changes","private_cache_home_tie_wins","cache_resident_tie_wins",
    "cache_cold_placement_searches"
#if LCO_VM
    ,"vm_service_samples","vm_observed_steal_ns","vm_service_placement_choices",
    "vm_recurring_stream_activations","vm_recurring_home_avoidances","vm_signal_read_failures"
#endif
};
_Static_assert(sizeof(counter_names)/sizeof(*counter_names)==LCO_HIST_BASE,"counter names");
static bool verbose;
static uint64_t loader_baseline_us;
#if LCO_VM
static struct lco_vm_cpu *vm_records;
static size_t vm_records_size;
static bool vm_have_steal;

static bool vm_steal_available(void)
{
#if defined(__x86_64__) && LCO_KVM_STEAL
    unsigned a,b,c,d;
    if (!__get_cpuid(1,&a,&b,&c,&d) || !(c&(1U<<31))) return false;
    /* KVM may expose its signature after a Hyper-V-compatible CPUID range.
     * Probe only the conventional hypervisor leaves, once at loader startup. */
    for (unsigned base=0x40000000U;base<0x40010000U;base+=0x100) {
        __cpuid_count(base,0,a,b,c,d);
        if (b!=0x4b4d564bU || c!=0x564b4d56U || d!=0x4dU || a<base+1 || a>=base+0x100) continue;
        __cpuid_count(base+1,0,a,b,c,d);
        return !!(a&(1U<<5)); /* KVM_FEATURE_STEAL_TIME */
    }
#endif
    return false;
}

static int vm_initialize(struct bpf_object *obj)
{
    int flags_fd=bpf_object__find_map_fd_by_name(obj,"vm_configuration");
    int cpu_fd=bpf_object__find_map_fd_by_name(obj,"vm_cpus");
    if (flags_fd<0 || cpu_fd<0) return -1;
    vm_have_steal=vm_steal_available();
    uint32_t zero=0,flags=vm_have_steal ? 1 : 0;
    if (bpf_map_update_elem(flags_fd,&zero,&flags,BPF_ANY)) return -1;
    long page=sysconf(_SC_PAGESIZE);
    if (page<=0) return 0; /* Optional diagnostics never block scheduling. */
    vm_records_size=((size_t)LCO_CPU_SLOTS*sizeof(*vm_records)+page-1)/(size_t)page*(size_t)page;
    void *records=mmap(NULL,vm_records_size,PROT_READ,MAP_SHARED,cpu_fd,0);
    if (records!=MAP_FAILED) vm_records=records;
    return 0;
}

static void vm_snapshot(FILE *f,uint64_t now)
{
    fprintf(f,",\"virtual_machine\":{\"enabled\":true,\"kvm_steal\":%s,\"cpu_service\":[",
            vm_have_steal ? "true" : "false");
    bool first=true;
    for (unsigned cpu=0;vm_records && cpu<LCO_CPU_SLOTS;cpu++) {
        uint64_t service=__atomic_load_n(&vm_records[cpu].service,__ATOMIC_RELAXED);
        if (!service) continue;
        uint64_t stamp=service>>16,ms=now/LCO_NS_PER_MS;
        unsigned confidence=(service>>10)&63;
        fprintf(f,"%s{\"cpu\":%u,\"loss_per_mille\":%u,\"confidence\":%u,\"age_ms\":%" PRIu64 "}",
                first ? "" : ",",cpu,lco_vm_loss(service,now)*1000/1024,confidence,
                ms>=stamp ? ms-stamp : 0);
        first=false;
    }
    fputs("]}",f);
}
#endif

static int log_bpf(enum libbpf_print_level level, const char *format, va_list ap)
{
    if (level==LIBBPF_DEBUG && !verbose) return 0;
    return vfprintf(stderr,format,ap);
}

static uint64_t monotonic_ns(void)
{
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC,&t)) return 0;
    return (uint64_t)t.tv_sec*1000000000ULL+t.tv_nsec;
}

/* Presentation discovery stays in the loader. Scheduler callbacks never walk
 * procfs, ELF files, process lists, or user address spaces. */
struct frame_link { struct bpf_link *link; uint64_t offset; unsigned kind; bool ret; struct frame_link *next; };
struct frame_object {
    dev_t dev; ino_t ino; unsigned seen; bool scanned, persistent;
    unsigned references;
    struct frame_link *links; struct frame_object *next,*hash_next;
};
struct frame_ref { struct frame_object *object; struct frame_ref *next; };
struct frame_process {
    unsigned pid,seen;
    uint64_t start_ticks;
    struct lco_mapping_stamp stamp;
    bool force,native_abi;
    unsigned heap_index;
    uint64_t deadline,audit_due,cost_ns,force_count;
    struct frame_ref *refs;
    struct frame_process *next;
};
#define FRAME_PROCESS_BUCKETS 1024
#define FRAME_OBJECT_BUCKETS 1024
#define FRAME_SCAN_INTERVAL 5000000000ULL
#define FRAME_AUDIT_INTERVAL 60000000000ULL
#define FRAME_BATCH_NS 2000000ULL
struct frame_scan {
    struct frame_process *process;
    FILE *file;
    struct frame_ref *refs;
    struct lco_mapping_stamp stamp;
    uint64_t ticks,force_count,cpu_ns,phase_cpu_ns;
    bool known,absent,ok,routine;
};
static struct {
    struct bpf_program *present, *enter, *leave;
    struct bpf_link *changes[16];
    unsigned change_count,process_count;
    int changes_fd,faults_fd;
    bool incremental;
    struct frame_process *processes[FRAME_PROCESS_BUCKETS];
    struct frame_process *jobs[LCO_MAPPING_SLOTS],*sorted[LCO_MAPPING_SLOTS];
    unsigned jobs_count;
    uint64_t next_batch,rate_ppm,rate_at,batches,scan_cpu_ns,lines_skipped,full_passes,audit_yields;
    bool started,rate_dirty;
    struct frame_scan scan;
    char *line;size_t line_size;
    uint64_t next_audit,last_faults,map_reads,map_skips;
    struct ring_buffer *ring;
    struct frame_object *objects;
    struct frame_object *object_index[FRAME_OBJECT_BUCKETS];
    uint64_t next_scan, errors, missed, scans;
    unsigned generation, hooks, libraries;
    bool available;
} frames;

static bool decimal_name(const char *s)
{
    if (!*s) return false;
    for (;*s;s++) if (*s<'0' || *s>'9') return false;
    return true;
}

static struct frame_object *frame_object(dev_t dev, ino_t ino, bool create)
{
    uint64_t key=(uint64_t)ino^((uint64_t)dev*0x9e3779b97f4a7c15ULL);
    key^=key>>33;
    unsigned bucket=key&(FRAME_OBJECT_BUCKETS-1);
    struct frame_object *o;
    for (o=frames.object_index[bucket];o;o=o->hash_next) if (o->dev==dev && o->ino==ino) return o;
    if (!create) return NULL;
    o=calloc(1,sizeof(*o));
    if (!o) { frames.errors++;return NULL; }
    o->dev=dev; o->ino=ino; o->seen=frames.generation;
    o->hash_next=frames.object_index[bucket];frames.object_index[bucket]=o;
    o->next=frames.objects; frames.objects=o;frames.libraries++;
    return o;
}

static void frame_object_unindex(struct frame_object *o)
{
    uint64_t key=(uint64_t)o->ino^((uint64_t)o->dev*0x9e3779b97f4a7c15ULL);
    key^=key>>33;
    struct frame_object **p=&frames.object_index[key&(FRAME_OBJECT_BUCKETS-1)];
    while (*p && *p!=o) p=&(*p)->hash_next;
    if (*p) *p=o->hash_next;
}

static void frame_attach(struct frame_object *o, int fd, uint64_t offset, unsigned kind, bool ret)
{
    for (struct frame_link *l=o->links;l;l=l->next) if (l->offset==offset && l->ret==ret && l->kind==kind) return;
    char path[64];snprintf(path,sizeof(path),"/proc/self/fd/%d",fd);
    struct frame_link *l=calloc(1,sizeof(*l));
    if (!l) { frames.errors++;return; }
    LIBBPF_OPTS(bpf_uprobe_opts,opts,.retprobe=ret,.bpf_cookie=kind);
    struct bpf_program *program=(kind && kind!=LCO_FRAME_OPENVR) ?
                                (ret ? frames.leave : frames.enter) : frames.present;
    l->link=bpf_program__attach_uprobe_opts(program,-1,path,offset,&opts);
    if (!l->link || libbpf_get_error(l->link)) { frames.errors++; free(l);return; }
    l->offset=offset; l->ret=ret;l->kind=kind;l->next=o->links;o->links=l;frames.hooks++;
}

static const struct { const char *name;unsigned kind; } frame_symbols[]={
    {"vkQueuePresentKHR",0},{"xrEndFrame",0},{"eglSwapBuffers",0},
    {"eglSwapBuffersWithDamageKHR",0},{"eglSwapBuffersWithDamageEXT",0},{"glXSwapBuffers",0},
    {"eglGetProcAddress",1},{"glXGetProcAddress",1},{"glXGetProcAddressARB",1},
    {"vkGetDeviceProcAddr",2},{"vkGetInstanceProcAddr",2},{"xrGetInstanceProcAddr",3},
    {"VR_GetGenericInterface",4},{"VRClientCoreFactory",LCO_RESOLVE_OPENVR_FACTORY}
};

static void frame_elf(struct frame_object *o, int fd)
{
    if (o->scanned) return;
    o->scanned=true;
    if (elf_version(EV_CURRENT)==EV_NONE) { frames.errors++;return; }
    Elf *elf=elf_begin(fd,ELF_C_READ,NULL);
    if (!elf) { frames.errors++;return; }
    GElf_Ehdr header;
    if (!gelf_getehdr(elf,&header) || header.e_ident[EI_DATA]!=ELFDATA2LSB) goto out;
    Elf_Scn *section=NULL;
    while ((section=elf_nextscn(elf,section))) {
        GElf_Shdr sh;
        if (!gelf_getshdr(section,&sh) || sh.sh_type!=SHT_DYNSYM || !sh.sh_entsize) continue;
        Elf_Data *data=NULL;
        while ((data=elf_getdata(section,data))) {
            for (size_t i=0;i<data->d_size/sh.sh_entsize;i++) {
                GElf_Sym symbol;
                if (i>INT_MAX || !gelf_getsym(data,(int)i,&symbol) ||
                    GELF_ST_TYPE(symbol.st_info)!=STT_FUNC || symbol.st_shndx==SHN_UNDEF ||
                    symbol.st_shndx>=SHN_LORESERVE) continue;
                const char *name=elf_strptr(elf,sh.sh_link,symbol.st_name);
                if (!name) continue;
                for (unsigned k=0;k<sizeof(frame_symbols)/sizeof(frame_symbols[0]);k++) {
                    if (strcmp(name,frame_symbols[k].name)) continue;
                    /* Compatibility-mode argument registers differ. Direct
                     * 32-bit presentation entry probes need no arguments. */
                    if (frame_symbols[k].kind && header.e_ident[EI_CLASS]!=ELFCLASS64) continue;
#ifdef __x86_64__
                    if (frame_symbols[k].kind && header.e_machine!=EM_X86_64) continue;
#elif defined(__aarch64__)
                    if (frame_symbols[k].kind && header.e_machine!=EM_AARCH64) continue;
#endif
                    GElf_Shdr target;
                    Elf_Scn *scn=elf_getscn(elf,symbol.st_shndx);
                    if (!scn || !gelf_getshdr(scn,&target) || !(target.sh_flags&SHF_EXECINSTR) ||
                        symbol.st_value<target.sh_addr || symbol.st_value-target.sh_addr>=target.sh_size) continue;
                    uint64_t offset=target.sh_offset+symbol.st_value-target.sh_addr;
                    frame_attach(o,fd,offset,frame_symbols[k].kind,false);
                    if (frame_symbols[k].kind) frame_attach(o,fd,offset,frame_symbols[k].kind,true);
                }
            }
        }
    }
out:
    elf_end(elf);
}

static bool frame_library(const char *path)
{
    const char *name=strrchr(path,'/');name=name ? name+1 : path;
    const char *prefixes[]={"libvulkan.so","libEGL.so","libGLX.so","libGL.so",
                            "libopenxr_loader.so","libEGL_nvidia.so","libGLX_nvidia.so",
                            "libopenvr_api.so","vrclient.so","vrclient_x64.so","libxrizer.so"};
    for (unsigned i=0;i<sizeof(prefixes)/sizeof(prefixes[0]);i++)
        if (!strncmp(name,prefixes[i],strlen(prefixes[i])) &&
            (!name[strlen(prefixes[i])] || name[strlen(prefixes[i])]=='.')) return true;
    return false;
}

static int frame_mapped_file(unsigned pid, const char *name, unsigned long begin,
                             unsigned long end, dev_t dev, ino_t ino)
{
    char path[PATH_MAX];int n=snprintf(path,sizeof(path),"/proc/%u/root%s",pid,name);
    int fd=n>0 && n<(int)sizeof(path) ? open(path,O_RDONLY|O_CLOEXEC|O_NONBLOCK) : -1;
    struct stat st;
    if (fd>=0 && (!fstat(fd,&st) && S_ISREG(st.st_mode) && st.st_dev==dev && st.st_ino==ino)) return fd;
    if (fd>=0) close(fd);
    snprintf(path,sizeof(path),"/proc/%u/map_files/%lx-%lx",pid,begin,end);
    fd=open(path,O_RDONLY|O_CLOEXEC|O_NONBLOCK);
    if (fd>=0 && (!fstat(fd,&st) && S_ISREG(st.st_mode) && st.st_dev==dev && st.st_ino==ino)) return fd;
    if (fd>=0) close(fd);
    return -1;
}

static void frame_refs_free(struct frame_ref *r)
{ while (r) { struct frame_ref *next=r->next;if (r->object->references) r->object->references--;free(r);r=next; } }

static bool frame_ref_add(struct frame_ref **refs, struct frame_object *o)
{
    if (!refs) return true;
    for (struct frame_ref *r=*refs;r;r=r->next) if (r->object==o) return true;
    struct frame_ref *r=malloc(sizeof(*r));
    if (!r) { frames.errors++;return false; }
    o->references++;
    *r=(struct frame_ref){.object=o,.next=*refs};*refs=r;return true;
}

/* Only reject a fully recognizable permission token. Unusual input retains
 * the original parser, including its numeric validation and accepted syntax. */
static bool frame_nonexec(const char *line)
{
    const unsigned char *p=(const unsigned char *)line;
    while (isspace(*p)) p++;
    if (!isxdigit(*p)) return false;
    while (isxdigit(*p)) p++;
    if (*p++!='-') return false;
    if (!isxdigit(*p)) return false;
    while (isxdigit(*p)) p++;
    if (!isspace(*p)) return false;
    while (isspace(*p)) p++;
    const unsigned char *start=p;
    while (*p && !isspace(*p) && p-start<=4) p++;
    return p-start==4 && !memchr(start,'x',4);
}

static bool frame_map_line(unsigned pid, char *line, uint64_t address, unsigned kind,
                            struct frame_ref **refs, bool *stop)
{
    if (frame_nonexec(line)) { frames.lines_skipped++;return true; }
    unsigned long begin,end;unsigned long long offset,ino;unsigned major_no,minor_no;
    int pos=0;char perms[5];
    if (sscanf(line,"%lx-%lx %4s %llx %x:%x %llu %n",&begin,&end,perms,&offset,
               &major_no,&minor_no,&ino,&pos)!=7 || !ino || !strchr(perms,'x')) return true;
    dev_t dev=makedev(major_no,minor_no);
    struct frame_object *o=frame_object(dev,(ino_t)ino,false);
    if (o) {
        o->seen=frames.generation;
        if (!frame_ref_add(refs,o)) { *stop=true;return false; }
    }
    char *name=line+pos;name[strcspn(name,"\n")]=0;
    if (*name!='/') return true;
    bool match=address && address>=begin && address<end;
    if (address && !match) return true;
    if (!address && o && o->scanned) return true;
    if (!match && !frame_library(name)) return true;
    int fd=frame_mapped_file(pid,name,begin,end,dev,(ino_t)ino);
    if (fd<0) { frames.missed++;return false; }
    if (!o) o=frame_object(dev,(ino_t)ino,true);
    bool ok=o!=NULL;
    if (o) {
        if (match) {
            frame_attach(o,fd,offset+address-begin,kind,kind==LCO_FRAME_OPENVR);
            if (kind==LCO_RESOLVE_OPENVR_MEMBER)
                frame_attach(o,fd,offset+address-begin,kind,true);
        } else frame_elf(o,fd);
        if (!frame_ref_add(refs,o)) ok=false;
    }
    close(fd);
    if (match) *stop=true;
    return ok;
}

static bool frame_maps(unsigned pid, uint64_t address, unsigned kind, struct frame_ref **refs)
{
    char path[64];snprintf(path,sizeof(path),"/proc/%u/maps",pid);
    FILE *f=fopen(path,"re");if (!f) return false;
    frames.map_reads++;
    bool ok=true,stop=false;
    char *line=NULL;size_t size=0;
    while (getline(&line,&size,f)>0) {
        if (!frame_map_line(pid,line,address,kind,refs,&stop)) ok=false;
        if (stop) break;
    }
    if (ferror(f)) ok=false;
    free(line);fclose(f);return ok;
}

static bool frame_start_ticks(unsigned pid, uint64_t *start)
{
    char path[64],line[4096];snprintf(path,sizeof(path),"/proc/%u/stat",pid);
    FILE *f=fopen(path,"re");if (!f) return false;
    bool ok=fgets(line,sizeof(line),f)!=NULL;fclose(f);if (!ok) return false;
    char *p=strrchr(line,')');if (!p) return false;
    p+=2;
    for (unsigned field=3;field<22;field++) { p=strchr(p,' ');if (!p) return false;p++; }
    char *end;errno=0;*start=strtoull(p,&end,10);
    return end!=p && !errno;
}

static struct frame_process *frame_process(unsigned pid, bool create)
{
    unsigned bucket=pid%FRAME_PROCESS_BUCKETS;
    struct frame_process *p=frames.processes[bucket];
    for (;p;p=p->next) if (p->pid==pid) return p;
    if (!create || frames.process_count>=LCO_MAPPING_SLOTS) return NULL;
    p=calloc(1,sizeof(*p));if (!p) return NULL;
    p->pid=pid;p->force=true;p->next=frames.processes[bucket];
    frames.processes[bucket]=p;frames.process_count++;return p;
}

static bool frame_native_process(unsigned pid)
{
    char path[64];snprintf(path,sizeof(path),"/proc/%u/exe",pid);
    int fd=open(path,O_RDONLY|O_CLOEXEC|O_NONBLOCK);
    if (fd<0) return false;
    Elf64_Ehdr h={0};ssize_t n=read(fd,&h,sizeof(h));close(fd);
    if (n!=(ssize_t)sizeof(h) || memcmp(h.e_ident,ELFMAG,SELFMAG) ||
        h.e_ident[EI_CLASS]!=ELFCLASS64 || h.e_ident[EI_DATA]!=ELFDATA2LSB) return false;
#ifdef __x86_64__
    return h.e_machine==EM_X86_64;
#elif defined(__aarch64__)
    return h.e_machine==EM_AARCH64;
#else
    return false;
#endif
}

static bool frame_process_alive(unsigned pid, uint64_t start)
{
    uint64_t ticks;
    long hz=sysconf(_SC_CLK_TCK);
    if (hz<=0 || !frame_start_ticks(pid,&ticks)) return false;
    uint64_t expected=start/1000000000ULL*(uint64_t)hz+
                       start%1000000000ULL*(uint64_t)hz/1000000000ULL;
    return ticks==expected;
}

static void frame_queue(struct frame_process *p,uint64_t deadline,bool force);

static int frame_resolved_event(void *ctx, void *data, size_t size)
{
    (void)ctx;
    if (size!=sizeof(struct lco_resolved_frame)) return 0;
    struct lco_resolved_frame event;memcpy(&event,data,sizeof(event));
    if (event.kind!=0 && event.kind!=LCO_FRAME_OPENVR && event.kind!=LCO_RESOLVE_OPENVR_MEMBER) return 0;
    if (frame_process_alive(event.pid,event.start)) {
        frame_maps(event.pid,event.address,event.kind,NULL);
        struct frame_process *p=frame_process(event.pid,false);
        if (p) { p->force_count++;frame_queue(p,monotonic_ns(),true); }
    }
    return 0;
}

static void frame_prune_changes(void)
{
    if (!frames.incremental) return;
    /* Collect before deleting. Deleting the iterator key can restart a BPF
     * hash walk and repeatedly visit the same live process. */
    uint32_t *keys=malloc(LCO_MAPPING_SLOTS*sizeof(*keys));
    if (!keys) return;
    uint32_t key,next;unsigned n=0;
    bool first=true;
    while (n<LCO_MAPPING_SLOTS && !bpf_map_get_next_key(frames.changes_fd,first ? NULL : &key,&next)) {
        keys[n++]=next;key=next;first=false;
    }
    for (unsigned i=0;i<n;i++) {
        struct frame_process *p=frame_process(keys[i],false);
        if (!p || p->seen!=frames.generation) bpf_map_delete_elem(frames.changes_fd,&keys[i]);
    }
    free(keys);
}

/* Heap entries own no references; process records own jobs and object refs. */
static bool frame_job_before(const struct frame_process *a,const struct frame_process *b)
{ return a->deadline<b->deadline || (a->deadline==b->deadline && a->pid<b->pid); }

static void frame_job_swap(unsigned a,unsigned b)
{
    struct frame_process *p=frames.jobs[a];frames.jobs[a]=frames.jobs[b];frames.jobs[b]=p;
    frames.jobs[a]->heap_index=a+1;frames.jobs[b]->heap_index=b+1;
}
static void frame_job_fix(unsigned at)
{
    while (at && frame_job_before(frames.jobs[at],frames.jobs[(at-1)/2])) {
        unsigned parent=(at-1)/2;frame_job_swap(at,parent);at=parent;
    }
    for (;;) {
        unsigned left=at*2+1;
        if (left>=frames.jobs_count) break;
        unsigned best=left,right=left+1;
        if (right<frames.jobs_count && frame_job_before(frames.jobs[right],frames.jobs[left])) best=right;
        if (!frame_job_before(frames.jobs[best],frames.jobs[at])) break;
        frame_job_swap(at,best);at=best;
    }
}
static void frame_job_remove(struct frame_process *p)
{
    if (!p->heap_index) return;
    unsigned at=p->heap_index-1,last=--frames.jobs_count;p->heap_index=0;
    if (at!=last) { frames.jobs[at]=frames.jobs[last];frames.jobs[at]->heap_index=at+1;frame_job_fix(at); }
}
static void frame_queue(struct frame_process *p,uint64_t deadline,bool force)
{
    if (force) { p->force=true;frames.rate_dirty=true;frames.next_batch=0; }
    if (frames.scan.process==p) {
        if (deadline<p->deadline) p->deadline=deadline;
        if (force) frames.scan.routine=false;
        return;
    }
    if (p->heap_index) {
        if (deadline<p->deadline) { p->deadline=deadline;frame_job_fix(p->heap_index-1); }
        return;
    }
    /* At most one job per tracked process, with one process possibly active. */
    if (frames.jobs_count>=LCO_MAPPING_SLOTS) { frames.errors++;p->force=true;return; }
    p->deadline=deadline;
    unsigned at=frames.jobs_count++;frames.jobs[at]=p;p->heap_index=at+1;
    frame_job_fix(at);
}

static bool frame_stamp_equal(const struct lco_mapping_stamp *a,const struct lco_mapping_stamp *b)
{ return a->start==b->start && a->exec==b->exec && a->sequence==b->sequence; }

static bool frame_identity(unsigned pid,uint64_t *ticks,struct lco_mapping_stamp *stamp,
                            bool *known,bool *absent)
{
    *known=false;*absent=false;*stamp=(struct lco_mapping_stamp){0};
    if (!frame_start_ticks(pid,ticks)) return false;
    if (!frames.incremental) return true;
    int result=bpf_map_lookup_elem(frames.changes_fd,&pid,stamp);
    *known=!result;*absent=result && errno==ENOENT;
    if (*known) {
        long hz=sysconf(_SC_CLK_TCK);
        uint64_t start=hz>0 ? stamp->start/1000000000ULL*(uint64_t)hz+
                              stamp->start%1000000000ULL*(uint64_t)hz/1000000000ULL : ~*ticks;
        *known=start==*ticks;
    }
    return true;
}

static uint64_t frame_cpu_ns(void)
{
    struct timespec t;
    if (clock_gettime(CLOCK_THREAD_CPUTIME_ID,&t)) return 0;
    return (uint64_t)t.tv_sec*1000000000ULL+t.tv_nsec;
}

static void frame_refs_merge(struct frame_ref **to,struct frame_ref **from)
{
    while (*from) {
        struct frame_ref *r=*from;*from=r->next;
        bool duplicate=false;
        for (struct frame_ref *p=*to;p;p=p->next) if (p->object==r->object) { duplicate=true;break; }
        if (duplicate) { if (r->object->references) r->object->references--;free(r); }
        else { r->next=*to;*to=r; }
    }
}

static void frame_scan_abort(void)
{
    if (frames.scan.file) fclose(frames.scan.file);
    frame_refs_free(frames.scan.refs);
    frames.scan=(struct frame_scan){0};
}

/* A completed finite pass can discover new objects even when mapping activity
 * continues. Only a stable pass replaces old refs; changed/error passes merge
 * their discoveries and retry at the existing five-second discovery cadence. */
static void frame_scan_finish(bool success)
{
    struct frame_scan *s=&frames.scan;
    struct frame_process *p=s->process;
    if (!p) return;
    if (s->file) { fclose(s->file);s->file=NULL; }
    uint64_t ticks=0;
    struct lco_mapping_stamp stamp={0};bool known=false,absent=false;
    bool identity=(success || s->refs) && frame_identity(p->pid,&ticks,&stamp,&known,&absent);
    bool same=identity && ticks==s->ticks;
    bool stable=same && frame_stamp_equal(&stamp,&s->stamp) &&
                known==s->known && absent==s->absent && p->force_count==s->force_count;
    uint64_t now=monotonic_ns();
    bool routine=s->routine;
    uint64_t old_due=p->audit_due;
    if (success && stable) {
        frame_refs_free(p->refs);p->refs=s->refs;s->refs=NULL;
        p->stamp=stamp;p->start_ticks=ticks;p->force=false;
        /* Full audits also recover from missed/unusual mapping arrangements.
         * Keep the original successful-pass executable ABI validation. */
        p->native_abi=frame_native_process(p->pid);
        p->audit_due=(routine && old_due>now ? old_due : now)+FRAME_AUDIT_INTERVAL;
    } else {
        if (same && (!known || !s->known || stamp.exec==s->stamp.exec))
            frame_refs_merge(&p->refs,&s->refs);
        p->force=true;
    }
    uint64_t cpu=frame_cpu_ns();
    if (s->phase_cpu_ns && cpu>=s->phase_cpu_ns) s->cpu_ns+=cpu-s->phase_cpu_ns;
    uint64_t cost=s->cpu_ns;
    if (cost) {
        if (cost>1000000000ULL) cost=1000000000ULL;
        p->cost_ns=p->cost_ns ? (p->cost_ns*3+cost)/4 : cost;
    }
    frame_scan_abort();
    /* Failed/changing passes retry at the next census. Queuing them as
     * immediately runnable jobs would create a busy retry loop on kthreads. */
    if (!p->force) frame_queue(p,p->audit_due,false);
    if (!routine && (!frames.jobs_count || frames.jobs[0]->deadline>now)) frames.rate_dirty=true;
}

static void frame_scan_start(struct frame_process *p)
{
    frames.scan=(struct frame_scan){.process=p,.ok=true,.routine=!p->force,
                                   .force_count=p->force_count,.phase_cpu_ns=frame_cpu_ns()};
    struct frame_scan *s=&frames.scan;
    bool identity=frame_identity(p->pid,&s->ticks,&s->stamp,&s->known,&s->absent);
    if (!identity) { s->ok=false;frame_scan_finish(false);return; }
    /* An exec generation change invalidates both old mapping refs and the ABI
     * classification, including a 64-bit program replaced by a 32-bit one. */
    if (p->start_ticks!=s->ticks || (s->known && p->stamp.exec!=s->stamp.exec))
        p->native_abi=false;
    if (!frames.incremental || !p->native_abi || (!s->known && !s->absent)) {
        s->ok=frame_maps(p->pid,0,0,&s->refs);
        frames.full_passes++;
        frame_scan_finish(s->ok);
        return;
    }
    char path[64];snprintf(path,sizeof(path),"/proc/%u/maps",p->pid);
    s->file=fopen(path,"re");
    if (!s->file) { s->ok=false;frame_scan_finish(false);return; }
    frames.map_reads++;
}

static int frame_deadline_compare(const void *a,const void *b)
{
    const struct frame_process *x=*(struct frame_process * const *)a;
    const struct frame_process *y=*(struct frame_process * const *)b;
    return x->deadline<y->deadline ? -1 : x->deadline>y->deadline ? 1 :
           x->pid<y->pid ? -1 : x->pid>y->pid;
}

/* Prefix demand / remaining time is the rate needed for each deadline.
 * This avoids dividing ALL rolling-audit work by the earliest one-process
 * deadline, which would create an unnecessary maintenance burst. */
static void frame_rate(uint64_t now)
{
    unsigned n=frames.jobs_count;
    memcpy(frames.sorted,frames.jobs,n*sizeof(*frames.jobs));
    if (frames.scan.process && n<LCO_MAPPING_SLOTS) frames.sorted[n++]=frames.scan.process;
    qsort(frames.sorted,n,sizeof(*frames.sorted),frame_deadline_compare);
    uint64_t work=0,rate=0;
    for (unsigned i=0;i<n;i++) {
        struct frame_process *p=frames.sorted[i];
        uint64_t estimate=p->cost_ns ? p->cost_ns : 200000;
        if (frames.scan.process==p) estimate=estimate>frames.scan.cpu_ns ? estimate-frames.scan.cpu_ns : FRAME_BATCH_NS;
        if (estimate>1000000000ULL) estimate=1000000000ULL;
        work+=estimate;
        uint64_t left=p->deadline>now ? p->deadline-now : 1;
        uint64_t demand=work*1000000ULL/left;
        if (demand>rate) rate=demand;
    }
    frames.rate_ppm=rate>1000000 ? 1000000 : rate ? rate : 1;
    frames.rate_dirty=false;frames.rate_at=now;
}

/* One cursor, bounded batches, no processing in scheduler callbacks. */
static void frame_jobs_run(void)
{
    uint64_t start=monotonic_ns(),budget_end=start+FRAME_BATCH_NS;
    if (frames.rate_dirty || start>=frames.rate_at+1000000000ULL) frame_rate(start);
    uint64_t cpu_start=frame_cpu_ns();
    bool did_work=false;
    for (;;) {
        struct frame_scan *s=&frames.scan;
        if (s->process && s->routine && frames.jobs_count &&
            frames.jobs[0]->deadline<s->process->deadline) {
            /* Give changed/new processes priority over maintenance. There is
             * still only one retained cursor. Keep discoveries and old refs;
             * the interrupted audit restarts under its original deadline. */
            struct frame_process *p=s->process;
            frame_refs_merge(&p->refs,&s->refs);
            frame_scan_abort();frame_queue(p,p->deadline,false);
            frames.audit_yields++;
            continue;
        }
        if (!s->process) {
            if (!frames.jobs_count) break;
            struct frame_process *p=frames.jobs[0];
            if (!p->force && p->deadline>monotonic_ns()+FRAME_AUDIT_INTERVAL) break;
            frame_job_remove(p);
            frame_scan_start(p);
            did_work=true;
            /* Synchronous compatibility/startup passes finish inside start. */
            if (!frames.scan.process) {
                if (monotonic_ns()>=budget_end) break;
                continue;
            }
        }
        s=&frames.scan;
        if (!s->phase_cpu_ns) s->phase_cpu_ns=frame_cpu_ns();
        /* An open procfs cursor must not retain an exited/reused task's mm. */
        uint64_t ticks=0;struct lco_mapping_stamp stamp={0};bool known=false,absent=false;
        if (!frame_identity(s->process->pid,&ticks,&stamp,&known,&absent) || ticks!=s->ticks ||
            (known && s->known && stamp.exec!=s->stamp.exec)) {
            frame_scan_finish(false);continue;
        }
        unsigned lines=0;bool done=false;
        ssize_t length;
        while ((length=getline(&frames.line,&frames.line_size,s->file))>0) {
            bool stop=false;
            if (!frame_map_line(s->process->pid,frames.line,0,0,&s->refs,&stop)) s->ok=false;
            did_work=true;
            if (stop) { done=true;break; }
            if (!(++lines&31) && monotonic_ns()>=budget_end) break;
        }
        if (feof(s->file)) done=true;
        if (ferror(s->file)) { s->ok=false;done=true; }
        if (length<0 && !feof(s->file) && !ferror(s->file)) { s->ok=false;done=true; }
        if (done) frame_scan_finish(s->ok);
        else {
            uint64_t cpu=frame_cpu_ns();
            if (cpu>=s->phase_cpu_ns) s->cpu_ns+=cpu-s->phase_cpu_ns;
            s->phase_cpu_ns=0;
        }
        if (monotonic_ns()>=budget_end) break;
    }
    uint64_t cpu_end=frame_cpu_ns(),now=monotonic_ns();
    uint64_t used=cpu_end>=cpu_start ? cpu_end-cpu_start : FRAME_BATCH_NS;
    frames.scan_cpu_ns+=used;
    if (did_work) frames.batches++;
    if (frames.rate_dirty || now>=frames.rate_at+1000000000ULL)
        frame_rate(now);
    if (!did_work) {
        frames.next_batch=now+1000000000ULL;
        if (frames.jobs_count && !frames.jobs[0]->force &&
            frames.jobs[0]->deadline>now+FRAME_AUDIT_INTERVAL &&
            frames.jobs[0]->deadline-FRAME_AUDIT_INTERVAL<frames.next_batch)
            frames.next_batch=frames.jobs[0]->deadline-FRAME_AUDIT_INTERVAL;
        return;
    }
    uint64_t spacing_work=used ? used : FRAME_BATCH_NS;
    if (spacing_work>1000000000ULL) spacing_work=1000000000ULL;
    uint64_t spacing=spacing_work*1000000ULL/frames.rate_ppm;
    /* Budget is CPU time; execution already consumed some wall time. */
    frames.next_batch=spacing>now-start ? now+(spacing-(now-start)) : now;
    if (frames.next_batch>now+1000000000ULL) frames.next_batch=now+1000000000ULL;
}

static void frame_collect(void)
{
    for (unsigned i=0;i<FRAME_PROCESS_BUCKETS;i++) {
        struct frame_process **next=&frames.processes[i];
        while (*next) {
            struct frame_process *p=*next;
            if (p->seen==frames.generation) { next=&p->next;continue; }
            if (frames.scan.process==p) frame_scan_abort();
            frame_job_remove(p);
            *next=p->next;frame_refs_free(p->refs);free(p);frames.process_count--;
        }
    }
    struct frame_object **next=&frames.objects;
    while (*next) {
        struct frame_object *o=*next;
        if (o->persistent || o->references || frames.generation-o->seen<2) { next=&o->next;continue; }
        while (o->links) {
            struct frame_link *old=o->links;o->links=old->next;bpf_link__destroy(old->link);free(old);frames.hooks--;
        }
        *next=o->next;frame_object_unindex(o);free(o);frames.libraries--;
    }
}

static void frame_discover(void)
{
    if (!frames.available) return;
    ring_buffer__consume(frames.ring);
    uint64_t now=monotonic_ns();
    bool initial=!frames.started;
    if (now>=frames.next_scan) {
        frames.next_scan=now+FRAME_SCAN_INTERVAL;
        uint32_t zero=0;uint64_t faults=0;
        bool recover=!frames.incremental;
        if (frames.incremental && (bpf_map_lookup_elem(frames.faults_fd,&zero,&faults) ||
                                  faults!=frames.last_faults)) recover=true;
        frames.last_faults=faults;
        DIR *proc=opendir("/proc");
        if (!proc) { frames.errors++;return; }
        frames.generation++;frames.scans++;
        bool complete=false;
        for (;;) {
            errno=0;struct dirent *entry=readdir(proc);
            if (!entry) { complete=!errno;break; }
            if (!decimal_name(entry->d_name)) continue;
            unsigned pid=(unsigned)strtoul(entry->d_name,NULL,10);
            struct frame_process *p=frame_process(pid,true);
            uint64_t ticks=0;struct lco_mapping_stamp stamp={0};bool known=false,absent=false;
            bool identity=frame_identity(pid,&ticks,&stamp,&known,&absent);
            bool changed=initial || recover || !p || p->force || !p->native_abi || !identity ||
                         (!known && !absent) || p->start_ticks!=ticks || !frame_stamp_equal(&p->stamp,&stamp);
            if (p) {
                p->seen=frames.generation;
                if (changed) frame_queue(p,now,true);
                else { frames.map_skips++;if (!p->heap_index && frames.scan.process!=p) frame_queue(p,p->audit_due,false); }
            } else {
                /* Preserve discovery beyond the process-cache capacity. */
                frame_maps(pid,0,0,NULL);
            }
        }
        closedir(proc);
        if (complete) { frame_collect();if (recover || now>=frames.next_audit) { frame_prune_changes();frames.next_audit=now+FRAME_AUDIT_INTERVAL; } }
        else frames.errors++;
        frames.rate_dirty=true;
        frames.started=true;
    }
    /* Initial/changed jobs are due now and drain promptly. They still return
     * between batches so stop requests and health reporting stay responsive. */
    if (initial || now>=frames.next_batch || frames.rate_dirty) frame_jobs_run();
}

/* Optional notifications are all-or-fallback. No dependency on tracefs for
 * scheduling or presentation probes. A full audit remains periodic even when
 * notifications are available, covering unusual shared-mm arrangements. */
static const char *mapping_syscalls[]={"mmap","munmap","mremap","mprotect",
                                      "pkey_mprotect","shmat","shmdt","remap_file_pages","mmap2"};
static bool trace_event_exists(const char *group,const char *name)
{
    const char *roots[]={"/sys/kernel/tracing","/sys/kernel/debug/tracing"};
    char path[PATH_MAX];
    for (unsigned i=0;i<2;i++) {
        snprintf(path,sizeof(path),"%s/events/%s/%s/id",roots[i],group,name);
        if (!access(path,R_OK)) return true;
    }
    return false;
}

static void frame_prepare(struct bpf_object *obj)
{
    struct bpf_program *exit=bpf_object__find_program_by_name(obj,"lco_mapping_exit");
    struct bpf_program *exec=bpf_object__find_program_by_name(obj,"lco_mapping_exec");
    bool available=exit && exec && trace_event_exists("sched","sched_process_exec");
    for (unsigned i=0;i<4;i++) {
        char name[64];snprintf(name,sizeof(name),"sys_exit_%s",mapping_syscalls[i]);
        if (!trace_event_exists("syscalls",name)) available=false;
    }
    if (exit) bpf_program__set_autoload(exit,available);
    if (exec) bpf_program__set_autoload(exec,available);
    frames.incremental=available;
}

static void frame_changes_close(void)
{
    for (unsigned i=0;i<frames.change_count;i++) bpf_link__destroy(frames.changes[i]);
    frames.change_count=0;frames.incremental=false;
}

static void frame_changes_init(struct bpf_object *obj)
{
    if (!frames.incremental) return;
    frames.changes_fd=bpf_object__find_map_fd_by_name(obj,"mapping_changes");
    frames.faults_fd=bpf_object__find_map_fd_by_name(obj,"mapping_faults");
    if (frames.changes_fd<0 || frames.faults_fd<0) { frame_changes_close();return; }
    struct bpf_program *exit=bpf_object__find_program_by_name(obj,"lco_mapping_exit");
    struct bpf_program *exec=bpf_object__find_program_by_name(obj,"lco_mapping_exec");
    for (unsigned i=0;i<sizeof(mapping_syscalls)/sizeof(*mapping_syscalls)+1;i++) {
        char name[64];const char *group;
        struct bpf_program *program;
        if (i<sizeof(mapping_syscalls)/sizeof(*mapping_syscalls)) {
            snprintf(name,sizeof(name),"sys_exit_%s",mapping_syscalls[i]);group="syscalls";program=exit;
            if (!trace_event_exists(group,name)) continue;
        } else { snprintf(name,sizeof(name),"sched_process_exec");group="sched";program=exec; }
        struct bpf_link *link=bpf_program__attach_tracepoint(program,group,name);
        if (!link || libbpf_get_error(link)) { frame_changes_close();return; }
        frames.changes[frames.change_count++]=link;
    }
}

static void frame_init(struct bpf_object *obj)
{
    frames.present=bpf_object__find_program_by_name(obj,"lco_frame_present");
    frames.enter=bpf_object__find_program_by_name(obj,"lco_frame_resolve_enter");
    frames.leave=bpf_object__find_program_by_name(obj,"lco_frame_resolve_exit");
    int fd=bpf_object__find_map_fd_by_name(obj,"frame_resolved");
    if (fd<0 || !frames.present || !frames.enter || !frames.leave) { frames.errors++;return; }
    frames.ring=ring_buffer__new(fd,frame_resolved_event,NULL,NULL);
    if (!frames.ring) { frames.errors++;return; }
    frames.available=true;
    frame_changes_init(obj);
    /* Arm installed system entry points before a new game maps them. procfs
     * discovery additionally covers private runtimes and container libraries. */
    const char *roots[]={"/usr/lib/","/usr/lib64/","/usr/lib/*-linux-gnu/","/lib/*-linux-gnu/"};
    const char *names[]={"libvulkan.so*","libEGL.so*","libGLX.so*","libGL.so*",
                         "libopenxr_loader.so*","libEGL_nvidia.so*","libGLX_nvidia.so*",
                         "libopenvr_api.so*","vrclient.so*","vrclient_x64.so*","libxrizer.so*"};
    for (unsigned i=0;i<sizeof(roots)/sizeof(roots[0]);i++)
        for (unsigned j=0;j<sizeof(names)/sizeof(names[0]);j++) {
            char pattern[PATH_MAX];snprintf(pattern,sizeof(pattern),"%s%s",roots[i],names[j]);
            glob_t paths={0};
            if (!glob(pattern,0,NULL,&paths)) for (size_t n=0;n<paths.gl_pathc;n++) {
                int file=open(paths.gl_pathv[n],O_RDONLY|O_CLOEXEC|O_NONBLOCK);
                if (file<0) continue;
                struct stat st;
                if (!fstat(file,&st) && S_ISREG(st.st_mode)) {
                    struct frame_object *o=frame_object(st.st_dev,st.st_ino,true);
                    if (o) { o->persistent=true;frame_elf(o,file); }
                }
                close(file);
            }
            globfree(&paths);
        }
}

static void frame_close(void)
{
    frame_changes_close();
    frame_scan_abort();frames.jobs_count=0;
    free(frames.line);frames.line=NULL;frames.line_size=0;
    for (unsigned i=0;i<FRAME_PROCESS_BUCKETS;i++) while (frames.processes[i]) {
        struct frame_process *p=frames.processes[i];frames.processes[i]=p->next;
        frame_refs_free(p->refs);free(p);
    }
    while (frames.objects) {
        struct frame_object *o=frames.objects;frames.objects=o->next;
        while (o->links) { struct frame_link *l=o->links;o->links=l->next;bpf_link__destroy(l->link);free(l); }
        free(o);
    }
    ring_buffer__free(frames.ring);
}

static void json_string(FILE *f, const char *s)
{
    fputc('"',f);
    for (const unsigned char *p=(const unsigned char *)s;*p;p++) {
        if (*p=='"' || *p=='\\') fprintf(f,"\\%c",*p);
        else if (*p<32 || *p>=127) fprintf(f,"\\u%04x",*p);
        else fputc(*p,f);
    }
    fputc('"',f);
}

static int notify(const char *message)
{
    const char *path=getenv("NOTIFY_SOCKET");
    if (!path || !*path) return 0;
    struct sockaddr_un address={.sun_family=AF_UNIX};
    size_t n=strlen(path);
    if (n>=sizeof(address.sun_path)) return -ENAMETOOLONG;
    memcpy(address.sun_path,path,n+1);
    if (path[0]=='@') address.sun_path[0]=0;
    int fd=socket(AF_UNIX,SOCK_DGRAM|SOCK_CLOEXEC,0);
    if (fd<0) return -errno;
    int result=sendto(fd,message,strlen(message),MSG_NOSIGNAL,
                      (struct sockaddr *)&address,offsetof(struct sockaddr_un,sun_path)+n+1);
    int saved=errno;
    close(fd);
    return result<0 ? -saved : 0;
}

static int map_fd(struct bpf_object *obj, const char *name)
{
    int fd=bpf_object__find_map_fd_by_name(obj,name);
    if (fd<0) fprintf(stderr,"Missing BPF map %s\n",name);
    return fd;
}

static int initialize_maps(struct bpf_object *obj, const char *path)
{
    FILE *f=fopen(path,"rb");
    if (!f) { perror(path); return -1; }
    struct lco_config cfg;
    struct lco_cpu cpu;
    struct lco_order row;
    int result=-1, config_fd=map_fd(obj,"settings_map"), topo_fd=map_fd(obj,"topology"), order_fd=map_fd(obj,"order");
    if (config_fd<0 || topo_fd<0 || order_fd<0) goto out;
    if (fread(&cfg,sizeof(cfg),1,f)!=1 || cfg.abi!=LCO_ABI || cfg.slots!=LCO_CPU_SLOTS || !cfg.count || cfg.count>LCO_CPU_SLOTS) {
        fprintf(stderr,"Topology ABI/CPU count does not match this build\n"); goto out;
    }
    uint32_t zero=0;
    if (bpf_map_update_elem(config_fd,&zero,&cfg,BPF_ANY)) { perror("config map"); goto out; }
    for (uint32_t i=0;i<LCO_CPU_SLOTS;i++) {
        if (fread(&cpu,sizeof(cpu),1,f)!=1) { fprintf(stderr,"Truncated topology\n"); goto out; }
        if (bpf_map_update_elem(topo_fd,&i,&cpu,BPF_ANY)) { perror("topology map"); goto out; }
    }
    for (uint32_t i=0;i<LCO_CPU_SLOTS;i++) {
        if (fread(&row,sizeof(row),1,f)!=1) { fprintf(stderr,"Truncated CPU ordering\n"); goto out; }
        for (uint32_t j=0;j<cfg.count;j++) {
            if (row.cpu[j]>=LCO_CPU_SLOTS) { fprintf(stderr,"Invalid CPU ordering\n"); goto out; }
        }
        if (bpf_map_update_elem(order_fd,&i,&row,BPF_ANY)) { perror("order map"); goto out; }
    }
    if (fgetc(f)!=EOF) { fprintf(stderr,"Unexpected data after topology\n"); goto out; }
#if LCO_VM
    if (vm_initialize(obj)) { fprintf(stderr,"VM configuration could not be initialized\n");goto out; }
#endif
    result=0;
out:
    fclose(f); return result;
}

static bool kernel_active(void)
{
    const char *paths[]={"/sys/kernel/sched_ext/root/ops","/sys/kernel/sched_ext/ops"};
    for (unsigned i=0;i<sizeof(paths)/sizeof(paths[0]);i++) {
        FILE *f=fopen(paths[i],"r");
        if (!f) continue;
        char name[128]={0};
        bool valid=fgets(name,sizeof(name),f)!=NULL;
        fclose(f);
        name[strcspn(name,"\r\n")]=0;
        if (valid && !strcmp(name,LCO_OPS_NAME)) return true;
    }
    return false;
}

static int snapshot(struct bpf_object *obj, const char *path, const char *state,
                    const char *reason, uint64_t started)
{
    int ncpus=libbpf_num_possible_cpus();
    if (ncpus<=0) return -1;
    struct lco_stats *percpu=calloc((size_t)ncpus,sizeof(*percpu));
    if (!percpu) return -1;
    struct lco_stats sum={0};
    uint32_t zero=0;
    int fd=map_fd(obj,"statistics");
    bool metrics_ok=fd>=0 && !bpf_map_lookup_elem(fd,&zero,percpu);
    if (metrics_ok) {
        for (int cpu=0;cpu<ncpus;cpu++) for (unsigned i=0;i<LCO_COUNTERS;i++) {
            if (i==LCO_WAIT_MAX) {
                if (percpu[cpu].v[i]>sum.v[i]) sum.v[i]=percpu[cpu].v[i];
            } else sum.v[i]+=percpu[cpu].v[i];
        }
    }
    free(percpu);
    char temp[PATH_MAX];
    if (snprintf(temp,sizeof(temp),"%s.%ld.tmp",path,(long)getpid())>=(int)sizeof(temp)) return -1;
    int out=open(temp,O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC|O_NOFOLLOW,0644);
    if (out<0) return -1;
    FILE *f=fdopen(out,"w");
    if (!f) { close(out); unlink(temp); return -1; }
    struct rusage usage={0}; getrusage(RUSAGE_SELF,&usage);
    uint64_t loader_us=(uint64_t)usage.ru_utime.tv_sec*1000000+usage.ru_utime.tv_usec+
                       (uint64_t)usage.ru_stime.tv_sec*1000000+usage.ru_stime.tv_usec;
    loader_us=loader_us>=loader_baseline_us ? loader_us-loader_baseline_us : 0;
    fprintf(f,"{\"version\":\"%s\",\"pid\":%ld,\"state\":",LCO_VERSION,(long)getpid());
    json_string(f,state); fputs(",\"reason\":",f); json_string(f,reason);
    fprintf(f,",\"started_monotonic_ns\":%" PRIu64 ",\"updated_monotonic_ns\":%" PRIu64
              ",\"loader_cpu_us\":%" PRIu64 ",\"metrics_available\":%s,\"counters\":{",
              started,monotonic_ns(),loader_us,metrics_ok ? "true" : "false");
    for (unsigned i=0;i<LCO_HIST_BASE;i++) {
        if (i) fputc(',',f);
        json_string(f,counter_names[i]); fprintf(f,":%" PRIu64,(uint64_t)sum.v[i]);
    }
#if LCO_VM
    fputc('}',f);
    vm_snapshot(f,monotonic_ns());
    fprintf(f,",\"frame_detection\":{\"available\":%s,\"hooks\":%u,\"libraries\":%u,"
#else
    fprintf(f,"},\"frame_detection\":{\"available\":%s,\"hooks\":%u,\"libraries\":%u,"
#endif
              "\"attach_errors\":%" PRIu64 ",\"inaccessible_mappings\":%" PRIu64
              ",\"discovery_scans\":%" PRIu64 ",\"incremental\":%s"
              ",\"mapping_reads\":%" PRIu64 ",\"unchanged_processes_skipped\":%" PRIu64,
              frames.available ? "true" : "false",frames.hooks,frames.libraries,
              frames.errors,frames.missed,frames.scans,frames.incremental ? "true" : "false",
              frames.map_reads,frames.map_skips);
    fprintf(f,",\"maintenance_batches\":%" PRIu64 ",\"maintenance_cpu_ns\":%" PRIu64
              ",\"nonexecutable_lines_skipped\":%" PRIu64 ",\"complete_fallback_passes\":%" PRIu64
              ",\"pending_process_jobs\":%u,\"scan_in_progress\":%s,\"audit_priority_yields\":%" PRIu64,
              frames.batches,frames.scan_cpu_ns,frames.lines_skipped,frames.full_passes,
              frames.jobs_count,frames.scan.process ? "true" : "false",frames.audit_yields);
    fputs("},\"runnable_wait_log2_us\":[",f);
    for (unsigned i=0;i<24;i++) fprintf(f,"%s%" PRIu64,i ? "," : "",(uint64_t)sum.v[LCO_HIST_BASE+i]);
    fputs("],\"recent_frame_threads\":[",f);
    int source_fd=bpf_object__find_map_fd_by_name(obj,"frame_sources");
    uint32_t key=0,next=0;bool have_key=false,first=true;
    uint64_t now=monotonic_ns();
    for (unsigned i=0;source_fd>=0 && i<256;i++) {
        if (bpf_map_get_next_key(source_fd,have_key ? &key : NULL,&next)) break;
        key=next;have_key=true;
        struct lco_frame_public source;
        if (bpf_map_lookup_elem(source_fd,&key,&source) || source.seen>now ||
            now-source.seen>1000000000ULL || !frame_process_alive(source.tgid,source.start)) continue;
        char file[64],name[64]={0};snprintf(file,sizeof(file),"/proc/%u/comm",source.tid);
        FILE *comm=fopen(file,"re");
        if (comm) { if (!fgets(name,sizeof(name),comm)) name[0]=0;fclose(comm); }
        name[strcspn(name,"\r\n")]=0;
        fprintf(f,"%s{\"pid\":%u,\"tid\":%u,\"cpu\":%u,\"period_ns\":%" PRIu64
                  ",\"cpu_work_ns\":%" PRIu64 ",\"name\":",first ? "" : ",",source.tgid,source.tid,
                  source.cpu,(uint64_t)source.period,(uint64_t)source.work);
        json_string(f,name);fputc('}',f);first=false;
    }
    fputs("]}\n",f);
    int failed=ferror(f);
    if (fclose(f)) failed=1;
    if (failed || rename(temp,path)) { unlink(temp); return -1; }
    return 0;
}

static int probe(unsigned slots)
{
    size_t size=CPU_ALLOC_SIZE(slots);
    cpu_set_t *original=CPU_ALLOC(slots),*one=CPU_ALLOC(slots);
    if (!original || !one) { CPU_FREE(original); CPU_FREE(one); return 1; }
    if (sched_getaffinity(0,size,original)) { perror("sched_getaffinity"); CPU_FREE(original);CPU_FREE(one);return 1; }
    for (unsigned cpu=0;cpu<slots;cpu++) {
        if (!CPU_ISSET_S(cpu,size,original)) continue;
        CPU_ZERO_S(size,one); CPU_SET_S(cpu,size,one);
        if (sched_setaffinity(0,size,one)) continue;
        unsigned type=0;
#ifdef __x86_64__
        unsigned a,b,c,d;
        if (__get_cpuid_max(0,NULL)>=0x1a && __get_cpuid_count(0x1a,0,&a,&b,&c,&d)) type=a>>24;
#endif
        printf("%u %u\n",cpu,type);
    }
    int result=sched_setaffinity(0,size,original) ? 1 : 0;
    CPU_FREE(original); CPU_FREE(one); return result;
}

int main(int argc, char **argv)
{
    if (argc==3 && !strcmp(argv[1],"--probe-cpus")) {
        char *end; unsigned long count=strtoul(argv[2],&end,10);
        if (*end || !count || count>65536) return 2;
        return probe(count);
    }
    if (argc!=5 || strcmp(argv[1],"--run")) {
        fprintf(stderr,"Usage: engine --run OBJECT TOPOLOGY STATE_FILE\n       engine --probe-cpus COUNT\n"); return 2;
    }
    verbose=getenv("LCO_VERBOSE")!=NULL;
    libbpf_set_print(log_bpf);
    struct rlimit limit={RLIM_INFINITY,RLIM_INFINITY};
    if (setrlimit(RLIMIT_MEMLOCK,&limit) && errno!=EPERM) perror("setrlimit");
    sigset_t mask; sigemptyset(&mask); sigaddset(&mask,SIGINT);sigaddset(&mask,SIGTERM);
    if (sigprocmask(SIG_BLOCK,&mask,NULL)) { perror("sigprocmask");return 1; }
    int signals=signalfd(-1,&mask,SFD_CLOEXEC|SFD_NONBLOCK);
    if (signals<0) { perror("signalfd");return 1; }
    size_t log_size=16*1024*1024;
    char *verifier=calloc(1,log_size);
    if (!verifier) { close(signals);return 1; }
    LIBBPF_OPTS(bpf_object_open_opts,options,.kernel_log_buf=verifier,.kernel_log_size=log_size);
    struct bpf_object *obj=bpf_object__open_file(argv[2],&options);
    if (!obj) { fprintf(stderr,"Cannot open BPF object: %s\n",strerror(errno));free(verifier);close(signals);return 1; }
    int result=1;
    struct bpf_link *link=NULL;
    frame_prepare(obj);
    if (bpf_object__load(obj)) {
        fprintf(stderr,"BPF load failed: %s\n%s\n",strerror(errno),verifier); goto out;
    }
    if (initialize_maps(obj,argv[3])) goto out;
    struct bpf_map *ops=bpf_object__find_map_by_name(obj,"core_optimizer");
    if (!ops) { fprintf(stderr,"Scheduler operations map is missing\n");goto out; }
    link=bpf_map__attach_struct_ops(ops);
    if (!link) { fprintf(stderr,"Scheduler attachment failed: %s\n%s\n",strerror(errno),verifier);goto out; }
    frame_init(obj);
    uint64_t started=monotonic_ns();
    struct rusage baseline={0}; getrusage(RUSAGE_SELF,&baseline);
    loader_baseline_us=(uint64_t)baseline.ru_utime.tv_sec*1000000+baseline.ru_utime.tv_usec+
                       (uint64_t)baseline.ru_stime.tv_sec*1000000+baseline.ru_stime.tv_usec;
    if (!kernel_active()) { fprintf(stderr,"Attachment did not produce the expected kernel scheduler identity\n");goto out; }
    free(verifier); verifier=NULL;
    if (snapshot(obj,argv[4],"active","",started)) { perror("write state");goto out; }
    notify("READY=1\nSTATUS=Linux Core Optimizer attached and kernel identity verified");
    fprintf(stderr,"Linux Core Optimizer %s: ACTIVE (%s)\n",LCO_VERSION,LCO_OPS_NAME);
    fflush(stderr);
    struct pollfd waiter={.fd=signals,.events=POLLIN};
    int exit_fd=map_fd(obj,"exit_info");
    if (exit_fd<0) goto out;
    uint64_t next_report=monotonic_ns()+1000000000ULL;
    while (1) {
        uint64_t now=monotonic_ns(),wake=next_report;
        if (frames.available) {
            if (frames.next_scan<wake) wake=frames.next_scan;
            if ((frames.jobs_count || frames.scan.process) && frames.next_batch<wake) wake=frames.next_batch;
        }
        uint64_t delay=wake>now ? (wake-now+999999)/1000000 : 0;
        int polled=poll(&waiter,1,delay>1000 ? 1000 : (int)delay);
        if (polled<0 && errno==EINTR) continue;
        if (polled<0) { perror("poll");break; }
        if (waiter.revents&POLLIN) {
            notify("STOPPING=1\nSTATUS=Stopping at user/service request");
            bpf_link__destroy(link);link=NULL;
            snapshot(obj,argv[4],"stopped","requested stop",started);
            result=0;break;
        }
        now=monotonic_ns();
        if (now>=next_report) {
        uint32_t zero=0;
        struct lco_exit info={0};
        if (bpf_map_lookup_elem(exit_fd,&zero,&info)) { perror("exit status");break; }
        if (info.valid || !kernel_active()) {
            info.reason[sizeof(info.reason)-1]=0;
            info.message[sizeof(info.message)-1]=0;
            fprintf(stderr,"Scheduler detached: kind=%u code=%" PRId64 " reason=%s message=%s\n",
                    info.kind,(int64_t)info.code,info.reason,info.message);
            snapshot(obj,argv[4],"failed",info.valid ? info.reason : "kernel scheduler identity changed",started);
            notify("STATUS=FAILED: scheduler detached; inspect linux-core-optimizer status --details");
            break;
        }
        if (snapshot(obj,argv[4],"active","",started)) { perror("write state");break; }
        notify("WATCHDOG=1");
        next_report=now+1000000000ULL;
        }
        frame_discover();
    }
out:
    frame_close();
#if LCO_VM
    if (vm_records) { munmap(vm_records,vm_records_size);vm_records=NULL; }
#endif
    if (link) bpf_link__destroy(link);
    bpf_object__close(obj);
    free(verifier);
    close(signals);
    return result;
}
