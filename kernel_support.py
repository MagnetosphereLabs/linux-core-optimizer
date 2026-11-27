# SPDX-License-Identifier: GPL-2.0-only
"""Authenticated kernel repair, boot transactions, and update integration.

The vendor source and functional configuration are preserved. A private pahole
build repairs the generated BTF; the installed kernel is never patched in place.
All permanent files created here carry the linux-core-optimizer name.
"""
import bz2
import contextlib
import fcntl
import hashlib
import json
import lzma
import os
import platform
import pwd
import re
import shlex
import shutil
import signal
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from pathlib import Path

STATE = Path('/var/lib/linux-core-optimizer')
WORK = Path('/var/cache/linux-core-optimizer/kernel')
CMD = '/usr/local/bin/linux-core-optimizer'
JOB_UNIT = 'linux-core-optimizer-kernel.service'
WATCH_UNIT = 'linux-core-optimizer-health.service'
REMOVE_UNIT = 'linux-core-optimizer-remove.service'
HOOK = Path('/etc/kernel/postinst.d/zzzz-linux-core-optimizer')
AUTOSTART = Path('/etc/xdg/autostart/linux-core-optimizer.desktop')
GRUB_OVERRIDE = Path('/etc/default/grub.d/90-linux-core-optimizer.cfg')
BUILD_USER = 'lco-build'
PAHOLE_VERSION = '1.31'
PAHOLE_URL = 'https://codeload.github.com/acmel/dwarves/tar.gz/refs/tags/v1.31'
PAHOLE_SHA = '2b6511691bda2b3ae328987092902d30fd073ef7c8754894f4a69271a66686f2'
LIBBPF_URL = 'https://codeload.github.com/libbpf/libbpf/tar.gz/374f7807e197ff35b5c234478e89fddd03e6d0ef'
LIBBPF_SHA = 'be3ab131b5b9d03aacc5ec2b3ecbcb156ba69c7ed6d8ce585a391c1d6b3ae9c2'
RUST_SOURCE_SHA256 = {
    # Official rust-src component, matched to the compiler in the reported Pop build.
    '1.95.0': '67b09138c8db96afc4bbfc69ea771ac9a091fd777698acb43f6dfd9fb7dea363',
}
SYSTEM_PATH = '/usr/sbin:/usr/bin:/sbin:/bin'

# This vendor publishes binary kernels without APT Sources indexes. Recreate
# the reviewed release recipe with immutable inputs, never today's branch HEAD.
# Its build ran on 2026-10-18; linux-t2-patches did not change from the pinned
# 2026-10-16 revision through that build. The installed feature configuration
# must also match the vendor's checksummed release configuration.
T2_SOURCES = {
    '7.2.11-3-t2-noble': {
        'version': '7.2.11-3', 'kernel': '7.2.11', 'revision': '3', 'suite': 'noble',
        'tag': 'v7.2.11-3',
        'kernel_sha256': 'fd0fc479f983a8c05313f13e9c36330fe6651cf725396748c40d5cd93fa1e6a4',
        'recipe_commit': '64857c155bd86d1cac69d63e5ae812df92558f80',
        'recipe_sha256': 'bf8e0c9dc93e97d26a116750dff26b41da37179f0dc96682188f37fee1dd1d45',
        'patch_commit': 'e16720782ee30fac38486b6c58d32443899c136a',
        'patch_sha256': '24f980604d1fe2a95ae7d259e2f49265e91679576858284c19c637728576f1ad',
        'config_sha256': 'e5104f5002325ef509dc8dd7a6a0c4565011f35a5abad202b09507cdd9b0d20e',
    },
}
T2_RELEASE = re.compile(r'(?P<kernel>[0-9]+\.[0-9]+\.[0-9]+)-(?P<revision>[0-9]+)-t2-(?P<suite>[a-z][a-z0-9]*)')
T2_REPOSITORY = 't2linux/T2-Debian-and-Ubuntu-Kernel'
T2_PATCH_REPOSITORY = 't2linux/linux-t2-patches'


def t2_api(path):
    request = urllib.request.Request('https://api.github.com/repos/' + path,
                                     headers={'User-Agent': 'Linux-Core-Optimizer',
                                              'Accept': 'application/vnd.github+json'})
    with urllib.request.urlopen(request, timeout=120) as response:
        return json.load(response)


def t2_download(url, path, digest=None):
    """TLS authenticates the fixed vendor endpoint; record immutable input hashes."""
    if digest and path.is_file() and file_hash(path) == digest:
        return digest
    temporary = path.with_name(path.name + '.download')
    with urllib.request.urlopen(url, timeout=120) as response, temporary.open('wb') as out:
        shutil.copyfileobj(response, out)
    actual = file_hash(temporary)
    if digest and actual != digest:
        temporary.unlink()
        raise RuntimeError('T2 source download checksum mismatch: ' + url)
    temporary.replace(path)
    return actual


def t2_recipe_supported(script, driver):
    """Only reconstruct the source-preparation recipe that was reviewed."""
    try:
        begin = script.index('### get Kernel and Drivers')
        end = script.index('# Make config friendly', begin)
    except ValueError:
        return False
    def normalized(text):
        return '\n'.join(line.strip() for line in text.splitlines()
                         if line.strip() and not line.strip().startswith(('#', 'echo ')))
    body = '\n'.join(line for line in driver.splitlines() if not line.startswith('T2_PATCHES_'))
    return (hashlib.sha256(normalized(script[begin:end]).encode()).hexdigest() ==
            '3c295d06834bd3ed99dda2504f34db3193c3125cf1665404e635c48cc8758951' and
            hashlib.sha256(normalized(body).encode()).hexdigest() ==
            'db5390c7689636ffb944aaa084aae345600969a9624dcaae674d50488d635929' and
            re.search(r'^KERNEL_REPOSITORY=https://git\.kernel\.org/pub/scm/linux/kernel/git/stable/linux-stable\.git\s*$', script, re.M) is not None)


def get_json(path, default=None):
    try:
        return json.loads(Path(path).read_text())
    except (OSError, ValueError):
        return {} if default is None else default


def release_name(value):
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.+_~-]{0,127}', value):
        raise ValueError('Invalid kernel release')
    return value


def t2_origin(release):
    """Recognize vendor T2 releases and our recorded derivatives, never generic kernels."""
    if T2_RELEASE.fullmatch(release):
        return release
    match = re.fullmatch(r'(.+-t2-[a-z][a-z0-9]*)-lco1-[0-9a-f]{8}', release)
    if not match or not T2_RELEASE.fullmatch(match[1]):
        return None
    record = get_json(STATE / 'kernels.json').get(release, {})
    source = record.get('source', {})
    if record.get('origin') == match[1] and source.get('kind') == 't2-vendor-release' and source.get('release') == match[1]:
        return match[1]
    return None


def secure_boot():
    entries = list(Path('/sys/firmware/efi/efivars').glob('SecureBoot-*'))
    if entries:
        try:
            raw = entries[0].read_bytes()
            return bool(raw[4]) if len(raw) >= 5 else None
        except OSError:
            return None
    if not Path('/sys/firmware/efi').exists():
        return False
    if shutil.which('mokutil'):
        p = subprocess.run(['mokutil', '--sb-state'], text=True, capture_output=True)
        if 'SecureBoot enabled' in p.stdout:
            return True
        if 'SecureBoot disabled' in p.stdout:
            return False
    return None


def elf_section(raw, wanted):
    if raw[:6] != b'\x7fELF\x02\x01':
        raise ValueError('Expected a little-endian ELF64 kernel')
    shoff, = struct.unpack_from('<Q', raw, 40)
    entsize, count, strings = struct.unpack_from('<HHH', raw, 58)
    if entsize < 64 or shoff + entsize > len(raw):
        raise ValueError('Truncated ELF section table')
    def section(i):
        return struct.unpack_from('<IIQQQQIIQQ', raw, shoff + i * entsize)
    if count == 0:
        count = section(0)[5]
    if strings == 0xffff:
        strings = section(0)[6]
    if count > 100000 or strings >= count or shoff + count * entsize > len(raw):
        raise ValueError('Invalid ELF section table')
    sh = section(strings)
    names = raw[sh[4]:sh[4] + sh[5]]
    for i in range(count):
        h = section(i)
        end = names.find(b'\0', h[0])
        if names[h[0]:end] == wanted.encode():
            if h[4] + h[5] > len(raw):
                raise ValueError('Truncated ELF section')
            return raw[h[4]:h[4] + h[5]]
    raise ValueError('Kernel ELF has no ' + wanted + ' section')


def extract_btf(image):
    raw = Path(image).read_bytes()
    if raw.startswith(b'\x7fELF'):
        return elf_section(raw, '.BTF')
    formats = ((b'\x1f\x8b\x08', 'gzip'), (b'\xfd7zXZ\x00', 'xz'),
               (b'BZh', 'bz2'), (b'\x28\xb5\x2f\xfd', 'zstd'),
               (b'\x02\x21\x4c\x18', 'lz4'))
    for magic, kind in formats:
        at = raw.find(magic)
        while at >= 0:
            try:
                payload = raw[at:]
                if kind == 'gzip':
                    decoded = zlib.decompressobj(31).decompress(payload)
                elif kind == 'xz':
                    decoded = lzma.LZMADecompressor().decompress(payload)
                elif kind == 'bz2':
                    decoded = bz2.BZ2Decompressor().decompress(payload)
                elif shutil.which(kind):
                    p = subprocess.run([kind, '-dc'], input=payload, capture_output=True)
                    decoded = p.stdout
                else:
                    decoded = b''
                if decoded.startswith(b'\x7fELF'):
                    return elf_section(decoded, '.BTF')
            except (OSError, ValueError, EOFError, lzma.LZMAError, zlib.error, struct.error):
                pass
            at = raw.find(magic, at + 1)
    raise ValueError('Could not extract kernel BTF from ' + str(image))


def config_values(text):
    return dict(re.findall(r'^(CONFIG_\w+)=(.*)$', text, re.M))


def rust_source_version(library):
    """Identify a distribution source tree; existence alone does not mean a match."""
    try:
        library = Path(library).resolve(strict=True)
        version = (library.parent / 'src/version').read_text().strip()
        if re.fullmatch(r'\d+\.\d+\.\d+', version) and (library / 'core/src/lib.rs').is_file():
            return version
    except (OSError, RuntimeError):
        pass
    return None


def terminate_command(process, group=False):
    """Stop this build's descendants as well as runuser/make, never unrelated jobs."""
    def send(sig):
        with contextlib.suppress(ProcessLookupError):
            if group:
                os.killpg(process.pid, sig)
            else:
                process.send_signal(sig)
    send(signal.SIGTERM)
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        send(signal.SIGKILL)
        process.wait()
    finally:
        # A wrapper can exit before a child that ignores SIGTERM.
        if group:
            send(signal.SIGKILL)


def package_btf(package, release):
    """Validate the image actually shipped by the Debian package."""
    with tempfile.TemporaryDirectory(prefix='lco-package-check-') as directory:
        image = Path(directory) / 'image'
        process = subprocess.Popen(['dpkg-deb', '--fsys-tarfile', str(package)],
                                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        try:
            with tarfile.open(fileobj=process.stdout, mode='r|') as archive:
                for member in archive:
                    if member.name.removeprefix('./') != 'boot/vmlinuz-' + release:
                        continue
                    if not member.isfile() or not 0 < member.size < 1024**3:
                        raise RuntimeError('Invalid packaged kernel image')
                    with archive.extractfile(member) as source, image.open('wb') as target:
                        shutil.copyfileobj(source, target)
                    break
            if not image.exists():
                raise RuntimeError('Kernel package does not contain its expected image')
        finally:
            process.stdout.close()
            if process.poll() is None: process.terminate()
            try: process.wait(timeout=10)
            except subprocess.TimeoutExpired: process.kill(); process.wait()
        return extract_btf(image)


# Exact, reviewed build facts; never exempt whole CONFIG_RUST*/CONFIG_CC* families.
# RUSTC_LLVM_MAJOR_VERSION is derived from RUSTC_LLVM_VERSION in init/Kconfig.
# RUSTC_HAS_APXF in arch/x86/Kconfig.cpu tests whether Rust can *disable* APX
# for native builds. It does not enable APX or native CPU optimization. Any
# resulting change to X86_NATIVE_CPU, Rust, LTO, drivers, etc. is still rejected.
TOOLCHAIN_CONFIG = frozenset({
    'CONFIG_CC_VERSION_TEXT', 'CONFIG_GCC_VERSION', 'CONFIG_CLANG_VERSION',
    'CONFIG_AS_VERSION', 'CONFIG_LD_VERSION', 'CONFIG_LLD_VERSION',
    'CONFIG_PAHOLE_VERSION', 'CONFIG_RUSTC_VERSION', 'CONFIG_RUSTC_VERSION_TEXT',
    'CONFIG_RUSTC_LLVM_VERSION', 'CONFIG_RUSTC_LLVM_MAJOR_VERSION',
    'CONFIG_RUSTC_HAS_APXF', 'CONFIG_BINDGEN_VERSION_TEXT',
    'CONFIG_OPENSSL_SUPPORTS_ML_DSA',
})
# The T2 vendor config was generated without rustc. Kconfig recomputes these
# hidden compiler facts when rustc is present, even with kernel Rust disabled.
# Their definitions are RUSTC_VERSION comparisons in the matching T2 source.
# Keep the exception local to T2 builds and keep CONFIG_RUST itself protected.
T2_RUST_TOOLCHAIN_CONFIG = frozenset({
    'CONFIG_RUSTC_HAS_SPAN_FILE', 'CONFIG_RUSTC_HAS_UNNECESSARY_TRANSMUTES',
    'CONFIG_RUSTC_HAS_FILE_WITH_NUL', 'CONFIG_RUSTC_HAS_FILE_AS_C_STR',
})


def configuration_changes(before, after):
    a, b = config_values(before), config_values(after)
    return {k: [a.get(k, 'n'), b.get(k, 'n')] for k in sorted(a.keys() | b.keys())
            if a.get(k, 'n') != b.get(k, 'n')}


def functional_changes(before, after):
    return {k: v for k, v in configuration_changes(before, after).items()
            if k not in TOOLCHAIN_CONFIG}


def source_lists(root):
    """Private deb-src views preserve the system's repository trust settings."""
    root.mkdir(parents=True, exist_ok=True)
    files = [Path('/etc/apt/sources.list'), *Path('/etc/apt/sources.list.d').glob('*.list')]
    for i, path in enumerate(files):
        if not path.is_file():
            continue
        lines = []
        for line in path.read_text().splitlines():
            if re.match(r'^\s*deb\s', line):
                lines.append(re.sub(r'^(\s*)deb\s', r'\1deb-src ', line, count=1))
            elif re.match(r'^\s*deb-src\s', line):
                lines.append(line)
        if lines:
            (root / ('list-%d.list' % i)).write_text('\n'.join(lines) + '\n')
    for i, path in enumerate(Path('/etc/apt/sources.list.d').glob('*.sources')):
        blocks = []
        for block in path.read_text().split('\n\n'):
            if re.search(r'^Enabled:\s*no\s*$', block, re.M | re.I):
                continue
            if re.search(r'^Types:.*\bdeb(?:-src)?\b', block, re.M):
                blocks.append(re.sub(r'^Types:.*$', 'Types: deb-src', block, flags=re.M))
        if blocks:
            (root / ('deb822-%d.sources' % i)).write_text('\n\n'.join(blocks) + '\n')
    if not list(root.iterdir()):
        raise RuntimeError('No configured APT sources found')


def unpack_verified(url, digest, archive, destination):
    if not archive.exists() or hashlib.sha256(archive.read_bytes()).hexdigest() != digest:
        temporary = archive.with_suffix('.download')
        with urllib.request.urlopen(url, timeout=120) as response, temporary.open('wb') as out:
            shutil.copyfileobj(response, out)
        if hashlib.sha256(temporary.read_bytes()).hexdigest() != digest:
            temporary.unlink()
            raise RuntimeError('Download digest mismatch: ' + url)
        temporary.replace(archive)
    if destination.exists():
        return
    temporary = destination.with_name(destination.name + '.extracting')
    if temporary.exists():
        shutil.rmtree(temporary)
    temporary.mkdir()
    with tarfile.open(archive) as tf:
        # Pahole includes relative include-directory symlinks. The data filter
        # permits those while rejecting links outside the extraction root.
        for member in tf.getmembers():
            parts = Path(member.name).parts
            if member.isdev() or '..' in parts or Path(member.name).is_absolute():
                raise RuntimeError('Unexpected archive member: ' + member.name)
        tf.extractall(temporary, filter='data')
    children = list(temporary.iterdir())
    if len(children) != 1 or not children[0].is_dir():
        raise RuntimeError('Unexpected source archive layout')
    children[0].rename(destination)
    temporary.rmdir()


def default_jobs():
    """80% of CPUs available to this installer; never sized from cached RAM."""
    try: count = len(os.sched_getaffinity(0))
    except (AttributeError, OSError): count = os.cpu_count() or 1
    return max(1, count * 4 // 5)


class Progress:
    """One terminal line, with explicit estimates and no fabricated countdown."""
    def __init__(self, label, *, total=None, estimate=None):
        self.label = label
        self.total = total
        self.estimate = estimate
        self.started = time.monotonic()
        self.last = 0
        self.last_text = None
        self.done = 0
        self.tty = sys.stdout.isatty()
        self.closed = False

    @staticmethod
    def duration(seconds):
        seconds = max(0, int(seconds))
        minutes, seconds = divmod(seconds, 60)
        hours, minutes = divmod(minutes, 60)
        return f'{hours}h {minutes:02}m' if hours else f'{minutes}m {seconds:02}s'

    def state(self, completed=None, *, finish=False):
        if completed is not None: self.done = completed
        elapsed = time.monotonic() - self.started
        fraction = min(0.99, max(0, self.done / self.total)) if self.total else None
        remaining = None
        if self.total and 0 < self.done < self.total and elapsed >= 5:
            remaining = max(0, elapsed * (self.total - self.done) / self.done)
        elif self.estimate and self.estimate > elapsed:
            remaining = self.estimate - elapsed
        if finish: fraction, remaining = 1.0, 0
        return {'label': self.label, 'fraction': fraction, 'elapsed': elapsed,
                'remaining': remaining, 'estimated': bool(getattr(self, 'approximate', False)),
                'completed_units': self.done, 'total_units': self.total, 'finished': finish}

    def draw(self, value=None, *, finish=False):
        if self.closed: return
        state = value or self.state(finish=finish)
        fraction = state.get('fraction')
        width = 22
        if fraction is None:
            point = int(state.get('elapsed', 0)) % width
            bar = ' ' * point + '=' + ' ' * (width - point - 1)
            percent = '    '
        else:
            filled = min(width, int(fraction * width))
            bar = '=' * filled + ' ' * (width - filled)
            percent = f'{round(fraction * 100):3d}%'
        label = state.get('label', self.label)
        text = f'{label} [{bar}] {percent}  {self.duration(state.get("elapsed",0))} elapsed'
        if hasattr(self, 'units') and not state.get('finished'):
            text += f'  {len(self.units):,} build outputs'
        if state.get('estimated') and not state.get('finished'): text += ' (estimate)'
        if getattr(self, 'quiet', False):
            if state.get('finished'): self.closed = True
            return
        if self.tty:
            columns = shutil.get_terminal_size((100, 24)).columns
            print('\r\x1b[2K' + text[:max(20, columns - 1)], end='', flush=True)
        elif self.last_text is None or state.get('finished'):
            print(label + (' — done' if state.get('finished') else '…'), flush=True)
        self.last_text = text
        if state.get('finished'):
            if self.tty and not getattr(self, 'transient', False): print(flush=True)
            self.closed = True

    def close(self):
        if not self.closed and self.tty: print('\r\x1b[2K', end='', flush=True)
        self.closed = True


BUILD_LINE = re.compile(r'^\s{2,}(?:CC|CXX|AS|RUSTC|LD|AR|BTF|HOSTCC|HOSTLD)\s+(?:\[M\]\s+)?(.+?)\s*$')


def build_units(lines):
    return {m[1] for line in lines.splitlines() if (m := BUILD_LINE.match(line))}


def previous_build_units(logfile):
    """Bootstrap the estimator from the pre-update, already successful log."""
    try:
        text = logfile.read_text(errors='replace')
        if 'Repair installed.' not in text and 'Kernel ready.' not in text: return set()
        start = text.find(' bindeb-pkg ')
        end = text.find('Checking rebuilt BTF', start)
        if start < 0: return set()
        return build_units(text[start:end if end > start else None])
    except OSError:
        return set()


class BuildProgress(Progress):
    def __init__(self, label, reference, build_dir, workers):
        self.units = set()
        self.workers = workers
        # Ignore already-existing outputs for incremental rebuild estimates.
        pending = set()
        for target in reference:
            if not target.startswith('/') and not (build_dir / target).exists(): pending.add(target)
        super().__init__(label, total=len(pending) or None)
        self.approximate = True

    def feed(self, text):
        self.units.update(build_units(text))
        # Kbuild prints when a command STARTS, so don't count in-flight workers
        # as completed work. Unit timing varies; the UI labels this an estimate.
        self.done = max(0, len(self.units) - self.workers)


def progress_command(command, meter, completed, *, stdout=None):
    """A small build step; retain useful failure output and stop its children."""
    with tempfile.TemporaryFile(mode='w+') as log:
        process = subprocess.Popen([str(a) for a in command], stdout=stdout or log,
                                   stderr=log, start_new_session=True)
        try:
            while process.poll() is None:
                meter.draw(meter.state(completed))
                try: process.wait(timeout=0.2)
                except subprocess.TimeoutExpired: pass
            if process.returncode:
                log.seek(0)
                raise RuntimeError('Build failed: ' + log.read()[-8000:])
        except BaseException:
            terminate_command(process, group=True)
            meter.close()
            raise
        meter.draw(meter.state(completed + 1, finish=completed + 1 == meter.total))


class Repair:
    def __init__(self, app):
        self.a = app
        self.logfile = None
        self.jobs = default_jobs()
        self.reference_units = set()

    def report(self, phase, message, **fields):
        value = get_json(STATE / 'job.json')
        value.pop('progress', None)
        value.update(phase=phase, message=message, updated=time.time(), **fields)
        self.a.write_json(STATE / 'job.json', value)
        # Full detail remains in the diagnostic log; terminal shows phases.
        labels = {'checking': 'Preparing build', 'building_tools': 'Preparing build tools',
                  'downloading_source': 'Downloading kernel source', 'building_kernel': 'Building kernel',
                  'validating': 'Checking kernel and drivers', 'installing': 'Preparing boot files',
                  'dependencies': 'Checking build tools'}
        if phase in labels and getattr(self, 'last_phase', None)!=phase:
            if sys.stdout.isatty(): print('\r\x1b[2K', end='')
            print(labels[phase]+'…', flush=True)
        self.last_phase = phase
        if phase not in labels:
            if sys.stdout.isatty(): print('\r\x1b[2K', end='')
            print(message, flush=True)
        if self.logfile:
            with self.logfile.open('a') as f:
                f.write('\n' + message + '\n')

    def validate_configuration(self, original, actual, job, *, after_build=False):
        changes = configuration_changes(original, actual)
        accepted = TOOLCHAIN_CONFIG
        if T2_RELEASE.fullmatch(job.name):
            accepted = accepted | T2_RUST_TOOLCHAIN_CONFIG
        functional = {k: v for k, v in changes.items() if k not in accepted}
        toolchain = {k: v for k, v in changes.items() if k in accepted}
        self.a.write_json(job / 'toolchain-differences.json', toolchain)
        differences = job / 'configuration-differences.json'
        if functional:
            self.a.write_json(differences, functional)
            stage = 'Kernel packaging' if after_build else 'Kernel configuration'
            raise self.a.Problem(stage + ' would alter kernel facilities. Stopped before installation. '
                                 'Differences: ' + json.dumps(functional, sort_keys=True))
        # A retry may still have the false-positive report left by version 1.1.0.
        with contextlib.suppress(FileNotFoundError):
            differences.unlink()
        if not after_build:
            message = 'Kernel feature selections preserved.'
            if toolchain:
                message += ' Accepted compiler/tool version and capability updates: ' + ', '.join(toolchain) + '.'
            self.report('checking', message, toolchain_changes=toolchain)

    def call(self, args, *, cwd=None, env=None, builder=False, capture=False, label=None):
        command = [str(x) for x in args]
        if builder:
            command = ['runuser', '-u', BUILD_USER, '--', *command]
        environment = dict(os.environ, LC_ALL='C', LANG='C')
        # Root operations never use Conda or an invoking user's compiler path.
        environment['PATH'] = SYSTEM_PATH
        for key in ('LD_PRELOAD', 'LD_LIBRARY_PATH', 'PYTHONPATH', 'CPATH', 'LIBRARY_PATH',
                    'C_INCLUDE_PATH', 'CPLUS_INCLUDE_PATH', 'GCC_EXEC_PREFIX'):
            environment.pop(key, None)
        if env:
            environment.update(env)
        if capture:
            return subprocess.check_output(command, cwd=cwd, env=environment, text=True, stderr=subprocess.PIPE).strip()
        if not self.logfile:
            STATE.mkdir(parents=True, exist_ok=True)
            self.logfile = STATE / 'setup.log'
        if self.logfile:
            with self.logfile.open('a') as log:
                log.write('\n$ ' + shlex.join(command) + '\n'); log.flush()
                start = log.tell()
                compile_rust = builder and any(str(a) == 'bindeb-pkg' or str(a).startswith('rust/') for a in args)
                is_kernel = builder and 'bindeb-pkg' in [str(a) for a in args]
                job = get_json(STATE / 'job.json')
                labels = {'checking': 'Preparing build', 'building_tools': 'Building tools',
                          'downloading_source': 'Downloading source', 'building_kernel': 'Building kernel',
                          'validating': 'Validating kernel', 'installing': 'Installing kernel'}
                label = label or labels.get(job.get('phase'), 'Preparing boot files')
                if is_kernel: label += f' · {self.jobs} workers'
                output_arg = next((str(a)[2:] for a in args if str(a).startswith('O=')), '.')
                meter = BuildProgress(label, getattr(self, 'reference_units', set()), Path(output_arg), self.jobs) if is_kernel else Progress(label)
                meter.transient = True
                meter.quiet = not sys.stdout.isatty()
                visible = is_kernel or command[0] in ('apt-get','dpkg','dkms','mkinitramfs','update-initramfs','cmake') or builder
                if visible: meter.draw()
                p = subprocess.Popen(command, cwd=cwd, env=environment, stdout=log, stderr=log,
                                     start_new_session=builder)
                try:
                    with self.logfile.open(errors='replace') as watch:
                        watch.seek(start)
                        carry = ''
                        while True:
                            try: p.wait(timeout=1)
                            except subprocess.TimeoutExpired: pass
                            while True:
                                chunk = watch.read(65536)
                                if not chunk: break
                                lines = carry + chunk
                                if compile_rust:
                                    fatal = re.search(r'(?m)^error(?:\[E[0-9]+\])?:[^\n]*', lines)
                                    if fatal:
                                        raise self.a.Problem('Rust compilation failed: ' + fatal[0] +
                                                             '. Remaining build jobs stopped. Log: ' + str(self.logfile))
                                complete, _, carry = lines.rpartition('\n')
                                if not complete and '\n' not in lines: carry = lines
                                if is_kernel: meter.feed(complete)
                                carry = carry[-4096:]
                            finished = p.poll() is not None
                            state = meter.state(finish=finished and p.returncode==0)
                            if visible: meter.draw(state)
                            job = get_json(STATE / 'job.json')
                            job['progress'] = state
                            self.a.write_json(STATE / 'job.json', job)
                            if finished: break
                    if p.returncode:
                        tail = self.logfile.read_text(errors='replace')[-5000:]
                        raise self.a.Problem('Command failed (' + str(p.returncode) + '): ' +
                                             shlex.join(command) + '\n' + tail)
                    if is_kernel:
                        self.a.write_json(STATE / 'build-progress.json', {'units': sorted(meter.units),
                                           'seconds': time.monotonic()-meter.started, 'workers': self.jobs})
                except BaseException:
                    terminate_command(p, group=builder)
                    raise
                finally:
                    meter.close()
        else:
            subprocess.run(command, cwd=cwd, env=environment, check=True)

    def apt(self, packages):
        before = self.a.installed_packages()
        try:
            self.call(['apt-get', '-o', 'DPkg::Lock::Timeout=600', 'install', '-y',
                       '--no-install-recommends', '--no-remove', *packages])
        finally:
            added = self.a.installed_packages() - before
            record = self.a.BASE / 'installed-packages.json'
            self.a.write_json(record, sorted(set(get_json(record, [])) | added))

    def authorize(self, release, automatic=False):
        consent = get_json(STATE / 'consent.json')
        if consent.get('automatic_repairs'):
            return
        if automatic or not sys.stdin.isatty():
            self.report('approval_required', 'Kernel preparation needs confirmation. Run: sudo ' + CMD + ' repair', release=release)
            raise self.a.Problem('Confirm kernel preparation from a terminal. The stock boot entry is retained.')
        print('\nPrepare a scheduler-compatible build of ' + release + '.\n'
              'The stock kernel stays available. Building uses ' + str(self.jobs) + ' workers.\n'
              'A full build can take tens of minutes. Restart when you choose.\n')
        answer = input('Prepare this kernel and future updates? [y/N/once] ').strip().lower()
        if answer not in ('y', 'yes', 'once'):
            raise self.a.Problem('Kernel preparation canceled. The stock kernel is retained.')
        self.a.write_json(STATE / 'consent.json', {'automatic_repairs': answer != 'once', 'time': time.time()})

    def ensure_builder(self):
        try:
            account = pwd.getpwnam(BUILD_USER)
            if account.pw_uid == 0 or account.pw_dir != str(WORK):
                raise self.a.Problem('Existing lco-build account is not owned by this installer')
        except KeyError:
            self.call(['useradd', '--system', '--home-dir', WORK, '--no-create-home',
                       '--shell', '/usr/sbin/nologin', BUILD_USER])
            self.a.atomic(STATE / 'owns-build-user', 'yes\n', 0o600)
        return pwd.getpwnam(BUILD_USER)

    def own(self, path):
        account = pwd.getpwnam(BUILD_USER)
        self.call(['chown', '-R', str(account.pw_uid) + ':' + str(account.pw_gid), path])

    def tools(self, config):
        packages = ['build-essential', 'dpkg-dev', 'debhelper', 'fakeroot', 'bc', 'bison', 'flex', 'gawk', 'rsync',
                    'cpio', 'kmod', 'libssl-dev', 'libelf-dev', 'libdw-dev', 'zlib1g-dev',
                    'libzstd-dev', 'cmake', 'pkg-config', 'xz-utils', 'zstd', 'lz4']
        values = config_values(config)
        gcc = int(values.get('CONFIG_GCC_VERSION', '0')) // 10000
        if gcc:
            packages.append('gcc-' + str(gcc))
        elif values.get('CONFIG_CC_IS_CLANG') == 'y':
            major = int(values.get('CONFIG_CLANG_VERSION', '0')) // 10000
            packages += ['clang-' + str(major), 'llvm-' + str(major), 'lld-' + str(major)]
        if values.get('CONFIG_RUST') == 'y':
            number = int(values['CONFIG_RUSTC_VERSION'])
            rust = str(number // 10000) + '.' + str(number % 10000 // 100)
            # Ubuntu/Pop package the distro kernel's Rust compiler side by side.
            if self.package_candidate('rustc-' + rust):
                packages.append('rustc-' + rust)
                if self.package_candidate('rust-' + rust + '-src'):
                    packages.append('rust-' + rust + '-src')
            else:
                # Pop's unversioned rustc can be much newer than Ubuntu's
                # unversioned rust-src. Resolve sources from the actual compiler.
                packages.append('rustc')
            bind = re.search(r'(\d+\.\d+)', values.get('CONFIG_BINDGEN_VERSION_TEXT', ''))
            bind = bind[1] if bind else '0.71'
            packages.append('bindgen-' + bind if self.package_candidate('bindgen-' + bind) else 'bindgen')
            packages.append('libclang-dev')
        self.apt(packages)
        return values

    def package_candidate(self, name):
        text = self.call(['apt-cache', 'policy', name], capture=True)
        match = re.search(r'^\s*Candidate:\s*(\S+)', text, re.M)
        return match[1] if match and match[1] != '(none)' else None

    def rust_toolchain(self, values, job):
        number = int(values['CONFIG_RUSTC_VERSION'])
        wanted = str(number // 10000) + '.' + str(number % 10000 // 100)
        rc = next((p for name in ('rustc-' + wanted, '/usr/lib/rust-' + wanted + '/bin/rustc', 'rustc')
                   if (p := shutil.which(name, path=SYSTEM_PATH))), None)
        bind = re.search(r'(\d+\.\d+)', values.get('CONFIG_BINDGEN_VERSION_TEXT', ''))
        bind = bind[1] if bind else '0.71'
        bg = shutil.which('bindgen-' + bind, path=SYSTEM_PATH) or shutil.which('bindgen', path=SYSTEM_PATH)
        if not rc or not bg:
            raise self.a.Problem('Rust/bindgen tools were not found. Rust kernel features remain enabled')
        identity = self.call([rc, '-vV'], capture=True)
        match = re.search(r'^release:\s*(\d+\.\d+\.\d+)\s*$', identity, re.M)
        if not match:
            raise self.a.Problem('Cannot identify a stable Rust compiler release: ' + identity)
        version = match[1]
        sysroot = Path(self.call([rc, '--print', 'sysroot'], capture=True))
        candidates = [Path('/usr/src') / ('rustc-' + version) / 'library',
                      sysroot / 'lib/rustlib/src/rust/library']
        candidates.extend(sorted(Path('/usr/src').glob('rustc-' + version + '*/library')))
        library = next((p.resolve() for p in candidates if rust_source_version(p) == version), None)
        origin = 'installed matching source tree'
        if library is None:
            home = WORK / 'tooling' / ('rust-src-' + version)
            home.mkdir(parents=True, exist_ok=True)
            url = 'https://static.rust-lang.org/dist/rust-src-' + version + '.tar.xz'
            digest = RUST_SOURCE_SHA256.get(version)
            if digest is None:
                with urllib.request.urlopen(url + '.sha256', timeout=60) as response:
                    checksum = response.read(4096).decode('ascii')
                match = re.fullmatch(r'([0-9a-f]{64})\s+\*?rust-src-' + re.escape(version) + r'\.tar\.xz\s*', checksum)
                if not match:
                    raise self.a.Problem('Invalid official Rust source checksum for ' + version)
                digest = match[1]
            self.report('checking', 'Obtaining verified Rust ' + version +
                        ' library sources in the private build directory. System Rust sources are unchanged.')
            unpack_verified(url, digest, home / 'rust-src.tar.xz', home / 'source')
            library = home / 'source/rust-src/lib/rustlib/src/rust/library'
            if not (library / 'core/src/lib.rs').is_file():
                raise self.a.Problem('Verified Rust source archive has no core library at the expected path')
            origin = {'url': url, 'sha256': digest}
        record = {'compiler': rc, 'identity': identity, 'version': version,
                  'library': str(library), 'source': origin, 'bindgen': bg}
        self.a.write_json(job / 'rust-toolchain.json', record)
        self.report('checking', 'Rust compiler ' + version + ' paired with matching library sources: ' + str(library))
        return ['RUSTC=' + rc, 'HOSTRUSTC=' + rc, 'BINDGEN=' + bg,
                'RUST_LIB_SRC=' + str(library)], {'RUST_LIB_SRC': str(library)}

    def pahole(self):
        home = WORK / 'tooling' / ('pahole-' + PAHOLE_VERSION + '-' + PAHOLE_SHA[:12])
        home.mkdir(parents=True, exist_ok=True)
        installed = home / 'prefix/bin/pahole'
        if installed.exists() and self.call([installed, '--version'], capture=True) == 'v' + PAHOLE_VERSION:
            return installed
        self.report('building_tools', 'Building the pinned BTF tool in a private directory…')
        source = home / 'dwarves'
        unpack_verified(PAHOLE_URL, PAHOLE_SHA, home / 'dwarves.tar.gz', source)
        lib = home / 'libbpf'
        unpack_verified(LIBBPF_URL, LIBBPF_SHA, home / 'libbpf.tar.gz', lib)
        target = source / 'lib/bpf'
        if target.exists(): shutil.rmtree(target)
        shutil.copytree(lib, target)
        self.own(home)
        self.call(['cmake', '-S', source, '-B', home / 'build', '-DCMAKE_BUILD_TYPE=Release', '-DBUILD_SHARED_LIBS=OFF',
                   '-DCMAKE_INSTALL_PREFIX=' + str(home / 'prefix')], builder=True)
        self.call(['cmake', '--build', home / 'build', '--parallel', str(self.jobs)], builder=True)
        self.call(['cmake', '--install', home / 'build'], builder=True)
        if self.call([installed, '--version'], capture=True) != 'v' + PAHOLE_VERSION:
            raise self.a.Problem('Private pahole verification failed')
        return installed

    def source(self, release, job):
        package = self.call(['dpkg-query', '-S', '/boot/vmlinuz-' + release], capture=True).split(': ', 1)[0]
        fields = self.call(['dpkg-query', '-W', '-f=${source:Package}\t${source:Version}\t${Version}', package], capture=True).split('\t')
        source, version, binary_version = fields
        if source.startswith('linux-signed'):
            unsigned = 'linux-image-unsigned-' + release
            text = self.call(['apt-cache', 'show', unsigned], capture=True)
            matching = next((block for block in text.split('\n\n')
                             if re.search(r'^Version:\s*' + re.escape(binary_version) + r'\s*$', block, re.M)), '')
            candidate = re.search(r'^Source:\s+(\S+)\s+\(([^)]+)\)', matching, re.M)
            if not candidate:
                raise self.a.Problem('Cannot establish the exact unsigned kernel source corresponding to this signed package')
            source, version = candidate.groups()
        for val in (source, version):
            if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.+:~_-]*', val):
                raise self.a.Problem('Invalid source package metadata')
        self.a.write_json(job / 'origin.json', {'package': package, 'source': source, 'version': version,
                                              'binary_version': binary_version, 'release': release})
        if T2_RELEASE.fullmatch(release):
            return self.t2_source(release, job)
        ready = job / 'source'
        identity = source + ' ' + version
        previous = self.a.read(job / 'source-complete')
        if ready.is_dir() and previous == identity:
            return ready, version
        # Distribution package revisions can share the same uname release.
        # Never reuse an older revision's source, objects or downloaded .dsc.
        for name in ('source', 'build', 'download'):
            path = job / name
            if path.is_dir(): shutil.rmtree(path)
        with contextlib.suppress(FileNotFoundError): (job / 'source-complete').unlink()
        private = job / 'apt'
        private.mkdir(mode=0o700, exist_ok=True)
        os.chmod(private, 0o700)
        source_lists(private / 'sources')
        (private / 'lists/partial').mkdir(parents=True, exist_ok=True)
        options = ['-o', 'Dir::Etc::sourcelist=/dev/null', '-o', 'Dir::Etc::sourceparts=' + str(private / 'sources'),
                   '-o', 'Dir::State::lists=' + str(private / 'lists'), '-o', 'APT::Get::List-Cleanup=0']
        self.report('downloading_source', 'Fetching authenticated source ' + source + ' ' + version + '…')
        self.call(['apt-get', *options, 'update'])
        download = job / 'download'
        download.mkdir(exist_ok=True)
        self.call(['apt-get', *options, 'source', '--download-only', '--only-source', source + '=' + version], cwd=download)
        dscs = list(download.glob('*.dsc'))
        if len(dscs) != 1:
            raise self.a.Problem('Expected exactly one authenticated source descriptor')
        shutil.rmtree(private)  # Do not retain repository credentials in a builder-owned tree.
        self.own(download); self.own(job)
        if ready.exists(): shutil.rmtree(ready)
        self.call(['dpkg-source', '-x', dscs[0], ready], builder=True)
        self.a.atomic(job / 'source-complete', identity + '\n')
        return ready, version

    def t2_recipe(self, release, job):
        """Resolve future mainline T2 releases without following mutable HEADs.

        The vendor currently clones the patch branch at build time. If that
        branch was unchanged for the matching CI build step, its historical
        commit is unambiguous. A concurrent patch update requires a vendor pin;
        never silently substitute a different patch stack.
        """
        parts = T2_RELEASE.fullmatch(release).groupdict()
        version = parts['kernel'] + '-' + parts['revision']
        inputs = job / 't2-inputs'
        inputs.mkdir(exist_ok=True)
        cached = get_json(inputs / 'recipe.json')
        if cached.get('release') == release and cached.get('version') == version:
            return cached
        self.report('downloading_source', 'Resolving the matching T2 vendor release for ' + release + '…')
        tags = ['v' + version]
        if parts['kernel'].endswith('.0'):
            tags.append('v' + parts['kernel'][:-2] + '-' + parts['revision'])
        vendor = None
        for tag in tags:
            try:
                vendor = t2_api(T2_REPOSITORY + '/releases/tags/' + tag)
                break
            except urllib.error.HTTPError as exc:
                if exc.code != 404: raise
        if not vendor or vendor.get('tag_name') not in tags:
            raise self.a.Problem('The installed T2 release is not available from its kernel vendor. The working kernel is retained.')
        tag = vendor['tag_name']
        obj = t2_api(T2_REPOSITORY + '/git/ref/tags/' + tag)['object']
        for _ in range(4):
            if not re.fullmatch(r'[0-9a-f]{40}', obj.get('sha', '')):
                raise self.a.Problem('Invalid T2 source revision.')
            if obj['type'] == 'commit': break
            if obj['type'] != 'tag': raise self.a.Problem('Invalid T2 release tag.')
            obj = t2_api(T2_REPOSITORY + '/git/tags/' + obj['sha'])['object']
        else:
            raise self.a.Problem('The T2 release tag does not identify a kernel build recipe.')
        commit = obj['sha']
        recipe_url = 'https://codeload.github.com/' + T2_REPOSITORY + '/tar.gz/' + commit
        recipe_hash = t2_download(recipe_url, inputs / 'recipe.tar.gz')
        recipe = inputs / 'recipe'
        if recipe.exists(): shutil.rmtree(recipe)
        unpack_verified(recipe_url, recipe_hash, inputs / 'recipe.tar.gz', recipe)
        script = (recipe / 'build.sh').read_text()
        kernel = re.search(r'^KERNEL_VERSION=([0-9]+\.[0-9]+(?:\.[0-9]+)?)\s*$', script, re.M)
        revision = re.search(r'^PKGREL=([0-9]+)\s*$', script, re.M)
        if (not kernel or not revision or revision[1] != parts['revision'] or
                kernel[1] not in (parts['kernel'], parts['kernel'].removesuffix('.0'))):
            raise self.a.Problem('The T2 release recipe does not match the installed kernel version.')
        kernel = kernel[1]
        assets = [a for a in vendor.get('assets', [])
                  if a.get('name') == 'kernel_config_' + kernel + '-' + parts['suite']]
        if len(assets) != 1 or not re.fullmatch(r'sha256:[0-9a-f]{64}', assets[0].get('digest') or ''):
            raise self.a.Problem('The T2 release has no checksummed configuration for ' + parts['suite'] + '.')
        asset = assets[0]
        driver = (recipe / 'patch_driver.sh').read_text()
        if not t2_recipe_supported(script, driver):
            raise self.a.Problem('The T2 vendor source recipe changed and needs review. The working kernel is retained.')
        repository = re.search(r'^T2_PATCHES_GIT_URL=(\S+)\s*$', driver, re.M)
        branch = re.search(r'^T2_PATCHES_BRANCH_NAME=([A-Za-z0-9._/-]+)\s*$', driver, re.M)
        pin = re.search(r'^T2_PATCHES_COMMIT_HASH=([A-Za-z0-9]+)\s*$', driver, re.M)
        if not repository or repository[1] != 'https://github.com/' + T2_PATCH_REPOSITORY + '.git' or not branch or not pin:
            raise self.a.Problem('The T2 vendor patch recipe needs review. The working kernel is retained.')
        patch_commit = pin[1]
        if patch_commit == 'HEAD':
            runs = t2_api(T2_REPOSITORY + '/actions/workflows/kernel.yml/runs?head_sha=' + commit + '&per_page=100')
            windows = []
            for run in runs.get('workflow_runs', []):
                if run.get('head_sha') != commit or run.get('path') != '.github/workflows/kernel.yml': continue
                jobs = t2_api(T2_REPOSITORY + '/actions/runs/' + str(int(run['id'])) + '/jobs?per_page=100')
                for build in jobs.get('jobs', []):
                    if build.get('conclusion') != 'success' or not re.search(r'\b' + re.escape(parts['suite']) + r'\b', build.get('name', '')): continue
                    if not (build['started_at'] <= asset['created_at'] <= build['completed_at']): continue
                    for step in build.get('steps', []):
                        if step.get('name') == 'Build script' and step.get('conclusion') == 'success':
                            windows.append((step['started_at'], step['completed_at']))
            if len(windows) != 1:
                raise self.a.Problem('The exact T2 vendor build could not be identified. The working kernel is retained.')
            observed = []
            for stamp in windows[0]:
                history = t2_api(T2_PATCH_REPOSITORY + '/commits?sha=' + urllib.parse.quote(branch[1], safe='') +
                                 '&until=' + urllib.parse.quote(stamp, safe='') + '&per_page=1')
                observed.append(history[0]['sha'] if history else '')
            if observed[0] != observed[1]:
                raise self.a.Problem('T2 driver patches changed during the vendor build. An exact vendor source pin is required. The working kernel is retained.')
            patch_commit = observed[0]
        if not re.fullmatch(r'[0-9a-f]{40}', patch_commit):
            raise self.a.Problem('The T2 driver patch revision is invalid.')
        patch_hash = t2_download('https://codeload.github.com/' + T2_PATCH_REPOSITORY + '/tar.gz/' + patch_commit,
                                 inputs / 'patches.tar.gz')
        sums = inputs / 'kernel-checksums.asc'
        t2_download('https://cdn.kernel.org/pub/linux/kernel/v' + kernel.split('.')[0] + '.x/sha256sums.asc', sums)
        checksum = re.search(r'^([0-9a-f]{64})\s+\*?linux-' + re.escape(kernel) + r'\.tar\.xz\s*$', sums.read_text(), re.M)
        if not checksum: raise self.a.Problem('The matching upstream kernel checksum is unavailable.')
        spec = dict(parts, version=version, kernel=kernel, release=release, tag=tag,
                    kernel_sha256=checksum[1], recipe_commit=commit, recipe_sha256=recipe_hash,
                    patch_commit=patch_commit, patch_sha256=patch_hash,
                    config_sha256=asset['digest'].split(':', 1)[1])
        self.a.write_json(inputs / 'recipe.json', spec)
        return spec

    def t2_source(self, release, job):
        parts = T2_RELEASE.fullmatch(release).groupdict()
        version = parts['kernel'] + '-' + parts['revision']
        origin = get_json(job / 'origin.json')
        if (origin.get('package', '').split(':')[0] != 'linux-image-' + release or
                origin.get('source') != 'linux-upstream' or
                origin.get('version') != version or origin.get('binary_version') != version):
            raise self.a.Problem('The installed T2 kernel package does not match its reviewed vendor release.')
        spec = dict(T2_SOURCES[release]) if release in T2_SOURCES else self.t2_recipe(release, job)
        provenance = dict(origin, kind='t2-vendor-release', **spec)
        identity = json.dumps(provenance, sort_keys=True)
        self.a.write_json(job / 'origin.json', provenance)
        ready = job / 'source'
        inputs = job / 't2-inputs'
        inputs.mkdir(exist_ok=True)
        config = inputs / 'vendor.config'
        url = ('https://github.com/' + T2_REPOSITORY + '/releases/download/' + spec['tag'] +
               '/kernel_config_' + spec['kernel'] + '-' + spec['suite'])
        t2_download(url, config, spec['config_sha256'])
        original = (Path('/boot') / ('config-' + release)).read_text()
        differences = {key: value for key, value in functional_changes(config.read_text(), original).items()
                       if key not in T2_RUST_TOOLCHAIN_CONFIG}
        if differences:
            raise self.a.Problem('The installed T2 kernel features differ from the reviewed release. '
                                 'The existing kernel is retained. Differences: ' +
                                 json.dumps(differences, sort_keys=True))
        if ready.is_dir() and self.a.read(job / 'source-complete') == identity:
            return ready, spec['version']
        for name in ('source', 'build', 'download', 'apt'):
            path = job / name
            if path.is_dir(): shutil.rmtree(path)
        with contextlib.suppress(FileNotFoundError): (job / 'source-complete').unlink()
        self.report('downloading_source', 'Preparing the matching T2 vendor source for ' + release + '…')
        unpack_verified('https://cdn.kernel.org/pub/linux/kernel/v' + spec['kernel'].split('.')[0] + '.x/linux-' + spec['kernel'] + '.tar.xz',
                        spec['kernel_sha256'], inputs / 'kernel.tar.xz', ready)
        recipe = inputs / 'recipe'
        unpack_verified('https://codeload.github.com/t2linux/T2-Debian-and-Ubuntu-Kernel/tar.gz/' +
                        spec['recipe_commit'], spec['recipe_sha256'], inputs / 'recipe.tar.gz', recipe)
        patches = inputs / 'patches'
        unpack_verified('https://codeload.github.com/t2linux/linux-t2-patches/tar.gz/' +
                        spec['patch_commit'], spec['patch_sha256'], inputs / 'patches.tar.gz', patches)
        build_script = (recipe / 'build.sh').read_text()
        if (not re.search(r'^KERNEL_VERSION=' + re.escape(spec['kernel']) + r'\s*$', build_script, re.M) or
                not re.search(r'^PKGREL=' + re.escape(spec['revision']) + r'\s*$', build_script, re.M)):
            raise self.a.Problem('The T2 build recipe does not match the installed kernel release.')
        # The vendor copies driver patches into its patch directory by basename,
        # then applies the combined directory in lexical order. No vendor shell
        # script is run, and the installed config is reused by the existing build.
        ordered = {p.name: p for p in (recipe / 'patches').rglob('*.patch')}
        for patch in patches.rglob('*.patch'):
            if patch.name in ordered:
                raise self.a.Problem('The reviewed T2 patch set has an ambiguous filename: ' + patch.name)
            ordered[patch.name] = patch
        if not ordered:
            raise self.a.Problem('The T2 release has no driver patches. No kernel will be installed.')
        self.own(job)
        for name, patch in sorted(ordered.items()):
            self.call(['patch', '--batch', '--forward', '--fuzz=0', '-p1', '-d', ready, '-i', patch],
                      builder=True, label='Preparing T2 kernel source')
        if not (ready / 'drivers/staging/t2bce/Kconfig').is_file():
            raise self.a.Problem('The prepared source is missing the T2 BCE driver stack.')
        self.a.atomic(ready / '.scmversion', '\n')
        provenance['patches'] = {name: file_hash(patch) for name, patch in sorted(ordered.items())}
        self.a.write_json(job / 'origin.json', provenance)
        self.a.atomic(job / 'source-complete', identity + '\n')
        return ready, spec['version']

    def signing(self):
        state = secure_boot()
        if state is False:
            return None
        if state is None:
            raise self.a.Problem('Secure Boot state is unreadable. No kernel installation or boot change was made.')
        self.apt(['mokutil', 'sbsigntool'])
        # A MOK is trusted by shim. It is not automatically trusted by direct
        # systemd-boot/firmware execution; never confuse those trust paths.
        if not Path('/boot/grub/grub.cfg').is_file() or shutil.which('kernelstub') or \
                not list(Path('/sys/firmware/efi/efivars').glob('MokListRT-*')):
            raise self.a.Problem('Secure Boot is enabled with a boot path this repair cannot validate. '
                                 'The existing kernel is retained. A signed official corrected kernel is required for automatic activation.')
        key = Path('/var/lib/shim-signed/mok/MOK.priv')
        cert = Path('/var/lib/shim-signed/mok/MOK.der')
        if not key.is_file() or not cert.is_file():
            raise self.a.Problem('Secure Boot repair requires an existing enrolled signing key. '
                                 'No keys were created, imported, or firmware settings changed. Existing boot remains intact.')
        if subprocess.run(['mokutil', '--test-key', cert], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode:
            raise self.a.Problem('The system signing key is not enrolled. Existing boot remains intact. Enroll it through your distribution before repair.')
        pem = STATE / 'signing-cert.pem'
        self.call(['openssl', 'x509', '-inform', 'DER', '-in', cert, '-out', pem])
        return key, pem

    def boot_backup(self):
        running = release_name(platform.release())
        folder = STATE / 'fallback'
        folder.mkdir(parents=True, exist_ok=True)
        for stem in ('vmlinuz-', 'initrd.img-', 'config-'):
            path = Path('/boot') / (stem + running)
            if not path.is_file():
                raise self.a.Problem('Cannot preserve running-kernel fallback: missing ' + str(path))
            shutil.copy2(path, folder / (stem + running))
        record = {'release': running, 'time': time.time()}
        package = self.call(['dpkg-query', '-S', '/boot/vmlinuz-' + running], capture=True).split(': ', 1)[0]
        auto = set(self.call(['apt-mark', 'showauto'], capture=True).splitlines())
        if package in auto:
            marks = get_json(STATE / 'package-marks.json')
            marks[package] = 'auto'
            self.a.write_json(STATE / 'package-marks.json', marks)
            self.call(['apt-mark', 'manual', package])
        record['protected_package'] = package
        if pop_boot_available():
            manager = PopBoot(self.a)
            state = manager.enable()
            return manager.fallback_record(state)
        elif Path('/boot/grub/grub.cfg').exists():
            record['kind'] = 'grub'
            shutil.copy2('/boot/grub/grub.cfg', folder / 'grub.cfg.before')
            existing = get_json(STATE / 'grub-before.json')
            if not existing:
                if GRUB_OVERRIDE.exists():
                    raise self.a.Problem('An existing GRUB override occupies ' + str(GRUB_OVERRIDE))
                text = self.call(['grub-editenv', 'list'], capture=True)
                saved = next((l.split('=', 1)[1] for l in text.splitlines() if l.startswith('saved_entry=')), '')
                self.a.write_json(STATE / 'grub-before.json', {'saved_entry': saved, 'owned_override': True})
        else:
            raise self.a.Problem('Automatic repair supports Pop systemd-boot or distribution GRUB. Boot configuration was not changed')
        self.a.write_json(STATE / 'fallback.json', record)
        for file in folder.iterdir():
            if file.is_file() and file.name.startswith(('vmlinuz-', 'initrd.img-', 'config-')) and not file.name.endswith(running):
                file.unlink()
        return record

    def prepare_boot(self, release, fallback):
        if fallback['kind'] == 'systemd-boot':
            t2 = T2Boot(self.a)
            if t2.enabled(release):
                t2.capacity(release)
                try:
                    finish_pop_boot(self, release)
                except BaseException:
                    if not t2.keep_working(release):
                        self.rollback_boot()
                    raise
            else:
                finish_pop_boot(self, release)
        else:
            self.a.atomic(GRUB_OVERRIDE, '# Owned by Linux Core Optimizer\nGRUB_DEFAULT=saved\nGRUB_SAVEDEFAULT=false\n')
            self.call(['update-grub'])
            self.call(['grub-set-default', self.grub_entry(fallback['release'])])
            self.call(['grub-reboot', self.grub_entry(release)])

    def grub_entry(self, release):
        text = Path('/boot/grub/grub.cfg').read_text()
        menu = next((m[1] for m in re.finditer(r"^\s*menuentry\s+'([^']+)'[^\n]*", text, re.M)
                     if re.search(r'(?<![A-Za-z0-9_.-])' + re.escape(release) + r'(?![A-Za-z0-9_.-])', m[1])
                     and 'recovery' not in m[1]), None)
        parent = next((m[1] for m in re.finditer(r"^submenu\s+'([^']+)'", text, re.M)), None)
        if not menu or not parent:
            raise self.a.Problem('Cannot identify the exact kernel entry in GRUB: ' + release)
        return parent + '>' + menu

    def rollback_boot(self):
        fallback = get_json(STATE / 'fallback.json')
        if fallback.get('kind') == 'systemd-boot':
            PopBoot(self.a).rollback()
        elif fallback.get('kind') == 'grub':
            # Keep all vendor entries; select the preserved release for the
            # next boot if installation hooks selected a newer failed image.
            entry = self.grub_entry(fallback['release'])
            self.call(['grub-set-default', entry])
            self.call(['grub-reboot', entry])

    def sign_package(self, package, signing, job, release):
        """Sign before dpkg postinst can expose the new image to the bootloader."""
        key, cert = signing
        directory = job / 'signed-package'
        if directory.exists(): shutil.rmtree(directory)
        self.call(['dpkg-deb', '-R', package, directory])
        image = directory / ('boot/vmlinuz-' + release)
        signed = image.with_suffix('.signed')
        self.call(['sbsign', '--key', key, '--cert', cert, '--output', signed, image])
        self.call(['sbverify', '--cert', cert, signed])
        signed.replace(image)
        checks = []
        for path in sorted(directory.rglob('*')):
            if path.is_file() and 'DEBIAN' not in path.relative_to(directory).parts:
                checks.append(hashlib.md5(path.read_bytes(), usedforsecurity=False).hexdigest() + '  ' + str(path.relative_to(directory)))
        (directory / 'DEBIAN/md5sums').write_text('\n'.join(checks) + '\n')
        result = job / ('signed-' + package.name)
        self.call(['dpkg-deb', '--root-owner-group', '-b', directory, result])
        return result

    def external_modules(self):
        return [p.name for p in Path('/sys/module').iterdir()
                if 'O' in (self.a.read(p / 'taint', '') or '')]

    def verify_modules(self, modules, release, signing, build):
        accepted = set()
        if signing:
            for certificate, form in ((signing[1], 'PEM'), (build / 'certs/signing_key.x509', 'DER')):
                text = self.call(['openssl', 'x509', '-in', certificate, '-inform', form,
                                  '-noout', '-ext', 'subjectKeyIdentifier'], capture=True)
                match = re.search(r'((?:[0-9A-Fa-f]{2}:){7,}[0-9A-Fa-f]{2})', text)
                if match: accepted.add(match[1].replace(':', '').lower())
        for module in modules:
            try:
                vermagic = self.call(['modinfo', '-k', release, '-F', 'vermagic', module], capture=True)
            except subprocess.CalledProcessError as exc:
                raise self.a.Problem('External driver ' + module + ' is missing for the repaired kernel. '
                                     'Its matching distribution DKMS package is required. The boot fallback is retained.') from exc
            if not vermagic.startswith(release + ' '):
                raise self.a.Problem('External driver has mismatched kernel ABI: ' + module)
            if signing:
                identity = self.call(['modinfo', '-k', release, '-F', 'sig_key', module], capture=True).replace(':', '').lower()
                if not identity or identity not in accepted:
                    raise self.a.Problem('External driver ' + module + ' was not signed by a verified trusted key. '
                                         'The existing boot fallback is retained. Secure Boot remains enabled.')

    def prune(self):
        records = get_json(STATE / 'kernels.json')
        current = platform.release()
        fallback = get_json(STATE / 'fallback.json')
        keep = {current, fallback.get('release')}
        verified = sorted((k for k in records if records[k].get('boot_verified')),
                          key=lambda k: records[k].get('verified_at', 0), reverse=True)
        keep.update(verified[:2] if current in records else verified[:1])
        if get_json(BOOT_STATE):
            boot = get_json(BOOT_STATE)
            keep = {current} | {role['release'] for key in ('stock', 'active', 'candidate') if (role := boot.get(key))}
        remove = [k for k in records if k not in keep]
        old_origins = [records[k].get('origin', '') for k in remove]
        names = [name for k in remove for name in ('linux-image-' + k, 'linux-headers-' + k)]
        if names:
            installed = self.a.installed_packages()
            names = [name for name in names if name in installed]
        if names:
            # DKMS cleanup scripts change driver state independently of APT's
            # package plan. Prove both retained boot choices before pruning.
            safety = RemovalSafety(self.a)
            with package_lock(self.a):
                snapshot = safety.snapshot()
                safety.runtime(snapshot, desktop=False)
                safety.check_initramfs(snapshot, current)
                protected = {current}
                if fallback.get('release') and fallback['release'] != current:
                    safety.check_modules(snapshot, fallback['release'])
                    safety.check_initramfs(snapshot, fallback['release'])
                    if fallback.get('kind') == 'systemd-boot':
                        if fallback.get('layout') == 2:
                            PopBoot(self.a).verify()
                            protected.add(fallback['release'])
                            continue_fallback = False
                        else:
                            continue_fallback = True
                        # A stale EFI copy is not a verified boot fallback.
                        # Defer pruning rather than rebuilding drivers here.
                        if continue_fallback:
                            destination = Path(fallback['esp']) / fallback['directory']
                            for stem, name in (('vmlinuz-', 'vmlinuz.efi'), ('initrd.img-', 'initrd.img')):
                                if file_hash(destination / name) != file_hash(Path('/boot') / (stem + fallback['release'])):
                                    raise self.a.Problem('The retained EFI fallback needs a fresh driver check. Old kernels were retained.')
                    protected.add(fallback['release'])
                fingerprints = {}
                for retained in protected:
                    fingerprints.update(safety.fingerprints(snapshot, retained))
            guarded_remove(self.a, self, names, protected, fingerprints)
            with package_lock(self.a):
                safety.check_modules(snapshot, current)
                safety.check_initramfs(snapshot, current)
                safety.runtime(snapshot, desktop=False)
            for k in remove:
                records.pop(k)
            self.a.write_json(STATE / 'kernels.json', records)
        if fallback.get('kind') == 'systemd-boot':
            root = Path(fallback['esp']) / 'EFI/LinuxCoreOptimizer'
            for path in root.glob('*'):
                if path.is_dir() and not path.is_symlink() and path.name.startswith(('kernel-', 'candidate-', 'fallback-')):
                    if not any(path.name.endswith('-' + k) for k in keep if k): shutil.rmtree(path)
        # Source/build output is reusable for the current candidate only.
        # The installed image, modules, headers and provenance remain intact.
        for origin in old_origins:
            old = WORK / origin
            if old != WORK and old.is_dir(): shutil.rmtree(old)
        if current in records and records[current].get('boot_verified'):
            job = WORK / records[current]['origin']
            for name in ('build', 'source', 'download', 'apt', 'signed-package'):
                path = job / name
                if path.is_dir() and not path.is_symlink(): shutil.rmtree(path)
            for path in job.glob('*.deb'): path.unlink()
            with contextlib.suppress(FileNotFoundError): (job / 'source-complete').unlink()
        marks = get_json(STATE / 'package-marks.json')
        for name in list(marks):
            if name != fallback.get('protected_package') and name not in ('linux-image-' + current, 'linux-image-unsigned-' + current):
                self.call(['apt-mark', 'auto', name]); marks.pop(name)
        self.a.write_json(STATE / 'package-marks.json', marks)

    def repair(self, release=None, automatic=False, *, build_jobs=None):
        if release is None:
            pending = list((STATE / 'pending').glob('*'))
            if pending:
                candidate = pending[0].name
                for path in pending[1:]:
                    if subprocess.run(['dpkg', '--compare-versions', path.name, 'gt', candidate]).returncode == 0:
                        candidate = path.name
                release = candidate
        self.jobs = default_jobs() if build_jobs is None else build_jobs
        if not isinstance(self.jobs, int) or self.jobs < 1: raise self.a.Problem('Build jobs must be positive')
        release = release_name(release or platform.release())
        STATE.mkdir(parents=True, exist_ok=True)
        WORK.mkdir(parents=True, exist_ok=True)
        image = Path('/boot') / ('vmlinuz-' + release)
        raw = Path('/sys/kernel/btf/vmlinux').read_bytes() if release == platform.release() else extract_btf(image)
        check = WORK / ('check-' + release + '.btf')
        self.a.atomic(check, raw)
        try:
            self.a.check_btf(check)
        except self.a.BTFRepairNeeded:
            pass
        else:
            if release != platform.release():
                T2Boot(self.a).capacity(release)
                self.a.dependencies()
                self.a.build(btf=str(check))
                if get_json(STATE / 'fallback.json').get('kind') in ('grub', 'systemd-boot'):
                    if get_json(STATE / 'hwe.json'):
                        HWEUpgrade(self.a).record_update(release, raw)
                    fallback = self.boot_backup()
                    self.prepare_boot(release, fallback)
                    self.report('reboot_required', 'Official kernel ' + release + ' is compatible and queued for a trial boot.',
                                release=release, candidate=release)
                    return False
            self.report('compatible', 'Kernel ' + release + ' supports the scheduler interfaces.', release=release)
            return False
        if resume_kernel(self, release):
            return True
        T2Boot(self.a).capacity(release, estimate=True)
        self.authorize(release, automatic)
        job = WORK / release
        job.mkdir(parents=True, exist_ok=True)
        self.logfile = STATE / 'repair.log'
        self.reference_units = previous_build_units(self.logfile) or set(get_json(STATE / 'build-progress.json').get('units', []))
        self.logfile.write_text('Linux Core Optimizer kernel setup\n')
        self.report('checking', 'Preparing a matching kernel build for ' + release, release=release, log=str(self.logfile))
        config_path = Path('/boot') / ('config-' + release)
        config = config_path.read_text()
        if config_values(config).get('CONFIG_SCHED_CLASS_EXT') != 'y':
            raise self.a.Problem('Kernel preparation preserves the distribution kernel features.')
        free = shutil.disk_usage(WORK).free
        if free < 40 * 1024**3:
            reusable = int(self.call(['du', '-sk', job], capture=True).split()[0]) * 1024
            if free + reusable < 40 * 1024**3:
                raise self.a.Problem('Kernel build needs 40 GiB of working space in ' + str(WORK) +
                                     ' (free space plus its existing build files). No kernel changed')
        try:
            self.call(['apt-get', '-o', 'DPkg::Lock::Timeout=600', 'update'])
            values = self.tools(config)
            signing = self.signing()
            if signing and any(values.get(key) != 'y' for key in ('CONFIG_MODULE_SIG', 'CONFIG_MODULE_SIG_ALL')):
                raise self.a.Problem('The existing module-signing policy requires a distribution-specific signing pipeline. '
                                     'Automatic repair is stopped. The existing Secure Boot kernel is retained.')
            external = self.external_modules()
            fallback = self.boot_backup()
            # Keep the booted kernel selected during a long background build.
            # A package update may already have changed the vendor's default.
            if fallback['kind'] == 'grub':
                self.a.atomic(GRUB_OVERRIDE, '# Owned by Linux Core Optimizer\nGRUB_DEFAULT=saved\nGRUB_SAVEDEFAULT=false\n')
                self.call(['update-grub'])
            if not T2Boot(self.a).keep_working(release):
                self.rollback_boot()
            self.ensure_builder()
            source, source_version = self.source(release, job)
            pahole = self.pahole()
            build = job / 'build'
            build.mkdir(exist_ok=True)
            self.a.atomic(build / '.config', config)
            self.own(job)
            env = {}
            args = ['make', '-C', source, 'O=' + str(build), 'PAHOLE=' + str(pahole)]
            if values.get('CONFIG_CC_IS_CLANG') == 'y':
                args += ['LLVM=-' + str(int(values['CONFIG_CLANG_VERSION']) // 10000)]
            else:
                cc = 'gcc-' + str(int(values['CONFIG_GCC_VERSION']) // 10000)
                args += ['CC=' + cc, 'HOSTCC=' + cc]
            if values.get('CONFIG_RUST') == 'y':
                rust_args, rust_env = self.rust_toolchain(values, job)
                args += rust_args; env.update(rust_env)
            base = self.call(args + ['-s', 'kernelversion'], builder=True, env=env, capture=True).splitlines()[-1]
            if not release.startswith(base):
                raise self.a.Problem('Source kernel version does not match installed kernel: ' + base + ' versus ' + release)
            suffix = '-lco1-' + hashlib.sha256((source_version + config + PAHOLE_VERSION).encode()).hexdigest()[:8]
            repaired = release + suffix
            if len(repaired) > 64:
                raise self.a.Problem('Repaired release exceeds the kernel UTS name limit')
            if repaired == platform.release():
                raise self.a.Problem('This repair is already the running kernel. Its image and modules will not be overwritten')
            # Command-line LOCALVERSION adds the vendor ABI without changing
            # CONFIG_LOCALVERSION or any functional configuration option.
            local = values.get('CONFIG_LOCALVERSION', '""').strip('"')
            prefix = base + local
            if not release.startswith(prefix):
                raise self.a.Problem('Cannot preserve the vendor kernel local-version layout')
            args += ['LOCALVERSION=' + release[len(prefix):] + suffix]
            self.call(args + ['olddefconfig'], builder=True, env=env)
            self.validate_configuration(config, (build / '.config').read_text(), job)
            got = self.call(args + ['-s', 'kernelrelease'], builder=True, env=env, capture=True).splitlines()[-1]
            if got != repaired:
                raise self.a.Problem('Unexpected rebuilt kernel release: ' + got)
            jobs = self.jobs
            env['DEB_BUILD_OPTIONS'] = 'parallel=' + str(jobs)
            env['DPKG_DEB_COMPRESSOR_TYPE'] = 'zstd'
            env['DPKG_DEB_COMPRESSOR_LEVEL'] = '3'
            env['DPKG_DEB_THREADS_MAX'] = str(jobs)
            # Omit the separate debug-symbol PACKAGE, not BTF/debug generation
            # in the kernel. Runtime image, modules and headers are unchanged.
            env['DEB_BUILD_PROFILES'] = 'pkg.linux-upstream.nokerneldbg pkg.linux.nokerneldbg'
            if values.get('CONFIG_RUST') == 'y':
                self.report('checking', 'Checking Rust/bindgen and compiling kernel Rust prerequisites before the full build…')
                self.call(args + ['rustavailable'], builder=True, env=env)
                self.call(args + ['-j' + str(jobs), 'rust/'], builder=True, env=env)
            self.report('building_kernel', 'Building ' + repaired + ' with ' + str(jobs) + ' workers. Progress: ' + str(self.logfile), candidate=repaired)
            self.call(args + ['-j' + str(jobs), 'bindeb-pkg', 'KDEB_PKGVERSION=' + source_version + '+lco1',
                              'KBUILD_BUILD_USER=lco', 'KBUILD_BUILD_HOST=local', 'INSTALL_MOD_STRIP=1'], builder=True, env=env)
            self.report('validating', 'Checking rebuilt BTF, configuration, packages and scheduler compilation…')
            new_btf = elf_section((build / 'vmlinux').read_bytes(), '.BTF')
            self.validate_configuration(config, (build / '.config').read_text(), job, after_build=True)
            self.a.atomic(job / 'validated.btf', new_btf)
            self.a.check_btf(job / 'validated.btf')
            self.a.dependencies()
            self.a.build(btf=str(job / 'validated.btf'))
            packages = []
            for file in job.glob('*.deb'):
                if file.name.startswith('signed-'): continue  # Previous interrupted signing attempt.
                name = self.call(['dpkg-deb', '-f', file, 'Package'], capture=True)
                if name in ('linux-image-' + repaired, 'linux-headers-' + repaired):
                    packages.append(file)
            if len(packages) != 2:
                raise self.a.Problem('Expected matching image and headers packages. Nothing installed')
            if signing:
                packages = [self.sign_package(p, signing, job, repaired) if p.name.startswith('linux-image-') else p for p in packages]
            image_package = next(p for p in packages if 'linux-image-' in p.name)
            if package_btf(image_package, repaired) != new_btf:
                raise self.a.Problem('Packaged image BTF differs from the validated kernel. Nothing installed')
            record = {'release': repaired, 'origin': release, 'packages': [str(p) for p in packages],
                      'btf_sha256': hashlib.sha256(new_btf).hexdigest(), 'validated': time.time(),
                      'image_sha256': package_image_hash(image_package, repaired),
                      'secure_boot': bool(signing), 'boot_verified': False, 'installed': False,
                      'source': get_json(job / 'origin.json'), 'pahole_version': PAHOLE_VERSION,
                      'original_config_sha256': hashlib.sha256(config.encode()).hexdigest(),
                      'rebuilt_config_sha256': hashlib.sha256((build / '.config').read_bytes()).hexdigest()}
            self.a.write_json(job / 'validation.json', record)
            installed = get_json(STATE / 'kernels.json')
            installed[repaired] = record
            self.a.write_json(STATE / 'kernels.json', installed)
            self.report('installing', 'Validation passed. Installing matching image and headers. Keeping ' + fallback['release'] + '…')
            try:
                self.call(['dpkg', '-i', *sorted(packages, key=lambda p: 'image' in p.name)],
                          env={'parallel_jobs': str(jobs), 'DPKG_DEB_THREADS_MAX': str(jobs)})
                if shutil.which('dkms'):
                    self.call(['dkms', 'autoinstall', '-k', repaired, '-j', str(jobs)])
                self.verify_modules(external, repaired, signing, build)
                self.call(['update-initramfs', '-u', '-k', repaired])
                if not Path('/boot/initrd.img-' + repaired).stat().st_size:
                    raise self.a.Problem('Generated initramfs is empty')
                self.prepare_boot(repaired, fallback)
            except BaseException:
                if not T2Boot(self.a).keep_working(release):
                    self.rollback_boot()
                raise
            record['installed'] = True
            installed[repaired] = record
            self.a.write_json(STATE / 'kernels.json', installed)
            self.report('reboot_required', 'Kernel ready. Restart when convenient, then run: linux-core-optimizer verify', candidate=repaired)
            return True
        except BaseException as exc:
            self.report('failed', 'Kernel setup stopped: ' + str(exc))
            raise

    def check_updates(self):
        if subprocess.run(['systemctl', 'is-enabled', '--quiet', self.a.UNIT], stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL).returncode:
            return
        if T2Boot(self.a).defer_updates():
            return
        boot = get_json(BOOT_STATE)
        if boot.get('trial') and boot.get('healthy_active') != platform.release() and any(
                boot.get(key, {}).get('release') == platform.release() for key in ('active', 'candidate')):
            return
        refresh_boot_drivers(self.a)
        pending = STATE / 'pending'
        pending.mkdir(parents=True, exist_ok=True)
        while True:
            if T2Boot(self.a).defer_updates():
                return
            entries = [p for p in pending.iterdir() if p.is_file()]
            if not entries: return
            newest = entries[0]
            for file in entries[1:]:
                if subprocess.run(['dpkg', '--compare-versions', file.name, 'gt', newest.name]).returncode == 0:
                    newest = file
            release = release_name(newest.name)
            self.report('checking', 'Checking newly installed kernel ' + release + '…',
                        release=release, candidate=None)
            try:
                try:
                    self.repair(release, automatic=True)
                except self.a.KernelUpgradeNeeded:
                    if not get_json(STATE / 'hwe.json') or subprocess.run(
                            ['dpkg', '--compare-versions', release, 'lt', platform.release()]).returncode:
                        raise
                    self.report('compatible', 'Older kernel kept as a fallback. The current HWE kernel remains selected.',
                                candidate=platform.release())
                for file in entries:
                    with contextlib.suppress(FileNotFoundError): file.unlink()
            except BaseException as exc:
                # Keep the job for an explicit retry; no tight retry loop.
                if get_json(STATE / 'job.json').get('phase') not in ('approval_required', 'failed'):
                    self.report('failed', 'Kernel update check stopped: ' + str(exc), release=release)
                raise

    def health(self):
        if subprocess.run(['systemctl', 'is-enabled', '--quiet', self.a.UNIT], stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL).returncode:
            return
        release = platform.release()
        records = get_json(STATE / 'kernels.json')
        record = records.get(release)
        boot = get_json(BOOT_STATE)
        pop_candidate = bool(boot.get('trial') and any(boot.get(name, {}).get('release') == release for name in ('active', 'candidate')))
        hwe = get_json(STATE / 'hwe.json')
        hwe_candidate = hwe.get('release') == release
        t2 = T2Boot(self.a)
        if t2.enabled():
            pop_candidate = any(boot.get(name, {}).get('release') == release for name in ('active', 'candidate'))
            if not record and not hwe_candidate and not pop_candidate:
                t2.defer_updates(refresh=False)
                return
        if not records and not hwe_candidate and not pop_candidate:
            return
        if record and hashlib.sha256(Path('/sys/kernel/btf/vmlinux').read_bytes()).hexdigest() != record['btf_sha256']:
            self.report('failed', 'Running kernel BTF differs from the validated repair. Boot selection is unchanged.')
            return
        for _ in range(60):
            live = get_json(self.a.RUN / 'status.json')
            if self.a.active_name() == 'core_optimizer' and live.get('state') == 'active' and \
                    time.monotonic_ns() - live.get('updated_monotonic_ns', 0) < 5_000_000_000:
                break
            time.sleep(1)
        else:
            self.report('failed', 'Kernel booted, but scheduler activation failed. Boot fallback is retained. See journalctl -u linux-core-optimizer -b.')
            return
        # Check sustained survival, not only the instant attachment response.
        for _ in range(30):
            time.sleep(1)
            if self.a.active_name() != 'core_optimizer':
                self.report('failed', 'Scheduler exited during post-boot validation. Boot fallback is retained.')
                return
        if hwe_candidate:
            try:
                HWEUpgrade(self.a).validate_boot(hwe)
            except Exception as exc:
                self.rollback_boot()
                self.report('failed', 'Post-boot driver check failed. ' + str(exc))
                return
            hwe['boot_verified'] = True
            self.a.write_json(STATE / 'hwe.json', hwe)
        if record or pop_candidate:
            try:
                safety = RemovalSafety(self.a)
                snapshot = safety.snapshot()
                safety.runtime(snapshot, desktop=False)
                safety.check_initramfs(snapshot, release)
            except Exception as exc:
                self.rollback_boot()
                self.report('failed', 'Post-boot driver check failed. The working fallback is retained. ' + str(exc))
                return
        if record:
            record['boot_verified'] = True
            record['verified_at'] = time.time()
            self.a.write_json(STATE / 'kernels.json', records)
        fallback = get_json(STATE / 'fallback.json')
        if (record or pop_candidate) and fallback.get('kind') == 'systemd-boot':
            PopBoot(self.a).commit(release)
        elif fallback.get('kind') == 'grub' and (record or hwe_candidate or get_json(STATE / 'job.json').get('candidate') == release):
            self.call(['grub-set-default', self.grub_entry(release)])
        self.report('active', 'Kernel boot and live scheduler verified: ' + release, candidate=release)
        if get_json(BOOT_STATE):
            subprocess.run(['systemctl', 'start', '--no-block', JOB_UNIT], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try: self.prune()
        except Exception as exc: print('Older kernel files were retained. Details:', exc, flush=True)


class HWEUpgrade(Repair):
    """Use the distribution's signed HWE track. Never add a foreign repository."""
    META = 'linux-generic-hwe-24.04'
    KERNEL_METAS = frozenset((META, 'linux-image-generic-hwe-24.04', 'linux-headers-generic-hwe-24.04'))

    def supported(self):
        values = {}
        for line in Path('/etc/os-release').read_text().splitlines():
            if '=' in line:
                k, v = line.split('=', 1)
                values[k] = v.strip('"')
        system, version = values.get('ID'), values.get('VERSION_ID', '')
        noble = values.get('UBUNTU_CODENAME', values.get('VERSION_CODENAME')) == 'noble'
        if platform.machine() != 'x86_64' or not noble or not (
                (system == 'linuxmint' and version.split('.')[0] == '22') or
                (system == 'ubuntu' and version == '24.04')):
            raise self.a.Problem('Automatic HWE installation supports Linux Mint 22.x and Ubuntu 24.04 on Intel/AMD PCs. '
                                 'Other systems can use their own kernel when doctor confirms the required features.')
        if not Path('/boot/grub/grub.cfg').is_file():
            raise self.a.Problem('Automatic HWE installation needs the distribution GRUB bootloader.')
        if secure_boot() is None:
            raise self.a.Problem('Cannot read Secure Boot status. The current kernel has been kept.')

    @staticmethod
    def transaction_changes(text, installed, allowed_updates=()):
        """Check the actual APT plan, including indirect changes to drivers/libraries."""
        for line in text.splitlines():
            if line.startswith(('Remv ', 'Purg ')):
                raise RuntimeError('The kernel transaction would remove ' + line.split()[1])
            if line.startswith('Inst '):
                name = line.split()[1].split(':')[0]
                if name in installed and name not in allowed_updates:
                    raise RuntimeError('The kernel transaction would change the installed package ' + name)

    def apt_checked(self, packages):
        installed = {p.split(':')[0] for p in self.a.installed_packages()}
        arguments = ['--no-install-recommends', '--no-remove', *map(str, packages)]
        plan = self.call(['apt-get', '-s', 'install', *arguments], capture=True)
        self.transaction_changes(plan, installed, self.KERNEL_METAS)
        # Existing non-kernel packages are pinned to their current versions in
        # this transaction too, closing the gap between simulation and install.
        pinned = self.call(['dpkg-query', '-W', '-f=${binary:Package}\t${Version}\t${db:Status-Status}\n'], capture=True)
        preferences = STATE / 'hwe-transaction.pref'
        records = []
        for line in pinned.splitlines():
            fields = line.split('\t')
            if len(fields) != 3 or fields[2] != 'installed' or fields[0].split(':')[0] in self.KERNEL_METAS:
                continue
            records.append('Package: ' + fields[0] + '\nPin: version ' + fields[1] + '\nPin-Priority: 1001\n')
        self.a.atomic(preferences, '\n'.join(records), 0o600)
        try:
            self.call(['apt-get', '-o', 'Dir::Etc::preferences=' + str(preferences),
                       '-o', 'Dir::Etc::preferencesparts=-', '-o', 'DPkg::Lock::Timeout=600',
                       'install', '-y', *arguments])
        finally:
            preferences.unlink(missing_ok=True)
        # Official HWE kernels and their driver support stay managed by APT.
        # They must not be removed by optimizer dependency cleanup.

    def cache(self):
        try:
            import apt
        except ImportError as exc:
            raise self.a.Problem('The distribution python3-apt package is required. Run this installer with /usr/bin/python3.') from exc
        return apt.Cache()

    def candidate(self, cache, name):
        if name not in cache or cache[name].candidate is None:
            raise self.a.Problem('No official HWE candidate is available for ' + name + '. Refresh your distribution updates first.')
        version = cache[name].candidate
        if not any(o.trusted and o.origin == 'Ubuntu' and o.archive in ('noble', 'noble-updates', 'noble-security')
                   for o in version.origins):
            raise self.a.Problem('The candidate for ' + name + ' is not from the supported Ubuntu 24.04 archives.')
        return version

    def target(self, cache):
        meta = self.candidate(cache, self.META)
        image_meta = self.candidate(cache, 'linux-image-generic-hwe-24.04')
        names = [d.name for group in image_meta.get_dependencies('Depends') for d in group.or_dependencies
                 if re.fullmatch(r'linux-image-\d[^ ]*-generic', d.name)]
        if len(names) != 1:
            raise self.a.Problem('Cannot identify the exact signed HWE image.')
        image = self.candidate(cache, names[0])
        release = release_name(names[0].removeprefix('linux-image-'))
        headers = self.candidate(cache, 'linux-headers-' + release)
        return meta, image, headers, release

    def external_snapshot(self):
        result = {}
        for name in self.external_modules():
            version = self.a.read(Path('/sys/module') / name / 'version')
            if version is None:
                version = self.call(['modinfo', '-F', 'version', name], capture=True)
            result[name] = version
        return result

    def graphics_snapshot(self):
        result = {}
        for device in Path('/sys/bus/pci/devices').iterdir():
            if not (self.a.read(device / 'class') or '').startswith('0x03'):
                continue
            driver = device / 'driver'
            if driver.is_symlink():
                result[device.name] = driver.resolve().name
        return result

    def verify_graphics_modules(self, expected, release):
        # AMD/Intel graphics normally use the distribution kernel's modules.
        # No Mesa, firmware or proprietary userspace packages are substituted.
        for driver in set(expected.values()):
            filename = self.call(['modinfo', '-k', release, '-F', 'filename', driver], capture=True)
            if not filename:
                raise self.a.Problem('The new kernel is missing the graphics module ' + driver + '.')

    def nvidia_source(self, cache, expected):
        version = expected.get('nvidia')
        if not version:
            return []
        if version.split('.')[0] == '470':
            raise self.a.Problem('NVIDIA 470 does not support this HWE kernel. The installed driver and kernel have been kept.')
        status = self.call(['dkms', 'status'], capture=True) if shutil.which('dkms') else ''
        if re.search(r'^nvidia[/,]\s*' + re.escape(version) + r'(?:[,/:\s]|$)', status, re.M):
            return ['dkms']
        license_text = self.call(['modinfo', '-F', 'license', 'nvidia'], capture=True)
        name = 'nvidia-dkms-' + version.split('.')[0] + ('-open' if 'MIT' in license_text else '')
        if name in cache:
            for candidate in cache[name].versions:
                upstream = candidate.version.split(':')[-1].split('-')[0]
                if upstream == version and any(o.trusted and o.origin == 'Ubuntu' for o in candidate.origins):
                    return ['dkms', name + '=' + candidate.version]
        raise self.a.Problem('NVIDIA ' + version + ' is running, but matching DKMS source is unavailable. '
                             'The installer will not replace that driver. The existing kernel is unchanged.')

    def trusted_driver_keys(self):
        trusted = set()
        sb = secure_boot()
        if sb is None:
            raise self.a.Problem('Cannot verify Secure Boot state.')
        if sb:
            for cert in (Path('/var/lib/shim-signed/mok/MOK.der'), Path('/var/lib/dkms/mok.pub')):
                if not cert.is_file() or subprocess.run(['mokutil', '--test-key', str(cert)],
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode:
                    continue
                text = self.call(['openssl', 'x509', '-inform', 'DER', '-in', cert,
                                  '-noout', '-ext', 'subjectKeyIdentifier'], capture=True)
                found = re.search(r'((?:[0-9A-Fa-f]{2}:){7,}[0-9A-Fa-f]{2})', text)
                if found: trusted.add(found[1].replace(':', '').lower())
        return trusted

    def verify_external(self, expected, release):
        sb = secure_boot()
        trusted = self.trusted_driver_keys()
        for name, version in expected.items():
            vermagic = self.call(['modinfo', '-k', release, '-F', 'vermagic', name], capture=True)
            actual = self.call(['modinfo', '-k', release, '-F', 'version', name], capture=True)
            if not vermagic.startswith(release + ' ') or actual != version:
                raise self.a.Problem('Driver ' + name + ' does not match the running driver version for kernel ' + release +
                                     '. The current boot kernel has been kept.')
            if sb:
                key = self.call(['modinfo', '-k', release, '-F', 'sig_key', name], capture=True).replace(':', '').lower()
                if not key or key not in trusted:
                    raise self.a.Problem('Driver ' + name + ' needs an enrolled signing key for the new kernel. '
                                         'Secure Boot and the current boot kernel are unchanged.')

    def boot_ready(self):
        filesystem = self.call(['grub-probe', '--target=fs', '/boot/grub'], capture=True)
        abstraction = self.call(['grub-probe', '--target=abstraction', '/boot/grub'], capture=True)
        if filesystem != 'ext2' or abstraction:
            raise self.a.Problem('Automatic trial boot needs GRUB on an ext2/ext3/ext4 filesystem without an LVM/RAID/encryption layer. '
                                 'Install the HWE kernel through Mint Update Manager on this boot layout, then rerun install after reboot.')
        if 'save_env next_entry' not in Path('/boot/grub/grub.cfg').read_text():
            raise self.a.Problem('GRUB does not support the required one-time boot selection on this installation.')

    def install_kernel(self, build_jobs=None):
        self.supported()
        self.boot_ready()
        STATE.mkdir(parents=True, exist_ok=True)
        WORK.mkdir(parents=True, exist_ok=True)
        self.jobs = default_jobs() if build_jobs is None else build_jobs
        self.logfile = STATE / 'repair.log'
        self.logfile.write_text('Linux Core Optimizer official HWE installation\n')
        self.report('checking', 'Checking the official HWE kernel and existing drivers.')
        self.call(['apt-get', '-o', 'DPkg::Lock::Timeout=600', 'update'])
        cache = self.cache()
        meta, image, headers, release = self.target(cache)
        expected = self.external_snapshot()
        graphics = self.graphics_snapshot()
        driver_packages = self.nvidia_source(cache, expected)
        if expected and secure_boot() and not self.trusted_driver_keys():
            raise self.a.Problem('Secure Boot needs an enrolled DKMS signing key for the existing external drivers. '
                                 'Enroll the distribution driver key first. The current kernel is unchanged.')
        stage = WORK / ('hwe-' + release)
        stage.mkdir(parents=True, exist_ok=True)
        download = stage / 'download'
        download.mkdir(exist_ok=True)
        self.call(['apt-get', 'download', image.package.name + '=' + image.version], cwd=download)
        packages = list(download.glob('linux-image-*.deb'))
        matching = [p for p in packages if self.call(['dpkg-deb', '-f', p, 'Version'], capture=True) == image.version]
        if len(matching) != 1:
            raise self.a.Problem('Cannot identify the downloaded HWE image.')
        btf = package_btf(matching[0], release)
        self.a.atomic(stage / 'candidate.btf', btf)
        self.a.check_btf(stage / 'candidate.btf')
        self.a.build(btf=str(stage / 'candidate.btf'))
        header_spec = headers.package.name + '=' + headers.version
        meta_spec = self.META + '=' + meta.version
        installed = {p.split(':')[0] for p in self.a.installed_packages()}
        plan = self.call(['apt-get', '-s', 'install', '--no-remove', '--no-install-recommends',
                          header_spec, meta_spec, *driver_packages], capture=True)
        self.transaction_changes(plan, installed, self.KERNEL_METAS)
        for folder, minimum in ((Path('/boot'), 512*1024**2), (Path('/usr'), 2*1024**3)):
            if shutil.disk_usage(folder).free < minimum:
                raise self.a.Problem('Not enough free space in ' + str(folder) + ' for the HWE kernel and driver build.')
        if not sys.stdin.isatty():
            raise self.a.Problem('Run install in a terminal to confirm the HWE kernel installation.')
        print('\nInstall official Ubuntu HWE kernel ' + release + ' for this Mint/Ubuntu installation.\n'
              'NVIDIA and other loaded external drivers keep their current versions.\n'
              'The current kernel stays available. No reboot happens automatically.\n')
        if input('Install this kernel? [y/N] ').strip().lower() not in ('y', 'yes'):
            raise self.a.Problem('Kernel installation declined.')
        fallback = self.boot_backup()
        self.a.atomic(GRUB_OVERRIDE, '# Owned by Linux Core Optimizer\nGRUB_DEFAULT=saved\nGRUB_SAVEDEFAULT=false\n')
        self.call(['update-grub'])
        self.rollback_boot()
        try:
            self.report('installing', 'Preparing headers and the existing driver versions.')
            self.apt_checked([header_spec, *driver_packages])
            if expected:
                if not shutil.which('dkms'):
                    raise self.a.Problem('Loaded external drivers need DKMS before installing this kernel.')
                self.call(['dkms', 'autoinstall', '-k', release, '-j', str(self.jobs)])
                self.verify_external(expected, release)
            # Driver builds must pass before the new image is installed.
            self.apt_checked([meta_spec])
            if extract_btf('/boot/vmlinuz-' + release) != btf:
                raise self.a.Problem('The installed image differs from the validated HWE image.')
            self.verify_external(expected, release)
            self.verify_graphics_modules(graphics, release)
            self.call(['update-initramfs', '-u', '-k', release])
            if not Path('/boot/initrd.img-' + release).stat().st_size:
                raise self.a.Problem('The new initramfs is empty.')
            record = {'release': release, 'origin': fallback['release'], 'package': self.META,
                      'version': meta.version, 'external_drivers': expected,
                      'graphics_drivers': graphics,
                      'btf_sha256': hashlib.sha256(btf).hexdigest(), 'boot_verified': False}
            self.a.write_json(STATE / 'hwe.json', record)
            self.prepare_boot(release, fallback)
            self.report('reboot_required', 'Kernel ready. Reboot, then run: linux-core-optimizer verify', candidate=release)
            return True
        except BaseException as exc:
            self.rollback_boot()
            self.report('failed', 'Kernel installation stopped. The previous boot kernel is retained. ' + str(exc))
            raise

    def record_update(self, release, btf):
        with contextlib.ExitStack() as stack:
            for name in ('/var/lib/dpkg/lock-frontend', '/var/lib/dpkg/lock'):
                handle = stack.enter_context(open(name, 'a'))
                fcntl.lockf(handle, fcntl.LOCK_EX)
            self._record_update_locked(release, btf)

    def _record_update_locked(self, release, btf):
        # A distribution update can legitimately update NVIDIA too. Require the
        # target kernel to have the same installed module version as the current
        # kernel, rather than forcing the pre-reboot in-memory driver version.
        expected = {}
        for name in self.external_modules():
            expected[name] = self.call(['modinfo', '-k', platform.release(), '-F', 'version', name], capture=True)
        self.verify_external(expected, release)
        graphics = self.graphics_snapshot()
        self.verify_graphics_modules(graphics, release)
        previous = get_json(STATE / 'hwe.json')
        previous.update(release=release, origin=platform.release(), external_drivers=expected,
                        graphics_drivers=graphics,
                        btf_sha256=hashlib.sha256(btf).hexdigest(), boot_verified=False)
        self.a.write_json(STATE / 'hwe.json', previous)

    def validate_boot(self, record):
        if hashlib.sha256(Path('/sys/kernel/btf/vmlinux').read_bytes()).hexdigest() != record['btf_sha256']:
            raise self.a.Problem('The running HWE kernel differs from the checked image.')
        expected = record.get('external_drivers', {})
        self.verify_external(expected, platform.release())
        for address, driver in record.get('graphics_drivers', {}).items():
            binding = Path('/sys/bus/pci/devices') / address / 'driver'
            if not binding.is_symlink() or binding.resolve().name != driver:
                raise self.a.Problem('The graphics device ' + address + ' did not bind to ' + driver +
                                     '. The previous boot kernel remains the default.')
        if 'nvidia' in expected:
            if self.a.read('/sys/module/nvidia/version') != expected['nvidia']:
                raise self.a.Problem('NVIDIA did not load the expected driver. The previous boot kernel remains the default.')
            subprocess.run(['nvidia-smi', '-L'], check=True, stdout=subprocess.DEVNULL,
                           stderr=subprocess.PIPE, timeout=20)


def install_hooks(app):
    STATE.mkdir(parents=True, exist_ok=True)
    (STATE / 'pending').mkdir(exist_ok=True)
    content = '#!/bin/sh\n# Owned by Linux Core Optimizer\n' + \
              'exec ' + CMD + ' kernel-notify --kernel "$1"\n'
    for path in (HOOK, AUTOSTART):
        if path.exists() and 'Linux Core Optimizer' not in path.read_text():
            raise app.Problem('Unrelated file occupies ' + str(path))
    app.atomic(HOOK, content, 0o755)
    job = '''[Unit]
Description=Linux Core Optimizer kernel updates
After=network-online.target linux-core-optimizer-health.service
Wants=network-online.target

[Service]
Type=exec
ExecStart=/usr/local/bin/linux-core-optimizer kernel-work
TimeoutStartSec=infinity
Nice=10
IOSchedulingClass=best-effort
IOSchedulingPriority=7
UMask=0022

[Install]
WantedBy=multi-user.target
'''
    health = '''[Unit]
Description=Linux Core Optimizer post-boot validation
After=linux-core-optimizer.service

[Service]
Type=exec
ExecStart=/usr/local/bin/linux-core-optimizer kernel-health
TimeoutStartSec=180

[Install]
WantedBy=multi-user.target
'''
    for name, data in ((JOB_UNIT, job), (WATCH_UNIT, health)):
        path = Path('/etc/systemd/system') / name
        if path.exists() and 'Linux Core Optimizer' not in path.read_text():
            raise app.Problem('Unrelated unit occupies ' + str(path))
        app.atomic(path, data)
    install_driver_hooks(app)
    app.atomic(AUTOSTART, '[Desktop Entry]\nType=Application\nName=Linux Core Optimizer update notices\n'
               'Exec=' + CMD + ' desktop-watch\nNoDisplay=true\nX-GNOME-Autostart-enabled=true\n')
    app.systemctl('daemon-reload')
    app.systemctl('enable', JOB_UNIT)
    app.systemctl('enable', WATCH_UNIT)


def notify(app, release):
    # Package hooks must not wait for APT or start a recursive build.
    if '-lco1' in release:
        return
    if subprocess.run(['systemctl', 'is-enabled', '--quiet', app.UNIT], stdout=subprocess.DEVNULL,
                      stderr=subprocess.DEVNULL).returncode:
        return
    release_name(release)
    app.atomic(STATE / 'pending' / release, '\n')
    subprocess.run(['systemctl', 'start', '--no-block', JOB_UNIT], check=False)


def progress():
    meter = Progress('Kernel update')
    meter.transient = True
    last = None
    try:
        while True:
            state = get_json(STATE / 'job.json')
            phase = state.get('phase')
            if phase in ('active', 'compatible', 'failed', 'reboot_required', 'approval_required'):
                meter.close()
                if sys.stdout.isatty(): print('\r\x1b[2K', end='')
                print(state.get('message', ''))
                if sys.stdin.isatty(): input('Press Enter to close. ')
                return
            value = state.get('progress')
            if value != last or not value:
                if meter.closed:
                    meter = Progress('Kernel update')
                    meter.transient = True
                meter.draw(value)
                last = value
            time.sleep(1)
    finally:
        meter.close()


def desktop_watch():
    # One lightweight user process, sleeping on an inotify descriptor. No root
    # GUI processes, shell interpolation, polling loop, or password handling.
    if os.geteuid() == 0 or not STATE.is_dir():
        return
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    fd = libc.inotify_init1(os.O_CLOEXEC)
    if fd < 0: return
    watch = libc.inotify_add_watch(fd, os.fsencode(STATE), 0x80 | 0x8)  # MOVED_TO, CLOSE_WRITE
    if watch < 0:
        os.close(fd); return
    seen = None
    opened = None
    failure_seen = None
    active_phases = ('checking', 'building_tools', 'downloading_source', 'building_kernel', 'validating', 'installing')
    try:
        while True:
            value = get_json(STATE / 'job.json')
            token = (value.get('release'), value.get('phase'))
            if token != seen and value.get('phase') in (*active_phases, 'approval_required', 'failed', 'reboot_required'):
                if shutil.which('notify-send'):
                    subprocess.Popen(['notify-send', 'Linux Core Optimizer', value.get('message', '')])
                if value.get('phase') in active_phases and opened != value.get('release'):
                    terminal = shutil.which('x-terminal-emulator')
                    if terminal:
                        subprocess.Popen([terminal, '-e', CMD, 'kernel-progress'])
                        opened = value.get('release')
            seen = token
            failure = get_json(STATE / 'service-failure.json')
            try: boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
            except OSError: boot = None
            if failure.get('boot_id') == boot and failure.get('time') != failure_seen:
                failure_seen = failure.get('time')
                if failure.get('message') and shutil.which('notify-send'):
                    subprocess.Popen(['notify-send', '--urgency=critical', 'Linux Core Optimizer', failure['message']])
            os.read(fd, 65536)
    finally:
        os.close(fd)


def uninstall_hooks(app):
    uninstall_driver_hooks(app)
    for name in (JOB_UNIT, WATCH_UNIT):
        subprocess.run(['systemctl', 'disable', '--now', name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        path = Path('/etc/systemd/system') / name
        if path.exists() and 'Linux Core Optimizer' in path.read_text(): path.unlink()
    for path in (HOOK, AUTOSTART):
        if path.exists() and 'Linux Core Optimizer' in path.read_text(): path.unlink()
    app.systemctl('daemon-reload')


# Uninstall transactions deliberately have their own readiness checks. A
# directory under /lib/modules does not prove that a GPU driver exists there.
UNINSTALL_APT_HOOK = Path('/etc/apt/apt.conf.d/99-linux-core-optimizer-uninstall')
UNINSTALL_SCHEMA = 2
UNINSTALL_STABLE_SECONDS = 30
NVIDIA_BOOT_MODULES = ('nvidia', 'nvidia_modeset', 'nvidia_drm', 'nvidia_uvm')


def file_hash(path):
    digest = hashlib.sha256()
    with Path(path).open('rb') as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


@contextlib.contextmanager
def package_lock(app, timeout=600):
    """Serialize driver preparation with distribution package transactions."""
    handles = []
    try:
        if not Path('/var/lib/dpkg/status').is_file():
            yield
            return
        deadline = time.monotonic() + timeout
        announced = False
        for name in ('lock-frontend', 'lock'):
            handle = (Path('/var/lib/dpkg') / name).open('a')
            handles.append(handle)
            while True:
                try:
                    fcntl.lockf(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise app.Problem('The package manager is busy. Kernel files were retained. Retry uninstall when updates finish.')
                    if not announced:
                        print('Waiting for the package manager…', flush=True)
                        announced = True
                    time.sleep(1)
        yield
    finally:
        for handle in reversed(handles):
            handle.close()


def removal_plan(app, repair, names, protected=()):
    if not names:
        return []
    if any(not re.fullmatch(r'[a-z0-9][a-z0-9+.:_-]*', name) for name in names):
        raise app.Problem('Invalid package name in removal records. No packages removed.')
    plan = repair.call(['apt-get', '-s', '-o', 'APT::Get::AutomaticRemove=false', 'remove', *names], capture=True)
    proposed = {line.split()[1].split(':')[0] for line in plan.splitlines() if line.startswith(('Remv ', 'Purg '))}
    allowed = {name.split(':')[0] for name in names}
    if proposed - allowed:
        raise app.Problem('Removal would affect other packages: ' + ', '.join(sorted(proposed - allowed)) + '. Kernel files and removal records were retained.')
    for release in protected:
        if any(name in proposed for name in ('linux-image-' + release, 'linux-image-unsigned-' + release,
                                             'linux-modules-' + release, 'linux-headers-' + release)):
            raise app.Problem('Removal would affect a protected kernel: ' + release)
    return plan


def guarded_remove(app, repair, names, protected=(), fingerprints=None):
    """The actual APT transaction must use the state checked by its simulation."""
    if not names:
        return
    with package_lock(app):
        removal_plan(app, repair, names, protected)
        status = Path('/var/lib/dpkg/status')
        if not status.is_file():
            raise app.Problem('Package database is unavailable. No packages removed.')
        stamp = file_hash(status)
        expected = dict(fingerprints or {})
        for path, digest in expected.items():
            if not Path(path).is_file() or file_hash(path) != digest:
                raise app.Problem('Protected boot or driver files changed. Recheck uninstall before removing kernels.')
    # APT owns its normal locks while this hook runs. The one-time marker
    # allows further dpkg invocations within the same APT transaction.
    STATE.mkdir(parents=True, exist_ok=True)
    directory = Path(tempfile.mkdtemp(prefix='.uninstall-apt-', dir=STATE))
    guard, marker = directory / 'guard.py', directory / 'checked'
    pending = get_json(STATE / 'uninstall.json')
    token = pending.get('commit_token', '')
    source = '''import hashlib, json, pathlib, sys
def digest(p):
    h=hashlib.sha256()
    with pathlib.Path(p).open('rb') as f:
        for b in iter(lambda:f.read(1048576),b''):h.update(b)
    return h.hexdigest()
marker=pathlib.Path(MARKER)
if not marker.exists():
    try:
        good=digest('/var/lib/dpkg/status')==STAMP and all(digest(p)==h for p,h in EXPECTED.items())
        if TOKEN:
            plan=json.loads(pathlib.Path(PLAN).read_text())
            good=good and plan.get('phase')=='committing' and plan.get('commit_token')==TOKEN
    except (OSError, ValueError):
        good=False
    if not good:
        sys.exit('Package or boot state changed after validation. Removal stopped. Retry uninstall.')
    marker.touch(exist_ok=False)
'''.replace('MARKER', repr(str(marker))).replace('STAMP', repr(stamp)).replace('EXPECTED', repr(expected)).replace('TOKEN', repr(token)).replace('PLAN', repr(str(STATE / 'uninstall.json')))
    app.atomic(guard, source, 0o600)
    try:
        repair.call(['apt-get', '-o', 'DPkg::Lock::Timeout=600', '-o', 'APT::Get::AutomaticRemove=false',
                     '-o', 'DPkg::Pre-Invoke::=' + shlex.join([sys.executable, str(guard)]),
                     'remove', '-y', *names], env={'LCO_UNINSTALL_TRANSACTION': token})
    finally:
        guard.unlink(missing_ok=True)
        marker.unlink(missing_ok=True)
        directory.rmdir()


class RemovalSafety:
    def __init__(self, app):
        self.a = app
        self.repair = Repair(app)
        self.hardware = HWEUpgrade(app)

    def info(self, release, module, field):
        return self.repair.call(['modinfo', '-k', release, '-F', field, module], capture=True)

    def service_property(self, unit, key):
        value = subprocess.run(['systemctl', 'show', unit, '--property=' + key, '--value'],
                               text=True, capture_output=True, timeout=10)
        return value.stdout.strip() if value.returncode == 0 else ''

    def desktop_expected(self):
        if self.service_property('display-manager.service', 'LoadState') != 'loaded':
            return False
        active = self.service_property('display-manager.service', 'ActiveState') == 'active'
        enabled = subprocess.run(['systemctl', 'is-enabled', '--quiet', 'display-manager.service'],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0
        return active or enabled

    def snapshot(self):
        running = release_name(platform.release())
        graphics = self.hardware.graphics_snapshot()
        modules = set(self.repair.external_modules())
        if 'nvidia' in graphics.values() or 'nvidia' in modules:
            modules.update(NVIDIA_BOOT_MODULES)
        expected = {}
        for name in sorted(modules):
            if not self.info(running, name, 'vermagic').startswith(running + ' '):
                raise self.a.Problem('The working kernel has missing or mismatched driver files: ' + name + '. Finish its driver update before uninstalling. No kernel will be removed.')
            expected[name] = self.info(running, name, 'version')
        # Use installed on-disk versions, not an older module still resident
        # in RAM after a driver-package update.
        if 'nvidia' in expected:
            version = expected['nvidia']
            if not re.fullmatch(r'\d+(?:\.\d+){1,3}', version):
                raise self.a.Problem('Cannot identify the installed NVIDIA module version.')
            result = subprocess.run(['dpkg-query', '-W', '-f=${Version}\t${db:Status-Status}\n',
                                     'libnvidia-compute-' + version.split('.')[0] + ':amd64'],
                                    text=True, capture_output=True)
            for line in result.stdout.splitlines():
                fields = line.split('\t')
                if len(fields) == 2 and fields[1] == 'installed' and fields[0].split(':')[-1].split('-')[0] != version:
                    raise self.a.Problem('NVIDIA libraries and kernel driver files do not match. Finish the driver update before uninstalling.')
        desktop = self.desktop_expected()
        if desktop and not graphics:
            displays = [device for device in Path('/sys/bus/pci/devices').iterdir()
                        if self.a.read(device / 'class', '').startswith('0x03')]
            if displays:
                raise self.a.Problem('No display device has a bound driver. Boot cleanup is paused.')
        return {'drivers': expected, 'graphics': graphics, 'desktop': desktop}

    @staticmethod
    def early_modules(plan):
        # Other external drivers must remain usable, but forcing unrelated
        # modules (for example VirtualBox) to load in early boot is unnecessary.
        return set(plan.get('graphics', {}).values()) | (set(NVIDIA_BOOT_MODULES[:3]) if 'nvidia' in plan.get('drivers', {}) else set())

    def check_modules(self, plan, release):
        self.hardware.verify_external(plan.get('drivers', {}), release)
        self.hardware.verify_graphics_modules(plan.get('graphics', {}), release)

    def check_image(self, release):
        release_name(release)
        for stem in ('vmlinuz-', 'initrd.img-'):
            path = Path('/boot') / (stem + release)
            if not path.is_file() or not path.stat().st_size:
                raise self.a.Problem('Missing kernel boot file: ' + str(path))
        if not (Path('/lib/modules') / release).is_dir():
            raise self.a.Problem('Kernel modules are missing for ' + release)

    def check_initramfs(self, plan, release, image=None):
        image = image or Path('/boot') / ('initrd.img-' + release)
        if not plan.get('drivers') and not plan.get('graphics'):
            return
        listing = self.repair.call(['lsinitramfs', image], capture=True)
        names = {Path(line).name.split('.ko', 1)[0].replace('-', '_')
                 for line in listing.splitlines() if re.search(r'\.ko(?:\.(?:xz|gz|zst))?$', line)
                 and re.search(r'(?:^|/)lib/modules/' + re.escape(release) + r'/', line)}
        required = self.early_modules(plan)
        for module in required:
            if self.info(release, module, 'filename') == '(builtin)':
                continue
            if module.replace('-', '_') not in names:
                raise self.a.Problem('The initramfs is missing required driver ' + module + ' for ' + release)
        if 'nvidia' in plan.get('drivers', {}):
            for firmware in self.info(release, 'nvidia', 'firmware').splitlines():
                if firmware and '*' not in firmware and firmware not in listing:
                    raise self.a.Problem('The initramfs is missing NVIDIA firmware: ' + firmware)

    def nvidia_registered(self, release, version):
        if not shutil.which('dkms'):
            return False
        state = subprocess.run(['dkms', 'status', '-m', 'nvidia', '-v', version, '-k', release],
                               text=True, capture_output=True)
        pattern = (r'^nvidia(?:/|,\s*)' + re.escape(version) + r',\s*' + re.escape(release) +
                   r',\s*[^:]+:\s*installed(?:\s|$)')
        return state.returncode == 0 and any(re.search(pattern, line) for line in state.stdout.splitlines())

    def prepare(self, plan, release):
        self.check_image(release)
        if 'nvidia' in plan.get('drivers', {}):
            version = plan['drivers']['nvidia']
            # A copied .ko without a DKMS registration is not sufficient:
            # removing the last registered kernel can delete the DKMS tree.
            registered = self.nvidia_registered(release, version)
            try:
                filename = self.info(release, 'nvidia', 'filename')
            except subprocess.CalledProcessError:
                filename = ''
            if not registered and '/updates/dkms/' in filename:
                if not shutil.which('dkms') or not (Path('/usr/src') / ('nvidia-' + version) / 'dkms.conf').is_file():
                    raise self.a.Problem('The NVIDIA DKMS registration or matching source is missing for ' + release + '. The working kernel is retained.')
                self.repair.call(['dkms', 'install', '--force', '-m', 'nvidia', '-v', version,
                                  '-k', release, '-j', str(self.repair.jobs)])
        try:
            self.check_modules(plan, release)
        except (self.a.Problem, subprocess.CalledProcessError):
            if not shutil.which('dkms') or not (Path('/lib/modules') / release / 'build/Makefile').is_file():
                raise self.a.Problem('Required drivers or headers are missing for ' + release + '. Install its distribution headers and matching driver source, then retry. The working kernel is retained.')
            print('Preparing drivers for ' + release + '…', flush=True)
            error = None
            if 'nvidia' in plan.get('drivers', {}):
                version = plan['drivers']['nvidia']
                if not (Path('/usr/src') / ('nvidia-' + version) / 'dkms.conf').is_file():
                    raise self.a.Problem('Matching NVIDIA source ' + version + ' is missing. Reinstall the distribution NVIDIA DKMS/source package, then retry. No kernel was selected or removed.')
                try:
                    self.repair.call(['dkms', 'install', '--force', '-m', 'nvidia', '-v', version,
                                      '-k', release, '-j', str(self.repair.jobs)])
                except (self.a.Problem, subprocess.CalledProcessError) as exc:
                    error = exc
            try:
                self.check_modules(plan, release)
            except (self.a.Problem, subprocess.CalledProcessError):
                try:
                    self.repair.call(['dkms', 'autoinstall', '-k', release, '-j', str(self.repair.jobs)])
                except (self.a.Problem, subprocess.CalledProcessError) as exc:
                    error = exc
            try:
                self.check_modules(plan, release)
            except (self.a.Problem, subprocess.CalledProcessError) as exc:
                raise self.a.Problem('Required drivers could not be prepared for ' + release + '. The working kernel and fallback were retained. ' + str(error or exc)) from exc
        if 'nvidia' in plan.get('drivers', {}) and '/updates/dkms/' in self.info(release, 'nvidia', 'filename'):
            if not self.nvidia_registered(release, plan['drivers']['nvidia']):
                raise self.a.Problem('NVIDIA files exist but DKMS has not registered this exact kernel: ' + release + '. The working kernel is retained.')
        # Generate a new image without invoking boot-selection hooks. Nothing
        # is selected until the complete image has passed verification.
        if not shutil.which('mkinitramfs') or not shutil.which('lsinitramfs'):
            raise self.a.Problem('mkinitramfs and lsinitramfs are required before switching kernels.')
        STATE.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix='.uninstall-initramfs-', dir=STATE) as directory:
            config = Path(directory) / 'config'
            shutil.copytree('/etc/initramfs-tools', config, symlinks=True)
            with (config / 'modules').open('a') as modules:
                modules.write('\n' + '\n'.join(sorted(self.early_modules(plan))) + '\n')
            choices = (('zstd', 'CONFIG_RD_ZSTD=y'), ('gzip', 'CONFIG_RD_GZIP=y'))
            kernel_config = self.a.read(Path('/boot') / ('config-' + release), '')
            compressor = next((name for name, flag in choices if flag in kernel_config and shutil.which(name)), None)
            if compressor is None:
                raise self.a.Problem('A supported initramfs compressor is unavailable. Kernel selection is unchanged.')
            fd, temporary = tempfile.mkstemp(prefix='.lco-initrd-', dir='/boot')
            os.close(fd)
            temporary = Path(temporary)
            try:
                self.repair.call(['mkinitramfs', '-d', config, '-c', compressor, '-o', temporary, release])
                self.check_initramfs(plan, release, temporary)
                self.check_modules(plan, release)
                with temporary.open('rb') as image:
                    os.fsync(image.fileno())
                os.replace(temporary, Path('/boot') / ('initrd.img-' + release))
            finally:
                temporary.unlink(missing_ok=True)

    def fingerprints(self, plan, release):
        paths = [Path('/boot') / (stem + release) for stem in ('vmlinuz-', 'initrd.img-')]
        for module in set(plan.get('drivers', {})) | set(plan.get('graphics', {}).values()):
            name = self.info(release, module, 'filename')
            if name and name != '(builtin)':
                path = Path(name).resolve()
                if not path.is_relative_to((Path('/lib/modules') / release).resolve()):
                    raise self.a.Problem('Driver file is outside its kernel module directory: ' + name)
                paths.append(path)
        return {str(path): file_hash(path) for path in paths}

    def check_fingerprints(self, plan):
        for name, expected in plan.get('fingerprints', {}).items():
            if not Path(name).is_file() or file_hash(name) != expected:
                raise self.a.Problem('Prepared kernel or driver files changed. Re-run uninstall to prepare a fresh kernel switch.')

    def local_desktop(self):
        result = subprocess.run(['loginctl', 'list-sessions', '--no-legend', '--no-pager'],
                                text=True, capture_output=True, timeout=10)
        if result.returncode:
            return False
        compositors = {'cosmic-comp', 'gnome-shell', 'cinnamon', 'kwin_wayland', 'kwin_x11',
                       'Xorg', 'sway', 'weston', 'Hyprland'}
        for line in result.stdout.splitlines():
            fields = line.split()
            if not fields:
                continue
            session = subprocess.run(['loginctl', 'show-session', fields[0], '--no-pager',
                                      '-p', 'Active', '-p', 'Remote', '-p', 'Class', '-p', 'Type', '-p', 'User', '-p', 'Service'],
                                     text=True, capture_output=True, timeout=10)
            values = dict(item.split('=', 1) for item in session.stdout.splitlines() if '=' in item)
            if values.get('Active') != 'yes' or values.get('Remote') != 'no' or not values.get('Class', '').startswith('user'):
                continue
            if values.get('Type') in ('wayland', 'x11'):
                return True
            # Some greetd versions identify an otherwise working graphical
            # session as tty/unspecified. Require its user's actual compositor.
            if values.get('Service') not in ('greetd', 'cosmic-greeter', 'gdm-password', 'gdm-autologin',
                                             'lightdm', 'lightdm-autologin', 'sddm', 'sddm-autologin'):
                continue
            uid = values.get('User', '')
            if not uid.isdigit():
                continue
            for process in Path('/proc').iterdir():
                if not process.name.isdigit():
                    continue
                try:
                    if self.a.read(process / 'comm', '') not in compositors:
                        continue
                    status = self.a.read(process / 'status', '')
                    owner = re.search(r'^Uid:\s+(\d+)', status, re.M)
                    if owner and owner[1] == uid:
                        return True
                except OSError:
                    continue
        return False

    def runtime(self, plan, desktop=True):
        release = release_name(platform.release())
        if plan.get('target', release) != release:
            raise self.a.Problem('The prepared official kernel is not the running kernel.')
        self.check_modules(plan, release)
        for address, driver in plan.get('graphics', {}).items():
            path = Path('/sys/bus/pci/devices') / address / 'driver'
            if not path.is_symlink() or path.resolve().name != driver:
                raise self.a.Problem('Graphics device ' + address + ' did not bind to ' + driver + '.')
        if 'nvidia' in plan.get('drivers', {}):
            expected = plan['drivers']['nvidia']
            if self.a.read('/sys/module/nvidia/version') != expected:
                raise self.a.Problem('The running NVIDIA module differs from the prepared driver. Reboot to load the installed version. Kernel files are retained.')
            versions = self.repair.call(['nvidia-smi', '--query-gpu=driver_version', '--format=csv,noheader'], capture=True).splitlines()
            if not versions or any(value.strip() != expected for value in versions):
                raise self.a.Problem('NVIDIA userspace could not verify the running GPU driver.')
        if desktop and plan.get('desktop'):
            if self.service_property('display-manager.service', 'ActiveState') != 'active' or not self.local_desktop():
                raise self.a.Problem('Waiting for a working local desktop login. Kernel files are retained.')
        elif desktop:
            if self.service_property('multi-user.target', 'ActiveState') != 'active':
                raise self.a.Problem('Waiting for normal system startup. Kernel files are retained.')


def uninstall_worker_text():
    # Type=exec lets multi-user/graphical startup proceed while this process
    # waits for proof. A oneshot here would prevent the desktop it waits for.
    return '''[Unit]
Description=Linux Core Optimizer verified uninstall completion
After=local-fs.target

[Service]
Type=exec
ExecStart=/usr/local/bin/linux-core-optimizer uninstall-finish
TimeoutStopSec=30
KillMode=control-group

[Install]
WantedBy=multi-user.target
'''


def install_uninstall_worker(app):
    path = Path('/etc/systemd/system') / REMOVE_UNIT
    if path.is_symlink() and str(path.resolve()) == '/dev/null':
        app.systemctl('unmask', REMOVE_UNIT)
    if path.exists() and 'Linux Core Optimizer' not in path.read_text():
        raise app.Problem('An unrelated service occupies ' + str(path))
    if UNINSTALL_APT_HOOK.exists() and 'Owned by Linux Core Optimizer' not in UNINSTALL_APT_HOOK.read_text():
        raise app.Problem('An unrelated APT hook occupies ' + str(UNINSTALL_APT_HOOK))
    app.atomic(path, uninstall_worker_text())
    app.atomic(UNINSTALL_APT_HOOK, '// Owned by Linux Core Optimizer uninstall\n'
               'DPkg::Pre-Invoke { "if test -x ' + CMD + '; then ' + CMD + ' uninstall-notify; fi"; };\n')
    app.systemctl('daemon-reload')
    app.systemctl('enable', REMOVE_UNIT)


def efi_entry_files(app, esp, name):
    entry = esp / 'loader/entries' / name
    text = entry.read_text()
    files = []
    for key in ('linux', 'initrd'):
        values = re.findall(r'^' + key + r'\s+(\S+)\s*$', text, re.M)
        if len(values) != 1:
            raise app.Problem('Cannot verify EFI entry ' + name + '. Recovery files were retained.')
        path = esp / values[0].lstrip('/')
        if path.is_symlink() or not path.resolve().is_relative_to(esp.resolve()):
            raise app.Problem('EFI boot file is outside its system partition: ' + str(path))
        files.append(path)
    return entry, text, files


def verify_efi_selection(app, esp, release):
    _, _, selected = efi_entry_files(app, esp, 'Pop_OS-current.conf')
    for destination, stem in zip(selected, ('vmlinuz-', 'initrd.img-')):
        if file_hash(destination) != file_hash(Path('/boot') / (stem + release)):
            raise app.Problem('The EFI boot copy does not match the selected kernel. No recovery files removed.')
    plan = get_json(STATE / 'uninstall.json')
    known = set(plan.get('owned_image_hashes', []))
    for owned in get_json(STATE / 'kernels.json'):
        path = Path('/boot') / ('vmlinuz-' + release_name(owned))
        if path.is_file():
            known.add(file_hash(path))
    # kernelstub may rotate the last LCO image into its ordinary "old kernel"
    # entry. Do not leave that entry pointing to a kernel whose modules will
    # be removed. Unrelated vendor entries are preserved.
    old = esp / 'loader/entries/Pop_OS-oldkern.conf'
    if old.is_file() and release not in get_json(STATE / 'kernels.json'):
        entry, text, previous = efi_entry_files(app, esp, old.name)
        if file_hash(previous[0]) in known or file_hash(previous[0]) == file_hash(selected[0]):
            if set(previous) & set(selected):
                raise app.Problem('EFI current and previous boot files unexpectedly share paths. Recovery files retained.')
            for destination, source in zip(previous, selected):
                app.atomic(destination, source.read_bytes())
                if file_hash(destination) != file_hash(source):
                    raise app.Problem('The previous-kernel EFI copy could not be verified.')
            app.atomic(entry, re.sub(r'^version\s+.*$', 'version ' + release, text, flags=re.M))


def select_working_kernel(app, repair, release):
    fallback = get_json(STATE / 'fallback.json')
    if fallback.get('kind') == 'systemd-boot':
        if fallback.get('layout') == 2:
            PopBoot(app).select_running(release)
            return
        repair.call(['kernelstub', '-k', '/boot/vmlinuz-' + release, '-i', '/boot/initrd.img-' + release])
        verify_efi_selection(app, Path(fallback['esp']), release)
        repair.call(['bootctl', 'set-default', 'Pop_OS-current.conf'])
        repair.call(['bootctl', 'set-oneshot', ''])
    elif fallback.get('kind') == 'grub':
        app.atomic(GRUB_OVERRIDE, '# Owned by Linux Core Optimizer\nGRUB_DEFAULT=saved\nGRUB_SAVEDEFAULT=false\n')
        repair.call(['update-grub'])
        repair.call(['grub-set-default', repair.grub_entry(release)])
        repair.call(['grub-editenv', '/boot/grub/grubenv', 'unset', 'next_entry'])


def uninstall_notify(app):
    """Invalidate a pending trial before another package transaction changes it."""
    path = STATE / 'uninstall.json'
    plan = get_json(path)
    if not plan:
        return
    if plan.get('phase') == 'committing' and plan.get('commit_token') and \
            os.environ.get('LCO_UNINSTALL_TRANSACTION') == plan['commit_token']:
        return
    repair = Repair(app)
    kind = get_json(STATE / 'fallback.json').get('kind')
    if kind == 'systemd-boot':
        # Pop's normal kernelstub hooks keep this working entry current when
        # NVIDIA packages rebuild the running kernel's initramfs.
        if get_json(BOOT_STATE):
            PopBoot(app).select_running(platform.release())
        else:
            repair.call(['bootctl', 'set-default', 'Pop_OS-current.conf'])
            repair.call(['bootctl', 'set-oneshot', ''])
    elif kind == 'grub':
        repair.call(['grub-editenv', '/boot/grub/grubenv', 'unset', 'next_entry'])
    plan.update(phase='recheck_required', message='Package changes canceled the pending kernel switch. Run sudo linux-core-optimizer uninstall again before rebooting.')
    app.write_json(path, plan)
    print('Linux Core Optimizer: ' + plan['message'], flush=True)


def wait_uninstall_health(app, plan, timeout=900):
    safety = RemovalSafety(app)
    end = time.monotonic() + timeout
    stable = None
    last_reason = None
    while time.monotonic() < end:
        current = get_json(STATE / 'uninstall.json')
        if current.get('id') != plan.get('id') or current.get('phase') != 'staged':
            return False
        try:
            safety.check_fingerprints(plan)
            safety.runtime(plan)
            if stable is None:
                stable = time.monotonic()
            if time.monotonic() - stable >= UNINSTALL_STABLE_SECONDS:
                return True
            reason = 'Checking stable official-kernel startup…'
        except (app.Problem, OSError, subprocess.SubprocessError) as exc:
            stable = None
            reason = str(exc)
        if reason != last_reason:
            print(reason, flush=True)
            last_reason = reason
        time.sleep(2)
    print('Uninstall is waiting for verified startup. The working kernel and fallback are retained. Run sudo linux-core-optimizer uninstall after logging in.', flush=True)
    return False


def uninstall_after_boot(app):
    plan = get_json(STATE / 'uninstall.json')
    if plan.get('schema') != UNINSTALL_SCHEMA or plan.get('phase') != 'staged':
        print('Uninstall needs a fresh check. Run sudo linux-core-optimizer uninstall. No kernels removed.', flush=True)
        return
    if platform.release() != plan.get('target'):
        print('The official-kernel trial has not completed. The working kernel is retained. Run uninstall again to prepare another trial.', flush=True)
        return
    if not wait_uninstall_health(app, plan):
        return
    if not app.BASE.is_dir() or not (STATE / 'uninstall.json').is_file():
        return
    with (app.BASE / 'operation.lock').open('a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print('Another optimizer operation is completing uninstall. No files removed by this worker.', flush=True)
            return
        current = get_json(STATE / 'uninstall.json')
        if current.get('id') != plan.get('id') or current.get('phase') != 'staged':
            return
        current['health_boot_id'] = app.read('/proc/sys/kernel/random/boot_id')
        app.write_json(STATE / 'uninstall.json', current)
        app.uninstall(current.get('remove_packages', False))


def owned_repair_packages(app, records):
    names = []
    for release, record in records.items():
        release_name(release)
        if '-lco1-' not in release or record.get('release', release) != release:
            raise app.Problem('Kernel ownership metadata is inconsistent. No kernel will be removed.')
        if release == platform.release():
            raise app.Problem('The running kernel cannot be removed.')
        names.extend(('linux-image-' + release, 'linux-headers-' + release))
    installed = app.installed_packages() if names else set()
    return [name for name in names if name in installed]


def uninstall_kernels(app, remove_packages=False):
    """Prepare a verified vendor trial, or remove repairs after healthy boot."""
    records = get_json(STATE / 'kernels.json')
    pending = get_json(STATE / 'uninstall.json')
    if not records:
        return False
    repair = Repair(app)
    safety = RemovalSafety(app)
    running = release_name(platform.release())
    # Never let a legacy oneshot resume its original pre-desktop deletion.
    main_pid = subprocess.run(['systemctl', 'show', REMOVE_UNIT, '--property=MainPID', '--value'],
                              text=True, capture_output=True).stdout.strip()
    if pending and pending.get('schema') != UNINSTALL_SCHEMA and main_pid == str(os.getpid()):
        pending.update(phase='recheck_required', message='Legacy automatic removal was blocked. Run uninstall from the updated bundle to prepare a verified kernel switch.')
        app.write_json(STATE / 'uninstall.json', pending)
        app.atomic(Path('/etc/systemd/system') / REMOVE_UNIT, uninstall_worker_text())
        app.systemctl('disable', REMOVE_UNIT)
        app.systemctl('daemon-reload')
        repair.rollback_boot()
        print(pending['message'], flush=True)
        return True
    if (running in records or not pending or pending.get('schema') != UNINSTALL_SCHEMA or
            pending.get('phase') == 'recheck_required' or
            (running != pending.get('target') and running not in records and '-lco1-' not in running)):
        with package_lock(app):
            origins = {release_name(record['origin']) for record in records.values()}
            origins -= set(records)
            origins = {release for release in origins if '-lco1-' not in release and
                       Path('/boot/vmlinuz-' + release).is_file() and
                       Path('/boot/initrd.img-' + release).is_file() and
                       (Path('/lib/modules') / release).is_dir()}
            if not origins:
                raise app.Problem('No installed original distribution kernel is available. The scheduler is stopped and all kernel files are retained.')
            original = records.get(running, {}).get('origin')
            target = running if running not in records and '-lco1-' not in running else original if original in origins else sorted(origins)[0]
            if target != running and original not in origins:
                for candidate in origins:
                    if subprocess.run(['dpkg', '--compare-versions', candidate, 'gt', target]).returncode == 0:
                        target = candidate
            snapshot = safety.snapshot()
            # Refresh the working fallback too. A driver update may have
            # changed its on-disk modules since the original installation.
            safety.check_image(running)
            try:
                safety.check_initramfs(snapshot, running)
            except (app.Problem, subprocess.CalledProcessError):
                safety.prepare(snapshot, running)
            fallback = repair.boot_backup()
            if fallback['kind'] == 'grub':
                app.atomic(GRUB_OVERRIDE, '# Owned by Linux Core Optimizer\nGRUB_DEFAULT=saved\nGRUB_SAVEDEFAULT=false\n')
                repair.call(['update-grub'])
            if fallback.get('layout') == 2:
                select_working_kernel(app, repair, running)
            else:
                repair.rollback_boot()
            try:
                safety.prepare(snapshot, target)
                select_working_kernel(app, repair, running)
                plan = dict(snapshot, schema=UNINSTALL_SCHEMA, id=os.urandom(16).hex(), target=target,
                            source=running, remove_packages=bool(remove_packages or pending.get('remove_packages')),
                            phase='preparing', staged_at=time.time(), initiator_boot_id=app.read('/proc/sys/kernel/random/boot_id'),
                            fingerprints=safety.fingerprints(snapshot, target),
                            owned_image_hashes=[file_hash(Path('/boot') / ('vmlinuz-' + release_name(owned)))
                                                for owned in records if (Path('/boot') / ('vmlinuz-' + owned)).is_file()])
                app.write_json(STATE / 'uninstall.json', plan)
                install_uninstall_worker(app)
                if running != target:
                    repair.prepare_boot(target, fallback)
                    if fallback['kind'] == 'systemd-boot' and fallback.get('layout') != 2:
                        repair.call(['bootctl', 'set-default', 'Pop_OS-current.conf'])
                plan['phase'] = 'staged'
                app.write_json(STATE / 'uninstall.json', plan)
            except BaseException:
                select_working_kernel(app, repair, running)
                raise
        if running != target:
            print('Official kernel ' + target + ' and its drivers are ready.\n'
                  'Reboot and log in normally. Cleanup starts only after 30 seconds of verified startup.\n'
                  'The working kernel and fallback stay available until those checks pass.', flush=True)
            return True
        pending = plan
    if running != pending.get('target'):
        raise app.Problem('Uninstall is waiting for its prepared official kernel. The working kernel and fallback are retained. Re-run uninstall to prepare a fresh trial.')
    if pending.get('phase') not in ('staged', 'committing'):
        raise app.Problem('Uninstall needs a fresh driver check. Re-run uninstall before rebooting.')
    if pending.get('phase') == 'committing' and pending.get('health_boot_id') != app.read('/proc/sys/kernel/random/boot_id'):
        pending['phase'] = 'staged'
        app.write_json(STATE / 'uninstall.json', pending)
    if pending.get('health_boot_id') != app.read('/proc/sys/kernel/random/boot_id'):
        if not wait_uninstall_health(app, pending, timeout=120):
            return True
        pending['health_boot_id'] = app.read('/proc/sys/kernel/random/boot_id')
        app.write_json(STATE / 'uninstall.json', pending)
    with package_lock(app):
        safety.check_fingerprints(pending)
        safety.runtime(pending)
        safety.check_initramfs(pending, running)
        names = owned_repair_packages(app, records)
        removal_plan(app, repair, names, (running,))
        pending.update(phase='committing', commit_token=os.urandom(16).hex())
        app.write_json(STATE / 'uninstall.json', pending)
        select_working_kernel(app, repair, running)
    guarded_remove(app, repair, names, (running,), pending['fingerprints'])
    # Kernel removal scripts can affect DKMS state. Check the surviving
    # driver files again before optional dependency cleanup or metadata removal.
    with package_lock(app):
        safety.check_modules(pending, running)
        safety.check_initramfs(pending, running)
        safety.runtime(pending)
    return False


def uninstall_build_packages(app, packages):
    # These packages support ordinary boot, drivers, login or package repair.
    # An inventory entry never makes it safe to remove them as build leftovers.
    protected = re.compile(r'^(?:linux-|nvidia-|libnvidia-|system76-|firmware|.*microcode|initramfs|kernelstub|grub|shim|dkms$|'
                           r'systemd|udev|dbus|apt(?:$|-)|dpkg(?:$|-)|python3(?:$|-)|sudo(?:$|-)|cosmic-|pop-|'
                           r'gdm|greetd|lightdm|sddm|kmod$|lz4$|zstd$|gzip$|xz-utils$|bzip2$)')
    retained = [name for name in packages if protected.match(name.split(':')[0])]
    if retained:
        print('Retained boot and system support: ' + ', '.join(retained), flush=True)
    return [name for name in packages if name not in retained]


def grub_default_release(app, repair):
    """Resolve the distribution-generated default, refusing custom GRUB logic."""
    text = Path('/boot/grub/grub.cfg').read_text()
    defaults = [m[1] for m in re.finditer(r'^\s*set default=[\"\']([^\"\']+)[\"\']', text, re.M)
                if m[1] != '${next_entry}']
    if len(set(defaults)) != 1:
        raise app.Problem('Cannot verify the restored GRUB default. The working kernel remains selected.')
    selector = defaults[0]
    if selector == '${saved_entry}':
        entries = repair.call(['grub-editenv', 'list'], capture=True)
        selector = next((line.split('=', 1)[1] for line in entries.splitlines() if line.startswith('saved_entry=')), '0') or '0'
    menus = list(re.finditer(r"^\s*menuentry\s+'([^']+)'([^\n]*)", text, re.M))
    for index, menu in enumerate(menus):
        tail = selector.split('>')[-1]
        if not ((selector == '0' and index == 0) or tail == menu[1] or
                (tail and re.search(r"(?:\$menuentry_id_option|--id)\s+'" + re.escape(tail) + r"'", menu[2]))):
            continue
        block = text[menu.end():menus[index + 1].start() if index + 1 < len(menus) else len(text)]
        image = re.search(r'^\s*linux(?:efi)?\s+\S*/vmlinuz-([^\s]+)', block, re.M)
        if image:
            return release_name(image[1])
    raise app.Problem('The restored GRUB default does not name a verified Linux kernel. The working kernel remains selected.')


def finalize_uninstall(app):
    """Delete boot fallbacks and bookkeeping only after every removal succeeds."""
    repair = Repair(app)
    pending = get_json(STATE / 'uninstall.json')
    if pending:
        safety = RemovalSafety(app)
        safety.runtime(pending)
        safety.check_modules(pending, platform.release())
        safety.check_initramfs(pending, platform.release())
        select_working_kernel(app, repair, platform.release())
    fallback = get_json(STATE / 'fallback.json')
    if fallback and not pending:
        safety = RemovalSafety(app)
        snapshot = safety.snapshot()
        safety.runtime(snapshot)
        safety.check_image(platform.release())
        safety.check_initramfs(snapshot, platform.release())
        select_working_kernel(app, repair, platform.release())
    old = get_json(STATE / 'grub-before.json')
    if old.get('owned_override'):
        if GRUB_OVERRIDE.exists() and 'Owned by Linux Core Optimizer' in GRUB_OVERRIDE.read_text():
            GRUB_OVERRIDE.unlink()
        if old.get('saved_entry'):
            repair.call(['grub-set-default', old['saved_entry']])
        else:
            repair.call(['grub-editenv', '/boot/grub/grubenv', 'unset', 'saved_entry'])
        repair.call(['grub-editenv', '/boot/grub/grubenv', 'unset', 'next_entry'])
        repair.call(['update-grub'])
        try:
            if grub_default_release(app, repair) != platform.release():
                raise app.Problem('The original GRUB default selects a different kernel. Boot that distribution kernel and run uninstall again. All recovery files are retained.')
        except BaseException:
            select_working_kernel(app, repair, platform.release())
            raise
    if fallback.get('kind') == 'systemd-boot':
        if get_json(BOOT_STATE):
            PopBoot(app).restore_native()
        esp = Path(fallback['esp'])
        for name in ('linux-core-optimizer-fallback.conf', 'linux-core-optimizer-candidate.conf'):
            (esp / 'loader/entries' / name).unlink(missing_ok=True)
        owned = esp / 'EFI/LinuxCoreOptimizer'
        if owned.is_dir() and not owned.is_symlink():
            shutil.rmtree(owned)
    # Disable, do not stop: this may be the worker completing its own job.
    subprocess.run(['systemctl', 'disable', REMOVE_UNIT], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    path = Path('/etc/systemd/system') / REMOVE_UNIT
    if path.exists() and 'Linux Core Optimizer' in path.read_text():
        path.unlink()
    if UNINSTALL_APT_HOOK.exists() and 'Owned by Linux Core Optimizer' in UNINSTALL_APT_HOOK.read_text():
        UNINSTALL_APT_HOOK.unlink()
    if (STATE / 'owns-build-user').exists():
        subprocess.run(['userdel', BUILD_USER], check=False)
    for name in get_json(STATE / 'package-marks.json'):
        repair.call(['apt-mark', 'auto', name])
    app.systemctl('daemon-reload')

# Boot images have a single owner while LCO is installed. kernelstub's command
# parser and configuration remain in use, but its copying is routed through
# this transaction manager. The distribution executable is kept by dpkg-divert.
BOOT_STATE = STATE / 'boot.json'
KERNELSTUB = Path('/usr/bin/kernelstub')
KERNELSTUB_REAL = Path('/usr/bin/kernelstub.lco-original')
BOOT_ENTRY = 'linux-core-optimizer.conf'
STOCK_ENTRY = 'linux-core-optimizer-stock.conf'
NEXT_ENTRY = 'linux-core-optimizer-next.conf'
BOOT_MARGIN = 16 * 1024**2


@contextlib.contextmanager
def frontend_lock(app):
    path = Path('/var/lib/dpkg/lock-frontend')
    with path.open('a') as handle:
        deadline = time.monotonic() + 600
        announced = False
        while True:
            try:
                fcntl.lockf(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError as exc:
                if time.monotonic() >= deadline:
                    raise app.Problem('System updates are still running. Let them finish, then retry this command.') from exc
                if not announced:
                    print('Waiting for system updates…', flush=True)
                    announced = True
                time.sleep(1)
        yield


class PopBoot:
    def __init__(self, app):
        self.a = app
        self.repair = Repair(app)

    @contextlib.contextmanager
    def locked(self):
        STATE.mkdir(parents=True, exist_ok=True)
        with (STATE / 'boot.lock').open('a') as handle:
            fcntl.flock(handle, fcntl.LOCK_EX)
            yield

    def state(self):
        return get_json(BOOT_STATE)

    def save(self, state):
        state['schema'] = 2
        self.a.write_json(BOOT_STATE, state)

    def path(self, state, value):
        esp = Path(state['esp'])
        path = esp / value.lstrip('/')
        if path.is_symlink() or not path.resolve().is_relative_to(esp.resolve()):
            raise self.a.Problem('A boot file is outside the EFI partition. Existing boot files were retained.')
        return path

    def entry(self, esp, name):
        path = esp / 'loader/entries' / name
        if path.is_symlink():
            raise self.a.Problem('A linked boot entry needs review: ' + name)
        text = path.read_text()
        values = {}
        for key in ('linux', 'initrd', 'options'):
            found = re.findall(r'^' + key + r'\s+(.+?)\s*$', text, re.M)
            if len(found) != 1:
                raise self.a.Problem('Cannot identify the kernel and initramfs in ' + name)
            values[key] = found[0]
        for key in ('linux', 'initrd'):
            if not values[key].startswith('/EFI/') or re.search(r'\s', values[key]):
                raise self.a.Problem('Unexpected boot path in ' + name)
            self.path({'esp': str(esp)}, values[key])
        return values, text

    def root_pair(self, release):
        release_name(release)
        paths = [Path('/boot') / (stem + release) for stem in ('vmlinuz-', 'initrd.img-')]
        for path in paths:
            if not path.is_file() or not path.stat().st_size:
                raise self.a.Problem('A complete kernel boot file is missing: ' + str(path))
        return paths

    def matches(self, state, role, release=None):
        if not role or (release and role.get('release') != release):
            return False
        try:
            sources = self.root_pair(role['release'])
            return all(file_hash(self.path(state, role[key])) == file_hash(source)
                       for key, source in zip(('linux', 'initrd'), sources))
        except (OSError, ValueError, self.a.Problem):
            return False

    def text(self, state, role, title):
        return ('title ' + title + '\nlinux ' + role['linux'] + '\ninitrd ' + role['initrd'] +
                '\noptions ' + role.get('options', state['options']) + '\n')

    def write_entry(self, state, role, name, title):
        path = Path(state['esp']) / 'loader/entries' / name
        if path.exists() and name in ('Pop_OS-current.conf', 'Pop_OS-oldkern.conf'):
            values, _ = self.entry(Path(state['esp']), name)
            if 'root=UUID=' + state.get('root_uuid', '') not in values['options'].split():
                raise self.a.Problem('An unrelated installation uses the normal Pop entry name. Its entry was retained.')
        if path.exists() and name not in ('Pop_OS-current.conf', 'Pop_OS-oldkern.conf') and \
                'Linux Core Optimizer' not in path.read_text() and 'Pop!_OS stock backup' not in path.read_text() and \
                'title Pop!_OS stock kernel\n' not in path.read_text():
            raise self.a.Problem('Another boot entry occupies ' + name)
        self.a.atomic(path, self.text(state, role, title))
        os.sync()

    def select(self, name, *, once=False):
        self.repair.call(['bootctl', 'set-oneshot' if once else 'set-default', name])

    def capacity(self, state, release, *, estimate=False):
        sources = self.root_pair(release)
        total = sum(path.stat().st_size for path in sources)
        free = shutil.disk_usage(state['esp']).free
        # A first build's final initramfs is not yet known. Reserve one full
        # additional pair plus margin, and check its exact size before publish.
        needed = (max(total, sources[1].stat().st_size * 5 // 4 + sources[0].stat().st_size)
                  if estimate else total) + BOOT_MARGIN
        if free < needed:
            raise self.a.Problem(f'EFI space: {needed/1024**2:.0f} MiB required, {free/1024**2:.0f} MiB available. '
                                 'The working boot entries were retained. The completed build can be resumed after space is available.')
        return needed

    def retire(self, state, roles):
        roles_in_use = [state[name] for name in ('stock', 'active', 'candidate') if state.get(name)] + state.get('cached', [])
        protected = {str(self.path(state, role[key])) for role in roles_in_use for key in ('linux', 'initrd')}
        # Public boot entries are authoritative too. Never remove an image
        # referenced by another OS, recovery or a user-created entry.
        for entry in (Path(state['esp']) / 'loader/entries').glob('*.conf'):
            for value in re.findall(r'^(?:linux|initrd|efi)\s+(\S+)', entry.read_text(), re.M):
                
                if value.startswith('/'):
                    protected.add(str(self.path(state, value)))
        for role in roles:
            for key in ('linux', 'initrd'):
                path = self.path(state, role[key])
                if str(path) not in protected and path.is_file():
                    path.unlink()
        os.sync()

    def publish(self, state, name, release, *, existing=None, options=None):
        sources = self.root_pair(release)
        hashes = [file_hash(path) for path in sources]
        old = state.get(name)
        role = dict(existing or {}, release=release, options=options or (existing or {}).get('options') or state['options'])
        if existing and self.matches(state, role, release):
            pass
        elif self.matches(state, old, release):
            role = dict(old, options=options or old.get('options', state['options']))
        else:
            generation = hashlib.sha256((''.join(hashes)).encode()).hexdigest()[:24]
            folder = Path(state['esp']) / state['directory']
            folder.mkdir(parents=True, exist_ok=True)
            targets = [folder / ('lco-' + generation + suffix) for suffix in ('-vmlinuz.efi', '-initrd.img')]
            remaining = sum(source.stat().st_size for source, target, expected in zip(sources, targets, hashes)
                            if not target.is_file() or file_hash(target) != expected)
            free = shutil.disk_usage(state['esp']).free
            if free < remaining + BOOT_MARGIN:
                raise self.a.Problem(f'EFI space: {(remaining+BOOT_MARGIN)/1024**2:.0f} MiB required, '
                                     f'{free/1024**2:.0f} MiB available. The working boot entries were retained.')
            # Versioned payloads plus an atomic entry rename make the image
            # and initramfs a pair. An interrupted copy cannot replace a pair.
            try:
                for source, target, expected in zip(sources, targets, hashes):
                    if not target.is_file() or file_hash(target) != expected:
                        fd, temporary = tempfile.mkstemp(prefix='.lco-stage-', dir=folder)
                        os.close(fd)
                        temporary = Path(temporary)
                        try:
                            shutil.copyfile(source, temporary)
                            with temporary.open('rb') as stream:
                                os.fsync(stream.fileno())
                            if file_hash(temporary) != expected:
                                raise self.a.Problem('Boot-file copy verification failed. The working entry was retained.')
                            os.replace(temporary, target)
                        finally:
                            temporary.unlink(missing_ok=True)
            except BaseException:
                # A failed second copy must not leave an unreferenced first
                # image consuming the space needed by a retry.
                self.retire(state, [dict(linux='/' + str(targets[0].relative_to(state['esp'])),
                                         initrd='/' + str(targets[1].relative_to(state['esp'])))])
                raise
            role.update(linux='/' + str(targets[0].relative_to(state['esp'])),
                        initrd='/' + str(targets[1].relative_to(state['esp'])))
        role['hashes'] = dict(zip(('linux', 'initrd'), hashes))
        role['entry'] = {'stock': STOCK_ENTRY, 'active': BOOT_ENTRY, 'candidate': NEXT_ENTRY}[name]
        title = 'Pop!_OS stock backup' if name == 'stock' else 'Linux Core Optimizer' if name == 'active' else 'Linux Core Optimizer — next boot'
        self.write_entry(state, role, role['entry'], title)
        state[name] = role
        self.save(state)
        if old:
            self.retire(state, [old])
        return role

    def native_candidates(self, esp, release):
        result = []
        for name in ('Pop_OS-current.conf', 'Pop_OS-oldkern.conf',
                     'linux-core-optimizer-fallback.conf', 'linux-core-optimizer-candidate.conf'):
            if not (esp / 'loader/entries' / name).is_file():
                continue
            values, _ = self.entry(esp, name)
            role = dict(values, release=release)
            if self.matches({'esp': str(esp)}, role, release):
                role['_entry'] = name
                result.append(role)
        return result

    def enable(self, stock=None):
        with self.locked():
            self.validate_proxy()
            state = self.state()
            if state:
                self.verify(state)
                self.install_proxy()
                return state
            esp = Path(self.repair.call(['bootctl', '--print-esp-path'], capture=True))
            if not esp.is_dir() or esp.is_symlink():
                raise self.a.Problem('The EFI system partition is not mounted.')
            current, original = self.entry(esp, 'Pop_OS-current.conf')
            stock = release_name(stock or platform.release())
            if '-lco1-' in stock:
                record = get_json(STATE / 'kernels.json').get(stock, {})
                stock = release_name(record.get('origin') or get_json(STATE / 'fallback.json').get('release', ''))
            if '-lco1-' in stock:
                raise self.a.Problem('Cannot identify the original stock kernel. Existing boot files were retained.')
            choices = self.native_candidates(esp, stock)
            state = {'schema': 2, 'esp': str(esp), 'directory': str(Path(current['linux'].lstrip('/')).parent),
                     'options': current['options'], 'original_entry': original,
                     'original_entries': {name: (esp / 'loader/entries' / name).read_text()
                         for name in ('Pop_OS-current.conf', 'Pop_OS-oldkern.conf') if (esp / 'loader/entries' / name).is_file()},
                     'managed': True, 'root_uuid': next((value.split('=', 2)[-1] for value in current['options'].split() if value.startswith('root=UUID=')), '')}
            if not state['root_uuid']:
                raise self.a.Problem('The Pop boot entry needs a stable root filesystem UUID. Existing boot files were retained.')
            self.clear_legacy(state, stock, choices)
            state['cached'] = []
            for release in get_json(STATE / 'kernels.json'):
                if release != stock:
                    candidates = self.native_candidates(esp, release)
                    if candidates:
                        state['cached'].append(candidates[0])
            self.publish(state, 'stock', stock, existing=choices[0] if choices else None)
            # Pin the complete stock pair before intercepting any updates.
            self.select(STOCK_ENTRY)
            self.select('', once=True)
            self.save(state)
            self.install_proxy()
            self.drop_native_entries(state)
            self.fallback_record(state)
            return state

    def fallback_record(self, state):
        role = state['stock']
        record = {'kind': 'systemd-boot', 'layout': 2, 'release': role['release'],
                  'stock_release': role['release'], 'esp': state['esp'], 'directory': state['directory'],
                  'original_entry': state['original_entry'], 'entry': STOCK_ENTRY,
                  'protected_package': 'linux-image-' + role['release']}
        self.a.write_json(STATE / 'fallback.json', record)
        return record

    def drop_native_entries(self, state):
        # Preserve only standard entries for this installation, never another
        # root filesystem or an unrelated recovery entry.
        esp = Path(state['esp'])
        retired = []
        for name in ('Pop_OS-current.conf', 'Pop_OS-oldkern.conf',
                     'linux-core-optimizer-fallback.conf', 'linux-core-optimizer-candidate.conf'):
            path = esp / 'loader/entries' / name
            if path.is_file():
                values, _ = self.entry(esp, name)
                if 'root=UUID=' + state.get('root_uuid', '') not in values['options'].split():
                    raise self.a.Problem('A boot entry has different options and needs review: ' + name)
                retired.append(values)
                path.unlink()
        os.sync()
        self.retire(state, retired)

    def prepare(self, release):
        with self.locked():
            state = self.state()
            if not state:
                raise self.a.Problem('Boot setup has not been initialized.')
            self.verify(state)
            # Reuse a complete Pop current/previous pair when available. This
            # is the resumed 1.2.5 path and allocates no duplicate payloads.
            choices = self.native_candidates(Path(state['esp']), release)
            choices.extend(role for role in state.get('cached', []) if self.matches(state, role, release))
            if not state.get('active'):
                role = self.publish(state, 'active', release, existing=choices[0] if choices else None)
                state['trial'] = role['entry']
            elif state['active']['release'] == release:
                role = self.publish(state, 'active', release)
                state['trial'] = role['entry']
            elif state['stock']['release'] == release:
                role = self.publish(state, 'stock', release)
                state['trial'] = STOCK_ENTRY
            else:
                # The verified stock kernel is the rollback choice. Keep
                # just one LCO EFI pair, even across successive updates.
                self.select(STOCK_ENTRY)
                self.select('', once=True)
                role = self.publish(state, 'candidate', release, existing=choices[0] if choices else None)
                old = state.get('active')
                self.write_entry(state, role, BOOT_ENTRY, 'Linux Core Optimizer')
                role = dict(role, entry=BOOT_ENTRY)
                state['active'] = role
                state.pop('candidate', None)
                self.save(state)
                (Path(state['esp']) / 'loader/entries' / NEXT_ENTRY).unlink(missing_ok=True)
                if old:
                    self.retire(state, [old])
                state['trial'] = BOOT_ENTRY
            cached = state.pop('cached', [])
            self.drop_native_entries(state)
            self.save(state)
            self.retire(state, cached)
            verified = state.get('healthy_active') == state.get('active', {}).get('release')
            self.select(BOOT_ENTRY if verified else STOCK_ENTRY)
            self.select(state['trial'], once=True)
            if T2Boot(self.a).stamp(state, role):
                self.save(state)
            return role

    def clear_legacy(self, state, stock, choices):
        root = Path(state['esp']) / 'EFI/LinuxCoreOptimizer'
        if not root.exists():
            return
        if root.is_symlink() or not choices:
            raise self.a.Problem('Extra EFI files need a verified stock entry before consolidation.')
        known = {stock} | set(get_json(STATE / 'kernels.json'))
        directories = {root / ('kernel-' + release) for release in known}
        files = []
        for path in root.rglob('*'):
            if path.is_symlink() or (path.is_dir() and path not in directories) or \
                    (path.is_file() and (path.name not in ('vmlinuz.efi', 'initrd.img') or path.parent not in directories)):
                raise self.a.Problem('Unrecognized EFI files were retained: ' + str(path))
            if path.is_file():
                files.append(path)
        owned_entries = []
        for path in (Path(state['esp']) / 'loader/entries').glob('*.conf'):
            if '/EFI/LinuxCoreOptimizer/' in path.read_text():
                if path.name not in ('linux-core-optimizer-fallback.conf','linux-core-optimizer-candidate.conf') or 'Linux Core Optimizer' not in path.read_text():
                    raise self.a.Problem('An additional boot entry references the old copies: ' + path.name)
                owned_entries.append(path)
        STATE.mkdir(parents=True, exist_ok=True)
        needed = sum(path.stat().st_size for path in files)
        if shutil.disk_usage(STATE).free < needed + BOOT_MARGIN:
            raise self.a.Problem('The main filesystem needs space to back up the old EFI copies.')
        backup = Path(tempfile.mkdtemp(prefix='efi-migration-', dir=STATE))
        for path in files + owned_entries:
            target = backup / path.relative_to(state['esp'])
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(path, target)
            if file_hash(target) != file_hash(path):
                raise self.a.Problem('EFI migration backup verification failed. No boot files removed.')
        os.sync()
        self.select(choices[0]['_entry'])
        self.select('', once=True)
        retained = {self.path(state, choices[0][key]) for key in ('linux', 'initrd')}
        retained_entry = Path(state['esp']) / 'loader/entries' / choices[0]['_entry']
        for path in owned_entries + files:
            if path != retained_entry and path not in retained:
                path.unlink()
        for directory in sorted(root.iterdir()):
            if not any(directory.iterdir()):
                directory.rmdir()
        if not any(root.iterdir()):
            root.rmdir()
        os.sync()

    def verify(self, state=None):
        state = state or self.state()
        if not state or not state.get('stock'):
            raise self.a.Problem('The protected stock boot files could not be identified.')
        for name in ('stock', 'active', 'candidate'):
            role = state.get(name)
            if role:
                for key, expected in role.get('hashes', {}).items():
                    if file_hash(self.path(state, role[key])) != expected:
                        raise self.a.Problem('A managed boot image changed. The stock backup remains available.')

    def rollback(self):
        state = self.state()
        if state:
            with self.locked():
                self.select(STOCK_ENTRY)
                self.select('', once=True)

    def commit(self, release):
        with self.locked():
            state = self.state()
            candidate = state.get('candidate')
            name = 'candidate' if candidate and candidate['release'] == release else 'active'
            if state.get(name, {}).get('release') == release and not self.matches(state, state[name], release):
                # Post-boot driver verification has already succeeded. An
                # initramfs refresh since staging needs a fresh EFI pair.
                self.publish(state, name, release)
                candidate = state.get('candidate')
            if candidate and candidate['release'] == release:
                old = state.get('active')
                self.write_entry(state, candidate, BOOT_ENTRY, 'Linux Core Optimizer')
                state['active'] = dict(candidate, entry=BOOT_ENTRY)
                state.pop('candidate', None)
                (Path(state['esp']) / 'loader/entries' / NEXT_ENTRY).unlink(missing_ok=True)
                self.save(state)
                if old:
                    self.retire(state, [old])
            if not self.matches(state, state.get('active'), release):
                raise self.a.Problem('The active boot pair does not match the running kernel.')
            state['healthy_active'] = release
            state.pop('trial', None)
            if t2_origin(release):
                state.pop('t2_trial', None)
            self.save(state)
            self.select(BOOT_ENTRY)
            self.select('', once=True)
            marker = STATE / 'efi-cleanup.json'
            if marker.exists():
                marker.unlink()

    def select_running(self, release):
        with self.locked():
            state = self.state()
            pending = get_json(STATE / 'uninstall.json')
            if release == state['stock']['release'] or (
                    release == platform.release() and '-lco1-' not in release and
                    release not in get_json(STATE / 'kernels.json')):
                self.publish(state, 'stock', release)
                self.fallback_record(state)
                self.select(STOCK_ENTRY)
                if pending.get('phase') == 'committing':
                    old = state.get('active')
                    self.write_entry(state, state['stock'], BOOT_ENTRY, 'Pop!_OS stock kernel')
                    state['active'] = dict(state['stock'], entry=BOOT_ENTRY)
                    self.save(state)
                    if old:
                        self.retire(state, [old])
            else:
                if not state.get('active') or state['active']['release'] != release:
                    raise self.a.Problem('The working boot pair could not be verified.')
                self.publish(state, 'active', release)
                self.select(BOOT_ENTRY)
            self.select('', once=True)

    def install_proxy(self):
        # A private pinned release remains callable even if an update rolls
        # the main command back to an older release.
        command = Path(self.a.__file__).resolve()
        if not command.is_relative_to(self.a.BASE.resolve()):
            command = (self.a.BASE / 'current/linux-core-optimizer').resolve()
        if not command.is_file():
            raise self.a.Problem('The installed command is unavailable for boot integration.')
        self.validate_proxy()
        diversion = self.repair.call(['dpkg-divert', '--listpackage', str(KERNELSTUB)], capture=True)
        if diversion and diversion != 'LOCAL':
            raise self.a.Problem('kernelstub already has a package-managed diversion. Existing boot setup was retained.')
        if diversion and self.repair.call(['dpkg-divert', '--truename', str(KERNELSTUB)], capture=True) != str(KERNELSTUB_REAL):
            raise self.a.Problem('An unrelated local kernelstub diversion is already configured.')
        if not KERNELSTUB_REAL.is_file() and diversion:
            raise self.a.Problem('The saved distribution kernelstub is missing.')
        if KERNELSTUB_REAL.is_file() and not diversion:
            raise self.a.Problem('An unrelated saved kernelstub occupies ' + str(KERNELSTUB_REAL))
        wrapper = ('#!/bin/sh\n# Owned by Linux Core Optimizer boot integration\n'
                   'if test -r ' + shlex.quote(str(command)) + '; then\n exec /usr/bin/python3 ' +
                   shlex.quote(str(command)) + ' kernelstub-proxy "$@"\nfi\n'
                   'echo "Linux Core Optimizer boot integration needs its installed command. Boot files retained." >&2\nexit 1\n')
        if diversion and KERNELSTUB.exists() and not KERNELSTUB.is_symlink() and \
                'Owned by Linux Core Optimizer boot integration' not in KERNELSTUB.read_text():
            raise self.a.Problem('An unrelated kernelstub command occupies the managed path.')
        fd, temporary = tempfile.mkstemp(prefix='.lco-kernelstub-', dir=KERNELSTUB.parent)
        os.close(fd)
        temporary = Path(temporary)
        added = False
        try:
            # Prepare the executable before moving the vendor command.
            self.a.atomic(temporary, wrapper, 0o755)
            if not diversion:
                self.repair.call(['dpkg-divert', '--local', '--add', '--rename', '--divert', str(KERNELSTUB_REAL), str(KERNELSTUB)])
                added = True
            os.replace(temporary, KERNELSTUB)
            os.sync()
        except BaseException:
            if added and not KERNELSTUB.exists():
                try:
                    self.repair.call(['dpkg-divert', '--local', '--remove', '--rename', '--divert', str(KERNELSTUB_REAL), str(KERNELSTUB)])
                except BaseException:
                    self.a.atomic(KERNELSTUB, wrapper, 0o755)
            raise
        finally:
            temporary.unlink(missing_ok=True)

    def validate_proxy(self):
        self.repair.call(['/usr/bin/python3', '-c',
            'import inspect; from kernelstub.installer import Installer; '
            'assert all(callable(getattr(Installer,n,None)) for n in ("setup_kernel","backup_old","copy_cmdline","setup_stub")); '
            'assert all(n in inspect.signature(Installer.setup_kernel).parameters for n in ("kernel_opts","setup_loader","overwrite","simulate"))'],
            capture=True)
        diversion = self.repair.call(['dpkg-divert', '--listpackage', str(KERNELSTUB)], capture=True)
        if diversion and diversion != 'LOCAL':
            raise self.a.Problem('kernelstub already has a package-managed diversion. Existing boot setup was retained.')
        if diversion and self.repair.call(['dpkg-divert', '--truename', str(KERNELSTUB)], capture=True) != str(KERNELSTUB_REAL):
            raise self.a.Problem('An unrelated local kernelstub diversion is already configured.')
        if KERNELSTUB_REAL.exists() and not diversion:
            raise self.a.Problem('An unrelated saved kernelstub occupies ' + str(KERNELSTUB_REAL))

    def native_update(self, kernel, initrd, options, *, simulate=False):
        state = self.state()
        release = Path(kernel).resolve().name.removeprefix('vmlinuz-')
        release_name(release)
        sources = self.root_pair(release)
        if Path(kernel).resolve() != sources[0].resolve() or Path(initrd).resolve() != sources[1].resolve():
            raise self.a.Problem('The requested boot files do not form a matching installed kernel pair.')
        if simulate:
            print('Linux Core Optimizer: would verify and update the managed boot entry for ' + release)
            return
        with self.locked():
            state = self.state()
            state['options'] = options
            for name in ('stock', 'active', 'candidate'):
                role = state.get(name)
                if role and role['release'] == release:
                    self.publish(state, name, release, options=options)
                elif role:
                    role['options'] = options
                    self.write_entry(state, role, role['entry'], 'Pop!_OS stock backup' if name == 'stock' else 'Linux Core Optimizer')
            self.save(state)
            self.a.atomic(STATE / 'drivers-pending', '\n')
            if '-lco1-' not in release:
                (STATE / 'pending').mkdir(exist_ok=True)
                self.a.atomic(STATE / 'pending' / release, '\n')
        # A package hook never waits for the operation lock or recursive APT.
        subprocess.run(['systemctl', 'start', '--no-block', JOB_UNIT], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(['systemctl', 'start', '--no-block', DRIVER_UNIT], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(['systemctl', 'start', '--no-block', DRIVER_UNIT], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def restore_native(self):
        state = self.state()
        if not state:
            return
        release = platform.release()
        if release != state['stock']['release']:
            raise self.a.Problem('Boot the verified stock kernel before removing boot integration.')
        with self.locked():
            self.verify(state)
            if not self.matches(state, state['stock'], release):
                raise self.a.Problem('The stock boot files changed before cleanup.')
            # Drop the retired LCO pair only after the native-kernel desktop
            # check. This creates room for an atomic normal Pop pair.
            old = [state[name] for name in ('active', 'candidate') if state.get(name)]
            for entry in (BOOT_ENTRY, NEXT_ENTRY):
                (Path(state['esp']) / 'loader/entries' / entry).unlink(missing_ok=True)
            state.pop('active', None)
            state.pop('candidate', None)
            self.save(state)
            self.retire(state, old)
            self.capacity(state, release)
            folder = Path(state['esp']) / state['directory']
            source_role = state['stock']
            native = dict(source_role)
            targets = [folder / 'vmlinuz.efi', folder / 'initrd.img']
            for key, source, target in zip(('linux', 'initrd'), self.root_pair(release), targets):
                if self.path(state, source_role[key]) == target and file_hash(target) == file_hash(source):
                    continue
                fd, temp = tempfile.mkstemp(prefix='.lco-native-', dir=folder)
                os.close(fd)
                temp = Path(temp)
                try:
                    shutil.copyfile(source, temp)
                    with temp.open('rb') as stream:
                        os.fsync(stream.fileno())
                    if file_hash(temp) != file_hash(source):
                        raise self.a.Problem('The normal stock boot copy could not be verified.')
                    os.replace(temp, target)
                finally:
                    temp.unlink(missing_ok=True)
            native.update(linux='/' + str(targets[0].relative_to(state['esp'])),
                          initrd='/' + str(targets[1].relative_to(state['esp'])))
            self.write_entry(state, native, 'Pop_OS-current.conf', 'Pop!_OS')
            self.write_entry(state, native, 'Pop_OS-oldkern.conf', 'Pop!_OS previous kernel')
            self.select('Pop_OS-current.conf')
            self.select('', once=True)
            (Path(state['esp']) / 'loader/entries' / STOCK_ENTRY).unlink(missing_ok=True)
            state['stock'] = native
            self.save(state)
            self.retire(state, [source_role])
        # dpkg-divert owns its own dpkg lock. The caller holds only the APT
        # frontend lock here, never the dpkg lock used by its child process.
        if not KERNELSTUB_REAL.is_file():
            raise self.a.Problem('The distribution kernelstub copy is missing. The working stock boot entry was retained.')
        if 'Owned by Linux Core Optimizer boot integration' not in KERNELSTUB.read_text():
            raise self.a.Problem('The kernelstub wrapper changed. The stock boot entry remains selected.')
        wrapper = KERNELSTUB.read_bytes()
        KERNELSTUB.unlink()
        try:
            self.repair.call(['dpkg-divert', '--local', '--remove', '--rename', '--divert', str(KERNELSTUB_REAL), str(KERNELSTUB)])
        except BaseException:
            if not KERNELSTUB.exists():
                self.a.atomic(KERNELSTUB, wrapper, 0o755)
            raise
        BOOT_STATE.unlink(missing_ok=True)


class T2Boot:
    """T2-only coordination layered on the existing Pop boot transactions."""
    def __init__(self, app):
        self.a = app

    def enabled(self, target=None):
        # Fail the cheap release check before reading state on all non-T2 PCs.
        if not t2_origin(platform.release()) or (target is not None and not t2_origin(target)):
            return False
        state = get_json(BOOT_STATE)
        return bool(state.get('managed') and state.get('stock') and state.get('esp'))

    def trial(self, state):
        entry = state.get('trial')
        for name in ('active', 'candidate'):
            role = state.get(name, {})
            if entry in (BOOT_ENTRY, NEXT_ENTRY) and role.get('entry') == entry and t2_origin(role.get('release', '')):
                return role
        return None

    def oneshot(self):
        entries = list(Path('/sys/firmware/efi/efivars').glob('LoaderEntryOneShot-*'))
        if len(entries) != 1:
            return ''
        try:
            return entries[0].read_bytes()[4:].decode('utf-16-le').rstrip('\0')
        except (OSError, UnicodeError):
            return ''

    def stamp(self, state, role):
        if not self.enabled(role['release']) or state.get('trial') not in (BOOT_ENTRY, NEXT_ENTRY):
            return False
        state['t2_trial'] = {'release': role['release'],
                             'prepared_boot_id': self.a.read('/proc/sys/kernel/random/boot_id'),
                             'prepared_at': time.time()}
        return True

    def notice(self):
        if not self.enabled():
            return {}
        state = get_json(BOOT_STATE)
        role = self.trial(state)
        if not role or role['release'] == platform.release():
            return {}
        marker = state.get('t2_trial', {})
        same_boot = (marker.get('release') == role['release'] and marker.get('prepared_boot_id') and
                     marker['prepared_boot_id'] == self.a.read('/proc/sys/kernel/random/boot_id'))
        if same_boot or self.oneshot() == role['entry']:
            return {'release': role['release'], 'phase': 'awaiting_reboot',
                    'message': 'Restart required to use the prepared T2 kernel ' + role['release'] + '.'}
        return {}

    def defer_updates(self, *, refresh=True):
        if not self.enabled():
            return False
        state = get_json(BOOT_STATE)
        role = self.trial(state)
        if not role:
            return False
        running = platform.release()
        if state.get('healthy_active') == role['release'] == running:
            return False
        # Driver updates remain serviced while a new kernel update is deferred.
        # Avoid rewriting a candidate during its running post-boot assessment.
        if refresh and running != role['release'] and (STATE / 'drivers-pending').exists():
            refresh_boot_drivers(self.a)
        manager = PopBoot(self.a)
        with manager.locked():
            state = manager.state()
            role = self.trial(state)
            if not role:
                return False
            try:
                manager.verify(state)
            except (OSError, ValueError, self.a.Problem) as exc:
                Repair(self.a).report('trial_attention', 'The prepared T2 boot files need checking. '
                                     'Newer kernel preparation is paused. ' + str(exc))
                return True
            marker = state.get('t2_trial', {})
            boot_id = self.a.read('/proc/sys/kernel/random/boot_id')
            armed = self.oneshot() == role['entry']
            if running == role['release']:
                phase = 'validating'
                message = 'Checking the running T2 kernel before preparing newer updates.'
            elif armed or (marker.get('release') == role['release'] and boot_id and
                           marker.get('prepared_boot_id') == boot_id):
                phase = 'awaiting_reboot'
                message = 'T2 kernel ' + role['release'] + ' is ready. Restart when convenient; newer updates remain queued.'
                # Adopt a still-armed trial created by 1.3.3 without rearming it.
                if marker.get('release') != role['release']:
                    self.stamp(state, role)
                    manager.save(state)
            else:
                phase = 'not_booted'
                origin = t2_origin(role['release'])
                message = ('The prepared T2 kernel was not verified after restart. The working fallback is retained. '
                           'Newer updates remain queued. To retry: sudo linux-core-optimizer repair --kernel ' + origin)
            Repair(self.a).report('trial_attention' if phase == 'not_booted' else
                                 'validating_boot' if phase == 'validating' else 'reboot_required',
                                 message, candidate=role['release'])
            return True

    def capacity(self, release, *, estimate=False):
        if not self.enabled(release):
            return
        manager = PopBoot(self.a)
        with manager.locked():
            state = manager.state()
            manager.verify(state)
            roles = [state.get(name) for name in ('stock', 'active', 'candidate')] + state.get('cached', [])
            if any(manager.matches(state, role, release) for role in roles if role):
                return  # Reusing a complete verified pair needs no second copy.
            sources = manager.root_pair(release)
            hashes = [file_hash(path) for path in sources]
            generation = hashlib.sha256((''.join(hashes)).encode()).hexdigest()[:24]
            folder = Path(state['esp']) / state['directory']
            targets = [folder / ('lco-' + generation + suffix) for suffix in ('-vmlinuz.efi', '-initrd.img')]
            remaining = sum(source.stat().st_size for source, target, expected in zip(sources, targets, hashes)
                            if not target.is_file() or file_hash(target) != expected)
            required = remaining
            if estimate and remaining:
                required = max(required, sources[1].stat().st_size * 5 // 4 + sources[0].stat().st_size)
            required += BOOT_MARGIN
            free = shutil.disk_usage(state['esp']).free
            if free < required:
                raise self.a.Problem(f'EFI boot space: {required/1024**2:.0f} MiB required, '
                                     f'{free/1024**2:.0f} MiB available. The working kernel and next-boot selection '
                                     'are unchanged. Free space on the EFI partition, then retry; completed builds are retained.')

    def keep_working(self, target):
        if not self.enabled(target):
            return False
        state = get_json(BOOT_STATE)
        running = platform.release()
        role = state.get('active', {})
        if state.get('healthy_active') != running or role.get('release') != running:
            return False
        live = get_json(self.a.RUN / 'status.json')
        if (self.a.active_name() != 'core_optimizer' or live.get('state') != 'active' or
                not 0 <= time.monotonic_ns() - live.get('updated_monotonic_ns', 0) < 5_000_000_000):
            return False
        manager = PopBoot(self.a)
        try:
            safety = RemovalSafety(self.a)
            snapshot = safety.snapshot()
            safety.runtime(snapshot, desktop=False)
            safety.check_modules(snapshot, running)
            safety.check_initramfs(snapshot, running)
            with manager.locked():
                state = manager.state()
                manager.verify(state)
                if state.get('healthy_active') != running or not manager.matches(state, state.get('active'), running):
                    return False
                manager.select(BOOT_ENTRY)
            return True
        except (OSError, ValueError, subprocess.SubprocessError, self.a.Problem):
            return False


def kernelstub_proxy(app, argv):
    """Keep the vendor parser/configuration, replace only managed ESP copying."""
    import runpy
    from kernelstub import installer as module
    manager = PopBoot(app)
    if not manager.state():
        os.execv(str(KERNELSTUB_REAL), [str(KERNELSTUB_REAL), *argv])
    cls = module.Installer
    original = {name: getattr(cls, name) for name in ('setup_kernel', 'backup_old', 'copy_cmdline', 'setup_stub')}
    def setup(instance, kernel_opts, setup_loader=False, overwrite=False, simulate=False):
        state = manager.state()
        matching = (Path(instance.drive.esp_path).resolve() == Path(state['esp']).resolve() and
                    str(instance.drive.root_uuid) == state.get('root_uuid'))
        instance._lco_managed = matching
        if not matching:
            return original['setup_kernel'](instance, kernel_opts, setup_loader, overwrite, simulate)
        return manager.native_update(instance.opsys.kernel_path, instance.opsys.initrd_path, kernel_opts, simulate=simulate)
    def skip(name):
        def action(instance, *args, **kwargs):
            if not getattr(instance, '_lco_managed', False):
                return original[name](instance, *args, **kwargs)
        return action
    cls.setup_kernel = setup
    for name in ('backup_old', 'copy_cmdline', 'setup_stub'):
        setattr(cls, name, skip(name))
    old_argv = sys.argv
    try:
        sys.argv = [str(KERNELSTUB_REAL), *argv]
        runpy.run_path(str(KERNELSTUB_REAL), run_name='__main__')
    finally:
        sys.argv = old_argv
        for name, method in original.items():
            setattr(cls, name, method)


def package_image_hash(package, release):
    process = subprocess.Popen(['dpkg-deb', '--fsys-tarfile', str(package)], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    try:
        with tarfile.open(fileobj=process.stdout, mode='r|') as archive:
            for member in archive:
                if member.name.removeprefix('./') == 'boot/vmlinuz-' + release:
                    if not member.isfile() or not 0 < member.size < 1024**3:
                        raise RuntimeError('Invalid saved kernel image')
                    h = hashlib.sha256()
                    with archive.extractfile(member) as source:
                        for chunk in iter(lambda: source.read(1048576), b''):
                            h.update(chunk)
                    return h.hexdigest()
        raise RuntimeError('Saved package has no matching kernel image')
    finally:
        process.stdout.close()
        if process.poll() is None:
            process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def pop_boot_available():
    return bool(shutil.which('kernelstub', path=SYSTEM_PATH) and Path('/sys/firmware/efi').is_dir() and
                (get_json(BOOT_STATE) or Path('/boot/efi/loader/entries/Pop_OS-current.conf').is_file()))


def prepare_pop_boot(app):
    if not pop_boot_available():
        return
    repair = Repair(app)
    manager = PopBoot(app)
    with frontend_lock(app):
        state = manager.state()
        running = release_name(platform.release())
        record = get_json(STATE / 'kernels.json').get(running, {})
        stock = state.get('stock', {}).get('release') or record.get('origin') or running
        if '-lco1-' in stock:
            raise app.Problem('The original stock kernel could not be identified. Boot files were retained.')
        safety = RemovalSafety(app)
        expected = safety.snapshot()
        safety.runtime(expected)
        safety.check_modules(expected, stock)
        state = manager.enable(stock)
        # For a fresh build reserve room before fetching source or compiling.
        if running not in get_json(STATE / 'kernels.json'):
            candidates = [r for r in get_json(STATE / 'kernels.json').values() if r.get('origin') == running]
            if not candidates:
                manager.capacity(state, stock, estimate=True)
    protect_kernel_packages(app, repair, (stock, running))


def protect_kernel_packages(app, repair, releases):
    installed = app.installed_packages()
    auto = set(repair.call(['apt-mark', 'showauto'], capture=True).splitlines())
    marks = get_json(STATE / 'package-marks.json')
    for release in releases:
        for name in ('linux-image-' + release, 'linux-image-unsigned-' + release,
                     'linux-modules-' + release, 'linux-headers-' + release):
            if name in installed and name in auto:
                marks[name] = 'auto'
                app.write_json(STATE / 'package-marks.json', marks)
                repair.call(['apt-mark', 'manual', name])


def resume_kernel(repair, origin):
    app = repair.a
    records = get_json(STATE / 'kernels.json')
    selected = [(release, record) for release, record in records.items()
                if record.get('origin') == origin and record.get('release', release) == release and '-lco1-' in release]
    if not selected:
        return False
    release, record = max(selected, key=lambda item: item[1].get('validated', 0))
    if not all(name in app.installed_packages() for name in ('linux-image-' + release, 'linux-headers-' + release)):
        return False
    config = Path('/boot/config-' + origin)
    if file_hash(config) != record.get('original_config_sha256'):
        repair.report('checking', 'The distribution kernel changed. Preparing a matching build.')
        return False
    rebuilt = Path('/boot/config-' + release)
    if file_hash(rebuilt) != record.get('rebuilt_config_sha256'):
        raise app.Problem('The saved kernel configuration does not match its validation record.')
    source = record.get('source', {})
    if not source.get('package') or not source.get('binary_version'):
        raise app.Problem('The saved build is missing its distribution package identity.')
    version = repair.call(['dpkg-query', '-W', '-f=${Version}', source['package']], capture=True)
    if version != source['binary_version']:
        repair.report('checking', 'The distribution kernel package changed. Preparing a matching build.')
        return False
    repair.report('validating', 'Checking the completed kernel build.')
    image = Path('/boot/vmlinuz-' + release)
    packages = [Path(p) for p in record.get('packages', []) if Path(p).is_file()]
    image_packages = [p for p in packages if repair.call(['dpkg-deb', '-f', p, 'Package'], capture=True) == 'linux-image-' + release]
    expected_image = record.get('image_sha256')
    if image_packages:
        if len(image_packages) != 1:
            raise app.Problem('The saved kernel image package is ambiguous. Boot files were retained.')
        expected_image = package_image_hash(image_packages[0], release)
    if not expected_image:
        return False
    if expected_image != file_hash(image):
        raise app.Problem('The installed kernel does not match its saved image package. No boot entry was selected.')
    record['image_sha256'] = expected_image
    raw = extract_btf(image)
    if hashlib.sha256(raw).hexdigest() != record.get('btf_sha256'):
        raise app.Problem('The saved kernel interfaces do not match the validated build.')
    check = WORK / ('resume-' + release + '.btf')
    app.atomic(check, raw)
    app.check_btf(check)
    safety = RemovalSafety(app)
    expected = safety.snapshot()
    try:
        safety.check_image(release)
        safety.check_modules(expected, release)
        safety.check_initramfs(expected, release)
        if 'nvidia' in expected.get('drivers', {}) and not safety.nvidia_registered(release, expected['drivers']['nvidia']):
            raise app.Problem('NVIDIA registration needs preparation.')
    except (app.Problem, subprocess.CalledProcessError):
        safety.prepare(expected, release)
    app.build(btf=str(check))
    repair.report('installing', 'Preparing the verified boot entries.')
    fallback = repair.boot_backup()
    repair.prepare_boot(release, fallback)
    record['installed'] = True
    record['resumed_at'] = time.time()
    records[release] = record
    app.write_json(STATE / 'kernels.json', records)
    repair.report('reboot_required', 'Kernel ready. Restart when convenient, then run: linux-core-optimizer verify',
                  release=origin, candidate=release, resumed=True)
    return True



DRIVER_UNIT = 'linux-core-optimizer-drivers.service'
DRIVER_HOOK = Path('/etc/initramfs/post-update.d/zzzz-linux-core-optimizer')
DRIVER_APT_HOOK = Path('/etc/apt/apt.conf.d/98-linux-core-optimizer-drivers')


def installed_command(app):
    command = Path(app.__file__).resolve()
    if not command.is_relative_to(app.BASE.resolve()):
        command = (app.BASE / 'current/linux-core-optimizer').resolve()
    if not command.is_file():
        raise app.Problem('The installed command is missing. Kernel files were retained.')
    return command


def install_driver_hooks(app):
    command = shlex.quote(str(installed_command(app)))
    for path in (DRIVER_HOOK, DRIVER_APT_HOOK, Path('/etc/systemd/system') / DRIVER_UNIT):
        if path.exists() and 'Owned by Linux Core Optimizer' not in path.read_text() and 'Description=Linux Core Optimizer' not in path.read_text():
            raise app.Problem('An unrelated file occupies ' + str(path))
    app.atomic(DRIVER_HOOK, '#!/bin/sh\n# Owned by Linux Core Optimizer\nexec /usr/bin/python3 ' + command + ' boot-notify --kernel "$1"\n', 0o755)
    # APT still holds its frontend lock in Post-Invoke, while dpkg has exited.
    # The internal command therefore takes the driver/dpkg locks, not a second
    # frontend lock. Normal callers take frontend -> driver -> dpkg in order.
    app.atomic(DRIVER_APT_HOOK, '// Owned by Linux Core Optimizer\nDPkg::Post-Invoke { "if test -f ' + str(STATE / 'drivers-pending') +
               ' && test -r ' + command + '; then /usr/bin/python3 ' + command + ' boot-drivers-apt; fi"; };\n')
    app.atomic(Path('/etc/systemd/system') / DRIVER_UNIT, '''[Unit]
Description=Linux Core Optimizer boot driver coverage
After=local-fs.target

[Service]
Type=exec
ExecStart=/usr/bin/python3 ''' + command + ''' boot-drivers
TimeoutStopSec=30
Nice=10
IOSchedulingClass=best-effort
IOSchedulingPriority=7

[Install]
WantedBy=multi-user.target
''')
    app.systemctl('daemon-reload')
    app.systemctl('enable', DRIVER_UNIT)


@contextlib.contextmanager
def driver_transaction(app, from_apt=False):
    with contextlib.ExitStack() as stack:
        if not from_apt:
            stack.enter_context(frontend_lock(app))
        STATE.mkdir(parents=True, exist_ok=True)
        guard = stack.enter_context((STATE / 'drivers.lock').open('a'))
        fcntl.flock(guard, fcntl.LOCK_EX)
        handle = stack.enter_context(Path('/var/lib/dpkg/lock').open('a'))
        fcntl.lockf(handle, fcntl.LOCK_EX)
        yield


def boot_driver_notice(app):
    if not get_json(BOOT_STATE) and not get_json(STATE / 'fallback.json') and not get_json(STATE / 'hwe.json'):
        return
    app.atomic(STATE / 'drivers-pending', str(time.monotonic_ns()) + '\n')
    subprocess.run(['systemctl', 'start', '--no-block', DRIVER_UNIT], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def refresh_boot_drivers(app, from_apt=False):
    marker = STATE / 'drivers-pending'
    if not marker.exists():
        return
    with driver_transaction(app, from_apt):
        if not marker.exists():
            return
        manager = PopBoot(app)
        state = manager.state()
        releases = {role['release'] for name in ('stock', 'active', 'candidate') if (role := state.get(name))}
        if not state:
            fallback = get_json(STATE / 'fallback.json')
            hwe = get_json(STATE / 'hwe.json')
            releases = {platform.release(), fallback.get('release'), hwe.get('release')}
            releases = {release for release in releases if release and Path('/boot/vmlinuz-' + release).is_file()}
        if not releases:
            marker.unlink(missing_ok=True)
            return
        app.write_json(STATE / 'driver-status.json', {'phase': 'checking', 'message': 'Checking drivers for the retained kernels.'})
        safety = RemovalSafety(app)
        try:
            expected = safety.snapshot()
            for release in sorted(releases):
                safety.prepare(expected, release)
            if state:
                with manager.locked():
                    state = manager.state()
                    for name in ('stock', 'active', 'candidate'):
                        if state.get(name):
                            manager.publish(state, name, state[name]['release'])
                    manager.save(state)
            marker.unlink(missing_ok=True)
            app.write_json(STATE / 'driver-status.json', {'phase': 'ready', 'message': 'Drivers and boot files are ready for the retained kernels.'})
        except BaseException as exc:
            app.write_json(STATE / 'driver-status.json', {'phase': 'failed', 'message': 'Boot driver checks need attention. ' + str(exc)})
            raise


def uninstall_driver_hooks(app):
    # Wait for an in-progress driver transaction instead of terminating a
    # module installation part way through. No frontend/driver lock is held
    # by the caller at this point in uninstall.
    with driver_transaction(app):
        subprocess.run(['systemctl', 'disable', '--now', DRIVER_UNIT], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for path in (DRIVER_HOOK, DRIVER_APT_HOOK, Path('/etc/systemd/system') / DRIVER_UNIT):
            if path.exists() and ('Owned by Linux Core Optimizer' in path.read_text() or 'Description=Linux Core Optimizer' in path.read_text()):
                path.unlink()


def finish_pop_boot(repair, release):
    app = repair.a
    manager = PopBoot(app)
    with driver_transaction(app):
        state = manager.state()
        safety = RemovalSafety(app)
        safety.repair.jobs = repair.jobs
        expected = safety.snapshot()
        pending = (STATE / 'drivers-pending').exists()
        for target in {release, state['stock']['release']}:
            try:
                safety.check_image(target)
                safety.check_modules(expected, target)
                safety.check_initramfs(expected, target)
                if pending:
                    raise app.Problem('Driver-update boot files need refreshing.')
            except (app.Problem, subprocess.CalledProcessError):
                safety.prepare(expected, target)
        with manager.locked():
            state = manager.state()
            manager.publish(state, 'stock', state['stock']['release'])
        manager.prepare(release)
        (STATE / 'drivers-pending').unlink(missing_ok=True)
