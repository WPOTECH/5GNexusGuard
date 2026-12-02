"""Explicit isolated-only gate publisher. Never imported by native.py.

Run in a disposable network namespace with exclusive ownership of the pinned maps.
There is no production admission switch here. Any exception leaves nft deny interlock.
"""
import argparse
from concurrent.futures import FIRST_EXCEPTION, ThreadPoolExecutor, wait
import ctypes
import hashlib
import ipaddress
import json
import os
import secrets
from pathlib import Path
import re
import socket
import struct
import subprocess
from threading import Event
import time

AUTH = struct.Struct('<QQIIHH4x')
HEALTH = struct.Struct('<QQQIIHH4x')
PEER, RESOURCE, PORT = socket.htonl(0x0a4f0001), socket.htonl(0x0a500002), 8080
KEY = ['00', '00', '00', '00']
HERE = Path(__file__).resolve().parent


def _loadall_diagnostic(stderr, stdout='', *, bounded=False, exit_code=None,
                        stats=None):
    """Allowlisted loader evidence; never copy raw output, paths or exception text."""
    def sample(value):
        raw = value if isinstance(value, bytes) else (value or '').encode('utf-8', 'replace')
        return len(raw), len(raw) > 8192, (raw[:4096] + (b'\n' + raw[-4096:] if len(raw) > 8192 else raw[4096:])).decode('utf-8', 'replace')
    err_size, err_cut, err_text = sample(stderr)
    out_size, out_cut, out_text = sample(stdout)
    if bounded:  # The probe has already capped each stream independently.
        err_text = stderr.decode('utf-8', 'replace') if isinstance(stderr, bytes) else (stderr or '')
        out_text = stdout.decode('utf-8', 'replace') if isinstance(stdout, bytes) else (stdout or '')
    text = err_text + '\n' + out_text
    failure_pattern = r'\b(?:failed to pin|pinning failed|failed to load|load failed|failed to create map|map creation failed)\b'
    stderr_failures = [line for line in err_text.splitlines() if re.search(failure_pattern, line, re.I)]
    stdout_failures = [line for line in out_text.splitlines() if re.search(failure_pattern, line, re.I)]
    # Streams have no shared chronology. Prefer bpftool/libbpf stderr over a
    # generic stdout summary; only use stdout when stderr has no failure line.
    specific_pattern = (r"libbpf: (?:prog|map) '[a-z_]{1,32}'.*\b(?:failed to pin|pinning failed|failed to load|failed to create map)\b"
                        r"|\b(?:failed to pin|pinning failed) (?:map '[a-z_]{1,32}'|program\b|prog\b)")
    specific_stderr = [line for line in stderr_failures if re.search(specific_pattern, line, re.I)]
    specific_stdout = [line for line in stdout_failures if re.search(specific_pattern, line, re.I)]
    selected = (specific_stderr or specific_stdout or stderr_failures or stdout_failures or [''])[-1]
    pin = bool(re.search(r'\b(?:failed to pin|pinning failed)\b', selected, re.I))
    stage = ('map_pinning' if pin and re.search(r'\bmap\b|\bpinmaps\b', selected, re.I)
             else 'program_pinning' if pin and re.search(r'\bprog(?:ram)?\b', selected, re.I)
             else 'installation' if pin else 'program_load' if selected else 'unknown')
    trusted = {'auth_map', 'health_map', 'verdict_map', 'wg_ingress', 'resource_ingress'}
    subject_match = (re.search(r"\b(?:pin|pinning) map '([a-z_]{1,32})'", selected, re.I)
                     if stage == 'map_pinning' else None)
    found = subject_match or re.search(r"libbpf: (?:map|prog) '([a-z_]{1,32})'", selected)
    if stage == 'map_pinning' and not subject_match and "libbpf: prog '" in selected:
        found = None
    subject = found.group(1) if found and found.group(1) in trusted else 'unknown'
    errors = ((r'(?<!\d)-17(?!\d)|\bFile exists\b', 'EEXIST'),
              (r'(?<!\d)-2(?!\d)|\bNo such file or directory\b', 'ENOENT'),
              (r'(?<!\d)-22(?!\d)|\bInvalid argument\b', 'EINVAL'),
              (r'(?<!\d)-1(?!\d)|\bOperation not permitted\b|\bEPERM\b', 'EPERM'),
              (r'(?<!\d)-13(?!\d)|\bPermission denied\b|\bEACCES\b', 'EACCES'),
              (r'(?<!\d)-95(?!\d)|\bOperation not supported\b', 'EOPNOTSUPP'))
    errno = next((name for pattern, name in errors if re.search(pattern, selected, re.I)), 'unknown')
    reason = next((name for pattern, name in (
        (r'\binvalid mem access\b', 'invalid_mem_access'),
        (r'\binvalid bpf_context access\b', 'invalid_context_access'),
        (r'\bunbounded loop\b', 'unbounded_loop'),
        (r'\binvalid indirect read\b', 'invalid_indirect_read'),
        (r'\bverifier rejected\b|\bverification failed\b', 'verifier_rejected'))
        if re.search(pattern, text, re.I)), 'unknown')
    permission = (next((name for pattern, name in errors if name in ('EPERM', 'EACCES')
                        and re.search(pattern, text, re.I)), 'unknown'))
    map_evidence = (['pinning_failed'] if re.search(r'\bfailed to pin\b|\bpinning failed\b', text, re.I) else [])
    if re.search(r'\bmap ABI\b|\bincompatible map definition\b', text, re.I):
        map_evidence.append('map_abi_mismatch')
    if pin:
        category = {'map_pinning':'map_pin_failure', 'program_pinning':'program_pin_failure',
                    'installation':'installation_failure'}[stage]
    elif reason != 'unknown' and permission != 'unknown':
        category = 'ambiguous'
    elif 'map_abi_mismatch' in map_evidence and permission != 'unknown':
        category = 'ambiguous'
    elif reason != 'unknown':
        category = 'verifier_rejected'
    elif permission != 'unknown':
        category = 'permission_denied'
    elif map_evidence:
        category = 'map_abi_mismatch'
    elif stage == 'program_load':
        category = 'program_load_failed'
    else:
        category = 'unknown'
    report = dict(failing_executable='bpftool', failing_operation='prog loadall',
                  exit_code=exit_code, category=category, stage=('verifier' if category == 'verifier_rejected' else stage),
                  subject=subject, errno=errno, explicit_verifier_evidence=reason,
                  permission_error_evidence=permission, map_pinning_evidence=map_evidence,
                  ambiguous_or_unknown=category in ('ambiguous', 'unknown'),
                  stdout_bytes=out_size, stderr_bytes=err_size,
                  stdout_truncated=out_cut, stderr_truncated=err_cut,
                  diagnostic_tokens=([reason] if reason != 'unknown' else []) +
                                    ([permission] if permission != 'unknown' else []) + map_evidence)
    if stats:
        report.update({key: stats[key] for key in ('stdout_bytes', 'stderr_bytes',
                      'stdout_truncated', 'stderr_truncated') if key in stats})
    return report


def _loadall_failure(stderr, *, bounded=False):
    data = _loadall_diagnostic(stderr, bounded=bounded)
    return _format_loadall(data)


def _format_loadall(data):
    return (f"Kernel gate command failed: {data['category']}; stage={data['stage']}; "
            f"subject={data['subject']}; errno={data['errno']}; "
            f"reason={data['explicit_verifier_evidence']}")


def command(args, *, input=None, timeout=2):
    loadall = any(args[i:i+3] == ['bpftool', 'prog', 'loadall']
                  for i in range(len(args)-2))
    try:
        result = subprocess.run(args, input=input, text=True, capture_output=True,
                                check=True, timeout=timeout)
    except (subprocess.TimeoutExpired, OSError) as error:
        if loadall:
            stage = 'timeout' if isinstance(error, subprocess.TimeoutExpired) else 'launch'
            data = _loadall_diagnostic(error.stderr if stage == 'timeout' else '',
                error.stdout if stage == 'timeout' else '', exit_code=None)
            data.update(stage=stage, category='kernel_command_failed', subject='unknown',
                        errno='unknown', ambiguous_or_unknown=True)
            failure = RuntimeError(_format_loadall(data))
            failure.diagnostic = data
            raise failure from None
        raise
    except subprocess.CalledProcessError as error:
        if 'bpftool' in args or 'tc' in args:
            if loadall:
                data = _loadall_diagnostic(error.stderr, error.stdout,
                                           exit_code=error.returncode)
                failure = RuntimeError(_format_loadall(data))
                failure.diagnostic = data
                raise failure from None
            stderr = (error.stderr or '')[:4096]
            category = ('verifier_rejected' if re.search(r'verifier|map ABI', stderr, re.I)
                        else 'permission_denied' if re.search(r'permission denied|operation not permitted', stderr, re.I)
                        else 'kernel_command_failed')
            raise RuntimeError('Kernel gate command failed: ' + category +
                               ' exit=' + str(error.returncode)) from None
        raise RuntimeError('isolated command failed') from None
    return result.stdout


class PinnedHealthMap:
    """Write and verify the publisher's single-entry health map in process."""
    class ObjectAttr(ctypes.Structure):
        _fields_ = [('pathname', ctypes.c_uint64), ('bpf_fd', ctypes.c_uint32),
                    ('file_flags', ctypes.c_uint32)]

    class ElementAttr(ctypes.Structure):
        _fields_ = [('map_fd', ctypes.c_uint32), ('pad', ctypes.c_uint32),
                    ('key', ctypes.c_uint64), ('value', ctypes.c_uint64),
                    ('flags', ctypes.c_uint64)]

    class InfoAttr(ctypes.Structure):
        _fields_ = [('bpf_fd', ctypes.c_uint32), ('info_len', ctypes.c_uint32),
                    ('info', ctypes.c_uint64)]

    def __init__(self):
        self.number = {'x86_64': 321, 'aarch64': 280}.get(os.uname().machine)
        if self.number is None:
            raise RuntimeError('unsupported BPF syscall architecture')
        self.lib = ctypes.CDLL(None, use_errno=True)
        self.lib.syscall.restype = ctypes.c_long

    def _call(self, command, attr):
        result = self.lib.syscall(ctypes.c_long(self.number), ctypes.c_long(command),
                                  ctypes.byref(attr), ctypes.c_uint(ctypes.sizeof(attr)))
        if result < 0:
            error = ctypes.get_errno()
            raise OSError(error, os.strerror(error))
        return result

    def write_verified(self, path, value, check_deadline):
        pathname = ctypes.create_string_buffer(os.fsencode(path))
        fd = self._call(7, self.ObjectAttr(ctypes.addressof(pathname), 0, 0))
        try:
            # bpf_map_info begins with type, id, key_size, value_size and max_entries.
            info = (ctypes.c_uint32 * 5)()
            self._call(15, self.InfoAttr(fd, ctypes.sizeof(info), ctypes.addressof(info)))
            if (info[0], info[2], info[3], info[4]) != (2, 4, HEALTH.size, 1) or len(value) != HEALTH.size:
                raise RuntimeError('unexpected pinned health map layout')
            key = ctypes.c_uint32()
            data = ctypes.create_string_buffer(value, len(value))
            attr = self.ElementAttr(fd, 0, ctypes.addressof(key), ctypes.addressof(data), 0)
            check_deadline()
            self._call(2, attr)
            observed = ctypes.create_string_buffer(len(value))
            attr.value = ctypes.addressof(observed)
            check_deadline()
            self._call(1, attr)
            if observed.raw != value:
                raise RuntimeError('BPF map readback mismatch')
        finally:
            os.close(fd)


class AtomicHealthMap(PinnedHealthMap):
    """Invoke the unattached kernel transition program and verify its mirror."""
    REQUEST = struct.Struct('<8Q')

    class RunAttr(ctypes.Structure):
        _fields_ = [('prog_fd', ctypes.c_uint32), ('retval', ctypes.c_uint32),
                    ('data_size_in', ctypes.c_uint32), ('data_size_out', ctypes.c_uint32),
                    ('data_in', ctypes.c_uint64), ('data_out', ctypes.c_uint64),
                    ('repeat', ctypes.c_uint32), ('duration', ctypes.c_uint32)]

    def __init__(self, pin_dir):
        super().__init__()
        self.program = str(Path(pin_dir)/'progs'/'health_control')

    def _open(self, path, flags=0):
        pathname = ctypes.create_string_buffer(os.fsencode(path))
        return self._call(7, self.ObjectAttr(ctypes.addressof(pathname), 0, flags))

    def _transition(self, request):
        data = ctypes.create_string_buffer(request, len(request))
        fd = self._open(self.program)
        try:
            attr = self.RunAttr(fd, 0, len(data), 0, ctypes.addressof(data), 0, 1, 0)
            self._call(10, attr)
            if attr.retval != 1:
                raise RuntimeError('kernel rejected health transition')
        finally:
            os.close(fd)

    def _verify(self, path, expected):
        fd = self._open(path, 8)  # BPF_F_RDONLY
        try:
            info = (ctypes.c_uint32 * 5)()
            self._call(15, self.InfoAttr(fd, ctypes.sizeof(info), ctypes.addressof(info)))
            if (info[0], info[2], info[3], info[4]) != (2, 4, HEALTH.size, 1):
                raise RuntimeError('unexpected pinned health map layout')
            key = ctypes.c_uint32()
            observed = ctypes.create_string_buffer(HEALTH.size)
            self._call(1, self.ElementAttr(fd, 0, ctypes.addressof(key), ctypes.addressof(observed), 0))
            if observed.raw != expected:
                raise RuntimeError('BPF map readback mismatch')
        finally:
            os.close(fd)

    def publish(self, path, value, generation, auth_deadline, publish_before, previous_checked):
        epoch, deadline, checked, *_ = HEALTH.unpack(value)
        self._transition(self.REQUEST.pack(1, generation, epoch, auth_deadline, checked,
                                           deadline, publish_before, previous_checked))
        self._verify(path, value)

    def revoke(self, path, generation):
        self._transition(self.REQUEST.pack(2, generation, 0, 0, 0, 0, 0, 0))
        self._verify(path, bytes(HEALTH.size))


class Publisher:
    def __init__(self, controller, run, pin_dir, wg_iface, resource_iface, *, now=None,
                 health=None, object_path=None, table='kernel_gate_v2_test', timing=None,
                 health_map=None, atomic_health=None, local_forward=False):
        self.controller, self.run = controller, run
        self.pin_dir = Path(pin_dir)
        if (not self.pin_dir.is_absolute() or str(self.pin_dir).rstrip('/') == '/' or
                not str(self.pin_dir).startswith('/sys/fs/bpf/') or
                not all(re.fullmatch(r'[A-Za-z0-9_-]{1,15}', x)
                        for x in (wg_iface, resource_iface)) or wg_iface == resource_iface):
            raise ValueError('isolated bpffs path and distinct literal interface names required')
        self.wg, self.resource = wg_iface, resource_iface
        if not re.fullmatch(r'[a-z_][a-z0-9_]{0,31}', table):
            raise ValueError('literal owned nftables table required')
        self.table = table
        self.auth_path = str(self.pin_dir/'maps'/'auth_map')
        self.health_path = str(self.pin_dir/'maps'/'health_map')
        self.now = now or (lambda: time.clock_gettime_ns(time.CLOCK_BOOTTIME))
        self.health_check = health or (lambda: False)
        self.timing = timing or (lambda event, value=None: None)
        self.direct_health_map = health_map
        self.atomic_health = atomic_health
        self.local_forward = local_forward
        self.owned_qdiscs = []
        self.local_table_created = False
        if local_forward and atomic_health is None:
            raise ValueError('node-local publication requires the atomic control program')
        self.object_path = Path(object_path) if object_path else HERE/'kernel_gate_v2.bpf.o'
        self.installed = False
        self.used_epochs = set()
        self.current = None
        self.health_deadline = 0
        self.health_checked = 0
        self.publication_generation = 0
        self.revocation_uncertain = False

    def _update(self, path, value, *, deadline=None):
        def remaining_ns():
            remaining = deadline - self.now()
            if remaining <= 0:
                raise TimeoutError('health publication deadline elapsed')
            return remaining

        # When deadline is evidence_limit, repack the value so the entry's
        # deadline_ns is bounded by evidence_limit.  Without this the kernel
        # could see an entry whose deadline_ns > evidence_limit, accept
        # traffic after evidence_limit has elapsed, and only fail the
        # readback check — too late.
        if deadline is not None:
            (epoch, v_deadline, checked, peer, resource, port, flags) = HEALTH.unpack(value)
            if v_deadline != deadline:
                value = HEALTH.pack(epoch, deadline, checked, peer, resource, port, flags)

        if path == self.health_path and deadline is not None and self.direct_health_map is not None:
            self.direct_health_map.write_verified(path, value, remaining_ns)
            return

        def invoke(args):
            if deadline is None:
                return self.run(args)
            return self.run(args, timeout=remaining_ns() / 1_000_000_000)

        invoke(['bpftool', 'map', 'update', 'pinned', path, 'key', 'hex', *KEY,
                  'value', 'hex', *(f'{b:02x}' for b in value)])
        observed = json.loads(invoke(['bpftool', '-j', 'map', 'lookup', 'pinned',
                                        path, 'key', 'hex', *KEY]))['value']
        if not isinstance(observed, list) or len(observed) != len(value):
            raise RuntimeError('BPF map readback length mismatch')
        decoded = bytes(int(item, 16) if isinstance(item, str) and
                        re.fullmatch(r'0x[0-9a-fA-F]{2}', item) else item
                        if type(item) is int and 0 <= item < 256 else -1
                        for item in observed)
        if decoded != value:
            raise RuntimeError('BPF map readback mismatch')

    def revoke(self):
        # Revoke health first. A failed write may leave a live old value;
        # only its independently checked kernel deadline then bounds access.
        self.current = None
        self.health_deadline = 0
        self.health_checked = 0
        self.revocation_uncertain = True
        errors = []
        for path, size in ((self.health_path, HEALTH.size), (self.auth_path, AUTH.size)):
            try:
                if path == self.health_path and self.atomic_health is not None:
                    self.atomic_health.revoke(path, self.publication_generation)
                else:
                    self._update(path, bytes(size))
            except Exception as error:
                kind = type(error).__name__
                if kind not in ('RuntimeError','TimeoutExpired','CalledProcessError','JSONDecodeError','ValueError','OSError'):
                    kind = 'unknown'
                text = str(error)
                reason = text if (text in ('BPF map readback length mismatch','BPF map readback mismatch')
                    or re.fullmatch(r'Kernel gate command failed: (?:verifier_rejected|permission_denied|kernel_command_failed) exit=-?\d{1,10}',text)) else 'unknown'
                errors.append(dict(map='health' if path == self.health_path else 'authorization',
                                   error=kind,reason=reason))
        if errors:
            raise RuntimeError('map zero/readback failed; revocation uncertain until kernel deadline: ' +
                               repr(errors)) from None
        self.revocation_uncertain = False

    def install(self):
        # No allow rules before the independent fail-closed nft chain is installed.
        # The two pre-existing interface names are deliberately fixed to this namespace.
        rules = f'''table inet {self.table} {{
 chain forward {{ type filter hook forward priority 10; policy drop;
  iifname "{self.wg}" oifname "{self.resource}" ip saddr 10.79.0.1 ip daddr 10.80.0.2 tcp dport 8080 meta mark 0x5a17c0de counter accept
  iifname "{self.resource}" oifname "{self.wg}" ip saddr 10.80.0.2 ip daddr 10.79.0.1 tcp sport 8080 meta mark 0x5a17c0de ct state established counter accept
  counter drop
 }}
}}'''
        self.run(['nft', '-f', '-'], input=rules)
        self.local_table_created = self.local_forward
        original = json.loads(self.run(['nft', '-j', 'list', 'chain', 'inet',
                                        'ipsec_dual', 'forward']))
        if not any(item.get('chain', {}).get('policy') == 'drop' and
                   item['chain'].get('hook') == 'forward' and
                   item['chain'].get('table') == 'ipsec_dual'
                   for item in original['nftables']):
            raise RuntimeError('native forward chain is not deny-by-default')
        if not self.local_forward:
            # Owned-namespace atomic forward-chain substitution: the old synthetic
            # @authorized/absolute_lease wall-clock path must not confound evidence.
            # Existing input/output chains, tunnel policy, and default drop remain.
            override = f'''flush chain inet ipsec_dual forward
add rule inet ipsec_dual forward iifname "transit" ip saddr 10.77.0.1 udp sport 51821 udp dport 51821 accept
add rule inet ipsec_dual forward oifname "transit" ip daddr 10.77.0.1 udp sport 51821 udp dport 51821 accept
add rule inet ipsec_dual forward iifname "{self.wg}" oifname "{self.resource}" ip saddr 10.79.0.1 ip daddr 10.80.0.2 tcp dport 8080 meta mark 0x5a17c0de counter accept
add rule inet ipsec_dual forward iifname "{self.resource}" oifname "{self.wg}" ip saddr 10.80.0.2 ip daddr 10.79.0.1 tcp sport 8080 ct state established meta mark 0x5a17c0de counter accept
add rule inet ipsec_dual forward counter drop
'''
            self.run(['nft', '-f', '-'], input=override)
            # Local-only echo exception: never touches forward or the resource host.
            self.run(['nft', '-f', '-'], input=f'''add rule inet ipsec_dual input iifname "{self.wg}" ip saddr 10.79.0.1 ip daddr 10.79.0.2 ip protocol icmp icmp type echo-request accept
add rule inet ipsec_dual output oifname "{self.wg}" ip saddr 10.79.0.2 ip daddr 10.79.0.1 ip protocol icmp icmp type echo-reply accept
''')
        # Refuse reusing existing pins: no way to inherit a stale live authorization.
        self.run(['bpftool', 'prog', 'loadall', str(self.object_path),
                  str(self.pin_dir/'progs'), 'type', 'classifier',
                  'pinmaps', str(self.pin_dir/'maps')])
        self.revoke()
        try:
            for iface, name in ((self.wg, 'wg_ingress'),
                                (self.resource, 'resource_ingress')):
                self.run(['tc', 'qdisc', 'add' if self.local_forward else 'replace', 'dev', iface, 'clsact'])
                if self.local_forward:
                    self.owned_qdiscs.append(iface)
                self.run(['tc', 'filter', 'replace', 'dev', iface, 'ingress',
                          'pref', '49152', 'handle', '1', 'bpf', 'da', 'pinned',
                          str(self.pin_dir/'progs'/name)])
        except Exception:
            self.revoke()
            raise
        self.installed = True

    def remove_local_hooks(self):
        for iface in reversed(self.owned_qdiscs):
            self.run(['tc', 'qdisc', 'del', 'dev', iface, 'clsact'])
        self.owned_qdiscs.clear()
        if self.local_table_created:
            self.run(['nft', 'delete', 'table', 'inet', self.table])
            self.local_table_created = False

    @staticmethod
    def _grant(controller):
        return (controller.scope['bootId'], controller.session, controller.approval_nonce,
                controller.admission.generation, controller.floors, controller.admission.deadline,
                controller.until_ns, controller.until_ms)

    def tick(self):
        if not self.installed:
            raise RuntimeError('interlock and both TC hooks must install first')
        if self.revocation_uncertain:
            raise RuntimeError('revocation uncertain; no publication until fresh authority')
        try:
            c = self.controller
            self.timing('authorization_start')
            status = c.step()
            now = self.now()  # Never pass a pre-step timestamp to rollback-sensitive state().
            authorized = (status == 'ATTESTED' and c.admission.state(now) == 'AUTHORIZED' and
                          c.scope['bootId'] == _boot_id() and bool(c.approval_nonce) and
                          bool(c.session) and all(isinstance(x, int) for x in c.floors) and
                          now < c.until_ns <= c.admission.deadline and
                          0 < c.admission.deadline - now <= 3_000_000_000 and
                          int(time.time()*1000) < c.until_ms)
            self.timing('authorization_end', authorized)
            if not authorized:
                self.revoke()
                return False
            grant = self._grant(c)
            epoch_text = json.dumps(grant[:5], separators=(',', ':'))
            epoch = int.from_bytes(hashlib.sha256(epoch_text.encode()).digest()[:8], 'little') or 1
            self.timing('tunnel_health_start')
            if self.atomic_health is not None or getattr(self.health_check, 'parallel', False) is True:
                evidence_limit = min(now + 500_000_000, c.admission.deadline, c.until_ns)
                if self.current == epoch:
                    evidence_limit = min(evidence_limit, self.health_deadline)
                healthy = self.health_check.validate_before(evidence_limit)
            else:
                evidence_limit = None
                healthy = self.health_check()
            self.timing('tunnel_health_end', healthy)
            if not healthy:
                self.revoke()
                return False
            if self.atomic_health is not None:
                # A signed operation can arrive while the transport probe is running.
                # Apply it before writing, without renewing this probe's deadline.
                if (self.now() >= evidence_limit or c.step() != 'ATTESTED' or
                        self._grant(c) != grant or self.now() >= evidence_limit):
                    self.revoke()
                    return False
            if self.current != epoch:
                self.revoke()
                if epoch in self.used_epochs:
                    return False
                self.used_epochs.add(epoch)
                self._update(self.auth_path, AUTH.pack(epoch, c.admission.deadline,
                                                       PEER, RESOURCE, PORT, 0))
                self.current = epoch
            # Always bound heartbeat against original signed deadline and fresh health.
            checked = self.now()
            if (checked >= c.admission.deadline or checked >= c.until_ns or
                    evidence_limit is not None and checked >= evidence_limit):
                self.revoke()
                return False
            deadline = min(checked + 500_000_000, c.admission.deadline, c.until_ns)
            self.timing('health_map_update_start', checked)
            value = HEALTH.pack(epoch, deadline, checked, PEER, RESOURCE, PORT, 0)
            if self.atomic_health is not None:
                self.publication_generation = c.admission.generation
                self.atomic_health.publish(self.health_path, value, self.publication_generation,
                                           c.admission.deadline, evidence_limit, self.health_checked)
            else:
                self._update(self.health_path, value, deadline=evidence_limit)
            if evidence_limit is not None and self.now() >= evidence_limit:
                self.revoke()
                return False
            self.health_deadline = deadline
            self.health_checked = checked
            self.timing('health_map_readback_end', deadline)
            return True
        except Exception:
            self.revoke()
            raise


def _boot_id():
    from native_control_v2 import boot_id
    return boot_id()


class FreshHealth:
    """One independent echo per tick, bracketed by live VICI and ESP progress."""
    def __init__(self, pids, wg_iface, resource_iface, endpoint_ns,
                 gateway_ns, inner_ns, run=command, *, vici_dir, parallel=False,
                 vici_clients=None, timing=None):
        self.pids = {pid: self._start(pid) for pid in pids}
        if len(self.pids) != 2: raise ValueError('exactly two daemon identities required')
        if not all(re.fullmatch(r'[A-Za-z0-9_-]{1,64}', name) for name in
                   (endpoint_ns, gateway_ns, inner_ns)):
            raise ValueError('invalid network namespace')
        if not Path(vici_dir).is_absolute(): raise ValueError('absolute private VICI directory required')
        self.vici_dir = Path(vici_dir)
        self.endpoint_ns, self.gateway_ns, self.inner_ns = endpoint_ns, gateway_ns, inner_ns
        self.wg, self.resource, self.run = wg_iface, resource_iface, run
        self.parallel = parallel
        self.vici_clients = vici_clients
        self.health_timing = timing
        self.observed_wireguard = None
        self.observed_ipsec = None

    @staticmethod
    def _start(pid):
        if type(pid) is not int or pid <= 1: raise ValueError('invalid pid')
        text = Path(f'/proc/{pid}/stat').read_text()
        return int(text[text.rfind(')')+2:].split()[19])

    def _namespace(self, pid, namespace):
        return (os.stat(f'/proc/{pid}/ns/net').st_ino ==
                os.stat(f'/run/netns/{namespace}').st_ino)

    def _identities(self):
        return (all(self._start(pid) == start for pid, start in self.pids.items()) and
                all(self._namespace(pid, namespace) for pid, namespace in
                    zip(self.pids, (self.endpoint_ns, self.gateway_ns))))

    def prepare(self):
        """Test-only WG peer route; retain resource allowed-ips, never edit native.py."""
        self._provision_probe()

    def provision_owned_probe(self):
        """Installed isolated adapter: prove owned daemon/netns identities first."""
        if not self._identities():
            raise RuntimeError('live owned namespaces required for probe provisioning')
        self._provision_probe()

    def _provision_probe(self):
        prefix = ['ip','netns','exec',self.endpoint_ns]
        peers = self.run([*prefix,'wg','show',self.wg,'peers']).splitlines()
        if len(peers) != 1 or not re.fullmatch(r'[A-Za-z0-9+/]{43}=', peers[0]):
            raise RuntimeError('exactly one inner WG peer required')
        self.run([*prefix,'wg','set',self.wg,'peer',peers[0],
                  'allowed-ips','10.80.0.2/32,10.79.0.2/32'])
        self.run([*prefix,'ip','route','replace','10.79.0.2/32',
                  'dev',self.wg,'src','10.79.0.1'])
        # The endpoint output chain ends with an explicit unconditional drop;
        # append would leave both narrowly scoped local probe rules unreachable.
        self.run([*prefix,'nft','-f','-'], input=f'''insert rule inet ipsec_dual output oifname "{self.wg}" ip saddr 10.79.0.1 ip daddr 10.79.0.2 ip protocol icmp icmp type echo-request accept
insert rule inet ipsec_dual input iifname "{self.wg}" ip saddr 10.79.0.2 ip daddr 10.79.0.1 ip protocol icmp icmp type echo-reply accept
''')

    def _wireguard(self, run):
        interfaces = []
        for ns, dst, source in ((self.endpoint_ns, '10.79.0.2', '10.79.0.1'),
                                (self.inner_ns, '10.79.0.1', '10.79.0.2')):
            prefix = ['ip', 'netns', 'exec', ns, 'ip', '-j']
            route = json.loads(run([*prefix, 'route', 'get', dst, 'from', source]))
            if (len(route) != 1 or route[0].get('dev') != self.wg or
                    route[0].get('src', source) != source):
                return False
            addresses = json.loads(run([*prefix, 'addr', 'show', 'dev', self.wg]))
            if (len(addresses) != 1 or addresses[0].get('ifname') != self.wg or
                    not any(info.get('family') == 'inet' and info.get('local') == source
                            for info in addresses[0].get('addr_info', []))):
                return False
            index = addresses[0].get('ifindex')
            if self.parallel and (type(index) is not int or index <= 0):
                return False
            interfaces.append(index)
        return tuple(interfaces)

    def _vici(self, run, namespace, role, local, remote):
        status = run(['ip', 'netns', 'exec', namespace, 'swanctl', '--list-sas',
                      '--uri', 'unix://' + str(self.vici_dir/role/'vici')])
        # Normalize only the known UDP/51821 strongSwan spelling.
        status = re.sub(r'(?m)^([ \t]*(?:local|remote)[ \t]+10\.(?:77\.0\.1|78\.0\.2)/32)\[udp/51821\]$',
                        r'\1[17/51821]', status)
        ike = re.findall(r'(?m)^hybrid: #\d+, ESTABLISHED, IKEv2, '
                         r'([0-9a-f]{16})_i\*? ([0-9a-f]{16})_r\*?', status)
        children = list(re.finditer(r'(?m)^[ \t]+inner-transport: #\d+, '
                                   r'reqid 42, INSTALLED, TUNNEL, ESP:[^\n]*', status))
        if len(ike) != 1 or len(children) != 1:
            return None
        section = status[children[0].end():]
        boundary = re.search(r'(?m)^[ \t]*\S+: #', section)
        section = section[:boundary.start() if boundary else None]
        if not all(re.search(r'(?m)^[ \t]+'+label+r' +'+re.escape(selector)+r'$', section)
                   for label, selector in (('local', local), ('remote', remote))):
            return None
        if not self.parallel:
            return ike[0]
        inbound = re.findall(r'(?m)^[ \t]+in +([0-9a-f]{8}),', section)
        outbound = re.findall(r'(?m)^[ \t]+out +([0-9a-f]{8}),', section)
        if len(inbound) != 1 or len(outbound) != 1:
            return None
        return ike[0], int(inbound[0], 16), int(outbound[0], 16)

    def _xfrm(self, run, namespace, src, dst):
        raw = run(['ip', 'netns', 'exec', namespace, 'ip', '-s', 'xfrm', 'state'])
        selected = []
        for record in re.split(r'(?=^src )', raw, flags=re.M):
            if not record.startswith('src '+src+' dst '+dst+'\n'):
                continue
            spi = re.search(r'(?m)^\s+proto esp spi 0x([0-9a-f]+)\(\d+\) '
                            r'reqid 42\(0x0000002a\) mode tunnel\s*$', record)
            if spi:
                selected.append((spi[1], record))
        if getattr(self, 'health_timing', None):
            self.health_timing('xfrm_outbound_observed',
                               dict(namespace=namespace, src=src, dst=dst,
                                    spis=[spi for spi, _ in selected[:8]]))
        if len(selected) != 1:
            self._diagnose('xfrm_outbound_cardinality', dict(namespace=namespace, observed=len(selected), expected=1))
            return None
        spi, record = selected[0]
        current = re.findall(r'(?m)^\s+lifetime current:\s*\n\s*(\d+)\(bytes\), (\d+)\(packets\)\s*$', record)
        if len(current) != 1:
            self._diagnose('xfrm_counter_cardinality', dict(namespace=namespace, observed=len(current), expected=1))
            return None
        if getattr(self, 'health_timing', None):
            self.health_timing('xfrm_outbound_counters',
                               dict(namespace=namespace, spi=spi, bytes=int(current[0][0]),
                                    packets=int(current[0][1])))
        return int(spi, 16), int(current[0][0])

    def _diagnose(self, reason, detail=None):
        if getattr(self, 'health_timing', None):
            self.health_timing('health_rejection', dict(reason=reason, detail=detail))

    def _persistent_vici(self, role, local, remote, local_host, remote_host, deadline):
        from vici_health import association
        if self.health_timing:
            self.health_timing('command_start', 'ipsec_vici')
        try:
            return association(self.vici_clients[role].snapshot(deadline), local, remote,
                               local_host, remote_host,
                               (lambda event, detail: self.health_timing(event, dict(role=role, detail=detail)))
                               if self.health_timing else None)
        finally:
            if self.health_timing:
                self.health_timing('command_end', 'ipsec_vici')

    def _snapshot(self, run=None, deadline=None):
        if not self._identities():
            self._diagnose('daemon_identity_before_snapshot')
            return None
        run = run or self.run

        def vici():
            if deadline is not None and self.vici_clients:
                return (self._persistent_vici('e', '10.77.0.1/32[17/51821]', '10.78.0.2/32[17/51821]',
                                              '192.0.2.1', '192.0.2.2', deadline),
                        self._persistent_vici('o', '10.78.0.2/32[17/51821]', '10.77.0.1/32[17/51821]',
                                              '192.0.2.2', '192.0.2.1', deadline))
            return (self._vici(run, self.endpoint_ns, 'e', '10.77.0.1/32[17/51821]', '10.78.0.2/32[17/51821]'),
                    self._vici(run, self.gateway_ns, 'o', '10.78.0.2/32[17/51821]', '10.77.0.1/32[17/51821]'))

        def xfrm():
            return (self._xfrm(run, self.endpoint_ns, '192.0.2.1', '192.0.2.2'),
                    self._xfrm(run, self.gateway_ns, '192.0.2.2', '192.0.2.1'))

        if self.parallel:
            # No worker survives the snapshot or shares results with another tick.
            with ThreadPoolExecutor(max_workers=3) as pool:
                futures = [pool.submit(fn) for fn in (lambda: self._wireguard(run), vici, xfrm)]
                try:
                    wait(futures, return_when=FIRST_EXCEPTION)
                    wireguard, associations, counters = (future.result() for future in futures)
                finally:
                    for future in futures:
                        future.cancel()
        else:
            wireguard = self._wireguard(run)
            if not wireguard:
                return None
            associations, counters = vici(), xfrm()
        self.observed_wireguard = bool(wireguard)
        self.observed_ipsec = False
        if not all(associations) or not all(counters) or not self._identities():
            self._diagnose('snapshot_prerequisite', dict(wireguard=bool(wireguard),
                vici=[bool(item) for item in associations], xfrm=[bool(item) for item in counters],
                daemons=list(self.pids.items()) if hasattr(self, 'pids') else []))
            return None
        endpoint, gateway = associations
        spis, counts = zip(*counters)
        if self.parallel:
            if (endpoint[0] != gateway[0] or endpoint[1:3] != gateway[1:3][::-1] or
                    spis != (endpoint[2], gateway[2])):
                self._diagnose('snapshot_association_mismatch', dict(observed_spis=spis,
                                expected_spis=(endpoint[2], gateway[2])))
                return None
            if deadline is not None and self.vici_clients and not all(
                    self.vici_clients[role].confirm_generation(sa[3][0], deadline)
                    for role, sa in zip(('e', 'o'), associations)):
                self._diagnose('vici_generation_changed')
                return None
        elif endpoint != gateway:
            return None
        self.observed_ipsec = True
        if not wireguard:
            return None
        return (wireguard, associations, spis), counts

    def validate_before(self, deadline):
        cancelled = Event()

        def bounded_run(args):
            remaining = deadline - time.clock_gettime_ns(time.CLOCK_BOOTTIME)
            if remaining <= 0 or cancelled.is_set():
                raise TimeoutError('health verification cancelled or deadline elapsed')
            try:
                return self.run(args, timeout=remaining / 1_000_000_000)
            except Exception:
                cancelled.set()
                raise

        try:
            return self._challenge(bounded_run, deadline) and time.clock_gettime_ns(time.CLOCK_BOOTTIME) < deadline
        except (OSError, RuntimeError, ValueError, KeyError, subprocess.SubprocessError):
            self._diagnose('health_check_exception')
            return False

    def __call__(self):
        try:
            return self._challenge()
        except (OSError, RuntimeError, ValueError, KeyError, json.JSONDecodeError):
            return False

    def _challenge(self, run=None, deadline=None):
        before = self._snapshot(run, deadline) if run else self._snapshot()
        if before is None:
            self._diagnose('pre_echo_snapshot_rejected')
            return False
        return self._echo_between_snapshots(before, run, deadline, self.endpoint_ns,
                                            '10.79.0.1', '10.79.0.2')

    def _echo_between_snapshots(self, before, run, deadline, namespace, local, peer):
        # Each invocation binds a fresh echo and requires bidirectional ESP progress.
        nonce = secrets.token_hex(16)
        result = (run or self.run)(['ip', 'netns', 'exec', namespace, 'ping', '-n', '-c', '1',
                                   '-W', '1', '-I', local, '-s', '32', '-p', nonce, peer])
        after = self._snapshot(run, deadline) if run else self._snapshot()
        healthy = (after is not None and before[0] == after[0]
                and re.search(r'(?m)^\d+ bytes from ' + re.escape(peer) + r': icmp_seq=1\b', result) is not None
                and 'wrong data byte' not in result and '1 received' in result
                and '1 packets transmitted' in result
                and all(new > old for old, new in zip(before[1], after[1])))
        if not healthy:
            self._diagnose('post_echo_snapshot_rejected', dict(
                snapshot_present=after is not None,
                same_association=after is not None and before[0] == after[0],
                before_bytes=before[1], after_bytes=after[1] if after else None))
        return healthy


class LocalHealth(FreshHealth):
    """Bounded health reconciliation using only one node's process and kernel."""

    def __init__(self, pid, namespace, wg, local_inner, peer_inner, local_ike, peer_ike,
                 local_selector, peer_selector, vici, *, run=command):
        if not all(re.fullmatch(r'[A-Za-z0-9_-]{1,15}', name) for name in (namespace, wg)):
            raise ValueError('literal local namespace and WireGuard device required')
        self.namespace, self.wg = namespace, wg
        self.local_inner, self.peer_inner, self.local_ike, self.peer_ike = (
            str(ipaddress.IPv4Address(address)) for address in (local_inner, peer_inner, local_ike, peer_ike))
        if self.local_inner == self.peer_inner or self.local_ike == self.peer_ike:
            raise ValueError('distinct local and peer addresses required')
        self.local_selector, self.peer_selector = (
            f'{ipaddress.IPv4Address(address)}/32[17/51821]' for address in (local_selector, peer_selector))
        self.pid, self.start = pid, self._start(pid)
        if vici.pid != pid:
            raise ValueError('VICI must be pinned to the local daemon')
        self.vici, self.run = vici, run
        self.parallel = True
        self.observed_wireguard = self.observed_ipsec = None

    def _identities(self):
        return self._start(self.pid) == self.start and self._namespace(self.pid, self.namespace)

    def _snapshot(self, run, deadline):
        from vici_health import association
        self.observed_wireguard = self.observed_ipsec = None
        if deadline is None or not self._identities():
            return None
        prefix = ['ip', 'netns', 'exec', self.namespace, 'ip', '-j']
        route = json.loads(run([*prefix, 'route', 'get', self.peer_inner, 'from', self.local_inner]))
        addresses = json.loads(run([*prefix, 'addr', 'show', 'dev', self.wg]))
        matches = (len(route) == 1 and route[0].get('dev') == self.wg
                   and route[0].get('src', self.local_inner) == self.local_inner
                   and len(addresses) == 1 and addresses[0].get('ifname') == self.wg
                   and type(addresses[0].get('ifindex')) is int and addresses[0]['ifindex'] > 0
                   and any(row.get('family') == 'inet' and row.get('local') == self.local_inner
                           for row in addresses[0].get('addr_info', [])))
        self.observed_wireguard = matches
        sa = association(self.vici.snapshot(deadline), self.local_selector, self.peer_selector,
                         self.local_ike, self.peer_ike)
        inbound = self._xfrm(run, self.namespace, self.peer_ike, self.local_ike)
        outbound = self._xfrm(run, self.namespace, self.local_ike, self.peer_ike)
        self.observed_ipsec = bool(sa and inbound and outbound and (inbound[0], outbound[0]) == sa[1:3]
                                  and self.vici.confirm_generation(sa[3][0], deadline) and self._identities())
        if not self.observed_ipsec or not matches:
            return None
        return (addresses[0]['ifindex'], sa), (inbound[1], outbound[1])

    def _challenge(self, run=None, deadline=None):
        if run is None or deadline is None:
            return False
        before = self._snapshot(run, deadline)
        return before is not None and self._echo_between_snapshots(
            before, run, deadline, self.namespace, self.local_inner, self.peer_inner)



def main():
    parser = argparse.ArgumentParser(description='isolated gate only; never production native.py')
    parser.add_argument('--pin-dir', required=True)
    parser.add_argument('--wg-iface', required=True)
    parser.add_argument('--resource-iface', required=True)
    parser.add_argument('--pid', action='append', required=True, type=int)
    parser.add_argument('--inner-netns', required=True)
    parser.add_argument('--endpoint-netns', required=True)
    parser.add_argument('--gateway-netns', required=True)
    parser.add_argument('--vici-dir', required=True, type=Path,
                        help='private topology state directory containing endpoint/gateway VICI sockets')
    parser.add_argument('--object', required=True, type=Path)
    parser.add_argument('--controller-factory', required=True,
                        help='module:function creating configured native_control_v2.Controller')
    args = parser.parse_args()
    import importlib
    module, sep, function = args.controller_factory.partition(':')
    if not sep or not module or not function: parser.error('module:function required')
    controller = getattr(importlib.import_module(module), function)()
    if not isinstance(controller, __import__('native_control_v2').Controller):
        parser.error('factory must return native_control_v2.Controller')
    health = FreshHealth(args.pid, args.wg_iface, args.resource_iface,
                         args.endpoint_netns, args.gateway_netns, args.inner_netns,
                         vici_dir=args.vici_dir)
    if not args.object.is_file(): parser.error('compiled BPF object required')
    def inner_command(argv, *, input=None):
        return command(['ip', 'netns', 'exec', args.inner_netns, *argv], input=input)
    path = Path(args.pin_dir)
    path.mkdir(parents=True, exist_ok=False)
    (path/'maps').mkdir()
    (path/'progs').mkdir()
    publisher = Publisher(controller, inner_command, path, args.wg_iface,
                          args.resource_iface, health=health, object_path=args.object)
    try:
        publisher.install()
        health.prepare()
        while True:
            publisher.tick()
            time.sleep(0.1)
    finally:
        publisher.revoke()


if __name__ == '__main__': main()
