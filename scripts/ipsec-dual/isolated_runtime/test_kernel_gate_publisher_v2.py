"""Unprivileged publisher tests; subprocess and Controller are boundary mocks."""
import os
import struct
import importlib.util
import ctypes
import json
from pathlib import Path
import subprocess
from threading import Barrier
import time
import unittest
from unittest import mock

HERE = Path(__file__).parent
spec = importlib.util.spec_from_file_location('kernel_gate_publisher_v2', HERE/'kernel_gate_publisher_v2.py')
pub = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pub)

class Admission:
    deadline = 2_900_000_000
    generation = 7
    def state(self, now): return 'AUTHORIZED'

class Controller:
    scope = {'bootId':'boot-A'}
    session = 'session-A'
    approval_nonce = 'nonce-A'
    floors = (7, 1, 2)
    admission = Admission()
    until_ns = 2_800_000_000
    until_ms = 9999999999999
    def step(self): return 'ATTESTED'

class FakeIO:
    def __init__(self): self.commands = []; self.maps = {}; self.fail = None
    def __call__(self, args, *, input=None):
        self.commands.append((tuple(args), input))
        if self.fail and self.fail in args: raise RuntimeError('injected failure')
        if args[:4] == ['nft', '-j', 'list', 'chain']:
            return json.dumps({'nftables':[{'chain':{'family':'inet','table':'ipsec_dual',
                'name':'forward','hook':'forward','policy':'drop'}}]})
        if args[:3] == ['bpftool', '-j', 'map']:
            path = args[5]
            return json.dumps({'value':list(self.maps.get(path, bytes(32)))})
        if args[:3] == ['bpftool', 'map', 'update']:
            self.maps[args[4]] = bytes(int(x,16) for x in args[13:])
        return ''

class PublisherTests(unittest.TestCase):
    def test_atomic_publication_with_guest_sequential_health(self):
        clock = [1_000_000_000]
        pin = '/sys/fs/bpf/dl-isolated-evidence'
        with mock.patch.object(pub.FreshHealth, '_start', return_value=123):
            health = pub.FreshHealth([5432, 5433], 'wg-inner', 'resource',
                                     'dlip-e', 'dlip-o', 'dlip-i', vici_dir='/lab/private/state')
        self.assertFalse(health.parallel)
        self.assertIsNone(health.vici_clients)
        atomic = pub.AtomicHealthMap(pin)
        publisher = pub.Publisher(Controller(), self.io, pin, 'wg-inner', 'resource',
                                  now=lambda: clock[0], health=health, atomic_health=atomic)
        requests = []
        evidence_deadlines = []
        echo = '32 bytes from 10.79.0.2: icmp_seq=1\n1 packets transmitted, 1 received'

        def snapshot(run=None, deadline=None):
            evidence_deadlines.append(deadline)
            return ('same-tunnel', (clock[0], clock[0]))

        def probe(args, *, timeout=None):
            self.assertIn('ping', args)
            clock[0] += probe_duration[0]
            return echo

        probe_duration = [100_000_000]
        with mock.patch.object(pub.time, 'clock_gettime_ns', side_effect=lambda _: clock[0]), \
             mock.patch.object(health, '_snapshot', side_effect=snapshot), \
             mock.patch.object(health, 'run', side_effect=probe) as run, \
             mock.patch.object(atomic, '_transition', side_effect=requests.append), \
             mock.patch.object(atomic, '_verify') as verify:
            publisher.install()
            self.assertTrue(publisher.tick())
            self.assertEqual([1_500_000_000] * 2, evidence_deadlines)
            run.assert_called_once()
            self.assertEqual(.5, run.call_args.kwargs['timeout'])
            value = pub.HEALTH.pack(publisher.current, 1_600_000_000, 1_100_000_000,
                                    pub.PEER, pub.RESOURCE, pub.PORT, 0)
            verify.assert_called_with(publisher.health_path, value)
            self.assertEqual((1, 7, publisher.current, Controller.admission.deadline,
                              1_100_000_000, 1_600_000_000, 1_500_000_000, 0),
                             atomic.REQUEST.unpack(requests[-1]))
            self.assertEqual((publisher.current, Controller.admission.deadline),
                             pub.AUTH.unpack(self.io.maps[publisher.auth_path])[:2])
            self.assertNotIn(publisher.health_path, self.io.maps)

            clock[0] += 100_000_000
            probe_duration[0] = 400_000_000
            self.assertFalse(publisher.tick())
            self.assertEqual([1_600_000_000] * 2, evidence_deadlines[-2:])
            self.assertEqual([2, 2, 1, 2], [atomic.REQUEST.unpack(r)[0] for r in requests])
            self.assertEqual((2, 7), atomic.REQUEST.unpack(requests[-1])[:2])
            verify.assert_called_with(publisher.health_path, bytes(pub.HEALTH.size))
            self.assertEqual(bytes(pub.AUTH.size), self.io.maps[publisher.auth_path])

    def test_atomic_probe_does_not_publish_after_signed_authority_changes(self):
        pin = '/sys/fs/bpf/dl-isolated-evidence'
        atomic = mock.Mock()
        controller = Controller()
        controller.step = mock.Mock(side_effect=['ATTESTED', 'DENIED'])
        health = mock.Mock()
        health.validate_before.return_value = True
        publisher = pub.Publisher(controller, self.io, pin, 'wg-inner', 'resource',
                                  now=lambda: 1_000_000_000, health=health, atomic_health=atomic)
        with mock.patch.object(pub, '_boot_id', return_value='boot-A'):
            publisher.install()
            self.assertFalse(publisher.tick())

        self.assertEqual(controller.step.call_count, 2)
        atomic.publish.assert_not_called()
        atomic.revoke.assert_called_with(publisher.health_path, 0)
        self.assertEqual(bytes(pub.AUTH.size), self.io.maps[publisher.auth_path])

    def test_legacy_direct_map_write_becomes_visible_before_late_readback_rejects(self):
        writer = pub.PinnedHealthMap.__new__(pub.PinnedHealthMap)
        previous_deadline = 500
        clock = [499]
        value = pub.HEALTH.pack(42, 900, 400, pub.PEER, pub.RESOURCE, pub.PORT, 0)
        published = []

        def syscall(command, attr):
            if command == 7:
                return 42
            if command == 15:
                (ctypes.c_uint32 * 5).from_address(attr.info)[:] = (2, 1, 4, pub.HEALTH.size, 1)
            if command == 2:
                # The publisher has passed its userspace check but has not
                # entered the kernel. Move BOOTTIME past the old deadline.
                clock[0] = previous_deadline
                published.append(ctypes.string_at(attr.value, len(value)))

        def check():
            if clock[0] >= previous_deadline:
                raise TimeoutError('health publication deadline elapsed')

        writer._call = syscall
        with mock.patch.object(pub.os, 'close'), self.assertRaises(TimeoutError):
            writer.write_verified('/sys/fs/bpf/isolated-gate/maps/health_map', value, check)
        self.assertEqual(published, [value])
        self.assertLess(clock[0], pub.HEALTH.unpack(published[0])[1])

    def test_direct_health_map_checks_layout_and_verifies_readback(self):
        writer = pub.PinnedHealthMap.__new__(pub.PinnedHealthMap)
        value = bytes(range(pub.HEALTH.size))
        commands = []

        def call(command, attr):
            commands.append(command)
            if command == 7:
                return 42
            if command == 15:
                info = (ctypes.c_uint32 * 5).from_address(attr.info)
                info[:] = (2, 99, 4, len(value), 1)
            if command == 2:
                self.assertEqual(ctypes.string_at(attr.value, len(value)), value)
            if command == 1:
                ctypes.memmove(attr.value, value, len(value))

        writer._call = call
        deadline = mock.Mock()
        with mock.patch.object(pub.os, 'close') as close:
            writer.write_verified('/sys/fs/bpf/isolated-gate/maps/health_map', value, deadline)
        self.assertEqual(commands, [7, 15, 2, 1])
        self.assertEqual(deadline.call_count, 2)
        close.assert_called_once_with(42)

    def test_parallel_snapshot_binds_outbound_spis_and_joins_independent_checks(self):
        health = pub.FreshHealth.__new__(pub.FreshHealth)
        health.parallel = True
        health.endpoint_ns, health.gateway_ns = 'endpoint', 'gateway'
        health._identities = mock.Mock(return_value=True)
        ike = ('0123456789abcdef', '123456789abcdef0')
        barrier = Barrier(3, timeout=2)

        def vici(run, ns, role, local, remote):
            if role == 'e':
                barrier.wait()
                return ike, 2, 1
            return ike, 1, 2

        def xfrm(run, ns, src, dst):
            if ns == 'endpoint':
                barrier.wait()
                return 1, 20
            return 2, 30

        health._wireguard = mock.Mock(side_effect=lambda run: barrier.wait() >= 0)
        health._vici, health._xfrm = vici, xfrm
        self.assertEqual(health._snapshot(mock.Mock())[1], (20, 30))
        health._xfrm = lambda run, ns, src, dst: (xfrm(run, ns, src, dst)[0]+1, 20)
        self.assertIsNone(health._snapshot(mock.Mock()))
        health._xfrm = xfrm
        health._identities.side_effect = [True, False]
        self.assertIsNone(health._snapshot(mock.Mock()))

    def test_parallel_evidence_deadline_denies_and_bounds_commands(self):
        health = pub.FreshHealth.__new__(pub.FreshHealth)
        health.run = mock.Mock(side_effect=subprocess.TimeoutExpired('probe', .1))
        health._challenge = lambda run, deadline: run(['probe'])
        now = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
        self.assertFalse(health.validate_before(now))
        health.run.assert_not_called()
        self.assertFalse(health.validate_before(now+250_000_000))
        self.assertGreater(health.run.call_args.kwargs['timeout'], 0)
        self.assertLessEqual(health.run.call_args.kwargs['timeout'], .25)

    def test_parallel_late_evidence_cannot_reopen_current_epoch(self):
        self.p.install()
        self.assertTrue(self.p.tick())
        previous_deadline = self.p.health_deadline
        health = mock.Mock(parallel=True)
        health.validate_before.return_value = True
        self.p.health_check = health
        self.p.now = mock.Mock(side_effect=[previous_deadline-1, previous_deadline])
        self.assertFalse(self.p.tick())
        health.validate_before.assert_called_once_with(previous_deadline)
        self.assertFalse(any(self.io.maps[self.p.health_path]))
        self.assertFalse(any(self.io.maps[self.p.auth_path]))

    def test_installed_probe_requires_live_owned_identities_before_changes(self):
        health=pub.FreshHealth.__new__(pub.FreshHealth)
        health._identities=mock.Mock(return_value=False)
        health._provision_probe=mock.Mock()
        with self.assertRaises(RuntimeError):health.provision_owned_probe()
        health._provision_probe.assert_not_called()
        health._identities.return_value=True
        health.provision_owned_probe()
        health._provision_probe.assert_called_once()
    def test_structured_conflicting_verifier_and_permission_evidence_is_ambiguous(self):
        raw = ("libbpf: prog 'wg_ingress': failed to load: Operation not permitted\n"
               "libbpf: verifier log: invalid mem access 'scalar' private-key=SECRET")
        failure = subprocess.CalledProcessError(255, ['bpftool', 'prog', 'loadall'],
                                                output='trace', stderr=raw)
        with mock.patch.object(pub.subprocess, 'run', side_effect=failure):
            with self.assertRaises(RuntimeError) as caught:
                pub.command(['bpftool', 'prog', 'loadall', '/private/SECRET',
                             '/sys/fs/bpf/pin/progs', 'type', 'classifier',
                             'pinmaps', '/sys/fs/bpf/pin/maps'])
        data = caught.exception.diagnostic
        self.assertEqual(('bpftool', 'prog loadall', 255),
                         (data['failing_executable'], data['failing_operation'], data['exit_code']))
        self.assertEqual('ambiguous', data['category'])
        self.assertEqual('invalid_mem_access', data['explicit_verifier_evidence'])
        self.assertEqual('EPERM', data['permission_error_evidence'])
        self.assertEqual([], data['map_pinning_evidence'])
        self.assertEqual(len(raw.encode()), data['stderr_bytes'])
        self.assertEqual(len(b'trace'), data['stdout_bytes'])
        self.assertFalse(data['stderr_truncated'])
        self.assertIn('invalid_mem_access', data['diagnostic_tokens'])
        self.assertNotIn('SECRET', str(caught.exception))
        self.assertNotIn('SECRET', str(data))

    def test_late_failing_operation_controls_attribution_not_earlier_verifier(self):
        raw = ("libbpf: prog 'wg_ingress': failed to load: -22\n"
               "invalid mem access 'scalar'\n" + "libbpf: debug line\n"*240 +
               "libbpf: map 'auth_map': failed to pin: File exists private-key=SECRET")
        data = pub._loadall_diagnostic(raw, bounded=True, exit_code=255)
        self.assertEqual('map_pinning', data['stage'])
        self.assertEqual('auth_map', data['subject'])
        self.assertEqual('EEXIST', data['errno'])
        self.assertEqual('map_pin_failure', data['category'])
        self.assertEqual('invalid_mem_access', data['explicit_verifier_evidence'])
        self.assertEqual(['pinning_failed'], data['map_pinning_evidence'])
        self.assertNotIn('SECRET', str(data))

    def test_stderr_failing_pin_not_overwritten_by_generic_stdout_failure(self):
        data = pub._loadall_diagnostic(
            "libbpf: map 'health_map': failed to pin: File exists",
            'Error: failed to load object file', exit_code=255)
        self.assertEqual('map_pinning', data['stage'])
        self.assertEqual('health_map', data['subject'])
        self.assertEqual('map_pin_failure', data['category'])

    def test_generic_summary_after_pin_does_not_erase_failing_map(self):
        data = pub._loadall_diagnostic(
            "libbpf: map 'auth_map': failed to pin: File exists\nError: failed to load object file")
        self.assertEqual(('map_pin_failure', 'auth_map', 'EEXIST'),
                         (data['category'], data['subject'], data['errno']))
        self.assertIn('pinning_failed', data['map_pinning_evidence'])

    def test_generic_pin_summary_after_named_pin_keeps_named_failure(self):
        data = pub._loadall_diagnostic(
            "libbpf: map 'auth_map': failed to pin: File exists\nError: failed to pin maps")
        self.assertEqual(('map_pin_failure', 'auth_map', 'EEXIST'),
                         (data['category'], data['subject'], data['errno']))

    def test_later_distinct_program_pin_failure_supersedes_named_map(self):
        data = pub._loadall_diagnostic(
            "libbpf: map 'auth_map': failed to pin: File exists\n"
            "Error: failed to pin program: No such file or directory")
        self.assertEqual(('program_pin_failure', 'unknown', 'ENOENT'),
                         (data['category'], data['subject'], data['errno']))

    def test_symbolic_permission_and_verifier_are_ambiguous(self):
        data = pub._loadall_diagnostic(
            "libbpf: prog 'wg_ingress': failed to load: EPERM\ninvalid mem access 'scalar'")
        self.assertEqual('ambiguous', data['category'])
        self.assertEqual('EPERM', data['permission_error_evidence'])
        self.assertEqual('invalid_mem_access', data['explicit_verifier_evidence'])

    def test_map_abi_and_permission_conflict_is_retained_as_ambiguous(self):
        data = pub._loadall_diagnostic('map ABI mismatch\nOperation not permitted')
        self.assertEqual('ambiguous', data['category'])
        self.assertEqual('EPERM', data['permission_error_evidence'])
        self.assertIn('map_abi_mismatch', data['map_pinning_evidence'])

    def test_one_map_zero_failure_still_denies_by_mismatched_epoch(self):
        for blocked in ('authorization', 'health'):
            with self.subTest(blocked=blocked):
                io = FakeIO()
                gate = pub.Publisher(Controller(), io, '/sys/fs/bpf/isolated-gate',
                    'wg-test', 'resource-test', now=lambda: 1_000_000_000, health=lambda: True)
                gate.install()
                self.assertTrue(gate.tick())
                path = gate.auth_path if blocked == 'authorization' else gate.health_path
                def injected(args, *, input=None):
                    if (args[:3] == ['bpftool', 'map', 'update'] and
                            args[4] == path and all(x == '00' for x in args[13:])):
                        raise RuntimeError('injected zero failure')
                    return io(args, input=input)
                gate.run = injected
                with self.assertRaisesRegex(RuntimeError, 'uncertain'):
                    gate.revoke()
                epoch_auth = pub.AUTH.unpack(io.maps[gate.auth_path])[0]
                epoch_health = pub.HEALTH.unpack(io.maps[gate.health_path])[0]
                self.assertTrue(not epoch_auth or epoch_health != epoch_auth)

    def test_failed_zero_updates_leave_bounded_live_maps_and_report_uncertainty(self):
        self.p.install()
        self.assertTrue(self.p.tick())
        before_auth = self.io.maps[self.p.auth_path]
        before_health = self.io.maps[self.p.health_path]
        original = self.p.run
        # Fail only zero writes; keep previously granted values in the fake kernel.
        def injected(args, *, input=None):
            if (args[:3] == ['bpftool', 'map', 'update'] and
                    args[4] in (self.p.auth_path, self.p.health_path) and
                    all(byte == '00' for byte in args[13:])):
                raise RuntimeError('injected map failure')
            return original(args, input=input)
        self.p.run = injected
        with self.assertRaisesRegex(RuntimeError, 'uncertain'):
            self.p.revoke()
        self.assertTrue(self.p.revocation_uncertain)
        self.assertIsNone(self.p.current)
        self.assertEqual(before_auth, self.io.maps[self.p.auth_path])
        self.assertEqual(before_health, self.io.maps[self.p.health_path])
        self.assertLessEqual(pub.HEALTH.unpack(before_health)[1],
                             pub.HEALTH.unpack(before_health)[2] + 500_000_000)
        with self.assertRaises(RuntimeError):
            self.p.tick()

    def test_subprocess_failure_never_reflects_secret_bearing_stderr(self):
        failure = subprocess.CalledProcessError(255, ['bpftool', 'prog', 'loadall'],
                         stderr='verifier rejected map ABI private-key=TOPSECRET')
        with mock.patch.object(pub.subprocess, 'run', side_effect=failure):
            with self.assertRaises(RuntimeError) as context:
                pub.command(['bpftool', 'prog', 'loadall'])
        self.assertNotIn('TOPSECRET', str(context.exception))
        self.assertIn('verifier_rejected', str(context.exception))

    def test_tick_does_not_supply_older_boottime_than_supervisor_step(self):
        self.p.install()
        ticks = iter((1_000_000_000, 1_000_000_010, 1_000_000_020))
        self.p.now = lambda: next(ticks)
        self.p.controller.step = lambda: (next(ticks), 'ATTESTED')[1]
        observed = []
        def check_state(now):
            observed.append(now)
            return 'AUTHORIZED' if now >= 1_000_000_005 else 'DENIED'
        self.p.controller.admission = mock.Mock(generation=7,
            deadline=2_900_000_000, state=mock.Mock(side_effect=check_state))
        self.assertTrue(self.p.tick())
        self.assertGreaterEqual(observed[0], 1_000_000_005)

    def test_bpf_loader_error_includes_sanitized_diagnostic(self):
        failure = subprocess.CalledProcessError(255, ['bpftool', 'prog', 'loadall'],
                                               stderr='verifier rejected map ABI')
        with mock.patch.object(pub.subprocess, 'run', side_effect=failure):
            with self.assertRaisesRegex(RuntimeError, 'verifier_rejected'):
                pub.command(['bpftool', 'prog', 'loadall'])

    def test_loader_reports_known_failure_without_reflecting_untrusted_fields(self):
        cases = (
            ("libbpf: map 'auth_map': failed to pin at '/sys/fs/bpf/private-key=SECRET': File exists",
             'stage=map_pinning; subject=auth_map; errno=EEXIST'),
            ("libbpf: prog 'wg_ingress': failed to load: -22\n"
             "libbpf: verifier log: invalid mem access 'scalar'\nprivate-key=SECRET",
             'stage=verifier; subject=wg_ingress; errno=EINVAL'),
            ("Error: failed to pin program: No such file or directory token=SECRET",
             'stage=program_pinning; subject=unknown; errno=ENOENT'),
            ('libbpf: mystery private-key=SECRET',
             'stage=unknown; subject=unknown; errno=unknown'),
        )
        for stderr, expected in cases:
            with self.subTest(expected=expected), mock.patch.object(pub.subprocess, 'run',
                side_effect=subprocess.CalledProcessError(1, ['bpftool'], stderr=stderr)):
                with self.assertRaises(RuntimeError) as caught:
                    pub.command(['bpftool', 'prog', 'loadall', '/lab/gate.o',
                                 '/sys/fs/bpf/test/progs', 'type', 'classifier',
                                 'pinmaps', '/sys/fs/bpf/test/maps'])
            self.assertIn(expected, str(caught.exception))
            self.assertNotIn('SECRET', str(caught.exception))

    def test_loader_diagnostic_is_only_used_for_loadall(self):
        failure = subprocess.CalledProcessError(1, ['bpftool'],
                    stderr="libbpf: map 'auth_map': failed to pin: File exists")
        with mock.patch.object(pub.subprocess, 'run', side_effect=failure):
            with self.assertRaises(RuntimeError) as caught:
                pub.command(['bpftool', 'map', 'update'])
        self.assertNotIn('stage=', str(caught.exception))

    def test_loader_subject_is_from_failing_operation_not_earlier_success(self):
        cases = (
            ("libbpf: prog 'wg_ingress': failed to pin map 'auth_map': File exists",
             'stage=map_pinning; subject=auth_map; errno=EEXIST'),
            ("libbpf: map 'auth_map': created\n"
             "libbpf: prog 'wg_ingress': failed to load: -22\n"
             'libbpf: verifier log: invalid mem access',
             'stage=verifier; subject=wg_ingress; errno=EINVAL'),
        )
        for stderr, expected in cases:
            with self.subTest(expected=expected), mock.patch.object(pub.subprocess, 'run',
                side_effect=subprocess.CalledProcessError(1, ['bpftool'], stderr=stderr)):
                with self.assertRaises(RuntimeError) as caught:
                    pub.command(['bpftool', 'prog', 'loadall'])
            self.assertIn(expected, str(caught.exception))

    def test_timeout_retains_partial_conflicting_evidence_without_causal_claim(self):
        failure = subprocess.TimeoutExpired(['bpftool'], 2,
            stderr=b'invalid mem access\nOperation not permitted')
        with mock.patch.object(pub.subprocess, 'run', side_effect=failure):
            with self.assertRaises(RuntimeError) as caught:
                pub.command(['bpftool', 'prog', 'loadall'])
        data = caught.exception.diagnostic
        self.assertEqual('timeout', data['stage'])
        self.assertEqual('invalid_mem_access', data['explicit_verifier_evidence'])
        self.assertEqual('EPERM', data['permission_error_evidence'])
        self.assertTrue(data['ambiguous_or_unknown'])

    def test_loadall_timeout_and_launch_error_do_not_reflect_paths(self):
        cases = ((subprocess.TimeoutExpired(['bpftool', '/private/SECRET'], 2,
                                             stderr=b'password=SECRET'), 'stage=timeout'),
                 (FileNotFoundError('/private/SECRET'), 'stage=launch'))
        for failure, expected in cases:
            with self.subTest(expected=expected), mock.patch.object(pub.subprocess, 'run',
                side_effect=failure):
                with self.assertRaises(RuntimeError) as caught:
                    pub.command(['bpftool', 'prog', 'loadall'])
            self.assertIn(expected, str(caught.exception))
            self.assertNotIn('SECRET', str(caught.exception))
    def test_bpftool_hex_string_readback_is_verified_bytewise(self):
        self.p.install()
        original = self.io.__call__
        def hex_readback(args, *, input=None):
            output = original(args, input=input)
            if args[:3] == ['bpftool', '-j', 'map']:
                item = json.loads(output)
                item['value'] = [f'0x{byte:02x}' for byte in item['value']]
                return json.dumps(item)
            return output
        self.p.run = hex_readback
        self.p.revoke()
    def setUp(self):
        self.io = FakeIO()
        self.boot_patch = mock.patch.object(pub, '_boot_id', return_value='boot-A')
        self.boot_patch.start()
        self.addCleanup(self.boot_patch.stop)
        self.namespace_patch = mock.patch.object(pub.FreshHealth, '_namespace', return_value=True)
        self.namespace_patch.start()
        self.addCleanup(self.namespace_patch.stop)
        self.p = pub.Publisher(Controller(), self.io, '/sys/fs/bpf/isolated-gate',
            'wg-test', 'resource-test', now=lambda:1_000_000_000,
            health=lambda: True)
    def test_bootstrap_installs_interlock_before_both_hooks_and_zeros_maps(self):
        self.p.install()
        calls = self.io.commands
        nft = next(i for i,(c,_) in enumerate(calls) if c[0] == 'nft')
        hooks = [i for i,(c,_) in enumerate(calls) if c[:3] == ('tc','filter','replace')]
        self.assertEqual(len(hooks), 2)
        self.assertLess(nft, hooks[0])
        self.assertTrue(all(not any(self.io.maps[p]) for p in self.io.maps))
    def test_fresh_challenge_before_grant_and_stale_sas_never_renew(self):
        counts = {'ep': 10, 'gw': 10}
        replies = [True, False]
        calls = []
        def health_run(args, *, input=None):
            calls.append((args, input))
            ns = args[3]
            if 'route' in args:
                # iproute2 may omit src/prefsrc for a route queried with "from".
                return json.dumps([{'dev': 'wg-test'}])
            if 'addr' in args:
                return json.dumps([{'ifname':'wg-test', 'addr_info':[{'family':'inet',
                    'local':'10.79.0.1' if ns == 'ep' else '10.79.0.2'}]}])
            if '--list-sas' in args:
                return ('hybrid: #1, ESTABLISHED, IKEv2, 0123456789abcdef_i 0123456789abcdef_r\n'
                        '  inner-transport: #1, reqid 42, INSTALLED, TUNNEL, ESP:\n'
                        '    local  10.77.0.1/32[17/51821]\n'
                        '    remote 10.78.0.2/32[17/51821]\n') if ns == 'ep' else (
                        'hybrid: #1, ESTABLISHED, IKEv2, 0123456789abcdef_i 0123456789abcdef_r\n'
                        '  inner-transport: #1, reqid 42, INSTALLED, TUNNEL, ESP:\n'
                        '    local  10.78.0.2/32[17/51821]\n'
                        '    remote 10.77.0.1/32[17/51821]\n')
            if 'ping' in args:
                if not replies.pop(0): raise RuntimeError('no echo')
                counts['ep'] += 80; counts['gw'] += 80
                return '32 bytes from 10.79.0.2: icmp_seq=1 ttl=64 time=0.1 ms\n1 packets transmitted, 1 received, 0% packet loss'
            src,dst = (('192.0.2.1','192.0.2.2') if ns == 'ep' else
                       ('192.0.2.2','192.0.2.1'))
            return (f'src {src} dst {dst}\n'
                    f'    proto esp spi 0x00000001(1) reqid 42(0x0000002a) mode tunnel\n'
                    f'    lifetime current:\n'
                    f'        {counts[ns]}(bytes), 1(packets)\n')
        for protocol in ('17', 'udp'):
            replies[:]=[True,False]
            def formatted(args, *, input=None):
                text=health_run(args,input=input)
                return text.replace('[17/51821]', '['+protocol+'/51821]') if '--list-sas' in args else text
            with self.subTest(protocol=protocol), mock.patch.object(pub.FreshHealth, '_start', return_value=123):
                h = pub.FreshHealth([5432,5433], 'wg-test', 'resource-test',
                                    'ep', 'gw', 'inner', run=formatted, vici_dir='/isolated')
                self.assertTrue(h())
                self.assertFalse(h())
        for invalid in ('[udp/51820]', '[tcp/51821]'):
            def incorrect(args, *, input=None):
                text=health_run(args,input=input)
                return text.replace('[17/51821]',invalid) if '--list-sas' in args else text
            with self.subTest(invalid=invalid), mock.patch.object(pub.FreshHealth,'_start',return_value=123):
                h=pub.FreshHealth([5432,5433],'wg-test','resource-test','ep','gw','inner',run=incorrect,vici_dir='/isolated')
                self.assertFalse(h())
        self.assertTrue(any('ping' in cmd and '-p' in cmd for cmd,_ in calls))
        self.assertTrue(any('--list-sas' in cmd and 'unix:///isolated/e/vici' in cmd for cmd,_ in calls))

    def test_health_rejects_daemon_death_and_route_change(self):
        with mock.patch.object(pub.FreshHealth, '_start', side_effect=[123, 123, 124]):
            h = pub.FreshHealth([5432,5433], 'wg-test', 'resource-test',
                                'ep', 'gw', 'inner', run=lambda args: self.fail('called'), vici_dir='/isolated')
            self.assertFalse(h())

    def test_wrong_daemon_namespace_refuses_probe(self):
        with mock.patch.object(pub.FreshHealth, '_start', return_value=123):
            h = pub.FreshHealth([5432,5433], 'wg-test', 'resource-test',
                                'ep', 'gw', 'inner', vici_dir='/isolated',
                                run=lambda args: self.fail('called'))
            h._namespace = lambda pid, namespace: namespace != 'gw'
            self.assertFalse(h())

    def test_echo_without_esp_progress_cannot_renew(self):
        with mock.patch.object(pub.FreshHealth, '_start', return_value=123):
            h = pub.FreshHealth([5432,5433], 'wg-test', 'resource-test',
                                'ep', 'gw', 'inner', vici_dir='/isolated',
                                run=lambda args: '40 bytes from 10.79.0.2: icmp_seq=1 ttl=64\n1 packets transmitted, 1 received')
            h._snapshot = lambda: ((('ike-i','ike-r'), ('ike-i','ike-r')), (100, 100))
            self.assertFalse(h())

    def test_changed_route_refuses_probe(self):
        def route_run(args, *, input=None):
            self.assertIn('route', args)
            return json.dumps([{'dev':'resource-test', 'src':'10.79.0.1'}])
        with mock.patch.object(pub.FreshHealth, '_start', return_value=123):
            h = pub.FreshHealth([5432,5433], 'wg-test', 'resource-test',
                                'ep', 'gw', 'inner', run=route_run, vici_dir='/isolated')
            self.assertFalse(h())

    def test_existing_sa_bytes_without_probe_cannot_publish(self):
        self.p.install()
        self.p.health_check = lambda: False
        self.assertFalse(self.p.tick())
        self.assertTrue(all(not any(v) for v in self.io.maps.values()))

    def test_bpf_health_exception_is_unmarked_local_only(self):
        source = (HERE/'kernel_gate_v2.bpf.c').read_text()
        branch = source.split('if (!reverse && ip->protocol == IPPROTO_ICMP) {',1)[1].split('if (ip->protocol != IPPROTO_TCP)',1)[0]
        self.assertIn('0x0a4f0002U', branch)
        self.assertIn('return TC_ACT_OK;', branch)
        self.assertNotIn('GATE_MARK', branch)
        self.assertNotIn('bpf_map_lookup_elem', branch)
        self.assertIn('icmp->type != 8', branch)

    def test_health_rules_are_local_only_and_never_forward(self):
        self.p.install()
        rules = '\n'.join(text or '' for cmd,text in self.io.commands if cmd[:2] == ('nft','-f'))
        self.assertIn('icmp type echo-request', rules)
        self.assertIn('ip daddr 10.79.0.2', rules)
        self.assertNotIn('ip daddr 10.80.0.2 icmp', rules)

    def test_endpoint_probe_rules_precede_terminal_drop(self):
        with mock.patch.object(pub.FreshHealth, '_start', return_value=123):
            def run(args, *, input=None):
                if args[-4:] == ['wg', 'show', 'wg-test', 'peers']:
                    return 'A' * 43 + '=\n'
                return self.io(args, input=input)
            h = pub.FreshHealth([5432, 5433], 'wg-test', 'resource-test',
                'ep', 'gw', 'inner', run=run, vici_dir='/isolated')
            h.prepare()
        rule = next(text for cmd, text in self.io.commands if cmd[:2] == ('ip', 'netns')
                    and text and 'icmp type echo-request' in text)
        self.assertIn('insert rule inet ipsec_dual output oifname "wg-test"', rule)
        self.assertIn('insert rule inet ipsec_dual input iifname "wg-test"', rule)
        self.assertNotIn('ip daddr 10.80.0.2', rule)

    def test_native_forward_override_removes_synthetic_lease(self):
        self.p.install()
        self.assertTrue(any(c[0] == 'nft' and 'flush chain inet ipsec_dual forward' in (text or '')
                            and '@authorized' not in text and 'iifname "transit"' in text
                            and 'meta mark 0x5a17c0de' in text
                            for c,text in self.io.commands))

    def test_attested_publication_and_independent_health(self):
        self.p.install()
        self.assertTrue(self.p.tick())
        auth = self.io.maps[self.p.auth_path]
        health = self.io.maps[self.p.health_path]
        self.assertNotEqual(auth, bytes(len(auth)))
        self.assertNotEqual(health, bytes(len(health)))
        self.assertEqual(pub.AUTH.unpack(auth)[1], Controller.admission.deadline)
        self.assertEqual(pub.HEALTH.unpack(health)[1], 1_500_000_000)
    def test_revocation_and_errors_zero_before_return(self):
        self.p.install(); self.p.tick()
        self.p.controller.step = lambda: 'DENIED'
        self.assertFalse(self.p.tick())
        self.assertTrue(all(not any(v) for v in self.io.maps.values()))
        self.p.controller.step = lambda: 'ATTESTED'
        self.io.fail = 'update'
        with self.assertRaises(RuntimeError): self.p.tick()
    def test_replay_and_restart_fail_closed(self):
        self.p.install(); self.p.tick()
        self.p.revoke()
        self.assertFalse(self.p.tick())
        self.assertTrue(all(not any(v) for v in self.io.maps.values()))
        new = pub.Publisher(Controller(), self.io, '/sys/fs/bpf/isolated-gate',
            'wg-test', 'resource-test', now=lambda:1_000_000_000, health=lambda:True)
        new.install()
        self.assertTrue(all(not any(v) for v in self.io.maps.values()))
    def test_failed_attachment_keeps_maps_zero(self):
        self.io.fail = 'filter'
        with self.assertRaises(RuntimeError): self.p.install()
        self.assertTrue(all(not any(v) for v in self.io.maps.values()))
    def test_stale_health_cannot_renew(self):
        self.p.install(); self.p.tick()
        self.p.health_check = lambda:False
        self.assertFalse(self.p.tick())
        self.assertTrue(all(not any(v) for v in self.io.maps.values()))
    def test_map_readback_mismatch_refuses_install(self):
        class Corrupt(FakeIO):
            def __call__(self, args, *, input=None):
                result = super().__call__(args, input=input)
                if args[:3] == ['bpftool', '-j', 'map']:
                    return json.dumps({'value':[1] * pub.HEALTH.size})
                return result
        self.p.run = Corrupt()
        with self.assertRaises(RuntimeError): self.p.install()

    def test_rejects_signed_deadline_over_three_seconds(self):
        self.p.controller.admission = Admission()
        self.p.controller.admission.deadline = 4_100_000_000
        self.p.install()
        self.assertFalse(self.p.tick())
        self.assertTrue(all(not any(v) for v in self.io.maps.values()))

class AtomicHealthMapTests(unittest.TestCase):
    """Tests for the atomic health publication path via BPF_PROG_TEST_RUN."""

    def _make_map(self, pin_dir='/sys/fs/bpf/atomic-test'):
        m = pub.AtomicHealthMap.__new__(pub.AtomicHealthMap)
        m.pin_dir = pin_dir
        m.program = f'{pin_dir}/progs/health_control'
        m.health_map_path = f'{pin_dir}/maps/health_map'
        m.number = {'x86_64': 321, 'aarch64': 280}.get(
            __import__('os').uname().machine, 321)
        m.maps = {}
        return m

    def _syscall(self, m, command, attr, close_fds=True):
        """Mock BPF syscall that simulates health_control kernel program.

        BPF syscall numbers (x86_64):
          7 = BPF_OBJ_GET (open pinned program/map by path)
         10 = BPF_PROG_TEST_RUN (execute program with data)
         15 = BPF_OBJ_GET_INFO_BY_FD (map info via bpf_map_info struct)
          1 = BPF_MAP_LOOKUP_ELEM (read key→value)
        """
        if command == 7:  # BPF_OBJ_GET
            return 42 if close_fds else -1
        if command == 10:  # BPF_PROG_TEST_RUN — health_control
            if not isinstance(attr, pub.AtomicHealthMap.RunAttr):
                raise OSError(22, 'invalid argument')
            req = (ctypes.c_uint64 * 8).from_address(attr.data_in)
            operation = req[0]
            epoch = req[2]
            auth_deadline = req[3]
            checked = req[4]
            deadline = req[5]
            publish_before = req[6]
            if operation not in (1, 2):
                attr.retval = 0
                return 0
            if operation == 2:  # revoke
                m.maps[m.health_map_path] = bytes(pub.HEALTH.size)
                attr.retval = 1
                return 0
            if operation == 1:  # publish
                if deadline <= 0 or auth_deadline <= 0:
                    attr.retval = 0
                    return 0
                value = pub.HEALTH.pack(
                    epoch, deadline, checked,
                    pub.PEER, pub.RESOURCE, pub.PORT, 0)
                m.maps[m.health_map_path] = value
                attr.retval = 1
                return 0
        if command == 15:  # BPF_OBJ_GET_INFO_BY_FD — returns bpf_map_info
            info = (ctypes.c_uint32 * 256).from_address(attr.info)
            if m.health_map_path in m.maps:
                # bpf_map_info: type=ARRAY(2), id=4, key_size=4, value_size=HEALTH.size, max_entries=1
                info[0] = 2   # type ARRAY
                info[1] = 4   # id
                info[2] = 4   # key_size
                info[3] = pub.HEALTH.size  # value_size (40)
                info[4] = 1   # max_entries
            else:
                info[:] = (0,)
            return 0
        if command == 1:  # BPF_MAP_LOOKUP_ELEM
            if m.health_map_path in m.maps:
                data = m.maps[m.health_map_path]
                ctypes.memmove(attr.value, data, len(data))  # FULL size
            return 0
        return 0

    def test_atomic_publish_succeeds_with_valid_authorization(self):
        m = self._make_map()
        with mock.patch('os.close'):
            m._call = lambda cmd, attr: self._syscall(m, cmd, attr)
            value = pub.HEALTH.pack(42, 900_000_000, 800_000_000,
                                    pub.PEER, pub.RESOURCE, pub.PORT, 0)
            m.publish(m.health_map_path, value, 1, 999_999_999, 500_000_000, 0)
            self.assertEqual(m.maps[m.health_map_path], value)

    def test_atomic_revoke_zeros_health_map(self):
        m = self._make_map()
        with mock.patch('os.close'):
            m._call = lambda cmd, attr: self._syscall(m, cmd, attr)
            value = pub.HEALTH.pack(42, 900_000_000, 800_000_000,
                                    pub.PEER, pub.RESOURCE, pub.PORT, 0)
            m.publish(m.health_map_path, value, 1, 999_999_999, 500_000_000, 0)
            m.revoke(m.health_map_path, 1)
            self.assertEqual(m.maps[m.health_map_path], bytes(pub.HEALTH.size))

    def test_atomic_reject_invalid_authorization(self):
        m = self._make_map()
        with mock.patch('os.close'), self.assertRaises(RuntimeError):
            m._call = lambda cmd, attr: self._syscall(m, cmd, attr)
            value = pub.HEALTH.pack(42, 900_000_000, 800_000_000,
                                    pub.PEER, pub.RESOURCE, pub.PORT, 0)
            m.publish(m.health_map_path, value, 1, 0, 500_000_000, 0)

    def test_atomic_kernel_rejection_raises(self):
        m = self._make_map()
        def reject_call(cmd, attr):
            if cmd == 10:
                attr.retval = 0
                return 0
            return self._syscall(m, cmd, attr)
        with mock.patch('os.close'), self.assertRaises(RuntimeError):
            m._call = reject_call
            value = pub.HEALTH.pack(42, 900_000_000, 800_000_000,
                                    pub.PEER, pub.RESOURCE, pub.PORT, 0)
            m.publish(m.health_map_path, value, 1, 999_999_999, 500_000_000, 0)

    def test_atomic_struct_field_order_matches_kernel(self):
        """REQUEST struct packs in correct order for kernel."""
        req = pub.AtomicHealthMap.REQUEST
        self.assertEqual(req.size, 64)
        packed = req.pack(1, 42, 100, 500_000_000, 300_000_000,
                          800_000_000, 500_000_000, 200_000_000)
        fields = struct.unpack('<8Q', packed)
        self.assertEqual(fields, (1, 42, 100, 500_000_000, 300_000_000,
                                  800_000_000, 500_000_000, 200_000_000))

    def test_atomic_readback_mismatch_refuses(self):
        m = self._make_map()
        corrupt_data = bytes([0x55] * pub.HEALTH.size)
        def mismatch_call(cmd, attr):
            if cmd == 10:
                return self._syscall(m, cmd, attr)
            if cmd == 15:
                info = (ctypes.c_uint32 * 256).from_address(attr.info)
                if m.health_map_path in m.maps:
                    info[0] = 2; info[1] = 4; info[2] = 4
                    info[3] = pub.HEALTH.size; info[4] = 1
                else:
                    info[:] = (0,)
                return 0
            if cmd == 1:
                if m.health_map_path in m.maps:
                    ctypes.memmove(attr.value, corrupt_data, pub.HEALTH.size)
                return 0
            return 0
        with mock.patch('os.close'), self.assertRaises(RuntimeError):
            m._call = mismatch_call
            value = pub.HEALTH.pack(42, 900_000_000, 800_000_000,
                                    pub.PEER, pub.RESOURCE, pub.PORT, 0)
            m.publish(m.health_map_path, value, 1, 999_999_999, 500_000_000, 0)

if __name__ == '__main__': unittest.main()
