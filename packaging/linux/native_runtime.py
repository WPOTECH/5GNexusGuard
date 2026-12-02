#!/usr/bin/env python3
"""Explicitly provisioned installed prototype services; production admission stays denied.

Only a NIC-free disposable KVM guest with an operator-pinned current boot is
eligible. This is a deployment safety guard, not protection from its root user.
No test fixture, credential issuer or synthetic authorization path is imported.
"""
import argparse
from collections import deque
import fcntl
import json
import os
import re
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time

MODULES = Path('/opt/defenderlink/native')
CONFIG = Path('/etc/defenderlink/native/deployment.json')
STATE = Path('/var/lib/defenderlink-native')
PINS = Path('/sys/fs/bpf/5gnexusguard-installed')
sys.path.insert(0, str(MODULES))


def configuration():
    from native_control_v2 import private_read, private_directory, boot_id
    private_directory(CONFIG.parent)
    cfg = json.loads(private_read(CONFIG))
    expected = {'version', 'profile', 'production_admission', 'boot_id', 'service',
                'client', 'owner', 'operator_key', 'supervisor_key', 'credentials', 'aa', 'control'}
    if cfg.get('profile') == 'NODE_LOCAL':
        expected.add('node')
    if (set(cfg) != expected
            or type(cfg['version']) is not int or cfg['version'] != 1 or cfg['profile'] not in ('DISPOSABLE_VM', 'NODE_LOCAL')
            or cfg['production_admission'] is not False or cfg['boot_id'] != boot_id()):
        raise ValueError('explicit current-boot isolated profile required')
    if os.geteuid() != 0:
        raise ValueError('dedicated isolated root service required')
    guest = subprocess.check_output(['systemd-detect-virt', '--vm'], text=True).strip()
    if guest not in ('kvm', 'qemu'):
        raise ValueError('disposable KVM guest required')
    links = json.loads(subprocess.check_output(['ip', '-j', 'link', 'show'], text=True))
    if len(links) != 1 or links[0].get('ifname') != 'lo':
        raise ValueError('guest must have no network adapter')
    for name in ('client', 'owner', 'operator_key', 'supervisor_key'):
        if not isinstance(cfg[name], str) or not re.fullmatch('[0-9a-f]{64}', cfg[name]):
            raise ValueError('explicit identity pins required')
    if not re.fullmatch('[A-Za-z0-9._-]{1,128}', cfg['service']):
        raise ValueError('invalid service scope')
    return cfg


def stop(*_):
    raise KeyboardInterrupt


def exporter(cfg):
    # This launches the installed Quarkus application, not a test classpath/CLI.
    node = STATE/'node'; node.mkdir(mode=0o700, exist_ok=True)
    control = Path(cfg['control']['directory'])
    command = ['java', '-Xms64m', '-Xmx256m', '-XX:ActiveProcessorCount=2',
        '-Dmesh.data-dir='+str(node), '-Dmesh.native.service-id='+cfg['service'],
        '-Dmesh.native.client-node-id='+cfg['client'],
        '-Dmesh.native.v2.directory='+str(control),
        '-Dmesh.native.v2.operator-key='+cfg['operator_key'],
        '-Dmesh.native.v2.supervisor-key='+cfg['supervisor_key'],
        '-Dquarkus.http.host=127.0.0.1', '-Dquarkus.http.port=8444',
        '-Dmesh.gossip.port=9451', '-jar', '/opt/defenderlink/lib/defenderlink-mesh.jar']
    env = {k:v for k,v in os.environ.items() if k not in
           ('JAVA_TOOL_OPTIONS','JDK_JAVA_OPTIONS','_JAVA_OPTIONS','CLASSPATH')}
    os.execvpe(command[0], command, env)


def authority(cfg):
    from authorization_aa_v2 import Authority, AuthorityServer
    from native_control_v2 import private_read, private_directory
    from cryptography.hazmat.primitives import serialization
    aa = cfg['aa']
    if set(aa) != {'db','signing_key','node_pins','operator_pin','operator_key_pin',
                   'server_cert','server_key','client_ca','port'}:
        raise ValueError('invalid explicit AA configuration')
    private_directory(Path(aa['db']).parent)
    signer = serialization.load_pem_private_key(private_read(Path(aa['signing_key'])), password=None)
    pin_file = Path(aa['node_pins'])
    private_directory(pin_file.parent)

    def pins():
        return json.loads(private_read(pin_file))

    instance = Authority(aa['db'], signer, pins(), aa['operator_pin'],
                         operator_key_pin=aa['operator_key_pin'], node_pin_source=pins)
    server = None
    try:
        server = AuthorityServer(('127.0.0.1', aa['port']), instance, aa['server_cert'], aa['server_key'], aa['client_ca'])
        server.serve_forever()
    finally:
        if server: server.server_close()
        instance.close()


def native_controller(cfg):
    from native_control_v2 import Controller, private_read, private_directory
    from cryptography.hazmat.primitives import serialization
    control = cfg['control']
    if set(control) != {'directory','supervisor_key','aa_key','url','ca','cert','tls_key'}:
        raise ValueError('invalid supervisor configuration')
    from native_credentials import check_aa
    from authorization_aa_v2 import normalize_node_pins
    private_directory(Path(control['directory']))
    pins = normalize_node_pins(json.loads(private_read(Path(cfg['aa']['node_pins']))),
                               cfg['aa']['operator_pin'])
    check_aa(Path(control['cert']), Path(control['tls_key']), Path(cfg['aa']['client_ca']),
             cfg['owner'], pins.get(cfg['owner']))
    signer = serialization.load_pem_private_key(private_read(Path(control['supervisor_key'])), password=None)
    return Controller(control['directory'], dict(serviceId=cfg['service'],clientNodeId=cfg['client'],
        ownerNodeId=cfg['owner'],resource='tcp:10.80.0.2:8080'), bytes.fromhex(cfg['operator_key']),
        bytes.fromhex(cfg['owner']), signer, control['url'], control['ca'], control['cert'],
        control['tls_key'], bytes.fromhex(control['aa_key']))


def node_local_supervisor(cfg):
    from kernel_gate_publisher_v2 import AtomicHealthMap, LocalHealth, Publisher, command
    from native_control_v2 import atomic_private_write, private_directory
    from node_transport import NodeTransport, WG
    from vici_health import HealthVici

    directory = private_directory(Path(cfg['control']['directory']))
    status = directory / 'status.json'
    owner = cfg['node']['role'] == 'owner'
    controller = native_controller(cfg) if owner else None
    with tempfile.TemporaryDirectory(prefix='transport-', dir=STATE) as work:
        transport = NodeTransport(Path(work), Path(cfg['credentials']), cfg['node'], command)
        publisher = health_client = None
        owned_pins = False
        try:
            transport.create()
            health_client = HealthVici(transport.state / transport.role / 'vici', transport.child.pid)

            def local_health(args, **limits):
                if args[:4] != ['ip', 'netns', 'exec', transport.namespace]:
                    raise ValueError('health command must target the owned namespace')
                return transport.local(args[4:], **limits)

            health = LocalHealth(transport.child.pid, transport.namespace, WG, transport.local_inner,
                                 transport.peer_inner, transport.local_ike, transport.peer_ike,
                                 transport.local_selector, transport.peer_selector, health_client,
                                 run=local_health)
            if owner:
                PINS.mkdir(mode=0o700)
                owned_pins = True
                (PINS / 'maps').mkdir()
                (PINS / 'progs').mkdir()

                def kernel_command(args, **options):
                    return command(args, **options) if args[0] == 'bpftool' else transport.local(args, **options)

                publisher = Publisher(controller, kernel_command, PINS, WG, transport.resource,
                                      health=health, object_path=MODULES / 'kernel_gate_atomic.bpf.o',
                                      table='nexusguard_kernel_gate', atomic_health=AtomicHealthMap(PINS),
                                      local_forward=True)
                publisher.install()
            transport.activate()
            if owner:
                transport.enable_forwarding()
            while transport.child.poll() is None:
                now = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
                health.observed_ipsec = health.observed_wireguard = None
                permitted = publisher.tick() if publisher else False
                if publisher is None:
                    health.validate_before(now + 500_000_000)
                atomic_private_write(status, json.dumps(dict(
                    profile=cfg['profile'], boot_id=cfg['boot_id'], supervisor_pid=os.getpid(),
                    observed_boottime_ns=time.clock_gettime_ns(time.CLOCK_BOOTTIME),
                    authorization=controller.admission.status if owner else 'UNKNOWN',
                    kernel_permitted=permitted, deadline_boottime_ns=controller.admission.deadline if owner else 0,
                    health_deadline_boottime_ns=publisher.health_deadline if owner else 0,
                    ipsec_observed=health.observed_ipsec, wireguard_observed=health.observed_wireguard)).encode())
                remaining = now + 80_000_000 - time.clock_gettime_ns(time.CLOCK_BOOTTIME)
                if remaining > 0:
                    time.sleep(remaining / 1_000_000_000)
            raise RuntimeError('owned charon stopped')
        finally:
            if health_client:
                health_client.close()
            try:
                transport.disable_forwarding()
                if publisher:
                    try:
                        publisher.revoke()
                    finally:
                        publisher.remove_local_hooks()
            finally:
                try:
                    transport.close()
                finally:
                    if owned_pins:
                        for name in ('progs', 'maps'):
                            directory_path = PINS / name
                            if directory_path.is_dir():
                                for entry in directory_path.iterdir():
                                    entry.unlink()
                                directory_path.rmdir()
                        PINS.rmdir()
                    atomic_private_write(status, b'{"stopped":true,"kernel_permitted":false}')


def supervisor(cfg):
    if cfg['profile'] == 'NODE_LOCAL':
        return node_local_supervisor(cfg)
    from native import IkeRotationRejected, Topology, NAMES
    from native_control_v2 import private_read, private_directory, atomic_private_write
    from kernel_gate_publisher_v2 import Publisher, FreshHealth, AtomicHealthMap, command
    control = cfg['control']
    instance = native_controller(cfg)
    for module in ('wireguard','nf_tables'):
        if not Path('/sys/module', module).is_dir():
            raise ValueError('kernel prerequisites must be preloaded by the operator')
    topology = None; publisher = None; owned_pins = False
    vici_clients = {}
    transport = Path(tempfile.mkdtemp(prefix='transport-', dir=STATE))
    status = Path(control['directory'])/'status.json'
    ike_request = status.with_name('ike-rotation.json')
    ike_result = status.with_name('ike-rotation-result.json')
    ike_candidates = STATE / 'ike-candidates'
    ike_active = STATE / 'ike-active.json'
    attempted_rotation = None

    def candidate_path(identifier):
        if type(identifier) is not str or not re.fullmatch(r'[0-9a-f]{32}', identifier):
            raise ValueError('invalid IKE candidate identifier')
        private_directory(ike_candidates)
        return private_directory(ike_candidates / identifier)

    credentials = Path(cfg['credentials'])
    try:
        retained = json.loads(private_read(ike_active, limit=1024))
    except FileNotFoundError:
        retained = None
    if retained and retained['boot_id'] == cfg['boot_id']:
        if retained['deployment_credentials'] != cfg['credentials']:
            raise ValueError('active IKE state does not match the armed deployment')
        credentials = candidate_path(retained['candidate'])

    timings = (deque(maxlen=16384) if cfg['profile'] == 'DISPOSABLE_VM'
               and os.environ.get('NEXUSGUARD_HEALTH_TIMING') == '1' else None)

    def timing(event, value=None):
        if timings is not None:
            timings.append((time.clock_gettime_ns(time.CLOCK_BOOTTIME), event, value))

    def traced_command(run):
        def invoke(args, *, input=None, **limits):
            # Retain only fixed stage names, never arguments or command output.
            tool = args[4] if args[:3] == ['ip', 'netns', 'exec'] else args[0]
            if tool == 'ip':
                stage = ('ipsec_xfrm' if 'xfrm' in args else
                         'wireguard_route' if 'route' in args else 'wireguard_address')
            else:
                stage = {'ping': 'wireguard_echo', 'swanctl': 'ipsec_vici',
                         'bpftool': 'bpf_command'}.get(tool, 'other_command')
            timing('command_start', stage)
            try:
                return run(args, input=input, **limits)
            finally:
                timing('command_end', stage)
        return invoke

    try:
        # Default Topology callers retain their existing Docker guard. This new
        # installed adapter proves an explicit NIC-free VM instead.
        topology = Topology(transport, credentials, isolation_guard=configuration)
        topology.create()
        if PINS.exists(): raise ValueError('refusing to adopt existing kernel pins')
        PINS.mkdir(mode=0o700); owned_pins=True
        (PINS/'maps').mkdir(); (PINS/'progs').mkdir()
        def inner(args, *, input=None, **limits):
            if args[0] == 'bpftool': return command(args, input=input, **limits)
            if args[0] == 'tc':
                return command(['nsenter','--net=/run/netns/'+NAMES['i'],'--',*args],input=input)
            return command(['ip','netns','exec',NAMES['i'],*args],input=input)
        from vici_health import HealthVici
        def bind_health():
            for client in vici_clients.values():
                client.close()
            for role in ('e', 'o'):
                vici_clients[role] = HealthVici(transport/role/'vici', topology.daemon_roles[role].pid)
            probe = FreshHealth([topology.daemon_roles[r].pid for r in ('e','o')],
                'wg-inner','resource',NAMES['e'],NAMES['o'],NAMES['i'],vici_dir=transport,
                parallel=True, vici_clients=vici_clients, timing=timing if timings is not None else None)
            if timings is not None:
                probe.run = traced_command(probe.run)
            return probe

        health = bind_health()
        # The existing scoped gate has two independent nft forward hooks. No
        # wall-clock lease or unsigned Java export is used by this adapter.
        publisher = Publisher(instance,traced_command(inner) if timings is not None else inner,
                              PINS,'wg-inner','resource',health=health,
                              object_path=MODULES/'kernel_gate_atomic.bpf.o',
                              table='nexusguard_kernel_gate',
                              timing=timing if timings is not None else None,
                              atomic_health=AtomicHealthMap(PINS))
        publisher.install()
        health.provision_owned_probe()
        while True:
            # Keep the poll interval start-to-start. A slow health check must
            # not incur an additional full interval before the next check.
            cycle_start = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
            timing('cycle_start', cycle_start)
            next_poll = cycle_start + 80_000_000
            try:
                item = private_read(ike_request, limit=1024)
            except FileNotFoundError:
                item = None
            except (OSError, ValueError):
                item = None
                atomic_private_write(ike_result, b'{"state":"INVALID_REQUEST"}')
            if item is not None and item != attempted_rotation:
                attempted_rotation = item
                outcome = 'REJECTED'
                identifier = None
                try:
                    request = json.loads(item)
                    if type(request) is not dict or set(request) != {'candidate'}:
                        raise ValueError('invalid IKE rotation request')
                    identifier = request['candidate']
                    try:
                        replacement = candidate_path(identifier)
                    except FileNotFoundError as absent:
                        raise ValueError('IKE candidate not found') from absent
                    if replacement != credentials:
                        topology.rotate_ipsec(replacement, publisher.revoke)
                        atomic_private_write(ike_active, json.dumps(dict(
                            boot_id=cfg['boot_id'], deployment_credentials=cfg['credentials'],
                            candidate=identifier)).encode())
                        credentials = replacement
                    outcome = 'ACTIVE'
                except IkeRotationRejected:
                    outcome = 'ROLLED_BACK'
                except ValueError:
                    pass
                if outcome in ('ACTIVE', 'ROLLED_BACK'):
                    health = bind_health()
                    publisher.health_check = health
                atomic_private_write(ike_result, json.dumps(dict(candidate=identifier, state=outcome)).encode())
            health.observed_wireguard = None
            health.observed_ipsec = None
            permitted = publisher.tick()
            tick_done = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
            if getattr(health, 'parallel', False) and publisher.health_deadline:
                # Budget at least one poll interval or the measured tick cost.
                # The nominal cadence remains the latest possible start.
                lead = max(80_000_000, tick_done - cycle_start)
                next_poll = min(next_poll, publisher.health_deadline - lead)
                timing('remaining_renewal_margin', publisher.health_deadline - tick_done)
            atomic_private_write(status,json.dumps(dict(profile=cfg['profile'],production_admission=False,
                supervisor_pid=os.getpid(),observed_boottime_ns=time.clock_gettime_ns(time.CLOCK_BOOTTIME),
                boot_id=cfg['boot_id'], session=instance.session, authorization=instance.admission.status,
                kernel_permitted=bool(permitted), deadline_boottime_ns=instance.admission.deadline,
                health_deadline_boottime_ns=publisher.health_deadline,
                ipsec_observed=health.observed_ipsec, wireguard_observed=health.observed_wireguard,
                transport_state=str(transport),namespaces=NAMES)).encode())
            timing('cycle_end', permitted)
            timing('next_scheduled_wake', next_poll)
            remaining = next_poll - time.clock_gettime_ns(time.CLOCK_BOOTTIME)
            if remaining > 0:
                time.sleep(remaining / 1_000_000_000)
    finally:
        for client in vici_clients.values():
            client.close()
        errors=[]
        if publisher:
            try: publisher.revoke()
            except Exception as error:
                # Publisher's bounded map diagnostic contains only allowlisted
                # types/reasons and numeric exit codes, never raw command output.
                text=str(error)
                errors.append('revoke: ' + text if type(error) is RuntimeError and
                    text.startswith('map zero/readback failed; revocation uncertain until kernel deadline: ') and
                    len(text)<=1600 else 'revoke_unknown')
        if topology:
            topology.close()
            names={r.split()[0] for r in command(['ip','netns','list']).splitlines() if r}
            if names.intersection(NAMES.values()): errors.append('namespace_cleanup')
        if owned_pins:
            # All pins are inside the freshly owned private directory; never
            # adopt pre-existing maps, programs or namespace objects.
            for directory in (PINS/'progs', PINS/'maps'):
                for entry in directory.iterdir(): entry.unlink()
                directory.rmdir()
            PINS.rmdir()
        atomic_private_write(status,json.dumps(dict(profile=cfg['profile'],production_admission=False,
            kernel_permitted=False,stopped=True,cleanup_errors=errors)).encode())
        if timings is not None:
            atomic_private_write(status.with_name('health-timing.json'), json.dumps(list(timings)).encode())
        if errors: raise RuntimeError('installed cleanup failed')


def rotate_aa(cfg, candidate):
    from authorization_aa_v2 import normalize_node_pins
    from native_control_v2 import private_directory, private_read
    from native_credentials import activate_aa_leaf
    aa, control = cfg['aa'], cfg['control']
    active = Path(control['cert'])
    private_directory(active.parent)
    private_directory(candidate.parent)
    pins = normalize_node_pins(json.loads(private_read(Path(aa['node_pins']))), aa['operator_pin'])
    fingerprint = activate_aa_leaf(active, candidate, Path(control['tls_key']),
                                   Path(aa['client_ca']), Path(control['ca']), control['url'],
                                   bytes.fromhex(control['aa_key']), cfg['owner'], pins.get(cfg['owner']))
    print('AA credential authenticated and activated: ' + fingerprint, flush=True)


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('role',choices=('exporter','aa','supervisor','rotate-aa'))
    p.add_argument('--candidate', type=Path)
    args=p.parse_args();os.umask(0o077)
    if (args.role == 'rotate-aa') != (args.candidate is not None):
        p.error('--candidate is required for rotate-aa only')
    signal.signal(signal.SIGTERM,stop);signal.signal(signal.SIGINT,stop)
    cfg=configuration()
    STATE.mkdir(mode=0o700,exist_ok=True)
    from native_control_v2 import private_directory
    private_directory(STATE)
    with (STATE/(args.role+'.lock')).open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        try:
            if args.role == 'rotate-aa':
                rotate_aa(cfg, args.candidate)
            else:
                {'exporter':exporter,'aa':authority,'supervisor':supervisor}[args.role](cfg)
        except KeyboardInterrupt: return


if __name__=='__main__': main()
