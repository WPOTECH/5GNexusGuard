"""Node-local IKE and WireGuard lifecycle for a dedicated guest namespace."""
import base64
import ipaddress
import json
from pathlib import Path
import re
import subprocess

from config import profile, provision_operator
from native import start_local_ike, Topology
from native_control_v2 import private_read

WG = 'wg-inner'
TABLE = 'ipsec_dual'


class NodeTransport:
    def __init__(self, state, credentials, spec, run):
        fields = {'role', 'namespace', 'underlay', 'underlay_mac', 'local_ike', 'peer_ike',
                  'local_identity', 'peer_identity', 'wg_key', 'wg_peer', 'resource'}
        if type(spec) is not dict or set(spec) != fields or spec['role'] not in ('owner', 'client'):
            raise ValueError('explicit node transport profile required')
        self.state, self.credentials, self.run = state, credentials, run
        self.owner = spec['role'] == 'owner'
        self.role = 'o' if self.owner else 'e'
        self.namespace, self.underlay, self.resource = (spec[key] for key in ('namespace', 'underlay', 'resource'))
        names = [self.namespace, self.underlay] + ([self.resource] if self.owner else [])
        if (not all(type(name) is str and re.fullmatch(r'[A-Za-z0-9_-]{1,15}', name) for name in names)
                or self.underlay in ('lo', WG) or (self.owner and self.resource in ('lo', WG, self.underlay))
                or (not self.owner and self.resource is not None)):
            raise ValueError('distinct explicitly owned interfaces required')
        self.local_ike, self.peer_ike = (str(ipaddress.IPv4Address(spec[key])) for key in ('local_ike', 'peer_ike'))
        if self.local_ike == self.peer_ike or any(ipaddress.IPv4Address(host).is_loopback
                                                 for host in (self.local_ike, self.peer_ike)):
            raise ValueError('distinct nonloopback IKE endpoints required')
        self.local_inner, self.peer_inner = (('10.79.0.2', '10.79.0.1') if self.owner
                                            else ('10.79.0.1', '10.79.0.2'))
        self.local_selector, self.peer_selector = (('10.78.0.2', '10.77.0.1') if self.owner
                                                  else ('10.77.0.1', '10.78.0.2'))
        self.mac = spec['underlay_mac']
        if type(self.mac) is not str or not re.fullmatch(r'(?:[0-9a-f]{2}:){5}[0-9a-f]{2}', self.mac):
            raise ValueError('explicit underlay MAC required')
        self.expected_profile = profile(self.local_ike, self.peer_ike, spec['local_identity'],
                                        spec['peer_identity'], self.owner)
        self.key_file, self.peer_key = Path(spec['wg_key']), spec['wg_peer']
        if (not self.key_file.is_absolute() or type(self.peer_key) is not str
                or not re.fullmatch(r'[A-Za-z0-9+/]{43}=', self.peer_key)):
            raise ValueError('explicit local WireGuard key and peer public key required')
        self.netns = Path('/run/netns') / self.namespace
        self.namespace_identity = None
        self.wg_created = self.table_created = self.forwarding = False
        self.child = None

    def namespace_check(self):
        if self.netns.is_symlink():
            raise ValueError('named tunnel namespace cannot be a symlink')
        expected = self.netns.stat()
        current = Path('/proc/self/ns/net').stat()
        identity = (expected.st_dev, expected.st_ino)
        if identity == (current.st_dev, current.st_ino):
            raise ValueError('the launcher namespace cannot be used as the tunnel namespace')
        if self.namespace_identity is not None and identity != self.namespace_identity:
            raise ValueError('local tunnel namespace identity changed')
        self.namespace_identity = identity

    def local(self, args, *, input=None, **limits):
        self.namespace_check()
        return self.run(['nsenter', '--net=' + str(self.netns), '--', *args], input=input, **limits)

    def swan(self, role, *args):
        if role != self.role:
            raise ValueError('peer daemon is outside local ownership')
        return self.local(['swanctl', *args, '--uri', 'unix://' + str(self.state / role / 'vici')])

    def _assert_underlay(self):
        if self.local(['sysctl', '-n', 'net.ipv4.ip_forward']).strip() != '0':
            raise ValueError('the dedicated namespace must start with forwarding disabled')
        links = json.loads(self.local(['ip', '-j', 'link', 'show']))
        permitted = {'lo', self.underlay}
        if self.owner:
            permitted.add(self.resource)
        if {row['ifname'] for row in links} != permitted:
            raise ValueError('the dedicated namespace contains unexpected interfaces')
        link = next(row for row in links if row['ifname'] == self.underlay)
        if link.get('address') != self.mac:
            raise ValueError('local underlay MAC changed')
        route = json.loads(self.local(['ip', '-j', 'route', 'get', self.peer_ike, 'from', self.local_ike]))
        if len(route) != 1 or route[0].get('dev') != self.underlay:
            raise ValueError('peer endpoint is outside the provisioned local underlay')
        for iface, ip in ((self.underlay, self.local_ike), ('lo', self.local_selector)):
            addresses = json.loads(self.local(['ip', '-j', 'addr', 'show', 'dev', iface]))
            if not any(row.get('family') == 'inet' and row.get('local') == ip
                       for info in addresses for row in info.get('addr_info', [])):
                raise ValueError('dedicated namespace is missing a configured local address')
        if self.owner:
            route = json.loads(self.local(['ip', '-j', 'route', 'get', '10.80.0.2']))
            if len(route) != 1 or route[0].get('dev') != self.resource:
                raise ValueError('protected resource is outside the provisioned interface')

    def _rules(self):
        application_in = ('' if self.owner else
                          f'iifname "{WG}" ip saddr 10.80.0.2 tcp sport 8080 ct state established accept')
        application_out = ('' if self.owner else
                           f'oifname "{WG}" ip daddr 10.80.0.2 tcp dport 8080 accept')
        forwarding = ''
        if self.owner:
            forwarding = f'''
 iifname "{WG}" oifname "{self.resource}" ip saddr 10.79.0.1 ip daddr 10.80.0.2 tcp dport 8080 meta mark 0x5a17c0de accept
 iifname "{self.resource}" oifname "{WG}" ip saddr 10.80.0.2 ip daddr 10.79.0.1 tcp sport 8080 ct state established meta mark 0x5a17c0de accept'''
        return f'''table inet {TABLE} {{
 chain input {{ type filter hook input priority 0; policy drop;
  iifname "{self.underlay}" ip saddr {self.peer_ike} ip daddr {self.local_ike} ip protocol esp accept
  iifname "{self.underlay}" ip saddr {self.peer_ike} ip daddr {self.local_ike} udp dport {{500,4500}} accept
  ipsec in reqid 42 ip saddr {self.peer_selector} ip daddr {self.local_selector} udp sport 51821 udp dport 51821 accept
  iifname "{WG}" ip saddr {self.peer_inner} ip daddr {self.local_inner} icmp type {{echo-request,echo-reply}} accept
  {application_in}
 }}
 chain output {{ type filter hook output priority 0; policy drop;
  oifname "{self.underlay}" ip saddr {self.local_ike} ip daddr {self.peer_ike} ip protocol esp accept
  oifname "{self.underlay}" ip saddr {self.local_ike} ip daddr {self.peer_ike} udp dport {{500,4500}} accept
  ipsec out reqid 42 ip saddr {self.local_selector} ip daddr {self.peer_selector} udp sport 51821 udp dport 51821 accept
  oifname "{WG}" ip saddr {self.local_inner} ip daddr {self.peer_inner} icmp type {{echo-request,echo-reply}} accept
  {application_out}
 }}
 chain forward {{ type filter hook forward priority 0; policy drop; {forwarding}
 }}
}}'''

    def create(self):
        self._assert_underlay()
        provision_operator(self.state, self.credentials, roles=(self.role,))
        directory = self.state / self.role
        if (directory / 'swanctl.conf').read_text() != self.expected_profile:
            raise ValueError('local IKE profile differs from the declared endpoints and identities')
        tables = json.loads(self.local(['nft', '-j', 'list', 'tables']))['nftables']
        if any(row.get('table', {}).get('name') in (TABLE, 'nexusguard_kernel_gate') for row in tables):
            raise ValueError('refusing to adopt an existing local gate')
        self.local(['nft', '-f', '-'], input=self._rules())
        self.table_created = True
        key = private_read(self.key_file).decode('ascii').strip()
        if not re.fullmatch(r'[A-Za-z0-9+/]{43}=', key) or len(base64.b64decode(key, validate=True)) != 32:
            raise ValueError('invalid WireGuard private key')
        self.local(['ip', 'link', 'add', WG, 'type', 'wireguard'])
        self.wg_created = True
        targets = self.peer_inner + '/32'
        if not self.owner:
            targets += ',10.80.0.2/32'
        self.local(['wg', 'set', WG, 'private-key', '/dev/stdin', 'listen-port', '51821',
                    'peer', self.peer_key, 'allowed-ips', targets, 'endpoint', self.peer_selector + ':51821',
                    'persistent-keepalive', '1'], input=key + '\n')
        self.local(['ip', 'addr', 'add', self.local_inner + '/32', 'dev', WG])
        self.local(['ip', 'link', 'set', WG, 'mtu', '1280'])
        start_local_ike(directory, self.namespace, self.swan, self.role,
                        lambda child: setattr(self, 'child', child), self._certificate_readback)

    def _certificate_readback(self, directory):
        Topology.verify_loaded_ike_certificate(self, self.role, directory / 'x509/identity.pem')

    def activate(self):
        if not self.owner:
            self.swan(self.role, '--initiate', '--child', 'inner-transport', '--timeout', '8')
        self.local(['ip', 'link', 'set', WG, 'up'])
        destinations = [self.peer_inner] if self.owner else [self.peer_inner, '10.80.0.2']
        for destination in destinations:
            self.local(['ip', 'route', 'add', destination + '/32', 'dev', WG, 'src', self.local_inner])

    def _set_forwarding(self, enabled):
        setting = '1' if enabled else '0'
        self.local(['unshare', '-m', '--propagation', 'private', 'sh', '-c',
                    'mount -t proc proc /proc && sysctl -qw net.ipv4.ip_forward=' + setting])

    def enable_forwarding(self):
        if not self.owner:
            raise ValueError('only the resource owner can forward')
        self._set_forwarding(True)
        self.forwarding = True

    def disable_forwarding(self):
        if self.forwarding:
            self._set_forwarding(False)
            self.forwarding = False

    def close(self):
        self.disable_forwarding()
        if self.child is not None and self.child.poll() is None:
            self.child.terminate()
            try:
                self.child.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.child.kill()
                self.child.wait(timeout=3)
        if self.wg_created:
            self.local(['ip', 'link', 'del', WG])
            self.wg_created = False
        # Retain the deny interlock until all owned packet-path devices are gone.
        if self.table_created:
            self.local(['nft', 'delete', 'table', 'inet', TABLE])
            self.table_created = False
