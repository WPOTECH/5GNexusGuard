import unittest
from pathlib import Path
from unittest.mock import Mock

from node_transport import NodeTransport


class NodeTransportTest(unittest.TestCase):
    def config(self, role='owner'):
        return dict(role=role, namespace='local-node', underlay='uplink', underlay_mac='02:00:00:00:00:01',
                    local_ike='192.0.2.2', peer_ike='192.0.2.1', local_identity='gateway.test',
                    peer_identity='endpoint.test', wg_key='/private/wg.key', wg_peer='A' * 43 + '=',
                    resource='resource' if role == 'owner' else None)

    def test_forwarding_is_resource_and_kernel_mark_scoped(self):
        owner = NodeTransport(Path('/state'), Path('/private'), self.config(), Mock())
        rules = owner._rules()
        self.assertIn('policy drop', rules)
        self.assertIn('ipsec in reqid 42', rules)
        self.assertIn('ipsec out reqid 42', rules)
        self.assertIn('ip daddr 10.80.0.2 tcp dport 8080 meta mark 0x5a17c0de', rules)
        client = NodeTransport(Path('/state'), Path('/private'), self.config('client'), Mock())
        self.assertNotIn('meta mark', client._rules())
        with self.assertRaises(ValueError):
            client.enable_forwarding()

    def test_peer_daemon_is_outside_owned_command_scope(self):
        run = Mock()
        owner = NodeTransport(Path('/state'), Path('/private'), self.config(), run)
        with self.assertRaisesRegex(ValueError, 'peer daemon'):
            owner.swan('e', '--terminate')
        run.assert_not_called()

    def test_namespace_replacement_stops_operations(self):
        run = Mock()
        owner = NodeTransport(Path('/state'), Path('/private'), self.config(), run)
        owner.namespace_identity = (0, 0)
        owner.netns = Path('/proc/self/ns/net')
        with self.assertRaises(ValueError):
            owner.local(['ip', 'link', 'del', 'wg-inner'])
        run.assert_not_called()
