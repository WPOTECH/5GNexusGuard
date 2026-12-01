import json
import unittest
from unittest.mock import Mock, patch

from kernel_gate_publisher_v2 import LocalHealth


class LocalHealthTest(unittest.TestCase):
    def setUp(self):
        self.vici = Mock(pid=42)
        self.commands = []
        self.count = 10
        self.in_spi, self.out_spi, self.out_count = 1, 2, 1
        with patch.object(LocalHealth, '_start', return_value=5):
            self.health = LocalHealth(42, 'only-local', 'wg-inner', '10.79.0.1', '10.79.0.2',
                                      '192.0.2.1', '192.0.2.2', '10.77.0.1', '10.78.0.2',
                                      self.vici, run=self.run_command)

    def run_command(self, argv, *, timeout):
        self.commands.append(argv)
        self.assertEqual(argv[:4], ['ip', 'netns', 'exec', 'only-local'])
        if 'ping' in argv:
            self.count += 1
            return '32 bytes from 10.79.0.2: icmp_seq=1\n1 packets transmitted, 1 received'
        if 'route' in argv:
            return json.dumps([dict(dev='wg-inner', src='10.79.0.1')])
        if 'addr' in argv:
            return json.dumps([dict(ifindex=10, ifname='wg-inner',
                                    addr_info=[dict(family='inet', local='10.79.0.1')])])
        return self.xfrm_state('192.0.2.2', '192.0.2.1', self.in_spi, self.count) + self.xfrm_state(
            '192.0.2.1', '192.0.2.2', self.out_spi, self.count if self.out_count else 10)

    @staticmethod
    def xfrm_state(source, destination, spi, count):
        return (f'src {source} dst {destination}\n'
                f'  proto esp spi 0x{spi:08x}({spi}) reqid 42(0x0000002a) mode tunnel\n'
                f'  lifetime current:\n    {count}(bytes), 1(packets)\n')

    def check(self):
        with patch.object(self.health, '_identities', return_value=True), \
             patch('vici_health.association', return_value=(('ike', 'pair'), 1, 2, (1, (b'1', b'2')))), \
             patch('kernel_gate_publisher_v2.time.clock_gettime_ns', return_value=10):
            return self.health.validate_before(500_000_010)

    def test_one_namespace_reconciles_local_vici_and_both_esp_directions(self):
        self.assertTrue(self.check())
        self.assertEqual(2, self.vici.confirm_generation.call_count)
        self.assertTrue(self.health.observed_ipsec)

    def test_stale_direction_and_mismatched_spi_deny(self):
        self.out_count = 0
        self.assertFalse(self.check())
        self.out_count = 1
        self.in_spi = 3
        self.assertFalse(self.check())
        self.assertFalse(self.health.observed_ipsec)

    def test_vici_generation_change_denies(self):
        self.vici.confirm_generation.return_value = False
        self.assertFalse(self.check())
