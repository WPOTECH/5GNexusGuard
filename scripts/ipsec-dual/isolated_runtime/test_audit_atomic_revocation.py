import copy
import unittest

from audit_atomic_revocation import EvidenceError, audit


class AtomicRevocationAuditTest(unittest.TestCase):
    def setUp(self):
        scope = dict(peer='10.79.0.1', resource='10.80.0.2', port=8080)
        programs = {'wg_ingress': dict(classifier=True, expected_name=True, id=1),
                    'resource_ingress': dict(classifier=True, expected_name=True, id=2)}
        tc = {'wg-inner': dict(attached=True, program_id=1), 'resource': dict(attached=True, program_id=2)}
        before = dict(controller_status='ATTESTED', generation=2, boottime_ns=150,
                      maps={'authorization': {'value': dict(scope, epoch=4, deadline_ns=300)},
                            'health': {'value': dict(scope, epoch=4, checked_ns=100, deadline_ns=200)}},
                      tc=tc, programs=programs,
                      verdicts={'wg_ingress': dict(syn_dropped=0, syn_matched=0, epoch_scope_denied=0)})
        after = dict(controller_status='DENIED', admission_state='REVOKED', generation=3, tc=tc, programs=programs,
                     maps={name: {'value': dict(epoch=0, deadline_ns=0)} for name in before['maps']},
                     verdicts={'wg_ingress': dict(syn_dropped=2, syn_matched=2, epoch_scope_denied=2)})
        self.probes = {mode: [dict(attempt_ns=5, delivered=True), dict(attempt_ns=12, delivered=False)]
                       for mode in ('established', 'new')}
        self.summary = dict(scenario='revoke', snapshots=[['authorized', before], ['denied', after]],
                            grant=dict(status='ATTESTED', deadline_boottime_ns=300),
                            writes=[dict(map='auth_map', epoch=4, deadline_ns=300, success=True)],
                            pregrant=[dict(delivered=False)],
                            application={mode: {'event_interval_monotonic_ns': [10, 11]} for mode in self.probes})

    def test_atomic_readback_supplies_positive_evidence_without_legacy_write(self):
        self.assertEqual({'established': 1, 'new': 1}, audit(self.summary, self.probes)['post_revoke_denied'])

    def test_expired_readback_and_post_revoke_delivery_are_rejected(self):
        stale = copy.deepcopy(self.summary)
        stale['snapshots'][0][1]['boottime_ns'] = 200
        with self.assertRaisesRegex(EvidenceError, 'missing live atomic health'):
            audit(stale, self.probes)
        self.probes['established'][-1]['delivered'] = True
        with self.assertRaisesRegex(EvidenceError, 'delivery after revoke'):
            audit(self.summary, self.probes)

    def test_requires_real_tc_rejection(self):
        verdict = self.summary['snapshots'][1][1]['verdicts']['wg_ingress']
        verdict['epoch_scope_denied'] = 0
        with self.assertRaisesRegex(EvidenceError, 'missing physical BPF rejection'):
            audit(self.summary, self.probes)
