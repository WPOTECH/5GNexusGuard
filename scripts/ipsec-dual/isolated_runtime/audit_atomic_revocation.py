#!/usr/bin/env python3
"""Audit signed revoke evidence from the isolated atomic publisher harness."""
import argparse
import json
from pathlib import Path
import tarfile

SUMMARY = 'evidence/packet/p1-revoke/summary.local.json'


class EvidenceError(ValueError):
    pass


def require(condition, reason):
    if not condition:
        raise EvidenceError(reason)


def audit(summary, probes):
    require(summary['scenario'] == 'revoke', 'expected signed revoke scenario')
    require([label for label, _ in summary['snapshots']] == ['authorized', 'denied'],
            'ordered kernel snapshots required')
    before, after = (snapshot for _, snapshot in summary['snapshots'])
    issued = summary['grant']['deadline_boottime_ns']
    auth, health = (before['maps'][key]['value'] for key in ('authorization', 'health'))
    require(summary['grant']['status'] == before['controller_status'] == 'ATTESTED'
            and auth['deadline_ns'] == issued
            and auth['epoch'] == health['epoch'] > 0
            and health['checked_ns'] <= before['boottime_ns'] < health['deadline_ns'] <= issued
            and 0 < health['deadline_ns'] - health['checked_ns'] <= 500_000_000
            and all(auth[key] == health[key] == expected for key, expected in
                    (('peer', '10.79.0.1'), ('resource', '10.80.0.2'), ('port', 8080))),
            'missing live atomic health readback or invalid signed grant scope')
    writes = [row for row in summary['writes'] if row['map'] == 'auth_map' and row['epoch']]
    require(writes and all(row['success'] and row['deadline_ns'] == issued for row in writes),
            'authorization write deadline differs from signed deadline')
    require(after['controller_status'] == 'DENIED' and after['admission_state'] == 'REVOKED'
            and after['generation'] > before['generation']
            and all(not row['value']['epoch'] and not row['value']['deadline_ns']
                    for row in after['maps'].values()),
            'signed revoke did not clear the authoritative state')
    for interface, name in (('wg-inner', 'wg_ingress'), ('resource', 'resource_ingress')):
        for snapshot in (before, after):
            tc = snapshot['tc'][interface]
            program = snapshot['programs'][name]
            require(tc['attached'] and program['classifier'] and program['expected_name']
                    and tc['program_id'] == program['id'], 'expected TC program absent')

    require(summary['pregrant'] and all(not row['delivered'] for row in summary['pregrant']),
            'missing pre-grant denial')
    traffic = {}
    for mode in ('established', 'new'):
        low, high = summary['application'][mode]['event_interval_monotonic_ns']
        rows = probes[mode]
        require(low <= high and any(row['delivered'] and row['attempt_ns'] < low for row in rows),
                f'{mode}: missing delivery before revoke')
        post = [row for row in rows if row['attempt_ns'] >= high]
        require(post and all(row['delivered'] is False for row in post),
                f'{mode}: missing denial or delivery after revoke')
        traffic[mode] = len(post)

    old, new = (snapshot['verdicts']['wg_ingress'] for snapshot in (before, after))
    drops = new['syn_dropped'] - old['syn_dropped']
    scope_denials = new['epoch_scope_denied'] - old['epoch_scope_denied']
    require(new['syn_matched'] > old['syn_matched'] and drops >= scope_denials > 0,
            'missing physical BPF rejection')
    return {'atomic_readback': 'PASS', 'post_revoke_denied': traffic, 'epoch_scope_denied': scope_denials,
            'syn_dropped': drops, 'original_harness_failure': summary.get('failure')}


def audit_atomic_pregrant(report):
    """Require physical pre-grant denial from the atomic classifier."""
    snapshots = dict(report['snapshots'])
    before, after = snapshots['pre'], snapshots['post-grant']
    probes = [row for row in report['attempts'] if row['verdict_ns'] < report['grant_event_ns']]
    require(probes and all(row['delivered'] is False for row in probes),
            'missing pre-grant denial or application traffic delivered')
    require(set(before['maps']) == {'authorization', 'health'}
            and all(not row['value']['epoch'] and not row['value']['deadline_ns']
                    for row in before['maps'].values()), 'pre-grant maps were not closed')
    old, new = (snapshot['verdicts']['wg_ingress'] for snapshot in (before, after))
    matched = new['syn_matched'] - old['syn_matched']
    require(matched > 0 and new['epoch_scope_denied'] - old['epoch_scope_denied'] == matched
            and new['syn_dropped'] - old['syn_dropped'] == matched
            and new['syn_passed'] == old['syn_passed'], 'atomic TC did not deny the pre-grant SYNs')
    return {'denied_probes': len(probes), 'matched_syn_drops': matched}


def read_member(archive, name):
    entry = archive.getmember(name)
    require(entry.isfile() and 0 < entry.size <= 1024 * 1024, 'invalid evidence member')
    with archive.extractfile(entry) as stream:
        return stream.read()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('archive', type=Path)
    parser.add_argument('--pregrant', action='store_true', help='audit the functional fixture pre-grant phase')
    args = parser.parse_args()
    try:
        with tarfile.open(args.archive, 'r:gz') as archive:
            if args.pregrant:
                report = json.loads(read_member(archive, 'evidence/packet/grant-diagnostic/diagnostic.json'))
                print(json.dumps(audit_atomic_pregrant(report), indent=2))
                return
            summary = json.loads(read_member(archive, SUMMARY))
            probes = {mode: [json.loads(line) for line in read_member(archive,
                      f'evidence/packet/p1-revoke/{mode}/probes.jsonl').splitlines()]
                      for mode in ('established', 'new')}
        print(json.dumps(audit(summary, probes), indent=2))
    except (OSError, tarfile.TarError, KeyError, TypeError, ValueError) as invalid:
        parser.exit(1, f'Atomic revocation evidence rejected: {invalid}\n')


if __name__ == '__main__':
    main()
