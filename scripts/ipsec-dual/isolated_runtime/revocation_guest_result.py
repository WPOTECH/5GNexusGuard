"""Finish the isolated revoke guest using the report produced by its packet runner."""
import json
from pathlib import Path

from audit_atomic_revocation import audit, require


def complete(evidence):
    cleanup = json.loads((evidence / 'cleanup.json').read_text())
    post = json.loads((evidence / 'post-cleanup.json').read_text())
    require(cleanup and all(stage['status'] == 'PASS' for stage in cleanup),
            'guest cleanup stages failed')
    require(set(post) == {'namespaces', 'pins'} and all(
        not row['exit_code'] and not row['stdout'].strip() and not row['stderr'].strip()
        for row in post.values()), 'guest cleanup left resources')
    report = json.loads((evidence / 'packet/p1.json').read_text())
    require(report['status'] == 'PASS' and not report.get('failure'), 'packet harness did not complete')
    probes = {mode: [json.loads(line) for line in
              (evidence / 'packet/p1-revoke' / mode / 'probes.jsonl').read_text().splitlines()]
              for mode in ('established', 'new')}
    report['atomic_audit'] = audit(report, probes)
    return report


if __name__ == '__main__':
    import argparse
    import os

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('evidence', type=Path)
    args = parser.parse_args()
    report = complete(args.evidence)
    (args.evidence / 'before-ready.json').write_text(json.dumps(report, indent=2) + '\n')
    os.sync()
