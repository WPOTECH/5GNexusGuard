"""Compile the same transition reducer used by the managed gate."""
from pathlib import Path
import subprocess
import tempfile
import unittest


SOURCE = r'''
#include <assert.h>
typedef unsigned long long __u64;
#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif
#include "kernel_gate_transition.h"

int main(void)
{
    struct health_control_state state = {0};
    struct health_control_request grant = {
        .operation = HEALTH_PUBLISH, .generation = 5, .epoch = 55,
        .auth_deadline = 2000, .checked = 100, .deadline = 600,
        .publish_before = 600,
    };
    assert(health_transition(&state, &grant, 101));

    // A userspace check sees margin, then the writer pauses before entering
    // the kernel. The old syscall would simply replace the map entry.
    struct health_control_request renew = grant;
    renew.checked = 590;
    renew.deadline = 1090;
    renew.expected_checked = 100;
    assert(599 < renew.publish_before);
    assert(!health_transition(&state, &renew, 600));
    assert(state.deadline == 600 && state.checked == 100);
    renew.publish_before = 1200; // kernel enforces its own previous deadline
    assert(!health_transition(&state, &renew, 650));

    // Two writers whose proposal refers to the same snapshot: one wins.
    renew.publish_before = 600;
    assert(health_transition(&state, &renew, 599));
    struct health_control_request other = renew;
    other.checked = 595;
    other.deadline = 1100;
    assert(!health_transition(&state, &other, 599));
    assert(state.checked == 590 && state.deadline == 1090);

    struct health_control_request revoke = {.operation = HEALTH_REVOKE, .generation = 5};
    assert(health_transition(&state, &revoke, 610));
    other.expected_checked = 590;
    other.publish_before = 1090;
    assert(!health_transition(&state, &other, 611));
    assert(state.closed);
    grant.generation = 6;
    grant.epoch = 66;
    grant.checked = 612;
    grant.deadline = 1112;
    grant.publish_before = 1100;
    assert(health_transition(&state, &grant, 613));
    assert(!health_transition(&state, &other, 614));
    grant.expected_checked = 612;
    grant.checked = 615;
    grant.deadline = 2001;
    assert(!health_transition(&state, &grant, 616)); // authorization cap

    // A revocation before first publication retires the pending generation.
    revoke.generation = 7;
    assert(health_transition(&state, &revoke, 700));
    grant.generation = 7;
    grant.epoch = 77;
    grant.expected_checked = 0;
    grant.checked = 701;
    grant.deadline = 1201;
    assert(!health_transition(&state, &grant, 702));
    return 0;
}
'''


class KernelTransitionTests(unittest.TestCase):
    def test_late_overlapping_and_revoked_writers(self):
        header = Path(__file__).resolve().parent
        with tempfile.TemporaryDirectory() as tmp:
            output = str(Path(tmp)/'transition')
            subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-I',
                            str(header), '-x', 'c', '-', '-o', output],
                           input=SOURCE, text=True, check=True)
            subprocess.run([output], check=True)
