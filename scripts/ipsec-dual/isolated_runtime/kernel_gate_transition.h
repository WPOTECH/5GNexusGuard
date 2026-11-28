/* Callers serialize this reducer and supply a kernel BOOTTIME sample whose
 * revision has not changed since it was taken. No userspace time is trusted
 * as the publication time. */
#ifndef NEXUS_KERNEL_GATE_TRANSITION_H
#define NEXUS_KERNEL_GATE_TRANSITION_H

#define HEALTH_WINDOW_NS 500000000ULL
#define HEALTH_PUBLISH 1
#define HEALTH_REVOKE 2

struct health_control_request {
    __u64 operation;
    __u64 generation;
    __u64 epoch;
    __u64 auth_deadline;
    __u64 checked;
    __u64 deadline;
    __u64 publish_before;
    __u64 expected_checked;
};

struct health_control_state {
    __u64 revision;
    __u64 generation;
    __u64 auth_deadline;
    __u64 epoch;
    __u64 checked;
    __u64 deadline;
    __u64 closed;
};

static __always_inline int health_transition(struct health_control_state *state,
                                             const struct health_control_request *req,
                                             __u64 now)
{
    if (req->operation == HEALTH_REVOKE) {
        if (req->generation > state->generation)
            state->generation = req->generation;
        state->closed = 1;
        state->revision++;
        return 1;
    }
    if (req->operation != HEALTH_PUBLISH || !req->epoch || !req->generation ||
        req->checked > now || now >= req->publish_before || now >= req->deadline ||
        req->deadline > req->auth_deadline || req->deadline <= req->checked ||
        req->deadline - req->checked > HEALTH_WINDOW_NS)
        return 0;

    if (req->generation == state->generation) {
        if (state->closed || req->epoch != state->epoch ||
            req->auth_deadline != state->auth_deadline || now >= state->deadline ||
            req->expected_checked != state->checked || req->checked <= state->checked ||
            req->deadline < state->deadline)
            return 0;
    } else if (req->generation < state->generation || req->expected_checked ||
               (state->generation && !state->closed)) {
        return 0;
    }
    state->generation = req->generation;
    state->auth_deadline = req->auth_deadline;
    state->epoch = req->epoch;
    state->checked = req->checked;
    state->deadline = req->deadline;
    state->closed = 0;
    state->revision++;
    return 1;
}

#endif
