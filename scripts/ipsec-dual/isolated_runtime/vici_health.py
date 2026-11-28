"""Bounded, read-only strongSwan VICI reconciliation for installed health checks."""
import re
import select
import socket
import struct
import time


FRAME = struct.Struct('!I')
MAX_FRAME = 512 * 1024
LIST_EVENT = b'list-sa'
CHANGE_EVENTS = (b'ike-updown', b'ike-rekey', b'ike-update', b'child-updown', b'child-rekey')


def boottime():
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME)


def decode(body):
    """Read a bounded VICI message without accepting ambiguous fields."""
    offset = 0
    stack = [{}]

    def take(length):
        nonlocal offset
        end = offset + length
        if end > len(body):
            raise ValueError('truncated VICI element')
        result = body[offset:end]
        offset = end
        return result

    while offset < len(body):
        kind = take(1)[0]
        current = stack[-1]
        if kind in (1, 3, 4) and isinstance(current, dict):
            name = take(take(1)[0])
            if not name or name in current:
                raise ValueError('ambiguous VICI field')
            if kind == 3:
                current[name] = take(int.from_bytes(take(2), 'big'))
            else:
                if len(stack) >= 16:
                    raise ValueError('VICI nesting limit')
                child = {} if kind == 1 else []
                current[name] = child
                stack.append(child)
        elif kind == 5 and isinstance(current, list):
            current.append(take(int.from_bytes(take(2), 'big')))
        elif len(stack) > 1 and (kind == 2 and isinstance(current, dict) or
                                 kind == 6 and isinstance(current, list)):
            stack.pop()
        else:
            raise ValueError('invalid VICI element')
    if len(stack) != 1:
        raise ValueError('unterminated VICI section')
    return stack[0]


class HealthVici:
    """One socket per daemon. Only the health worker may issue requests."""
    def __init__(self, path, pid):
        self.path = str(path)
        self.pid = pid
        self.sock = None
        self.generation = 0

    def close(self):
        if self.sock is not None:
            self.sock.close()
            self.sock = None

    def _timeout(self, deadline):
        remaining = deadline - boottime()
        if remaining <= 0:
            raise TimeoutError('VICI reconciliation deadline elapsed')
        self.sock.settimeout(remaining / 1_000_000_000)

    def _read(self, length, deadline):
        result = bytearray()
        while len(result) < length:
            self._timeout(deadline)
            chunk = self.sock.recv(length-len(result))
            if not chunk:
                raise ConnectionError('VICI socket disconnected')
            result.extend(chunk)
        return bytes(result)

    def _send(self, kind, name, deadline):
        frame = bytes((kind, len(name))) + name
        self._timeout(deadline)
        self.sock.sendall(FRAME.pack(len(frame)) + frame)

    def _receive(self, deadline):
        length, = FRAME.unpack(self._read(FRAME.size, deadline))
        if not 1 <= length <= MAX_FRAME:
            raise ValueError('invalid VICI frame length')
        frame = self._read(length, deadline)
        if frame[0] != 7:
            return frame[0], None, frame[1:]
        if len(frame) < 2 or not 0 < frame[1] <= len(frame)-2:
            raise ValueError('invalid VICI event name')
        end = 2 + frame[1]
        return 7, frame[2:end], frame[end:]

    def _check_peer(self):
        peer_pid, peer_uid, _ = struct.unpack('3i', self.sock.getsockopt(socket.SOL_SOCKET,
                                                     socket.SO_PEERCRED, struct.calcsize('3i')))
        if peer_pid != self.pid or peer_uid != 0:
            raise PermissionError('unexpected VICI socket peer')

    def _connect(self, deadline):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._timeout(deadline)
        self.sock.connect(self.path)
        self._check_peer()
        self.generation += 1
        for event in (LIST_EVENT, *CHANGE_EVENTS):
            self._send(3, event, deadline)
            while True:
                kind, name, body = self._receive(deadline)
                if (kind, name, body) == (5, None, b''):
                    break
                if kind != 7 or name not in CHANGE_EVENTS:
                    raise ValueError('VICI event registration rejected')
                decode(body)
                self.generation += 1

    def snapshot(self, deadline):
        try:
            if self.sock is None:
                self._connect(deadline)
            generation = self.generation
            self._send(0, b'list-sas', deadline)
            rows = []
            pending = 0
            while True:
                kind, name, body = self._receive(deadline)
                if (kind, name, body) == (1, None, b''):
                    # Drain pending events and apply them to self.generation
                    for _ in range(pending):
                        self.generation += 1
                    # Check if generation changed AFTER the list was collected
                    if self.generation != generation:
                        return None
                    return (generation, rows[0]) if len(rows) == 1 else None
                if kind != 7:
                    raise ValueError('unexpected VICI response')
                if name == LIST_EVENT and not rows:
                    rows.append(decode(body))
                elif name in CHANGE_EVENTS:
                    decode(body)
                    pending += 1
                else:
                    raise ValueError('ambiguous VICI event stream')
        except (OSError, ValueError):
            # Reconnect only on a later validation. A failed request supplies no
            # evidence, and a new connection generation cannot match the old one.
            self.close()
            raise

    def confirm_generation(self, generation, deadline):
        if self.sock is None:
            return False
        try:
            while select.select([self.sock], [], [], 0)[0]:
                kind, name, body = self._receive(deadline)
                if kind != 7 or name not in CHANGE_EVENTS:
                    raise ValueError('unexpected pending VICI event')
                decode(body)
                self.generation += 1
            return self.generation == generation and boottime() < deadline
        except (OSError, ValueError):
            self.close()
            return False


def association(snapshot, local_selector, remote_selector, local_host, remote_host, diagnostic=None):
    """Return the matching IKE/ESP identifiers and this daemon's generation.

    Only b'INSTALLED' CHILD_SAs count as active, authorised evidence.
    b'REKEYED' is retiring and never accepted as the sole positive proof
    that the tunnel is healthy (strongSwan CHILD_REKEYED semantics).
    Unknown states are rejected by exact byte match -- no stripping or
    normalisation.
    """
    if snapshot is None:
        if diagnostic:
            diagnostic('vici_no_stable_snapshot', None)
        return None
    generation, row = snapshot
    ike = row.get(b'hybrid')
    if not isinstance(ike, dict) or len(row) != 1:
        return None
    if (ike.get(b'version') != b'2' or ike.get(b'state') != b'ESTABLISHED' or
            ike.get(b'local-host') != local_host.encode() or ike.get(b'remote-host') != remote_host.encode()):
        return None
    children = ike.get(b'child-sas')
    if diagnostic and isinstance(children, dict):
        def public(section, keys):
            return {key.decode(): section[key].decode('ascii', 'replace')[:64]
                    for key in keys if isinstance(section.get(key), bytes)}
        diagnostic('vici_associations', dict(
            generation=generation,
            ike=public(ike, (b'uniqueid', b'state', b'initiator-spi', b'responder-spi')),
            children=[public(child, (b'name', b'uniqueid', b'state', b'reqid', b'spi-in', b'spi-out'))
                      for child in list(children.values())[:8] if isinstance(child, dict)]))

    # Classify CHILD_SAs by exact state: INSTALLED (active) vs REKEYED
    # (retiring) vs anything else (rejected).  No whitespace stripping,
    # no normalisation of unknown states.
    active_children = []
    retiring_children = []
    for _name_key, child in children.items():
        if not isinstance(child, dict):
            continue
        child_state = child.get(b'state')
        if child_state == b'INSTALLED':
            active_children.append(child)
        elif child_state == b'REKEYED':
            retiring_children.append(child)

    if diagnostic:
        diagnostic('vici_child_classification', dict(
            active_count=len(active_children),
            retiring_count=len(retiring_children),
        ))

    # Retiring only is not positive health evidence.
    if not active_children:
        if diagnostic:
            diagnostic('vici_no_active_child', dict(
                active_count=0,
                retiring_count=len(retiring_children),
            ))
        return None

    # Pick the latest active child by uniqueid.
    def _uid_int(c):
        uid = c.get(b'uniqueid', b'0')
        try:
            return int(uid)
        except (ValueError, TypeError):
            return 0
    child = max(active_children, key=_uid_int)

    if any(child.get(key) != expected for key, expected in (
            (b'name', b'inner-transport'), (b'reqid', b'42'),
            (b'mode', b'TUNNEL'), (b'protocol', b'ESP'))):
        return None

    for key, selector in ((b'local-ts', local_selector), (b'remote-ts', remote_selector)):
        child_val = child.get(key)
        sel_bytes = selector.encode() if isinstance(selector, str) else selector
        alt_bytes = sel_bytes.replace(b'[17/', b'[udp/')
        expected_set = {sel_bytes, alt_bytes}
        if isinstance(child_val, list):
            if not any(v in expected_set for v in child_val):
                return None
        elif child_val not in expected_set:
            return None

    if retiring_children:
        uids = [int(c.get(b'uniqueid', b'0')) for c in retiring_children]
        if diagnostic:
            diagnostic('vici_retiring_rekeyed', dict(uniqueids=uids))

    ike_spis = tuple(ike.get(k) for k in (b'initiator-spi', b'responder-spi'))
    esp_spis = tuple(child.get(k) for k in (b'spi-in', b'spi-out'))
    for values, pattern in ((ike_spis, rb'[0-9a-f]{16}'),
                            (esp_spis, rb'[0-9a-f]{8}')):
        if not all(isinstance(v, bytes) and re.fullmatch(pattern, v) and int(v, 16)
                   for v in values):
            return None

    uniqueids = (ike.get(b'uniqueid'), child.get(b'uniqueid'))
    if not all(isinstance(v, bytes) and v.isdigit() for v in uniqueids):
        return None

    return ike_spis, int(esp_spis[0], 16), int(esp_spis[1], 16), \
        (generation, uniqueids)
