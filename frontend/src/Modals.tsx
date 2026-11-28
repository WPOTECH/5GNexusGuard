import React, { useState } from 'react';
import { T } from './theme';
import { Modal, ModalActions, Label, Input, Select, Btn, HintBox } from './components';
import type { NodeRecord, RegisterRequest, ExposeRequest, ServiceRecord } from './types';
import { short } from './utils';

/* ═══ Register Node Modal ═══ */
interface RegisterProps {
  isOpen: boolean;
  onClose: () => void;
  onSubmit: (req: RegisterRequest) => Promise<void>;
  prefilledNodeId?: string | null;
}

export function RegisterNodeModal({ isOpen, onClose, onSubmit, prefilledNodeId }: RegisterProps) {
  const [name, setName] = useState('');
  const [endpoints, setEndpoints] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  const submit = async () => {
    setLoading(true);
    setError('');
    try {
      await onSubmit({
        displayName: name || undefined,
        endpoints: endpoints ? endpoints.split(',').map(s => s.trim()).filter(Boolean) : [],
        capabilities: ['tunnel'],
      });
      setName(''); setEndpoints(''); onClose();
    } catch (e: any) {
      setError(e.message || 'Registration failed');
    } finally {
      setLoading(false);
    }
  };

  return (
    <Modal isOpen={isOpen} onClose={onClose} title="Register this node">
      {prefilledNodeId && (
        <div style={{
          fontSize: 10, color: T.textDim, marginBottom: 12,
          padding: '6px 8px', background: T.accentBg, borderRadius: 4
        }}>
          Registering discovered node: {prefilledNodeId.substring(0, 16)}...
        </div>
      )}
      <Label>Display name</Label>
      <Input placeholder="e.g. polaris-server" value={name} onChange={e => setName(e.target.value)} />
      <div style={{ height: 14 }} />
      <Label>WireGuard endpoints (comma-separated)</Label>
      <Input placeholder="192.168.5.104:51820, 10.0.0.1:51820" value={endpoints} onChange={e => setEndpoints(e.target.value)} />
      <HintBox>
        Register this node's Ed25519 identity and advertised endpoint in the mesh ledger.
        Each WireGuard connection negotiates its own transport public key.
      </HintBox>
      {error && <div style={{ marginTop: 10, fontSize: 10, color: T.danger }}>{error}</div>}
      <ModalActions>
        <Btn variant="ghost" onClick={onClose}>Cancel</Btn>
        <Btn variant="primary" onClick={submit} disabled={loading}>
          {loading ? 'Submitting...' : '◆ Register Node'}
        </Btn>
      </ModalActions>
    </Modal>
  );
}

/* ═══ Expose Service Modal ═══ */
interface ExposeProps {
  isOpen: boolean;
  onClose: () => void;
  onSubmit: (req: ExposeRequest) => Promise<void>;
  nodes: NodeRecord[];
  myNodeId: string;
  previous?: ServiceRecord;
}

export function ExposeServiceModal({ isOpen, onClose, onSubmit, nodes, myNodeId, previous }: ExposeProps) {
  const [svcId, setSvcId] = useState(previous?.serviceId ?? '');
  const [mode, setMode] = useState<'STANDARD' | 'DUAL_TUNNEL'>(previous?.policy?.accessMode ?? 'STANDARD');
  const nativeLease = mode === 'DUAL_TUNNEL';
  const [localBind, setLocalBind] = useState(previous?.localBind ?? '');
  const resource = nativeLease ? "10.80.0.2:8080" : localBind;
  const [allowed, setAllowed] = useState<string[]>(previous?.allowedNodes ?? []);
  const [leaseMinutes, setLeaseMinutes] = useState(60);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  const toggleNode = (nid: string) =>
    setAllowed(prev => prev.includes(nid) ? prev.filter(n => n !== nid) : [...prev, nid]);

  const otherNodes = nodes.filter(n => n.active && n.registered && n.nodeId !== myNodeId);

  const submit = async () => {
    setLoading(true);
    setError('');
    try {
      await onSubmit({ serviceId: svcId, protocol: 'tcp', localBind: resource, accessMode: mode, allowedNodes: allowed.filter(id => otherNodes.some(n => n.nodeId === id)), leaseMinutes });
      setSvcId(''); setLocalBind(''); setMode('STANDARD'); setAllowed([]); onClose();
    } catch (e: any) {
      setError(e.message || 'Expose failed');
    } finally {
      setLoading(false);
    }
  };

  return (
    <Modal isOpen={isOpen} onClose={onClose} title={previous ? "Issue replacement service lease" : "Authorize a TCP service"}>
      <div style={{ display: 'grid', gridTemplateColumns: '2fr 1fr', gap: 12 }}>
        <div>
          <Label>Service ID</Label>
          <Input placeholder="postgres-prod" value={svcId} readOnly={!!previous} onChange={e => setSvcId(e.target.value)} />
        </div>
        <div>
          <Label>Lease duration in minutes</Label>
          <Input aria-label="Lease duration in minutes" type="number" min={1} max={1440}
            value={leaseMinutes} onChange={e => setLeaseMinutes(Number(e.target.value))} />
        </div>
      </div>
      <div style={{ height: 14 }} />
      <Label>Connection mode</Label>
      <Select aria-label="Service connection mode" value={mode} disabled={!!previous}
        onChange={e => setMode(e.target.value === 'DUAL_TUNNEL' ? 'DUAL_TUNNEL' : 'STANDARD')}>
        <option value="STANDARD">STANDARD · WireGuard</option>
        <option value="DUAL_TUNNEL">DUAL_TUNNEL · isolated exporter</option>
      </Select>
      <Label>Local bind address (where the service runs)</Label>
      <Input placeholder="127.0.0.1:5432" value={resource} readOnly={nativeLease} onChange={e => setLocalBind(e.target.value)} />
      <div style={{ height: 14 }} />
      <Label>Authorized peers (click to toggle)</Label>
      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, marginTop: 4, minHeight: 32 }}>
        {otherNodes.map(n => (
          <button key={n.nodeId} onClick={() => toggleNode(n.nodeId)} style={{
            padding: '5px 12px', borderRadius: 3, fontSize: 10, fontFamily: T.font, fontWeight: 500,
            border: `1px solid ${allowed.includes(n.nodeId) ? T.accent + '55' : T.border}`,
            background: allowed.includes(n.nodeId) ? T.accentBg : T.bg1,
            color: allowed.includes(n.nodeId) ? T.accent : T.textDim,
            cursor: 'pointer', transition: 'all .12s ease',
          }}>
            {allowed.includes(n.nodeId) ? '\u2713 ' : ''}{n.displayName || short(n.nodeId)}
          </button>
        ))}
        {otherNodes.length === 0 && (
          <span style={{ fontSize: 11, color: T.textDim }}>No other nodes registered yet</span>
        )}
      </div>
      <HintBox>
        {nativeLease
          ? 'This signs a lease for the fixed isolated resource. Export also requires a fresh native supervisor challenge and a signed operator approval.'
          : 'The owner signs a time-bounded lease for the selected peers and loopback TCP resource. Each connector must negotiate a fresh WireGuard link for the new lease.'}
      </HintBox>
      {error && <div style={{ marginTop: 10, fontSize: 10, color: T.danger }}>{error}</div>}
      <ModalActions>
        <Btn variant="ghost" onClick={onClose}>Cancel</Btn>
        <Btn variant="primary" onClick={submit} disabled={loading || !svcId || !resource || !otherNodes.some(n => allowed.includes(n.nodeId)) || leaseMinutes < 1 || leaseMinutes > 1440}>
          {loading ? 'Submitting...' : '\u25C6 Expose Service'}
        </Btn>
      </ModalActions>
    </Modal>
  );
}
