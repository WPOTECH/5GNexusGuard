import { useEffect, useState } from 'react';
import type { FormEvent } from 'react';
import { api } from './api';
import { Badge, Btn, Card, Empty, Input, SectionHeader } from './components';
import { T } from './theme';
import type { NodeRecord, PeerInfo, ServiceRecord } from './types';
import { ago, short } from './utils';

type Contact = { nodeId: string; publicKey: string; label: string; savedAt: string };
type Inventory = { nodes: NodeRecord[]; peers: PeerInfo[]; services: ServiceRecord[] };

const CONTACTS = '/api/security/peer-contacts';

async function contactRequest<T>(suffix = '', method = 'GET', contact?: object): Promise<T> {
  const response = await fetch(CONTACTS + suffix, {
    method,
    headers: method === 'GET' ? undefined : {
      'X-5GNexusGuard-Mesh': '1',
      ...(contact ? { 'Content-Type': 'application/json' } : {}),
    },
    body: contact ? JSON.stringify(contact) : undefined,
  });
  if (response.status === 401 || response.status === 403) {
    throw new Error('Connect over HTTPS with a client certificate assigned the mesh administrator role to manage saved contacts.');
  }
  if (!response.ok) {
    const body = await response.json().catch(() => null);
    throw new Error(body?.error ?? 'Peer contact operation failed.');
  }
  return response.json();
}

function serviceStatus(service: ServiceRecord) {
  if (!service.active) return 'Revoked';
  const expiry = service.policy?.expiresAt;
  if (expiry && Date.parse(expiry) <= Date.now()) return 'Expired';
  return 'Active ledger record';
}

export function PeersView({ self }: { self: string }) {
  const [inventory, setInventory] = useState<Inventory | null>(null);
  const [contacts, setContacts] = useState<Contact[] | null>(null);
  const [nodeId, setNodeId] = useState('');
  const [key, setKey] = useState('');
  const [label, setLabel] = useState('');
  const [filter, setFilter] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [inventoryError, setInventoryError] = useState(false);

  useEffect(() => {
    let stopped = false;
    let timer: number | undefined;
    async function refresh() {
      try {
        const [nodes, peers, services] = await Promise.all([
          api.listNodeInventory(), api.listPeers(), api.listServices(),
        ]);
        if (!stopped) {
          setInventory({ nodes, peers, services });
          setInventoryError(false);
        }
      } catch {
        if (!stopped) {
          setInventory(null);
          setInventoryError(true);
        }
      } finally {
        if (!stopped) timer = window.setTimeout(refresh, 5_000);
      }
    }
    refresh();
    contactRequest<Contact[]>().then(result => {
      if (!stopped) setContacts(result);
    }).catch(failure => {
      if (!stopped) setError(failure.message);
    });
    return () => { stopped = true; window.clearTimeout(timer); };
  }, []);

  async function save(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError('');
    try {
      const contact = await contactRequest<Contact>('', 'POST', {
        nodeId: nodeId.trim(), publicKey: key.trim(), label: label.trim(),
      });
      setContacts(current => [...(current ?? []), contact]);
      setNodeId(''); setKey(''); setLabel('');
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : 'Could not save the peer contact.');
    } finally {
      setBusy(false);
    }
  }

  async function remove(id: string) {
    if (!window.confirm('Remove this locally saved identity? Existing mesh registration and access records will remain in force.')) return;
    setBusy(true);
    setError('');
    try {
      await contactRequest('/' + encodeURIComponent(id), 'DELETE');
      setContacts(current => current?.filter(contact => contact.nodeId !== id) ?? []);
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : 'Could not remove the peer contact.');
    } finally {
      setBusy(false);
    }
  }

  const nodes = new Map((inventory?.nodes ?? []).map(node => [node.nodeId, node]));
  const peers = new Map((inventory?.peers ?? []).map(peer => [peer.nodeId, peer]));
  const saved = new Map((contacts ?? []).map(contact => [contact.nodeId, contact]));
  const ids = [...new Set([...nodes.keys(), ...peers.keys(), ...saved.keys()])]
    .filter(id => id !== self && [id, nodes.get(id)?.displayName, saved.get(id)?.label]
      .some(value => value?.toLowerCase().includes(filter.trim().toLowerCase())))
    .sort();

  return (
    <>
      <SectionHeader title="Peers" />
      <label>Filter by name or node ID<Input value={filter} onChange={e => setFilter(e.target.value)} /></label>
      <p style={{ color: T.textDim }}>Gossip reports unauthenticated discovery. Ledger registration and service access are shown separately.</p>
      {inventoryError && <p role="alert">Current mesh inventory is unavailable.</p>}
      {!inventory && !inventoryError && <p role="status">Loading mesh inventory…</p>}
      {inventory && !ids.length && <Empty text={filter ? 'No peers match this filter.' : 'No peers discovered or saved.'} />}
      <div style={{ display: 'grid', gap: 10 }}>
        {ids.map(id => {
          const node = nodes.get(id);
          const discovery = peers.get(id);
          const contact = saved.get(id);
          const associated = inventory?.services.filter(service =>
            service.ownerNodeId === id || service.allowedNodes?.includes(id)) ?? [];
          return (
            <Card key={id} style={{ overflowWrap: 'anywhere' }}>
              <h3>{contact?.label || node?.displayName || short(id)}</h3>
              <Badge color={node?.registered && node.active ? T.accent : T.warn}>
                {node?.registered ? (node.active ? 'Registered in ledger' : 'Deregistered') : 'No registration observed'}
              </Badge>
              <dl>
                <dt>Node ID</dt><dd><code>{id}</code></dd>
                {contact && <><dt>Saved Ed25519 public key</dt><dd><code>{contact.publicKey}</code></dd></>}
                {node?.registered && <>
                  <dt>Registered endpoints</dt><dd>{node.endpoints?.join(', ') || 'None recorded'}</dd>
                </>}
                {discovery && <>
                  <dt>Gossip address</dt><dd>{discovery.address} · UDP {discovery.port}</dd>
                  <dt>Gossip last seen</dt><dd>{ago(new Date(discovery.lastSeen).toISOString())}</dd>
                </>}
                {!discovery && <><dt>Gossip last seen</dt><dd>No current observation</dd></>}
                <dt>Associated services</dt>
                <dd>{associated.length ? <ul>{associated.map(s => (
                  <li key={s.serviceId}>{s.serviceId} · {s.ownerNodeId === id ? 'Owner' : 'Listed peer'} · {serviceStatus(s)}
                    {s.policy?.expiresAt && <> · Expires {new Date(s.policy.expiresAt).toLocaleString()}</>}
                  </li>
                ))}</ul> : 'No service association observed'}</dd>
              </dl>
              {contact && <Btn variant="danger" small disabled={busy} onClick={() => remove(id)}>Remove saved contact</Btn>}
            </Card>
          );
        })}
      </div>
      <div style={{ marginTop: 18 }}>
        <SectionHeader title="Save a peer identity" />
        {error && <p role="alert" style={{ color: T.danger }}>{error}</p>}
        {contacts && (
          <Card>
            <p>Confirm the Ed25519 public key with the peer through a separate trusted channel. Saving it creates a local contact.</p>
            <form onSubmit={save} style={{ display: 'grid', gap: 8 }}>
              <label>Peer node ID<Input required autoComplete="off" value={nodeId} onChange={e => setNodeId(e.target.value)} /></label>
              <label>Peer Ed25519 public key<Input required autoComplete="off" value={key} onChange={e => setKey(e.target.value)} /></label>
              <label>Contact label<Input maxLength={80} value={label} onChange={e => setLabel(e.target.value)} /></label>
              <Btn type="submit" variant="primary" disabled={busy}>Save peer identity</Btn>
            </form>
          </Card>
        )}
      </div>
    </>
  );
}
