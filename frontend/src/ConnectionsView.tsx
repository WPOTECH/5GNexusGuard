import { useEffect, useState } from 'react';
import { Badge, Btn, Card, Empty, SectionHeader, Select } from './components';
import { T } from './theme';

type Observation = {
  id: string; serviceId: string; peerNodeId: string; interfaceName: string; role: string;
  localAddress: string; peerAddress: string; localPort: number; configuredState: string;
  ledgerAccess: 'UNKNOWN' | 'REVOKED' | 'EXPIRED' | 'LISTED' | 'NOT_LISTED'; expiresAt: string | null;
  kernelGuard: 'REMOTE_OWNER' | 'OBSERVED' | 'UNAVAILABLE';
  wireGuard: {
    status: 'UNAVAILABLE' | 'NO_HANDSHAKE' | 'HANDSHAKE_OBSERVED';
    peerPublicKey: string | null; endpoint: string | null; allowedIps: string | null;
    lastHandshake: string | null; receivedBytes: string | null; sentBytes: string | null; observedAt: string;
  };
};

type ExporterStatus = { state: string; serviceId: string | null; peerNodeId: string | null };

const exporterLabels: Record<string, string> = {
  DISABLED: 'Disabled', WAITING_FOR_APPROVAL: 'Waiting for signed approval',
  APPROVAL_EXPORTED: 'Last approval exported', APPROVAL_DENIED: 'Last approval denied',
  UNAVAILABLE: 'Exporter unavailable',
};

const STATUS = '/api/security/tunnel-observations';
const admission = { UNKNOWN: 'Unknown', REVOKED: 'Service revoked', EXPIRED: 'Expired', LISTED: 'Listed in ledger', NOT_LISTED: 'Peer absent from ledger access list' };

function date(value: string | null) {
  return value ? new Date(value).toLocaleString() : 'None observed';
}

export function ConnectionsView() {
  const [mode, setMode] = useState('STANDARD');
  const [exporter, setExporter] = useState<ExporterStatus | null>(null);
  const [exporterError, setExporterError] = useState(false);
  const [rows, setRows] = useState<Observation[] | null>(null);
  const [loadError, setLoadError] = useState('');
  const [actionError, setActionError] = useState('');
  const [busy, setBusy] = useState(false);
  const [refresh, setRefresh] = useState(0);

  useEffect(() => {
    if (mode !== 'STANDARD') return;
    const controller = new AbortController();
    let timer: number | undefined;
    async function poll() {
      try {
        const response = await fetch(STATUS, { signal: controller.signal });
        if (!response.ok) {
          throw new Error(response.status === 401 || response.status === 403
            ? 'Connect with a mesh administrator client certificate to inspect local WireGuard tunnels.'
            : 'Unable to read tunnel observations.');
        }
        const inventory: Observation[] = await response.json();
        if (controller.signal.aborted) return;
        setRows(inventory);
        setLoadError('');
      } catch (failure) {
        if (!controller.signal.aborted) {
          setRows(null);
          setLoadError(failure instanceof Error ? failure.message : 'Unable to read tunnel observations.');
        }
      } finally {
        if (!controller.signal.aborted) timer = window.setTimeout(poll, 5_000);
      }
    }
    poll();
    return () => { controller.abort(); window.clearTimeout(timer); };
  }, [mode, refresh]);

  useEffect(() => {
    if (mode !== 'DUAL_TUNNEL') return;
    const controller = new AbortController();
    let timer: number | undefined;
    async function poll() {
      try {
        const response = await fetch(STATUS + '/native-exporter', { signal: controller.signal });
        if (!response.ok) throw new Error('Exporter status unavailable');
        const result: ExporterStatus = await response.json();
        if (controller.signal.aborted) return;
        setExporter(result);
        setExporterError(false);
      } catch {
        if (!controller.signal.aborted) {
          setExporter(null);
          setExporterError(true);
        }
      } finally {
        if (!controller.signal.aborted) timer = window.setTimeout(poll, 5_000);
      }
    }
    poll();
    return () => { controller.abort(); window.clearTimeout(timer); };
  }, [mode]);

  async function disconnect(row: Observation) {
    if (!window.confirm(`Disconnect ${row.serviceId} on this node? Its signed service policy stays in force.`)) return;
    setBusy(true);
    setActionError('');
    try {
      const response = await fetch(STATUS + '/disconnect', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-5GNexusGuard-Mesh': '1' },
        body: JSON.stringify({ id: row.id }),
      });
      if (!response.ok) {
        const body = await response.json().catch(() => null);
        throw new Error(body?.error ?? 'Disconnect failed.');
      }
      setRows(current => current?.filter(tunnel => tunnel.id !== row.id) ?? null);
      setRefresh(value => value + 1);
    } catch (failure) {
      setActionError(failure instanceof Error ? failure.message : 'Disconnect failed.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <SectionHeader title="Tunnels">
        <Select aria-label="Connection mode" value={mode} onChange={e => setMode(e.target.value)}>
          <option value="STANDARD">STANDARD · WireGuard</option>
          <option value="DUAL_TUNNEL">DUAL_TUNNEL · IPsec + WireGuard</option>
        </Select>
      </SectionHeader>
      {mode === 'DUAL_TUNNEL' ? (
        <Card>
          <h2>DUAL_TUNNEL administration unavailable</h2>
          <p>This application has no connected native supervisor for IKE, CHILD_SA, inner WireGuard or kernel enforcement status.</p>
          <p role="status">Native authorization exporter · {exporterError ? 'Status unavailable'
            : exporter ? exporterLabels[exporter.state] ?? 'Unknown' : 'Reading status…'}</p>
          {exporter?.serviceId && <p>Exporter service · <code>{exporter.serviceId}</code></p>}
          {exporter?.peerNodeId && <p>Exporter peer · <code>{exporter.peerNodeId}</code></p>}
          <p>Managed HTTPS certificates are scoped to the application listener.</p>
        </Card>
      ) : (
        <>
          <p style={{ color: T.textDim }}>This page shows local interfaces and ledger access separately. WireGuard handshake evidence does not establish protected application delivery.</p>
          {loadError && <p role="alert">{loadError}</p>}
          {actionError && <p role="alert" style={{ color: T.danger }}>{actionError}</p>}
          {!rows && !loadError && <p role="status">Reading WireGuard observations…</p>}
          {rows?.length === 0 && <Empty text="No STANDARD tunnels are tracked by this application instance." />}
          <div style={{ display: 'grid', gap: 10 }}>
            {rows?.map(row => (
              <Card key={row.id} style={{ overflowWrap: 'anywhere' }}>
                <h3>{row.serviceId} · {row.role}</h3>
                <Badge color={row.wireGuard.status === 'HANDSHAKE_OBSERVED' ? T.accent : T.warn}>
                  {row.wireGuard.status === 'HANDSHAKE_OBSERVED' ? 'Handshake observed'
                    : row.wireGuard.status === 'NO_HANDSHAKE' ? 'No handshake observed' : 'Kernel observation unavailable'}
                </Badge>
                <dl>
                  <dt>Application state</dt><dd>{row.configuredState}</dd>
                  <dt>Interface and local address</dt><dd>{row.interfaceName} · {row.localAddress}</dd>
                  {row.peerAddress && <><dt>Negotiated peer address</dt><dd>{row.peerAddress}</dd></>}
                  <dt>Peer node</dt><dd><code>{row.peerNodeId}</code></dd>
                  <dt>WireGuard peer key</dt><dd><code>{row.wireGuard.peerPublicKey ?? 'Unavailable'}</code></dd>
                  <dt>Peer endpoint</dt><dd>{row.wireGuard.endpoint ?? 'Unavailable'}</dd>
                  <dt>Allowed IPs</dt><dd>{row.wireGuard.allowedIps ?? 'Unavailable'}</dd>
                  <dt>Latest successful handshake</dt><dd>{date(row.wireGuard.lastHandshake)}</dd>
                  <dt>Transfer bytes</dt><dd>{row.wireGuard.receivedBytes ?? '—'} received · {row.wireGuard.sentBytes ?? '—'} sent</dd>
                  <dt>Ledger access</dt><dd>{admission[row.ledgerAccess]}</dd>
                  <dt>Ledger access expiry</dt><dd>{row.expiresAt ? date(row.expiresAt) : 'None recorded'}</dd>
                  <dt>STANDARD kernel guard</dt><dd>{row.kernelGuard === 'OBSERVED' ? 'Scoped nftables guard observed'
                    : row.kernelGuard === 'REMOTE_OWNER' ? 'Inspect the owner node' : 'Unavailable'}</dd>
                  {row.localPort > 0 && <><dt>Local proxy address</dt><dd>127.0.0.1:{row.localPort}</dd></>}
                </dl>
                <Btn variant="danger" small disabled={busy || row.wireGuard.status === 'UNAVAILABLE'}
                  onClick={() => disconnect(row)}>Disconnect local tunnel</Btn>
              </Card>
            ))}
          </div>
        </>
      )}
    </>
  );
}
