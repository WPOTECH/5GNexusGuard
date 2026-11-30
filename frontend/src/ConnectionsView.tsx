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

type NativeObservation = {
  supervisor: string; outerIpsec: string; innerWireGuard: string; authorization: string;
  kernelGrant: string; ledgerLease: string; leaseExpiresAt: string | null;
};

const nativeLabels: Record<string, string> = {
  DISABLED: 'Disabled', UNAVAILABLE: 'Unavailable', STOPPED: 'Stopped', OBSERVED: 'Observed in last sample',
  STALE: 'Supervisor evidence expired', UNOBSERVED: 'No recent measurement', CHECK_FAILED: 'Check failed',
  UNKNOWN: 'Unknown', UNCONFIRMED: 'No current grant confirmed', CURRENT: 'Current signed lease',
  DENIED: 'Denied', EXPIRED: 'Expired', AUTHORIZED: 'Authorized by supervisor',
  PENDING_FRESH_APPROVAL: 'Waiting for signed approval', REVOKED: 'Revoked',
};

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
  const [native, setNative] = useState<NativeObservation | null>(null);
  const [runtimeError, setRuntimeError] = useState(false);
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
        const results = await Promise.allSettled([
          fetch(STATUS + '/native-exporter', { signal: controller.signal }).then(response => {
            if (!response.ok) throw new Error('Exporter status unavailable');
            return response.json() as Promise<ExporterStatus>;
          }),
          fetch(STATUS + '/native-runtime', { signal: controller.signal }).then(response => {
            if (!response.ok) throw new Error('Supervisor status unavailable');
            return response.json() as Promise<NativeObservation>;
          }),
        ]);
        if (controller.signal.aborted) return;
        const [exporterResult, runtimeResult] = results;
        setExporter(exporterResult.status === 'fulfilled' ? exporterResult.value : null);
        setExporterError(exporterResult.status === 'rejected');
        setNative(runtimeResult.status === 'fulfilled' ? runtimeResult.value : null);
        setRuntimeError(runtimeResult.status === 'rejected');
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
          <h2>DUAL_TUNNEL runtime</h2>
          <p role="status">Native supervisor · {runtimeError ? 'Status unavailable'
            : native ? nativeLabels[native.supervisor] ?? 'Unknown' : 'Reading status…'}</p>
          {native && <dl>
            <dt>Outer IPsec</dt><dd>{nativeLabels[native.outerIpsec] ?? 'Unknown'}</dd>
            <dt>Inner WireGuard</dt><dd>{nativeLabels[native.innerWireGuard] ?? 'Unknown'}</dd>
            <dt>Native authorization</dt><dd>{nativeLabels[native.authorization] ?? 'Unknown'}</dd>
            <dt>Kernel grant</dt><dd>{nativeLabels[native.kernelGrant] ?? 'Unknown'}</dd>
            <dt>Ledger lease</dt><dd>{nativeLabels[native.ledgerLease] ?? 'Unknown'}</dd>
            <dt>Ledger lease expires</dt><dd>{date(native.leaseExpiresAt)}</dd>
          </dl>}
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
