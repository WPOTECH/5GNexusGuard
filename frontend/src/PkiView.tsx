import { useEffect, useState } from 'react';
import type { FormEvent } from 'react';
import { Btn, Card, Input, SectionHeader, Select } from './components';
import { T } from './theme';

type Ca = {
  endpoint: string; mount: string; role: string; anchors: string; autoRenew: boolean; renewalHours: number;
};
type Certificate = {
  subject: string; issuer: string; serial: string; fingerprint: string;
  notBefore: string; notAfter: string; state: string; source: 'VAULT' | 'EXTERNAL';
  chain: string; reason: string | null; revokedAt: string | null;
};
type History = { at: string; operation: string; outcome: string; detail: string };
type Inventory = {
  serviceDns: string; nodeId: string; configuration: Ca | null; certificate: Certificate | null;
  csr: string | null; history: History[]; retryAt: string | null;
};

const EMPTY_CA: Ca = { endpoint: '', mount: 'pki', role: '', anchors: '', autoRenew: false, renewalHours: 720 };
const textArea = {
  display: 'block', width: '100%', minHeight: 100, resize: 'vertical' as const,
  background: T.bg1, color: T.text, border: `1px solid ${T.border}`, borderRadius: 4, padding: 8,
};

function displayTime(instant: string) {
  return `${new Date(instant).toLocaleString(undefined, { timeZone: 'UTC' })} UTC`;
}

async function pkiRequest(path = '', method = 'GET', payload?: unknown, signal?: AbortSignal): Promise<Inventory> {
  const response = await fetch('/api/security/pki' + path, {
    method, signal,
    headers: method === 'GET' ? undefined : {
      'X-5GNexusGuard-PKI': '1',
      ...(payload == null ? {} : { 'Content-Type': 'application/json' }),
    },
    body: payload == null ? undefined : JSON.stringify(payload),
  });
  if (response.status === 401 || response.status === 403) {
    throw new Error('Connect over HTTPS with a client certificate assigned the PKI administrator role.');
  }
  if (!response.ok) {
    const failure = await response.json().catch(() => null);
    throw new Error(failure?.error ?? 'Certificate administration is unavailable.');
  }
  return response.json();
}

export function PkiView() {
  const [view, setView] = useState<Inventory | null>(null);
  const [ca, setCa] = useState<Ca>(EMPTY_CA);
  const [chain, setChain] = useState('');
  const [reason, setReason] = useState('unspecified');
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');

  useEffect(() => {
    const controller = new AbortController();
    pkiRequest('', 'GET', undefined, controller.signal).then(result => {
      setView(result);
      setCa(result.configuration ?? EMPTY_CA);
    }).catch(failure => {
      if (!controller.signal.aborted) setError(failure.message);
    });
    return () => controller.abort();
  }, []);

  async function execute(path: string, method = 'POST', payload?: unknown) {
    setBusy(true);
    setMessage('');
    setError('');
    try {
      const result = await pkiRequest(path, method, payload);
      setView(result);
      const latest = result.history[0];
      if (method === 'GET') setMessage('Inventory refreshed.');
      else if (latest?.outcome === 'FAILED') setError(latest.detail);
      else if (latest) {
        setMessage(latest.detail);
        if (path === '/import') setChain('');
      }
      if (path === '/ca' && result.configuration) setCa(result.configuration);
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : 'Certificate operation failed.');
    } finally {
      setBusy(false);
    }
  }

  function submitCa(event: FormEvent) {
    event.preventDefault();
    void execute('/ca', 'PUT', ca);
  }

  const certificate = view?.certificate;
  const configured = view?.configuration;
  const canEnroll = !certificate || certificate.state === 'REVOKED';
  const pendingRevoke = certificate?.state === 'REVOCATION_PENDING';

  return (
    <div style={{ marginTop: 24 }}>
      <SectionHeader title="Certificate administration">
        <Btn small disabled={busy} onClick={() => execute('', 'GET')}>Refresh</Btn>
      </SectionHeader>
      {error && <p role="alert" style={{ color: T.danger }}>{error}</p>}
      {message && <p role="status">{message}</p>}
      {!view && !error && <p role="status">Loading certificate administration…</p>}
      {view && (
        <div style={{ display: 'grid', gap: 12 }}>
          <Card>
            <h2>Managed HTTPS certificate</h2>
            <p>{view.serviceDns} on node <code style={{ overflowWrap: 'anywhere' }}>{view.nodeId}</code></p>
            {certificate ? (
              <>
                <dl style={{ overflowWrap: 'anywhere' }}>
                  <dt>Status</dt><dd>{certificate.state.replace(/_/g, ' ')} · {certificate.source}</dd>
                  <dt>Subject</dt><dd>{certificate.subject}</dd>
                  <dt>Issuer</dt><dd>{certificate.issuer}</dd>
                  <dt>Serial</dt><dd>{certificate.serial}</dd>
                  <dt>SHA-256 fingerprint</dt><dd>{certificate.fingerprint}</dd>
                  <dt>Validity</dt><dd>{displayTime(certificate.notBefore)} – {displayTime(certificate.notAfter)}</dd>
                  {certificate.reason && <><dt>Local revocation reason</dt><dd>{certificate.reason}</dd></>}
                  {certificate.revokedAt && <><dt>CA revocation time</dt><dd>{displayTime(certificate.revokedAt)}</dd></>}
                  {view.retryAt && <><dt>Next eligible renewal attempt</dt><dd>{displayTime(view.retryAt)}</dd></>}
                </dl>
                <details>
                  <summary>Inspect certificate chain</summary>
                  <textarea aria-label="Certificate chain in PEM format" readOnly value={certificate.chain} style={textArea} />
                </details>
              </>
            ) : <p>No managed certificate installed. The listener uses its deployment certificate.</p>}
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, marginTop: 12 }}>
              <Btn variant="primary" disabled={busy || !configured?.endpoint || !canEnroll} onClick={() => execute('/enroll')}>Enroll with Vault</Btn>
              {certificate?.source === 'VAULT' && (
                <>
                  <Btn disabled={busy || pendingRevoke || certificate.state === 'REVOKED'} onClick={() => execute('/renew')}>Renew now</Btn>
                  <Btn disabled={busy} onClick={() => execute('/verify')}>Check CA status</Btn>
                  {certificate.state !== 'REVOKED' && (
                    <>
                      <Select aria-label="Revocation reason" value={reason} onChange={e => setReason(e.target.value)}>
                        {['unspecified', 'key compromise', 'superseded', 'cessation of operation'].map(value =>
                          <option key={value}>{value}</option>
                        )}
                      </Select>
                      <Btn variant="danger" disabled={busy} onClick={() => {
                        if (window.confirm('Deactivate this HTTPS credential and request revocation at Vault? The listener will use its deployment certificate.')) {
                          void execute('/revoke', 'POST', { fingerprint: certificate.fingerprint, reason });
                        }
                      }}>{pendingRevoke ? 'Retry CA revocation' : 'Revoke certificate'}</Btn>
                    </>
                  )}
                </>
              )}
            </div>
          </Card>
          <Card>
            <h2>Certificate authority</h2>
            <form onSubmit={submitCa} style={{ display: 'grid', gap: 8 }}>
              <label>Vault HTTPS origin
                <Input type="url" value={ca.endpoint} onChange={e => setCa({ ...ca, endpoint: e.target.value })} />
              </label>
              <label>Vault PKI mount
                <Input value={ca.mount} onChange={e => setCa({ ...ca, mount: e.target.value })} />
              </label>
              <label>Vault signing role
                <Input value={ca.role} onChange={e => setCa({ ...ca, role: e.target.value })} />
              </label>
              <label>Issuing CA trust anchors in PEM format
                <textarea required value={ca.anchors} onChange={e => setCa({ ...ca, anchors: e.target.value })} style={textArea} />
              </label>
              <label>
                <input type="checkbox" checked={ca.autoRenew} onChange={e => setCa({ ...ca, autoRenew: e.target.checked })} />
                Automatically renew Vault certificates
              </label>
              <label>Renewal threshold in hours
                <Input type="number" min={1} max={2160} required value={ca.renewalHours}
                  onChange={e => setCa({ ...ca, renewalHours: Number(e.target.value) })} />
              </label>
              <div style={{ display: 'flex', gap: 8 }}>
                <Btn type="submit" variant="primary" disabled={busy}>Save CA settings</Btn>
                <Btn disabled={busy || !configured?.endpoint} onClick={() => execute('/check')}>Check Vault connectivity</Btn>
              </div>
            </form>
          </Card>
          <Card>
            <h2>Externally issued certificate</h2>
            <Btn disabled={busy || !configured || pendingRevoke} onClick={() => {
              if (!view.csr || window.confirm('Replace the pending request? A certificate issued for that request can no longer be imported.')) {
                void execute('/csr');
              }
            }}>Generate local CSR</Btn>
            {view.csr && (
              <div style={{ display: 'grid', gap: 8, marginTop: 8 }}>
                <label>Public certificate signing request
                  <textarea readOnly value={view.csr} style={textArea} />
                </label>
                <label>Issued certificate and chain in PEM format
                  <textarea value={chain} onChange={e => setChain(e.target.value)} style={textArea} />
                </label>
                <Btn disabled={busy || !chain.trim() || pendingRevoke} onClick={() => {
                  if (!certificate || window.confirm('Replace the current HTTPS credential with this certificate chain?')) {
                    void execute('/import', 'POST', { chain });
                  }
                }}>Validate and install chain</Btn>
              </div>
            )}
          </Card>
          <Card>
            <h2>Certificate operation history</h2>
            {view.history.length === 0 ? <p>No certificate operations recorded.</p> : (
              <ol>
                {view.history.map((entry, index) => (
                  <li key={`${entry.at}-${index}`} style={{ marginBottom: 8 }}>
                    <strong>{entry.operation} · {entry.outcome}</strong>
                    <div>{displayTime(entry.at)}</div>
                    <div>{entry.detail}</div>
                  </li>
                ))}
              </ol>
            )}
          </Card>
        </div>
      )}
    </div>
  );
}
