import { useEffect, useState } from 'react';
import { api } from './api';
import { PkiView } from './PkiView';
import { Badge, Card, Empty, Input, SectionHeader } from './components';
import { T } from './theme';
import type { CertificateStatus, LocalIdentity } from './types';

const certificateStates: Record<CertificateStatus['state'], { label: string; color: string }> = {
  VALID: { label: 'Within validity period', color: T.accent },
  RENEWAL_DUE: { label: 'Expires within 30 days', color: T.warn },
  EXPIRED: { label: 'Expired', color: T.danger },
  NOT_YET_VALID: { label: 'Not yet valid', color: T.warn },
  UNAVAILABLE: { label: 'Unavailable', color: T.danger },
};

const utc = new Intl.DateTimeFormat(undefined, {
  dateStyle: 'medium', timeStyle: 'short', timeZone: 'UTC',
});

export function SecurityView() {
  const [snapshot, setSnapshot] = useState<{
    identity: LocalIdentity | null;
    certificates: CertificateStatus[] | null;
  } | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    let timer: number | undefined;

    async function refresh() {
      const [identity, certificates] = await Promise.allSettled([
        api.getIdentity(controller.signal),
        api.getCertificateStatus(controller.signal),
      ]);
      if (controller.signal.aborted) return;
      setSnapshot({
        identity: identity.status === 'fulfilled' ? identity.value : null,
        certificates: certificates.status === 'fulfilled' ? certificates.value : null,
      });
      timer = window.setTimeout(refresh, 30_000);
    }

    refresh();
    return () => {
      controller.abort();
      window.clearTimeout(timer);
    };
  }, []);

  return (
    <>
      <SectionHeader title="Local node identity" />
      {!snapshot ? <p role="status">Loading identity…</p>
        : snapshot.identity ? (
          <Card style={{ display: 'grid', gap: 12 }}>
            <label>
              Node ID
              <Input readOnly value={snapshot.identity.nodeId} onFocus={e => e.currentTarget.select()} />
            </label>
            <label>
              Ed25519 public key
              <Input readOnly value={snapshot.identity.publicKey} onFocus={e => e.currentTarget.select()} />
            </label>
          </Card>
        ) : <p role="status">Local node identity is unavailable.</p>}

      <div style={{ marginTop: 24 }}>
        <SectionHeader title="Certificate validity" />
        <p style={{ color: T.textDim }}>
          Configured certificates are checked every 30 seconds while this view is open. Status reflects X.509 validity dates.
        </p>
        {!snapshot ? <p role="status">Checking certificate validity…</p>
          : snapshot.certificates === null ? <p role="status">Certificate status is unavailable.</p>
          : snapshot.certificates.length === 0 ? <Empty text="No certificates configured for monitoring." />
          : (
            <div style={{ display: 'grid', gap: 8 }}>
              {snapshot.certificates.map(({ label, state, notBefore, notAfter }, index) => (
                <Card key={`${label}-${index}`}>
                  <div style={{ display: 'flex', flexWrap: 'wrap', justifyContent: 'space-between', gap: 8 }}>
                    <strong>{label}</strong>
                    <Badge color={certificateStates[state].color}>{certificateStates[state].label}</Badge>
                  </div>
                  {notBefore && notAfter && (
                    <p style={{ marginBottom: 0, color: T.textDim }}>
                      {utc.format(new Date(notBefore))} – {utc.format(new Date(notAfter))} UTC
                    </p>
                  )}
                </Card>
              ))}
            </div>
          )}
      </div>
      <PkiView />
    </>
  );
}
