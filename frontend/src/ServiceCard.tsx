import React, { useState } from 'react';
import { T } from './theme';
import { Card, Badge, Btn, InfoRow } from './components';
import type { ServiceRecord } from './types';
import { short, ago } from './utils';

interface Props {
  svc: ServiceRecord;
  isMine: boolean;
  onConnect: (id: string) => void;
  onRevoke: (id: string) => void;
  canConnect: boolean;
  onReauthorize: () => void;
}

export function ServiceCard({ svc, isMine, onConnect, onRevoke, canConnect, onReauthorize }: Props) {
  const [confirmRevoke, setConfirmRevoke] = useState(false);
  const nativeLease = svc.policy?.accessMode === 'DUAL_TUNNEL';
  const expiry = svc.policy?.expiresAt;
  const current = svc.active && !!expiry && Date.parse(expiry) > Date.now();

  return (
    <Card style={{ borderLeft: `2px solid ${svc.active ? T.info : T.textDim}40` }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: 10 }}>
        <div>
          <div style={{ fontSize: 13, fontWeight: 600, color: T.textHi, fontFamily: T.display, marginBottom: 2 }}>
            {svc.serviceId}
          </div>
          <div style={{ fontSize: 10, color: T.textDim, fontFamily: T.font }}>
            {svc.protocol?.toUpperCase()} &middot; owner: {short(svc.ownerNodeId)}
          </div>
        </div>
        <Badge color={svc.active ? T.info : T.textDim}>
          {!svc.active ? 'REVOKED' : current ? 'CURRENT LEASE' : 'EXPIRED'}
        </Badge>
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 8, marginBottom: 10 }}>
        <InfoRow label="Connection mode" value={nativeLease ? 'DUAL_TUNNEL' : 'STANDARD'} />
        <InfoRow label="Local bind" value={svc.localBind} />
        <InfoRow label="Signed egress port" value={svc.assignedPort} />
        <InfoRow label="Allowed peers" value={svc.allowedNodes?.length || 0} />
        <InfoRow label="Lease issued" value={ago(svc.exposedAt)} />
        <InfoRow label="Lease expiry" value={expiry && new Date(expiry).toLocaleString()} />
      </div>

      {svc.allowedNodes?.length > 0 && (
        <div style={{ fontSize: 10, color: T.textDim, marginBottom: 8 }}>
          Peers: {svc.allowedNodes.map(n => short(n)).join(', ')}
        </div>
      )}

      <div style={{ display: 'flex', gap: 6, justifyContent: 'flex-end' }}>
        {!isMine && current && canConnect && !nativeLease && (
          <Btn small variant="primary" onClick={() => onConnect(svc.serviceId)}>
            Activate STANDARD
          </Btn>
        )}
        {isMine && <Btn small onClick={onReauthorize}>Issue new lease</Btn>}
        {isMine && current && (
          confirmRevoke ? (
            <>
              <Btn small variant="ghost" onClick={() => setConfirmRevoke(false)}>Cancel</Btn>
              <Btn small variant="danger" onClick={() => { onRevoke(svc.serviceId); setConfirmRevoke(false); }}>
                Confirm Revoke
              </Btn>
            </>
          ) : (
            <Btn small variant="danger" onClick={() => setConfirmRevoke(true)}>Revoke</Btn>
          )
        )}
      </div>
    </Card>
  );
}
