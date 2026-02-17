import React, { useState } from 'react';

interface DecodedToken {
  header: { alg: string; typ: string; kid: string };
  claims: {
    iss: string; sub: string; aud: string[]; exp: number; nbf: number; iat: number;
    jti: string; task_id: string; tool_scope: string[];
    delegation_chain: { delegator: string; delegate: string; scopes_granted: string[]; timestamp: string }[];
    max_ttl: number; trust_domain: string; tbit_version: string;
  };
  signatureValid: boolean;
}

const sampleToken: DecodedToken = {
  header: { alg: 'EdDSA', typ: 'JWT', kid: 'a1b2c3d4e5f6g7h8' },
  claims: {
    iss: 'spiffe://sigil.mesh/agent/issuer/primary',
    sub: 'spiffe://sigil.mesh/agent/coder/inst-001',
    aud: ['spiffe://sigil.mesh/agent/reviewer/inst-003'],
    exp: Math.floor(Date.now() / 1000) + 240,
    nbf: Math.floor(Date.now() / 1000) - 60,
    iat: Math.floor(Date.now() / 1000) - 60,
    jti: 'f47ac10b-58cc-4372-a567-0e02b2c3d479',
    task_id: 'task-build-auth-module',
    tool_scope: ['code.read', 'code.write', 'code.test'],
    delegation_chain: [
      { delegator: 'spiffe://sigil.mesh/agent/issuer/primary', delegate: 'spiffe://sigil.mesh/agent/orchestrator/root', scopes_granted: ['code.*', 'network.*'], timestamp: '2026-02-16T10:00:00Z' },
      { delegator: 'spiffe://sigil.mesh/agent/orchestrator/root', delegate: 'spiffe://sigil.mesh/agent/coder/inst-001', scopes_granted: ['code.read', 'code.write', 'code.test'], timestamp: '2026-02-16T10:01:00Z' },
    ],
    max_ttl: 300,
    trust_domain: 'sigil.mesh',
    tbit_version: '1.0',
  },
  signatureValid: true,
};

const TokenInspector: React.FC = () => {
  const [rawToken, setRawToken] = useState('eyJhbGciOiJFZERTQSIsInR5cCI6IkpXVCIsImtpZCI6ImExYjJjM2Q0ZTVmNmc3aDgifQ...');
  const [decoded] = useState<DecodedToken>(sampleToken);

  const ttlRemaining = decoded.claims.exp - Math.floor(Date.now() / 1000);
  const ttlPercent = Math.max(0, Math.min(100, (ttlRemaining / decoded.claims.max_ttl) * 100));

  const fieldStyle: React.CSSProperties = {
    marginBottom: 12,
  };
  const labelStyle: React.CSSProperties = {
    display: 'block', fontSize: 10, color: '#64748b', marginBottom: 3,
    textTransform: 'uppercase', letterSpacing: '0.08em', fontWeight: 600,
  };
  const valueStyle: React.CSSProperties = {
    fontSize: 13, color: '#e2e8f0', wordBreak: 'break-all',
  };
  const codeStyle: React.CSSProperties = {
    ...valueStyle, fontFamily: 'monospace', color: '#3b82f6',
    background: '#0f172a', padding: '6px 10px', borderRadius: 6, display: 'block',
  };

  return (
    <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 24 }}>
      {/* Left: Token Input & Header */}
      <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
        {/* Raw Token Input */}
        <div style={{
          background: '#111827', borderRadius: 12, border: '1px solid #1e293b',
        }}>
          <div style={{ padding: '12px 16px', borderBottom: '1px solid #1e293b' }}>
            <h3 style={{ margin: 0, fontSize: 14, fontWeight: 600 }}>TBIT Token</h3>
          </div>
          <div style={{ padding: 16 }}>
            <textarea
              value={rawToken}
              onChange={e => setRawToken(e.target.value)}
              placeholder="Paste a TBIT JWT token here..."
              style={{
                width: '100%', minHeight: 80, background: '#0f172a', color: '#e2e8f0',
                border: '1px solid #1e293b', borderRadius: 8, padding: 12, fontSize: 12,
                fontFamily: 'monospace', resize: 'vertical', boxSizing: 'border-box',
              }}
            />

            {/* Verification Badge */}
            <div style={{
              marginTop: 12, display: 'flex', alignItems: 'center', gap: 8,
              padding: '8px 12px', borderRadius: 8,
              background: decoded.signatureValid ? 'rgba(16, 185, 129, 0.1)' : 'rgba(239, 68, 68, 0.1)',
              border: `1px solid ${decoded.signatureValid ? 'rgba(16, 185, 129, 0.3)' : 'rgba(239, 68, 68, 0.3)'}`,
            }}>
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke={decoded.signatureValid ? '#10b981' : '#ef4444'} strokeWidth="2">
                <path d={decoded.signatureValid ? 'M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z' : 'M10 14l2-2m0 0l2-2m-2 2l-2-2m2 2l2 2m7-2a9 9 0 11-18 0 9 9 0 0118 0z'} />
              </svg>
              <span style={{ fontSize: 13, fontWeight: 500, color: decoded.signatureValid ? '#10b981' : '#ef4444' }}>
                Ed25519 Signature {decoded.signatureValid ? 'Valid' : 'Invalid'}
              </span>
            </div>
          </div>
        </div>

        {/* Header */}
        <div style={{
          background: '#111827', borderRadius: 12, border: '1px solid #1e293b',
        }}>
          <div style={{ padding: '12px 16px', borderBottom: '1px solid #1e293b' }}>
            <h3 style={{ margin: 0, fontSize: 14, fontWeight: 600 }}>JWT Header</h3>
          </div>
          <div style={{ padding: 16 }}>
            <pre style={{
              margin: 0, background: '#0f172a', padding: 12, borderRadius: 8,
              fontSize: 12, color: '#e2e8f0', fontFamily: 'monospace', overflow: 'auto',
            }}>
{JSON.stringify(decoded.header, null, 2)}
            </pre>
          </div>
        </div>

        {/* TTL Indicator */}
        <div style={{
          background: '#111827', borderRadius: 12, border: '1px solid #1e293b', padding: 16,
        }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 8 }}>
            <span style={{ fontSize: 12, color: '#64748b' }}>Time to Live</span>
            <span style={{ fontSize: 14, fontWeight: 700, color: ttlPercent > 30 ? '#10b981' : ttlPercent > 10 ? '#f59e0b' : '#ef4444' }}>
              {ttlRemaining}s / {decoded.claims.max_ttl}s
            </span>
          </div>
          <div style={{ width: '100%', height: 8, background: '#1e293b', borderRadius: 4, overflow: 'hidden' }}>
            <div style={{
              width: `${ttlPercent}%`, height: '100%', borderRadius: 4,
              background: ttlPercent > 30 ? '#10b981' : ttlPercent > 10 ? '#f59e0b' : '#ef4444',
              transition: 'width 1s ease',
            }} />
          </div>
        </div>
      </div>

      {/* Right: Claims & Delegation Chain */}
      <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
        {/* Standard Claims */}
        <div style={{
          background: '#111827', borderRadius: 12, border: '1px solid #1e293b',
        }}>
          <div style={{ padding: '12px 16px', borderBottom: '1px solid #1e293b' }}>
            <h3 style={{ margin: 0, fontSize: 14, fontWeight: 600 }}>TBIT Claims</h3>
          </div>
          <div style={{ padding: 16 }}>
            <div style={fieldStyle}>
              <label style={labelStyle}>Task ID</label>
              <span style={{ ...valueStyle, color: '#f59e0b', fontWeight: 600 }}>{decoded.claims.task_id}</span>
            </div>
            <div style={fieldStyle}>
              <label style={labelStyle}>Subject (Agent)</label>
              <code style={codeStyle}>{decoded.claims.sub}</code>
            </div>
            <div style={fieldStyle}>
              <label style={labelStyle}>Issuer</label>
              <code style={codeStyle}>{decoded.claims.iss}</code>
            </div>
            <div style={fieldStyle}>
              <label style={labelStyle}>JWT ID</label>
              <code style={{ ...codeStyle, fontSize: 11 }}>{decoded.claims.jti}</code>
            </div>
            <div style={fieldStyle}>
              <label style={labelStyle}>Trust Domain</label>
              <span style={valueStyle}>{decoded.claims.trust_domain}</span>
            </div>

            {/* Tool Scope */}
            <div style={fieldStyle}>
              <label style={labelStyle}>Tool Scope</label>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, marginTop: 4 }}>
                {decoded.claims.tool_scope.map(scope => (
                  <span key={scope} style={{
                    padding: '3px 10px', borderRadius: 12, fontSize: 11,
                    background: 'rgba(16, 185, 129, 0.15)', color: '#34d399',
                    border: '1px solid rgba(16, 185, 129, 0.3)',
                  }}>
                    {scope}
                  </span>
                ))}
              </div>
            </div>
          </div>
        </div>

        {/* Delegation Chain */}
        <div style={{
          background: '#111827', borderRadius: 12, border: '1px solid #1e293b',
        }}>
          <div style={{ padding: '12px 16px', borderBottom: '1px solid #1e293b' }}>
            <h3 style={{ margin: 0, fontSize: 14, fontWeight: 600 }}>
              Delegation Chain ({decoded.claims.delegation_chain.length} hops)
            </h3>
          </div>
          <div style={{ padding: 16 }}>
            {decoded.claims.delegation_chain.map((entry, i) => (
              <div key={i} style={{
                marginBottom: i < decoded.claims.delegation_chain.length - 1 ? 16 : 0,
                paddingBottom: i < decoded.claims.delegation_chain.length - 1 ? 16 : 0,
                borderBottom: i < decoded.claims.delegation_chain.length - 1 ? '1px solid #1e293b' : 'none',
              }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 8 }}>
                  <span style={{
                    width: 22, height: 22, borderRadius: '50%', background: '#3b82f6',
                    display: 'flex', alignItems: 'center', justifyContent: 'center',
                    fontSize: 11, fontWeight: 'bold', color: 'white',
                  }}>{i + 1}</span>
                  <span style={{ fontSize: 12, color: '#94a3b8' }}>
                    {new Date(entry.timestamp).toLocaleTimeString()}
                  </span>
                </div>
                <div style={{ marginLeft: 30 }}>
                  <div style={{ fontSize: 11, color: '#64748b', marginBottom: 2 }}>From:</div>
                  <code style={{ fontSize: 11, color: '#60a5fa', display: 'block', marginBottom: 6 }}>
                    {entry.delegator.split('/').slice(-2).join('/')}
                  </code>
                  <div style={{ fontSize: 11, color: '#64748b', marginBottom: 2 }}>To:</div>
                  <code style={{ fontSize: 11, color: '#34d399', display: 'block', marginBottom: 6 }}>
                    {entry.delegate.split('/').slice(-2).join('/')}
                  </code>
                  <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap' }}>
                    {entry.scopes_granted.map(s => (
                      <span key={s} style={{
                        padding: '2px 8px', borderRadius: 8, fontSize: 10,
                        background: 'rgba(100, 116, 139, 0.2)', color: '#94a3b8',
                      }}>{s}</span>
                    ))}
                  </div>
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
};

export default TokenInspector;
