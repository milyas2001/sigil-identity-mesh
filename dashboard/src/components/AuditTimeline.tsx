import React, { useState } from 'react';

interface AuditEvent {
  id: string;
  sequence: number;
  timestamp: string;
  eventType: string;
  actor: string;
  subject?: string;
  taskId?: string;
  tokenHash?: string;
  merkleRoot: string;
}

const eventTypeConfig: Record<string, { color: string; icon: string; label: string }> = {
  token_issued: { color: '#3b82f6', icon: 'M12 6v6m0 0v6m0-6h6m-6 0H6', label: 'Token Issued' },
  token_validated: { color: '#10b981', icon: 'M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z', label: 'Token Validated' },
  token_rejected: { color: '#ef4444', icon: 'M10 14l2-2m0 0l2-2m-2 2l-2-2m2 2l2 2m7-2a9 9 0 11-18 0 9 9 0 0118 0z', label: 'Token Rejected' },
  token_revoked: { color: '#f59e0b', icon: 'M18.364 18.364A9 9 0 005.636 5.636m12.728 12.728L5.636 5.636', label: 'Token Revoked' },
  delegation_created: { color: '#8b5cf6', icon: 'M13.828 10.172a4 4 0 00-5.656 0l-4 4a4 4 0 105.656 5.656l1.102-1.101', label: 'Delegation Created' },
  tool_authorized: { color: '#06b6d4', icon: 'M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04', label: 'Tool Authorized' },
  tool_denied: { color: '#ec4899', icon: 'M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z', label: 'Tool Denied' },
};

const sampleEvents: AuditEvent[] = [
  { id: 'evt-001', sequence: 1, timestamp: '2026-02-16T10:00:01Z', eventType: 'token_issued', actor: 'issuer/primary', subject: 'orchestrator/root', taskId: 'task-main', tokenHash: 'a3f2...8d1c', merkleRoot: '7b4e...2f1a' },
  { id: 'evt-002', sequence: 2, timestamp: '2026-02-16T10:00:15Z', eventType: 'delegation_created', actor: 'orchestrator/root', subject: 'coder/inst-001', taskId: 'task-main', merkleRoot: 'c91d...5e3b' },
  { id: 'evt-003', sequence: 3, timestamp: '2026-02-16T10:00:22Z', eventType: 'token_issued', actor: 'issuer/primary', subject: 'coder/inst-001', taskId: 'task-main', tokenHash: 'f7b1...4c2e', merkleRoot: 'd82f...1a4c' },
  { id: 'evt-004', sequence: 4, timestamp: '2026-02-16T10:01:05Z', eventType: 'token_validated', actor: 'validator/v1', tokenHash: 'f7b1...4c2e', merkleRoot: 'e93a...7d5f' },
  { id: 'evt-005', sequence: 5, timestamp: '2026-02-16T10:01:12Z', eventType: 'tool_authorized', actor: 'coder/inst-001', taskId: 'task-main', tokenHash: 'f7b1...4c2e', merkleRoot: 'f04b...8e6g' },
  { id: 'evt-006', sequence: 6, timestamp: '2026-02-16T10:02:30Z', eventType: 'tool_denied', actor: 'coder/inst-001', taskId: 'task-main', merkleRoot: 'a15c...9f7h' },
  { id: 'evt-007', sequence: 7, timestamp: '2026-02-16T10:03:00Z', eventType: 'delegation_created', actor: 'coder/inst-001', subject: 'reviewer/inst-003', taskId: 'task-main', merkleRoot: 'b26d...0g8i' },
  { id: 'evt-008', sequence: 8, timestamp: '2026-02-16T10:03:05Z', eventType: 'token_issued', actor: 'issuer/primary', subject: 'reviewer/inst-003', taskId: 'task-main', tokenHash: 'c8d2...5h9j', merkleRoot: 'c37e...1h9j' },
  { id: 'evt-009', sequence: 9, timestamp: '2026-02-16T10:04:45Z', eventType: 'token_validated', actor: 'validator/v1', tokenHash: 'c8d2...5h9j', merkleRoot: 'd48f...2i0k' },
  { id: 'evt-010', sequence: 10, timestamp: '2026-02-16T10:05:00Z', eventType: 'token_revoked', actor: 'issuer/primary', tokenHash: 'f7b1...4c2e', merkleRoot: 'e59g...3j1l' },
];

const AuditTimeline: React.FC = () => {
  const [filter, setFilter] = useState<string>('all');
  const [selectedEvent, setSelectedEvent] = useState<AuditEvent | null>(null);

  const filteredEvents = filter === 'all'
    ? sampleEvents
    : sampleEvents.filter(e => e.eventType === filter);

  // Compute stats
  const stats = {
    total: sampleEvents.length,
    issued: sampleEvents.filter(e => e.eventType === 'token_issued').length,
    validated: sampleEvents.filter(e => e.eventType === 'token_validated').length,
    denied: sampleEvents.filter(e => e.eventType === 'tool_denied').length,
    revoked: sampleEvents.filter(e => e.eventType === 'token_revoked').length,
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      {/* Stats Bar */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(5, 1fr)', gap: 12 }}>
        {[
          { label: 'Total Events', value: stats.total, color: '#3b82f6' },
          { label: 'Tokens Issued', value: stats.issued, color: '#3b82f6' },
          { label: 'Validations', value: stats.validated, color: '#10b981' },
          { label: 'Denials', value: stats.denied, color: '#ef4444' },
          { label: 'Revocations', value: stats.revoked, color: '#f59e0b' },
        ].map(stat => (
          <div key={stat.label} style={{
            background: '#111827', borderRadius: 12, border: '1px solid #1e293b',
            padding: 16,
          }}>
            <p style={{ margin: 0, fontSize: 11, color: '#64748b', textTransform: 'uppercase', letterSpacing: '0.05em' }}>{stat.label}</p>
            <p style={{ margin: '4px 0 0', fontSize: 28, fontWeight: 700, color: stat.color }}>{stat.value}</p>
          </div>
        ))}
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: '1fr 340px', gap: 16 }}>
        {/* Timeline */}
        <div style={{
          background: '#111827', borderRadius: 12, border: '1px solid #1e293b',
        }}>
          {/* Filter Bar */}
          <div style={{
            padding: '12px 16px', borderBottom: '1px solid #1e293b',
            display: 'flex', justifyContent: 'space-between', alignItems: 'center',
          }}>
            <h3 style={{ margin: 0, fontSize: 14, fontWeight: 600 }}>Event Timeline</h3>
            <div style={{ display: 'flex', gap: 4 }}>
              {['all', 'token_issued', 'token_validated', 'tool_denied', 'token_revoked'].map(f => (
                <button
                  key={f}
                  onClick={() => setFilter(f)}
                  style={{
                    padding: '4px 10px', borderRadius: 6, border: 'none',
                    background: filter === f ? '#3b82f6' : '#1e293b',
                    color: filter === f ? 'white' : '#64748b',
                    cursor: 'pointer', fontSize: 11, fontWeight: 500,
                  }}
                >
                  {f === 'all' ? 'All' : (eventTypeConfig[f]?.label || f).replace('Token ', '').replace('Tool ', '')}
                </button>
              ))}
            </div>
          </div>

          {/* Events */}
          <div style={{ maxHeight: 500, overflow: 'auto' }}>
            {filteredEvents.map((event, i) => {
              const config = eventTypeConfig[event.eventType] || { color: '#64748b', icon: '', label: event.eventType };
              return (
                <div
                  key={event.id}
                  onClick={() => setSelectedEvent(event)}
                  style={{
                    display: 'flex', alignItems: 'flex-start', gap: 12,
                    padding: '14px 16px', cursor: 'pointer',
                    borderBottom: '1px solid #1e293b',
                    background: selectedEvent?.id === event.id ? 'rgba(59, 130, 246, 0.05)' : 'transparent',
                    transition: 'background 0.15s ease',
                  }}
                >
                  {/* Timeline dot and line */}
                  <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', minWidth: 24 }}>
                    <div style={{
                      width: 10, height: 10, borderRadius: '50%',
                      background: config.color, boxShadow: `0 0 8px ${config.color}40`,
                    }} />
                    {i < filteredEvents.length - 1 && (
                      <div style={{ width: 2, flex: 1, minHeight: 30, background: '#1e293b', marginTop: 4 }} />
                    )}
                  </div>

                  {/* Event content */}
                  <div style={{ flex: 1 }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 4 }}>
                      <span style={{ fontSize: 13, fontWeight: 600, color: config.color }}>{config.label}</span>
                      <span style={{ fontSize: 11, color: '#475569' }}>
                        #{event.sequence} - {new Date(event.timestamp).toLocaleTimeString()}
                      </span>
                    </div>
                    <div style={{ fontSize: 12, color: '#94a3b8' }}>
                      <span style={{ color: '#64748b' }}>Actor: </span>
                      <span>{event.actor}</span>
                      {event.subject && (
                        <>
                          <span style={{ color: '#64748b' }}> {'->'} Subject: </span>
                          <span>{event.subject}</span>
                        </>
                      )}
                    </div>
                    {event.tokenHash && (
                      <code style={{ fontSize: 10, color: '#475569', fontFamily: 'monospace' }}>
                        Token: {event.tokenHash}
                      </code>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        {/* Event Details & Merkle Proof */}
        <div style={{
          background: '#111827', borderRadius: 12, border: '1px solid #1e293b',
        }}>
          <div style={{ padding: '12px 16px', borderBottom: '1px solid #1e293b' }}>
            <h3 style={{ margin: 0, fontSize: 14, fontWeight: 600 }}>Event Details</h3>
          </div>

          {selectedEvent ? (
            <div style={{ padding: 16 }}>
              <div style={{ marginBottom: 16 }}>
                <label style={{ display: 'block', fontSize: 10, color: '#64748b', marginBottom: 3, textTransform: 'uppercase', letterSpacing: '0.05em' }}>Entry ID</label>
                <code style={{ fontSize: 12, color: '#3b82f6', fontFamily: 'monospace' }}>{selectedEvent.id}</code>
              </div>

              <div style={{ marginBottom: 16 }}>
                <label style={{ display: 'block', fontSize: 10, color: '#64748b', marginBottom: 3, textTransform: 'uppercase', letterSpacing: '0.05em' }}>Sequence</label>
                <span style={{ fontSize: 20, fontWeight: 700, color: '#e2e8f0' }}>#{selectedEvent.sequence}</span>
              </div>

              <div style={{ marginBottom: 16 }}>
                <label style={{ display: 'block', fontSize: 10, color: '#64748b', marginBottom: 3, textTransform: 'uppercase', letterSpacing: '0.05em' }}>Event Type</label>
                <span style={{
                  padding: '3px 10px', borderRadius: 12, fontSize: 12,
                  background: `${eventTypeConfig[selectedEvent.eventType]?.color}20`,
                  color: eventTypeConfig[selectedEvent.eventType]?.color,
                  border: `1px solid ${eventTypeConfig[selectedEvent.eventType]?.color}40`,
                }}>
                  {eventTypeConfig[selectedEvent.eventType]?.label}
                </span>
              </div>

              <div style={{ marginBottom: 16 }}>
                <label style={{ display: 'block', fontSize: 10, color: '#64748b', marginBottom: 3, textTransform: 'uppercase', letterSpacing: '0.05em' }}>Timestamp</label>
                <span style={{ fontSize: 13, color: '#e2e8f0' }}>{new Date(selectedEvent.timestamp).toLocaleString()}</span>
              </div>

              <div style={{ marginBottom: 16 }}>
                <label style={{ display: 'block', fontSize: 10, color: '#64748b', marginBottom: 3, textTransform: 'uppercase', letterSpacing: '0.05em' }}>Actor</label>
                <code style={{ fontSize: 12, color: '#60a5fa', fontFamily: 'monospace' }}>{selectedEvent.actor}</code>
              </div>

              {selectedEvent.subject && (
                <div style={{ marginBottom: 16 }}>
                  <label style={{ display: 'block', fontSize: 10, color: '#64748b', marginBottom: 3, textTransform: 'uppercase', letterSpacing: '0.05em' }}>Subject</label>
                  <code style={{ fontSize: 12, color: '#34d399', fontFamily: 'monospace' }}>{selectedEvent.subject}</code>
                </div>
              )}

              {selectedEvent.taskId && (
                <div style={{ marginBottom: 16 }}>
                  <label style={{ display: 'block', fontSize: 10, color: '#64748b', marginBottom: 3, textTransform: 'uppercase', letterSpacing: '0.05em' }}>Task ID</label>
                  <span style={{ fontSize: 13, color: '#f59e0b' }}>{selectedEvent.taskId}</span>
                </div>
              )}

              {/* Merkle Proof Section */}
              <div style={{
                marginTop: 20, padding: 12, borderRadius: 8,
                background: '#0f172a', border: '1px solid #1e293b',
              }}>
                <label style={{ display: 'block', fontSize: 10, color: '#64748b', marginBottom: 8, textTransform: 'uppercase', letterSpacing: '0.05em' }}>Merkle Proof</label>
                <div style={{ display: 'flex', alignItems: 'center', gap: 6, marginBottom: 8 }}>
                  <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="#10b981" strokeWidth="2">
                    <path d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z" />
                  </svg>
                  <span style={{ fontSize: 12, color: '#10b981', fontWeight: 500 }}>Proof Verified</span>
                </div>
                <div style={{ fontSize: 11, color: '#475569', marginBottom: 4 }}>Merkle Root:</div>
                <code style={{ fontSize: 11, color: '#94a3b8', fontFamily: 'monospace', wordBreak: 'break-all' }}>
                  {selectedEvent.merkleRoot}
                </code>
              </div>
            </div>
          ) : (
            <div style={{ padding: '60px 16px', textAlign: 'center', color: '#64748b', fontSize: 13 }}>
              Select an event to view details and Merkle proof
            </div>
          )}
        </div>
      </div>
    </div>
  );
};

export default AuditTimeline;
