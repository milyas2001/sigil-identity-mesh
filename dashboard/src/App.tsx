import React, { useState } from 'react';
import DelegationGraph from './components/DelegationGraph';
import TokenInspector from './components/TokenInspector';
import PolicyEditor from './components/PolicyEditor';
import AuditTimeline from './components/AuditTimeline';

type Tab = 'graph' | 'inspector' | 'policy' | 'audit';

const App: React.FC = () => {
  const [activeTab, setActiveTab] = useState<Tab>('graph');

  const tabs: { id: Tab; label: string; icon: string }[] = [
    { id: 'graph', label: 'Delegation Graph', icon: 'M12 2L2 7l10 5 10-5-10-5zM2 17l10 5 10-5M2 12l10 5 10-5' },
    { id: 'inspector', label: 'Token Inspector', icon: 'M15 12a3 3 0 11-6 0 3 3 0 016 0z M2 12s3-7 10-7 10 7 10 7-3 7-10 7-10-7-10-7z' },
    { id: 'policy', label: 'Policy Editor', icon: 'M9 12h6m-6 4h6m2 5H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z' },
    { id: 'audit', label: 'Audit Timeline', icon: 'M12 8v4l3 3m6-3a9 9 0 11-18 0 9 9 0 0118 0z' },
  ];

  return (
    <div style={{ minHeight: '100vh', background: '#0a0e17', color: '#e2e8f0', fontFamily: 'system-ui, -apple-system, sans-serif' }}>
      {/* Header */}
      <header style={{
        display: 'flex', alignItems: 'center', justifyContent: 'space-between',
        padding: '16px 24px', borderBottom: '1px solid #1e293b',
        background: 'linear-gradient(135deg, #111827 0%, #0a0e17 100%)',
      }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
          <div style={{
            width: 40, height: 40, borderRadius: 8,
            background: 'linear-gradient(135deg, #3b82f6, #8b5cf6)',
            display: 'flex', alignItems: 'center', justifyContent: 'center',
            fontSize: 20, fontWeight: 'bold',
          }}>S</div>
          <div>
            <h1 style={{ margin: 0, fontSize: 20, fontWeight: 700, letterSpacing: '0.05em' }}>SIGIL</h1>
            <p style={{ margin: 0, fontSize: 11, color: '#64748b', letterSpacing: '0.1em', textTransform: 'uppercase' }}>
              Agent Identity Mesh
            </p>
          </div>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
          <span style={{
            display: 'inline-flex', alignItems: 'center', gap: '6px',
            padding: '4px 12px', borderRadius: 20, fontSize: 12,
            background: 'rgba(16, 185, 129, 0.15)', color: '#10b981', border: '1px solid rgba(16, 185, 129, 0.3)',
          }}>
            <span style={{ width: 6, height: 6, borderRadius: '50%', background: '#10b981' }} />
            Mesh Active
          </span>
        </div>
      </header>

      {/* Tab Navigation */}
      <nav style={{
        display: 'flex', gap: '0', borderBottom: '1px solid #1e293b',
        padding: '0 24px', background: '#111827',
      }}>
        {tabs.map(tab => (
          <button
            key={tab.id}
            onClick={() => setActiveTab(tab.id)}
            style={{
              display: 'flex', alignItems: 'center', gap: '8px',
              padding: '12px 20px', border: 'none', cursor: 'pointer',
              background: activeTab === tab.id ? '#0a0e17' : 'transparent',
              color: activeTab === tab.id ? '#3b82f6' : '#64748b',
              borderBottom: activeTab === tab.id ? '2px solid #3b82f6' : '2px solid transparent',
              fontSize: 14, fontWeight: activeTab === tab.id ? 600 : 400,
              transition: 'all 0.2s ease',
            }}
          >
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
              <path d={tab.icon} />
            </svg>
            {tab.label}
          </button>
        ))}
      </nav>

      {/* Main Content */}
      <main style={{ padding: '24px' }}>
        {activeTab === 'graph' && <DelegationGraph />}
        {activeTab === 'inspector' && <TokenInspector />}
        {activeTab === 'policy' && <PolicyEditor />}
        {activeTab === 'audit' && <AuditTimeline />}
      </main>
    </div>
  );
};

export default App;
