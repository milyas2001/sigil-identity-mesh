import React, { useState } from 'react';

interface Policy {
  name: string;
  description: string;
  source: string;
  active: boolean;
}

const defaultPolicies: Policy[] = [
  {
    name: 'sigil.scope',
    description: 'Enforces that tool invocations are within the agent\'s TBIT scope',
    source: `package sigil.scope

import rego.v1

default allow := true
default deny := false

result := {
  "allow": allow,
  "deny": deny,
  "reason": reason,
}

deny if {
  not tool_in_scope
}

tool_in_scope if {
  some scope in input.tool_scope
  scope == input.tool
}

tool_in_scope if {
  some scope in input.tool_scope
  scope == "*"
}

tool_in_scope if {
  some scope in input.tool_scope
  endswith(scope, ".*")
  prefix := trim_suffix(scope, ".*")
  startswith(input.tool, prefix)
}

reason := "tool not in scope" if { deny }
reason := "allowed" if { allow; not deny }`,
    active: true,
  },
  {
    name: 'sigil.chain',
    description: 'Enforces maximum delegation chain depth',
    source: `package sigil.chain

import rego.v1

default allow := true
default deny := false

result := {
  "allow": allow,
  "deny": deny,
  "reason": reason,
}

deny if {
  input.chain_depth > input.max_chain_depth
}

reason := sprintf("chain depth %d exceeds max %d",
  [input.chain_depth, input.max_chain_depth]) if { deny }
reason := "allowed" if { allow; not deny }`,
    active: true,
  },
  {
    name: 'sigil.agent',
    description: 'Enforces agent-type-specific restrictions',
    source: `package sigil.agent

import rego.v1

default allow := true
default deny := false

result := {
  "allow": allow,
  "deny": deny,
  "reason": reason,
}

deny if {
  contains(input.agent_spiffe_id, "/security/")
  startswith(input.tool, "code.write")
}

deny if {
  contains(input.agent_spiffe_id, "/reviewer/")
  startswith(input.tool, "deploy.")
}

reason := "agent type restrictions violated" if { deny }
reason := "allowed" if { allow; not deny }`,
    active: true,
  },
];

const PolicyEditor: React.FC = () => {
  const [policies, setPolicies] = useState<Policy[]>(defaultPolicies);
  const [selectedPolicy, setSelectedPolicy] = useState<Policy | null>(defaultPolicies[0]);
  const [editSource, setEditSource] = useState(defaultPolicies[0].source);
  const [nlPrompt, setNlPrompt] = useState('');
  const [showNlPanel, setShowNlPanel] = useState(false);

  // Test evaluation state
  const [testInput, setTestInput] = useState(JSON.stringify({
    agent_spiffe_id: 'spiffe://sigil.mesh/agent/coder/inst-001',
    task_id: 'task-build',
    tool: 'code.write',
    tool_scope: ['code.read', 'code.write'],
    chain_depth: 2,
    max_chain_depth: 10,
    ttl_remaining: 240,
  }, null, 2));
  const [evalResult, setEvalResult] = useState<string | null>(null);

  const handleSelectPolicy = (policy: Policy) => {
    setSelectedPolicy(policy);
    setEditSource(policy.source);
  };

  const handleToggle = (name: string) => {
    setPolicies(prev => prev.map(p =>
      p.name === name ? { ...p, active: !p.active } : p
    ));
    if (selectedPolicy?.name === name) {
      setSelectedPolicy(prev => prev ? { ...prev, active: !prev.active } : null);
    }
  };

  const handleTestEval = () => {
    // Simulate a policy evaluation result
    try {
      const input = JSON.parse(testInput);
      const toolInScope = input.tool_scope.some((s: string) =>
        s === input.tool || s === '*' ||
        (s.endsWith('.*') && input.tool.startsWith(s.slice(0, -2)))
      );
      const chainOk = input.chain_depth <= input.max_chain_depth;

      setEvalResult(JSON.stringify({
        allowed: toolInScope && chainOk,
        reasons: [
          toolInScope ? 'scope check: passed' : `scope check: '${input.tool}' not in scope`,
          chainOk ? 'chain depth: ok' : `chain depth ${input.chain_depth} > max ${input.max_chain_depth}`,
        ],
        policies_evaluated: policies.filter(p => p.active).map(p => p.name),
      }, null, 2));
    } catch {
      setEvalResult('Error: Invalid JSON input');
    }
  };

  return (
    <div style={{ display: 'grid', gridTemplateColumns: '280px 1fr 320px', gap: 16 }}>
      {/* Policy List */}
      <div style={{
        background: '#111827', borderRadius: 12, border: '1px solid #1e293b',
        display: 'flex', flexDirection: 'column',
      }}>
        <div style={{
          padding: '12px 16px', borderBottom: '1px solid #1e293b',
          display: 'flex', justifyContent: 'space-between', alignItems: 'center',
        }}>
          <h3 style={{ margin: 0, fontSize: 14, fontWeight: 600 }}>Policies</h3>
          <span style={{
            fontSize: 11, padding: '2px 8px', borderRadius: 10,
            background: '#1e293b', color: '#64748b',
          }}>{policies.filter(p => p.active).length} active</span>
        </div>

        <div style={{ flex: 1, overflow: 'auto' }}>
          {policies.map(policy => (
            <div
              key={policy.name}
              onClick={() => handleSelectPolicy(policy)}
              style={{
                padding: '12px 16px', cursor: 'pointer',
                borderBottom: '1px solid #1e293b',
                background: selectedPolicy?.name === policy.name ? '#1e293b' : 'transparent',
                transition: 'background 0.15s ease',
              }}
            >
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 4 }}>
                <span style={{ fontSize: 13, fontWeight: 500, color: '#e2e8f0' }}>{policy.name}</span>
                <button
                  onClick={e => { e.stopPropagation(); handleToggle(policy.name); }}
                  style={{
                    width: 36, height: 20, borderRadius: 10, border: 'none', cursor: 'pointer',
                    background: policy.active ? '#10b981' : '#374151',
                    position: 'relative', transition: 'background 0.2s ease',
                  }}
                >
                  <span style={{
                    position: 'absolute', top: 2,
                    left: policy.active ? 18 : 2,
                    width: 16, height: 16, borderRadius: '50%', background: 'white',
                    transition: 'left 0.2s ease',
                  }} />
                </button>
              </div>
              <p style={{ margin: 0, fontSize: 11, color: '#64748b', lineHeight: 1.4 }}>
                {policy.description}
              </p>
            </div>
          ))}
        </div>

        {/* NL-to-Rego Button */}
        <div style={{ padding: 12, borderTop: '1px solid #1e293b' }}>
          <button
            onClick={() => setShowNlPanel(!showNlPanel)}
            style={{
              width: '100%', padding: '8px 12px', borderRadius: 8, border: 'none',
              background: 'linear-gradient(135deg, #3b82f6, #8b5cf6)',
              color: 'white', cursor: 'pointer', fontSize: 12, fontWeight: 600,
            }}
          >
            + Create from Natural Language
          </button>
        </div>

        {showNlPanel && (
          <div style={{ padding: '0 12px 12px' }}>
            <textarea
              value={nlPrompt}
              onChange={e => setNlPrompt(e.target.value)}
              placeholder="Describe your policy in plain English... e.g., 'Deny all network access for reviewer agents'"
              style={{
                width: '100%', minHeight: 80, background: '#0f172a', color: '#e2e8f0',
                border: '1px solid #1e293b', borderRadius: 8, padding: 10, fontSize: 11,
                resize: 'vertical', boxSizing: 'border-box', marginBottom: 8,
              }}
            />
            <button style={{
              width: '100%', padding: '6px 12px', borderRadius: 6, border: '1px solid #3b82f6',
              background: 'rgba(59, 130, 246, 0.1)', color: '#3b82f6',
              cursor: 'pointer', fontSize: 11, fontWeight: 600,
            }}>
              Compile to Rego
            </button>
          </div>
        )}
      </div>

      {/* Editor */}
      <div style={{
        background: '#111827', borderRadius: 12, border: '1px solid #1e293b',
        display: 'flex', flexDirection: 'column',
      }}>
        <div style={{
          padding: '12px 16px', borderBottom: '1px solid #1e293b',
          display: 'flex', justifyContent: 'space-between', alignItems: 'center',
        }}>
          <h3 style={{ margin: 0, fontSize: 14, fontWeight: 600 }}>
            {selectedPolicy ? selectedPolicy.name : 'Select a policy'}
          </h3>
          <span style={{ fontSize: 11, color: '#64748b' }}>Rego v1</span>
        </div>

        <div style={{ flex: 1, position: 'relative' }}>
          <textarea
            value={editSource}
            onChange={e => setEditSource(e.target.value)}
            spellCheck={false}
            style={{
              width: '100%', height: '100%', minHeight: 400, background: '#0a0e17', color: '#e2e8f0',
              border: 'none', padding: 16, fontSize: 13, fontFamily: 'monospace',
              resize: 'none', boxSizing: 'border-box', lineHeight: 1.6,
            }}
          />

          {/* Line numbers overlay */}
          <div style={{
            position: 'absolute', top: 0, left: 0, padding: '16px 0',
            pointerEvents: 'none', userSelect: 'none',
          }}>
            {editSource.split('\n').map((_, i) => (
              <div key={i} style={{
                fontSize: 13, fontFamily: 'monospace', lineHeight: 1.6,
                color: '#334155', textAlign: 'right', width: 30,
                paddingRight: 8,
              }}>
              </div>
            ))}
          </div>
        </div>

        <div style={{
          padding: '8px 16px', borderTop: '1px solid #1e293b',
          display: 'flex', gap: 8, justifyContent: 'flex-end',
        }}>
          <button style={{
            padding: '6px 16px', borderRadius: 6,
            border: '1px solid #1e293b', background: '#111827',
            color: '#e2e8f0', cursor: 'pointer', fontSize: 12,
          }}>
            Validate
          </button>
          <button style={{
            padding: '6px 16px', borderRadius: 6, border: 'none',
            background: '#3b82f6', color: 'white', cursor: 'pointer',
            fontSize: 12, fontWeight: 600,
          }}>
            Save Policy
          </button>
        </div>
      </div>

      {/* Test Panel */}
      <div style={{
        background: '#111827', borderRadius: 12, border: '1px solid #1e293b',
        display: 'flex', flexDirection: 'column',
      }}>
        <div style={{ padding: '12px 16px', borderBottom: '1px solid #1e293b' }}>
          <h3 style={{ margin: 0, fontSize: 14, fontWeight: 600 }}>Test Evaluation</h3>
        </div>

        <div style={{ flex: 1, padding: 16, display: 'flex', flexDirection: 'column', gap: 12 }}>
          <div>
            <label style={{
              display: 'block', fontSize: 10, color: '#64748b', marginBottom: 4,
              textTransform: 'uppercase', letterSpacing: '0.05em',
            }}>Input JSON</label>
            <textarea
              value={testInput}
              onChange={e => setTestInput(e.target.value)}
              spellCheck={false}
              style={{
                width: '100%', minHeight: 200, background: '#0f172a', color: '#e2e8f0',
                border: '1px solid #1e293b', borderRadius: 8, padding: 10,
                fontSize: 11, fontFamily: 'monospace', resize: 'vertical',
                boxSizing: 'border-box',
              }}
            />
          </div>

          <button
            onClick={handleTestEval}
            style={{
              padding: '8px 16px', borderRadius: 8, border: 'none',
              background: '#10b981', color: 'white', cursor: 'pointer',
              fontSize: 12, fontWeight: 600,
            }}
          >
            Run Evaluation
          </button>

          {evalResult && (
            <div>
              <label style={{
                display: 'block', fontSize: 10, color: '#64748b', marginBottom: 4,
                textTransform: 'uppercase', letterSpacing: '0.05em',
              }}>Result</label>
              <pre style={{
                margin: 0, background: '#0f172a', padding: 12, borderRadius: 8,
                fontSize: 11, fontFamily: 'monospace', overflow: 'auto',
                color: evalResult.includes('"allowed": true') ? '#10b981' : '#ef4444',
                border: `1px solid ${evalResult.includes('"allowed": true') ? 'rgba(16, 185, 129, 0.3)' : 'rgba(239, 68, 68, 0.3)'}`,
              }}>
                {evalResult}
              </pre>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};

export default PolicyEditor;
