import React, { useEffect, useRef, useState } from 'react';
import * as d3 from 'd3';

interface ChainNode {
  id: string;
  spiffeId: string;
  agentType: string;
  instanceId: string;
  depth: number;
  scopes: string[];
}

interface ChainLink {
  source: string;
  target: string;
  scopes: string[];
  timestamp: string;
}

// Sample delegation chain data for visualization
const sampleNodes: ChainNode[] = [
  { id: 'issuer', spiffeId: 'spiffe://sigil.mesh/agent/issuer/primary', agentType: 'issuer', instanceId: 'primary', depth: 0, scopes: ['*'] },
  { id: 'orchestrator', spiffeId: 'spiffe://sigil.mesh/agent/orchestrator/root', agentType: 'orchestrator', instanceId: 'root', depth: 1, scopes: ['code.*', 'network.*', 'deploy.*'] },
  { id: 'coder-1', spiffeId: 'spiffe://sigil.mesh/agent/coder/inst-001', agentType: 'coder', instanceId: 'inst-001', depth: 2, scopes: ['code.read', 'code.write'] },
  { id: 'coder-2', spiffeId: 'spiffe://sigil.mesh/agent/coder/inst-002', agentType: 'coder', instanceId: 'inst-002', depth: 2, scopes: ['code.read', 'code.write', 'code.test'] },
  { id: 'reviewer', spiffeId: 'spiffe://sigil.mesh/agent/reviewer/inst-003', agentType: 'reviewer', instanceId: 'inst-003', depth: 3, scopes: ['code.read'] },
  { id: 'deployer', spiffeId: 'spiffe://sigil.mesh/agent/deployer/inst-004', agentType: 'deployer', instanceId: 'inst-004', depth: 2, scopes: ['deploy.staging'] },
  { id: 'tester', spiffeId: 'spiffe://sigil.mesh/agent/tester/inst-005', agentType: 'tester', instanceId: 'inst-005', depth: 3, scopes: ['code.read', 'code.test'] },
];

const sampleLinks: ChainLink[] = [
  { source: 'issuer', target: 'orchestrator', scopes: ['code.*', 'network.*', 'deploy.*'], timestamp: '2026-02-16T10:00:00Z' },
  { source: 'orchestrator', target: 'coder-1', scopes: ['code.read', 'code.write'], timestamp: '2026-02-16T10:01:00Z' },
  { source: 'orchestrator', target: 'coder-2', scopes: ['code.read', 'code.write', 'code.test'], timestamp: '2026-02-16T10:01:30Z' },
  { source: 'orchestrator', target: 'deployer', scopes: ['deploy.staging'], timestamp: '2026-02-16T10:02:00Z' },
  { source: 'coder-1', target: 'reviewer', scopes: ['code.read'], timestamp: '2026-02-16T10:03:00Z' },
  { source: 'coder-2', target: 'tester', scopes: ['code.read', 'code.test'], timestamp: '2026-02-16T10:03:30Z' },
];

const agentTypeColors: Record<string, string> = {
  issuer: '#8b5cf6',
  orchestrator: '#3b82f6',
  coder: '#10b981',
  reviewer: '#f59e0b',
  deployer: '#ef4444',
  tester: '#06b6d4',
  security: '#ec4899',
};

const DelegationGraph: React.FC = () => {
  const svgRef = useRef<SVGSVGElement>(null);
  const [selectedNode, setSelectedNode] = useState<ChainNode | null>(null);
  const [dimensions] = useState({ width: 900, height: 500 });

  useEffect(() => {
    if (!svgRef.current) return;

    const svg = d3.select(svgRef.current);
    svg.selectAll('*').remove();

    const { width, height } = dimensions;

    // Add gradient definitions
    const defs = svg.append('defs');

    // Glow filter
    const filter = defs.append('filter').attr('id', 'glow');
    filter.append('feGaussianBlur').attr('stdDeviation', '3').attr('result', 'coloredBlur');
    const feMerge = filter.append('feMerge');
    feMerge.append('feMergeNode').attr('in', 'coloredBlur');
    feMerge.append('feMergeNode').attr('in', 'SourceGraphic');

    // Arrow marker
    defs.append('marker')
      .attr('id', 'arrowhead')
      .attr('viewBox', '0 -5 10 10')
      .attr('refX', 28)
      .attr('refY', 0)
      .attr('markerWidth', 8)
      .attr('markerHeight', 8)
      .attr('orient', 'auto')
      .append('path')
      .attr('d', 'M0,-5L10,0L0,5')
      .attr('fill', '#3b82f6')
      .attr('opacity', 0.7);

    // Create force simulation
    const simulation = d3.forceSimulation(sampleNodes as d3.SimulationNodeDatum[])
      .force('link', d3.forceLink(sampleLinks)
        .id((d: any) => d.id)
        .distance(120))
      .force('charge', d3.forceManyBody().strength(-400))
      .force('center', d3.forceCenter(width / 2, height / 2))
      .force('y', d3.forceY().y((d: any) => (d.depth || 0) * 120 + 60).strength(0.3))
      .force('collision', d3.forceCollide(45));

    const g = svg.append('g');

    // Zoom behavior
    const zoom = d3.zoom<SVGSVGElement, unknown>()
      .scaleExtent([0.3, 3])
      .on('zoom', (event) => {
        g.attr('transform', event.transform);
      });
    svg.call(zoom);

    // Draw links
    const link = g.append('g')
      .selectAll('line')
      .data(sampleLinks)
      .join('line')
      .attr('stroke', '#3b82f6')
      .attr('stroke-opacity', 0.4)
      .attr('stroke-width', 2)
      .attr('marker-end', 'url(#arrowhead)');

    // Animated particles along links
    const particles = g.append('g')
      .selectAll('circle')
      .data(sampleLinks)
      .join('circle')
      .attr('r', 3)
      .attr('fill', '#3b82f6')
      .attr('opacity', 0.8)
      .attr('filter', 'url(#glow)');

    // Draw nodes
    const node = g.append('g')
      .selectAll('g')
      .data(sampleNodes)
      .join('g')
      .style('cursor', 'pointer')
      .on('click', (_, d) => setSelectedNode(d))
      .call(d3.drag<SVGGElement, ChainNode>()
        .on('start', (event, d: any) => {
          if (!event.active) simulation.alphaTarget(0.3).restart();
          d.fx = d.x;
          d.fy = d.y;
        })
        .on('drag', (event, d: any) => {
          d.fx = event.x;
          d.fy = event.y;
        })
        .on('end', (event, d: any) => {
          if (!event.active) simulation.alphaTarget(0);
          d.fx = null;
          d.fy = null;
        })
      );

    // Node circles
    node.append('circle')
      .attr('r', 22)
      .attr('fill', d => agentTypeColors[d.agentType] || '#64748b')
      .attr('opacity', 0.2)
      .attr('stroke', d => agentTypeColors[d.agentType] || '#64748b')
      .attr('stroke-width', 2);

    // Inner circle
    node.append('circle')
      .attr('r', 14)
      .attr('fill', d => agentTypeColors[d.agentType] || '#64748b')
      .attr('opacity', 0.6);

    // Node labels
    node.append('text')
      .attr('dy', 36)
      .attr('text-anchor', 'middle')
      .attr('fill', '#e2e8f0')
      .attr('font-size', '11px')
      .attr('font-weight', '500')
      .text(d => d.agentType);

    // Scope count badge
    node.append('circle')
      .attr('cx', 16)
      .attr('cy', -16)
      .attr('r', 9)
      .attr('fill', '#1e293b')
      .attr('stroke', '#3b82f6')
      .attr('stroke-width', 1);

    node.append('text')
      .attr('x', 16)
      .attr('y', -12)
      .attr('text-anchor', 'middle')
      .attr('fill', '#3b82f6')
      .attr('font-size', '10px')
      .attr('font-weight', 'bold')
      .text(d => d.scopes.length);

    // Update positions on tick
    simulation.on('tick', () => {
      link
        .attr('x1', (d: any) => d.source.x)
        .attr('y1', (d: any) => d.source.y)
        .attr('x2', (d: any) => d.target.x)
        .attr('y2', (d: any) => d.target.y);

      node.attr('transform', (d: any) => `translate(${d.x},${d.y})`);

      // Animate particles
      const t = Date.now() * 0.001;
      particles
        .attr('cx', (d: any, i: number) => {
          const phase = (t + i * 0.7) % 2;
          const progress = phase < 1 ? phase : 2 - phase;
          return d.source.x + (d.target.x - d.source.x) * progress;
        })
        .attr('cy', (d: any, i: number) => {
          const phase = (t + i * 0.7) % 2;
          const progress = phase < 1 ? phase : 2 - phase;
          return d.source.y + (d.target.y - d.source.y) * progress;
        });
    });

    // Continuous animation for particles
    const timer = d3.timer(() => {
      const t = Date.now() * 0.001;
      particles
        .attr('cx', (d: any, i: number) => {
          if (!d.source.x) return 0;
          const phase = (t * 0.5 + i * 0.5) % 1;
          return d.source.x + (d.target.x - d.source.x) * phase;
        })
        .attr('cy', (d: any, i: number) => {
          if (!d.source.y) return 0;
          const phase = (t * 0.5 + i * 0.5) % 1;
          return d.source.y + (d.target.y - d.source.y) * phase;
        });
    });

    return () => {
      simulation.stop();
      timer.stop();
    };
  }, [dimensions]);

  return (
    <div style={{ display: 'flex', gap: '24px' }}>
      {/* Graph */}
      <div style={{
        flex: 1, background: '#111827', borderRadius: 12,
        border: '1px solid #1e293b', overflow: 'hidden',
      }}>
        <div style={{
          padding: '12px 16px', borderBottom: '1px solid #1e293b',
          display: 'flex', justifyContent: 'space-between', alignItems: 'center',
        }}>
          <h2 style={{ margin: 0, fontSize: 16, fontWeight: 600 }}>Delegation Chain Topology</h2>
          <span style={{ fontSize: 12, color: '#64748b' }}>{sampleNodes.length} agents, {sampleLinks.length} delegations</span>
        </div>
        <svg
          ref={svgRef}
          width={dimensions.width}
          height={dimensions.height}
          style={{ display: 'block', width: '100%', height: dimensions.height }}
          viewBox={`0 0 ${dimensions.width} ${dimensions.height}`}
        />

        {/* Legend */}
        <div style={{
          padding: '12px 16px', borderTop: '1px solid #1e293b',
          display: 'flex', gap: '16px', flexWrap: 'wrap',
        }}>
          {Object.entries(agentTypeColors).map(([type, color]) => (
            <div key={type} style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: 12 }}>
              <span style={{ width: 10, height: 10, borderRadius: '50%', background: color }} />
              <span style={{ color: '#94a3b8', textTransform: 'capitalize' }}>{type}</span>
            </div>
          ))}
        </div>
      </div>

      {/* Node Details Panel */}
      <div style={{
        width: 320, background: '#111827', borderRadius: 12,
        border: '1px solid #1e293b',
      }}>
        <div style={{ padding: '12px 16px', borderBottom: '1px solid #1e293b' }}>
          <h3 style={{ margin: 0, fontSize: 14, fontWeight: 600 }}>Agent Details</h3>
        </div>

        {selectedNode ? (
          <div style={{ padding: '16px' }}>
            <div style={{
              display: 'flex', alignItems: 'center', gap: '12px', marginBottom: 16,
            }}>
              <div style={{
                width: 40, height: 40, borderRadius: 8,
                background: agentTypeColors[selectedNode.agentType] || '#64748b',
                opacity: 0.8, display: 'flex', alignItems: 'center', justifyContent: 'center',
                fontSize: 18, fontWeight: 'bold', color: 'white',
              }}>
                {selectedNode.agentType[0].toUpperCase()}
              </div>
              <div>
                <p style={{ margin: 0, fontSize: 14, fontWeight: 600, textTransform: 'capitalize' }}>{selectedNode.agentType}</p>
                <p style={{ margin: 0, fontSize: 11, color: '#64748b' }}>{selectedNode.instanceId}</p>
              </div>
            </div>

            <div style={{ marginBottom: 16 }}>
              <label style={{ display: 'block', fontSize: 11, color: '#64748b', marginBottom: 4, textTransform: 'uppercase', letterSpacing: '0.05em' }}>SPIFFE ID</label>
              <code style={{
                display: 'block', fontSize: 11, color: '#3b82f6',
                background: '#0f172a', padding: '8px 10px', borderRadius: 6,
                wordBreak: 'break-all', lineHeight: 1.5,
              }}>
                {selectedNode.spiffeId}
              </code>
            </div>

            <div style={{ marginBottom: 16 }}>
              <label style={{ display: 'block', fontSize: 11, color: '#64748b', marginBottom: 4, textTransform: 'uppercase', letterSpacing: '0.05em' }}>Chain Depth</label>
              <p style={{ margin: 0, fontSize: 24, fontWeight: 700, color: '#3b82f6' }}>{selectedNode.depth}</p>
            </div>

            <div>
              <label style={{ display: 'block', fontSize: 11, color: '#64748b', marginBottom: 8, textTransform: 'uppercase', letterSpacing: '0.05em' }}>Granted Scopes</label>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: '6px' }}>
                {selectedNode.scopes.map(scope => (
                  <span key={scope} style={{
                    padding: '3px 10px', borderRadius: 12, fontSize: 11,
                    background: 'rgba(59, 130, 246, 0.15)', color: '#60a5fa',
                    border: '1px solid rgba(59, 130, 246, 0.3)',
                  }}>
                    {scope}
                  </span>
                ))}
              </div>
            </div>
          </div>
        ) : (
          <div style={{ padding: '40px 16px', textAlign: 'center', color: '#64748b', fontSize: 13 }}>
            Click a node to inspect agent details
          </div>
        )}
      </div>
    </div>
  );
};

export default DelegationGraph;
