/**
 * Aegis Advanced Network Intelligence & Flow Analytics Center
 * Phase 5 Frontend Dashboard:
 * Overview, Flow Analytics, Top Talkers, Interface Utilization,
 * LLDP/CDP Topology, Network Path Inspector, Anomaly Evidence, and Demo Scenarios.
 */

import React, { useState, useEffect, useCallback } from "react";
import {
  Activity,
  ArrowRight,
  AlertTriangle,
  CheckCircle2,
  Cpu,
  Layers,
  Network,
  Radio,
  RefreshCw,
  Server,
  Share2,
  ShieldAlert,
  Zap,
  Play,
  Flame,
  ArrowUpDown,
  Compass,
} from "lucide-react";

interface NetworkIntelligenceCenterProps {
  apiFetch: (url: string, options?: RequestInit) => Promise<Response>;
  isAdmin: boolean;
  isDemo: boolean;
}

export function NetworkIntelligenceCenter({
  apiFetch,
  isAdmin,
  isDemo,
}: NetworkIntelligenceCenterProps) {
  const [activeTab, setActiveTab] = useState<
    | "overview"
    | "flows"
    | "interfaces"
    | "topology"
    | "paths"
    | "anomalies"
    | "demo"
  >("overview");

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Telemetry & Flow State
  const [summary, setSummary] = useState<any | null>(null);
  const [topTalkers, setTopTalkers] = useState<any | null>(null);
  const [flows, setFlows] = useState<any[]>([]);
  const [anomalies, setAnomalies] = useState<any[]>([]);
  const [neighbors, setNeighbors] = useState<any[]>([]);
  const [topologyChanges, setTopologyChanges] = useState<any[]>([]);
  const [exporters, setExporters] = useState<any[]>([]);

  // Path Analysis State
  const [pathSourceId, setPathSourceId] = useState<string>("1");
  const [pathDestId, setPathDestId] = useState<string>("2");
  const [pathResult, setPathResult] = useState<any | null>(null);
  const [pathLoading, setPathLoading] = useState(false);

  // Demo Scenario State
  const [runningScenario, setRunningScenario] = useState<number | null>(null);
  const [scenarioOutput, setScenarioOutput] = useState<any | null>(null);

  const fetchNetworkData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [sumRes, topRes, flowRes, anomRes, neighRes, topoChRes, expRes] =
        await Promise.all([
          apiFetch("/api/network/flows/summary"),
          apiFetch("/api/network/flows/top-talkers?top_n=8"),
          apiFetch("/api/network/flows?limit=25"),
          apiFetch("/api/network/anomalies?limit=20"),
          apiFetch("/api/network/neighbors"),
          apiFetch("/api/network/topology/changes"),
          apiFetch("/api/network/exporters"),
        ]);

      if (sumRes.ok) setSummary(await sumRes.json());
      if (topRes.ok) setTopTalkers(await topRes.json());
      if (flowRes.ok) {
        const d = await flowRes.json();
        setFlows(d.flows || []);
      }
      if (anomRes.ok) {
        const d = await anomRes.json();
        setAnomalies(d.anomalies || []);
      }
      if (neighRes.ok) {
        const d = await neighRes.json();
        setNeighbors(d.neighbors || []);
      }
      if (topoChRes.ok) {
        const d = await topoChRes.json();
        setTopologyChanges(d.changes || []);
      }
      if (expRes.ok) {
        const d = await expRes.json();
        setExporters(d.exporters || []);
      }
    } catch (err: any) {
      setError(err.message || "Failed to load network intelligence telemetry");
    } finally {
      setLoading(false);
    }
  }, [apiFetch]);

  useEffect(() => {
    fetchNetworkData();
  }, [fetchNetworkData]);

  const handleRunPathAnalysis = async () => {
    setPathLoading(true);
    try {
      const res = await apiFetch(
        `/api/network/path?source_asset_id=${pathSourceId}&destination_asset_id=${pathDestId}`,
      );
      if (res.ok) {
        setPathResult(await res.json());
      }
    } catch (err: any) {
      setError("Path analysis failed: " + err.message);
    } finally {
      setPathLoading(false);
    }
  };

  const handleRunScenario = async (id: number) => {
    setRunningScenario(id);
    setScenarioOutput(null);
    try {
      const res = await apiFetch(`/api/network/demo/scenario/${id}`, {
        method: "POST",
      });
      if (res.ok) {
        const data = await res.json();
        setScenarioOutput(data);
        await fetchNetworkData();
      }
    } catch (err: any) {
      setError("Failed to run scenario: " + err.message);
    } finally {
      setRunningScenario(null);
    }
  };

  const formatBps = (bps: number) => {
    if (!bps || isNaN(bps)) return "0 bps";
    if (bps >= 1000000000) return (bps / 1000000000).toFixed(2) + " Gbps";
    if (bps >= 1000000) return (bps / 1000000).toFixed(1) + " Mbps";
    if (bps >= 1000) return (bps / 1000).toFixed(1) + " Kbps";
    return bps + " bps";
  };

  return (
    <div className="space-y-6">
      {/* Top Header & Metrics Bar */}
      <div className="flex flex-col md:flex-row justify-between items-start md:items-center gap-4 bg-slate-900/90 border border-slate-800 p-5 rounded-xl shadow-lg backdrop-blur">
        <div>
          <div className="flex items-center gap-3">
            <div className="p-2.5 bg-cyan-500/10 border border-cyan-500/30 rounded-lg text-cyan-400">
              <Network className="w-6 h-6 animate-pulse" />
            </div>
            <div>
              <h2 className="text-xl font-bold text-slate-100 flex items-center gap-2">
                Network Intelligence & Flow Analytics
                <span className="text-xs font-semibold px-2.5 py-0.5 rounded-full bg-cyan-950 text-cyan-400 border border-cyan-800">
                  Phase 5
                </span>
              </h2>
              <p className="text-xs text-slate-400">
                Deterministic NetFlow/IPFIX/sFlow Ingestion, Dynamic LLDP/CDP
                Topology & Incident Correlation
              </p>
            </div>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={fetchNetworkData}
            disabled={loading}
            className="flex items-center gap-1.5 px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium rounded-lg border border-slate-700 transition"
          >
            <RefreshCw
              className={`w-3.5 h-3.5 ${loading ? "animate-spin text-cyan-400" : ""}`}
            />
            Refresh
          </button>
        </div>
      </div>

      {/* KPI Cards */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
        <div className="bg-slate-900/80 border border-slate-800 p-4 rounded-xl">
          <div className="flex items-center justify-between text-slate-400 text-xs mb-1">
            <span>Peak Bandwidth</span>
            <Flame className="w-4 h-4 text-amber-400" />
          </div>
          <div className="text-2xl font-bold text-slate-100">
            {formatBps(summary?.peak_bps || 0)}
          </div>
          <div className="text-xs text-slate-500 mt-1">
            Avg: {formatBps(summary?.average_bps || 0)} (95th:{" "}
            {formatBps(summary?.percentile_95_bps || 0)})
          </div>
        </div>

        <div className="bg-slate-900/80 border border-slate-800 p-4 rounded-xl">
          <div className="flex items-center justify-between text-slate-400 text-xs mb-1">
            <span>Network Anomalies</span>
            <AlertTriangle className="w-4 h-4 text-red-400" />
          </div>
          <div className="text-2xl font-bold text-slate-100">
            {anomalies.length}
          </div>
          <div className="text-xs text-slate-500 mt-1">
            {anomalies.filter((a) => a.severity === "CRITICAL").length} Critical
            saturation/spikes
          </div>
        </div>

        <div className="bg-slate-900/80 border border-slate-800 p-4 rounded-xl">
          <div className="flex items-center justify-between text-slate-400 text-xs mb-1">
            <span>Discovered Neighbors</span>
            <Share2 className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="text-2xl font-bold text-slate-100">
            {neighbors.length}
          </div>
          <div className="text-xs text-slate-500 mt-1">
            LLDP/CDP reconciled edges
          </div>
        </div>

        <div className="bg-slate-900/80 border border-slate-800 p-4 rounded-xl">
          <div className="flex items-center justify-between text-slate-400 text-xs mb-1">
            <span>Flow Exporters</span>
            <Radio className="w-4 h-4 text-cyan-400" />
          </div>
          <div className="text-2xl font-bold text-slate-100">
            {exporters.length || 1}
          </div>
          <div className="text-xs text-slate-500 mt-1">
            NetFlow v5/v9 & IPFIX online
          </div>
        </div>
      </div>

      {/* Navigation Sub-Tabs */}
      <div className="flex gap-2 border-b border-slate-800 pb-2 overflow-x-auto text-xs font-medium">
        {[
          { id: "overview", label: "Overview & Top Talkers", icon: Activity },
          { id: "flows", label: "Flow Telemetry", icon: Layers },
          { id: "topology", label: "LLDP/CDP Neighbors", icon: Share2 },
          { id: "paths", label: "Network Path Analysis", icon: Compass },
          { id: "anomalies", label: "Anomalies & Evidence", icon: ShieldAlert },
          { id: "demo", label: "Deterministic Scenarios", icon: Zap },
        ].map((tab) => {
          const Icon = tab.icon;
          const isSelected = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              onClick={() => setActiveTab(tab.id as any)}
              className={`flex items-center gap-2 px-3.5 py-2 rounded-lg transition whitespace-nowrap ${
                isSelected
                  ? "bg-cyan-500/20 text-cyan-400 border border-cyan-500/30"
                  : "text-slate-400 hover:text-slate-200 hover:bg-slate-800/60"
              }`}
            >
              <Icon className="w-4 h-4" />
              {tab.label}
            </button>
          );
        })}
      </div>

      {/* TAB 1: OVERVIEW & TOP TALKERS */}
      {activeTab === "overview" && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          {/* Top Sources */}
          <div className="bg-slate-900/80 border border-slate-800 p-5 rounded-xl space-y-4">
            <h3 className="text-sm font-semibold text-slate-200 flex items-center justify-between">
              <span>Top Source IP Talkers</span>
              <span className="text-xs text-slate-500 font-normal">
                Volume by Bytes
              </span>
            </h3>
            <div className="space-y-3">
              {(topTalkers?.top_sources || []).map((src: any, idx: number) => (
                <div key={idx} className="space-y-1">
                  <div className="flex justify-between text-xs text-slate-300">
                    <span className="font-mono text-cyan-400">{src.ip}</span>
                    <span className="text-slate-400">
                      {formatBps((src.bytes * 8) / 60)} ({src.percent}%)
                    </span>
                  </div>
                  <div className="w-full bg-slate-800 h-1.5 rounded-full overflow-hidden">
                    <div
                      className="bg-cyan-500 h-full rounded-full"
                      style={{ width: `${Math.min(100, src.percent * 2)}%` }}
                    />
                  </div>
                </div>
              ))}
              {(!topTalkers?.top_sources ||
                topTalkers.top_sources.length === 0) && (
                <p className="text-xs text-slate-500 py-3 text-center">
                  No active source flows recorded.
                </p>
              )}
            </div>
          </div>

          {/* Top Conversations */}
          <div className="bg-slate-900/80 border border-slate-800 p-5 rounded-xl space-y-4">
            <h3 className="text-sm font-semibold text-slate-200 flex items-center justify-between">
              <span>Top Network Conversations</span>
              <span className="text-xs text-slate-500 font-normal">
                Active Pairings
              </span>
            </h3>
            <div className="space-y-2.5">
              {(topTalkers?.top_conversations || []).map(
                (c: any, idx: number) => (
                  <div
                    key={idx}
                    className="flex items-center justify-between p-2.5 bg-slate-950/60 border border-slate-800/80 rounded-lg text-xs"
                  >
                    <div className="flex items-center gap-2 font-mono">
                      <span className="text-slate-300">{c.source_ip}</span>
                      <ArrowRight className="w-3 h-3 text-slate-500" />
                      <span className="text-cyan-400">{c.destination_ip}</span>
                      <span className="text-[10px] bg-slate-800 px-1.5 py-0.5 rounded text-slate-400 font-sans">
                        {c.protocol}
                      </span>
                    </div>
                    <div className="text-right text-slate-300 font-medium">
                      {formatBps((c.bytes * 8) / 60)}
                    </div>
                  </div>
                ),
              )}
              {(!topTalkers?.top_conversations ||
                topTalkers.top_conversations.length === 0) && (
                <p className="text-xs text-slate-500 py-3 text-center">
                  No conversations recorded yet.
                </p>
              )}
            </div>
          </div>
        </div>
      )}

      {/* TAB 2: FLOW TELEMETRY */}
      {activeTab === "flows" && (
        <div className="bg-slate-900/80 border border-slate-800 rounded-xl overflow-hidden">
          <div className="p-4 border-b border-slate-800 flex items-center justify-between">
            <h3 className="text-sm font-semibold text-slate-200">
              Normalized Flow Records
            </h3>
            <span className="text-xs text-slate-500">
              NetFlow / IPFIX Normalized Stream
            </span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-950/60 text-slate-400 uppercase text-[10px] border-b border-slate-800">
                <tr>
                  <th className="p-3">Timestamp</th>
                  <th className="p-3">Source</th>
                  <th className="p-3">Destination</th>
                  <th className="p-3">Protocol</th>
                  <th className="p-3">Application</th>
                  <th className="p-3">Bytes</th>
                  <th className="p-3">Packets</th>
                  <th className="p-3">Direction</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 text-slate-300">
                {flows.map((f: any) => (
                  <tr key={f.id} className="hover:bg-slate-800/40 font-mono">
                    <td className="p-3 text-slate-400 font-sans">
                      {new Date(f.timestamp).toLocaleTimeString()}
                    </td>
                    <td className="p-3 text-cyan-400">
                      {f.source_ip}:{f.source_port}
                    </td>
                    <td className="p-3 text-emerald-400">
                      {f.destination_ip}:{f.destination_port}
                    </td>
                    <td className="p-3 font-sans text-slate-400">
                      {f.protocol}
                    </td>
                    <td className="p-3 font-sans font-medium text-slate-200">
                      {f.application}
                    </td>
                    <td className="p-3 font-sans">
                      {f.bytes.toLocaleString()} B
                    </td>
                    <td className="p-3 font-sans">
                      {f.packets.toLocaleString()}
                    </td>
                    <td className="p-3 font-sans">
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] ${
                          f.direction === "INTERNAL"
                            ? "bg-blue-950 text-blue-400 border border-blue-800"
                            : "bg-purple-950 text-purple-400 border border-purple-800"
                        }`}
                      >
                        {f.direction}
                      </span>
                    </td>
                  </tr>
                ))}
                {flows.length === 0 && (
                  <tr>
                    <td
                      colSpan={8}
                      className="p-6 text-center text-slate-500 font-sans"
                    >
                      No flow records ingested yet. Trigger a scenario from the
                      Scenarios tab.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* TAB 3: TOPOLOGY & NEIGHBORS */}
      {activeTab === "topology" && (
        <div className="space-y-6">
          <div className="bg-slate-900/80 border border-slate-800 rounded-xl overflow-hidden">
            <div className="p-4 border-b border-slate-800 flex items-center justify-between">
              <h3 className="text-sm font-semibold text-slate-200">
                Discovered LLDP / CDP Neighbors
              </h3>
              <span className="text-xs text-slate-500">
                Auto-reconciled Physical Edges
              </span>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-950/60 text-slate-400 uppercase text-[10px] border-b border-slate-800">
                  <tr>
                    <th className="p-3">Local Device</th>
                    <th className="p-3">Local Port</th>
                    <th className="p-3">Remote System</th>
                    <th className="p-3">Remote Port</th>
                    <th className="p-3">Protocol</th>
                    <th className="p-3">Relationship</th>
                    <th className="p-3">Confidence</th>
                    <th className="p-3">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60 text-slate-300">
                  {neighbors.map((n: any) => (
                    <tr key={n.id} className="hover:bg-slate-800/40">
                      <td className="p-3 font-semibold text-slate-200">
                        Asset #{n.local_asset_id}
                      </td>
                      <td className="p-3 font-mono text-cyan-400">
                        {n.local_interface_name}
                      </td>
                      <td className="p-3 font-semibold text-emerald-400">
                        {n.remote_system_name}
                      </td>
                      <td className="p-3 font-mono text-slate-300">
                        {n.remote_port_id}
                      </td>
                      <td className="p-3 font-mono text-amber-400">
                        {n.protocol}
                      </td>
                      <td className="p-3">
                        <span className="px-2 py-0.5 rounded text-[10px] bg-slate-800 text-slate-300 border border-slate-700">
                          {n.relationship_type}
                        </span>
                      </td>
                      <td className="p-3 font-mono">
                        {Math.round(n.confidence * 100)}%
                      </td>
                      <td className="p-3">
                        <span className="px-2 py-0.5 rounded text-[10px] bg-emerald-950 text-emerald-400 border border-emerald-800">
                          {n.status}
                        </span>
                      </td>
                    </tr>
                  ))}
                  {neighbors.length === 0 && (
                    <tr>
                      <td
                        colSpan={8}
                        className="p-6 text-center text-slate-500"
                      >
                        No neighbors discovered yet. Run Scenario 5 to discover
                        neighbors.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>

          {/* Topology Changes Stream */}
          <div className="bg-slate-900/80 border border-slate-800 p-5 rounded-xl space-y-3">
            <h3 className="text-sm font-semibold text-slate-200">
              Recent Topology Events
            </h3>
            <div className="space-y-2">
              {topologyChanges.map((c: any) => (
                <div
                  key={c.change_id}
                  className="flex items-center justify-between p-3 bg-slate-950/60 border border-slate-800 rounded-lg text-xs"
                >
                  <div className="flex items-center gap-3">
                    <span className="p-1.5 bg-amber-500/10 border border-amber-500/30 rounded text-amber-400">
                      <ArrowUpDown className="w-4 h-4" />
                    </span>
                    <div>
                      <div className="font-semibold text-slate-200">
                        {c.change_type}
                      </div>
                      <div className="text-slate-400 text-[11px]">
                        Asset #{c.asset_id} • Interface{" "}
                        {c.details?.local_interface || "Link"}
                      </div>
                    </div>
                  </div>
                  <span className="text-[10px] text-slate-500">
                    {new Date(c.timestamp).toLocaleTimeString()}
                  </span>
                </div>
              ))}
              {topologyChanges.length === 0 && (
                <p className="text-xs text-slate-500 py-2">
                  No topology changes recorded.
                </p>
              )}
            </div>
          </div>
        </div>
      )}

      {/* TAB 4: PATH ANALYSIS */}
      {activeTab === "paths" && (
        <div className="space-y-6">
          <div className="bg-slate-900/80 border border-slate-800 p-5 rounded-xl space-y-4">
            <h3 className="text-sm font-semibold text-slate-200">
              End-to-End Network Path Analysis
            </h3>
            <div className="flex flex-wrap items-center gap-3">
              <input
                type="number"
                placeholder="Source Asset ID"
                value={pathSourceId}
                onChange={(e) => setPathSourceId(e.target.value)}
                className="bg-slate-950 border border-slate-800 px-3 py-1.5 rounded-lg text-xs text-slate-200 w-36"
              />
              <ArrowRight className="w-4 h-4 text-slate-500" />
              <input
                type="number"
                placeholder="Destination Asset ID"
                value={pathDestId}
                onChange={(e) => setPathDestId(e.target.value)}
                className="bg-slate-950 border border-slate-800 px-3 py-1.5 rounded-lg text-xs text-slate-200 w-36"
              />
              <button
                onClick={handleRunPathAnalysis}
                disabled={pathLoading}
                className="px-4 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-semibold rounded-lg transition"
              >
                {pathLoading ? "Analyzing..." : "Trace Path"}
              </button>
            </div>

            {pathResult && (
              <div className="mt-4 p-4 bg-slate-950/70 border border-slate-800 rounded-xl space-y-4">
                <div className="flex items-center justify-between border-b border-slate-800 pb-3">
                  <div>
                    <span className="text-xs text-slate-400">
                      Path Status:{" "}
                    </span>
                    <span
                      className={`text-xs font-bold px-2 py-0.5 rounded ${
                        pathResult.status === "HEALTHY"
                          ? "bg-emerald-950 text-emerald-400 border border-emerald-800"
                          : "bg-red-950 text-red-400 border border-red-800"
                      }`}
                    >
                      {pathResult.status} (Health Score:{" "}
                      {pathResult.health_score}/100)
                    </span>
                  </div>
                  {pathResult.bottleneck_hop && (
                    <div className="text-xs text-amber-400">
                      Bottleneck: {pathResult.bottleneck_hop.asset_name} (
                      {pathResult.bottleneck_hop.interface_utilization_percent}%
                      Util)
                    </div>
                  )}
                </div>

                {/* Hop Diagram */}
                <div className="flex flex-wrap items-center gap-2 pt-2">
                  {(pathResult.hops || []).map((hop: any, idx: number) => (
                    <React.Fragment key={idx}>
                      <div className="p-3 bg-slate-900 border border-slate-800 rounded-lg text-xs space-y-1 min-w-[130px]">
                        <div className="text-[10px] text-slate-500 font-mono">
                          Hop #{hop.hop_number}
                        </div>
                        <div className="font-semibold text-slate-200">
                          {hop.asset_name}
                        </div>
                        <div className="text-[11px] text-cyan-400">
                          {hop.asset_type}
                        </div>
                        <div className="text-[10px] text-slate-400">
                          Util: {hop.interface_utilization_percent}%
                        </div>
                      </div>
                      {idx < pathResult.hops.length - 1 && (
                        <ArrowRight className="w-4 h-4 text-slate-600" />
                      )}
                    </React.Fragment>
                  ))}
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* TAB 5: ANOMALIES & EVIDENCE */}
      {activeTab === "anomalies" && (
        <div className="space-y-4">
          <div className="bg-slate-900/80 border border-slate-800 rounded-xl overflow-hidden">
            <div className="p-4 border-b border-slate-800 flex items-center justify-between">
              <h3 className="text-sm font-semibold text-slate-200">
                Network Traffic & Interface Anomalies
              </h3>
              <span className="text-xs text-slate-500">
                Structured Evidence Feed
              </span>
            </div>
            <div className="divide-y divide-slate-800/60">
              {anomalies.map((a: any) => (
                <div
                  key={a.id}
                  className="p-4 hover:bg-slate-800/30 transition space-y-2 text-xs"
                >
                  <div className="flex items-center justify-between">
                    <div className="flex items-center gap-2">
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                          a.severity === "CRITICAL"
                            ? "bg-red-950 text-red-400 border border-red-800"
                            : "bg-amber-950 text-amber-400 border border-amber-800"
                        }`}
                      >
                        {a.severity}
                      </span>
                      <span className="font-semibold text-slate-200">
                        {a.anomaly_type}
                      </span>
                      <span className="text-slate-500 font-mono text-[11px]">
                        [{a.classification}]
                      </span>
                    </div>
                    <span className="text-slate-500">
                      {new Date(a.timestamp).toLocaleTimeString()}
                    </span>
                  </div>

                  <p className="text-slate-300">
                    {a.evidence?.reason ||
                      "Observable deviation from baseline."}
                  </p>

                  <div className="flex flex-wrap items-center gap-4 text-[11px] text-slate-400 font-mono pt-1">
                    {a.evidence?.observed_bps && (
                      <div>
                        Observed:{" "}
                        <span className="text-cyan-400 font-bold">
                          {formatBps(a.evidence.observed_bps)}
                        </span>
                      </div>
                    )}
                    {a.evidence?.baseline_mean_bps && (
                      <div>
                        Baseline:{" "}
                        <span className="text-slate-300">
                          {formatBps(a.evidence.baseline_mean_bps)}
                        </span>
                      </div>
                    )}
                    {a.deviation_percent && (
                      <div className="text-amber-400 font-bold">
                        +{a.deviation_percent}% deviation
                      </div>
                    )}
                    {a.correlated_incident_id && (
                      <div className="text-emerald-400 font-bold">
                        Correlated: {a.correlated_incident_id}
                      </div>
                    )}
                  </div>
                </div>
              ))}
              {anomalies.length === 0 && (
                <p className="p-6 text-center text-slate-500 text-xs">
                  No active anomalies detected. Baselines nominal.
                </p>
              )}
            </div>
          </div>
        </div>
      )}

      {/* TAB 6: DEMO SCENARIOS */}
      {activeTab === "demo" && (
        <div className="space-y-6">
          <div className="bg-slate-900/80 border border-slate-800 p-5 rounded-xl space-y-4">
            <div>
              <h3 className="text-sm font-semibold text-slate-200">
                Phase 5 Deterministic Scenarios Controller
              </h3>
              <p className="text-xs text-slate-400">
                Execute production-path simulated scenarios and observe
                real-time anomaly detection, correlation, and recovery.
              </p>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
              {[
                {
                  id: 1,
                  title: "1. Traffic Spike",
                  desc: "40 Mbps baseline -> 950 Mbps volumetric surge to PostgreSQL server.",
                  color: "border-amber-500/40 hover:border-amber-400",
                },
                {
                  id: 2,
                  title: "2. Interface Saturation",
                  desc: "Core-SW-01 Gi1/0/24 reaches 98% sustained bandwidth on 1 Gbps trunk.",
                  color: "border-red-500/40 hover:border-red-400",
                },
                {
                  id: 3,
                  title: "3. New Communication",
                  desc: "Host 10.50.1.15 communicates with previously unseen host on MySQL/3306.",
                  color: "border-blue-500/40 hover:border-blue-400",
                },
                {
                  id: 4,
                  title: "4. Core Switch Failure",
                  desc: "Core-SW-01 failure cascades to 35 cameras/PCs. Creates ONE correlated P1 incident.",
                  color: "border-rose-500/40 hover:border-rose-400",
                },
                {
                  id: 5,
                  title: "5. Topology Change",
                  desc: "Dist-SW-01 neighbor changes via LLDP to Core-SW-02-Backup.",
                  color: "border-purple-500/40 hover:border-purple-400",
                },
                {
                  id: 6,
                  title: "6. Recovery",
                  desc: "Core-SW-01 restored to UP. Downstream links recover and incident auto-resolves.",
                  color: "border-emerald-500/40 hover:border-emerald-400",
                },
              ].map((sc) => (
                <div
                  key={sc.id}
                  className={`p-4 bg-slate-950/70 border ${sc.color} rounded-xl space-y-3 transition`}
                >
                  <div className="font-bold text-xs text-slate-200">
                    {sc.title}
                  </div>
                  <p className="text-[11px] text-slate-400 leading-relaxed">
                    {sc.desc}
                  </p>
                  <button
                    onClick={() => handleRunScenario(sc.id)}
                    disabled={runningScenario !== null}
                    className="w-full flex items-center justify-center gap-1.5 px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-cyan-400 text-xs font-semibold rounded-lg border border-slate-700 transition"
                  >
                    <Play className="w-3.5 h-3.5" />
                    {runningScenario === sc.id ? "Running..." : "Run Scenario"}
                  </button>
                </div>
              ))}
            </div>

            {scenarioOutput && (
              <div className="mt-4 p-4 bg-slate-950 border border-cyan-800/60 rounded-xl space-y-2">
                <div className="flex items-center gap-2 text-cyan-400 font-bold text-xs">
                  <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                  {scenarioOutput.scenario} Result
                </div>
                <p className="text-xs text-slate-300 font-medium">
                  {scenarioOutput.summary}
                </p>
                <pre className="p-3 bg-slate-900 border border-slate-800 rounded-lg text-[11px] text-slate-400 overflow-x-auto font-mono">
                  {JSON.stringify(scenarioOutput.details, null, 2)}
                </pre>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
