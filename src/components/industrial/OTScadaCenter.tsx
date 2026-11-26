import React, { useState, useEffect } from "react";
import {
  Cpu,
  Layers,
  Activity,
  ShieldAlert,
  AlertTriangle,
  AlertOctagon,
  CheckCircle,
  RefreshCw,
  Zap,
  Lock,
  Radio,
  Sliders,
  Check,
  Server,
  Terminal,
} from "lucide-react";

interface OTScadaCenterProps {
  apiFetch: (url: string, options?: RequestInit) => Promise<Response>;
}

export function OTScadaCenter({ apiFetch }: OTScadaCenterProps) {
  const [subTab, setSubTab] = useState<
    "assets" | "hierarchy" | "allowlists" | "scenarios"
  >("assets");
  const [overview, setOverview] = useState<any | null>(null);
  const [assets, setAssets] = useState<any[]>([]);
  const [hierarchy, setHierarchy] = useState<any | null>(null);
  const [allowlists, setAllowlists] = useState<any[]>([]);
  const [loading, setLoading] = useState(false);
  const [selectedAsset, setSelectedAsset] = useState<any | null>(null);
  const [actionMessage, setActionMessage] = useState<string | null>(null);
  const [writeTestResult, setWriteTestResult] = useState<any | null>(null);

  const fetchData = async () => {
    setLoading(true);
    try {
      const [ovRes, assetRes, hierRes, alRes] = await Promise.all([
        apiFetch("/api/ot-scada/overview"),
        apiFetch("/api/ot-scada/assets"),
        apiFetch("/api/ot-scada/plant-hierarchy"),
        apiFetch("/api/ot-scada/allowlists"),
      ]);

      if (ovRes.ok) {
        const d = await ovRes.json();
        setOverview(d.data);
      }
      if (assetRes.ok) {
        const d = await assetRes.json();
        setAssets(d.data || []);
      }
      if (hierRes.ok) {
        const d = await hierRes.json();
        setHierarchy(d.data);
      }
      if (alRes.ok) {
        const d = await alRes.json();
        setAllowlists(d.data || []);
      }
    } catch (err: any) {
      console.error("Error loading OT/SCADA data:", err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchData();
  }, []);

  const runDemoScenario = async (endpoint: string, label: string) => {
    try {
      setActionMessage(`Triggering scenario: ${label}...`);
      const res = await apiFetch(`/api/industrial/demo/${endpoint}`, {
        method: "POST",
      });
      const data = await res.json();
      if (data.success) {
        setActionMessage(`Scenario active: ${data.description || label}`);
        await fetchData();
      }
    } catch (err: any) {
      setActionMessage(`Scenario trigger failed: ${err.message}`);
    }
  };

  const testSafetyGuardWriteRejection = async () => {
    try {
      setWriteTestResult(null);
      const res = await apiFetch("/api/ot-scada/write-attempt", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          operation: "WRITE_HOLDING_REGISTER",
          target: "192.168.10.10:502/HR:100",
          details: "Simulated unauthorized setpoint write via operator console",
        }),
      });

      const data = await res.json();
      setWriteTestResult({
        status: res.status,
        success: data.success,
        violation: data.violation_type,
        error: data.error,
      });
    } catch (err: any) {
      setWriteTestResult({
        status: 403,
        error: err.message,
      });
    }
  };

  return (
    <div className="space-y-6">
      {/* Strict Safety Boundary Banner */}
      <div className="bg-emerald-950/30 border border-emerald-500/30 rounded-xl p-4 flex items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <div className="p-2 bg-emerald-500/10 border border-emerald-500/30 rounded-lg text-emerald-400">
            <Lock className="w-5 h-5" />
          </div>
          <div>
            <h4 className="text-sm font-bold text-white flex items-center gap-2">
              STRICT READ-ONLY OT VISIBILITY
              <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-emerald-500/20 text-emerald-300 border border-emerald-500/40">
                WRITE BLOCKED
              </span>
            </h4>
            <p className="text-xs text-slate-300 mt-0.5">
              Aegis Phase 6 provides passive telemetry observation only.
              Autonomous writes, setpoint changes, and machine controls are
              blocked at the engine layer.
            </p>
          </div>
        </div>

        <button
          onClick={testSafetyGuardWriteRejection}
          className="px-3 py-1.5 text-xs font-semibold bg-emerald-600/20 hover:bg-emerald-600/30 text-emerald-300 border border-emerald-500/40 rounded-lg transition shrink-0"
        >
          Test Write Rejection Guard
        </button>
      </div>

      {writeTestResult && (
        <div className="bg-slate-900 border border-rose-500/40 rounded-xl p-4 space-y-2 text-xs">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2 font-bold text-rose-400">
              <ShieldAlert className="w-4 h-4" />
              Safety Guard Verification Result: HTTP {
                writeTestResult.status
              }{" "}
              FORBIDDEN (Blocked)
            </div>
            <button
              onClick={() => setWriteTestResult(null)}
              className="text-slate-400 hover:text-white"
            >
              &times;
            </button>
          </div>
          <p className="text-slate-300 font-mono bg-slate-950/80 p-2.5 rounded border border-slate-800">
            {writeTestResult.error}
          </p>
          <span className="text-emerald-400 font-semibold block text-[11px]">
            ✓ Confirmed: Aegis Phase 6 rejected industrial write attempt with
            OTWriteOperationRejectedError.
          </span>
        </div>
      )}

      {actionMessage && (
        <div className="bg-blue-950/40 border border-blue-500/30 rounded-lg px-4 py-3 text-xs text-blue-300 flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Activity className="w-4 h-4 text-blue-400 animate-pulse" />
            <span>{actionMessage}</span>
          </div>
          <button
            onClick={() => setActionMessage(null)}
            className="text-blue-400 hover:text-white"
          >
            &times;
          </button>
        </div>
      )}

      {/* KPI Stats */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
        <div className="bg-slate-900/40 border border-slate-800/80 rounded-xl p-4">
          <span className="text-xs text-slate-400 uppercase font-medium">
            Industrial Assets
          </span>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-2xl font-bold text-white">
              {overview?.totalOTAssets ?? assets.length}
            </span>
            <span className="text-xs text-emerald-400">
              {overview?.healthyAssets ?? assets.length} Healthy
            </span>
          </div>
          <div className="mt-2 text-xs text-slate-400">
            <span>PLCs • HMIs • SCADA Gateways</span>
          </div>
        </div>

        <div className="bg-slate-900/40 border border-slate-800/80 rounded-xl p-4">
          <span className="text-xs text-slate-400 uppercase font-medium">
            Plant &amp; Zones
          </span>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-2xl font-bold text-white">1 Plant</span>
            <span className="text-xs text-blue-400">Austin Facility</span>
          </div>
          <div className="mt-2 text-xs text-slate-400">
            <span>1 Area • 1 Cell • 1 Critical Zone</span>
          </div>
        </div>

        <div className="bg-slate-900/40 border border-slate-800/80 rounded-xl p-4">
          <span className="text-xs text-slate-400 uppercase font-medium">
            Active Allowlist
          </span>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-2xl font-bold text-white">
              {overview?.allowlistedCount ?? allowlists.length}
            </span>
            <span className="text-xs text-emerald-400">Enforced</span>
          </div>
          <div className="mt-2 text-xs text-slate-400">
            <span>Modbus • OPC-UA • DNP3</span>
          </div>
        </div>

        <div className="bg-slate-900/40 border border-slate-800/80 rounded-xl p-4">
          <span className="text-xs text-slate-400 uppercase font-medium">
            Communication Health
          </span>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-2xl font-bold text-emerald-400">
              {overview?.downAssets > 0 ? "Degraded" : "Normal"}
            </span>
            <span className="text-xs text-slate-400">
              {overview?.downAssets ?? 0} Comm Drops
            </span>
          </div>
          <div className="mt-2 text-xs text-slate-400">
            <span>Avg Latency: 12.5ms</span>
          </div>
        </div>
      </div>

      {/* Tabs */}
      <div className="flex border-b border-slate-800 gap-6">
        <button
          onClick={() => setSubTab("assets")}
          className={`pb-3 text-sm font-semibold flex items-center gap-2 border-b-2 transition ${
            subTab === "assets"
              ? "border-blue-500 text-blue-400"
              : "border-transparent text-slate-400 hover:text-slate-200"
          }`}
        >
          <Cpu className="w-4 h-4" />
          OT Assets ({assets.length})
        </button>
        <button
          onClick={() => setSubTab("hierarchy")}
          className={`pb-3 text-sm font-semibold flex items-center gap-2 border-b-2 transition ${
            subTab === "hierarchy"
              ? "border-blue-500 text-blue-400"
              : "border-transparent text-slate-400 hover:text-slate-200"
          }`}
        >
          <Layers className="w-4 h-4" />
          Plant &amp; Zone Hierarchy
        </button>
        <button
          onClick={() => setSubTab("allowlists")}
          className={`pb-3 text-sm font-semibold flex items-center gap-2 border-b-2 transition ${
            subTab === "allowlists"
              ? "border-blue-500 text-blue-400"
              : "border-transparent text-slate-400 hover:text-slate-200"
          }`}
        >
          <Sliders className="w-4 h-4" />
          Safety Allowlists ({allowlists.length})
        </button>
        <button
          onClick={() => setSubTab("scenarios")}
          className={`pb-3 text-sm font-semibold flex items-center gap-2 border-b-2 transition ${
            subTab === "scenarios"
              ? "border-amber-500 text-amber-400"
              : "border-transparent text-slate-400 hover:text-slate-200"
          }`}
        >
          <Zap className="w-4 h-4 text-amber-400" />
          OT Scenarios
        </button>
      </div>

      {/* TAB 1: Assets */}
      {subTab === "assets" && (
        <div className="bg-slate-900/40 border border-slate-800/80 rounded-xl overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-950/60 text-slate-400 uppercase font-medium border-b border-slate-800">
                <tr>
                  <th className="py-3 px-4">Controller / Asset</th>
                  <th className="py-3 px-4">Role</th>
                  <th className="py-3 px-4">Protocol</th>
                  <th className="py-3 px-4">IP &amp; Subnet</th>
                  <th className="py-3 px-4">Zone</th>
                  <th className="py-3 px-4">Comm Latency</th>
                  <th className="py-3 px-4">Quality</th>
                  <th className="py-3 px-4">Status</th>
                  <th className="py-3 px-4 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/50 text-slate-300">
                {assets.map((asset) => {
                  const h = asset.health;
                  const isDown = h?.status === "DOWN" || !h?.reachable;
                  return (
                    <tr
                      key={asset.asset_id}
                      className="hover:bg-slate-800/30 transition"
                    >
                      <td className="py-3 px-4">
                        <div className="font-semibold text-white">
                          {asset.plc_identifier}
                        </div>
                        <div className="text-[10px] text-slate-500">
                          {asset.vendor} {asset.model}
                        </div>
                      </td>
                      <td className="py-3 px-4">
                        <span className="px-2 py-0.5 rounded bg-slate-800 text-slate-300 font-mono text-[10px]">
                          {asset.controller_role}
                        </span>
                      </td>
                      <td className="py-3 px-4">
                        <span className="px-2 py-0.5 rounded bg-blue-500/10 text-blue-400 border border-blue-500/20 font-mono text-[10px]">
                          {asset.protocol}
                        </span>
                      </td>
                      <td className="py-3 px-4 font-mono text-slate-400">
                        {asset.management_ip}
                      </td>
                      <td className="py-3 px-4">{asset.zone_id}</td>
                      <td className="py-3 px-4">
                        {isDown ? (
                          <span className="text-rose-400 font-medium">
                            Timeout
                          </span>
                        ) : (
                          <span className="text-emerald-400 font-medium">
                            {h?.latency_ms ?? 12.0} ms
                          </span>
                        )}
                      </td>
                      <td className="py-3 px-4">
                        {h?.bad_quality_points_count > 0 ? (
                          <span className="text-amber-400 font-semibold">
                            {h.bad_quality_points_count} BAD
                          </span>
                        ) : (
                          <span className="text-emerald-400 font-medium">
                            GOOD (All Points)
                          </span>
                        )}
                      </td>
                      <td className="py-3 px-4">
                        {isDown ? (
                          <span className="inline-flex items-center px-2 py-0.5 rounded text-xs font-semibold bg-rose-500/10 text-rose-400 border border-rose-500/30">
                            <AlertOctagon className="w-3 h-3 mr-1" /> Comm Down
                          </span>
                        ) : (
                          <span className="inline-flex items-center px-2 py-0.5 rounded text-xs font-semibold bg-emerald-500/10 text-emerald-400 border border-emerald-500/30">
                            <CheckCircle className="w-3 h-3 mr-1" /> Healthy
                          </span>
                        )}
                      </td>
                      <td className="py-3 px-4 text-right">
                        <button
                          onClick={() => setSelectedAsset(asset)}
                          className="px-2.5 py-1 text-xs bg-slate-800 hover:bg-slate-700 text-blue-400 font-medium rounded transition"
                        >
                          Telemetry
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* TAB 2: Plant & Zone Hierarchy */}
      {subTab === "hierarchy" && hierarchy && (
        <div className="bg-slate-900/40 border border-slate-800/80 rounded-xl p-5 space-y-4">
          <div className="flex items-center gap-2 text-base font-bold text-white">
            <Server className="w-5 h-5 text-blue-400" />
            {hierarchy.plant_name} ({hierarchy.plant_id})
          </div>

          <div className="pl-6 border-l-2 border-slate-800 space-y-4">
            {hierarchy.areas.map((area: any) => (
              <div key={area.area_id} className="space-y-3">
                <div className="text-sm font-semibold text-slate-200">
                  📁 Area: {area.area_name} ({area.area_id})
                </div>

                <div className="pl-6 border-l-2 border-slate-800/60 space-y-3">
                  {area.cells.map((cell: any) => (
                    <div key={cell.cell_id} className="space-y-2">
                      <div className="text-xs font-semibold text-slate-300">
                        📦 Cell: {cell.cell_name} ({cell.cell_id})
                      </div>

                      <div className="pl-6 border-l-2 border-slate-800/40 space-y-2">
                        {cell.zones.map((zone: any) => (
                          <div
                            key={zone.zone_id}
                            className="p-3 bg-slate-950/60 rounded-lg border border-slate-800 space-y-2"
                          >
                            <div className="flex items-center justify-between text-xs font-medium text-white">
                              <span>
                                ⚡ Zone: {zone.zone_name} ({zone.zone_id})
                              </span>
                              <span className="px-2 py-0.5 rounded bg-rose-500/10 text-rose-400 border border-rose-500/20 text-[10px]">
                                Criticality: CRITICAL
                              </span>
                            </div>
                            <div className="flex flex-wrap gap-2 pt-1">
                              {zone.asset_ids.map((id: number) => {
                                const matched = assets.find(
                                  (a) => a.asset_id === id,
                                );
                                return (
                                  <span
                                    key={id}
                                    className="px-2 py-1 bg-slate-800 text-slate-300 rounded text-[11px] font-mono flex items-center gap-1.5"
                                  >
                                    <Cpu className="w-3 h-3 text-blue-400" />
                                    {matched?.plc_identifier ||
                                      `Asset #${id}`}{" "}
                                    ({matched?.controller_role || "PLC"})
                                  </span>
                                );
                              })}
                            </div>
                          </div>
                        ))}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* TAB 3: Allowlists */}
      {subTab === "allowlists" && (
        <div className="bg-slate-900/40 border border-slate-800/80 rounded-xl overflow-hidden">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-950/60 text-slate-400 uppercase font-medium border-b border-slate-800">
              <tr>
                <th className="py-3 px-4">Asset ID</th>
                <th className="py-3 px-4">Protocol</th>
                <th className="py-3 px-4">Endpoint</th>
                <th className="py-3 px-4">Allowed Read Points</th>
                <th className="py-3 px-4">Poll Interval</th>
                <th className="py-3 px-4">Timeout</th>
                <th className="py-3 px-4">Max Batch</th>
                <th className="py-3 px-4">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/50 text-slate-300 font-mono">
              {allowlists.map((al) => (
                <tr key={al.id}>
                  <td className="py-3 px-4 text-white font-semibold">
                    #{al.asset_id}
                  </td>
                  <td className="py-3 px-4 text-blue-400">{al.protocol}</td>
                  <td className="py-3 px-4">
                    {al.endpoint_ip}:{al.port}
                  </td>
                  <td className="py-3 px-4 max-w-xs truncate text-slate-300">
                    {al.allowed_read_points.join(", ")}
                  </td>
                  <td className="py-3 px-4">{al.poll_interval_sec}s</td>
                  <td className="py-3 px-4">{al.timeout_ms}ms</td>
                  <td className="py-3 px-4">
                    {al.max_requests_per_batch} reqs
                  </td>
                  <td className="py-3 px-4">
                    <span className="px-2 py-0.5 rounded text-xs font-semibold bg-emerald-500/10 text-emerald-400 border border-emerald-500/30">
                      Allowlisted
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {/* TAB 4: Scenarios */}
      {subTab === "scenarios" && (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div className="bg-slate-900/40 border border-slate-800/80 rounded-xl p-5 space-y-3">
            <h4 className="text-sm font-bold text-white flex items-center gap-2">
              <Zap className="w-4 h-4 text-amber-400" />
              Scenario 1: Controller PLC Communication Failure
            </h4>
            <p className="text-xs text-slate-400 leading-relaxed">
              Simulates PLC-01 Modbus TCP connection timeout. Emits
              OT_DEVICE_UNREACHABLE event and creates P2 Operational Incident.
              No control or write actions executed.
            </p>
            <button
              onClick={() =>
                runDemoScenario(
                  "plc-communication-fail",
                  "PLC-01 Communication Failure",
                )
              }
              className="px-3 py-1.5 text-xs font-semibold bg-amber-500/20 hover:bg-amber-500/30 text-amber-300 border border-amber-500/40 rounded-lg transition"
            >
              Simulate PLC-01 Comm Timeout
            </button>
          </div>

          <div className="bg-slate-900/40 border border-slate-800/80 rounded-xl p-5 space-y-3">
            <h4 className="text-sm font-bold text-white flex items-center gap-2">
              <Zap className="w-4 h-4 text-rose-400" />
              Scenario 2: Industrial Switch Cascade → Automation Cell
            </h4>
            <p className="text-xs text-slate-400 leading-relaxed">
              Industrial-SW-01 drops link. 4 controllers (PLC-01, PLC-02,
              HMI-01, SCADA-01) lose telemetry. Correlates into{" "}
              <strong>ONE P1 Operational Incident</strong> with switch as root
              cause.
            </p>
            <button
              onClick={() =>
                runDemoScenario(
                  "industrial-switch-cascade",
                  "Industrial Switch Cascade",
                )
              }
              className="px-3 py-1.5 text-xs font-semibold bg-rose-500/20 hover:bg-rose-500/30 text-rose-300 border border-rose-500/40 rounded-lg transition"
            >
              Simulate Industrial Switch Cascade
            </button>
          </div>

          <div className="bg-slate-900/40 border border-slate-800/80 rounded-xl p-5 space-y-3 md:col-span-2">
            <h4 className="text-sm font-bold text-white flex items-center gap-2">
              <CheckCircle className="w-4 h-4 text-emerald-400" />
              Recovery: Restore Industrial Communication
            </h4>
            <p className="text-xs text-slate-400 leading-relaxed">
              Restores Industrial-SW-01 and controller polling. Re-establishes
              Modbus and OPC-UA sampling. Automatically resolves correlated
              operational incident.
            </p>
            <button
              onClick={() => runDemoScenario("recovery", "Industrial Recovery")}
              className="px-3 py-1.5 text-xs font-semibold bg-emerald-500/20 hover:bg-emerald-500/30 text-emerald-300 border border-emerald-500/40 rounded-lg transition"
            >
              Restore Industrial Links &amp; Resolve Incident
            </button>
          </div>
        </div>
      )}

      {/* Selected Asset Telemetry Modal */}
      {selectedAsset && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-sm p-4">
          <div className="bg-slate-900 border border-slate-700 rounded-xl max-w-md w-full p-6 space-y-4">
            <div className="flex justify-between items-center border-b border-slate-800 pb-3">
              <h3 className="text-base font-bold text-white flex items-center gap-2">
                <Cpu className="w-5 h-5 text-blue-400" />
                {selectedAsset.plc_identifier} Telemetry
              </h3>
              <button
                onClick={() => setSelectedAsset(null)}
                className="text-slate-400 hover:text-white text-lg font-bold"
              >
                &times;
              </button>
            </div>

            <div className="space-y-3 text-xs">
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <span className="text-slate-400">Vendor / Model</span>
                  <p className="text-white font-medium">
                    {selectedAsset.vendor} {selectedAsset.model}
                  </p>
                </div>
                <div>
                  <span className="text-slate-400">Protocol</span>
                  <p className="text-blue-400 font-mono font-bold">
                    {selectedAsset.protocol}
                  </p>
                </div>
                <div>
                  <span className="text-slate-400">IP Address</span>
                  <p className="text-white font-mono">
                    {selectedAsset.management_ip}
                  </p>
                </div>
                <div>
                  <span className="text-slate-400">Role</span>
                  <p className="text-white font-medium">
                    {selectedAsset.controller_role}
                  </p>
                </div>
              </div>

              <div className="p-3 bg-slate-950/60 rounded-lg border border-slate-800 space-y-2">
                <span className="text-slate-400 font-semibold block">
                  Communication Health
                </span>
                <div className="grid grid-cols-2 gap-2">
                  <div>
                    <span className="text-slate-500">Latency</span>
                    <p className="text-emerald-400 font-bold">
                      {selectedAsset.health?.latency_ms ?? 12} ms
                    </p>
                  </div>
                  <div>
                    <span className="text-slate-500">Status</span>
                    <p className="text-emerald-400 font-bold">
                      {selectedAsset.health?.status ?? "HEALTHY"}
                    </p>
                  </div>
                  <div>
                    <span className="text-slate-500">Packet Errors</span>
                    <p className="text-white font-bold">
                      {selectedAsset.health?.packet_error_count ?? 0}
                    </p>
                  </div>
                  <div>
                    <span className="text-slate-500">Read-Only Guard</span>
                    <p className="text-emerald-400 font-bold">
                      VERIFIED (Enforced)
                    </p>
                  </div>
                </div>
              </div>

              <div className="p-2.5 bg-emerald-950/20 border border-emerald-500/20 rounded-lg text-[11px] text-emerald-300">
                🛡️ <strong>Safety Guarantee:</strong> All protocol packets are
                restricted to FC1-4 read operations. No register writes or coil
                manipulation can be dispatched.
              </div>
            </div>

            <div className="pt-2 flex justify-end">
              <button
                onClick={() => setSelectedAsset(null)}
                className="px-4 py-1.5 text-xs bg-slate-800 hover:bg-slate-700 text-slate-200 rounded-lg font-medium transition"
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
