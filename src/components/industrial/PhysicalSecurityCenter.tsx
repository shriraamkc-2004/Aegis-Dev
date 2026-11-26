import React, { useState, useEffect } from "react";
import {
  Camera,
  HardDrive,
  Shield,
  Activity,
  AlertTriangle,
  AlertOctagon,
  CheckCircle,
  RefreshCw,
  Play,
  Eye,
  Sliders,
  Check,
  Zap,
  Lock,
} from "lucide-react";

interface PhysicalSecurityCenterProps {
  apiFetch: (url: string, options?: RequestInit) => Promise<Response>;
}

export function PhysicalSecurityCenter({
  apiFetch,
}: PhysicalSecurityCenterProps) {
  const [subTab, setSubTab] = useState<
    "cameras" | "nvrs" | "access_control" | "scenarios"
  >("cameras");
  const [overview, setOverview] = useState<any | null>(null);
  const [cameras, setCameras] = useState<any[]>([]);
  const [nvrs, setNvrs] = useState<any[]>([]);
  const [controllers, setControllers] = useState<any[]>([]);
  const [loading, setLoading] = useState(false);
  const [selectedCamera, setSelectedCamera] = useState<any | null>(null);
  const [demoStatus, setDemoStatus] = useState<string | null>(null);
  const [actionMessage, setActionMessage] = useState<string | null>(null);

  const fetchData = async () => {
    setLoading(true);
    try {
      const [ovRes, camRes, nvrRes, ctrlRes] = await Promise.all([
        apiFetch("/api/physical-security/overview"),
        apiFetch("/api/physical-security/cameras"),
        apiFetch("/api/physical-security/nvrs"),
        apiFetch("/api/physical-security/access-controllers"),
      ]);

      if (ovRes.ok) {
        const d = await ovRes.json();
        setOverview(d.data);
      }
      if (camRes.ok) {
        const d = await camRes.json();
        setCameras(d.data || []);
      }
      if (nvrRes.ok) {
        const d = await nvrRes.json();
        setNvrs(d.data || []);
      }
      if (ctrlRes.ok) {
        const d = await ctrlRes.json();
        setControllers(d.data || []);
      }
    } catch (err: any) {
      console.error("Error loading physical security data:", err);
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
        setDemoStatus(data.scenario || label);
        setActionMessage(`Scenario active: ${data.description || label}`);
        await fetchData();
      }
    } catch (err: any) {
      setActionMessage(`Scenario trigger failed: ${err.message}`);
    }
  };

  const getHealthBadge = (healthState: string) => {
    switch (healthState) {
      case "ONLINE":
        return (
          <span className="inline-flex items-center px-2 py-0.5 rounded text-xs font-semibold bg-emerald-500/10 text-emerald-400 border border-emerald-500/30">
            <CheckCircle className="w-3 h-3 mr-1" /> Online
          </span>
        );
      case "STREAM_FAILURE":
        return (
          <span className="inline-flex items-center px-2 py-0.5 rounded text-xs font-semibold bg-amber-500/10 text-amber-400 border border-amber-500/30">
            <AlertTriangle className="w-3 h-3 mr-1" /> Stream Fail
          </span>
        );
      case "DEGRADED":
        return (
          <span className="inline-flex items-center px-2 py-0.5 rounded text-xs font-semibold bg-yellow-500/10 text-yellow-400 border border-yellow-500/30">
            <AlertTriangle className="w-3 h-3 mr-1" /> Degraded
          </span>
        );
      case "OFFLINE":
        return (
          <span className="inline-flex items-center px-2 py-0.5 rounded text-xs font-semibold bg-rose-500/10 text-rose-400 border border-rose-500/30">
            <AlertOctagon className="w-3 h-3 mr-1" /> Offline
          </span>
        );
      default:
        return (
          <span className="inline-flex items-center px-2 py-0.5 rounded text-xs font-semibold bg-slate-500/10 text-slate-400 border border-slate-500/30">
            {healthState}
          </span>
        );
    }
  };

  return (
    <div className="space-y-6">
      {/* Header & Notice */}
      <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-5 flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-3">
            <div className="p-2.5 bg-blue-500/10 border border-blue-500/20 rounded-lg text-blue-400">
              <Camera className="w-6 h-6" />
            </div>
            <div>
              <h2 className="text-xl font-bold text-white tracking-tight">
                Physical Security & CCTV/NVR Monitoring
              </h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Multi-stage camera health verification (ICMP + ONVIF + RTSP),
                storage pool monitoring, and safe access control visibility.
              </p>
            </div>
          </div>
        </div>

        <div className="flex items-center gap-3">
          <div className="text-xs px-3 py-1.5 rounded-lg bg-slate-800/80 border border-slate-700/60 text-slate-300 flex items-center gap-2">
            <Lock className="w-3.5 h-3.5 text-blue-400" />
            <span>Zero Video Storage (Telemetry Only)</span>
          </div>
          <button
            onClick={fetchData}
            disabled={loading}
            className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-300 bg-slate-800 hover:bg-slate-700 rounded-lg border border-slate-700 transition"
          >
            <RefreshCw
              className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`}
            />
            Refresh
          </button>
        </div>
      </div>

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

      {/* KPI Overview Cards */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
        <div className="bg-slate-900/40 border border-slate-800/80 rounded-xl p-4">
          <span className="text-xs text-slate-400 uppercase font-medium">
            CCTV Cameras
          </span>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-2xl font-bold text-white">
              {overview?.totalCameras ?? cameras.length}
            </span>
            <span className="text-xs text-emerald-400">
              {overview?.onlineCameras ??
                cameras.filter((c) => c.health?.health_state === "ONLINE")
                  .length}{" "}
              Online
            </span>
          </div>
          <div className="mt-2 text-xs text-slate-400 flex items-center gap-2">
            <span className="text-amber-400 font-semibold">
              {overview?.streamFailures ?? 0} Stream Fails
            </span>
            <span>•</span>
            <span className="text-rose-400 font-semibold">
              {overview?.offlineCameras ?? 0} Offline
            </span>
          </div>
        </div>

        <div className="bg-slate-900/40 border border-slate-800/80 rounded-xl p-4">
          <span className="text-xs text-slate-400 uppercase font-medium">
            NVR Storage Pools
          </span>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-2xl font-bold text-white">
              {overview?.totalNVRs ?? nvrs.length}
            </span>
            <span className="text-xs text-slate-300">NVR-01 Active</span>
          </div>
          <div className="mt-2 text-xs text-slate-400">
            {overview?.nvrStorageCritical ? (
              <span className="text-rose-400 font-semibold">
                Critical Storage Exhaustion!
              </span>
            ) : overview?.nvrStorageWarnings ? (
              <span className="text-amber-400 font-semibold">
                Warning: Storage &gt; 85%
              </span>
            ) : (
              <span className="text-emerald-400 font-semibold">
                Storage Normal (&lt; 85%)
              </span>
            )}
          </div>
        </div>

        <div className="bg-slate-900/40 border border-slate-800/80 rounded-xl p-4">
          <span className="text-xs text-slate-400 uppercase font-medium">
            Access Control
          </span>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-2xl font-bold text-white">
              {overview?.accessControllersCount ?? controllers.length}
            </span>
            <span className="text-xs text-emerald-400">
              {overview?.accessControllersOnline ?? controllers.length} Online
            </span>
          </div>
          <div className="mt-2 text-xs text-slate-400">
            <span>6 Secure Doors • 12 RFID Readers</span>
          </div>
        </div>

        <div className="bg-slate-900/40 border border-slate-800/80 rounded-xl p-4">
          <span className="text-xs text-slate-400 uppercase font-medium">
            Correlation Status
          </span>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-2xl font-bold text-blue-400">Active</span>
            <span className="text-xs text-slate-400">
              Phase 3 &amp; 4 Linked
            </span>
          </div>
          <div className="mt-2 text-xs text-slate-400">
            <span>Switch → CCTV Cascade Ready</span>
          </div>
        </div>
      </div>

      {/* Navigation Sub-Tabs */}
      <div className="flex border-b border-slate-800 gap-6">
        <button
          onClick={() => setSubTab("cameras")}
          className={`pb-3 text-sm font-semibold flex items-center gap-2 border-b-2 transition ${
            subTab === "cameras"
              ? "border-blue-500 text-blue-400"
              : "border-transparent text-slate-400 hover:text-slate-200"
          }`}
        >
          <Camera className="w-4 h-4" />
          CCTV Cameras ({cameras.length})
        </button>
        <button
          onClick={() => setSubTab("nvrs")}
          className={`pb-3 text-sm font-semibold flex items-center gap-2 border-b-2 transition ${
            subTab === "nvrs"
              ? "border-blue-500 text-blue-400"
              : "border-transparent text-slate-400 hover:text-slate-200"
          }`}
        >
          <HardDrive className="w-4 h-4" />
          NVR / Storage ({nvrs.length})
        </button>
        <button
          onClick={() => setSubTab("access_control")}
          className={`pb-3 text-sm font-semibold flex items-center gap-2 border-b-2 transition ${
            subTab === "access_control"
              ? "border-blue-500 text-blue-400"
              : "border-transparent text-slate-400 hover:text-slate-200"
          }`}
        >
          <Shield className="w-4 h-4" />
          Access Control ({controllers.length})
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
          Deterministic Scenarios
        </button>
      </div>

      {/* TAB 1: CCTV Cameras Table */}
      {subTab === "cameras" && (
        <div className="bg-slate-900/40 border border-slate-800/80 rounded-xl overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-950/60 text-slate-400 uppercase font-medium border-b border-slate-800">
                <tr>
                  <th className="py-3 px-4">Camera</th>
                  <th className="py-3 px-4">Type</th>
                  <th className="py-3 px-4">IP Address</th>
                  <th className="py-3 px-4">Location</th>
                  <th className="py-3 px-4">Network</th>
                  <th className="py-3 px-4">ONVIF</th>
                  <th className="py-3 px-4">RTSP Stream</th>
                  <th className="py-3 px-4">Health State</th>
                  <th className="py-3 px-4 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/50 text-slate-300">
                {cameras.map((cam) => {
                  const h = cam.health;
                  return (
                    <tr
                      key={cam.asset_id}
                      className="hover:bg-slate-800/30 transition"
                    >
                      <td className="py-3 px-4">
                        <div className="font-semibold text-white">
                          {cam.camera_name}
                        </div>
                        <div className="text-[10px] text-slate-500">
                          {cam.manufacturer} {cam.model}
                        </div>
                      </td>
                      <td className="py-3 px-4">
                        <span className="px-2 py-0.5 rounded bg-slate-800 text-slate-300 font-mono text-[10px]">
                          {cam.camera_type}
                        </span>
                      </td>
                      <td className="py-3 px-4 font-mono text-slate-400">
                        {cam.management_ip}
                      </td>
                      <td className="py-3 px-4">{cam.location}</td>
                      <td className="py-3 px-4">
                        {h?.reachable ? (
                          <span className="text-emerald-400 font-medium">
                            Reachable ({h.latency_ms}ms)
                          </span>
                        ) : (
                          <span className="text-rose-400 font-medium">
                            Unreachable
                          </span>
                        )}
                      </td>
                      <td className="py-3 px-4">
                        {h?.onvif_state === "RESPONDING" ? (
                          <span className="text-emerald-400">Responding</span>
                        ) : (
                          <span className="text-slate-500">
                            {h?.onvif_state || "N/A"}
                          </span>
                        )}
                      </td>
                      <td className="py-3 px-4">
                        {h?.stream_state === "STREAM_AVAILABLE" ? (
                          <span className="text-emerald-400 font-medium">
                            Available
                          </span>
                        ) : h?.stream_state === "STREAM_DEGRADED" ? (
                          <span className="text-yellow-400 font-medium">
                            Degraded (FPS)
                          </span>
                        ) : (
                          <span className="text-amber-400 font-medium">
                            {h?.stream_state || "Timeout"}
                          </span>
                        )}
                      </td>
                      <td className="py-3 px-4">
                        {getHealthBadge(h?.health_state || "ONLINE")}
                      </td>
                      <td className="py-3 px-4 text-right">
                        <button
                          onClick={() => setSelectedCamera(cam)}
                          className="px-2.5 py-1 text-xs bg-slate-800 hover:bg-slate-700 text-blue-400 font-medium rounded transition"
                        >
                          Details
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

      {/* TAB 2: NVR Storage Pool */}
      {subTab === "nvrs" && (
        <div className="space-y-4">
          {nvrs.map((nvr) => {
            const h = nvr.health;
            const util = h?.storage_utilization_pct ?? 70;
            return (
              <div
                key={nvr.asset_id}
                className="bg-slate-900/40 border border-slate-800/80 rounded-xl p-5 space-y-4"
              >
                <div className="flex items-center justify-between">
                  <div>
                    <h3 className="text-base font-bold text-white flex items-center gap-2">
                      <HardDrive className="w-5 h-5 text-blue-400" />
                      {nvr.nvr_identity} — {nvr.vendor} {nvr.model}
                    </h3>
                    <p className="text-xs text-slate-400 mt-1">
                      Management IP:{" "}
                      <span className="font-mono text-slate-300">
                        {nvr.management_ip}
                      </span>{" "}
                      • Firmware: {nvr.firmware}
                    </p>
                  </div>
                  <div>
                    {h?.storage_health === "CRITICAL" ? (
                      <span className="px-3 py-1 bg-rose-500/10 text-rose-400 border border-rose-500/30 rounded-lg text-xs font-semibold">
                        Critical Storage Exhaustion
                      </span>
                    ) : h?.storage_health === "WARNING" ? (
                      <span className="px-3 py-1 bg-amber-500/10 text-amber-400 border border-amber-500/30 rounded-lg text-xs font-semibold">
                        Storage Warning
                      </span>
                    ) : (
                      <span className="px-3 py-1 bg-emerald-500/10 text-emerald-400 border border-emerald-500/30 rounded-lg text-xs font-semibold">
                        Storage Health Normal
                      </span>
                    )}
                  </div>
                </div>

                {/* Storage Capacity Bar */}
                <div className="space-y-2">
                  <div className="flex justify-between text-xs text-slate-400">
                    <span>
                      Pool Utilization:{" "}
                      <strong className="text-white">{util}%</strong>
                    </span>
                    <span>
                      {nvr.storage_used_gb} GB used of {nvr.storage_capacity_gb}{" "}
                      GB
                    </span>
                  </div>
                  <div className="w-full bg-slate-800 h-2.5 rounded-full overflow-hidden">
                    <div
                      className={`h-full transition-all duration-500 ${
                        util >= 95
                          ? "bg-rose-500"
                          : util >= 85
                            ? "bg-amber-500"
                            : "bg-emerald-500"
                      }`}
                      style={{ width: `${util}%` }}
                    />
                  </div>
                </div>

                <div className="grid grid-cols-3 gap-4 pt-2 text-xs">
                  <div className="p-3 bg-slate-950/40 rounded-lg border border-slate-800">
                    <span className="text-slate-400">Channel Capacity</span>
                    <p className="text-base font-bold text-white mt-1">
                      {nvr.configured_channels} / {nvr.channel_capacity}{" "}
                      Channels
                    </p>
                  </div>
                  <div className="p-3 bg-slate-950/40 rounded-lg border border-slate-800">
                    <span className="text-slate-400">Offline Channels</span>
                    <p
                      className={`text-base font-bold mt-1 ${h?.offline_channels_count > 0 ? "text-rose-400" : "text-emerald-400"}`}
                    >
                      {h?.offline_channels_count ?? 0} Offline
                    </p>
                  </div>
                  <div className="p-3 bg-slate-950/40 rounded-lg border border-slate-800">
                    <span className="text-slate-400">Recording Service</span>
                    <p className="text-base font-bold text-emerald-400 mt-1">
                      {h?.recording_service_status ?? "RUNNING"}
                    </p>
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* TAB 3: Access Control */}
      {subTab === "access_control" && (
        <div className="space-y-4">
          <div className="bg-slate-900/40 border border-slate-800/80 rounded-xl overflow-hidden">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-950/60 text-slate-400 uppercase font-medium border-b border-slate-800">
                <tr>
                  <th className="py-3 px-4">Controller</th>
                  <th className="py-3 px-4">Vendor &amp; Model</th>
                  <th className="py-3 px-4">IP</th>
                  <th className="py-3 px-4">Doors</th>
                  <th className="py-3 px-4">Readers</th>
                  <th className="py-3 px-4">Tamper Status</th>
                  <th className="py-3 px-4">Power / Battery</th>
                  <th className="py-3 px-4">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/50 text-slate-300">
                {controllers.map((ctrl) => (
                  <tr key={ctrl.asset_id}>
                    <td className="py-3 px-4 font-semibold text-white">
                      {ctrl.controller_name}
                    </td>
                    <td className="py-3 px-4">
                      {ctrl.vendor} {ctrl.model}
                    </td>
                    <td className="py-3 px-4 font-mono text-slate-400">
                      {ctrl.management_ip}
                    </td>
                    <td className="py-3 px-4">{ctrl.doors_count} Doors</td>
                    <td className="py-3 px-4">{ctrl.readers_count} Readers</td>
                    <td className="py-3 px-4">
                      {ctrl.tamper_status === "NORMAL" ? (
                        <span className="text-emerald-400 font-medium">
                          Enclosure Secured
                        </span>
                      ) : (
                        <span className="text-rose-400 font-bold">
                          Tamper Alarm
                        </span>
                      )}
                    </td>
                    <td className="py-3 px-4 text-emerald-400 font-medium">
                      {ctrl.battery_status}
                    </td>
                    <td className="py-3 px-4">
                      <span className="px-2 py-0.5 rounded text-xs font-semibold bg-emerald-500/10 text-emerald-400 border border-emerald-500/30">
                        {ctrl.status}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* TAB 4: Deterministic Scenarios */}
      {subTab === "scenarios" && (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div className="bg-slate-900/40 border border-slate-800/80 rounded-xl p-5 space-y-3">
            <h4 className="text-sm font-bold text-white flex items-center gap-2">
              <Zap className="w-4 h-4 text-amber-400" />
              Scenario 1: Camera RTSP Stream Failure
            </h4>
            <p className="text-xs text-slate-400 leading-relaxed">
              Simulates network-reachable cameras (Camera-001..003) failing the
              RTSP video stream handshake. Proves reachability is not confused
              with stream health.
            </p>
            <button
              onClick={() =>
                runDemoScenario("cctv-stream-fail", "CCTV RTSP Stream Failure")
              }
              className="px-3 py-1.5 text-xs font-semibold bg-amber-500/20 hover:bg-amber-500/30 text-amber-300 border border-amber-500/40 rounded-lg transition"
            >
              Simulate Stream Failure
            </button>
          </div>

          <div className="bg-slate-900/40 border border-slate-800/80 rounded-xl p-5 space-y-3">
            <h4 className="text-sm font-bold text-white flex items-center gap-2">
              <Zap className="w-4 h-4 text-amber-400" />
              Scenario 2: NVR Storage Critical Exhaustion
            </h4>
            <p className="text-xs text-slate-400 leading-relaxed">
              Simulates NVR-01 storage reaching 98% utilization (&gt;95%
              threshold). Emits NVR_STORAGE_CRITICAL and links to existing P2
              Operational Incident.
            </p>
            <button
              onClick={() =>
                runDemoScenario(
                  "nvr-storage-warning",
                  "NVR Storage Critical Warning",
                )
              }
              className="px-3 py-1.5 text-xs font-semibold bg-rose-500/20 hover:bg-rose-500/30 text-rose-300 border border-rose-500/40 rounded-lg transition"
            >
              Simulate NVR 98% Full
            </button>
          </div>

          <div className="bg-slate-900/40 border border-slate-800/80 rounded-xl p-5 space-y-3">
            <h4 className="text-sm font-bold text-white flex items-center gap-2">
              <Zap className="w-4 h-4 text-rose-400" />
              Scenario 3: Access Switch Cascade → 35 CCTV Cameras
            </h4>
            <p className="text-xs text-slate-400 leading-relaxed">
              Access-SW-07 goes down. 35 CCTV cameras lose link. Aegis
              correlates all 35 failures into{" "}
              <strong>ONE P1 Operational Incident</strong> with Switch as root
              cause.
            </p>
            <button
              onClick={() =>
                runDemoScenario(
                  "switch-camera-cascade",
                  "Switch Cascade to 35 Cameras",
                )
              }
              className="px-3 py-1.5 text-xs font-semibold bg-rose-500/20 hover:bg-rose-500/30 text-rose-300 border border-rose-500/40 rounded-lg transition"
            >
              Simulate Switch Outage Cascade
            </button>
          </div>

          <div className="bg-slate-900/40 border border-slate-800/80 rounded-xl p-5 space-y-3">
            <h4 className="text-sm font-bold text-white flex items-center gap-2">
              <CheckCircle className="w-4 h-4 text-emerald-400" />
              Recovery: Restore Physical Security Health
            </h4>
            <p className="text-xs text-slate-400 leading-relaxed">
              Restores switch connectivity, RTSP handshakes, and normalizes NVR
              storage pool. Automatically resolves the correlated operational
              incident.
            </p>
            <button
              onClick={() =>
                runDemoScenario("recovery", "Full Physical Security Recovery")
              }
              className="px-3 py-1.5 text-xs font-semibold bg-emerald-500/20 hover:bg-emerald-500/30 text-emerald-300 border border-emerald-500/40 rounded-lg transition"
            >
              Restore &amp; Resolve Incident
            </button>
          </div>
        </div>
      )}

      {/* Camera Detail Drawer Modal */}
      {selectedCamera && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-sm p-4">
          <div className="bg-slate-900 border border-slate-700 rounded-xl max-w-lg w-full p-6 space-y-4">
            <div className="flex justify-between items-center border-b border-slate-800 pb-3">
              <h3 className="text-base font-bold text-white flex items-center gap-2">
                <Camera className="w-5 h-5 text-blue-400" />
                {selectedCamera.camera_name} Details
              </h3>
              <button
                onClick={() => setSelectedCamera(null)}
                className="text-slate-400 hover:text-white text-lg font-bold"
              >
                &times;
              </button>
            </div>

            <div className="space-y-3 text-xs">
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <span className="text-slate-400">
                    Manufacturer &amp; Model
                  </span>
                  <p className="text-white font-medium">
                    {selectedCamera.manufacturer} {selectedCamera.model}
                  </p>
                </div>
                <div>
                  <span className="text-slate-400">Camera Type</span>
                  <p className="text-white font-medium">
                    {selectedCamera.camera_type}
                  </p>
                </div>
                <div>
                  <span className="text-slate-400">Management IP</span>
                  <p className="text-white font-mono">
                    {selectedCamera.management_ip}
                  </p>
                </div>
                <div>
                  <span className="text-slate-400">RTSP Reference</span>
                  <p className="text-blue-400 font-mono truncate">
                    {selectedCamera.rtsp_endpoint_ref}
                  </p>
                </div>
                <div>
                  <span className="text-slate-400">Location</span>
                  <p className="text-white font-medium">
                    {selectedCamera.location}
                  </p>
                </div>
                <div>
                  <span className="text-slate-400">Mount Location</span>
                  <p className="text-white font-medium">
                    {selectedCamera.mount_location}
                  </p>
                </div>
              </div>

              {selectedCamera.health?.stream_metrics && (
                <div className="p-3 bg-slate-950/60 rounded-lg border border-slate-800 space-y-2">
                  <span className="text-slate-400 font-semibold block">
                    Live Video Stream Telemetry
                  </span>
                  <div className="grid grid-cols-3 gap-2">
                    <div>
                      <span className="text-slate-500">Codec</span>
                      <p className="text-white font-bold">
                        {selectedCamera.health.stream_metrics.codec}
                      </p>
                    </div>
                    <div>
                      <span className="text-slate-500">Resolution</span>
                      <p className="text-white font-bold">
                        {selectedCamera.health.stream_metrics.resolution}
                      </p>
                    </div>
                    <div>
                      <span className="text-slate-500">Frame Rate</span>
                      <p className="text-emerald-400 font-bold">
                        {selectedCamera.health.stream_metrics.fps} FPS
                      </p>
                    </div>
                    <div>
                      <span className="text-slate-500">Bitrate</span>
                      <p className="text-white font-bold">
                        {selectedCamera.health.stream_metrics.bitrate_kbps} kbps
                      </p>
                    </div>
                    <div>
                      <span className="text-slate-500">Packet Loss</span>
                      <p className="text-emerald-400 font-bold">
                        {selectedCamera.health.stream_metrics.packet_loss_pct}%
                      </p>
                    </div>
                    <div>
                      <span className="text-slate-500">Jitter</span>
                      <p className="text-white font-bold">
                        {selectedCamera.health.stream_metrics.jitter_ms} ms
                      </p>
                    </div>
                  </div>
                </div>
              )}

              <div className="p-3 bg-blue-950/20 border border-blue-500/20 rounded-lg text-[11px] text-blue-300">
                🔒 <strong>Privacy &amp; Safety Boundary:</strong> Aegis does
                not store, archive, or process raw video footage. Authentication
                credentials are encrypted in vault references.
              </div>
            </div>

            <div className="pt-2 flex justify-end">
              <button
                onClick={() => setSelectedCamera(null)}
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
