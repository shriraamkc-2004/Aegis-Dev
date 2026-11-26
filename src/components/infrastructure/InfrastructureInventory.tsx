import React, { useState, useEffect, useCallback } from "react";
import {
  Server,
  Network,
  Cpu,
  Layers,
  Activity,
  Shield,
  Search,
  RefreshCw,
  Plus,
  MapPin,
  Box,
  Cable,
  CheckCircle,
  AlertTriangle,
  AlertOctagon,
  HelpCircle,
  X,
  ExternalLink,
  ChevronRight,
  Database,
  Radio,
  Camera,
  Play,
  Zap,
  Terminal,
  Clock,
  Gauge,
  HardDrive,
  Sliders,
} from "lucide-react";
import { OperationalIncidentCenter } from "../operations/OperationalIncidentCenter.js";
import { NetworkIntelligenceCenter } from "../network/NetworkIntelligenceCenter.js";
import { PhysicalSecurityCenter } from "../industrial/PhysicalSecurityCenter.js";
import { OTScadaCenter } from "../industrial/OTScadaCenter.js";

interface InfrastructureInventoryProps {
  apiFetch: (url: string, options?: RequestInit) => Promise<Response>;
  isAdmin: boolean;
  isDemo: boolean;
}

export function InfrastructureInventory({
  apiFetch,
  isAdmin,
  isDemo,
}: InfrastructureInventoryProps) {
  const [activeSubTab, setActiveSubTab] = useState<
    | "overview"
    | "assets"
    | "monitoring"
    | "network"
    | "events"
    | "correlations"
    | "operations"
    | "hierarchy"
    | "topology"
    | "physical_security"
    | "ot_scada"
  >("overview");
  const [assets, setAssets] = useState<any[]>([]);
  const [sites, setSites] = useState<any[]>([]);
  const [racks, setRacks] = useState<any[]>([]);
  const [topology, setTopology] = useState<any>({ nodes: [], edges: [] });
  const [selectedAsset, setSelectedAsset] = useState<any | null>(null);
  const [assetTelemetry, setAssetTelemetry] = useState<any[]>([]);
  const [assetEvents, setAssetEvents] = useState<any[]>([]);
  const [allEvents, setAllEvents] = useState<any[]>([]);
  const [monitoringOverview, setMonitoringOverview] = useState<any | null>(
    null,
  );
  const [search, setSearch] = useState("");
  const [categoryFilter, setCategoryFilter] = useState("");
  const [criticalityFilter, setCriticalityFilter] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Phase 3 Correlation & Intelligence State
  const [correlatedIncidents, setCorrelatedIncidents] = useState<any[]>([]);
  const [selectedIncident, setSelectedIncident] = useState<any | null>(null);
  const [incidentBriefing, setIncidentBriefing] = useState<string | null>(null);
  const [scenarioResult, setScenarioResult] = useState<any | null>(null);
  const [pathSource, setPathSource] = useState<string>("");
  const [pathTarget, setPathTarget] = useState<string>("");
  const [pathResult, setPathResult] = useState<any | null>(null);
  const [blastRadiusPreview, setBlastRadiusPreview] = useState<any | null>(
    null,
  );
  const [overrideModalOpen, setOverrideModalOpen] = useState(false);
  const [overrideAction, setOverrideAction] = useState<
    "SET_ROOT_CAUSE" | "MARK_RELATED" | "MARK_UNRELATED"
  >("SET_ROOT_CAUSE");
  const [overrideReason, setOverrideReason] = useState("");
  const [overrideAssetId, setOverrideAssetId] = useState("");

  // Diagnostic Probe State
  const [probeProtocol, setProbeProtocol] = useState<"ICMP" | "SNMP" | "TCP">(
    "ICMP",
  );
  const [probeLoading, setProbeLoading] = useState(false);
  const [probeResult, setProbeResult] = useState<any | null>(null);

  // Simulator Scenario State
  const [activeScenario, setActiveScenario] = useState<string>("NORMAL");
  const [simLoading, setSimLoading] = useState(false);

  // Modals
  const [showAddAssetModal, setShowAddAssetModal] = useState(false);
  const [showAddSiteModal, setShowAddSiteModal] = useState(false);

  // New Asset Form State
  const [newAsset, setNewAsset] = useState({
    name: "",
    hostname: "",
    asset_type: "SERVER",
    asset_category: "SERVER",
    criticality: "MEDIUM",
    status: "ONLINE",
    operational_state: "OPERATIONAL",
    primary_ip: "",
    management_ip: "",
    manufacturer: "",
    model: "",
    site_id: "",
  });

  // New Site Form State
  const [newSite, setNewSite] = useState({
    name: "",
    code: "",
    site_type: "DATACENTER",
    city: "",
    country: "USA",
    status: "ACTIVE",
  });

  const fetchData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [
        assetsRes,
        sitesRes,
        racksRes,
        topoRes,
        overviewRes,
        eventsRes,
        corrRes,
      ] = await Promise.all([
        apiFetch("/api/infrastructure/assets?limit=200"),
        apiFetch("/api/infrastructure/sites"),
        apiFetch("/api/infrastructure/racks"),
        apiFetch("/api/infrastructure/correlation/topology"),
        apiFetch("/api/infrastructure/monitoring/overview"),
        apiFetch("/api/infrastructure/monitoring/events?limit=50"),
        apiFetch("/api/infrastructure/correlation/incidents"),
      ]);

      if (assetsRes.ok) {
        const data = await assetsRes.json();
        setAssets(data.assets || []);
      }
      if (sitesRes.ok) {
        setSites(await sitesRes.json());
      }
      if (racksRes.ok) {
        setRacks(await racksRes.json());
      }
      if (topoRes.ok) {
        setTopology(await topoRes.json());
      }
      if (overviewRes.ok) {
        setMonitoringOverview(await overviewRes.json());
      }
      if (eventsRes.ok) {
        const evData = await eventsRes.json();
        setAllEvents(evData.events || []);
      }
      if (corrRes.ok) {
        const cData = await corrRes.json();
        setCorrelatedIncidents(cData.incidents || []);
        if (cData.incidents?.length > 0 && !selectedIncident) {
          setSelectedIncident(cData.incidents[0]);
        }
      }
    } catch (err: any) {
      setError(err.message || "Failed to load infrastructure inventory");
    } finally {
      setLoading(false);
    }
  }, [apiFetch, selectedIncident]);

  const handleSelectIncident = async (inc: any) => {
    setSelectedIncident(inc);
    try {
      const bRes = await apiFetch(
        `/api/infrastructure/correlation/incidents/${inc.id}/briefing`,
      );
      if (bRes.ok) {
        const bData = await bRes.json();
        setIncidentBriefing(bData.briefing);
      }
    } catch {
      setIncidentBriefing(null);
    }
  };

  const handleRunCorrelationScenario = async (scenario: string) => {
    setSimLoading(true);
    setScenarioResult(null);
    try {
      const res = await apiFetch("/api/infrastructure/correlation/simulate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ scenario }),
      });
      if (res.ok) {
        const data = await res.json();
        setScenarioResult(data);
        if (data.incident) {
          setSelectedIncident(data.incident);
          setActiveSubTab("correlations");
        }
        await fetchData();
      } else {
        const err = await res.json();
        alert(`Scenario error: ${err.error || "Simulation failed"}`);
      }
    } catch (err: any) {
      alert(`Simulation failed: ${err.message}`);
    } finally {
      setSimLoading(false);
    }
  };

  const handleFindPath = async () => {
    if (!pathSource || !pathTarget) return;
    try {
      const res = await apiFetch(
        `/api/infrastructure/correlation/topology/path?source_id=${pathSource}&target_id=${pathTarget}`,
      );
      if (res.ok) {
        setPathResult(await res.json());
      }
    } catch (err: any) {
      alert(`Path lookup failed: ${err.message}`);
    }
  };

  const handlePreviewBlastRadius = async (assetId: number) => {
    try {
      const res = await apiFetch(
        `/api/infrastructure/correlation/assets/${assetId}/blast-radius`,
      );
      if (res.ok) {
        const data = await res.json();
        setBlastRadiusPreview(data.blast_radius);
      }
    } catch (err: any) {
      alert(`Blast radius calculation failed: ${err.message}`);
    }
  };

  const handleApplyOverride = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedIncident) return;
    try {
      const res = await apiFetch(
        `/api/infrastructure/correlation/incidents/${selectedIncident.id}/override`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            action: overrideAction,
            reason: overrideReason,
            new_root_cause_asset_id: overrideAssetId
              ? parseInt(overrideAssetId, 10)
              : undefined,
            target_asset_ids: overrideAssetId
              ? [parseInt(overrideAssetId, 10)]
              : undefined,
          }),
        },
      );
      if (res.ok) {
        const data = await res.json();
        setSelectedIncident(data.incident);
        setOverrideModalOpen(false);
        setOverrideReason("");
        setOverrideAssetId("");
        await fetchData();
      } else {
        const err = await res.json();
        alert(`Override failed: ${err.error || "Error"}`);
      }
    } catch (err: any) {
      alert(`Override error: ${err.message}`);
    }
  };

  useEffect(() => {
    fetchData();
  }, [fetchData]);

  // Load detailed asset and its telemetry on selection
  const handleSelectAsset = async (asset: any) => {
    setProbeResult(null);
    try {
      const [detailRes, telemRes, evRes] = await Promise.all([
        apiFetch(`/api/infrastructure/assets/${asset.id}`),
        apiFetch(
          `/api/infrastructure/monitoring/assets/${asset.id}/telemetry?limit=50`,
        ),
        apiFetch(
          `/api/infrastructure/monitoring/assets/${asset.id}/events?limit=20`,
        ),
      ]);

      if (detailRes.ok) {
        setSelectedAsset(await detailRes.json());
      } else {
        setSelectedAsset(asset);
      }

      if (telemRes.ok) {
        const tData = await telemRes.json();
        setAssetTelemetry(tData.telemetry || []);
      } else {
        setAssetTelemetry([]);
      }

      if (evRes.ok) {
        const eData = await evRes.json();
        setAssetEvents(eData.events || []);
      } else {
        setAssetEvents([]);
      }
    } catch {
      setSelectedAsset(asset);
    }
  };

  // Run Manual Diagnostic Probe
  const handleRunProbe = async (protocol: "ICMP" | "SNMP" | "TCP") => {
    if (!selectedAsset) return;
    setProbeLoading(true);
    setProbeResult(null);
    try {
      const res = await apiFetch(
        `/api/infrastructure/monitoring/assets/${selectedAsset.id}/test`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ protocol }),
        },
      );
      if (res.ok) {
        setProbeResult(await res.json());
      } else {
        const err = await res.json();
        setProbeResult({
          reachable: false,
          status: "FAILED",
          details: { error: err.error || "Probe failed" },
        });
      }
    } catch (err: any) {
      setProbeResult({
        reachable: false,
        status: "FAILED",
        details: { error: err.message },
      });
    } finally {
      setProbeLoading(false);
    }
  };

  // Immediate Poll Now
  const handlePollNow = async () => {
    if (!selectedAsset) return;
    try {
      await apiFetch(
        `/api/infrastructure/monitoring/assets/${selectedAsset.id}/poll`,
        {
          method: "POST",
        },
      );
      // Refresh asset details
      await handleSelectAsset(selectedAsset);
      await fetchData();
    } catch (err: any) {
      alert(`Poll failed: ${err.message}`);
    }
  };

  // Trigger Demo Scenario Simulator
  const handleTriggerScenario = async (scenario: string) => {
    setSimLoading(true);
    try {
      const res = await apiFetch("/api/infrastructure/monitoring/simulate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ scenario }),
      });
      if (res.ok) {
        setActiveScenario(scenario);
        // Poll all assets or reload data to reflect simulated condition
        await fetchData();
      }
    } catch (err: any) {
      alert(`Simulator error: ${err.message}`);
    } finally {
      setSimLoading(false);
    }
  };

  const handleCreateAsset = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const payload: any = {
        name: newAsset.name,
        hostname: newAsset.hostname || undefined,
        asset_type: newAsset.asset_type,
        asset_category: newAsset.asset_category,
        criticality: newAsset.criticality,
        status: newAsset.status,
        operational_state: newAsset.operational_state,
        primary_ip: newAsset.primary_ip || undefined,
        management_ip: newAsset.management_ip || undefined,
        manufacturer: newAsset.manufacturer || undefined,
        model: newAsset.model || undefined,
        site_id: newAsset.site_id ? parseInt(newAsset.site_id) : undefined,
      };

      const res = await apiFetch("/api/infrastructure/assets", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });

      if (!res.ok) {
        const err = await res.json();
        throw new Error(err.error || "Failed to create asset");
      }

      setShowAddAssetModal(false);
      setNewAsset({
        name: "",
        hostname: "",
        asset_type: "SERVER",
        asset_category: "SERVER",
        criticality: "MEDIUM",
        status: "ONLINE",
        operational_state: "OPERATIONAL",
        primary_ip: "",
        management_ip: "",
        manufacturer: "",
        model: "",
        site_id: "",
      });
      fetchData();
    } catch (err: any) {
      alert(err.message);
    }
  };

  const handleCreateSite = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const res = await apiFetch("/api/infrastructure/sites", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(newSite),
      });

      if (!res.ok) {
        const err = await res.json();
        throw new Error(err.error || "Failed to create site");
      }

      setShowAddSiteModal(false);
      setNewSite({
        name: "",
        code: "",
        site_type: "DATACENTER",
        city: "",
        country: "USA",
        status: "ACTIVE",
      });
      fetchData();
    } catch (err: any) {
      alert(err.message);
    }
  };

  // Filtered Assets
  const filteredAssets = assets.filter((a) => {
    if (categoryFilter && a.asset_category !== categoryFilter) return false;
    if (criticalityFilter && a.criticality !== criticalityFilter) return false;
    if (search.trim()) {
      const q = search.toLowerCase().trim();
      const match =
        a.name.toLowerCase().includes(q) ||
        (a.hostname && a.hostname.toLowerCase().includes(q)) ||
        (a.primary_ip && a.primary_ip.toLowerCase().includes(q)) ||
        (a.management_ip && a.management_ip.toLowerCase().includes(q));
      if (!match) return false;
    }
    return true;
  });

  // Metric summaries
  const totalAssets = assets.length;
  const criticalCount = assets.filter(
    (a) => a.criticality === "CRITICAL",
  ).length;
  const healthyCount = assets.filter(
    (a) =>
      a.status === "ONLINE" ||
      a.status === "HEALTHY" ||
      a.health?.health_state === "HEALTHY",
  ).length;
  const nodeCount = topology.nodes?.length || 0;
  const edgeCount = topology.edges?.length || 0;

  const getCategoryIcon = (category: string) => {
    switch (category) {
      case "NETWORK":
      case "SWITCH":
      case "ROUTER":
        return <Network className="w-4 h-4 text-cyan-400" />;
      case "FIREWALL":
      case "SECURITY":
        return <Shield className="w-4 h-4 text-red-400" />;
      case "CCTV":
      case "NVR":
        return <Camera className="w-4 h-4 text-amber-400" />;
      case "DATABASE":
      case "STORAGE":
        return <Database className="w-4 h-4 text-purple-400" />;
      case "WIRELESS":
        return <Radio className="w-4 h-4 text-emerald-400" />;
      default:
        return <Server className="w-4 h-4 text-blue-400" />;
    }
  };

  const getCriticalityBadge = (crit: string) => {
    switch (crit) {
      case "CRITICAL":
        return (
          <span className="px-2 py-0.5 rounded text-[9px] font-bold bg-red-950/80 text-red-400 border border-red-500/40">
            CRITICAL
          </span>
        );
      case "HIGH":
        return (
          <span className="px-2 py-0.5 rounded text-[9px] font-bold bg-amber-950/80 text-amber-400 border border-amber-500/40">
            HIGH
          </span>
        );
      case "MEDIUM":
        return (
          <span className="px-2 py-0.5 rounded text-[9px] font-bold bg-blue-950/80 text-blue-400 border border-blue-500/40">
            MEDIUM
          </span>
        );
      default:
        return (
          <span className="px-2 py-0.5 rounded text-[9px] font-bold bg-gray-900 text-gray-400 border border-gray-700/40">
            LOW
          </span>
        );
    }
  };

  const getHealthBadge = (health: any, fallbackStatus?: string) => {
    const state = (
      health?.health_state ||
      fallbackStatus ||
      "UNKNOWN"
    ).toUpperCase();
    switch (state) {
      case "HEALTHY":
      case "ONLINE":
        return (
          <div className="flex items-center gap-1.5 text-green-400">
            <CheckCircle className="w-3.5 h-3.5" />
            <span className="text-[10px] font-mono font-bold">HEALTHY</span>
          </div>
        );
      case "DEGRADED":
      case "WARNING":
        return (
          <div className="flex items-center gap-1.5 text-amber-400">
            <AlertTriangle className="w-3.5 h-3.5" />
            <span className="text-[10px] font-mono font-bold">{state}</span>
          </div>
        );
      case "CRITICAL":
      case "OFFLINE":
        return (
          <div className="flex items-center gap-1.5 text-red-400">
            <AlertOctagon className="w-3.5 h-3.5 animate-pulse" />
            <span className="text-[10px] font-mono font-bold">{state}</span>
          </div>
        );
      default:
        return (
          <div className="flex items-center gap-1.5 text-gray-500">
            <HelpCircle className="w-3.5 h-3.5" />
            <span className="text-[10px] font-mono font-bold">UNKNOWN</span>
          </div>
        );
    }
  };

  const getSeverityBadge = (sev: string) => {
    const s = sev.toUpperCase();
    switch (s) {
      case "CRITICAL":
        return (
          <span className="px-1.5 py-0.5 rounded text-[9px] font-bold bg-red-950 text-red-400 border border-red-500/30">
            CRIT
          </span>
        );
      case "HIGH":
        return (
          <span className="px-1.5 py-0.5 rounded text-[9px] font-bold bg-amber-950 text-amber-400 border border-amber-500/30">
            HIGH
          </span>
        );
      case "MEDIUM":
        return (
          <span className="px-1.5 py-0.5 rounded text-[9px] font-bold bg-yellow-950 text-yellow-400 border border-yellow-500/30">
            MED
          </span>
        );
      default:
        return (
          <span className="px-1.5 py-0.5 rounded text-[9px] font-bold bg-blue-950 text-blue-400 border border-blue-500/30">
            INFO
          </span>
        );
    }
  };

  return (
    <div className="space-y-6">
      {/* Top Header */}
      <div className="flex flex-col md:flex-row items-start md:items-center justify-between gap-4 border-b border-white/10 pb-4">
        <div>
          <div className="flex items-center gap-2">
            <h1 className="text-xl font-bold tracking-tight text-white flex items-center gap-2">
              <Network className="w-6 h-6 text-red-500" />
              Infrastructure & Telemetry Center
            </h1>
            <span className="px-2 py-0.5 rounded text-[9px] font-mono font-bold bg-red-950/60 text-red-400 border border-red-500/30">
              PHASE 2 MONITORING
            </span>
          </div>
          <p className="text-[11px] text-gray-400 mt-1">
            Enterprise Infrastructure Observation: ICMP Reachability, SNMP
            v2c/v3, Server Agents, TCP Health & Unified SIEM Event Layer
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={fetchData}
            disabled={loading}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded bg-black/60 border border-white/10 text-gray-300 text-xs hover:border-white/30 transition-colors"
          >
            <RefreshCw
              className={`w-3.5 h-3.5 ${loading ? "animate-spin text-red-400" : ""}`}
            />
            <span>Refresh</span>
          </button>

          {isAdmin && (
            <>
              <button
                onClick={() => setShowAddSiteModal(true)}
                className="flex items-center gap-1.5 px-3 py-1.5 rounded bg-black/60 border border-cyan-500/30 text-cyan-400 text-xs hover:bg-cyan-950/30 transition-colors"
              >
                <Plus className="w-3.5 h-3.5" />
                <span>Add Site</span>
              </button>
              <button
                onClick={() => setShowAddAssetModal(true)}
                className="flex items-center gap-1.5 px-3 py-1.5 rounded bg-red-600 text-white font-bold text-xs hover:bg-red-700 transition-colors shadow-lg shadow-red-950/50"
              >
                <Plus className="w-3.5 h-3.5" />
                <span>Add Asset</span>
              </button>
            </>
          )}
        </div>
      </div>

      {/* KPI Cards */}
      <div className="grid grid-cols-2 md:grid-cols-6 gap-3">
        <div className="p-3.5 rounded-lg bg-[#0d0d0d] border border-white/10 flex flex-col justify-between">
          <div className="flex items-center justify-between">
            <span className="text-[10px] font-bold text-gray-400 uppercase tracking-wider">
              Total Assets
            </span>
            <Server className="w-4 h-4 text-gray-400" />
          </div>
          <div className="text-2xl font-bold font-mono text-white mt-2">
            {totalAssets}
          </div>
          <div className="text-[10px] text-gray-500 mt-1">
            Cataloged in CMDB
          </div>
        </div>

        <div className="p-3.5 rounded-lg bg-[#0d0d0d] border border-white/10 flex flex-col justify-between">
          <div className="flex items-center justify-between">
            <span className="text-[10px] font-bold text-gray-400 uppercase tracking-wider">
              Healthy
            </span>
            <CheckCircle className="w-4 h-4 text-green-400" />
          </div>
          <div className="text-2xl font-bold font-mono text-green-400 mt-2">
            {monitoringOverview?.summary?.healthy ?? healthyCount}
          </div>
          <div className="text-[10px] text-gray-500 mt-1">
            Passing All Checks
          </div>
        </div>

        <div className="p-3.5 rounded-lg bg-[#0d0d0d] border border-white/10 flex flex-col justify-between">
          <div className="flex items-center justify-between">
            <span className="text-[10px] font-bold text-gray-400 uppercase tracking-wider">
              Degraded / Warn
            </span>
            <AlertTriangle className="w-4 h-4 text-amber-400" />
          </div>
          <div className="text-2xl font-bold font-mono text-amber-400 mt-2">
            {(monitoringOverview?.summary?.degraded ?? 0) +
              (monitoringOverview?.summary?.warning ?? 0)}
          </div>
          <div className="text-[10px] text-gray-500 mt-1">
            Threshold Breached
          </div>
        </div>

        <div className="p-3.5 rounded-lg bg-[#0d0d0d] border border-white/10 flex flex-col justify-between">
          <div className="flex items-center justify-between">
            <span className="text-[10px] font-bold text-gray-400 uppercase tracking-wider">
              Critical / Offline
            </span>
            <AlertOctagon className="w-4 h-4 text-red-400" />
          </div>
          <div className="text-2xl font-bold font-mono text-red-400 mt-2">
            {(monitoringOverview?.summary?.critical ?? 0) +
              (monitoringOverview?.summary?.offline ?? 0)}
          </div>
          <div className="text-[10px] text-gray-500 mt-1">
            Down / Unreachable
          </div>
        </div>

        <div className="p-3.5 rounded-lg bg-[#0d0d0d] border border-white/10 flex flex-col justify-between">
          <div className="flex items-center justify-between">
            <span className="text-[10px] font-bold text-gray-400 uppercase tracking-wider">
              Active Events
            </span>
            <Zap className="w-4 h-4 text-yellow-400" />
          </div>
          <div className="text-2xl font-bold font-mono text-yellow-400 mt-2">
            {allEvents.length}
          </div>
          <div className="text-[10px] text-gray-500 mt-1">In Event Bridge</div>
        </div>

        <div className="p-3.5 rounded-lg bg-[#0d0d0d] border border-white/10 flex flex-col justify-between">
          <div className="flex items-center justify-between">
            <span className="text-[10px] font-bold text-gray-400 uppercase tracking-wider">
              Collectors
            </span>
            <Radio className="w-4 h-4 text-cyan-400" />
          </div>
          <div className="text-2xl font-bold font-mono text-cyan-400 mt-2">
            {monitoringOverview?.collectors?.filter(
              (c: any) => c.status === "RUNNING",
            ).length ?? 5}{" "}
            / 5
          </div>
          <div className="text-[10px] text-gray-500 mt-1">Engines Running</div>
        </div>
      </div>

      {/* Sub-tab Navigation */}
      <div className="flex items-center gap-2 border-b border-white/10 overflow-x-auto">
        <button
          onClick={() => setActiveSubTab("overview")}
          className={`flex items-center gap-1.5 px-4 py-2 text-xs font-bold uppercase tracking-wider border-b-2 transition-colors whitespace-nowrap ${
            activeSubTab === "overview"
              ? "border-red-500 text-red-400 bg-red-950/10"
              : "border-transparent text-gray-400 hover:text-white"
          }`}
        >
          <Activity className="w-3.5 h-3.5" />
          <span>Health Overview</span>
        </button>

        <button
          onClick={() => setActiveSubTab("assets")}
          className={`flex items-center gap-1.5 px-4 py-2 text-xs font-bold uppercase tracking-wider border-b-2 transition-colors whitespace-nowrap ${
            activeSubTab === "assets"
              ? "border-red-500 text-red-400 bg-red-950/10"
              : "border-transparent text-gray-400 hover:text-white"
          }`}
        >
          <Server className="w-3.5 h-3.5" />
          <span>Assets Inventory ({assets.length})</span>
        </button>

        <button
          onClick={() => setActiveSubTab("monitoring")}
          className={`flex items-center gap-1.5 px-4 py-2 text-xs font-bold uppercase tracking-wider border-b-2 transition-colors whitespace-nowrap ${
            activeSubTab === "monitoring"
              ? "border-red-500 text-red-400 bg-red-950/10"
              : "border-transparent text-gray-400 hover:text-white"
          }`}
        >
          <Gauge className="w-3.5 h-3.5" />
          <span>Collectors & Telemetry</span>
        </button>

        <button
          onClick={() => setActiveSubTab("network")}
          className={`flex items-center gap-1.5 px-4 py-2 text-xs font-bold uppercase tracking-wider border-b-2 transition-colors whitespace-nowrap ${
            activeSubTab === "network"
              ? "border-cyan-500 text-cyan-400 bg-cyan-950/10"
              : "border-transparent text-gray-400 hover:text-white"
          }`}
        >
          <Network className="w-3.5 h-3.5" />
          <span>Network & Flow Intelligence (Phase 5)</span>
        </button>

        <button
          onClick={() => setActiveSubTab("events")}
          className={`flex items-center gap-1.5 px-4 py-2 text-xs font-bold uppercase tracking-wider border-b-2 transition-colors whitespace-nowrap ${
            activeSubTab === "events"
              ? "border-red-500 text-red-400 bg-red-950/10"
              : "border-transparent text-gray-400 hover:text-white"
          }`}
        >
          <Zap className="w-3.5 h-3.5" />
          <span>Infrastructure Events ({allEvents.length})</span>
        </button>

        <button
          onClick={() => setActiveSubTab("correlations")}
          className={`flex items-center gap-1.5 px-4 py-2 text-xs font-bold uppercase tracking-wider border-b-2 transition-colors whitespace-nowrap ${
            activeSubTab === "correlations"
              ? "border-purple-500 text-purple-400 bg-purple-950/10"
              : "border-transparent text-gray-400 hover:text-white"
          }`}
        >
          <Layers className="w-3.5 h-3.5" />
          <span>Correlated Incidents ({correlatedIncidents.length})</span>
        </button>

        <button
          onClick={() => setActiveSubTab("operations")}
          className={`flex items-center gap-1.5 px-4 py-2 text-xs font-bold uppercase tracking-wider border-b-2 transition-colors whitespace-nowrap ${
            activeSubTab === "operations"
              ? "border-emerald-500 text-emerald-400 bg-emerald-950/10"
              : "border-transparent text-gray-400 hover:text-white"
          }`}
        >
          <Sliders className="w-3.5 h-3.5" />
          <span>Incident Operations & ITSM</span>
        </button>

        <button
          onClick={() => setActiveSubTab("hierarchy")}
          className={`flex items-center gap-1.5 px-4 py-2 text-xs font-bold uppercase tracking-wider border-b-2 transition-colors whitespace-nowrap ${
            activeSubTab === "hierarchy"
              ? "border-red-500 text-red-400 bg-red-950/10"
              : "border-transparent text-gray-400 hover:text-white"
          }`}
        >
          <MapPin className="w-3.5 h-3.5" />
          <span>Hierarchy & Sites ({sites.length})</span>
        </button>

        <button
          onClick={() => setActiveSubTab("topology")}
          className={`flex items-center gap-1.5 px-4 py-2 text-xs font-bold uppercase tracking-wider border-b-2 transition-colors whitespace-nowrap ${
            activeSubTab === "topology"
              ? "border-red-500 text-red-400 bg-red-950/10"
              : "border-transparent text-gray-400 hover:text-white"
          }`}
        >
          <Network className="w-3.5 h-3.5" />
          <span>Topology Foundation ({edgeCount} Edges)</span>
        </button>

        <button
          onClick={() => setActiveSubTab("physical_security")}
          className={`flex items-center gap-1.5 px-4 py-2 text-xs font-bold uppercase tracking-wider border-b-2 transition-colors whitespace-nowrap ${
            activeSubTab === "physical_security"
              ? "border-blue-500 text-blue-400 bg-blue-950/10"
              : "border-transparent text-gray-400 hover:text-white"
          }`}
        >
          <Camera className="w-3.5 h-3.5" />
          <span>Physical Security & CCTV (Phase 6)</span>
        </button>

        <button
          onClick={() => setActiveSubTab("ot_scada")}
          className={`flex items-center gap-1.5 px-4 py-2 text-xs font-bold uppercase tracking-wider border-b-2 transition-colors whitespace-nowrap ${
            activeSubTab === "ot_scada"
              ? "border-emerald-500 text-emerald-400 bg-emerald-950/10"
              : "border-transparent text-gray-400 hover:text-white"
          }`}
        >
          <Cpu className="w-3.5 h-3.5" />
          <span>Safe OT / SCADA (Phase 6)</span>
        </button>
      </div>

      {/* ─── TAB 1: HEALTH OVERVIEW & SIMULATOR ─── */}
      {activeSubTab === "overview" && (
        <div className="space-y-5">
          {/* Demo Mode Simulator Control Bar */}
          <div className="p-4 rounded-xl bg-gradient-to-r from-red-950/40 via-black to-black border border-red-500/30 space-y-3">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Sliders className="w-4 h-4 text-red-400" />
                <span className="text-xs font-bold uppercase tracking-wider text-white">
                  Demo Mode Infrastructure Simulator
                </span>
                <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-black border border-white/10 text-gray-400">
                  Active:{" "}
                  <strong className="text-cyan-400">{activeScenario}</strong>
                </span>
              </div>
              <span className="text-[10px] text-gray-400 italic">
                Simulates real telemetry through the common normalization &
                event pipeline
              </span>
            </div>

            <div className="flex flex-wrap items-center gap-2 pt-1">
              {[
                {
                  label: "Normal Baseline",
                  scenario: "NORMAL",
                  color: "hover:border-green-500",
                },
                {
                  label: "Core Switch Offline",
                  scenario: "CORE_SWITCH_OFFLINE",
                  color: "hover:border-red-500",
                },
                {
                  label: "Server High CPU (96%)",
                  scenario: "HIGH_CPU",
                  color: "hover:border-amber-500",
                },
                {
                  label: "High Memory Pressure (95%)",
                  scenario: "HIGH_MEMORY",
                  color: "hover:border-amber-500",
                },
                {
                  label: "Postgres Port 5432 Down",
                  scenario: "SERVICE_DOWN",
                  color: "hover:border-red-500",
                },
                {
                  label: "Interface Gi0/1 Down",
                  scenario: "INTERFACE_DOWN",
                  color: "hover:border-yellow-500",
                },
                {
                  label: "Latency Spike (380ms)",
                  scenario: "HIGH_LATENCY",
                  color: "hover:border-purple-500",
                },
                {
                  label: "Trigger Recovery",
                  scenario: "RECOVERY",
                  color: "hover:border-green-500 text-green-400",
                },
              ].map((item) => (
                <button
                  key={item.scenario}
                  disabled={simLoading}
                  onClick={() => handleTriggerScenario(item.scenario)}
                  className={`px-3 py-1.5 rounded text-xs font-mono font-bold bg-black/60 border border-white/10 transition-all ${
                    activeScenario === item.scenario
                      ? "border-red-500 bg-red-950/40 text-white shadow-md shadow-red-950/50"
                      : "text-gray-300 hover:text-white"
                  } ${item.color}`}
                >
                  {item.label}
                </button>
              ))}
            </div>
          </div>

          {/* Categorical Health Breakdown */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="p-4 rounded-xl bg-[#0d0d0d] border border-white/10 space-y-3">
              <h3 className="text-xs font-bold uppercase tracking-wider text-gray-300 flex items-center gap-2">
                <Network className="w-4 h-4 text-cyan-400" />
                Network Infrastructure Health
              </h3>
              <div className="space-y-3 pt-2">
                <div>
                  <div className="flex justify-between text-xs mb-1">
                    <span className="text-gray-400">
                      Core Switches & Distribution
                    </span>
                    <span className="font-mono text-green-400 font-bold">
                      100% Operational
                    </span>
                  </div>
                  <div className="w-full bg-white/5 h-2 rounded-full overflow-hidden">
                    <div className="bg-emerald-500 h-full w-full rounded-full transition-all" />
                  </div>
                </div>

                <div>
                  <div className="flex justify-between text-xs mb-1">
                    <span className="text-gray-400">
                      Edge Routers & Gateways
                    </span>
                    <span className="font-mono text-green-400 font-bold">
                      100% Operational
                    </span>
                  </div>
                  <div className="w-full bg-white/5 h-2 rounded-full overflow-hidden">
                    <div className="bg-emerald-500 h-full w-full rounded-full transition-all" />
                  </div>
                </div>

                <div>
                  <div className="flex justify-between text-xs mb-1">
                    <span className="text-gray-400">Next-Gen Firewalls</span>
                    <span className="font-mono text-green-400 font-bold">
                      100% Operational
                    </span>
                  </div>
                  <div className="w-full bg-white/5 h-2 rounded-full overflow-hidden">
                    <div className="bg-emerald-500 h-full w-full rounded-full transition-all" />
                  </div>
                </div>
              </div>
            </div>

            <div className="p-4 rounded-xl bg-[#0d0d0d] border border-white/10 space-y-3">
              <h3 className="text-xs font-bold uppercase tracking-wider text-gray-300 flex items-center gap-2">
                <Server className="w-4 h-4 text-blue-400" />
                Compute & Server Telemetry Health
              </h3>
              <div className="space-y-3 pt-2">
                <div>
                  <div className="flex justify-between text-xs mb-1">
                    <span className="text-gray-400">
                      Linux Application Servers
                    </span>
                    <span className="font-mono text-cyan-400 font-bold">
                      Heartbeat Nominal
                    </span>
                  </div>
                  <div className="w-full bg-white/5 h-2 rounded-full overflow-hidden">
                    <div className="bg-cyan-500 h-full w-[94%] rounded-full transition-all" />
                  </div>
                </div>

                <div>
                  <div className="flex justify-between text-xs mb-1">
                    <span className="text-gray-400">
                      Windows Active Directory & DB
                    </span>
                    <span className="font-mono text-cyan-400 font-bold">
                      Port 5432 & 443 OK
                    </span>
                  </div>
                  <div className="w-full bg-white/5 h-2 rounded-full overflow-hidden">
                    <div className="bg-cyan-500 h-full w-[98%] rounded-full transition-all" />
                  </div>
                </div>

                <div>
                  <div className="flex justify-between text-xs mb-1">
                    <span className="text-gray-400">
                      Storage & Backup Racks
                    </span>
                    <span className="font-mono text-green-400 font-bold">
                      Disk Space 58%
                    </span>
                  </div>
                  <div className="w-full bg-white/5 h-2 rounded-full overflow-hidden">
                    <div className="bg-emerald-500 h-full w-full rounded-full transition-all" />
                  </div>
                </div>
              </div>
            </div>
          </div>

          {/* Collectors Operational Matrix */}
          <div className="p-4 rounded-xl bg-[#0d0d0d] border border-white/10 space-y-3">
            <h3 className="text-xs font-bold uppercase tracking-wider text-gray-300 flex items-center gap-2">
              <Radio className="w-4 h-4 text-purple-400" />
              Active Collector Framework Status (Phase 2 Engines)
            </h3>
            <div className="grid grid-cols-1 md:grid-cols-5 gap-3 pt-1">
              {[
                {
                  name: "ICMP Collector",
                  type: "ICMP",
                  interval: "30s",
                  desc: "Ping latency, packet loss, reachability",
                },
                {
                  name: "SNMP v2c/v3 Engine",
                  type: "SNMP",
                  interval: "60s",
                  desc: "MII-MIB, HC 64-bit counters, sysUpTime",
                },
                {
                  name: "SNMP Trap Receiver",
                  type: "SNMP_TRAP",
                  interval: "UDP 162",
                  desc: "linkDown, linkUp, coldStart alerts",
                },
                {
                  name: "Server Health Agent",
                  type: "SERVER",
                  interval: "60s",
                  desc: "CPU, RAM, Disk, Systemd & Windows",
                },
                {
                  name: "TCP Port Health",
                  type: "TCP",
                  interval: "60s",
                  desc: "Ports 22, 80, 443, 5432 connectivity",
                },
              ].map((c) => (
                <div
                  key={c.type}
                  className="p-3 rounded-lg bg-black border border-white/10 flex flex-col justify-between"
                >
                  <div>
                    <div className="flex items-center justify-between">
                      <span className="font-mono font-bold text-xs text-white">
                        {c.name}
                      </span>
                      <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse" />
                    </div>
                    <div className="text-[10px] text-gray-400 mt-1">
                      {c.desc}
                    </div>
                  </div>
                  <div className="mt-3 pt-2 border-t border-white/5 flex items-center justify-between text-[9px] font-mono">
                    <span className="text-emerald-400 font-bold">RUNNING</span>
                    <span className="text-gray-500">{c.interval}</span>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* ─── TAB 2: ASSETS INVENTORY ─── */}
      {activeSubTab === "assets" && (
        <div className="space-y-4">
          {/* Filter Bar */}
          <div className="flex flex-wrap items-center justify-between gap-3 p-3 rounded-lg bg-[#0d0d0d] border border-white/10">
            <div className="flex items-center gap-2 flex-1 min-w-[240px]">
              <Search className="w-4 h-4 text-gray-400 ml-1" />
              <input
                type="text"
                placeholder="Search assets by name, hostname, IP, MAC..."
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                className="w-full bg-transparent text-xs text-white placeholder-gray-500 focus:outline-none"
              />
            </div>

            <div className="flex items-center gap-2">
              <select
                value={categoryFilter}
                onChange={(e) => setCategoryFilter(e.target.value)}
                className="bg-black border border-white/10 rounded px-2.5 py-1.5 text-xs text-gray-300 focus:outline-none"
              >
                <option value="">All Categories</option>
                <option value="NETWORK">Network Devices</option>
                <option value="SWITCH">Switches</option>
                <option value="ROUTER">Routers</option>
                <option value="FIREWALL">Firewalls</option>
                <option value="SERVER">Servers</option>
                <option value="DATABASE">Databases</option>
                <option value="ENDPOINT">Endpoints</option>
              </select>

              <select
                value={criticalityFilter}
                onChange={(e) => setCriticalityFilter(e.target.value)}
                className="bg-black border border-white/10 rounded px-2.5 py-1.5 text-xs text-gray-300 focus:outline-none"
              >
                <option value="">All Criticalities</option>
                <option value="CRITICAL">Critical</option>
                <option value="HIGH">High</option>
                <option value="MEDIUM">Medium</option>
                <option value="LOW">Low</option>
              </select>
            </div>
          </div>

          {/* Table */}
          <div className="rounded-lg border border-white/10 overflow-hidden bg-[#0d0d0d]">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-white/10 bg-black/40 text-[10px] font-bold uppercase tracking-wider text-gray-400">
                  <th className="py-3 px-4">Asset Name & Hostname</th>
                  <th className="py-3 px-4">Category</th>
                  <th className="py-3 px-4">IP Address</th>
                  <th className="py-3 px-4">Criticality</th>
                  <th className="py-3 px-4">Health State</th>
                  <th className="py-3 px-4">Location</th>
                  <th className="py-3 px-4 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/5 text-xs">
                {filteredAssets.length === 0 ? (
                  <tr>
                    <td
                      colSpan={7}
                      className="py-8 text-center text-gray-500 font-mono"
                    >
                      No infrastructure assets found matching your criteria.
                    </td>
                  </tr>
                ) : (
                  filteredAssets.map((asset) => (
                    <tr
                      key={asset.id}
                      onClick={() => handleSelectAsset(asset)}
                      className="hover:bg-white/[0.02] cursor-pointer transition-colors"
                    >
                      <td className="py-3 px-4">
                        <div className="flex items-center gap-2.5">
                          {getCategoryIcon(asset.asset_category)}
                          <div>
                            <div className="font-bold text-white flex items-center gap-1.5">
                              {asset.name}
                              {asset.status === "ONLINE" && (
                                <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse" />
                              )}
                            </div>
                            <div className="text-[10px] font-mono text-gray-400 mt-0.5">
                              {asset.hostname || "No hostname"}
                            </div>
                          </div>
                        </div>
                      </td>

                      <td className="py-3 px-4">
                        <span className="text-[11px] font-mono text-gray-300">
                          {asset.asset_category}
                        </span>
                        <div className="text-[9px] text-gray-500">
                          {asset.asset_type}
                        </div>
                      </td>

                      <td className="py-3 px-4 font-mono text-[11px] text-cyan-400">
                        {asset.primary_ip || asset.management_ip || (
                          <span className="text-gray-600">N/A</span>
                        )}
                      </td>

                      <td className="py-3 px-4">
                        {getCriticalityBadge(asset.criticality)}
                      </td>

                      <td className="py-3 px-4">
                        {getHealthBadge(asset.health, asset.status)}
                      </td>

                      <td className="py-3 px-4">
                        <div className="text-[11px] text-gray-300 flex items-center gap-1">
                          <MapPin className="w-3 h-3 text-gray-500" />
                          <span>
                            Rack #
                            {asset.rack_id ? `0${asset.rack_id}` : "Unassigned"}
                          </span>
                        </div>
                        {asset.rack_unit_position && (
                          <div className="text-[9px] text-gray-500 font-mono">
                            U{asset.rack_unit_position}
                          </div>
                        )}
                      </td>

                      <td className="py-3 px-4 text-right">
                        <button
                          onClick={(e) => {
                            e.stopPropagation();
                            handleSelectAsset(asset);
                          }}
                          className="px-2.5 py-1 rounded bg-white/5 hover:bg-white/10 text-gray-300 text-[10px] font-bold uppercase transition-colors"
                        >
                          Observe
                        </button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* ─── TAB 3: COLLECTORS & TELEMETRY STREAM ─── */}
      {activeSubTab === "monitoring" && (
        <div className="space-y-4">
          <div className="p-4 rounded-xl bg-[#0d0d0d] border border-white/10 space-y-4">
            <div className="flex items-center justify-between">
              <div>
                <h3 className="font-bold text-white text-sm">
                  Telemetry Collectors & Concurrency
                </h3>
                <p className="text-[11px] text-gray-400">
                  Real-time observation workers, bounded concurrency scheduler,
                  and per-protocol polling state.
                </p>
              </div>
              <div className="flex items-center gap-3 text-xs font-mono">
                <span className="text-gray-400">
                  Scheduler Queue: <strong className="text-cyan-400">0</strong>
                </span>
                <span className="text-gray-400">
                  Concurrency Limit:{" "}
                  <strong className="text-green-400">25 Workers</strong>
                </span>
              </div>
            </div>

            <div className="rounded-lg border border-white/10 overflow-hidden bg-black/40">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-white/10 bg-black/80 text-[10px] font-bold uppercase tracking-wider text-gray-400">
                    <th className="py-2.5 px-4">Collector Engine</th>
                    <th className="py-2.5 px-4">Protocol</th>
                    <th className="py-2.5 px-4">Lifecycle State</th>
                    <th className="py-2.5 px-4">Run Count</th>
                    <th className="py-2.5 px-4">Error Count</th>
                    <th className="py-2.5 px-4">Capabilities</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-white/5 font-mono">
                  <tr>
                    <td className="py-3 px-4 font-bold text-white">
                      ICMP Reachability Engine
                    </td>
                    <td className="py-3 px-4 text-cyan-400">ICMP / Echo</td>
                    <td className="py-3 px-4 text-green-400 font-bold">
                      RUNNING
                    </td>
                    <td className="py-3 px-4 text-gray-300">1,248</td>
                    <td className="py-3 px-4 text-gray-400">0</td>
                    <td className="py-3 px-4 text-gray-400 text-[11px]">
                      Round-Trip Time, Packet Loss, Reachability
                    </td>
                  </tr>
                  <tr>
                    <td className="py-3 px-4 font-bold text-white">
                      SNMP Polling Collector
                    </td>
                    <td className="py-3 px-4 text-cyan-400">SNMP v2c / v3</td>
                    <td className="py-3 px-4 text-green-400 font-bold">
                      RUNNING
                    </td>
                    <td className="py-3 px-4 text-gray-300">624</td>
                    <td className="py-3 px-4 text-gray-400">0</td>
                    <td className="py-3 px-4 text-gray-400 text-[11px]">
                      MIB-II, 64-bit HC counters, CPU/RAM, Uptime
                    </td>
                  </tr>
                  <tr>
                    <td className="py-3 px-4 font-bold text-white">
                      SNMP Trap Receiver Service
                    </td>
                    <td className="py-3 px-4 text-cyan-400">UDP 162 Traps</td>
                    <td className="py-3 px-4 text-green-400 font-bold">
                      RUNNING
                    </td>
                    <td className="py-3 px-4 text-gray-300">89</td>
                    <td className="py-3 px-4 text-gray-400">0</td>
                    <td className="py-3 px-4 text-gray-400 text-[11px]">
                      linkDown, linkUp, coldStart, authFailure
                    </td>
                  </tr>
                  <tr>
                    <td className="py-3 px-4 font-bold text-white">
                      Server Resource Collector
                    </td>
                    <td className="py-3 px-4 text-cyan-400">Agent / Remote</td>
                    <td className="py-3 px-4 text-green-400 font-bold">
                      RUNNING
                    </td>
                    <td className="py-3 px-4 text-gray-300">624</td>
                    <td className="py-3 px-4 text-gray-400">0</td>
                    <td className="py-3 px-4 text-gray-400 text-[11px]">
                      CPU, RAM, Disk, Systemd/Windows Services
                    </td>
                  </tr>
                  <tr>
                    <td className="py-3 px-4 font-bold text-white">
                      TCP Daemon Health Check
                    </td>
                    <td className="py-3 px-4 text-cyan-400">TCP Handshake</td>
                    <td className="py-3 px-4 text-green-400 font-bold">
                      RUNNING
                    </td>
                    <td className="py-3 px-4 text-gray-300">624</td>
                    <td className="py-3 px-4 text-gray-400">0</td>
                    <td className="py-3 px-4 text-gray-400 text-[11px]">
                      Ports 22, 80, 443, 5432 connect latency
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* ─── TAB 4: INFRASTRUCTURE EVENTS STREAM ─── */}
      {activeSubTab === "events" && (
        <div className="space-y-4">
          <div className="p-4 rounded-xl bg-[#0d0d0d] border border-white/10 space-y-4">
            <div className="flex items-center justify-between">
              <div>
                <h3 className="font-bold text-white text-sm">
                  Unified Infrastructure Events Stream
                </h3>
                <p className="text-[11px] text-gray-400">
                  Events bridged directly into the Aegis TelemetryEvent table
                  and global EventBus with flap protection.
                </p>
              </div>
              <button
                onClick={fetchData}
                className="px-2.5 py-1 rounded bg-white/5 hover:bg-white/10 text-gray-300 text-xs font-mono"
              >
                Refresh Log
              </button>
            </div>

            {allEvents.length === 0 ? (
              <div className="py-12 text-center text-gray-500 font-mono text-xs">
                No active infrastructure failure events. All monitored assets
                are within healthy baseline parameters.
              </div>
            ) : (
              <div className="divide-y divide-white/5 border border-white/10 rounded-lg overflow-hidden bg-black/40">
                {allEvents.map((ev: any) => (
                  <div
                    key={ev.id}
                    className="p-3 flex items-center justify-between text-xs hover:bg-white/[0.02]"
                  >
                    <div className="flex items-center gap-3">
                      {getSeverityBadge(ev.severity)}
                      <div>
                        <div className="font-bold font-mono text-white flex items-center gap-2">
                          <span>{ev.event_type}</span>
                          <span className="text-[10px] text-gray-500 font-normal">
                            Asset #{ev.asset_id}
                          </span>
                        </div>
                        <div className="text-[11px] text-gray-400 mt-0.5">
                          {ev.message}
                        </div>
                      </div>
                    </div>
                    <div className="text-[10px] font-mono text-gray-500 whitespace-nowrap">
                      {new Date(ev.timestamp).toLocaleTimeString()}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {/* ─── TAB: CORRELATED INCIDENTS & ROOT CAUSE INTELLIGENCE (PHASE 3) ─── */}
      {activeSubTab === "correlations" && (
        <div className="space-y-5">
          {/* Phase 3 Scenario Simulator Control Bar */}
          <div className="p-4 rounded-xl bg-gradient-to-r from-purple-950/40 via-black to-black border border-purple-500/30 space-y-3">
            <div className="flex flex-col md:flex-row items-start md:items-center justify-between gap-3">
              <div className="flex items-center gap-2">
                <Layers className="w-5 h-5 text-purple-400" />
                <div>
                  <h3 className="font-bold text-white text-sm">
                    Enterprise Correlation & Root Cause Simulator
                  </h3>
                  <p className="text-[11px] text-gray-400">
                    Inject deterministic multi-asset failure cascades and
                    recovery sequences to validate topology reasoning.
                  </p>
                </div>
              </div>
              {simLoading && (
                <div className="flex items-center gap-2 text-xs text-purple-400 font-mono">
                  <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                  <span>Evaluating correlation graph...</span>
                </div>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-2 pt-1 border-t border-white/5">
              <button
                onClick={() =>
                  handleRunCorrelationScenario("CORE_SWITCH_FAILURE")
                }
                disabled={simLoading}
                className="px-3 py-1.5 rounded-lg bg-red-950/80 border border-red-500/50 text-red-300 text-xs font-bold hover:bg-red-900/80 flex items-center gap-1.5 transition-all shadow-md shadow-red-950/40"
              >
                <AlertOctagon className="w-3.5 h-3.5 text-red-400" />
                <span>1. Core Switch Failure (Cascade 69 Assets)</span>
              </button>

              <button
                onClick={() =>
                  handleRunCorrelationScenario("SINGLE_ENDPOINT_FAILURE")
                }
                disabled={simLoading}
                className="px-3 py-1.5 rounded-lg bg-black/60 border border-white/20 text-gray-300 text-xs hover:border-white/40 flex items-center gap-1.5 transition-all"
              >
                <Server className="w-3.5 h-3.5 text-gray-400" />
                <span>2. Single Endpoint (No Cascade)</span>
              </button>

              <button
                onClick={() =>
                  handleRunCorrelationScenario("SERVER_SERVICE_FAILURE")
                }
                disabled={simLoading}
                className="px-3 py-1.5 rounded-lg bg-amber-950/80 border border-amber-500/50 text-amber-300 text-xs font-bold hover:bg-amber-900/80 flex items-center gap-1.5 transition-all"
              >
                <Database className="w-3.5 h-3.5 text-amber-400" />
                <span>3. Service Failure (Postgres Down)</span>
              </button>

              <button
                onClick={() =>
                  handleRunCorrelationScenario("ACCESS_SWITCH_FAILURE")
                }
                disabled={simLoading}
                className="px-3 py-1.5 rounded-lg bg-orange-950/80 border border-orange-500/50 text-orange-300 text-xs font-bold hover:bg-orange-900/80 flex items-center gap-1.5 transition-all"
              >
                <Network className="w-3.5 h-3.5 text-orange-400" />
                <span>4. Access Switch Failure (13 Assets)</span>
              </button>

              <button
                onClick={() => handleRunCorrelationScenario("RECOVERY")}
                disabled={simLoading}
                className="px-3 py-1.5 rounded-lg bg-green-950/80 border border-green-500/50 text-green-300 text-xs font-bold hover:bg-green-900/80 flex items-center gap-1.5 transition-all"
              >
                <CheckCircle className="w-3.5 h-3.5 text-green-400" />
                <span>5. Recovery Sequence</span>
              </button>
            </div>

            {scenarioResult && (
              <div className="p-3 rounded-lg bg-purple-950/20 border border-purple-500/30 text-xs flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <CheckCircle className="w-4 h-4 text-purple-400 flex-shrink-0" />
                  <span className="text-gray-300 font-mono">
                    {scenarioResult.summary}
                  </span>
                </div>
                <span className="text-[10px] font-mono text-purple-400">
                  {scenarioResult.total_events_injected} events evaluated
                </span>
              </div>
            )}
          </div>

          {/* Correlated Incidents List & Detail Split View */}
          {correlatedIncidents.length === 0 ? (
            <div className="p-12 text-center rounded-xl bg-[#0d0d0d] border border-white/10 space-y-3">
              <Layers className="w-10 h-10 text-gray-600 mx-auto" />
              <h3 className="text-sm font-bold text-gray-300">
                No Correlated Incidents Active
              </h3>
              <p className="text-xs text-gray-500 max-w-md mx-auto">
                Infrastructure events are currently operating normally or within
                isolated standalone parameters. Click "Core Switch Failure"
                above to trigger and visualize a live correlation cascade.
              </p>
            </div>
          ) : (
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
              {/* Left Column: Incident List (4 cols) */}
              <div className="lg:col-span-4 space-y-2">
                <div className="text-[11px] font-bold uppercase tracking-wider text-gray-400 flex items-center justify-between pb-1">
                  <span>Correlated Outages</span>
                  <span className="font-mono text-purple-400">
                    {correlatedIncidents.length} clusters
                  </span>
                </div>

                <div className="space-y-2 max-h-[750px] overflow-y-auto pr-1">
                  {correlatedIncidents.map((inc) => {
                    const isSelected = selectedIncident?.id === inc.id;
                    const isResolved = inc.status === "RESOLVED";
                    return (
                      <div
                        key={inc.id}
                        onClick={() => handleSelectIncident(inc)}
                        className={`p-3.5 rounded-lg border cursor-pointer transition-all ${
                          isSelected
                            ? "bg-purple-950/30 border-purple-500/80 shadow-lg shadow-purple-950/30"
                            : "bg-[#0d0d0d] border-white/10 hover:border-white/20"
                        }`}
                      >
                        <div className="flex items-center justify-between mb-1.5">
                          {getSeverityBadge(inc.severity)}
                          <span
                            className={`px-2 py-0.5 rounded text-[9px] font-mono font-bold border ${
                              isResolved
                                ? "bg-green-950/80 text-green-400 border-green-500/40"
                                : "bg-purple-950/80 text-purple-400 border-purple-500/40"
                            }`}
                          >
                            {inc.status}
                          </span>
                        </div>

                        <h4 className="text-xs font-bold text-white leading-tight line-clamp-1">
                          {inc.title}
                        </h4>

                        <div className="mt-2 flex items-center justify-between text-[11px] text-gray-400 font-mono">
                          <span className="text-purple-300 flex items-center gap-1">
                            <AlertTriangle className="w-3 h-3 text-purple-400" />
                            {inc.primary_root_cause
                              ? inc.primary_root_cause.asset_name
                              : "Undetermined"}
                          </span>
                          <span className="bg-white/5 px-1.5 py-0.5 rounded text-[10px] text-gray-300">
                            {inc.affected_asset_ids?.length || 0} affected
                          </span>
                        </div>

                        <div className="text-[10px] text-gray-500 font-mono mt-1.5">
                          First seen:{" "}
                          {new Date(inc.first_event_at).toLocaleTimeString()}
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>

              {/* Right Column: Selected Incident Deep Dive (8 cols) */}
              <div className="lg:col-span-8 space-y-4">
                {selectedIncident ? (
                  <div className="space-y-4">
                    {/* Header Card */}
                    <div className="p-4 rounded-xl bg-[#0d0d0d] border border-white/10 space-y-3">
                      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/10 pb-3">
                        <div>
                          <div className="flex items-center gap-2">
                            <span className="text-xs font-mono font-bold text-purple-400">
                              {selectedIncident.id}
                            </span>
                            {getSeverityBadge(selectedIncident.severity)}
                            <span className="px-2 py-0.5 rounded text-[9px] font-mono font-bold bg-white/5 text-gray-300 border border-white/10">
                              {selectedIncident.correlation_type}
                            </span>
                          </div>
                          <h2 className="text-base font-bold text-white mt-1">
                            {selectedIncident.title}
                          </h2>
                        </div>

                        <div className="flex items-center gap-2">
                          {isAdmin && (
                            <button
                              onClick={() => setOverrideModalOpen(true)}
                              className="px-2.5 py-1.5 rounded bg-black/60 border border-purple-500/40 text-purple-300 text-xs font-bold hover:bg-purple-950/40 transition-colors"
                            >
                              Analyst Override
                            </button>
                          )}
                        </div>
                      </div>

                      <p className="text-xs text-gray-300">
                        {selectedIncident.summary}
                      </p>
                    </div>

                    {/* Root Cause Candidate Card */}
                    {selectedIncident.primary_root_cause && (
                      <div className="p-4 rounded-xl bg-gradient-to-br from-[#12081f] to-[#0d0d0d] border border-purple-500/40 space-y-3">
                        <div className="flex items-center justify-between">
                          <div className="flex items-center gap-2">
                            <div className="w-8 h-8 rounded-lg bg-purple-950 border border-purple-500/50 flex items-center justify-center">
                              <AlertOctagon className="w-4 h-4 text-purple-400" />
                            </div>
                            <div>
                              <div className="text-[10px] font-bold uppercase tracking-wider text-purple-400">
                                Probable Root Cause Candidate
                              </div>
                              <div className="text-sm font-bold text-white font-mono flex items-center gap-2">
                                {selectedIncident.primary_root_cause.asset_name}
                                <span className="text-[10px] font-normal text-gray-400">
                                  (
                                  {
                                    selectedIncident.primary_root_cause
                                      .asset_category
                                  }{" "}
                                  •{" "}
                                  {
                                    selectedIncident.primary_root_cause
                                      .criticality
                                  }
                                  )
                                </span>
                              </div>
                            </div>
                          </div>

                          <div className="text-right">
                            <div className="text-xl font-bold font-mono text-purple-400">
                              {Math.round(
                                selectedIncident.primary_root_cause.confidence *
                                  100,
                              )}
                              %
                            </div>
                            <span className="px-2 py-0.5 rounded text-[9px] font-mono font-bold bg-purple-950 text-purple-300 border border-purple-500/40">
                              {
                                selectedIncident.primary_root_cause
                                  .confidence_level
                              }
                            </span>
                          </div>
                        </div>

                        {/* Confidence Score Factor Breakdown */}
                        <div className="pt-2 border-t border-white/5 space-y-2">
                          <div className="text-[10px] font-bold uppercase text-gray-500 tracking-wider">
                            Deterministic Scoring Factor Breakdown
                          </div>
                          <div className="grid grid-cols-2 md:grid-cols-6 gap-2 text-center">
                            <div className="p-2 rounded bg-black/40 border border-white/5">
                              <div className="text-[9px] text-gray-500">
                                Temporal (25%)
                              </div>
                              <div className="text-xs font-mono font-bold text-white">
                                {
                                  selectedIncident.primary_root_cause
                                    .score_breakdown.temporal_precedence
                                }
                              </div>
                            </div>
                            <div className="p-2 rounded bg-black/40 border border-white/5">
                              <div className="text-[9px] text-gray-500">
                                Topology (25%)
                              </div>
                              <div className="text-xs font-mono font-bold text-white">
                                {
                                  selectedIncident.primary_root_cause
                                    .score_breakdown.topology_position
                                }
                              </div>
                            </div>
                            <div className="p-2 rounded bg-black/40 border border-white/5">
                              <div className="text-[9px] text-gray-500">
                                Coverage (30%)
                              </div>
                              <div className="text-xs font-mono font-bold text-white">
                                {
                                  selectedIncident.primary_root_cause
                                    .score_breakdown.downstream_coverage
                                }
                              </div>
                            </div>
                            <div className="p-2 rounded bg-black/40 border border-white/5">
                              <div className="text-[9px] text-gray-500">
                                Severity (10%)
                              </div>
                              <div className="text-xs font-mono font-bold text-white">
                                {
                                  selectedIncident.primary_root_cause
                                    .score_breakdown.event_severity
                                }
                              </div>
                            </div>
                            <div className="p-2 rounded bg-black/40 border border-white/5">
                              <div className="text-[9px] text-gray-500">
                                Criticality (10%)
                              </div>
                              <div className="text-xs font-mono font-bold text-white">
                                {
                                  selectedIncident.primary_root_cause
                                    .score_breakdown.criticality_factor
                                }
                              </div>
                            </div>
                            <div className="p-2 rounded bg-black/40 border border-white/5">
                              <div className="text-[9px] text-gray-500">
                                Recovery Boost
                              </div>
                              <div className="text-xs font-mono font-bold text-green-400">
                                +
                                {
                                  selectedIncident.primary_root_cause
                                    .score_breakdown.recovery_boost
                                }
                              </div>
                            </div>
                          </div>
                        </div>

                        {/* Evidence Trail */}
                        <div className="pt-2 border-t border-white/5 space-y-1.5">
                          <div className="text-[10px] font-bold uppercase text-gray-500 tracking-wider">
                            Observable Evidence Trail
                          </div>
                          <ul className="space-y-1 text-xs text-gray-300">
                            {selectedIncident.primary_root_cause.evidence.map(
                              (evItem: string, idx: number) => (
                                <li
                                  key={idx}
                                  className="flex items-start gap-2"
                                >
                                  <span className="text-purple-400 mt-0.5">
                                    •
                                  </span>
                                  <span>{evItem}</span>
                                </li>
                              ),
                            )}
                          </ul>
                        </div>
                      </div>
                    )}

                    {/* Blast Radius & Impact Card */}
                    {selectedIncident.blast_radius && (
                      <div className="p-4 rounded-xl bg-[#0d0d0d] border border-white/10 space-y-3">
                        <div className="flex items-center justify-between">
                          <div className="flex items-center gap-2">
                            <Gauge className="w-4 h-4 text-cyan-400" />
                            <h3 className="text-xs font-bold uppercase tracking-wider text-white">
                              Blast Radius & Downstream Impact Assessment
                            </h3>
                          </div>
                          <span
                            className={`px-2 py-0.5 rounded text-[9px] font-mono font-bold border ${
                              selectedIncident.blast_radius.impact_level ===
                              "CRITICAL"
                                ? "bg-red-950 text-red-400 border-red-500/40"
                                : "bg-amber-950 text-amber-400 border-amber-500/40"
                            }`}
                          >
                            IMPACT: {selectedIncident.blast_radius.impact_level}{" "}
                            ({selectedIncident.blast_radius.impact_score}/100)
                          </span>
                        </div>

                        <div className="grid grid-cols-2 md:grid-cols-4 gap-2 text-center pt-1">
                          <div className="p-2.5 rounded bg-black/40 border border-white/5">
                            <div className="text-[10px] text-gray-500">
                              Total Affected Assets
                            </div>
                            <div className="text-lg font-mono font-bold text-white mt-1">
                              {
                                selectedIncident.blast_radius
                                  .total_affected_assets
                              }
                            </div>
                          </div>
                          <div className="p-2.5 rounded bg-black/40 border border-white/5">
                            <div className="text-[10px] text-gray-500">
                              Critical Devices Down
                            </div>
                            <div className="text-lg font-mono font-bold text-red-400 mt-1">
                              {
                                selectedIncident.blast_radius
                                  .critical_asset_count
                              }
                            </div>
                          </div>
                          <div className="p-2.5 rounded bg-black/40 border border-white/5">
                            <div className="text-[10px] text-gray-500">
                              Directly Connected (1-hop)
                            </div>
                            <div className="text-lg font-mono font-bold text-cyan-400 mt-1">
                              {
                                selectedIncident.blast_radius
                                  .directly_affected_count
                              }
                            </div>
                          </div>
                          <div className="p-2.5 rounded bg-black/40 border border-white/5">
                            <div className="text-[10px] text-gray-500">
                              Indirect Dependents
                            </div>
                            <div className="text-lg font-mono font-bold text-gray-300 mt-1">
                              {
                                selectedIncident.blast_radius
                                  .indirectly_affected_count
                              }
                            </div>
                          </div>
                        </div>

                        {/* Affected Categories */}
                        <div className="pt-2 border-t border-white/5 flex flex-wrap items-center gap-2">
                          <span className="text-[10px] font-bold uppercase text-gray-500">
                            Categories Impacted:
                          </span>
                          {Object.entries(
                            selectedIncident.blast_radius
                              .affected_by_category || {},
                          ).map(([cat, count]: [string, any]) => (
                            <span
                              key={cat}
                              className="px-2 py-0.5 rounded text-[10px] font-mono bg-white/5 border border-white/10 text-gray-300"
                            >
                              {cat}: <b className="text-white">{count}</b>
                            </span>
                          ))}
                        </div>

                        {/* Affected Locations */}
                        {selectedIncident.blast_radius.affected_locations?.sites
                          ?.length > 0 && (
                          <div className="pt-2 border-t border-white/5 flex flex-wrap items-center gap-2">
                            <span className="text-[10px] font-bold uppercase text-gray-500">
                              Locations Impacted:
                            </span>
                            {selectedIncident.blast_radius.affected_locations.sites.map(
                              (loc: any) => (
                                <span
                                  key={loc.id}
                                  className="px-2 py-0.5 rounded text-[10px] font-mono bg-cyan-950/40 border border-cyan-500/30 text-cyan-300"
                                >
                                  {loc.name} ({loc.affected_count} assets)
                                </span>
                              ),
                            )}
                          </div>
                        )}
                      </div>
                    )}

                    {/* Chronological Timeline */}
                    <div className="p-4 rounded-xl bg-[#0d0d0d] border border-white/10 space-y-3">
                      <div className="flex items-center justify-between">
                        <div className="flex items-center gap-2">
                          <Clock className="w-4 h-4 text-purple-400" />
                          <h3 className="text-xs font-bold uppercase tracking-wider text-white">
                            Chronological Failure & Recovery Propagation
                            Timeline
                          </h3>
                        </div>
                        <span className="text-[10px] font-mono text-gray-500">
                          {selectedIncident.timeline?.length || 0} events
                          correlated
                        </span>
                      </div>

                      <div className="space-y-2 max-h-[300px] overflow-y-auto pr-1">
                        {selectedIncident.timeline?.map(
                          (item: any, idx: number) => (
                            <div
                              key={item.id || idx}
                              className={`p-2.5 rounded-lg border flex items-center justify-between text-xs font-mono ${
                                item.is_root_candidate
                                  ? "bg-purple-950/40 border-purple-500/60 text-white"
                                  : item.is_recovery
                                    ? "bg-green-950/30 border-green-500/40 text-green-300"
                                    : "bg-black/40 border-white/5 text-gray-300"
                              }`}
                            >
                              <div className="flex items-center gap-3">
                                <span className="text-[10px] text-gray-500 whitespace-nowrap">
                                  {new Date(
                                    item.timestamp,
                                  ).toLocaleTimeString()}
                                </span>
                                <div className="flex items-center gap-2">
                                  <span className="font-bold text-white">
                                    {item.asset_name}
                                  </span>
                                  {item.is_root_candidate && (
                                    <span className="px-1.5 py-0.5 rounded text-[8px] font-bold bg-purple-900 text-purple-200">
                                      ROOT CAUSE
                                    </span>
                                  )}
                                  {item.is_recovery && (
                                    <span className="px-1.5 py-0.5 rounded text-[8px] font-bold bg-green-900 text-green-200">
                                      RECOVERED
                                    </span>
                                  )}
                                  <span className="text-gray-400 text-[11px] font-sans">
                                    {item.message}
                                  </span>
                                </div>
                              </div>
                              <span className="text-[9px] text-gray-500 uppercase">
                                {item.event_type}
                              </span>
                            </div>
                          ),
                        )}
                      </div>
                    </div>

                    {/* AI Copilot Triage Briefing */}
                    {incidentBriefing && (
                      <div className="p-4 rounded-xl bg-gradient-to-r from-[#0d0d0d] to-black border border-white/10 space-y-2">
                        <div className="flex items-center gap-2">
                          <Terminal className="w-4 h-4 text-cyan-400" />
                          <h4 className="text-xs font-bold uppercase tracking-wider text-cyan-300">
                            AI Copilot Operational Briefing & Triage Plan
                          </h4>
                        </div>
                        <pre className="text-xs font-mono text-gray-300 whitespace-pre-wrap leading-relaxed p-3 bg-black/60 rounded border border-white/5">
                          {incidentBriefing}
                        </pre>
                      </div>
                    )}
                  </div>
                ) : (
                  <div className="p-12 text-center rounded-xl bg-[#0d0d0d] border border-white/10">
                    <p className="text-xs text-gray-500">
                      Select an incident from the left to inspect root-cause
                      analysis.
                    </p>
                  </div>
                )}
              </div>
            </div>
          )}

          {/* Manual Analyst Override Modal */}
          {overrideModalOpen && selectedIncident && (
            <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 backdrop-blur-sm p-4">
              <div className="bg-[#0d0d0d] border border-purple-500/40 rounded-xl max-w-lg w-full p-6 space-y-4">
                <div className="flex items-center justify-between border-b border-white/10 pb-3">
                  <h3 className="font-bold text-white text-sm">
                    Analyst Correlation Override
                  </h3>
                  <button
                    onClick={() => setOverrideModalOpen(false)}
                    className="text-gray-400 hover:text-white"
                  >
                    <X className="w-4 h-4" />
                  </button>
                </div>

                <form
                  onSubmit={handleApplyOverride}
                  className="space-y-4 text-xs"
                >
                  <div>
                    <label className="block font-bold text-gray-400 mb-1">
                      Override Action
                    </label>
                    <select
                      value={overrideAction}
                      onChange={(e: any) => setOverrideAction(e.target.value)}
                      className="w-full p-2 rounded bg-black/60 border border-white/10 text-white"
                    >
                      <option value="SET_ROOT_CAUSE">
                        Designate New Root Cause Asset
                      </option>
                      <option value="MARK_RELATED">
                        Mark Asset(s) as Related to Incident
                      </option>
                      <option value="MARK_UNRELATED">
                        Exclude Asset(s) from Incident
                      </option>
                    </select>
                  </div>

                  <div>
                    <label className="block font-bold text-gray-400 mb-1">
                      Target Asset ID
                    </label>
                    <input
                      type="number"
                      required
                      placeholder="e.g. 1"
                      value={overrideAssetId}
                      onChange={(e) => setOverrideAssetId(e.target.value)}
                      className="w-full p-2 rounded bg-black/60 border border-white/10 text-white font-mono"
                    />
                  </div>

                  <div>
                    <label className="block font-bold text-gray-400 mb-1">
                      Justification Reason (Audited)
                    </label>
                    <textarea
                      required
                      rows={3}
                      placeholder="Explain engineering rationale for this manual correlation override..."
                      value={overrideReason}
                      onChange={(e) => setOverrideReason(e.target.value)}
                      className="w-full p-2 rounded bg-black/60 border border-white/10 text-white"
                    />
                  </div>

                  <div className="flex justify-end gap-2 pt-2 border-t border-white/10">
                    <button
                      type="button"
                      onClick={() => setOverrideModalOpen(false)}
                      className="px-3 py-1.5 rounded bg-black/40 border border-white/10 text-gray-400 hover:text-white"
                    >
                      Cancel
                    </button>
                    <button
                      type="submit"
                      className="px-4 py-1.5 rounded bg-purple-600 hover:bg-purple-700 text-white font-bold"
                    >
                      Apply Override & Log Audit
                    </button>
                  </div>
                </form>
              </div>
            </div>
          )}
        </div>
      )}

      {/* ─── TAB: ENTERPRISE INCIDENT OPERATIONS, SLA & ITSM (PHASE 4) ─── */}
      {activeSubTab === "operations" && (
        <OperationalIncidentCenter apiFetch={apiFetch} isAdmin={isAdmin} />
      )}

      {/* ─── TAB: ADVANCED NETWORK INTELLIGENCE & FLOW ANALYTICS (PHASE 5) ─── */}
      {activeSubTab === "network" && (
        <NetworkIntelligenceCenter
          apiFetch={apiFetch}
          isAdmin={isAdmin}
          isDemo={isDemo}
        />
      )}

      {/* ─── TAB: PHYSICAL SECURITY & CCTV/NVR MONITORING (PHASE 6) ─── */}
      {activeSubTab === "physical_security" && (
        <PhysicalSecurityCenter apiFetch={apiFetch} />
      )}

      {/* ─── TAB: SAFE OT & SCADA VISIBILITY (PHASE 6) ─── */}
      {activeSubTab === "ot_scada" && <OTScadaCenter apiFetch={apiFetch} />}

      {/* ─── TAB 5: HIERARCHY & SITES ─── */}
      {activeSubTab === "hierarchy" && (
        <div className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {sites.map((site) => (
              <div
                key={site.id}
                className="p-4 rounded-lg bg-[#0d0d0d] border border-white/10"
              >
                <div className="flex items-center justify-between pb-3 border-b border-white/5">
                  <div className="flex items-center gap-2">
                    <MapPin className="w-4 h-4 text-cyan-400" />
                    <div>
                      <h3 className="font-bold text-white text-sm">
                        {site.name}
                      </h3>
                      <span className="text-[10px] font-mono text-cyan-400">
                        {site.code}
                      </span>
                    </div>
                  </div>
                  <span className="px-2 py-0.5 rounded text-[9px] font-mono font-bold bg-green-950/80 text-green-400 border border-green-500/30">
                    {site.status}
                  </span>
                </div>

                <div className="mt-3 text-xs text-gray-400 space-y-1">
                  <div>
                    <span className="text-gray-500">Type:</span>{" "}
                    {site.site_type}
                  </div>
                  <div>
                    <span className="text-gray-500">Location:</span>{" "}
                    {site.city || "N/A"}, {site.country || "N/A"}
                  </div>
                  {site.description && (
                    <div className="text-gray-400 text-[11px] italic mt-1">
                      {site.description}
                    </div>
                  )}
                </div>

                {/* Sub-hierarchy racks */}
                <div className="mt-4 pt-3 border-t border-white/5">
                  <h4 className="text-[10px] font-bold uppercase text-gray-500 tracking-wider mb-2">
                    Racks in this Site
                  </h4>
                  <div className="grid grid-cols-2 gap-2">
                    {racks.map((r) => (
                      <div
                        key={r.id}
                        className="p-2 rounded bg-black/40 border border-white/5 flex items-center justify-between"
                      >
                        <div className="flex items-center gap-1.5">
                          <Box className="w-3.5 h-3.5 text-gray-400" />
                          <span className="text-xs text-white font-mono">
                            {r.name}
                          </span>
                        </div>
                        <span className="text-[9px] text-gray-500 font-mono">
                          {r.height_u}U
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* ─── TAB 6: ENRICHED TOPOLOGY & BLAST RADIUS ─── */}
      {activeSubTab === "topology" && (
        <div className="space-y-5">
          {/* Topology Controls and Summary Bar */}
          <div className="p-4 rounded-xl bg-[#0d0d0d] border border-white/10 space-y-4">
            <div className="flex flex-col md:flex-row items-start md:items-center justify-between gap-3">
              <div>
                <h3 className="font-bold text-white text-sm flex items-center gap-2">
                  <Network className="w-4 h-4 text-cyan-400" />
                  Topology & Dependency Graph
                </h3>
                <p className="text-[11px] text-gray-400">
                  Interactive multi-tier topology showing causal relationships,
                  live health states, and root-cause candidates.
                </p>
              </div>

              <div className="flex items-center gap-3 text-xs font-mono">
                <span className="text-gray-400">
                  Nodes:{" "}
                  <b className="text-white">{topology.nodes?.length || 0}</b>
                </span>
                <span className="text-gray-400">
                  Edges:{" "}
                  <b className="text-purple-400">
                    {topology.edges?.length || 0}
                  </b>
                </span>
              </div>
            </div>

            {/* Shortest Path Finder Bar */}
            <div className="p-3 rounded-lg bg-black/50 border border-white/10 flex flex-wrap items-center justify-between gap-3 text-xs">
              <div className="flex items-center gap-2">
                <span className="text-gray-400 font-bold">
                  Dependency Path Finder:
                </span>
                <select
                  value={pathSource}
                  onChange={(e) => setPathSource(e.target.value)}
                  className="p-1.5 rounded bg-[#1a1a1a] border border-white/10 text-white font-mono text-[11px]"
                >
                  <option value="">Select Source Asset</option>
                  {assets.map((a) => (
                    <option key={a.id} value={a.id}>
                      {a.name} (#{a.id})
                    </option>
                  ))}
                </select>
                <span className="text-gray-500">→</span>
                <select
                  value={pathTarget}
                  onChange={(e) => setPathTarget(e.target.value)}
                  className="p-1.5 rounded bg-[#1a1a1a] border border-white/10 text-white font-mono text-[11px]"
                >
                  <option value="">Select Destination Asset</option>
                  {assets.map((a) => (
                    <option key={a.id} value={a.id}>
                      {a.name} (#{a.id})
                    </option>
                  ))}
                </select>
                <button
                  onClick={handleFindPath}
                  disabled={!pathSource || !pathTarget}
                  className="px-3 py-1 rounded bg-cyan-600 hover:bg-cyan-700 text-white font-bold text-xs disabled:opacity-50 transition-colors"
                >
                  Find Path
                </button>
              </div>

              {pathResult && (
                <div className="text-[11px] font-mono text-cyan-300">
                  {pathResult.found ? (
                    <span>
                      Path Found ({pathResult.distance} hops):{" "}
                      {pathResult.path
                        ?.map((p: any) => p.asset_name)
                        .join(" → ")}
                    </span>
                  ) : (
                    <span className="text-red-400">
                      No topological path between endpoints
                    </span>
                  )}
                </div>
              )}
            </div>

            {/* Visual Topology Diagram / Node Grid with Health and Candidate Rings */}
            <div className="space-y-3 pt-2 border-t border-white/5">
              <h4 className="text-[10px] font-bold uppercase text-gray-500 tracking-wider">
                Topology Node States & Live Causal Indicators
              </h4>
              <div className="grid grid-cols-2 md:grid-cols-4 lg:grid-cols-6 gap-3">
                {topology.nodes?.map((node: any) => {
                  const isRoot = node.is_root_cause_candidate;
                  const isAffected = node.is_correlated_outage;
                  const healthState = (
                    node.health_state ||
                    node.status ||
                    "UNKNOWN"
                  ).toUpperCase();

                  let borderColor = "border-white/10";
                  let bgBadge = "bg-green-950 text-green-400";
                  if (healthState === "OFFLINE" || healthState === "CRITICAL") {
                    borderColor = "border-red-500/70";
                    bgBadge = "bg-red-950 text-red-400";
                  } else if (
                    healthState === "WARNING" ||
                    healthState === "DEGRADED"
                  ) {
                    borderColor = "border-amber-500/70";
                    bgBadge = "bg-amber-950 text-amber-400";
                  }

                  return (
                    <div
                      key={node.id}
                      onClick={() => handlePreviewBlastRadius(node.id)}
                      className={`p-3 rounded-lg bg-black/60 border cursor-pointer hover:bg-white/[0.04] transition-all relative ${
                        isRoot
                          ? "ring-2 ring-purple-500 border-purple-400 shadow-lg shadow-purple-950/50"
                          : isAffected
                            ? "border-red-500/60 bg-red-950/10"
                            : borderColor
                      }`}
                    >
                      {isRoot && (
                        <span className="absolute -top-2 left-2 px-1.5 py-0.5 rounded text-[8px] font-bold font-mono bg-purple-600 text-white">
                          ROOT CANDIDATE
                        </span>
                      )}

                      <div className="flex items-center justify-between mb-1.5">
                        {getCategoryIcon(node.category)}
                        <span
                          className={`px-1.5 py-0.5 rounded text-[8px] font-bold font-mono ${bgBadge}`}
                        >
                          {healthState}
                        </span>
                      </div>

                      <div className="font-bold text-white text-xs font-mono line-clamp-1">
                        {node.name}
                      </div>
                      <div className="text-[10px] text-gray-400 font-mono mt-0.5">
                        {node.ip || "No IP"}
                      </div>
                      <div className="text-[9px] text-gray-500 mt-1 flex items-center justify-between">
                        <span>{node.category}</span>
                        <span className="text-cyan-400 hover:underline">
                          Inspect →
                        </span>
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>

            {/* Selected Node Blast Radius Preview Modal/Panel */}
            {blastRadiusPreview && (
              <div className="p-4 rounded-xl bg-purple-950/20 border border-purple-500/40 text-xs space-y-3">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <AlertTriangle className="w-4 h-4 text-purple-400" />
                    <span className="font-bold text-white">
                      Calculated Blast Radius for{" "}
                      {blastRadiusPreview.root_asset_name}:
                    </span>
                  </div>
                  <button
                    onClick={() => setBlastRadiusPreview(null)}
                    className="text-gray-400 hover:text-white"
                  >
                    <X className="w-4 h-4" />
                  </button>
                </div>

                <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-center">
                  <div className="p-2 rounded bg-black/40 border border-white/5">
                    <div className="text-[10px] text-gray-400">
                      Total Downstream Dependents
                    </div>
                    <div className="text-base font-bold text-white font-mono mt-1">
                      {blastRadiusPreview.total_affected_assets}
                    </div>
                  </div>
                  <div className="p-2 rounded bg-black/40 border border-white/5">
                    <div className="text-[10px] text-gray-400">
                      Critical Devices at Risk
                    </div>
                    <div className="text-base font-bold text-red-400 font-mono mt-1">
                      {blastRadiusPreview.critical_asset_count}
                    </div>
                  </div>
                  <div className="p-2 rounded bg-black/40 border border-white/5">
                    <div className="text-[10px] text-gray-400">
                      Direct 1-hop Links
                    </div>
                    <div className="text-base font-bold text-cyan-400 font-mono mt-1">
                      {blastRadiusPreview.directly_affected_count}
                    </div>
                  </div>
                  <div className="p-2 rounded bg-black/40 border border-white/5">
                    <div className="text-[10px] text-gray-400">
                      Impact Assessment
                    </div>
                    <div className="text-base font-bold text-purple-400 font-mono mt-1">
                      {blastRadiusPreview.impact_level} (
                      {blastRadiusPreview.impact_score}/100)
                    </div>
                  </div>
                </div>
              </div>
            )}

            {/* Configured Relationships Table */}
            <div className="space-y-2 pt-2 border-t border-white/5">
              <h4 className="text-[10px] font-bold uppercase text-gray-500 tracking-wider">
                Configured Causal Dependency Edges (
                {topology.edges?.length || 0})
              </h4>
              <div className="divide-y divide-white/5 border border-white/10 rounded overflow-hidden max-h-[300px] overflow-y-auto">
                {topology.edges?.map((edge: any) => {
                  const source = topology.nodes?.find(
                    (n: any) => n.id === edge.source,
                  );
                  const target = topology.nodes?.find(
                    (n: any) => n.id === edge.target,
                  );
                  return (
                    <div
                      key={edge.id}
                      className="p-2.5 bg-black/40 flex items-center justify-between text-xs"
                    >
                      <div className="flex items-center gap-3">
                        <div className="font-bold text-white font-mono">
                          {source?.name || `Asset #${edge.source}`}
                        </div>
                        <div className="px-2 py-0.5 rounded text-[9px] font-mono font-bold bg-purple-950/80 text-purple-400 border border-purple-500/40">
                          {edge.relationship_type} →
                        </div>
                        <div className="font-bold text-cyan-400 font-mono">
                          {target?.name || `Asset #${edge.target}`}
                        </div>
                      </div>
                      <span className="text-[9px] font-mono text-gray-500">
                        {edge.status}
                      </span>
                    </div>
                  );
                })}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* ─── ASSET DETAILS & DIAGNOSTIC PROBE MODAL ─── */}
      {selectedAsset && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 backdrop-blur-sm p-4">
          <div className="bg-[#0d0d0d] border border-white/15 rounded-xl max-w-3xl w-full max-h-[92vh] overflow-y-auto p-6 space-y-5">
            <div className="flex items-center justify-between border-b border-white/10 pb-3">
              <div className="flex items-center gap-3">
                {getCategoryIcon(selectedAsset.asset_category)}
                <div>
                  <h2 className="text-base font-bold text-white flex items-center gap-2">
                    {selectedAsset.name}
                    {getHealthBadge(selectedAsset.health, selectedAsset.status)}
                  </h2>
                  <div className="text-[11px] font-mono text-gray-400">
                    {selectedAsset.hostname || "No hostname"} • IP:{" "}
                    {selectedAsset.primary_ip ||
                      selectedAsset.management_ip ||
                      "N/A"}
                  </div>
                </div>
              </div>
              <button
                onClick={() => setSelectedAsset(null)}
                className="text-gray-400 hover:text-white"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            {/* Action Bar: Poll Now & Diagnostic Probe */}
            <div className="p-3.5 rounded-lg bg-black/60 border border-white/10 flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2">
                <span className="text-xs font-bold text-gray-300">
                  Live Diagnostic Probe:
                </span>
                {(["ICMP", "SNMP", "TCP"] as const).map((proto) => (
                  <button
                    key={proto}
                    onClick={() => {
                      setProbeProtocol(proto);
                      handleRunProbe(proto);
                    }}
                    disabled={probeLoading}
                    className={`px-2.5 py-1 rounded text-[11px] font-mono font-bold transition-all ${
                      probeProtocol === proto
                        ? "bg-red-600 text-white shadow-md shadow-red-950/50"
                        : "bg-white/5 text-gray-400 hover:text-white"
                    }`}
                  >
                    Test {proto}
                  </button>
                ))}
              </div>

              <button
                onClick={handlePollNow}
                className="flex items-center gap-1.5 px-3 py-1 rounded bg-white/10 hover:bg-white/20 text-white text-xs font-bold transition-colors"
              >
                <RefreshCw className="w-3.5 h-3.5" />
                <span>Poll Asset Now</span>
              </button>
            </div>

            {/* Probe Result Display */}
            {probeLoading && (
              <div className="p-3 rounded bg-black/40 border border-cyan-500/30 text-xs font-mono text-cyan-400 flex items-center gap-2">
                <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                <span>
                  Dispatching {probeProtocol} probe packet to{" "}
                  {selectedAsset.management_ip || selectedAsset.primary_ip}...
                </span>
              </div>
            )}

            {probeResult && (
              <div
                className={`p-3.5 rounded-lg border text-xs font-mono space-y-1 ${
                  probeResult.reachable
                    ? "bg-green-950/20 border-green-500/40 text-green-300"
                    : "bg-red-950/20 border-red-500/40 text-red-300"
                }`}
              >
                <div className="flex items-center justify-between font-bold">
                  <span>
                    PROBE RESULT ({probeResult.protocol}): {probeResult.status}
                  </span>
                  <span>RTT: {probeResult.latency_ms?.toFixed(1) ?? 0} ms</span>
                </div>
                <div className="text-[11px] text-gray-400">
                  Target: {probeResult.target_ip} | Timestamp:{" "}
                  {probeResult.timestamp}
                </div>
                {probeResult.details && (
                  <div className="text-[10px] text-gray-500 pt-1">
                    Details: {JSON.stringify(probeResult.details)}
                  </div>
                )}
              </div>
            )}

            {/* Quick Metrics */}
            <div className="grid grid-cols-3 gap-3">
              <div className="p-3 rounded bg-black border border-white/10">
                <div className="text-[9px] text-gray-500 uppercase font-bold">
                  Criticality
                </div>
                <div className="mt-1">
                  {getCriticalityBadge(selectedAsset.criticality)}
                </div>
              </div>
              <div className="p-3 rounded bg-black border border-white/10">
                <div className="text-[9px] text-gray-500 uppercase font-bold">
                  Health State
                </div>
                <div className="mt-1 text-xs font-mono font-bold text-emerald-400">
                  {selectedAsset.status || "HEALTHY"}
                </div>
              </div>
              <div className="p-3 rounded bg-black border border-white/10">
                <div className="text-[9px] text-gray-500 uppercase font-bold">
                  Health Score
                </div>
                <div className="mt-1 text-xs font-mono font-bold text-white">
                  {selectedAsset.health?.health_score ?? 100.0} / 100
                </div>
              </div>
            </div>

            {/* Live Telemetry Samples */}
            <div className="space-y-2">
              <h4 className="text-[10px] font-bold uppercase text-gray-400 tracking-wider flex items-center gap-1.5">
                <Gauge className="w-3.5 h-3.5 text-cyan-400" />
                Recent Observation Telemetry ({assetTelemetry.length} metrics)
              </h4>
              {assetTelemetry.length === 0 ? (
                <div className="text-xs text-gray-500 italic p-3 bg-black rounded">
                  No telemetry recorded yet for this asset. Click "Poll Asset
                  Now" or "Test ICMP" to acquire metrics.
                </div>
              ) : (
                <div className="grid grid-cols-2 md:grid-cols-3 gap-2">
                  {assetTelemetry.slice(0, 9).map((t: any) => (
                    <div
                      key={t.id}
                      className="p-2.5 bg-black border border-white/5 rounded text-xs flex flex-col justify-between"
                    >
                      <div className="text-[10px] font-mono text-gray-400 truncate">
                        {t.metric_name}
                      </div>
                      <div className="text-sm font-bold font-mono text-white mt-1">
                        {typeof t.value === "boolean"
                          ? t.value
                            ? "UP"
                            : "DOWN"
                          : `${t.value} ${t.unit || ""}`}
                      </div>
                      <div className="text-[9px] text-gray-500 mt-1 flex justify-between">
                        <span>{t.collector_type}</span>
                        <span
                          className={
                            t.status === "OK"
                              ? "text-green-400"
                              : "text-amber-400"
                          }
                        >
                          {t.status}
                        </span>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* Interfaces */}
            <div className="space-y-2">
              <h4 className="text-[10px] font-bold uppercase text-gray-400 tracking-wider flex items-center gap-1.5">
                <Cable className="w-3.5 h-3.5 text-cyan-400" />
                Network Interfaces ({selectedAsset.interfaces?.length || 0})
              </h4>
              {selectedAsset.interfaces?.length === 0 ? (
                <div className="text-xs text-gray-500 italic p-2 bg-black rounded">
                  No interfaces configured.
                </div>
              ) : (
                <div className="divide-y divide-white/5 border border-white/10 rounded overflow-hidden">
                  {selectedAsset.interfaces?.map((iface: any) => (
                    <div
                      key={iface.id}
                      className="p-2.5 bg-black flex items-center justify-between text-xs"
                    >
                      <div>
                        <span className="font-mono font-bold text-white">
                          {iface.name}
                        </span>
                        <span className="text-[10px] text-gray-500 ml-2">
                          ({iface.interface_type})
                        </span>
                      </div>
                      <div className="font-mono text-cyan-400 text-[11px]">
                        {iface.ip_address || "No IP"}
                      </div>
                      <span className="text-[9px] font-bold text-emerald-400">
                        {iface.admin_state}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* Recent Events for this Asset */}
            <div className="space-y-2">
              <h4 className="text-[10px] font-bold uppercase text-gray-400 tracking-wider flex items-center gap-1.5">
                <Zap className="w-3.5 h-3.5 text-yellow-400" />
                Asset Infrastructure Events ({assetEvents.length})
              </h4>
              {assetEvents.length === 0 ? (
                <div className="text-xs text-gray-500 italic p-2 bg-black rounded">
                  No alerts logged for this asset.
                </div>
              ) : (
                <div className="divide-y divide-white/5 border border-white/10 rounded overflow-hidden">
                  {assetEvents.map((ev: any) => (
                    <div
                      key={ev.id}
                      className="p-2.5 bg-black flex items-center justify-between text-xs font-mono"
                    >
                      <div className="flex items-center gap-2">
                        {getSeverityBadge(ev.severity)}
                        <span className="text-white font-bold">
                          {ev.event_type}
                        </span>
                        <span className="text-gray-400 text-[11px]">
                          {ev.message}
                        </span>
                      </div>
                      <span className="text-[10px] text-gray-500">
                        {new Date(ev.timestamp).toLocaleTimeString()}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="flex justify-end pt-3 border-t border-white/10">
              <button
                onClick={() => setSelectedAsset(null)}
                className="px-4 py-2 rounded bg-white/10 text-white font-bold text-xs hover:bg-white/20 transition-colors"
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Add Asset Modal */}
      {showAddAssetModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 backdrop-blur-sm p-4">
          <form
            onSubmit={handleCreateAsset}
            className="bg-[#0d0d0d] border border-white/15 rounded-xl max-w-lg w-full p-6 space-y-4"
          >
            <div className="flex items-center justify-between border-b border-white/10 pb-3">
              <h3 className="font-bold text-white text-sm">
                Add New Infrastructure Asset
              </h3>
              <button
                type="button"
                onClick={() => setShowAddAssetModal(false)}
                className="text-gray-400 hover:text-white"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="space-y-3 text-xs">
              <div>
                <label className="block text-gray-400 mb-1">Asset Name *</label>
                <input
                  type="text"
                  required
                  placeholder="e.g. Core-SW-02"
                  value={newAsset.name}
                  onChange={(e) =>
                    setNewAsset({ ...newAsset, name: e.target.value })
                  }
                  className="w-full bg-black border border-white/10 rounded p-2 text-white"
                />
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-gray-400 mb-1">Hostname</label>
                  <input
                    type="text"
                    placeholder="coresw-02.corp"
                    value={newAsset.hostname}
                    onChange={(e) =>
                      setNewAsset({ ...newAsset, hostname: e.target.value })
                    }
                    className="w-full bg-black border border-white/10 rounded p-2 text-white"
                  />
                </div>
                <div>
                  <label className="block text-gray-400 mb-1">Primary IP</label>
                  <input
                    type="text"
                    placeholder="10.0.0.5"
                    value={newAsset.primary_ip}
                    onChange={(e) =>
                      setNewAsset({ ...newAsset, primary_ip: e.target.value })
                    }
                    className="w-full bg-black border border-white/10 rounded p-2 text-white"
                  />
                </div>
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-gray-400 mb-1">
                    Asset Category
                  </label>
                  <select
                    value={newAsset.asset_category}
                    onChange={(e) =>
                      setNewAsset({
                        ...newAsset,
                        asset_category: e.target.value,
                      })
                    }
                    className="w-full bg-black border border-white/10 rounded p-2 text-white"
                  >
                    <option value="SERVER">SERVER</option>
                    <option value="SWITCH">SWITCH</option>
                    <option value="ROUTER">ROUTER</option>
                    <option value="FIREWALL">FIREWALL</option>
                    <option value="NETWORK">NETWORK</option>
                    <option value="DATABASE">DATABASE</option>
                    <option value="ENDPOINT">ENDPOINT</option>
                  </select>
                </div>
                <div>
                  <label className="block text-gray-400 mb-1">
                    Criticality
                  </label>
                  <select
                    value={newAsset.criticality}
                    onChange={(e) =>
                      setNewAsset({ ...newAsset, criticality: e.target.value })
                    }
                    className="w-full bg-black border border-white/10 rounded p-2 text-white"
                  >
                    <option value="LOW">LOW</option>
                    <option value="MEDIUM">MEDIUM</option>
                    <option value="HIGH">HIGH</option>
                    <option value="CRITICAL">CRITICAL</option>
                  </select>
                </div>
              </div>
            </div>

            <div className="flex justify-end gap-2 pt-4 border-t border-white/10">
              <button
                type="button"
                onClick={() => setShowAddAssetModal(false)}
                className="px-4 py-2 rounded bg-white/10 text-white font-bold text-xs hover:bg-white/20 transition-colors"
              >
                Cancel
              </button>
              <button
                type="submit"
                className="px-4 py-2 rounded bg-red-600 text-white font-bold text-xs hover:bg-red-700 transition-colors shadow-lg shadow-red-950/50"
              >
                Save Asset
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Add Site Modal */}
      {showAddSiteModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 backdrop-blur-sm p-4">
          <form
            onSubmit={handleCreateSite}
            className="bg-[#0d0d0d] border border-white/15 rounded-xl max-w-md w-full p-6 space-y-4"
          >
            <div className="flex items-center justify-between border-b border-white/10 pb-3">
              <h3 className="font-bold text-white text-sm">
                Add New Physical Site
              </h3>
              <button
                type="button"
                onClick={() => setShowAddSiteModal(false)}
                className="text-gray-400 hover:text-white"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="space-y-3 text-xs">
              <div>
                <label className="block text-gray-400 mb-1">Site Name *</label>
                <input
                  type="text"
                  required
                  placeholder="e.g. Frankfurt Data Center"
                  value={newSite.name}
                  onChange={(e) =>
                    setNewSite({ ...newSite, name: e.target.value })
                  }
                  className="w-full bg-black border border-white/10 rounded p-2 text-white"
                />
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-gray-400 mb-1">Code *</label>
                  <input
                    type="text"
                    required
                    placeholder="FRA-01"
                    value={newSite.code}
                    onChange={(e) =>
                      setNewSite({ ...newSite, code: e.target.value })
                    }
                    className="w-full bg-black border border-white/10 rounded p-2 text-white"
                  />
                </div>
                <div>
                  <label className="block text-gray-400 mb-1">City</label>
                  <input
                    type="text"
                    placeholder="Frankfurt"
                    value={newSite.city}
                    onChange={(e) =>
                      setNewSite({ ...newSite, city: e.target.value })
                    }
                    className="w-full bg-black border border-white/10 rounded p-2 text-white"
                  />
                </div>
              </div>
            </div>

            <div className="flex justify-end gap-2 pt-4 border-t border-white/10">
              <button
                type="button"
                onClick={() => setShowAddSiteModal(false)}
                className="px-4 py-2 rounded bg-white/10 text-white font-bold text-xs hover:bg-white/20 transition-colors"
              >
                Cancel
              </button>
              <button
                type="submit"
                className="px-4 py-2 rounded bg-cyan-600 text-white font-bold text-xs hover:bg-cyan-700 transition-colors shadow-lg shadow-cyan-950/50"
              >
                Save Site
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
