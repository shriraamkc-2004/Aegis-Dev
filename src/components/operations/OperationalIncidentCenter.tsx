/**
 * Aegis Enterprise Operations — Incident Operations & ITSM Center
 * Phase 4 Operator Dashboard:
 * - Incident Queue with multi-criteria filtering (Status, Priority, Source, SLA)
 * - Machine-readable incident summary, root cause, and topology impact
 * - SLA tracking countdowns (Time to Acknowledge, Time to Resolve, Pause/Resume)
 * - Operator assignment (NOC, Systems, SOC)
 * - Tiered Escalation tracking
 * - Notification dispatch activity trail & cooldown indicators
 * - ITSM integration (Jira / ServiceNow / Mock ticket link & bidirectional sync)
 * - Maintenance window alert suppression badges
 * - Chronological timeline & analyst notes
 */

import React, { useState, useEffect, useCallback } from "react";
import {
  AlertOctagon,
  AlertTriangle,
  CheckCircle,
  Clock,
  ExternalLink,
  Layers,
  MessageSquare,
  Network,
  Pause,
  Play,
  Plus,
  RefreshCw,
  Search,
  Server,
  Shield,
  Sliders,
  TrendingUp,
  UserCheck,
  Users,
  Zap,
} from "lucide-react";

interface OperationalIncidentCenterProps {
  apiFetch: (url: string, options?: RequestInit) => Promise<Response>;
  isAdmin?: boolean;
}

export function OperationalIncidentCenter({
  apiFetch,
  isAdmin = true,
}: OperationalIncidentCenterProps) {
  const [incidents, setIncidents] = useState<any[]>([]);
  const [selectedIncident, setSelectedIncident] = useState<any | null>(null);
  const [teams, setTeams] = useState<any[]>([]);
  const [maintenanceWindows, setMaintenanceWindows] = useState<any[]>([]);
  const [loading, setLoading] = useState(false);
  const [actionLoading, setActionLoading] = useState(false);
  const [statusFilter, setStatusFilter] = useState("ALL");
  const [priorityFilter, setPriorityFilter] = useState("ALL");
  const [sourceFilter, setSourceFilter] = useState("ALL");
  const [search, setSearch] = useState("");

  // Modals / forms
  const [showNoteForm, setShowNoteForm] = useState(false);
  const [noteContent, setNoteContent] = useState("");
  const [showResolveModal, setShowResolveModal] = useState(false);
  const [resolveNotes, setResolveNotes] = useState("");
  const [showPauseModal, setShowPauseModal] = useState(false);
  const [pauseReason, setPauseReason] = useState<
    "WAITING_FOR_VENDOR" | "WAITING_FOR_CUSTOMER" | "MAINTENANCE" | "DEPENDENCY"
  >("WAITING_FOR_VENDOR");
  const [showAssignModal, setShowAssignModal] = useState(false);
  const [assignTeamId, setAssignTeamId] = useState("");
  const [assignUsername, setAssignUsername] = useState("");

  const fetchIncidents = useCallback(async () => {
    setLoading(true);
    try {
      const [incRes, teamRes, maintRes] = await Promise.all([
        apiFetch("/api/operations/incidents?limit=100"),
        apiFetch("/api/operations/teams"),
        apiFetch("/api/operations/maintenance"),
      ]);

      if (incRes.ok) {
        const data = await incRes.json();
        const list = Array.isArray(data) ? data : data.incidents || [];
        setIncidents(list);
        if (list.length > 0 && !selectedIncident) {
          setSelectedIncident(list[0]);
        } else if (selectedIncident) {
          const updated = list.find((i: any) => i.id === selectedIncident.id);
          if (updated) setSelectedIncident(updated);
        }
      }

      if (teamRes.ok) {
        const tData = await teamRes.json();
        setTeams(Array.isArray(tData) ? tData : tData.teams || []);
      }

      if (maintRes.ok) {
        const mData = await maintRes.json();
        setMaintenanceWindows(
          Array.isArray(mData) ? mData : mData.windows || [],
        );
      }
    } catch (err: any) {
      console.warn("Failed to fetch operational data:", err.message);
    } finally {
      setLoading(false);
    }
  }, [apiFetch, selectedIncident]);

  useEffect(() => {
    fetchIncidents();
  }, [fetchIncidents]);

  // Operations actions
  const handleAcknowledge = async (id: number) => {
    setActionLoading(true);
    try {
      const res = await apiFetch(
        `/api/operations/incidents/${id}/acknowledge`,
        {
          method: "POST",
        },
      );
      if (res.ok) {
        const data = await res.json();
        setSelectedIncident(data.incident);
        await fetchIncidents();
      }
    } catch (err: any) {
      alert(`Acknowledge failed: ${err.message}`);
    } finally {
      setActionLoading(false);
    }
  };

  const handleAssign = async () => {
    if (!selectedIncident) return;
    setActionLoading(true);
    try {
      const team = teams.find((t) => t.id === parseInt(assignTeamId, 10));
      const res = await apiFetch(
        `/api/operations/incidents/${selectedIncident.id}/assign`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            team_id: team?.id,
            team_name: team?.name,
            username: assignUsername || undefined,
          }),
        },
      );
      if (res.ok) {
        const data = await res.json();
        setSelectedIncident(data.incident);
        setShowAssignModal(false);
        await fetchIncidents();
      }
    } catch (err: any) {
      alert(`Assignment failed: ${err.message}`);
    } finally {
      setActionLoading(false);
    }
  };

  const handlePauseSla = async () => {
    if (!selectedIncident) return;
    setActionLoading(true);
    try {
      const res = await apiFetch(
        `/api/operations/incidents/${selectedIncident.id}/sla/pause`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ reason: pauseReason }),
        },
      );
      if (res.ok) {
        const data = await res.json();
        setSelectedIncident(data.incident);
        setShowPauseModal(false);
        await fetchIncidents();
      }
    } catch (err: any) {
      alert(`Pause SLA failed: ${err.message}`);
    } finally {
      setActionLoading(false);
    }
  };

  const handleResumeSla = async () => {
    if (!selectedIncident) return;
    setActionLoading(true);
    try {
      const res = await apiFetch(
        `/api/operations/incidents/${selectedIncident.id}/sla/resume`,
        {
          method: "POST",
        },
      );
      if (res.ok) {
        const data = await res.json();
        setSelectedIncident(data.incident);
        await fetchIncidents();
      }
    } catch (err: any) {
      alert(`Resume SLA failed: ${err.message}`);
    } finally {
      setActionLoading(false);
    }
  };

  const handleResolve = async () => {
    if (!selectedIncident) return;
    setActionLoading(true);
    try {
      const res = await apiFetch(
        `/api/operations/incidents/${selectedIncident.id}/resolve`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            resolution: resolveNotes || "Resolved by operator",
          }),
        },
      );
      if (res.ok) {
        const data = await res.json();
        setSelectedIncident(data.incident);
        setShowResolveModal(false);
        setResolveNotes("");
        await fetchIncidents();
      }
    } catch (err: any) {
      alert(`Resolution failed: ${err.message}`);
    } finally {
      setActionLoading(false);
    }
  };

  const handleReopen = async () => {
    if (!selectedIncident) return;
    setActionLoading(true);
    try {
      const res = await apiFetch(
        `/api/operations/incidents/${selectedIncident.id}/reopen`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ reason: "Anomaly condition recurred" }),
        },
      );
      if (res.ok) {
        const data = await res.json();
        setSelectedIncident(data.incident);
        await fetchIncidents();
      }
    } catch (err: any) {
      alert(`Reopen failed: ${err.message}`);
    } finally {
      setActionLoading(false);
    }
  };

  const handleAddNote = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedIncident || !noteContent.trim()) return;
    setActionLoading(true);
    try {
      const res = await apiFetch(
        `/api/operations/incidents/${selectedIncident.id}/notes`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ content: noteContent }),
        },
      );
      if (res.ok) {
        const data = await res.json();
        if (data.incident) {
          setSelectedIncident(data.incident);
        } else if (data.note) {
          setSelectedIncident({
            ...selectedIncident,
            notes: [...(selectedIncident.notes || []), data.note],
          });
        }
        setNoteContent("");
        setShowNoteForm(false);
        await fetchIncidents();
      }
    } catch (err: any) {
      alert(`Note creation failed: ${err.message}`);
    } finally {
      setActionLoading(false);
    }
  };

  const handleSyncITSM = async () => {
    if (!selectedIncident) return;
    setActionLoading(true);
    try {
      const res = await apiFetch(
        `/api/operations/incidents/${selectedIncident.id}/itsm/ticket`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ provider: "MOCK" }),
        },
      );
      if (res.ok) {
        const data = await res.json();
        setSelectedIncident({
          ...selectedIncident,
          itsm_ticket: data.ticket,
        });
        await fetchIncidents();
      }
    } catch (err: any) {
      alert(`ITSM Sync failed: ${err.message}`);
    } finally {
      setActionLoading(false);
    }
  };

  // Demo Simulation Triggers
  const handleTriggerDemoIncident = async (
    sourceType: string,
    severity: string,
  ) => {
    setActionLoading(true);
    try {
      const res = await apiFetch("/api/operations/incidents", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          title: `Simulated ${sourceType} ${severity} Incident`,
          description: `Controlled operational validation incident for team routing and SLA tracking.`,
          source_type: sourceType,
          severity,
          blast_radius_score: severity === "CRITICAL" ? 95 : 55,
          affected_asset_count: severity === "CRITICAL" ? 38 : 5,
          root_cause: sourceType === "NETWORK" ? "Core-SW-01" : "App-Host-03",
          root_cause_confidence: 0.91,
          root_cause_evidence: [
            "Root failure event detected at top of tree",
            "Downstream link loss on all distribution trunks",
          ],
        }),
      });
      if (res.ok) {
        const data = await res.json();
        setSelectedIncident(data.incident);
        await fetchIncidents();
      }
    } catch (err: any) {
      alert(`Demo trigger failed: ${err.message}`);
    } finally {
      setActionLoading(false);
    }
  };

  // Filtered queue
  const filteredIncidents = incidents.filter((inc) => {
    if (statusFilter !== "ALL" && inc.status !== statusFilter) return false;
    if (priorityFilter !== "ALL" && inc.priority !== priorityFilter)
      return false;
    if (sourceFilter !== "ALL" && inc.source_type !== sourceFilter)
      return false;
    if (search.trim()) {
      const q = search.toLowerCase();
      const match =
        inc.title?.toLowerCase().includes(q) ||
        inc.root_cause?.toLowerCase().includes(q) ||
        inc.assigned_team_name?.toLowerCase().includes(q) ||
        inc.itsm_ticket?.external_ticket_id?.toLowerCase().includes(q);
      if (!match) return false;
    }
    return true;
  });

  const getPriorityBadge = (p: string) => {
    switch (p) {
      case "P1":
        return (
          <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-red-950 text-red-400 border border-red-500/50 shadow-sm shadow-red-950/60">
            P1 CRITICAL
          </span>
        );
      case "P2":
        return (
          <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-amber-950 text-amber-400 border border-amber-500/50">
            P2 MAJOR
          </span>
        );
      case "P3":
        return (
          <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-blue-950 text-blue-400 border border-blue-500/50">
            P3 MODERATE
          </span>
        );
      default:
        return (
          <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-gray-900 text-gray-400 border border-gray-700">
            P4 MINOR
          </span>
        );
    }
  };

  const getStatusBadge = (s: string) => {
    switch (s) {
      case "OPEN":
        return (
          <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-red-900/50 text-red-300 border border-red-500/30">
            OPEN
          </span>
        );
      case "ACKNOWLEDGED":
        return (
          <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-cyan-900/50 text-cyan-300 border border-cyan-500/30">
            ACKNOWLEDGED
          </span>
        );
      case "INVESTIGATING":
      case "ASSIGNED":
        return (
          <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-purple-900/50 text-purple-300 border border-purple-500/30">
            {s}
          </span>
        );
      case "MITIGATING":
        return (
          <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-amber-900/50 text-amber-300 border border-amber-500/30">
            MITIGATING
          </span>
        );
      case "RESOLVED":
        return (
          <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-emerald-900/50 text-emerald-300 border border-emerald-500/30">
            RESOLVED
          </span>
        );
      case "CLOSED":
        return (
          <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-gray-900 text-gray-400 border border-gray-700">
            CLOSED
          </span>
        );
      default:
        return (
          <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-gray-900 text-gray-300">
            {s}
          </span>
        );
    }
  };

  const getSlaBadge = (sla: any) => {
    if (!sla) return <span className="text-[10px] text-gray-500">No SLA</span>;
    const st = sla.status || sla.state || "ON_TRACK";
    switch (st) {
      case "ON_TRACK":
        return (
          <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-emerald-950 text-emerald-400 border border-emerald-500/40">
            SLA ON TRACK
          </span>
        );
      case "WARNING":
        return (
          <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-amber-950 text-amber-400 border border-amber-500/40 animate-pulse">
            SLA WARNING
          </span>
        );
      case "BREACHED":
        return (
          <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-red-950 text-red-400 border border-red-500/60 animate-bounce">
            SLA BREACHED
          </span>
        );
      case "PAUSED":
        return (
          <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-blue-950 text-blue-400 border border-blue-500/40">
            SLA PAUSED
          </span>
        );
      case "RESOLVED":
        return (
          <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-gray-900 text-gray-400 border border-gray-700">
            MET
          </span>
        );
      default:
        return (
          <span className="px-2 py-0.5 rounded text-[10px] text-gray-400">
            {st}
          </span>
        );
    }
  };

  return (
    <div className="space-y-6">
      {/* Simulator / Demo Operations Bar */}
      <div className="p-4 rounded-xl bg-gradient-to-r from-emerald-950/30 via-black to-black border border-emerald-500/30 space-y-3">
        <div className="flex flex-col md:flex-row items-start md:items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <Sliders className="w-5 h-5 text-emerald-400" />
            <div>
              <h3 className="font-bold text-white text-sm">
                Enterprise Operational Dispatcher & ITSM Bridge
              </h3>
              <p className="text-[11px] text-gray-400">
                Managed incident lifecycle, deterministic routing rules,
                multi-channel alerts, SLA clocks, and external Jira/ServiceNow
                ticketing.
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <button
              onClick={() => handleTriggerDemoIncident("NETWORK", "CRITICAL")}
              disabled={actionLoading}
              className="px-3 py-1.5 rounded-lg bg-red-950/80 border border-red-500/40 text-red-300 text-xs font-bold hover:bg-red-900/80 flex items-center gap-1.5 transition-all"
            >
              <Zap className="w-3.5 h-3.5 text-red-400" />
              <span>Simulate P1 Network Cascade</span>
            </button>

            <button
              onClick={() => handleTriggerDemoIncident("SERVER", "HIGH")}
              disabled={actionLoading}
              className="px-3 py-1.5 rounded-lg bg-amber-950/80 border border-amber-500/40 text-amber-300 text-xs font-bold hover:bg-amber-900/80 flex items-center gap-1.5 transition-all"
            >
              <Server className="w-3.5 h-3.5 text-amber-400" />
              <span>Simulate P2 Server Outage</span>
            </button>

            <button
              onClick={() => handleTriggerDemoIncident("SECURITY", "CRITICAL")}
              disabled={actionLoading}
              className="px-3 py-1.5 rounded-lg bg-purple-950/80 border border-purple-500/40 text-purple-300 text-xs font-bold hover:bg-purple-900/80 flex items-center gap-1.5 transition-all"
            >
              <Shield className="w-3.5 h-3.5 text-purple-400" />
              <span>Simulate SOC Incident</span>
            </button>
          </div>
        </div>
      </div>

      {/* Main Grid: Queue on Left, Detail on Right */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        {/* Left Column: Filterable Incident Queue */}
        <div className="lg:col-span-5 space-y-4">
          <div className="p-3.5 rounded-lg bg-[#0d0d0d] border border-white/10 space-y-3">
            <div className="flex items-center justify-between">
              <span className="text-xs font-bold text-gray-300 uppercase tracking-wider flex items-center gap-2">
                <Layers className="w-4 h-4 text-emerald-400" />
                Operational Incident Queue ({filteredIncidents.length})
              </span>
              <button
                onClick={fetchIncidents}
                className="text-gray-400 hover:text-white transition-colors"
                title="Refresh queue"
              >
                <RefreshCw
                  className={`w-3.5 h-3.5 ${loading ? "animate-spin text-emerald-400" : ""}`}
                />
              </button>
            </div>

            {/* Filters */}
            <div className="grid grid-cols-3 gap-2">
              <select
                value={statusFilter}
                onChange={(e) => setStatusFilter(e.target.value)}
                className="bg-black/60 border border-white/10 rounded px-2 py-1 text-[11px] text-gray-300 focus:outline-none focus:border-emerald-500"
              >
                <option value="ALL">All Status</option>
                <option value="OPEN">OPEN</option>
                <option value="ACKNOWLEDGED">ACKNOWLEDGED</option>
                <option value="ASSIGNED">ASSIGNED</option>
                <option value="INVESTIGATING">INVESTIGATING</option>
                <option value="MITIGATING">MITIGATING</option>
                <option value="RESOLVED">RESOLVED</option>
                <option value="CLOSED">CLOSED</option>
              </select>

              <select
                value={priorityFilter}
                onChange={(e) => setPriorityFilter(e.target.value)}
                className="bg-black/60 border border-white/10 rounded px-2 py-1 text-[11px] text-gray-300 focus:outline-none focus:border-emerald-500"
              >
                <option value="ALL">All Priorities</option>
                <option value="P1">P1 Critical</option>
                <option value="P2">P2 Major</option>
                <option value="P3">P3 Moderate</option>
                <option value="P4">P4 Minor</option>
              </select>

              <select
                value={sourceFilter}
                onChange={(e) => setSourceFilter(e.target.value)}
                className="bg-black/60 border border-white/10 rounded px-2 py-1 text-[11px] text-gray-300 focus:outline-none focus:border-emerald-500"
              >
                <option value="ALL">All Sources</option>
                <option value="NETWORK">NETWORK</option>
                <option value="SERVER">SERVER</option>
                <option value="SECURITY">SECURITY</option>
                <option value="DATABASE">DATABASE</option>
                <option value="APPLICATION">APPLICATION</option>
                <option value="CCTV">CCTV</option>
                <option value="INFRASTRUCTURE">INFRA</option>
              </select>
            </div>

            <div className="relative">
              <Search className="w-3.5 h-3.5 absolute left-2.5 top-2.5 text-gray-500" />
              <input
                type="text"
                placeholder="Search incident, root cause, ticket..."
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                className="w-full bg-black/60 border border-white/10 rounded pl-8 pr-3 py-1.5 text-xs text-white placeholder-gray-500 focus:outline-none focus:border-emerald-500"
              />
            </div>
          </div>

          {/* List of Cards */}
          <div className="space-y-2 max-h-[680px] overflow-y-auto pr-1">
            {filteredIncidents.length === 0 ? (
              <div className="p-8 text-center border border-dashed border-white/10 rounded-lg text-gray-500 text-xs">
                No incidents match current operational filter criteria.
              </div>
            ) : (
              filteredIncidents.map((inc) => {
                const isSelected = selectedIncident?.id === inc.id;
                return (
                  <div
                    key={inc.id}
                    onClick={() => setSelectedIncident(inc)}
                    className={`p-3.5 rounded-lg border cursor-pointer transition-all ${
                      isSelected
                        ? "bg-emerald-950/20 border-emerald-500/60 shadow-lg shadow-emerald-950/30"
                        : "bg-[#0d0d0d] border-white/10 hover:border-white/20"
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        {getPriorityBadge(inc.priority)}
                        {getStatusBadge(inc.status)}
                      </div>
                      {getSlaBadge(inc.sla)}
                    </div>

                    <h4 className="font-bold text-white text-xs mt-2 line-clamp-1">
                      {inc.title}
                    </h4>

                    <div className="flex items-center justify-between text-[11px] text-gray-400 mt-2 font-mono">
                      <span>
                        Source:{" "}
                        <strong className="text-gray-200">
                          {inc.source_type}
                        </strong>
                      </span>
                      <span>
                        Root:{" "}
                        <strong className="text-red-400">
                          {inc.root_cause || "Undetermined"}
                        </strong>
                      </span>
                    </div>

                    <div className="flex items-center justify-between text-[10px] text-gray-500 mt-2 pt-2 border-t border-white/5">
                      <span>
                        Team:{" "}
                        <strong className="text-gray-300">
                          {inc.assigned_team_name || "Unassigned"}
                        </strong>
                      </span>
                      {inc.itsm_ticket?.external_ticket_id ? (
                        <span className="text-cyan-400 font-bold flex items-center gap-1">
                          ITSM: {inc.itsm_ticket.external_ticket_id}
                        </span>
                      ) : (
                        <span>No Ticket</span>
                      )}
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </div>

        {/* Right Column: Selected Incident Deep Operational Detail */}
        <div className="lg:col-span-7 space-y-4">
          {selectedIncident ? (
            <div className="p-5 rounded-xl bg-[#0d0d0d] border border-white/10 space-y-5">
              {/* Header */}
              <div className="flex flex-col md:flex-row items-start md:items-center justify-between gap-3 border-b border-white/10 pb-4">
                <div>
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-xs text-gray-500">
                      #{selectedIncident.id}
                    </span>
                    {getPriorityBadge(selectedIncident.priority)}
                    {getStatusBadge(selectedIncident.status)}
                    {getSlaBadge(selectedIncident.sla)}
                    {selectedIncident.in_maintenance_window && (
                      <span className="px-2 py-0.5 rounded text-[9px] font-bold bg-amber-950 text-amber-400 border border-amber-500/40">
                        MAINTENANCE WINDOW
                      </span>
                    )}
                  </div>
                  <h2 className="text-base font-bold text-white mt-1.5">
                    {selectedIncident.title}
                  </h2>
                  <p className="text-xs text-gray-400 mt-1">
                    {selectedIncident.description}
                  </p>
                </div>

                {/* Operations Toolbar */}
                <div className="flex flex-wrap items-center gap-2">
                  {selectedIncident.status === "OPEN" && (
                    <button
                      onClick={() => handleAcknowledge(selectedIncident.id)}
                      disabled={actionLoading}
                      className="px-3 py-1.5 rounded bg-cyan-600 hover:bg-cyan-700 text-white font-bold text-xs flex items-center gap-1.5 transition-colors"
                    >
                      <UserCheck className="w-3.5 h-3.5" />
                      <span>Acknowledge</span>
                    </button>
                  )}

                  <button
                    onClick={() => setShowAssignModal(true)}
                    disabled={actionLoading}
                    className="px-3 py-1.5 rounded bg-black/60 border border-white/20 text-gray-200 text-xs font-bold hover:border-white/40 flex items-center gap-1.5 transition-colors"
                  >
                    <Users className="w-3.5 h-3.5 text-purple-400" />
                    <span>Assign Team</span>
                  </button>

                  {selectedIncident.sla?.state === "RUNNING" ? (
                    <button
                      onClick={() => setShowPauseModal(true)}
                      disabled={actionLoading}
                      className="px-3 py-1.5 rounded bg-black/60 border border-blue-500/40 text-blue-300 text-xs font-bold hover:bg-blue-950/40 flex items-center gap-1.5 transition-colors"
                    >
                      <Pause className="w-3.5 h-3.5" />
                      <span>Pause SLA</span>
                    </button>
                  ) : selectedIncident.sla?.state === "PAUSED" ? (
                    <button
                      onClick={handleResumeSla}
                      disabled={actionLoading}
                      className="px-3 py-1.5 rounded bg-emerald-600 hover:bg-emerald-700 text-white text-xs font-bold flex items-center gap-1.5 transition-colors"
                    >
                      <Play className="w-3.5 h-3.5" />
                      <span>Resume SLA</span>
                    </button>
                  ) : null}

                  {selectedIncident.status !== "RESOLVED" &&
                  selectedIncident.status !== "CLOSED" ? (
                    <button
                      onClick={() => setShowResolveModal(true)}
                      disabled={actionLoading}
                      className="px-3 py-1.5 rounded bg-emerald-600 hover:bg-emerald-700 text-white font-bold text-xs flex items-center gap-1.5 transition-colors"
                    >
                      <CheckCircle className="w-3.5 h-3.5" />
                      <span>Resolve</span>
                    </button>
                  ) : (
                    <button
                      onClick={handleReopen}
                      disabled={actionLoading}
                      className="px-3 py-1.5 rounded bg-amber-600 hover:bg-amber-700 text-white font-bold text-xs flex items-center gap-1.5 transition-colors"
                    >
                      <RefreshCw className="w-3.5 h-3.5" />
                      <span>Reopen</span>
                    </button>
                  )}
                </div>
              </div>

              {/* SLA & Escalation Status Box */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                {/* SLA Clock Box */}
                <div className="p-4 rounded-lg bg-black/50 border border-white/10 space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="text-[11px] font-bold text-gray-400 uppercase tracking-wider flex items-center gap-1.5">
                      <Clock className="w-3.5 h-3.5 text-cyan-400" />
                      SLA Operational Clocks
                    </span>
                    {getSlaBadge(selectedIncident.sla)}
                  </div>

                  <div className="grid grid-cols-2 gap-2 pt-2 text-xs font-mono">
                    <div className="p-2 rounded bg-black/70 border border-white/5">
                      <span className="text-[10px] text-gray-500 block">
                        Time to Acknowledge
                      </span>
                      <span className="font-bold text-white">
                        {selectedIncident.sla?.policy?.acknowledge_minutes ??
                          15}
                        m target
                      </span>
                      <span className="text-[10px] text-gray-400 block mt-0.5">
                        {selectedIncident.acknowledged_at
                          ? `Acked: ${new Date(selectedIncident.acknowledged_at).toLocaleTimeString()}`
                          : "Pending Ack"}
                      </span>
                    </div>

                    <div className="p-2 rounded bg-black/70 border border-white/5">
                      <span className="text-[10px] text-gray-500 block">
                        Time to Resolve
                      </span>
                      <span className="font-bold text-white">
                        {selectedIncident.sla?.policy?.resolve_minutes ?? 60}m
                        target
                      </span>
                      <span className="text-[10px] text-gray-400 block mt-0.5">
                        {selectedIncident.resolved_at
                          ? `Resolved: ${new Date(selectedIncident.resolved_at).toLocaleTimeString()}`
                          : selectedIncident.sla?.state === "PAUSED"
                            ? `PAUSED (${selectedIncident.sla?.pause_reason || "WAITING"})`
                            : "Clock Active"}
                      </span>
                    </div>
                  </div>
                </div>

                {/* Escalation Path Box */}
                <div className="p-4 rounded-lg bg-black/50 border border-white/10 space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="text-[11px] font-bold text-gray-400 uppercase tracking-wider flex items-center gap-1.5">
                      <TrendingUp className="w-3.5 h-3.5 text-purple-400" />
                      Escalation Progression
                    </span>
                    <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-purple-950 text-purple-300 border border-purple-500/40">
                      Tier {selectedIncident.escalation?.current_level ?? 1} / 3
                    </span>
                  </div>

                  <div className="pt-2 text-xs space-y-1.5 font-mono">
                    <div className="flex items-center justify-between text-gray-300">
                      <span>Assigned Team:</span>
                      <strong className="text-white">
                        {selectedIncident.assigned_team_name || "NOC Core"}
                      </strong>
                    </div>
                    <div className="flex items-center justify-between text-gray-300">
                      <span>Assigned User:</span>
                      <strong className="text-white">
                        {selectedIncident.assigned_to_username || "Unassigned"}
                      </strong>
                    </div>
                    <div className="flex items-center justify-between text-gray-300">
                      <span>Next Tier:</span>
                      <span className="text-gray-400">
                        {selectedIncident.escalation?.current_level === 1
                          ? "Tier 2 (NOC Lead)"
                          : selectedIncident.escalation?.current_level === 2
                            ? "Tier 3 (VP Infrastructure)"
                            : "Maximum Tier Reached"}
                      </span>
                    </div>
                  </div>
                </div>
              </div>

              {/* ITSM Integration Card */}
              <div className="p-4 rounded-lg bg-black/50 border border-cyan-500/20 space-y-3">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <Network className="w-4 h-4 text-cyan-400" />
                    <span className="font-bold text-xs text-white">
                      ITSM Synchronization (Jira / ServiceNow)
                    </span>
                  </div>

                  <button
                    onClick={handleSyncITSM}
                    disabled={actionLoading}
                    className="flex items-center gap-1.5 px-2.5 py-1 rounded bg-cyan-950 border border-cyan-500/40 text-cyan-300 text-[11px] hover:bg-cyan-900 transition-colors"
                  >
                    <RefreshCw
                      className={`w-3 h-3 ${actionLoading ? "animate-spin" : ""}`}
                    />
                    <span>Sync Ticket</span>
                  </button>
                </div>

                {selectedIncident.itsm_ticket?.external_ticket_id ? (
                  <div className="grid grid-cols-1 md:grid-cols-4 gap-3 text-xs font-mono p-3 rounded bg-black/80 border border-white/5">
                    <div>
                      <span className="text-[10px] text-gray-500 block">
                        External Ticket
                      </span>
                      <a
                        href={
                          selectedIncident.itsm_ticket.external_ticket_url ||
                          "#"
                        }
                        target="_blank"
                        rel="noreferrer"
                        className="text-cyan-400 font-bold hover:underline flex items-center gap-1"
                      >
                        {selectedIncident.itsm_ticket.external_ticket_id}
                        <ExternalLink className="w-3 h-3" />
                      </a>
                    </div>
                    <div>
                      <span className="text-[10px] text-gray-500 block">
                        Provider
                      </span>
                      <span className="text-gray-200">
                        {selectedIncident.itsm_ticket.provider}
                      </span>
                    </div>
                    <div>
                      <span className="text-[10px] text-gray-500 block">
                        External Status
                      </span>
                      <span className="text-emerald-400 font-bold">
                        {selectedIncident.itsm_ticket.external_status}
                      </span>
                    </div>
                    <div>
                      <span className="text-[10px] text-gray-500 block">
                        Sync State
                      </span>
                      <span className="text-cyan-300">
                        {selectedIncident.itsm_ticket.sync_status}
                      </span>
                    </div>
                  </div>
                ) : (
                  <div className="flex items-center justify-between text-xs text-gray-400 p-3 rounded bg-black/80 border border-white/5">
                    <span>No external ITSM ticket linked yet.</span>
                    <button
                      onClick={handleSyncITSM}
                      className="px-3 py-1 rounded bg-cyan-600 hover:bg-cyan-700 text-white font-bold text-xs"
                    >
                      Create Ticket
                    </button>
                  </div>
                )}
              </div>

              {/* Root Cause & Topology Impact Intelligence */}
              <div className="p-4 rounded-lg bg-black/50 border border-red-500/20 space-y-3">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-bold text-white flex items-center gap-1.5">
                    <AlertOctagon className="w-4 h-4 text-red-400" />
                    Deterministic Root Cause Candidate & Evidence
                  </span>
                  <span className="text-xs font-mono text-red-400 font-bold">
                    Confidence:{" "}
                    {Math.round(
                      (selectedIncident.root_cause_confidence || 0.88) * 100,
                    )}
                    %
                  </span>
                </div>

                <div className="grid grid-cols-2 md:grid-cols-4 gap-2 text-xs font-mono">
                  <div className="p-2 rounded bg-black/70 border border-white/5">
                    <span className="text-[10px] text-gray-500 block">
                      Probable Root
                    </span>
                    <strong className="text-white">
                      {selectedIncident.root_cause || "Core-SW-01"}
                    </strong>
                  </div>
                  <div className="p-2 rounded bg-black/70 border border-white/5">
                    <span className="text-[10px] text-gray-500 block">
                      Blast Radius Score
                    </span>
                    <strong className="text-red-400">
                      {selectedIncident.blast_radius_score || 95}/100
                    </strong>
                  </div>
                  <div className="p-2 rounded bg-black/70 border border-white/5">
                    <span className="text-[10px] text-gray-500 block">
                      Affected Assets
                    </span>
                    <strong className="text-amber-400">
                      {selectedIncident.affected_asset_count || 1} devices
                    </strong>
                  </div>
                  <div className="p-2 rounded bg-black/70 border border-white/5">
                    <span className="text-[10px] text-gray-500 block">
                      Site Scope
                    </span>
                    <strong className="text-gray-200">
                      {selectedIncident.site || "DC-North"}
                    </strong>
                  </div>
                </div>

                {selectedIncident.root_cause_evidence &&
                  selectedIncident.root_cause_evidence.length > 0 && (
                    <div className="space-y-1 pt-1">
                      <span className="text-[10px] font-bold text-gray-400 uppercase">
                        Supporting Forensic Evidence:
                      </span>
                      <ul className="text-xs text-gray-300 space-y-1 list-disc list-inside">
                        {selectedIncident.root_cause_evidence.map(
                          (ev: string, idx: number) => (
                            <li key={idx}>{ev}</li>
                          ),
                        )}
                      </ul>
                    </div>
                  )}
              </div>

              {/* Timeline & Analyst Notes */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                {/* Timeline */}
                <div className="p-4 rounded-lg bg-black/50 border border-white/10 space-y-3">
                  <span className="text-xs font-bold text-gray-300 uppercase tracking-wider block">
                    Operational Timeline (
                    {selectedIncident.timeline?.length || 0})
                  </span>
                  <div className="space-y-2 max-h-56 overflow-y-auto pr-1 text-xs">
                    {(selectedIncident.timeline || []).map(
                      (t: any, idx: number) => (
                        <div
                          key={idx}
                          className="p-2 rounded bg-black/60 border border-white/5 font-mono"
                        >
                          <div className="flex items-center justify-between text-[10px] text-gray-500">
                            <span>{t.source || "System"}</span>
                            <span>
                              {new Date(t.timestamp).toLocaleTimeString()}
                            </span>
                          </div>
                          <div className="text-gray-200 mt-1">{t.event}</div>
                          {t.details && (
                            <div className="text-[11px] text-gray-400 mt-0.5">
                              {t.details}
                            </div>
                          )}
                        </div>
                      ),
                    )}
                  </div>
                </div>

                {/* Analyst Notes */}
                <div className="p-4 rounded-lg bg-black/50 border border-white/10 space-y-3">
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-bold text-gray-300 uppercase tracking-wider flex items-center gap-1.5">
                      <MessageSquare className="w-3.5 h-3.5 text-cyan-400" />
                      Analyst Notes ({selectedIncident.notes?.length || 0})
                    </span>
                    <button
                      onClick={() => setShowNoteForm(!showNoteForm)}
                      className="text-xs text-cyan-400 hover:text-cyan-300 flex items-center gap-1"
                    >
                      <Plus className="w-3 h-3" />
                      <span>Add Note</span>
                    </button>
                  </div>

                  {showNoteForm && (
                    <form
                      onSubmit={handleAddNote}
                      className="space-y-2 pt-1 border-t border-white/5"
                    >
                      <textarea
                        rows={2}
                        value={noteContent}
                        onChange={(e) => setNoteContent(e.target.value)}
                        placeholder="Add operational investigation note..."
                        className="w-full bg-black border border-white/10 rounded p-2 text-xs text-white placeholder-gray-500 focus:outline-none focus:border-cyan-500"
                        required
                      />
                      <div className="flex justify-end gap-2">
                        <button
                          type="button"
                          onClick={() => setShowNoteForm(false)}
                          className="px-2.5 py-1 rounded bg-black border border-white/10 text-gray-400 text-xs"
                        >
                          Cancel
                        </button>
                        <button
                          type="submit"
                          disabled={actionLoading}
                          className="px-3 py-1 rounded bg-cyan-600 hover:bg-cyan-700 text-white font-bold text-xs"
                        >
                          Save
                        </button>
                      </div>
                    </form>
                  )}

                  <div className="space-y-2 max-h-48 overflow-y-auto pr-1 text-xs">
                    {(selectedIncident.notes || []).length === 0 ? (
                      <div className="text-[11px] text-gray-500 italic">
                        No notes recorded yet.
                      </div>
                    ) : (
                      (selectedIncident.notes || []).map(
                        (n: any, idx: number) => (
                          <div
                            key={idx}
                            className="p-2.5 rounded bg-black/60 border border-white/5"
                          >
                            <div className="flex items-center justify-between text-[10px] text-cyan-400 font-mono">
                              <span>
                                {n.author_username || n.author || "operator"}
                              </span>
                              <span className="text-gray-500">
                                {new Date(n.created_at).toLocaleTimeString()}
                              </span>
                            </div>
                            <div className="text-gray-200 mt-1">
                              {n.content}
                            </div>
                          </div>
                        ),
                      )
                    )}
                  </div>
                </div>
              </div>
            </div>
          ) : (
            <div className="p-16 text-center border border-dashed border-white/10 rounded-xl text-gray-500">
              Select an incident from the queue on the left to inspect
              operational response details.
            </div>
          )}
        </div>
      </div>

      {/* Resolve Modal */}
      {showResolveModal && (
        <div className="fixed inset-0 z-50 bg-black/80 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="w-full max-w-md bg-[#111] border border-white/10 rounded-xl p-5 space-y-4 shadow-2xl">
            <h3 className="font-bold text-white text-base">
              Resolve Operational Incident
            </h3>
            <p className="text-xs text-gray-400">
              Document resolution summary. This will stop the SLA clock and
              synchronize resolution to external ITSM tickets.
            </p>
            <textarea
              rows={3}
              value={resolveNotes}
              onChange={(e) => setResolveNotes(e.target.value)}
              placeholder="e.g. SFP transceiver replaced on Core-SW-01; full link aggregation restored."
              className="w-full bg-black border border-white/10 rounded p-2.5 text-xs text-white placeholder-gray-500 focus:outline-none focus:border-emerald-500"
              required
            />
            <div className="flex justify-end gap-2 pt-2">
              <button
                onClick={() => setShowResolveModal(false)}
                className="px-3 py-1.5 rounded bg-black border border-white/10 text-gray-400 text-xs font-bold"
              >
                Cancel
              </button>
              <button
                onClick={handleResolve}
                disabled={actionLoading}
                className="px-4 py-1.5 rounded bg-emerald-600 hover:bg-emerald-700 text-white text-xs font-bold"
              >
                Confirm Resolution
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Pause SLA Modal */}
      {showPauseModal && (
        <div className="fixed inset-0 z-50 bg-black/80 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="w-full max-w-md bg-[#111] border border-white/10 rounded-xl p-5 space-y-4 shadow-2xl">
            <h3 className="font-bold text-white text-base">Pause SLA Clock</h3>
            <p className="text-xs text-gray-400">
              Authorized SLA pauses require a valid operational reason and will
              be permanently recorded in the audit log.
            </p>
            <select
              value={pauseReason}
              onChange={(e: any) => setPauseReason(e.target.value)}
              className="w-full bg-black border border-white/10 rounded p-2.5 text-xs text-white focus:outline-none focus:border-blue-500"
            >
              <option value="WAITING_FOR_VENDOR">
                Waiting for Hardware Vendor / ISP Dispatch
              </option>
              <option value="WAITING_FOR_CUSTOMER">
                Waiting for Customer / User Confirmation
              </option>
              <option value="MAINTENANCE">
                Scheduled Maintenance Window in Progress
              </option>
              <option value="DEPENDENCY">
                External Infrastructure Dependency Blockage
              </option>
            </select>
            <div className="flex justify-end gap-2 pt-2">
              <button
                onClick={() => setShowPauseModal(false)}
                className="px-3 py-1.5 rounded bg-black border border-white/10 text-gray-400 text-xs font-bold"
              >
                Cancel
              </button>
              <button
                onClick={handlePauseSla}
                disabled={actionLoading}
                className="px-4 py-1.5 rounded bg-blue-600 hover:bg-blue-700 text-white text-xs font-bold"
              >
                Confirm Pause
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Assign Modal */}
      {showAssignModal && (
        <div className="fixed inset-0 z-50 bg-black/80 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="w-full max-w-md bg-[#111] border border-white/10 rounded-xl p-5 space-y-4 shadow-2xl">
            <h3 className="font-bold text-white text-base">Assign Incident</h3>
            <p className="text-xs text-gray-400">
              Assign incident ownership to an operational team or dedicated
              engineer.
            </p>

            <div className="space-y-3">
              <div>
                <label className="text-[11px] text-gray-400 block mb-1">
                  Target Team
                </label>
                <select
                  value={assignTeamId}
                  onChange={(e) => setAssignTeamId(e.target.value)}
                  className="w-full bg-black border border-white/10 rounded p-2 text-xs text-white focus:outline-none focus:border-purple-500"
                >
                  <option value="">Select Operational Team</option>
                  {teams.map((t) => (
                    <option key={t.id} value={t.id}>
                      {t.name} ({t.capabilities.join(", ")})
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label className="text-[11px] text-gray-400 block mb-1">
                  Assignee Username (Optional)
                </label>
                <input
                  type="text"
                  placeholder="e.g. alice_noc"
                  value={assignUsername}
                  onChange={(e) => setAssignUsername(e.target.value)}
                  className="w-full bg-black border border-white/10 rounded p-2 text-xs text-white placeholder-gray-500 focus:outline-none focus:border-purple-500"
                />
              </div>
            </div>

            <div className="flex justify-end gap-2 pt-2">
              <button
                onClick={() => setShowAssignModal(false)}
                className="px-3 py-1.5 rounded bg-black border border-white/10 text-gray-400 text-xs font-bold"
              >
                Cancel
              </button>
              <button
                onClick={handleAssign}
                disabled={actionLoading}
                className="px-4 py-1.5 rounded bg-purple-600 hover:bg-purple-700 text-white text-xs font-bold"
              >
                Save Assignment
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
