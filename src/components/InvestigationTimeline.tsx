import React, { useState, useEffect } from "react";
import {
  ShieldAlert,
  ShieldCheck,
  Clock,
  Terminal,
  ChevronDown,
  ChevronUp,
  Fingerprint,
  AlertTriangle,
  Lock,
  ExternalLink,
  Flame,
  ArrowRight,
  Eye,
  CheckCircle2,
} from "lucide-react";

export interface TimelineEventNode {
  id: string | number;
  timestamp: string;
  eventType: string;
  source: string;
  destination?: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
  mitreTactic?: string;
  mitreTechnique?: string;
  payload?: Record<string, any>;
  summary: string;
  iocMatch?: boolean;
}

export interface InvestigationTimelineProps {
  incidentId: string | number;
  incidentTitle: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  events: TimelineEventNode[];
  evidenceSeal?: string;
  onEscalate?: () => void;
  onApproveContainment?: () => void;
  onClose?: () => void;
}

export const InvestigationTimeline: React.FC<InvestigationTimelineProps> = ({
  incidentId,
  incidentTitle,
  severity,
  events,
  evidenceSeal,
  onEscalate,
  onApproveContainment,
  onClose,
}) => {
  const [selectedIndex, setSelectedIndex] = useState<number>(0);
  const [expandedPayloads, setExpandedPayloads] = useState<
    Record<string, boolean>
  >({});
  const [sealVerified, setSealVerified] = useState<boolean>(true);

  // Keyboard navigation: J (next), K (prev), E (escalate), Esc (close)
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === "j" || e.key === "ArrowDown") {
        setSelectedIndex((prev) => Math.min(prev + 1, events.length - 1));
      } else if (e.key === "k" || e.key === "ArrowUp") {
        setSelectedIndex((prev) => Math.max(prev - 1, 0));
      } else if ((e.key === "e" || e.key === "E") && onEscalate) {
        onEscalate();
      } else if (e.key === "Escape" && onClose) {
        onClose();
      }
    };

    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [events.length, onEscalate, onClose]);

  const togglePayload = (id: string | number) => {
    setExpandedPayloads((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  const getSeverityBadge = (sev: string) => {
    switch (sev) {
      case "CRITICAL":
        return "bg-rose-500/20 text-rose-400 border-rose-500/40";
      case "HIGH":
        return "bg-amber-500/20 text-amber-400 border-amber-500/40";
      case "MEDIUM":
        return "bg-cyan-500/20 text-cyan-400 border-cyan-500/40";
      default:
        return "bg-emerald-500/20 text-emerald-400 border-emerald-500/40";
    }
  };

  return (
    <div className="w-full bg-slate-950/95 border border-slate-800/80 rounded-2xl p-6 text-slate-100 shadow-2xl backdrop-blur-xl">
      {/* Header Bar */}
      <div className="flex flex-wrap items-center justify-between gap-4 pb-6 border-b border-slate-800/80">
        <div>
          <div className="flex items-center gap-3">
            <span
              className={`px-3 py-1 rounded-full text-xs font-semibold tracking-wider uppercase border ${getSeverityBadge(
                severity,
              )}`}
            >
              {severity}
            </span>
            <span className="text-xs font-mono text-slate-400">
              Incident #{incidentId}
            </span>
          </div>
          <h2 className="text-xl font-bold mt-2 tracking-tight text-white flex items-center gap-2">
            {incidentTitle}
          </h2>
        </div>

        {/* Cryptographic Evidence Seal Badge */}
        {evidenceSeal && (
          <div className="flex items-center gap-2.5 px-4 py-2 bg-emerald-950/40 border border-emerald-500/30 rounded-xl text-xs font-mono text-emerald-300">
            <Lock className="w-4 h-4 text-emerald-400" />
            <div>
              <span className="block font-semibold text-emerald-200">
                HMAC-SHA256 Forensic Seal
              </span>
              <span className="text-[10px] text-emerald-400/80">
                {evidenceSeal.slice(0, 16)}...{evidenceSeal.slice(-8)}
              </span>
            </div>
            <CheckCircle2 className="w-4 h-4 text-emerald-400 ml-1" />
          </div>
        )}
      </div>

      {/* Keyboard Shortcuts Helper Ribbon */}
      <div className="flex items-center justify-between py-3 px-4 my-4 bg-slate-900/60 border border-slate-800/60 rounded-xl text-[11px] text-slate-400 font-mono">
        <div className="flex items-center gap-4">
          <span>
            <kbd className="px-1.5 py-0.5 bg-slate-800 rounded border border-slate-700 text-slate-200">
              J
            </kbd>{" "}
            /{" "}
            <kbd className="px-1.5 py-0.5 bg-slate-800 rounded border border-slate-700 text-slate-200">
              K
            </kbd>{" "}
            Navigate
          </span>
          <span>
            <kbd className="px-1.5 py-0.5 bg-slate-800 rounded border border-slate-700 text-slate-200">
              E
            </kbd>{" "}
            Escalate
          </span>
          <span>
            <kbd className="px-1.5 py-0.5 bg-slate-800 rounded border border-slate-700 text-slate-200">
              Esc
            </kbd>{" "}
            Dismiss
          </span>
        </div>
        <span className="text-cyan-400 font-sans">
          Viewing event {selectedIndex + 1} of {events.length}
        </span>
      </div>

      {/* Chronological Timeline Track */}
      <div className="relative pl-6 space-y-4 my-6 before:absolute before:left-2.5 before:top-3 before:bottom-3 before:w-0.5 before:bg-gradient-to-b before:from-cyan-500/80 before:via-slate-700 before:to-slate-800">
        {events.map((ev, index) => {
          const isSelected = selectedIndex === index;
          const isExpanded = !!expandedPayloads[ev.id];

          return (
            <div
              key={ev.id}
              onClick={() => setSelectedIndex(index)}
              className={`relative group transition-all duration-150 cursor-pointer p-4 rounded-xl border ${
                isSelected
                  ? "bg-slate-900/90 border-cyan-500/80 shadow-lg shadow-cyan-500/5 ring-1 ring-cyan-500/50"
                  : "bg-slate-900/30 border-slate-800/60 hover:bg-slate-900/60 hover:border-slate-700"
              }`}
            >
              {/* Timeline Node Dot */}
              <div
                className={`absolute -left-[27px] top-6 w-3 h-3 rounded-full border-2 transition-all ${
                  isSelected
                    ? "bg-cyan-400 border-white ring-4 ring-cyan-500/30 scale-125"
                    : "bg-slate-950 border-slate-600 group-hover:border-cyan-400"
                }`}
              />

              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <span className="text-xs font-mono text-slate-400">
                    {ev.timestamp}
                  </span>
                  <span
                    className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase border ${getSeverityBadge(
                      ev.severity,
                    )}`}
                  >
                    {ev.severity}
                  </span>
                  {ev.iocMatch && (
                    <span className="flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-bold bg-rose-500/20 text-rose-300 border border-rose-500/40">
                      <Flame className="w-3 h-3 text-rose-400" />
                      IOC MATCH
                    </span>
                  )}
                </div>

                {ev.mitreTechnique && (
                  <span className="text-[11px] font-mono px-2 py-0.5 bg-slate-800/80 border border-slate-700 rounded text-cyan-300">
                    MITRE {ev.mitreTechnique}
                  </span>
                )}
              </div>

              <div className="mt-2 text-sm font-semibold text-slate-200">
                {ev.summary}
              </div>

              <div className="mt-1 flex flex-wrap items-center gap-4 text-xs font-mono text-slate-400">
                <span>
                  Source: <span className="text-slate-200">{ev.source}</span>
                </span>
                {ev.destination && (
                  <span>
                    Destination:{" "}
                    <span className="text-slate-200">{ev.destination}</span>
                  </span>
                )}
                <span>
                  Type: <span className="text-slate-200">{ev.eventType}</span>
                </span>
              </div>

              {/* Raw JSON Payload Collapsible Drawer */}
              {ev.payload && (
                <div className="mt-3 pt-3 border-t border-slate-800/60">
                  <button
                    onClick={(e) => {
                      e.stopPropagation();
                      togglePayload(ev.id);
                    }}
                    className="flex items-center gap-1.5 text-[11px] text-cyan-400 hover:text-cyan-300 font-mono transition-colors"
                  >
                    <Terminal className="w-3 h-3" />
                    {isExpanded ? "Hide Raw Payload" : "Inspect Raw Payload"}
                    {isExpanded ? (
                      <ChevronUp className="w-3 h-3" />
                    ) : (
                      <ChevronDown className="w-3 h-3" />
                    )}
                  </button>

                  {isExpanded && (
                    <pre className="mt-2 p-3 bg-slate-950/90 border border-slate-800 rounded-lg text-[11px] font-mono text-emerald-400 overflow-x-auto max-h-48">
                      {JSON.stringify(ev.payload, null, 2)}
                    </pre>
                  )}
                </div>
              )}
            </div>
          );
        })}
      </div>

      {/* Action Gating Footer */}
      <div className="flex flex-wrap items-center justify-between gap-4 pt-6 border-t border-slate-800/80">
        <div className="flex items-center gap-2 text-xs text-slate-400">
          <ShieldAlert className="w-4 h-4 text-amber-400" />
          <span>
            Two-Man Rule active: High-impact actions require independent
            sign-off.
          </span>
        </div>

        <div className="flex items-center gap-3">
          {onEscalate && (
            <button
              onClick={onEscalate}
              className="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium rounded-xl transition-all border border-slate-700"
            >
              Escalate to Tier 3 (E)
            </button>
          )}

          {onApproveContainment && (
            <button
              onClick={onApproveContainment}
              className="px-4 py-2 bg-gradient-to-r from-rose-600 to-rose-700 hover:from-rose-500 hover:to-rose-600 text-white text-xs font-semibold rounded-xl shadow-lg shadow-rose-900/30 transition-all flex items-center gap-2"
            >
              <Lock className="w-3.5 h-3.5" />
              Approve Perimeter Block
            </button>
          )}
        </div>
      </div>
    </div>
  );
};
export default InvestigationTimeline;
