import React, { useState } from "react";
import {
  Shield,
  Globe,
  Layers,
  Activity,
  Zap,
  Lock,
  RotateCcw,
  Maximize2,
  Terminal,
  Crosshair,
  Sliders,
  AlertTriangle,
  Play,
  ShieldAlert,
} from "lucide-react";
import { Aegis3DShieldCanvas } from "./Aegis3DShieldCanvas";
import { Aegis3DThreatGlobe } from "./Aegis3DThreatGlobe";
import { Aegis3DSpatialTopology } from "./Aegis3DSpatialTopology";

export const Aegis3DCommandCenter: React.FC = () => {
  const [active3DView, setActive3DView] = useState<
    "shield" | "globe" | "topology"
  >("shield");
  const [simMode, setSimMode] = useState<
    "normal" | "syn_flood" | "credential_stuffing"
  >("normal");

  return (
    <div className="p-6 space-y-6 w-full h-full overflow-y-auto cyber-scrollbar">
      {/* 3D Command Header Banner */}
      <div className="flex flex-col md:flex-row items-start md:items-center justify-between gap-4 p-5 rounded-2xl bg-gradient-to-r from-red-950/40 via-[#0a1022] to-cyan-950/40 border border-white/10 shadow-2xl backdrop-blur-xl">
        <div className="flex items-center gap-4">
          <div className="w-12 h-12 rounded-xl bg-gradient-to-br from-red-600/30 to-cyan-600/20 border border-red-500/40 flex items-center justify-center shadow-[0_0_20px_rgba(239,68,68,0.3)]">
            <Crosshair className="w-6 h-6 text-red-400 animate-pulse" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h2 className="text-xl font-black tracking-tight text-white font-mono">
                AEGIS 3D SPATIAL COMMAND
              </h2>
              <span className="px-2 py-0.5 rounded-full bg-cyan-500/20 text-cyan-300 border border-cyan-500/30 text-[10px] font-mono">
                WebGL 2.0 Real-Time
              </span>
            </div>
            <p className="text-xs text-gray-400 mt-0.5">
              Interactive 3D Quantum Cyber-Shield, Global Ballistic Threat Globe
              & Multi-Tier Spatial Datacenter Mesh.
            </p>
          </div>
        </div>

        {/* 3D Mode Selector Buttons */}
        <div className="flex items-center gap-2 p-1 rounded-xl bg-black/60 border border-white/10 font-mono text-xs">
          <button
            onClick={() => setActive3DView("shield")}
            className={`flex items-center gap-2 px-3.5 py-1.5 rounded-lg transition-all ${
              active3DView === "shield"
                ? "bg-gradient-to-r from-cyan-600 to-blue-600 text-white shadow-[0_0_15px_rgba(6,182,212,0.4)]"
                : "text-gray-400 hover:text-white"
            }`}
          >
            <Shield className="w-3.5 h-3.5" />
            <span>Cyber Shield</span>
          </button>
          <button
            onClick={() => setActive3DView("globe")}
            className={`flex items-center gap-2 px-3.5 py-1.5 rounded-lg transition-all ${
              active3DView === "globe"
                ? "bg-gradient-to-r from-red-600 to-rose-600 text-white shadow-[0_0_15px_rgba(239,68,68,0.4)]"
                : "text-gray-400 hover:text-white"
            }`}
          >
            <Globe className="w-3.5 h-3.5" />
            <span>Threat Globe</span>
          </button>
          <button
            onClick={() => setActive3DView("topology")}
            className={`flex items-center gap-2 px-3.5 py-1.5 rounded-lg transition-all ${
              active3DView === "topology"
                ? "bg-gradient-to-r from-indigo-600 to-purple-600 text-white shadow-[0_0_15px_rgba(99,102,241,0.4)]"
                : "text-gray-400 hover:text-white"
            }`}
          >
            <Layers className="w-3.5 h-3.5" />
            <span>Spatial Topology</span>
          </button>
        </div>
      </div>

      {/* Primary 3D Viewport Area */}
      <div className="relative">
        {active3DView === "shield" && (
          <Aegis3DShieldCanvas
            simulationMode={simMode}
            onSimulationChange={setSimMode}
            height="560px"
          />
        )}
        {active3DView === "globe" && <Aegis3DThreatGlobe height="560px" />}
        {active3DView === "topology" && (
          <Aegis3DSpatialTopology height="560px" />
        )}
      </div>

      {/* Real-time Telemetry & Simulation Controls Bar */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4 font-mono text-xs">
        <div className="p-4 rounded-xl bg-black/60 border border-white/10 backdrop-blur-md">
          <div className="text-gray-500 text-[10px] uppercase tracking-wider mb-1">
            Global Ingestion EPS
          </div>
          <div className="text-2xl font-bold text-white flex items-center gap-2">
            <span>
              {simMode === "syn_flood"
                ? "44,210 EPS"
                : simMode === "credential_stuffing"
                  ? "28,950 EPS"
                  : "14,820 EPS"}
            </span>
            <Activity className="w-4 h-4 text-emerald-400 animate-pulse" />
          </div>
          <div className="text-gray-400 text-[11px] mt-1">
            Buffer: Redis Ring (0 drops)
          </div>
        </div>

        <div className="p-4 rounded-xl bg-black/60 border border-white/10 backdrop-blur-md">
          <div className="text-gray-500 text-[10px] uppercase tracking-wider mb-1">
            3D Spatial Blast Radius
          </div>
          <div className="text-2xl font-bold text-amber-300">
            {simMode === "syn_flood" ? "3 Tier-1 Nodes" : "0 Critical Tiers"}
          </div>
          <div className="text-gray-400 text-[11px] mt-1">
            Impact containment: 100%
          </div>
        </div>

        <div className="p-4 rounded-xl bg-black/60 border border-white/10 backdrop-blur-md">
          <div className="text-gray-500 text-[10px] uppercase tracking-wider mb-1">
            Autonomous SOAR Loop
          </div>
          <div className="text-2xl font-bold text-emerald-400 flex items-center gap-2">
            <span>READY</span>
            <Shield className="w-4 h-4 text-cyan-400" />
          </div>
          <div className="text-gray-400 text-[11px] mt-1">
            Mean Containment: &lt; 3.2 sec
          </div>
        </div>

        <div className="p-4 rounded-xl bg-black/60 border border-white/10 backdrop-blur-md flex flex-col justify-between">
          <div className="text-gray-500 text-[10px] uppercase tracking-wider mb-1">
            Simulation Trigger
          </div>
          <div className="flex items-center gap-1.5">
            <button
              onClick={() => setSimMode("normal")}
              className={`flex-1 py-1.5 rounded text-[10px] font-bold transition-all ${
                simMode === "normal"
                  ? "bg-emerald-500/30 text-emerald-300 border border-emerald-500/40"
                  : "bg-white/5 text-gray-400 hover:text-white"
              }`}
            >
              Normal
            </button>
            <button
              onClick={() => setSimMode("syn_flood")}
              className={`flex-1 py-1.5 rounded text-[10px] font-bold transition-all ${
                simMode === "syn_flood"
                  ? "bg-red-500/30 text-red-300 border border-red-500/40"
                  : "bg-white/5 text-gray-400 hover:text-white"
              }`}
            >
              SYN Flood
            </button>
            <button
              onClick={() => setSimMode("credential_stuffing")}
              className={`flex-1 py-1.5 rounded text-[10px] font-bold transition-all ${
                simMode === "credential_stuffing"
                  ? "bg-amber-500/30 text-amber-300 border border-amber-500/40"
                  : "bg-white/5 text-gray-400 hover:text-white"
              }`}
            >
              Auth Probe
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
