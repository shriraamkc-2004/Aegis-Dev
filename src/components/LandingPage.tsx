import React, { useState, useEffect } from "react";
import {
  Shield,
  Activity,
  Terminal,
  Lock,
  ShieldCheck,
  CheckCircle2,
  Database,
  Play,
  ArrowRight,
  Zap,
  Layers,
  Bot,
  MessageCircle,
  Target,
  Sparkles,
  Cpu,
  Radio,
  FileCode2,
  ChevronRight,
  Sliders,
  Check,
  ChevronUp,
  Globe,
  Box,
} from "lucide-react";
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  XAxis,
  YAxis,
  Tooltip,
} from "recharts";
import { motion, AnimatePresence } from "motion/react";
import { Aegis3DShieldCanvas } from "./three/Aegis3DShieldCanvas";
import { Aegis3DThreatGlobe } from "./three/Aegis3DThreatGlobe";
import { Aegis3DSpatialTopology } from "./three/Aegis3DSpatialTopology";
import { Aegis3DAmbientBackground } from "./three/Aegis3DAmbientBackground";

interface LandingPageProps {
  onOpenDemo: () => void;
  onOpenSignIn: () => void;
  onOpenRegister: () => void;
}

export const LandingPage: React.FC<LandingPageProps> = ({
  onOpenDemo,
  onOpenSignIn,
  onOpenRegister,
}) => {
  // Interactive Hero Console state - Default to 3D Hologram Shield
  const [consoleTab, setConsoleTab] = useState<
    "3d_shield" | "3d_globe" | "waveform" | "react" | "mitre"
  >("3d_shield");
  const [activeSimulation, setActiveSimulation] = useState<
    "normal" | "syn_flood" | "credential_stuffing"
  >("normal");
  const [liveEps, setLiveEps] = useState(14820);
  const [threatCount, setThreatCount] = useState(0);
  const [activeArchLayer, setActiveArchLayer] = useState<number>(0);
  const [newsletterEmail, setNewsletterEmail] = useState("");
  const [newsletterSubscribed, setNewsletterSubscribed] = useState(false);

  // Generate live waveform data depending on simulation
  const [chartData, setChartData] = useState(() => {
    return Array.from({ length: 20 }, (_, i) => ({
      time: `${i * 3}s`,
      normal: 360 + Math.sin(i / 2) * 45 + Math.random() * 30,
      anomaly: 0,
    }));
  });

  // Dynamic simulation effect for interactive hero console
  useEffect(() => {
    const interval = setInterval(() => {
      setChartData((prev) => {
        const next = [...prev.slice(1)];
        const timeLabel = `${((Date.now() / 1000) % 60).toFixed(0)}s`;

        let baseVal =
          360 + Math.sin(Date.now() / 2000) * 40 + Math.random() * 30;
        let anomalyVal = 0;

        if (activeSimulation === "syn_flood") {
          baseVal += 860 + Math.random() * 200;
          anomalyVal = baseVal;
          setLiveEps(42800 + Math.floor(Math.random() * 3500));
          setThreatCount(3);
        } else if (activeSimulation === "credential_stuffing") {
          baseVal += 440 + Math.random() * 150;
          anomalyVal = baseVal * 0.85;
          setLiveEps(28400 + Math.floor(Math.random() * 2000));
          setThreatCount(1);
        } else {
          setLiveEps(14820 + Math.floor(Math.random() * 600));
          setThreatCount(0);
        }

        next.push({
          time: timeLabel,
          normal: Math.round(baseVal),
          anomaly: Math.round(anomalyVal),
        });
        return next;
      });
    }, 1200);

    return () => clearInterval(interval);
  }, [activeSimulation]);

  const scrollToTop = () => {
    window.scrollTo({ top: 0, behavior: "smooth" });
  };

  const handleNewsletterSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (newsletterEmail) {
      setNewsletterSubscribed(true);
      setNewsletterEmail("");
    }
  };

  const architectureLayers = [
    {
      num: "01",
      title: "Universal Telemetry Ingestion",
      tag: "100k+ EPS Pipeline",
      desc: "Native streaming connectors ingest Syslog RFC 5424, Apache Kafka, AWS CloudTrail, and PostgreSQL WAL with zero packet drops and automatic schema normalization.",
      code: `// Dynamic Stream Normalizer
pipeline.source(Syslog.udp(514))
  .withSchemaRegistry({ autoDiscover: true })
  .maskPII({ fields: ['ip_address', 'token'] })
  .buffer({ type: 'redis-ring', windowMs: 1000 })
  .pipe(hybridDetector);`,
      metrics: [
        { label: "Throughput", val: "100,000 EPS" },
        { label: "Memory Overhead", val: "<48 MB" },
        { label: "Packet Loss", val: "0.000%" },
      ],
    },
    {
      num: "02",
      title: "3-Layer Hybrid Threat Fusion",
      tag: "Z-Score + IForest + EWMA",
      desc: "Combines ultra-fast statistical sliding-window Z-Score with multi-dimensional Isolation Forest trees and Exponentially Weighted Moving Average baseline drift.",
      code: `// Bayesian Multi-Engine Fusion
const score = HybridEngine.evaluate({
  zScore: tracker.calcZScore(events),
  iForest: model.predictPathDepth(vec),
  ewma: ewmaTracker.compute(rate, 0.15)
});
if (score.severity === 'CRITICAL') dispatchSOAR(score);`,
      metrics: [
        { label: "Mean Detection", val: "38 ms" },
        { label: "Precision Rate", val: "99.82%" },
        { label: "Noise Reduction", val: "94.6%" },
      ],
    },
    {
      num: "03",
      title: "Autonomous ReAct SOAR Loop",
      tag: "Agentic Loop + 10 Guardrails",
      desc: "Autonomous ReAct agent reasons over live telemetry, applies adaptive rate limiting, and prepares containment proposals with human-in-the-loop sign-off.",
      code: `// Autonomous Containment Cycle
while (incident.isActive()) {
  const observation = await agent.observe(telemetry);
  const thought = await agent.reason(observation, mitreMatrix);
  const action = await agent.proposeAction(thought);
  
  if (action.isDestructive) await requestAnalystSignOff(action);
  else await action.execute();
}`,
      metrics: [
        { label: "Containment Time", val: "< 3.2 sec" },
        { label: "Active Guardrails", val: "10 Enforced" },
        { label: "Human Review", val: "Cryptographic" },
      ],
    },
    {
      num: "04",
      title: "RAG Copilot & MITRE ATT&CK",
      tag: "Gemini 2.5 + Qdrant Vector",
      desc: "4 specialized security assistants grounded in your enterprise runbooks and live telemetry vectors. Rigorous citation checks verify all incident references.",
      code: `// Multi-Agent RAG Query
const copilotResponse = await copilot.query({
  assistant: 'analyst',
  prompt: 'Correlate anomaly #1042 with MITRE T1078 technique',
  vectorContext: await qdrant.similaritySearch(embeddings),
  guardrails: { verifyCitations: true, maskInternalIPs: true }
});`,
      metrics: [
        { label: "Citation Accuracy", val: "99.4%" },
        { label: "Assistants", val: "4 Domain Experts" },
        { label: "Vector Search", val: "<12 ms" },
      ],
    },
  ];

  return (
    <div className="min-h-[100dvh] w-full bg-[#030712] text-gray-200 font-sans selection:bg-red-600/30 selection:text-white relative overflow-x-hidden">
      {/* 3D Global Ambient Spatial Horizon & Starfield */}
      <Aegis3DAmbientBackground
        intensity={activeSimulation === "normal" ? "subtle" : "alert"}
      />

      {/* Ambient background glow points (dark.design & supahero.io) */}
      <div className="fixed inset-0 pointer-events-none z-0">
        <div className="absolute top-0 left-1/2 -translate-x-1/2 w-[1100px] h-[500px] bg-[radial-gradient(ellipse_60%_50%_at_50%_0%,rgba(239,68,68,0.12),transparent)]" />
        <div className="absolute top-[35%] -left-[10%] w-[550px] h-[550px] bg-[radial-gradient(circle,rgba(99,102,241,0.05),transparent_70%)]" />
        <div className="absolute top-[60%] -right-[10%] w-[550px] h-[550px] bg-[radial-gradient(circle,rgba(6,182,212,0.05),transparent_70%)]" />
        <div className="absolute inset-0 bg-grid-pattern opacity-40" />
      </div>

      {/* ========================================================================= */}
      {/* 1. FLOATING GLASS NAVBAR (navbar.gallery & selected.site) */}
      {/* ========================================================================= */}
      <header className="fixed top-4 left-0 right-0 z-50 flex justify-center px-4 pointer-events-none">
        <motion.nav
          initial={{ y: -20, opacity: 0 }}
          animate={{ y: 0, opacity: 1 }}
          transition={{ duration: 0.5, ease: "easeOut" }}
          className="pointer-events-auto flex items-center justify-between gap-4 md:gap-8 px-5 py-2.5 rounded-full bg-[#0a0f1d]/85 backdrop-blur-2xl border border-white/10 shadow-[0_8px_32px_rgba(0,0,0,0.6)] max-w-5xl w-full"
        >
          {/* Logo & Live Status */}
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center bg-gradient-to-br from-red-600/30 to-rose-600/20 border border-red-500/40 rounded-xl shadow-[0_0_15px_rgba(239,68,68,0.3)]">
              <ShieldCheck className="w-5 h-5 text-red-400" />
            </div>
            <div className="flex flex-col">
              <div className="flex items-center gap-2">
                <span className="text-sm font-black tracking-widest uppercase text-white font-mono">
                  Anomaly Aegis
                </span>
                <span className="hidden sm:inline-flex items-center gap-1 px-1.5 py-0.5 rounded-md bg-emerald-500/10 border border-emerald-500/20 text-[10px] font-mono text-emerald-400">
                  <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse" />
                  Live Engine
                </span>
              </div>
            </div>
          </div>

          {/* Nav Links */}
          <div className="hidden lg:flex items-center gap-5">
            <a
              href="#console-preview"
              className="text-xs font-medium text-cyan-300 hover:text-white transition-colors tracking-wide flex items-center gap-1.5"
            >
              <Shield className="w-3.5 h-3.5 text-cyan-400" />
              <span>3D Shield</span>
            </a>
            <a
              href="#spatial-topology"
              className="text-xs font-medium text-indigo-300 hover:text-white transition-colors tracking-wide flex items-center gap-1.5"
            >
              <Layers className="w-3.5 h-3.5 text-indigo-400" />
              <span>3D Topology</span>
            </a>
            <a
              href="#threat-globe"
              className="text-xs font-medium text-rose-300 hover:text-white transition-colors tracking-wide flex items-center gap-1.5"
            >
              <Globe className="w-3.5 h-3.5 text-rose-400" />
              <span>3D Threat Globe</span>
            </a>
            <a
              href="#bento"
              className="text-xs font-medium text-gray-400 hover:text-white transition-colors tracking-wide"
            >
              Engine Bento
            </a>
            <a
              href="#architecture"
              className="text-xs font-medium text-gray-400 hover:text-white transition-colors tracking-wide"
            >
              Architecture
            </a>
          </div>

          {/* Action CTAs */}
          <div className="flex items-center gap-2">
            <motion.button
              whileHover={{ scale: 1.03 }}
              whileTap={{ scale: 0.97 }}
              onClick={onOpenDemo}
              className="flex items-center gap-1.5 px-3.5 py-1.5 rounded-full bg-cyan-500/15 hover:bg-cyan-500/25 text-cyan-300 border border-cyan-500/40 text-xs font-semibold transition-all cursor-pointer shadow-[0_0_15px_rgba(6,182,212,0.25)] whitespace-nowrap"
            >
              <Box className="w-3 h-3 text-cyan-400 animate-pulse" />
              <span>3D Spatial Deck</span>
            </motion.button>
            <motion.button
              whileHover={{ scale: 1.03 }}
              whileTap={{ scale: 0.97 }}
              onClick={onOpenSignIn}
              className="flex items-center gap-1.5 px-4 py-1.5 rounded-full bg-gradient-to-r from-red-600 to-rose-600 hover:from-red-500 hover:to-rose-500 text-white text-xs font-semibold transition-all hover:shadow-[0_0_20px_rgba(239,68,68,0.4)] cursor-pointer whitespace-nowrap"
            >
              <span>Sign In</span>
              <ArrowRight className="w-3 h-3" />
            </motion.button>
          </div>
        </motion.nav>
      </header>

      {/* ========================================================================= */}
      {/* 2. HIGH-CONVERTING HERO SECTION (supahero.io & taste-skill layout) */}
      {/* ========================================================================= */}
      <section className="relative z-10 pt-24 pb-16 px-4 md:px-6 flex flex-col items-center text-center">
        {/* Eyebrow Badge (Max 1 per 3 sections) */}
        <motion.div
          initial={{ opacity: 0, y: -10 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.4 }}
          className="inline-flex items-center gap-2.5 px-3.5 py-1 rounded-full border border-red-500/30 bg-red-950/30 backdrop-blur-md text-red-300 text-xs font-mono tracking-wide mb-6 shadow-[0_0_20px_rgba(239,68,68,0.15)]"
        >
          <Sparkles className="w-3.5 h-3.5 text-red-400" />
          <span className="font-semibold text-white">Aegis 3.0 Engine</span>
          <span className="text-gray-400">|</span>
          <span>Hybrid Anomaly Detection</span>
          <ChevronRight className="w-3.5 h-3.5 text-red-400" />
        </motion.div>

        {/* Hero Title (Strict 2 lines max) */}
        <motion.h1
          initial={{ opacity: 0, y: 15 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.5, delay: 0.1 }}
          className="text-3xl sm:text-5xl lg:text-6xl font-black tracking-tight text-white max-w-4xl mb-5 leading-[1.1]"
        >
          Autonomous Cyber Defense.{" "}
          <span className="bg-gradient-to-r from-red-400 via-rose-300 to-amber-300 bg-clip-text text-transparent">
            Unified SIEM, SOAR & AI Copilot.
          </span>
        </motion.h1>

        {/* Subtitle (Strict ≤ 20 words) */}
        <motion.p
          initial={{ opacity: 0, y: 15 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.5, delay: 0.15 }}
          className="text-sm sm:text-base text-gray-400 max-w-2xl mb-8 leading-relaxed font-normal"
        >
          Detect intrusions in under 42ms with 3-layer Bayesian fusion,
          autonomous ReAct loops, and strict human guardrails.
        </motion.p>

        {/* Dual Primary CTAs */}
        <motion.div
          initial={{ opacity: 0, y: 15 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.5, delay: 0.2 }}
          className="flex flex-col sm:flex-row items-center justify-center gap-4 mb-10 w-full max-w-md"
        >
          <motion.button
            whileHover={{ scale: 1.02 }}
            whileTap={{ scale: 0.98 }}
            onClick={onOpenRegister}
            className="w-full sm:w-auto flex items-center justify-center gap-2 px-8 py-3.5 rounded-xl bg-gradient-to-r from-red-600 via-rose-600 to-red-600 hover:from-red-500 hover:to-rose-500 text-white font-semibold text-xs tracking-wider uppercase transition-all shadow-[0_0_30px_rgba(239,68,68,0.35)] cursor-pointer whitespace-nowrap"
          >
            <span>Deploy Free Sandbox</span>
            <ArrowRight className="w-4 h-4" />
          </motion.button>
          <motion.button
            whileHover={{ scale: 1.02 }}
            whileTap={{ scale: 0.98 }}
            onClick={onOpenDemo}
            className="w-full sm:w-auto flex items-center justify-center gap-2 px-7 py-3.5 rounded-xl bg-[#0c1222]/80 hover:bg-[#111827] text-gray-200 hover:text-white border border-white/10 hover:border-white/20 font-medium text-xs tracking-wider uppercase transition-all cursor-pointer backdrop-blur-md whitespace-nowrap"
          >
            <Play className="w-3.5 h-3.5 text-amber-400 fill-amber-400" />
            <span>Explore Live Demo Console</span>
          </motion.button>
        </motion.div>

        {/* Social Proof & Metrics Strip (Placed directly under hero CTAs per layout discipline) */}
        <motion.div
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          transition={{ duration: 0.6, delay: 0.25 }}
          className="flex flex-wrap items-center justify-center gap-6 sm:gap-10 py-3.5 px-6 rounded-2xl bg-white/[0.02] border border-white/5 backdrop-blur-md max-w-4xl text-xs text-gray-400 font-mono mb-10"
        >
          <div className="flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4 text-emerald-400" />
            <span>450M+ Events/Day</span>
          </div>
          <div className="flex items-center gap-2">
            <Zap className="w-4 h-4 text-amber-400" />
            <span>&lt;42ms Mean Latency</span>
          </div>
          <div className="flex items-center gap-2">
            <Lock className="w-4 h-4 text-blue-400" />
            <span>10 AI Guardrails</span>
          </div>
          <div className="flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-rose-400" />
            <span>Air-Gapped Ready</span>
          </div>
        </motion.div>

        {/* ========================================================================= */}
        {/* INTERACTIVE HERO CONSOLE PREVIEW WIDGET */}
        {/* ========================================================================= */}
        <motion.div
          initial={{ opacity: 0, y: 20 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.6, delay: 0.3 }}
          id="console-preview"
          className="w-full max-w-5xl rounded-2xl glass-panel border border-white/10 shadow-[0_20px_60px_rgba(0,0,0,0.8)] overflow-hidden text-left relative"
        >
          {/* Top Bar */}
          <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-3 bg-black/40 border-b border-white/8">
            <div className="flex items-center gap-2">
              <div className="w-2.5 h-2.5 rounded-full bg-red-500/80" />
              <div className="w-2.5 h-2.5 rounded-full bg-amber-500/80" />
              <div className="w-2.5 h-2.5 rounded-full bg-emerald-500/80" />
              <span className="ml-3 text-xs font-mono text-gray-400 flex items-center gap-2">
                <Terminal className="w-3.5 h-3.5 text-red-400" />
                aegis-telemetry-engine // live-stream-node-01
              </span>
            </div>

            {/* Live Metrics in Header */}
            <div className="flex items-center gap-4 text-xs font-mono">
              <div className="flex items-center gap-1.5 text-gray-400">
                <Radio className="w-3.5 h-3.5 text-emerald-400 animate-pulse" />
                <span>EPS:</span>
                <span className="text-white font-bold">
                  {liveEps.toLocaleString()}
                </span>
              </div>
              <div className="flex items-center gap-1.5">
                <span className="text-gray-400">Threats:</span>
                <span
                  className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                    threatCount > 0
                      ? "bg-red-500/20 text-red-400 border border-red-500/30"
                      : "bg-emerald-500/20 text-emerald-400"
                  }`}
                >
                  {threatCount > 0 ? `${threatCount} CRITICAL` : "0 THREATS"}
                </span>
              </div>
            </div>
          </div>

          {/* Interactive Mode Bar & Simulation Triggers */}
          <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-2 bg-white/[0.02] border-b border-white/5">
            <div className="flex flex-wrap items-center gap-1 bg-black/40 p-1 rounded-lg border border-white/5">
              <button
                onClick={() => setConsoleTab("3d_shield")}
                className={`flex items-center gap-1.5 px-3 py-1 rounded text-xs font-medium transition-all cursor-pointer ${
                  consoleTab === "3d_shield"
                    ? "bg-gradient-to-r from-cyan-600 to-blue-600 text-white shadow-[0_0_12px_rgba(6,182,212,0.4)]"
                    : "text-gray-400 hover:text-white"
                }`}
              >
                <Shield className="w-3 h-3 text-cyan-400" />
                <span>3D Cyber Shield</span>
              </button>
              <button
                onClick={() => setConsoleTab("3d_globe")}
                className={`flex items-center gap-1.5 px-3 py-1 rounded text-xs font-medium transition-all cursor-pointer ${
                  consoleTab === "3d_globe"
                    ? "bg-gradient-to-r from-red-600 to-rose-600 text-white shadow-[0_0_12px_rgba(239,68,68,0.4)]"
                    : "text-gray-400 hover:text-white"
                }`}
              >
                <Globe className="w-3 h-3 text-rose-400" />
                <span>3D Threat Globe</span>
              </button>
              <button
                onClick={() => setConsoleTab("waveform")}
                className={`px-3 py-1 rounded text-xs font-medium transition-all cursor-pointer ${
                  consoleTab === "waveform"
                    ? "bg-red-600 text-white shadow"
                    : "text-gray-400 hover:text-white"
                }`}
              >
                Waveform & Fusion
              </button>
              <button
                onClick={() => setConsoleTab("react")}
                className={`px-3 py-1 rounded text-xs font-medium transition-all cursor-pointer ${
                  consoleTab === "react"
                    ? "bg-red-600 text-white shadow"
                    : "text-gray-400 hover:text-white"
                }`}
              >
                ReAct Agent Trace
              </button>
              <button
                onClick={() => setConsoleTab("mitre")}
                className={`px-3 py-1 rounded text-xs font-medium transition-all cursor-pointer ${
                  consoleTab === "mitre"
                    ? "bg-red-600 text-white shadow"
                    : "text-gray-400 hover:text-white"
                }`}
              >
                MITRE Heatmap
              </button>
            </div>

            {/* Simulation Trigger Buttons */}
            <div className="flex items-center gap-2">
              <span className="text-[11px] font-mono text-gray-500 uppercase">
                Simulate:
              </span>
              <button
                onClick={() => setActiveSimulation("normal")}
                className={`px-2.5 py-1 rounded text-[11px] font-mono border transition-all cursor-pointer ${
                  activeSimulation === "normal"
                    ? "bg-emerald-500/20 border-emerald-500/40 text-emerald-300"
                    : "border-white/10 text-gray-400 hover:text-white"
                }`}
              >
                Steady State
              </button>
              <button
                onClick={() => setActiveSimulation("syn_flood")}
                className={`px-2.5 py-1 rounded text-[11px] font-mono border transition-all cursor-pointer ${
                  activeSimulation === "syn_flood"
                    ? "bg-red-500/30 border-red-500/50 text-red-300 shadow-[0_0_10px_rgba(239,68,68,0.3)]"
                    : "border-white/10 text-gray-400 hover:text-red-400"
                }`}
              >
                SYN Flood
              </button>
              <button
                onClick={() => setActiveSimulation("credential_stuffing")}
                className={`px-2.5 py-1 rounded text-[11px] font-mono border transition-all cursor-pointer ${
                  activeSimulation === "credential_stuffing"
                    ? "bg-amber-500/30 border-amber-500/50 text-amber-300 shadow-[0_0_10px_rgba(245,158,11,0.3)]"
                    : "border-white/10 text-gray-400 hover:text-amber-400"
                }`}
              >
                Credential Stuffing
              </button>
            </div>
          </div>

          {/* Console Content based on active tab */}
          <div className="p-6">
            <AnimatePresence mode="wait">
              {consoleTab === "3d_shield" && (
                <motion.div
                  key="3d_shield"
                  initial={{ opacity: 0 }}
                  animate={{ opacity: 1 }}
                  exit={{ opacity: 0 }}
                  transition={{ duration: 0.2 }}
                  className="space-y-4"
                >
                  <Aegis3DShieldCanvas
                    simulationMode={activeSimulation}
                    onSimulationChange={setActiveSimulation}
                    height="420px"
                  />
                </motion.div>
              )}

              {consoleTab === "3d_globe" && (
                <motion.div
                  key="3d_globe"
                  initial={{ opacity: 0 }}
                  animate={{ opacity: 1 }}
                  exit={{ opacity: 0 }}
                  transition={{ duration: 0.2 }}
                  className="space-y-4"
                >
                  <Aegis3DThreatGlobe height="420px" />
                </motion.div>
              )}

              {consoleTab === "waveform" && (
                <motion.div
                  key="waveform"
                  initial={{ opacity: 0 }}
                  animate={{ opacity: 1 }}
                  exit={{ opacity: 0 }}
                  transition={{ duration: 0.2 }}
                  className="space-y-4"
                >
                  <div className="h-52 w-full">
                    <ResponsiveContainer width="100%" height="100%">
                      <AreaChart data={chartData}>
                        <defs>
                          <linearGradient
                            id="normalGrad"
                            x1="0"
                            y1="0"
                            x2="0"
                            y2="1"
                          >
                            <stop
                              offset="5%"
                              stopColor="#3b82f6"
                              stopOpacity={0.3}
                            />
                            <stop
                              offset="95%"
                              stopColor="#3b82f6"
                              stopOpacity={0}
                            />
                          </linearGradient>
                          <linearGradient
                            id="anomalyGrad"
                            x1="0"
                            y1="0"
                            x2="0"
                            y2="1"
                          >
                            <stop
                              offset="5%"
                              stopColor="#ef4444"
                              stopOpacity={0.6}
                            />
                            <stop
                              offset="95%"
                              stopColor="#ef4444"
                              stopOpacity={0}
                            />
                          </linearGradient>
                        </defs>
                        <XAxis
                          dataKey="time"
                          stroke="#4b5563"
                          fontSize={10}
                          tickLine={false}
                        />
                        <YAxis
                          stroke="#4b5563"
                          fontSize={10}
                          tickLine={false}
                          domain={[0, "auto"]}
                        />
                        <Tooltip
                          contentStyle={{
                            backgroundColor: "#0d1117",
                            borderColor: "rgba(255,255,255,0.1)",
                            borderRadius: "8px",
                            fontSize: "12px",
                          }}
                        />
                        <Area
                          type="monotone"
                          dataKey="normal"
                          stroke="#3b82f6"
                          strokeWidth={2}
                          fillOpacity={1}
                          fill="url(#normalGrad)"
                          name="Telemetry (EPS)"
                        />
                        {activeSimulation !== "normal" && (
                          <Area
                            type="monotone"
                            dataKey="anomaly"
                            stroke="#ef4444"
                            strokeWidth={2.5}
                            fillOpacity={1}
                            fill="url(#anomalyGrad)"
                            name="Anomaly Signal"
                          />
                        )}
                      </AreaChart>
                    </ResponsiveContainer>
                  </div>

                  {/* Live Model Scores Row */}
                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 pt-2 border-t border-white/5 font-mono text-xs">
                    <div className="p-2.5 rounded-lg bg-black/30 border border-white/5">
                      <span className="text-gray-400 block text-[10px]">
                        Z-SCORE LATENCY
                      </span>
                      <span
                        className={`text-base font-bold ${
                          activeSimulation !== "normal"
                            ? "text-red-400"
                            : "text-emerald-400"
                        }`}
                      >
                        {activeSimulation === "syn_flood"
                          ? "+4.82 σ (CRITICAL)"
                          : activeSimulation === "credential_stuffing"
                            ? "+3.15 σ (ALERT)"
                            : "+0.42 σ (NORMAL)"}
                      </span>
                    </div>
                    <div className="p-2.5 rounded-lg bg-black/30 border border-white/5">
                      <span className="text-gray-400 block text-[10px]">
                        ISOLATION FOREST DEPTH
                      </span>
                      <span className="text-base font-bold text-cyan-400">
                        {activeSimulation === "syn_flood"
                          ? "0.89 (OUTLIER)"
                          : "0.34 (INLIER)"}
                      </span>
                    </div>
                    <div className="p-2.5 rounded-lg bg-black/30 border border-white/5">
                      <span className="text-gray-400 block text-[10px]">
                        EWMA DRIFT (α=0.15)
                      </span>
                      <span className="text-base font-bold text-amber-400">
                        {activeSimulation !== "normal"
                          ? "+620 EPS/sec"
                          : "+12 EPS/sec"}
                      </span>
                    </div>
                    <div className="p-2.5 rounded-lg bg-black/30 border border-white/5">
                      <span className="text-gray-400 block text-[10px]">
                        HYBRID SEVERITY
                      </span>
                      <span
                        className={`text-base font-bold ${
                          activeSimulation === "syn_flood"
                            ? "text-red-400"
                            : activeSimulation === "credential_stuffing"
                              ? "text-amber-400"
                              : "text-emerald-400"
                        }`}
                      >
                        {activeSimulation === "syn_flood"
                          ? "LEVEL 5 (SOAR TRIGGER)"
                          : activeSimulation === "credential_stuffing"
                            ? "LEVEL 3 (INVESTIGATING)"
                            : "LEVEL 0 (SECURE)"}
                      </span>
                    </div>
                  </div>
                </motion.div>
              )}

              {consoleTab === "react" && (
                <motion.div
                  key="react"
                  initial={{ opacity: 0 }}
                  animate={{ opacity: 1 }}
                  exit={{ opacity: 0 }}
                  transition={{ duration: 0.2 }}
                  className="space-y-3 font-mono text-xs"
                >
                  <div className="p-3 rounded-lg bg-red-950/20 border border-red-500/20 text-red-300">
                    <div className="flex items-center justify-between mb-1">
                      <span className="font-bold flex items-center gap-1.5">
                        <Bot className="w-3.5 h-3.5" /> STEP 1: OBSERVE
                      </span>
                      <span className="text-[10px] text-gray-400">
                        T+0.012s
                      </span>
                    </div>
                    <p className="text-gray-300">
                      High burst ratio detected: 8.4x baseline. Ingestion stream
                      surging to 45,000 EPS. Entropy dropped to 1.12.
                    </p>
                  </div>
                  <div className="p-3 rounded-lg bg-indigo-950/20 border border-indigo-500/20 text-indigo-300">
                    <div className="flex items-center justify-between mb-1">
                      <span className="font-bold flex items-center gap-1.5">
                        <Target className="w-3.5 h-3.5" /> STEP 2: ORIENT &
                        CORRELATE
                      </span>
                      <span className="text-[10px] text-gray-400">
                        T+0.024s
                      </span>
                    </div>
                    <p className="text-gray-300">
                      Correlated with MITRE Technique T1499 (Endpoint Denial of
                      Service). Qdrant vector retrieval matched 3 incident
                      playbooks.
                    </p>
                  </div>
                  <div className="p-3 rounded-lg bg-emerald-950/20 border border-emerald-500/20 text-emerald-300">
                    <div className="flex items-center justify-between mb-1">
                      <span className="font-bold flex items-center gap-1.5">
                        <ShieldCheck className="w-3.5 h-3.5" /> STEP 3: ACT
                        (GUARDRAIL COMPLIANT)
                      </span>
                      <span className="text-[10px] text-gray-400">
                        T+0.038s
                      </span>
                    </div>
                    <p className="text-gray-300">
                      Applied adaptive source throttling. Dispatched webhook to
                      SOC Discord channel.
                      <span className="text-emerald-400 font-bold ml-1">
                        Destructive actions deferred to human analyst sign-off.
                      </span>
                    </p>
                  </div>
                </motion.div>
              )}

              {consoleTab === "mitre" && (
                <motion.div
                  key="mitre"
                  initial={{ opacity: 0 }}
                  animate={{ opacity: 1 }}
                  exit={{ opacity: 0 }}
                  transition={{ duration: 0.2 }}
                  className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs font-mono"
                >
                  {[
                    {
                      id: "T1059",
                      name: "Command & Scripting",
                      status: "Covered",
                    },
                    {
                      id: "T1078",
                      name: "Valid Accounts",
                      status: "Active Monitored",
                    },
                    {
                      id: "T1486",
                      name: "Data Encrypted for Impact",
                      status: "Covered",
                    },
                    { id: "T1499", name: "Endpoint DoS", status: "Mitigated" },
                    {
                      id: "T1190",
                      name: "Exploit Public Facing",
                      status: "Covered",
                    },
                    {
                      id: "T1071",
                      name: "Application Protocol",
                      status: "Covered",
                    },
                    {
                      id: "T1053",
                      name: "Scheduled Task/Job",
                      status: "Covered",
                    },
                    { id: "T1021", name: "Remote Services", status: "Covered" },
                  ].map((item) => (
                    <div
                      key={item.id}
                      className="p-3 rounded-lg bg-black/40 border border-white/5 flex flex-col justify-between"
                    >
                      <div>
                        <span className="text-red-400 font-bold block">
                          {item.id}
                        </span>
                        <span className="text-gray-300 text-[11px] block mt-1">
                          {item.name}
                        </span>
                      </div>
                      <span className="mt-3 text-[10px] px-2 py-0.5 rounded bg-emerald-500/10 text-emerald-400 border border-emerald-500/20 w-fit">
                        {item.status}
                      </span>
                    </div>
                  ))}
                </motion.div>
              )}
            </AnimatePresence>
          </div>
        </motion.div>
      </section>

      {/* ========================================================================= */}
      {/* 3. BENTO GRID ARCHITECTURE (bentogrids.com & dark.design) */}
      {/* ========================================================================= */}
      <section
        id="bento"
        className="relative z-10 py-24 px-4 md:px-6 max-w-6xl mx-auto"
      >
        <div className="text-center mb-16">
          <h2 className="text-3xl sm:text-5xl font-black text-white tracking-tight mb-4">
            Architected for Zero Compromise
          </h2>
          <p className="text-gray-400 max-w-2xl mx-auto text-sm sm:text-base">
            Every module is engineered with microsecond latency, mathematical
            precision, and human-in-the-loop safety controls.
          </p>
        </div>

        {/* The 6-Card Bento Grid */}
        <div className="grid grid-cols-1 md:grid-cols-12 gap-5">
          {/* Bento Card 1: 3-Layer Hybrid Fusion (Span 8 cols, 2 rows) */}
          <motion.div
            whileHover={{ y: -3 }}
            transition={{ type: "spring", stiffness: 200, damping: 25 }}
            className="md:col-span-12 lg:col-span-8 p-8 rounded-2xl glass-panel glass-panel-hover relative overflow-hidden flex flex-col justify-between group"
          >
            <div className="absolute top-0 right-0 w-80 h-80 bg-red-600/10 rounded-full blur-[90px] pointer-events-none group-hover:bg-red-600/20 transition-all" />

            <div>
              <div className="flex items-center justify-between mb-4">
                <div className="flex items-center gap-3">
                  <div className="p-2.5 rounded-xl bg-red-600/20 border border-red-500/30 text-red-400">
                    <Activity className="w-6 h-6" />
                  </div>
                  <div>
                    <h3 className="text-xl font-bold text-white">
                      3-Layer Hybrid Threat Fusion
                    </h3>
                    <p className="text-xs text-gray-400 font-mono">
                      Statistical Z-Score + Isolation Forest + EWMA Fusion
                    </p>
                  </div>
                </div>
                <span className="px-2.5 py-1 rounded-full bg-red-500/10 border border-red-500/20 text-red-400 text-[11px] font-mono">
                  Engine Core
                </span>
              </div>

              <p className="text-gray-300 text-sm leading-relaxed mb-6">
                Single-layer detectors drown in false alarms. Aegis correlates
                fast sliding-window statistical spikes (Z-Score) with
                multi-dimensional Isolation Forest tree depths and EWMA baseline
                drifts into a Bayesian composite risk index.
              </p>
            </div>

            {/* Visual Radar & Gauge representation */}
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 p-4 rounded-xl bg-black/40 border border-white/5 font-mono text-xs">
              <div className="space-y-1">
                <div className="flex justify-between text-gray-400 text-[11px]">
                  <span>Layer 1: Z-Score</span>
                  <span className="text-red-400 font-bold">&lt;1ms</span>
                </div>
                <div className="w-full h-2 rounded-full bg-gray-800 overflow-hidden">
                  <div className="h-full bg-red-500 rounded-full w-[85%]" />
                </div>
                <span className="text-[10px] text-gray-500">
                  Volumetric surges
                </span>
              </div>
              <div className="space-y-1">
                <div className="flex justify-between text-gray-400 text-[11px]">
                  <span>Layer 2: Isolation Forest</span>
                  <span className="text-cyan-400 font-bold">100 Trees</span>
                </div>
                <div className="w-full h-2 rounded-full bg-gray-800 overflow-hidden">
                  <div className="h-full bg-cyan-500 rounded-full w-[72%]" />
                </div>
                <span className="text-[10px] text-gray-500">
                  Multivariate anomalies
                </span>
              </div>
              <div className="space-y-1">
                <div className="flex justify-between text-gray-400 text-[11px]">
                  <span>Layer 3: EWMA Filter</span>
                  <span className="text-amber-400 font-bold">α = 0.15</span>
                </div>
                <div className="w-full h-2 rounded-full bg-gray-800 overflow-hidden">
                  <div className="h-full bg-amber-500 rounded-full w-[90%]" />
                </div>
                <span className="text-[10px] text-gray-500">
                  Seasonal trend shifts
                </span>
              </div>
            </div>
          </motion.div>

          {/* Bento Card 2: Autonomous ReAct SOAR Agent (Span 4 cols) */}
          <motion.div
            whileHover={{ y: -3 }}
            transition={{ type: "spring", stiffness: 200, damping: 25 }}
            className="md:col-span-12 lg:col-span-4 p-8 rounded-2xl glass-panel glass-panel-hover relative overflow-hidden flex flex-col justify-between group"
          >
            <div className="absolute -top-10 -right-10 w-48 h-48 bg-indigo-600/10 rounded-full blur-[60px] pointer-events-none" />
            <div>
              <div className="p-2.5 rounded-xl bg-indigo-600/20 border border-indigo-500/30 text-indigo-400 w-fit mb-4">
                <Bot className="w-6 h-6" />
              </div>
              <h3 className="text-xl font-bold text-white mb-2">
                Autonomous ReAct SOAR
              </h3>
              <p className="text-xs text-gray-400 font-mono mb-4">
                Observe, Orient, Decide, Act
              </p>
              <p className="text-gray-300 text-sm leading-relaxed mb-6">
                Self-reasoning agent loop classifies attack vectors, applies
                adaptive rate limiting, and prepares containment proposals in
                seconds without human fatigue.
              </p>
            </div>
            <div className="p-3.5 rounded-xl bg-black/40 border border-white/5 font-mono text-[11px] text-indigo-300 flex items-center justify-between">
              <span>Containment Speed</span>
              <span className="font-bold text-white">&lt; 3.2s average</span>
            </div>
          </motion.div>

          {/* Bento Card 3: RAG Security Copilot (Span 4 cols) */}
          <motion.div
            whileHover={{ y: -3 }}
            transition={{ type: "spring", stiffness: 200, damping: 25 }}
            className="md:col-span-12 lg:col-span-4 p-8 rounded-2xl glass-panel glass-panel-hover relative overflow-hidden flex flex-col justify-between group"
          >
            <div className="absolute -bottom-10 -left-10 w-48 h-48 bg-blue-600/10 rounded-full blur-[60px] pointer-events-none" />
            <div>
              <div className="p-2.5 rounded-xl bg-blue-600/20 border border-blue-500/30 text-blue-400 w-fit mb-4">
                <MessageCircle className="w-6 h-6" />
              </div>
              <h3 className="text-xl font-bold text-white mb-2">
                RAG Security Copilot
              </h3>
              <p className="text-xs text-gray-400 font-mono mb-4">
                Gemini + Qdrant Vector Retrieval
              </p>
              <p className="text-gray-300 text-sm leading-relaxed mb-6">
                4 domain-specific assistants (Analyst, Auditor, Documentation,
                Incident Commander) grounded directly in your telemetry and
                enterprise playbooks.
              </p>
            </div>
            <div className="p-3.5 rounded-xl bg-black/40 border border-white/5 font-mono text-[11px] text-blue-300 flex items-center justify-between">
              <span>Citation Accuracy</span>
              <span className="font-bold text-white">99.4% Verified</span>
            </div>
          </motion.div>

          {/* Bento Card 4: Universal Ingestion Pipeline (Span 8 cols) */}
          <motion.div
            whileHover={{ y: -3 }}
            transition={{ type: "spring", stiffness: 200, damping: 25 }}
            className="md:col-span-12 lg:col-span-8 p-8 rounded-2xl glass-panel glass-panel-hover relative overflow-hidden flex flex-col justify-between group"
          >
            <div className="absolute top-1/2 right-10 -translate-y-1/2 w-64 h-64 bg-amber-600/10 rounded-full blur-[80px] pointer-events-none" />
            <div>
              <div className="flex items-center justify-between mb-4">
                <div className="flex items-center gap-3">
                  <div className="p-2.5 rounded-xl bg-amber-600/20 border border-amber-500/30 text-amber-400">
                    <Database className="w-6 h-6" />
                  </div>
                  <div>
                    <h3 className="text-xl font-bold text-white">
                      Universal Ingestion Pipeline
                    </h3>
                    <p className="text-xs text-gray-400 font-mono">
                      100k+ EPS, Zero-Loss Buffer Architecture
                    </p>
                  </div>
                </div>
              </div>
              <p className="text-gray-300 text-sm leading-relaxed mb-6">
                Plug in any telemetry source seamlessly: RFC 5424 Syslog, Apache
                Kafka, AWS CloudTrail, and relational databases. Automatic
                schema discovery recognizes formats and normalizes event
                timestamps in flight.
              </p>
            </div>

            {/* Supported Connectors Pills */}
            <div className="flex flex-wrap gap-2 pt-2">
              {[
                "Syslog (UDP/TCP 514)",
                "Apache Kafka Stream",
                "AWS CloudTrail & VPC Flow",
                "PostgreSQL WAL CDC",
                "Active Directory / LDAP",
                "Kubernetes Audit Events",
              ].map((c) => (
                <span
                  key={c}
                  className="px-3 py-1.5 rounded-lg bg-black/40 border border-white/10 text-xs font-mono text-gray-300 flex items-center gap-2"
                >
                  <Check className="w-3 h-3 text-amber-400" />
                  {c}
                </span>
              ))}
            </div>
          </motion.div>

          {/* Bento Card 5: MITRE ATT&CK Matrix (Span 6 cols) */}
          <motion.div
            whileHover={{ y: -3 }}
            transition={{ type: "spring", stiffness: 200, damping: 25 }}
            className="md:col-span-12 lg:col-span-6 p-8 rounded-2xl glass-panel glass-panel-hover relative overflow-hidden flex flex-col justify-between group"
          >
            <div>
              <div className="p-2.5 rounded-xl bg-rose-600/20 border border-rose-500/30 text-rose-400 w-fit mb-4">
                <Target className="w-6 h-6" />
              </div>
              <h3 className="text-xl font-bold text-white mb-2">
                MITRE ATT&CK Alignment
              </h3>
              <p className="text-xs text-gray-400 font-mono mb-4">
                Tactics & Techniques Heatmap
              </p>
              <p className="text-gray-300 text-sm leading-relaxed mb-6">
                Automated mapping of detected anomalies to Enterprise MITRE
                ATT&CK techniques. Pinpoint whether an anomaly represents
                credential dumping, lateral movement, or data exfiltration.
              </p>
            </div>
            <div className="grid grid-cols-3 gap-2 font-mono text-xs">
              <div className="p-2.5 rounded bg-black/30 border border-white/5 text-center">
                <span className="text-[10px] text-gray-400 block">TACTICS</span>
                <span className="text-white font-bold text-sm">14 Phases</span>
              </div>
              <div className="p-2.5 rounded bg-black/30 border border-white/5 text-center">
                <span className="text-[10px] text-gray-400 block">
                  TECHNIQUES
                </span>
                <span className="text-white font-bold text-sm">192 Mapped</span>
              </div>
              <div className="p-2.5 rounded bg-black/30 border border-white/5 text-center">
                <span className="text-[10px] text-gray-400 block">
                  COVERAGE
                </span>
                <span className="text-emerald-400 font-bold text-sm">
                  94.8%
                </span>
              </div>
            </div>
          </motion.div>

          {/* Bento Card 6: 10 Hard AI Guardrails (Span 6 cols) */}
          <motion.div
            whileHover={{ y: -3 }}
            transition={{ type: "spring", stiffness: 200, damping: 25 }}
            className="md:col-span-12 lg:col-span-6 p-8 rounded-2xl glass-panel glass-panel-hover relative overflow-hidden flex flex-col justify-between group"
          >
            <div>
              <div className="p-2.5 rounded-xl bg-emerald-600/20 border border-emerald-500/30 text-emerald-400 w-fit mb-4">
                <Lock className="w-6 h-6" />
              </div>
              <h3 className="text-xl font-bold text-white mb-2">
                10 Hard AI Safety Guardrails
              </h3>
              <p className="text-xs text-gray-400 font-mono mb-4">
                Zero Autonomous Destruction Guarantee
              </p>
              <p className="text-gray-300 text-sm leading-relaxed mb-6">
                AI agents can never unilaterally ban IPs, tamper with detection
                thresholds, erase forensic evidence, or disable accounts.
                Destructive actions enforce cryptographic human analyst
                approval.
              </p>
            </div>
            <div className="p-3.5 rounded-xl bg-emerald-950/20 border border-emerald-500/30 text-emerald-300 text-xs font-mono flex items-center justify-between">
              <span>Cryptographic Sign-Off</span>
              <span className="font-bold text-white">HMAC-SHA256 Enforced</span>
            </div>
          </motion.div>
        </div>
      </section>

      {/* ========================================================================= */}
      {/* 3D SPATIAL TIER TOPOLOGY SECTION (saaspo.com & selected.site) */}
      {/* ========================================================================= */}
      <section
        id="spatial-topology"
        className="relative z-10 py-24 px-4 md:px-6 max-w-6xl mx-auto border-t border-white/5"
      >
        <div className="text-center mb-12">
          <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-indigo-500/10 border border-indigo-500/20 text-indigo-300 text-xs font-mono mb-4">
            <Layers className="w-3.5 h-3.5 text-indigo-400" />
            <span>Interactive 3D Datacenter Mesh</span>
          </div>
          <h2 className="text-3xl sm:text-5xl font-black text-white tracking-tight mb-4">
            Spatial Multi-Tier Zero-Trust Inspection
          </h2>
          <p className="text-gray-400 max-w-2xl mx-auto text-sm sm:text-base">
            Navigate through live Edge Ingress gateways, Compute Anomaly
            Workers, and air-gapped SCADA PLCs in full 3D space with real-time
            packet telemetry.
          </p>
        </div>

        <div className="relative rounded-2xl overflow-hidden border border-white/10 shadow-[0_25px_60px_rgba(0,0,0,0.85)]">
          <Aegis3DSpatialTopology height="560px" />
        </div>
      </section>

      {/* ========================================================================= */}
      {/* 3D GLOBAL BALLISTIC THREAT GLOBE SECTION (dark.design & supahero.io) */}
      {/* ========================================================================= */}
      <section
        id="threat-globe"
        className="relative z-10 py-24 px-4 md:px-6 max-w-6xl mx-auto border-t border-white/5"
      >
        <div className="text-center mb-12">
          <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-rose-500/10 border border-rose-500/20 text-rose-300 text-xs font-mono mb-4">
            <Globe className="w-3.5 h-3.5 text-rose-400" />
            <span>Live Planetary Telemetry Deck</span>
          </div>
          <h2 className="text-3xl sm:text-5xl font-black text-white tracking-tight mb-4">
            Global Ballistic Threat Intercept
          </h2>
          <p className="text-gray-400 max-w-2xl mx-auto text-sm sm:text-base">
            Real-time 3D planetary tracking of DDoS attack vectors, distributed
            botnet surges, and unauthorized OT access attempts intercepted
            across 7 global defense nodes.
          </p>
        </div>

        <div className="relative rounded-2xl overflow-hidden border border-white/10 shadow-[0_25px_60px_rgba(0,0,0,0.85)]">
          <Aegis3DThreatGlobe height="560px" />
        </div>
      </section>

      {/* ========================================================================= */}
      {/* 4. INTERACTIVE ARCHITECTURE EXPLORER (saaspo.com) */}
      {/* ========================================================================= */}
      <section
        id="architecture"
        className="relative z-10 py-24 px-4 md:px-6 max-w-6xl mx-auto border-t border-white/5"
      >
        <div className="text-center mb-16">
          <h2 className="text-3xl sm:text-5xl font-black text-white tracking-tight mb-4">
            Full-Stack Defense Pipeline
          </h2>
          <p className="text-gray-400 max-w-2xl mx-auto text-sm sm:text-base">
            Inspect the complete data flow from wire-speed packet capture to
            AI-assisted forensic reporting.
          </p>
        </div>

        {/* Layer Tabs */}
        <div className="grid grid-cols-2 md:grid-cols-4 gap-3 mb-8">
          {architectureLayers.map((layer, idx) => (
            <button
              key={layer.num}
              onClick={() => setActiveArchLayer(idx)}
              className={`p-4 rounded-xl border text-left transition-all cursor-pointer ${
                activeArchLayer === idx
                  ? "bg-red-950/20 border-red-500/50 shadow-[0_0_20px_rgba(239,68,68,0.2)]"
                  : "bg-white/[0.02] border-white/5 hover:border-white/15"
              }`}
            >
              <div className="flex items-center justify-between mb-2">
                <span
                  className={`text-xs font-mono font-bold ${
                    activeArchLayer === idx ? "text-red-400" : "text-gray-500"
                  }`}
                >
                  LAYER {layer.num}
                </span>
                {activeArchLayer === idx && (
                  <span className="w-2 h-2 rounded-full bg-red-500" />
                )}
              </div>
              <h4 className="text-sm font-bold text-white mb-1 line-clamp-1">
                {layer.title}
              </h4>
              <p className="text-[11px] text-gray-400 font-mono line-clamp-1">
                {layer.tag}
              </p>
            </button>
          ))}
        </div>

        {/* Selected Layer Details Panel */}
        <div className="rounded-2xl glass-panel p-6 sm:p-8 grid grid-cols-1 lg:grid-cols-12 gap-8 items-center">
          <div className="lg:col-span-5 space-y-4">
            <span className="text-xs font-mono text-red-400 uppercase tracking-wider block">
              Layer {architectureLayers[activeArchLayer].num} Deep Dive
            </span>
            <h3 className="text-2xl font-bold text-white">
              {architectureLayers[activeArchLayer].title}
            </h3>
            <p className="text-sm text-gray-300 leading-relaxed">
              {architectureLayers[activeArchLayer].desc}
            </p>

            <div className="grid grid-cols-3 gap-3 pt-4 border-t border-white/10 font-mono">
              {architectureLayers[activeArchLayer].metrics.map((m) => (
                <div
                  key={m.label}
                  className="p-2.5 rounded-lg bg-black/40 border border-white/5"
                >
                  <span className="text-[10px] text-gray-500 block uppercase">
                    {m.label}
                  </span>
                  <span className="text-xs font-bold text-white block mt-0.5">
                    {m.val}
                  </span>
                </div>
              ))}
            </div>
          </div>

          <div className="lg:col-span-7">
            <div className="rounded-xl bg-[#090d16] border border-white/10 overflow-hidden shadow-2xl">
              <div className="flex items-center justify-between px-4 py-2.5 bg-black/50 border-b border-white/5 font-mono text-xs text-gray-400">
                <span className="flex items-center gap-2">
                  <FileCode2 className="w-4 h-4 text-red-400" />
                  pipeline_runtime.ts
                </span>
                <span className="text-[10px] text-gray-500">
                  TypeScript 5.8 / Node 22
                </span>
              </div>
              <pre className="p-4 text-xs font-mono text-gray-300 overflow-x-auto leading-relaxed cyber-scrollbar">
                <code>{architectureLayers[activeArchLayer].code}</code>
              </pre>
            </div>
          </div>
        </div>
      </section>

      {/* ========================================================================= */}
      {/* 5. 10 HARD AI GUARDRAILS (Trust & Safety) */}
      {/* ========================================================================= */}
      <section
        id="guardrails"
        className="relative z-10 py-24 px-4 md:px-6 max-w-6xl mx-auto border-t border-white/5"
      >
        <div className="text-center mb-16">
          <h2 className="text-3xl sm:text-5xl font-black text-white tracking-tight mb-4">
            The 10 Hard AI Guardrails
          </h2>
          <p className="text-gray-400 max-w-2xl mx-auto text-sm sm:text-base">
            Autonomous threat detection without runaway AI risk. Every security
            action adheres to hard mathematical boundaries.
          </p>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-4">
          {[
            {
              num: "01",
              t: "No Unapproved IP Blocks",
              d: "AI can throttle rates, but never block permanent CIDR blocks without analyst sign-off.",
            },
            {
              num: "02",
              t: "Zero Account Erasure",
              d: "Identity disabling requires two-person integrity and MFA verification.",
            },
            {
              num: "03",
              t: "Immutable Audit Trail",
              d: "Every AI decision is cryptographically logged to an append-only ledger.",
            },
            {
              num: "04",
              t: "Hallucination Defense",
              d: "RAG responses must provide verifiable citations against existing incident logs.",
            },
            {
              num: "05",
              t: "PII Auto-Masking",
              d: "User identities and secrets are sanitized before entering LLM inference buffers.",
            },
            {
              num: "06",
              t: "Locked Thresholds",
              d: "AI cannot unilaterally modify baseline Z-Score or EWMA threshold configs.",
            },
            {
              num: "07",
              t: "Multi-Tenant Isolation",
              d: "Cross-organization data leakage is blocked at the database row-level security tier.",
            },
            {
              num: "08",
              t: "Deterministic Fallbacks",
              d: "If AI models time out, the system defaults to deterministic statistical rules.",
            },
            {
              num: "09",
              t: "Role-Based Copilot",
              d: "Executive viewers cannot execute administrative SOAR remediation commands.",
            },
            {
              num: "10",
              t: "Air-Gapped Capable",
              d: "Supports 100% on-premises offline operation without outbound cloud dependencies.",
            },
          ].map((g) => (
            <motion.div
              key={g.num}
              whileHover={{ y: -2 }}
              className="p-5 rounded-xl bg-white/[0.02] border border-white/8 hover:border-emerald-500/30 transition-all flex flex-col justify-between"
            >
              <div>
                <span className="text-xs font-mono font-bold text-emerald-400 block mb-2">
                  {g.num}
                </span>
                <h4 className="text-sm font-bold text-white mb-2">{g.t}</h4>
                <p className="text-xs text-gray-400 leading-relaxed">{g.d}</p>
              </div>
            </motion.div>
          ))}
        </div>
      </section>

      {/* ========================================================================= */}
      {/* 6. TRANSPARENT PRICING SECTION */}
      {/* ========================================================================= */}
      <section
        id="pricing"
        className="relative z-10 py-24 px-4 md:px-6 max-w-6xl mx-auto border-t border-white/5"
      >
        <div className="text-center mb-16">
          <h2 className="text-3xl sm:text-5xl font-black text-white tracking-tight mb-4">
            Predictable Scaling for Every SOC
          </h2>
          <p className="text-gray-400 max-w-2xl mx-auto text-sm sm:text-base">
            Start free in your sandbox, scale seamlessly as your telemetry
            volume expands.
          </p>
        </div>

        <div className="grid md:grid-cols-3 gap-8 items-stretch">
          {/* Starter Plan */}
          <div className="p-8 rounded-2xl glass-panel border border-white/10 flex flex-col justify-between">
            <div>
              <span className="text-xs font-mono font-bold uppercase tracking-wider text-gray-400 block mb-2">
                Starter Community
              </span>
              <div className="flex items-baseline gap-1 mb-6">
                <span className="text-4xl font-black text-white">$0</span>
                <span className="text-gray-400 text-sm">/ forever free</span>
              </div>
              <ul className="space-y-3 text-xs text-gray-300 mb-8">
                <li className="flex items-center gap-2">
                  <CheckCircle2 className="w-4 h-4 text-emerald-400 flex-shrink-0" />{" "}
                  Up to 5 analyst seats
                </li>
                <li className="flex items-center gap-2">
                  <CheckCircle2 className="w-4 h-4 text-emerald-400 flex-shrink-0" />{" "}
                  10,000 events/day ingestion
                </li>
                <li className="flex items-center gap-2">
                  <CheckCircle2 className="w-4 h-4 text-emerald-400 flex-shrink-0" />{" "}
                  3 data connectors (Syslog/Kafka)
                </li>
                <li className="flex items-center gap-2">
                  <CheckCircle2 className="w-4 h-4 text-emerald-400 flex-shrink-0" />{" "}
                  Basic Z-Score anomaly engine
                </li>
                <li className="flex items-center gap-2">
                  <CheckCircle2 className="w-4 h-4 text-emerald-400 flex-shrink-0" />{" "}
                  Community Discord support
                </li>
              </ul>
            </div>
            <motion.button
              whileHover={{ scale: 1.02 }}
              whileTap={{ scale: 0.98 }}
              onClick={onOpenRegister}
              className="w-full py-3 rounded-xl border border-white/10 hover:border-white/25 text-white font-medium text-xs uppercase tracking-wider transition-all cursor-pointer whitespace-nowrap"
            >
              Get Started Free
            </motion.button>
          </div>

          {/* Pro Plan (Highlighted) */}
          <div className="p-8 rounded-2xl bg-gradient-to-b from-red-950/30 to-black/80 border-2 border-red-500/50 shadow-[0_0_50px_rgba(239,68,68,0.2)] flex flex-col justify-between relative">
            <div className="absolute -top-3.5 left-1/2 -translate-x-1/2 px-4 py-1 bg-gradient-to-r from-red-600 to-rose-600 text-white text-[10px] font-bold font-mono uppercase tracking-widest rounded-full shadow whitespace-nowrap">
              Most Popular Choice
            </div>
            <div>
              <span className="text-xs font-mono font-bold uppercase tracking-wider text-red-400 block mb-2">
                Enterprise Pro
              </span>
              <div className="flex items-baseline gap-1 mb-6">
                <span className="text-4xl font-black text-white">$299</span>
                <span className="text-gray-400 text-sm">/ month</span>
              </div>
              <ul className="space-y-3 text-xs text-gray-200 mb-8">
                <li className="flex items-center gap-2">
                  <CheckCircle2 className="w-4 h-4 text-red-400 flex-shrink-0" />{" "}
                  Up to 50 analyst seats
                </li>
                <li className="flex items-center gap-2">
                  <CheckCircle2 className="w-4 h-4 text-red-400 flex-shrink-0" />{" "}
                  10,000,000 events/day
                </li>
                <li className="flex items-center gap-2">
                  <CheckCircle2 className="w-4 h-4 text-red-400 flex-shrink-0" />{" "}
                  Unlimited data connectors
                </li>
                <li className="flex items-center gap-2">
                  <CheckCircle2 className="w-4 h-4 text-red-400 flex-shrink-0" />{" "}
                  3-Layer Hybrid Threat Fusion
                </li>
                <li className="flex items-center gap-2">
                  <CheckCircle2 className="w-4 h-4 text-red-400 flex-shrink-0" />{" "}
                  RAG Security Copilot (Gemini RAG)
                </li>
                <li className="flex items-center gap-2">
                  <CheckCircle2 className="w-4 h-4 text-red-400 flex-shrink-0" />{" "}
                  ReAct Autonomous SOAR playbooks
                </li>
                <li className="flex items-center gap-2">
                  <CheckCircle2 className="w-4 h-4 text-red-400 flex-shrink-0" />{" "}
                  24/7 Priority SLA response
                </li>
              </ul>
            </div>
            <motion.button
              whileHover={{ scale: 1.02 }}
              whileTap={{ scale: 0.98 }}
              onClick={onOpenRegister}
              className="w-full py-3.5 rounded-xl bg-gradient-to-r from-red-600 to-rose-600 hover:from-red-500 hover:to-rose-500 text-white font-bold text-xs uppercase tracking-wider transition-all shadow-[0_0_20px_rgba(239,68,68,0.4)] cursor-pointer whitespace-nowrap"
            >
              Start 14-Day Free Trial
            </motion.button>
          </div>

          {/* Dedicated / Air-Gapped Plan */}
          <div className="p-8 rounded-2xl glass-panel border border-white/10 flex flex-col justify-between">
            <div>
              <span className="text-xs font-mono font-bold uppercase tracking-wider text-purple-400 block mb-2">
                Defense & Air-Gapped
              </span>
              <div className="flex items-baseline gap-1 mb-6">
                <span className="text-4xl font-black text-white">Custom</span>
                <span className="text-gray-400 text-sm">/ annual contract</span>
              </div>
              <ul className="space-y-3 text-xs text-gray-300 mb-8">
                <li className="flex items-center gap-2">
                  <CheckCircle2 className="w-4 h-4 text-purple-400 flex-shrink-0" />{" "}
                  Unlimited seats & events
                </li>
                <li className="flex items-center gap-2">
                  <CheckCircle2 className="w-4 h-4 text-purple-400 flex-shrink-0" />{" "}
                  100% Air-Gapped self-hosted on-prem
                </li>
                <li className="flex items-center gap-2">
                  <CheckCircle2 className="w-4 h-4 text-purple-400 flex-shrink-0" />{" "}
                  Custom SIEM & EDR log parsers
                </li>
                <li className="flex items-center gap-2">
                  <CheckCircle2 className="w-4 h-4 text-purple-400 flex-shrink-0" />{" "}
                  Dedicated Security Architect support
                </li>
                <li className="flex items-center gap-2">
                  <CheckCircle2 className="w-4 h-4 text-purple-400 flex-shrink-0" />{" "}
                  Custom MITRE rule authoring
                </li>
              </ul>
            </div>
            <motion.button
              whileHover={{ scale: 1.02 }}
              whileTap={{ scale: 0.98 }}
              onClick={onOpenRegister}
              className="w-full py-3 rounded-xl border border-purple-500/30 hover:border-purple-500/60 text-purple-300 font-medium text-xs uppercase tracking-wider transition-all cursor-pointer whitespace-nowrap"
            >
              Contact Defense Sales
            </motion.button>
          </div>
        </div>
      </section>

      {/* ========================================================================= */}
      {/* 7. HIGH-CONVERTING CTA STRIP (cta.gallery) */}
      {/* ========================================================================= */}
      <section className="relative z-10 py-20 px-4 md:px-6 max-w-5xl mx-auto">
        <div className="p-10 sm:p-14 rounded-3xl bg-gradient-to-br from-red-950/60 via-[#0d1322] to-black border border-red-500/40 shadow-[0_0_80px_rgba(239,68,68,0.25)] text-center relative overflow-hidden">
          <div className="absolute top-0 right-0 w-96 h-96 bg-red-600/10 rounded-full blur-[100px] pointer-events-none" />

          <h2 className="text-3xl sm:text-5xl font-black text-white tracking-tight mb-4 max-w-2xl mx-auto">
            Ready to stop zero-days before they breach your perimeter?
          </h2>
          <p className="text-gray-300 text-sm sm:text-base max-w-xl mx-auto mb-8">
            Deploy Aegis in your infrastructure in under 60 seconds. Test real
            attack payloads in the live interactive sandbox.
          </p>

          <div className="flex flex-col sm:flex-row items-center justify-center gap-4">
            <motion.button
              whileHover={{ scale: 1.03 }}
              whileTap={{ scale: 0.97 }}
              onClick={onOpenRegister}
              className="w-full sm:w-auto px-8 py-4 rounded-xl bg-gradient-to-r from-red-600 to-rose-600 hover:from-red-500 hover:to-rose-500 text-white font-bold text-sm transition-all shadow-[0_0_30px_rgba(239,68,68,0.4)] cursor-pointer whitespace-nowrap"
            >
              Create Free Workspace
            </motion.button>
            <motion.button
              whileHover={{ scale: 1.03 }}
              whileTap={{ scale: 0.97 }}
              onClick={onOpenDemo}
              className="w-full sm:w-auto px-8 py-4 rounded-xl bg-cyan-950/40 hover:bg-cyan-900/50 text-cyan-300 border border-cyan-500/40 font-semibold text-sm transition-all cursor-pointer shadow-[0_0_20px_rgba(6,182,212,0.25)] flex items-center justify-center gap-2 whitespace-nowrap"
            >
              <Box className="w-4 h-4 text-cyan-400 animate-pulse" />
              <span>Launch 3D Spatial Deck</span>
            </motion.button>
          </div>

          <div className="mt-8 flex flex-wrap justify-center items-center gap-6 text-xs text-gray-400 font-mono">
            <span>✓ No credit card required</span>
            <span>✓ Instant deployment</span>
            <span>✓ Full data sovereignty</span>
          </div>
        </div>
      </section>

      {/* ========================================================================= */}
      {/* 8. COMPREHENSIVE ENTERPRISE FOOTER (footer.design) */}
      {/* ========================================================================= */}
      <footer className="relative z-10 bg-[#02050e] border-t border-white/8 pt-16 pb-12 px-4 md:px-6">
        <div className="max-w-6xl mx-auto grid grid-cols-2 md:grid-cols-5 gap-8 mb-12">
          {/* Col 1: Brand & Mission */}
          <div className="col-span-2 space-y-4">
            <div className="flex items-center gap-2.5">
              <div className="flex h-8 w-8 items-center justify-center bg-red-600/20 border border-red-500/30 rounded-lg">
                <ShieldCheck className="w-4 h-4 text-red-400" />
              </div>
              <span className="text-base font-black tracking-widest uppercase text-white font-mono">
                Anomaly Aegis
              </span>
            </div>
            <p className="text-xs text-gray-400 leading-relaxed max-w-sm">
              Next-generation SIEM and SOAR platform unifying 3-layer hybrid
              anomaly detection, autonomous ReAct loop agents, and RAG Security
              Copilots.
            </p>

            {/* Live Operational Status Pill */}
            <div className="inline-flex items-center gap-2 px-3 py-1.5 rounded-full bg-emerald-950/30 border border-emerald-500/30 text-emerald-300 text-xs font-mono">
              <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse" />
              <span>All 12 Cloud Regions Operational - 0 Threat Lag</span>
            </div>
          </div>

          {/* Col 2: Core Platform */}
          <div>
            <h5 className="text-xs font-mono font-bold uppercase text-white tracking-wider mb-4">
              Platform
            </h5>
            <ul className="space-y-2.5 text-xs text-gray-400">
              <li>
                <a href="#bento" className="hover:text-white transition-colors">
                  Hybrid Detection
                </a>
              </li>
              <li>
                <a href="#bento" className="hover:text-white transition-colors">
                  ReAct SOAR Loop
                </a>
              </li>
              <li>
                <a href="#bento" className="hover:text-white transition-colors">
                  Security Copilot
                </a>
              </li>
              <li>
                <a
                  href="#architecture"
                  className="hover:text-white transition-colors"
                >
                  Universal Ingestion
                </a>
              </li>
              <li>
                <a href="#bento" className="hover:text-white transition-colors">
                  MITRE ATT&CK Matrix
                </a>
              </li>
            </ul>
          </div>

          {/* Col 3: Architecture & Security */}
          <div>
            <h5 className="text-xs font-mono font-bold uppercase text-white tracking-wider mb-4">
              Governance
            </h5>
            <ul className="space-y-2.5 text-xs text-gray-400">
              <li>
                <a
                  href="#guardrails"
                  className="hover:text-white transition-colors"
                >
                  10 Hard Guardrails
                </a>
              </li>
              <li>
                <a
                  href="#guardrails"
                  className="hover:text-white transition-colors"
                >
                  Cryptographic Audit
                </a>
              </li>
              <li>
                <a
                  href="#pricing"
                  className="hover:text-white transition-colors"
                >
                  Air-Gapped Deployment
                </a>
              </li>
              <li>
                <a
                  href="#architecture"
                  className="hover:text-white transition-colors"
                >
                  Multi-Tenant RBAC
                </a>
              </li>
              <li>
                <a
                  href="#pricing"
                  className="hover:text-white transition-colors"
                >
                  SOC2 Type II Readiness
                </a>
              </li>
            </ul>
          </div>

          {/* Col 4: Community & Release Updates */}
          <div className="col-span-2 md:col-span-1">
            <h5 className="text-xs font-mono font-bold uppercase text-white tracking-wider mb-4">
              Stay Updated
            </h5>
            <p className="text-xs text-gray-400 mb-3">
              Receive threat intelligence feeds and detection rule updates.
            </p>
            {newsletterSubscribed ? (
              <div className="text-xs font-mono text-emerald-400 p-2 rounded bg-emerald-950/30 border border-emerald-500/30">
                ✓ Subscribed to security bulletin
              </div>
            ) : (
              <form onSubmit={handleNewsletterSubmit} className="space-y-2">
                <input
                  type="email"
                  placeholder="analyst@enterprise.com"
                  value={newsletterEmail}
                  onChange={(e) => setNewsletterEmail(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg bg-black/60 border border-white/10 text-xs text-white placeholder-gray-500 focus:outline-none focus:border-red-500"
                  required
                />
                <button
                  type="submit"
                  className="w-full py-1.5 rounded-lg bg-red-600 hover:bg-red-500 text-white font-medium text-xs transition-colors cursor-pointer"
                >
                  Subscribe
                </button>
              </form>
            )}
          </div>
        </div>

        {/* Bottom Bar: Copyright & Back To Top */}
        <div className="max-w-6xl mx-auto pt-8 border-t border-white/5 flex flex-col sm:flex-row items-center justify-between gap-4 text-xs text-gray-500 font-mono">
          <div>
            © {new Date().getFullYear()} Anomaly Aegis Inc. All rights reserved.
            Enterprise Cybersecurity Platform.
          </div>
          <div className="flex items-center gap-6">
            <button
              onClick={scrollToTop}
              className="flex items-center gap-1 hover:text-white transition-colors cursor-pointer"
            >
              <span>Back to Top</span>
              <ChevronUp className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      </footer>
    </div>
  );
};
