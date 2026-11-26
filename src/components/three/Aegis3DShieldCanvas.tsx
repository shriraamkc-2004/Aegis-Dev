import React, { useEffect, useRef, useState } from "react";
import * as THREE from "three";
import {
  Shield,
  Zap,
  AlertTriangle,
  Eye,
  RotateCcw,
  Maximize2,
  Activity,
} from "lucide-react";

interface Aegis3DShieldCanvasProps {
  simulationMode?: "normal" | "syn_flood" | "credential_stuffing";
  height?: string | number;
  interactive?: boolean;
  className?: string;
  onSimulationChange?: (
    mode: "normal" | "syn_flood" | "credential_stuffing",
  ) => void;
}

export const Aegis3DShieldCanvas: React.FC<Aegis3DShieldCanvasProps> = ({
  simulationMode = "normal",
  height = "480px",
  interactive = true,
  className = "",
  onSimulationChange,
}) => {
  const containerRef = useRef<HTMLDivElement>(null);
  const rendererRef = useRef<THREE.WebGLRenderer | null>(null);
  const animFrameIdRef = useRef<number | null>(null);

  const [activeMode, setActiveMode] = useState<
    "normal" | "syn_flood" | "credential_stuffing"
  >(simulationMode);
  const [viewPreset, setViewPreset] = useState<"orbit" | "core" | "wide">(
    "orbit",
  );
  const [isDragging, setIsDragging] = useState(false);
  const [fps, setFps] = useState(60);

  // Sync prop changes to state
  useEffect(() => {
    setActiveMode(simulationMode);
  }, [simulationMode]);

  useEffect(() => {
    const container = containerRef.current;
    if (!container) return;

    // 1. SCENE SETUP
    const scene = new THREE.Scene();
    scene.fog = new THREE.FogExp2(0x030712, 0.035);

    const width = container.clientWidth || 800;
    const heightPx = container.clientHeight || 480;

    // 2. CAMERA
    const camera = new THREE.PerspectiveCamera(45, width / heightPx, 0.1, 100);
    camera.position.set(0, 0, 8.5);

    // 3. RENDERER
    const renderer = new THREE.WebGLRenderer({
      antialias: true,
      alpha: true,
      powerPreference: "high-performance",
    });
    renderer.setSize(width, heightPx);
    renderer.setPixelRatio(Math.min(window.devicePixelRatio, 2));
    renderer.setClearColor(0x000000, 0);
    container.innerHTML = "";
    container.appendChild(renderer.domElement);
    rendererRef.current = renderer;

    // 4. LIGHTING
    const ambientLight = new THREE.AmbientLight(0xffffff, 0.6);
    scene.add(ambientLight);

    const coreLight = new THREE.PointLight(0x06b6d4, 3, 15);
    scene.add(coreLight);

    const rimLight = new THREE.DirectionalLight(0xffffff, 1.2);
    rimLight.position.set(5, 5, 5);
    scene.add(rimLight);

    // 5. 3D CORE SHIELD ELEMENTS GROUP
    const coreGroup = new THREE.Group();
    scene.add(coreGroup);

    // 5a. INNER QUANTUM CORE (Icosahedron Wireframe + Inner Plasma Sphere)
    const coreGeo = new THREE.IcosahedronGeometry(1.2, 2);
    const coreMat = new THREE.MeshBasicMaterial({
      color: 0x06b6d4,
      wireframe: true,
      transparent: true,
      opacity: 0.6,
    });
    const innerCore = new THREE.Mesh(coreGeo, coreMat);
    coreGroup.add(innerCore);

    // 5b. INNER PLASMA GLOW SPHERE
    const plasmaGeo = new THREE.SphereGeometry(0.85, 32, 32);
    const plasmaMat = new THREE.MeshStandardMaterial({
      color: 0x0891b2,
      emissive: 0x0284c7,
      emissiveIntensity: 0.8,
      roughness: 0.2,
      metalness: 0.8,
      transparent: true,
      opacity: 0.85,
    });
    const plasmaSphere = new THREE.Mesh(plasmaGeo, plasmaMat);
    coreGroup.add(plasmaSphere);

    // 5c. GEODESIC SHIELD HEXAGONAL LATTICE (Outer Shield)
    const shieldGeo = new THREE.IcosahedronGeometry(2.1, 3);
    const shieldWireGeo = new THREE.WireframeGeometry(shieldGeo);
    const shieldLineMat = new THREE.LineBasicMaterial({
      color: 0x38bdf8,
      transparent: true,
      opacity: 0.45,
      linewidth: 1,
    });
    const shieldMesh = new THREE.LineSegments(shieldWireGeo, shieldLineMat);
    coreGroup.add(shieldMesh);

    // 5d. DUAL ORBITAL GIMBAL RINGS
    const ringGeo1 = new THREE.TorusGeometry(2.7, 0.02, 16, 100);
    const ringMat1 = new THREE.MeshBasicMaterial({
      color: 0x0ea5e9,
      transparent: true,
      opacity: 0.5,
    });
    const ring1 = new THREE.Mesh(ringGeo1, ringMat1);
    ring1.rotation.x = Math.PI / 3;
    coreGroup.add(ring1);

    const ringGeo2 = new THREE.TorusGeometry(3.1, 0.015, 16, 100);
    const ringMat2 = new THREE.MeshBasicMaterial({
      color: 0x6366f1,
      transparent: true,
      opacity: 0.4,
    });
    const ring2 = new THREE.Mesh(ringGeo2, ringMat2);
    ring2.rotation.y = Math.PI / 4;
    ring2.rotation.x = -Math.PI / 6;
    coreGroup.add(ring2);

    // 5e. ORBITING DATA SATELLITE NODES
    const satellites: THREE.Mesh[] = [];
    const satCount = 6;
    const satGeo = new THREE.BoxGeometry(0.12, 0.12, 0.12);
    const satMat = new THREE.MeshStandardMaterial({
      color: 0x38bdf8,
      emissive: 0x38bdf8,
      emissiveIntensity: 1.2,
    });

    for (let i = 0; i < satCount; i++) {
      const sat = new THREE.Mesh(satGeo, satMat);
      coreGroup.add(sat);
      satellites.push(sat);
    }

    // 5f. AMBIENT CYBER PARTICLE NEBULA (1,000 particles)
    const particleCount = 1000;
    const pGeo = new THREE.BufferGeometry();
    const pPos = new Float32Array(particleCount * 3);
    const pColors = new Float32Array(particleCount * 3);

    for (let i = 0; i < particleCount; i++) {
      const r = 3.0 + Math.random() * 4.5;
      const theta = Math.random() * Math.PI * 2;
      const phi = Math.acos(2 * Math.random() - 1);

      pPos[i * 3] = r * Math.sin(phi) * Math.cos(theta);
      pPos[i * 3 + 1] = r * Math.sin(phi) * Math.sin(theta);
      pPos[i * 3 + 2] = r * Math.cos(phi);

      pColors[i * 3] = 0.2 + Math.random() * 0.2;
      pColors[i * 3 + 1] = 0.7 + Math.random() * 0.3;
      pColors[i * 3 + 2] = 0.9 + Math.random() * 0.1;
    }

    pGeo.setAttribute("position", new THREE.BufferAttribute(pPos, 3));
    pGeo.setAttribute("color", new THREE.BufferAttribute(pColors, 3));

    const pMat = new THREE.PointsMaterial({
      size: 0.05,
      vertexColors: true,
      transparent: true,
      opacity: 0.75,
      blending: THREE.AdditiveBlending,
    });
    const particleCloud = new THREE.Points(pGeo, pMat);
    scene.add(particleCloud);

    // 5g. INCOMING THREAT SHOCKWAVE / BEAMS (Active during attacks)
    const threatBeams: THREE.Line[] = [];
    const beamCount = 8;
    for (let i = 0; i < beamCount; i++) {
      const bGeo = new THREE.BufferGeometry().setFromPoints([
        new THREE.Vector3(0, 0, 0),
        new THREE.Vector3(0, 0, 0),
      ]);
      const bMat = new THREE.LineBasicMaterial({
        color: 0xef4444,
        transparent: true,
        opacity: 0,
        linewidth: 2,
      });
      const beam = new THREE.Line(bGeo, bMat);
      scene.add(beam);
      threatBeams.push(beam);
    }

    // INTERACTION & MOUSE ROTATION STATE
    let targetRotationX = 0;
    let targetRotationY = 0;
    let mouseX = 0;
    let mouseY = 0;
    let isUserInteracting = false;
    let prevPointerX = 0;
    let prevPointerY = 0;

    const onPointerDown = (e: PointerEvent) => {
      isUserInteracting = true;
      setIsDragging(true);
      prevPointerX = e.clientX;
      prevPointerY = e.clientY;
    };

    const onPointerMove = (e: PointerEvent) => {
      const rect = container.getBoundingClientRect();
      const normX = ((e.clientX - rect.left) / rect.width) * 2 - 1;
      const normY = -(((e.clientY - rect.top) / rect.height) * 2 - 1);
      mouseX = normX;
      mouseY = normY;

      if (isUserInteracting) {
        const deltaX = e.clientX - prevPointerX;
        const deltaY = e.clientY - prevPointerY;
        targetRotationY += deltaX * 0.008;
        targetRotationX += deltaY * 0.008;
        prevPointerX = e.clientX;
        prevPointerY = e.clientY;
      }
    };

    const onPointerUp = () => {
      isUserInteracting = false;
      setIsDragging(false);
    };

    if (interactive) {
      container.addEventListener("pointerdown", onPointerDown);
      window.addEventListener("pointermove", onPointerMove);
      window.addEventListener("pointerup", onPointerUp);
    }

    // ANIMATION LOOP
    let clock = new THREE.Clock();
    let frameCounter = 0;
    let lastFpsUpdate = performance.now();

    const animate = () => {
      animFrameIdRef.current = requestAnimationFrame(animate);

      const elapsedTime = clock.getElapsedTime();
      const delta = clock.getDelta();

      // FPS Calculation
      frameCounter++;
      if (performance.now() - lastFpsUpdate > 1000) {
        setFps(frameCounter);
        frameCounter = 0;
        lastFpsUpdate = performance.now();
      }

      // Smooth camera / rotation damping
      coreGroup.rotation.y += (targetRotationY - coreGroup.rotation.y) * 0.05;
      coreGroup.rotation.x += (targetRotationX - coreGroup.rotation.x) * 0.05;

      // Base autonomous rotation when idle
      if (!isUserInteracting) {
        targetRotationY += 0.004;
        targetRotationX = Math.sin(elapsedTime * 0.4) * 0.15;
      }

      // Subtle mouse parallax tilt
      camera.position.x += (mouseX * 0.6 - camera.position.x) * 0.04;
      camera.position.y += (mouseY * 0.4 - camera.position.y) * 0.04;
      camera.lookAt(0, 0, 0);

      // SIMULATION MODE BEHAVIOR MATRIX
      if (activeMode === "syn_flood") {
        // High alert red threat surge
        coreMat.color.setHex(0xef4444);
        plasmaMat.color.setHex(0xdc2626);
        plasmaMat.emissive.setHex(0x991b1b);
        coreLight.color.setHex(0xef4444);
        shieldLineMat.color.setHex(0xf87171);
        ringMat1.color.setHex(0xef4444);
        ringMat2.color.setHex(0xb91c1c);

        // Erratic pulsing & vibration
        const pulse =
          1 + Math.sin(elapsedTime * 14) * 0.18 + (Math.random() - 0.5) * 0.06;
        innerCore.scale.set(pulse, pulse, pulse);
        plasmaSphere.scale.set(pulse * 0.95, pulse * 0.95, pulse * 0.95);

        // Fast gimbal spin
        ring1.rotation.z += 0.04;
        ring2.rotation.y -= 0.035;

        // Threat lasers bombarding shield
        threatBeams.forEach((beam, idx) => {
          const t = (elapsedTime * 3 + idx * 0.8) % 1;
          const angle = (idx / beamCount) * Math.PI * 2;
          const startDist = 6.0;
          const impactDist = 2.1;
          const curDist = startDist - t * (startDist - impactDist);

          const start = new THREE.Vector3(
            Math.cos(angle + elapsedTime) * curDist,
            Math.sin(angle * 2) * (curDist * 0.5),
            Math.sin(angle + elapsedTime) * curDist,
          );
          const end = new THREE.Vector3(
            Math.cos(angle + elapsedTime) * (curDist - 0.8),
            Math.sin(angle * 2) * ((curDist - 0.8) * 0.5),
            Math.sin(angle + elapsedTime) * (curDist - 0.8),
          );

          beam.geometry.setFromPoints([start, end]);
          (beam.material as THREE.LineBasicMaterial).opacity =
            Math.sin(t * Math.PI) * 0.9;
        });
      } else if (activeMode === "credential_stuffing") {
        // Amber stealth probe surge
        coreMat.color.setHex(0xf59e0b);
        plasmaMat.color.setHex(0xd97706);
        plasmaMat.emissive.setHex(0xb45309);
        coreLight.color.setHex(0xf59e0b);
        shieldLineMat.color.setHex(0xfbbf24);
        ringMat1.color.setHex(0xf59e0b);
        ringMat2.color.setHex(0xd97706);

        const pulse = 1 + Math.sin(elapsedTime * 6) * 0.08;
        innerCore.scale.set(pulse, pulse, pulse);
        plasmaSphere.scale.set(pulse * 0.98, pulse * 0.98, pulse * 0.98);

        ring1.rotation.z += 0.015;
        ring2.rotation.y -= 0.018;

        threatBeams.forEach((beam) => {
          (beam.material as THREE.LineBasicMaterial).opacity = 0;
        });
      } else {
        // Normal harmonious cyan/emerald defense
        coreMat.color.setHex(0x06b6d4);
        plasmaMat.color.setHex(0x0891b2);
        plasmaMat.emissive.setHex(0x0284c7);
        coreLight.color.setHex(0x06b6d4);
        shieldLineMat.color.setHex(0x38bdf8);
        ringMat1.color.setHex(0x0ea5e9);
        ringMat2.color.setHex(0x6366f1);

        const pulse = 1 + Math.sin(elapsedTime * 2.2) * 0.04;
        innerCore.scale.set(pulse, pulse, pulse);
        plasmaSphere.scale.set(pulse, pulse, pulse);

        ring1.rotation.z += 0.008;
        ring2.rotation.y -= 0.006;

        threatBeams.forEach((beam) => {
          (beam.material as THREE.LineBasicMaterial).opacity = 0;
        });
      }

      // Satellite orbital rotation
      satellites.forEach((sat, i) => {
        const orbitRadius = 2.7;
        const angle = elapsedTime * 0.8 + (i * Math.PI * 2) / satCount;
        sat.position.set(
          Math.cos(angle) * orbitRadius,
          Math.sin(angle * 1.5) * 0.7,
          Math.sin(angle) * orbitRadius,
        );
        sat.rotation.x += 0.02;
        sat.rotation.y += 0.03;
      });

      // Ambient particle slow vortex
      particleCloud.rotation.y += 0.001;
      particleCloud.rotation.x = Math.sin(elapsedTime * 0.2) * 0.05;

      renderer.render(scene, camera);
    };

    animate();

    // RESIZE OBSERVER
    const handleResize = () => {
      if (!container) return;
      const w = container.clientWidth;
      const h = container.clientHeight;
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
      renderer.setSize(w, h);
    };

    const resizeObserver = new ResizeObserver(handleResize);
    resizeObserver.observe(container);

    return () => {
      resizeObserver.disconnect();
      if (animFrameIdRef.current) cancelAnimationFrame(animFrameIdRef.current);
      if (interactive) {
        container.removeEventListener("pointerdown", onPointerDown);
        window.removeEventListener("pointermove", onPointerMove);
        window.removeEventListener("pointerup", onPointerUp);
      }
      renderer.dispose();
      scene.clear();
    };
  }, [activeMode, interactive]);

  const handleModeToggle = (
    mode: "normal" | "syn_flood" | "credential_stuffing",
  ) => {
    setActiveMode(mode);
    onSimulationChange?.(mode);
  };

  return (
    <div
      className={`relative w-full rounded-2xl overflow-hidden bg-gradient-to-b from-[#030712] via-[#050b18] to-[#030712] border border-white/10 shadow-[0_20px_50px_rgba(0,0,0,0.8)] ${className}`}
      style={{ height }}
    >
      {/* 3D WebGL Canvas Target */}
      <div
        ref={containerRef}
        className="w-full h-full cursor-grab active:cursor-grabbing select-none"
      />

      {/* Cyberpunk Vignette & Scanline Overlay */}
      <div className="absolute inset-0 pointer-events-none bg-[radial-gradient(circle_at_center,transparent_40%,rgba(3,7,18,0.7)_100%)]" />
      <div className="absolute inset-0 pointer-events-none opacity-20 bg-[linear-gradient(rgba(18,16,16,0)_50%,rgba(0,0,0,0.25)_50%)] bg-[length:100%_4px]" />

      {/* Top HUD Telemetry Overlay */}
      <div className="absolute top-3 left-4 right-4 flex items-center justify-between pointer-events-none text-xs font-mono">
        <div className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-black/60 backdrop-blur-md border border-white/10">
          <div
            className={`w-2 h-2 rounded-full animate-pulse ${
              activeMode === "syn_flood"
                ? "bg-red-500 shadow-[0_0_8px_#ef4444]"
                : activeMode === "credential_stuffing"
                  ? "bg-amber-400 shadow-[0_0_8px_#f59e0b]"
                  : "bg-emerald-400 shadow-[0_0_8px_#10b981]"
            }`}
          />
          <span className="text-gray-300 font-bold uppercase tracking-wider">
            {activeMode === "syn_flood"
              ? "DEFENSE MATRIX: CRITICAL OVERLOAD"
              : activeMode === "credential_stuffing"
                ? "DEFENSE MATRIX: PROBE MITIGATION"
                : "AEGIS 3D SHIELD: HARMONIC LOCK"}
          </span>
          <span className="text-gray-500">|</span>
          <span className="text-cyan-400">{fps} FPS</span>
        </div>

        <div className="hidden sm:flex items-center gap-2 pointer-events-auto">
          <button
            onClick={() => handleModeToggle("normal")}
            className={`px-2.5 py-1 rounded-md text-[11px] font-medium transition-all ${
              activeMode === "normal"
                ? "bg-emerald-500/20 text-emerald-300 border border-emerald-500/40 shadow-[0_0_12px_rgba(16,185,129,0.3)]"
                : "bg-black/40 text-gray-400 hover:text-white border border-white/10"
            }`}
          >
            Harmonic
          </button>
          <button
            onClick={() => handleModeToggle("syn_flood")}
            className={`px-2.5 py-1 rounded-md text-[11px] font-medium transition-all ${
              activeMode === "syn_flood"
                ? "bg-red-500/20 text-red-300 border border-red-500/40 shadow-[0_0_12px_rgba(239,68,68,0.3)]"
                : "bg-black/40 text-gray-400 hover:text-white border border-white/10"
            }`}
          >
            SYN Flood 3D
          </button>
          <button
            onClick={() => handleModeToggle("credential_stuffing")}
            className={`px-2.5 py-1 rounded-md text-[11px] font-medium transition-all ${
              activeMode === "credential_stuffing"
                ? "bg-amber-500/20 text-amber-300 border border-amber-500/40 shadow-[0_0_12px_rgba(245,158,11,0.3)]"
                : "bg-black/40 text-gray-400 hover:text-white border border-white/10"
            }`}
          >
            Auth Probes
          </button>
        </div>
      </div>

      {/* Bottom Interactive HUD Instructions */}
      <div className="absolute bottom-3 left-4 right-4 flex items-center justify-between pointer-events-none text-[11px] font-mono text-gray-400">
        <div className="flex items-center gap-2 px-2.5 py-1 rounded-md bg-black/60 backdrop-blur-md border border-white/10">
          <RotateCcw className="w-3.5 h-3.5 text-cyan-400" />
          <span>Click & Drag to Orbit 3D Spatial Shield</span>
        </div>

        <div className="hidden md:flex items-center gap-3 px-2.5 py-1 rounded-md bg-black/60 backdrop-blur-md border border-white/10">
          <span className="text-gray-400">Shield Vertices: 242</span>
          <span className="text-gray-600">•</span>
          <span className="text-cyan-400">Quantum Frequency: 4.82 GHz</span>
        </div>
      </div>
    </div>
  );
};
