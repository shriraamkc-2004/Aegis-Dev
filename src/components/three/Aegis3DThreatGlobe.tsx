import React, { useEffect, useRef, useState } from "react";
import * as THREE from "three";
import {
  Globe,
  Shield,
  AlertOctagon,
  Activity,
  Navigation,
  Radio,
  RefreshCw,
} from "lucide-react";

interface ThreatArc {
  id: string;
  sourceName: string;
  sourceLat: number;
  sourceLng: number;
  targetName: string;
  targetLat: number;
  targetLng: number;
  threatType: string;
  severity: "critical" | "high" | "medium";
  eps: number;
}

const SAMPLE_THREAT_ARCS: ThreatArc[] = [
  {
    id: "arc-1",
    sourceName: "St. Petersburg Edge-2",
    sourceLat: 59.93,
    sourceLng: 30.33,
    targetName: "Ashburn DC-East (Aegis Core)",
    targetLat: 39.04,
    targetLng: -77.48,
    threatType: "Volumetric SYN Flood (140 Gbps)",
    severity: "critical",
    eps: 42800,
  },
  {
    id: "arc-2",
    sourceName: "Shenzhen Botnet Relay",
    sourceLat: 22.54,
    sourceLng: 114.05,
    targetName: "Frankfurt Hub-EU",
    targetLat: 50.11,
    targetLng: 8.68,
    threatType: "Distributed Credential Stuffing",
    severity: "high",
    eps: 18400,
  },
  {
    id: "arc-3",
    sourceName: "São Paulo Suspicious Ingress",
    sourceLat: -23.55,
    sourceLng: -46.63,
    targetName: "Ashburn DC-East (Aegis Core)",
    targetLat: 39.04,
    targetLng: -77.48,
    threatType: "BGP Route Hijack Probe",
    severity: "high",
    eps: 12200,
  },
  {
    id: "arc-4",
    sourceName: "Amsterdam TOR Exit Node",
    sourceLat: 52.36,
    sourceLng: 4.9,
    targetName: "Singapore Cloud Gateway",
    targetLat: 1.35,
    targetLng: 103.81,
    threatType: "Industrial Modbus Exploit Attempt",
    severity: "critical",
    eps: 24600,
  },
  {
    id: "arc-5",
    sourceName: "Bucharest Scanner Pool",
    sourceLat: 44.42,
    sourceLng: 26.1,
    targetName: "Tokyo Financial Edge",
    targetLat: 35.67,
    targetLng: 139.65,
    threatType: "Zero-Day API Token Exhaustion",
    severity: "medium",
    eps: 8900,
  },
];

const GLOBAL_DEFENSE_HUBS = [
  {
    name: "Ashburn DC-East",
    lat: 39.04,
    lng: -77.48,
    status: "Active Defending",
  },
  {
    name: "Frankfurt Hub-EU",
    lat: 50.11,
    lng: 8.68,
    status: "Active Defending",
  },
  {
    name: "Singapore Gateway",
    lat: 1.35,
    lng: 103.81,
    status: "Active Defending",
  },
  { name: "Tokyo Edge", lat: 35.67, lng: 139.65, status: "Active Defending" },
  { name: "London Core", lat: 51.5, lng: -0.12, status: "Standby Monitor" },
  { name: "Sydney Point", lat: -33.86, lng: 151.2, status: "Active Defending" },
  {
    name: "São Paulo Node",
    lat: -23.55,
    lng: -46.63,
    status: "Active Defending",
  },
];

function latLngToVector3(
  lat: number,
  lng: number,
  radius: number,
): THREE.Vector3 {
  const phi = (90 - lat) * (Math.PI / 180);
  const theta = (lng + 180) * (Math.PI / 180);
  const x = -(radius * Math.sin(phi) * Math.cos(theta));
  const z = radius * Math.sin(phi) * Math.sin(theta);
  const y = radius * Math.cos(phi);
  return new THREE.Vector3(x, y, z);
}

export const Aegis3DThreatGlobe: React.FC<{
  height?: string;
  className?: string;
}> = ({ height = "520px", className = "" }) => {
  const containerRef = useRef<HTMLDivElement>(null);
  const animFrameIdRef = useRef<number | null>(null);
  const [selectedArc, setSelectedArc] = useState<ThreatArc | null>(
    SAMPLE_THREAT_ARCS[0],
  );
  const [autoRotate, setAutoRotate] = useState(true);

  useEffect(() => {
    const container = containerRef.current;
    if (!container) return;

    // 1. SCENE & CAMERA
    const scene = new THREE.Scene();
    scene.fog = new THREE.FogExp2(0x030712, 0.04);

    const w = container.clientWidth || 800;
    const h = container.clientHeight || 520;
    const camera = new THREE.PerspectiveCamera(45, w / h, 0.1, 100);
    camera.position.set(0, 1.8, 6.2);

    // 2. RENDERER
    const renderer = new THREE.WebGLRenderer({
      antialias: true,
      alpha: true,
      powerPreference: "high-performance",
    });
    renderer.setSize(w, h);
    renderer.setPixelRatio(Math.min(window.devicePixelRatio, 2));
    renderer.setClearColor(0x000000, 0);
    container.innerHTML = "";
    container.appendChild(renderer.domElement);

    // 3. LIGHTS
    const ambientLight = new THREE.AmbientLight(0xffffff, 0.7);
    scene.add(ambientLight);

    const dirLight = new THREE.DirectionalLight(0x38bdf8, 1.5);
    dirLight.position.set(5, 4, 5);
    scene.add(dirLight);

    // 4. GLOBE GROUP
    const globeRadius = 2.0;
    const globeGroup = new THREE.Group();
    scene.add(globeGroup);

    // 4a. INNER DARK SPHERE
    const sphereGeo = new THREE.SphereGeometry(globeRadius * 0.98, 64, 64);
    const sphereMat = new THREE.MeshStandardMaterial({
      color: 0x070d1e,
      roughness: 0.8,
      metalness: 0.3,
    });
    const innerSphere = new THREE.Mesh(sphereGeo, sphereMat);
    globeGroup.add(innerSphere);

    // 4b. WIREFRAME / LATITUDE-LONGITUDE LATTICE
    const wireGeo = new THREE.SphereGeometry(globeRadius, 36, 36);
    const wireMat = new THREE.MeshBasicMaterial({
      color: 0x0284c7,
      wireframe: true,
      transparent: true,
      opacity: 0.18,
    });
    const wireSphere = new THREE.Mesh(wireGeo, wireMat);
    globeGroup.add(wireSphere);

    // 4c. ATMOSPHERE GLOW RIM
    const atmosGeo = new THREE.SphereGeometry(globeRadius * 1.15, 32, 32);
    const atmosMat = new THREE.MeshBasicMaterial({
      color: 0x0284c7,
      transparent: true,
      opacity: 0.08,
      side: THREE.BackSide,
    });
    const atmosMesh = new THREE.Mesh(atmosGeo, atmosMat);
    globeGroup.add(atmosMesh);

    // 4d. SURFACE DOT MATRIX (Simulating continents & grid)
    const dotCount = 1400;
    const dotPos = new Float32Array(dotCount * 3);
    for (let i = 0; i < dotCount; i++) {
      const lat = (Math.random() - 0.5) * 160;
      const lng = (Math.random() - 0.5) * 360;
      const v = latLngToVector3(lat, lng, globeRadius * 1.002);
      dotPos[i * 3] = v.x;
      dotPos[i * 3 + 1] = v.y;
      dotPos[i * 3 + 2] = v.z;
    }
    const dotGeo = new THREE.BufferGeometry();
    dotGeo.setAttribute("position", new THREE.BufferAttribute(dotPos, 3));
    const dotMat = new THREE.PointsMaterial({
      color: 0x38bdf8,
      size: 0.035,
      transparent: true,
      opacity: 0.6,
    });
    const dotCloud = new THREE.Points(dotGeo, dotMat);
    globeGroup.add(dotCloud);

    // 4e. DEFENSE HUBS MARKERS
    GLOBAL_DEFENSE_HUBS.forEach((hub) => {
      const pos = latLngToVector3(hub.lat, hub.lng, globeRadius * 1.01);
      const hubGeo = new THREE.CylinderGeometry(0.04, 0.01, 0.25, 8);
      const hubMat = new THREE.MeshBasicMaterial({ color: 0x10b981 });
      const pin = new THREE.Mesh(hubGeo, hubMat);
      pin.position.copy(pos);
      pin.quaternion.setFromUnitVectors(
        new THREE.Vector3(0, 1, 0),
        pos.clone().normalize(),
      );
      globeGroup.add(pin);

      // Glowing pulsing base ring
      const ringGeo = new THREE.RingGeometry(0.06, 0.09, 16);
      const ringMat = new THREE.MeshBasicMaterial({
        color: 0x10b981,
        side: THREE.DoubleSide,
        transparent: true,
        opacity: 0.7,
      });
      const ring = new THREE.Mesh(ringGeo, ringMat);
      ring.position.copy(pos.clone().multiplyScalar(1.005));
      ring.lookAt(new THREE.Vector3(0, 0, 0));
      globeGroup.add(ring);
    });

    // 4f. THREAT CURVED ARCS (3D Quadratic Bézier curves)
    const arcPulses: {
      mesh: THREE.Mesh;
      curve: THREE.QuadraticBezierCurve3;
      offset: number;
    }[] = [];

    SAMPLE_THREAT_ARCS.forEach((arc) => {
      const p1 = latLngToVector3(
        arc.sourceLat,
        arc.sourceLng,
        globeRadius * 1.01,
      );
      const p2 = latLngToVector3(
        arc.targetLat,
        arc.targetLng,
        globeRadius * 1.01,
      );

      // Elevated midpoint for dramatic 3D arc trajectory
      const mid = p1.clone().add(p2).multiplyScalar(0.5);
      const dist = p1.distanceTo(p2);
      mid.normalize().multiplyScalar(globeRadius + dist * 0.45);

      const curve = new THREE.QuadraticBezierCurve3(p1, mid, p2);
      const points = curve.getPoints(50);
      const curveGeo = new THREE.BufferGeometry().setFromPoints(points);

      const isCrit = arc.severity === "critical";
      const curveMat = new THREE.LineBasicMaterial({
        color: isCrit ? 0xef4444 : 0xf59e0b,
        transparent: true,
        opacity: 0.55,
        linewidth: 2,
      });
      const arcLine = new THREE.Line(curveGeo, curveMat);
      globeGroup.add(arcLine);

      // Pulse particle traveling along arc
      const pulseGeo = new THREE.SphereGeometry(0.045, 12, 12);
      const pulseMat = new THREE.MeshBasicMaterial({
        color: isCrit ? 0xff4d4d : 0xfbbf24,
      });
      const pulseMesh = new THREE.Mesh(pulseGeo, pulseMat);
      globeGroup.add(pulseMesh);

      arcPulses.push({ mesh: pulseMesh, curve, offset: Math.random() });
    });

    // 5. INTERACTIVE DRAG ROTATION
    let isDragging = false;
    let prevX = 0;
    let prevY = 0;
    let targetRotY = 0;
    let targetRotX = 0.2;

    const onPointerDown = (e: PointerEvent) => {
      isDragging = true;
      prevX = e.clientX;
      prevY = e.clientY;
    };

    const onPointerMove = (e: PointerEvent) => {
      if (!isDragging) return;
      const dx = e.clientX - prevX;
      const dy = e.clientY - prevY;
      targetRotY += dx * 0.007;
      targetRotX += dy * 0.007;
      prevX = e.clientX;
      prevY = e.clientY;
    };

    const onPointerUp = () => {
      isDragging = false;
    };

    container.addEventListener("pointerdown", onPointerDown);
    window.addEventListener("pointermove", onPointerMove);
    window.addEventListener("pointerup", onPointerUp);

    // 6. ANIMATION LOOP
    const clock = new THREE.Clock();

    const animate = () => {
      animFrameIdRef.current = requestAnimationFrame(animate);
      const elapsed = clock.getElapsedTime();

      if (autoRotate && !isDragging) {
        targetRotY += 0.0025;
      }

      globeGroup.rotation.y += (targetRotY - globeGroup.rotation.y) * 0.06;
      globeGroup.rotation.x += (targetRotX - globeGroup.rotation.x) * 0.06;

      // Animate threat pulses along Bézier curves
      arcPulses.forEach((item) => {
        const t = (elapsed * 0.6 + item.offset) % 1;
        const pos = item.curve.getPoint(t);
        item.mesh.position.copy(pos);
      });

      renderer.render(scene, camera);
    };

    animate();

    // RESIZE OBSERVER
    const onResize = () => {
      if (!container) return;
      const width = container.clientWidth;
      const height = container.clientHeight;
      camera.aspect = width / height;
      camera.updateProjectionMatrix();
      renderer.setSize(width, height);
    };

    const observer = new ResizeObserver(onResize);
    observer.observe(container);

    return () => {
      observer.disconnect();
      if (animFrameIdRef.current) cancelAnimationFrame(animFrameIdRef.current);
      container.removeEventListener("pointerdown", onPointerDown);
      window.removeEventListener("pointermove", onPointerMove);
      window.removeEventListener("pointerup", onPointerUp);
      renderer.dispose();
      scene.clear();
    };
  }, [autoRotate]);

  return (
    <div
      className={`relative w-full rounded-2xl overflow-hidden bg-gradient-to-b from-[#030712] via-[#050b18] to-[#030712] border border-white/10 shadow-[0_20px_50px_rgba(0,0,0,0.8)] ${className}`}
      style={{ height }}
    >
      {/* Three.js Canvas */}
      <div
        ref={containerRef}
        className="w-full h-full cursor-grab active:cursor-grabbing select-none"
      />

      {/* Top Controls Overlay */}
      <div className="absolute top-4 left-4 right-4 flex items-center justify-between pointer-events-none">
        <div className="flex items-center gap-2.5 px-3 py-1.5 rounded-lg bg-black/70 backdrop-blur-md border border-white/10 text-xs font-mono">
          <Globe className="w-4 h-4 text-cyan-400" />
          <span className="font-bold text-white tracking-wide">
            3D GLOBAL THREAT INTERCEPT
          </span>
          <span className="text-gray-500">|</span>
          <span className="text-emerald-400 flex items-center gap-1.5">
            <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse" />
            7 DEFENSE HUBS ONLINE
          </span>
        </div>

        <div className="flex items-center gap-2 pointer-events-auto">
          <button
            onClick={() => setAutoRotate(!autoRotate)}
            className={`flex items-center gap-1.5 px-3 py-1 rounded-md text-xs font-mono border transition-all ${
              autoRotate
                ? "bg-cyan-500/20 text-cyan-300 border-cyan-500/40 shadow-[0_0_12px_rgba(6,182,212,0.3)]"
                : "bg-black/50 text-gray-400 border-white/10 hover:text-white"
            }`}
          >
            <RefreshCw
              className={`w-3.5 h-3.5 ${autoRotate ? "animate-spin" : ""}`}
            />
            <span>{autoRotate ? "Auto-Rotate" : "Paused"}</span>
          </button>
        </div>
      </div>

      {/* Bottom Threat Arc Details Banner */}
      <div className="absolute bottom-4 left-4 right-4 pointer-events-auto">
        <div className="p-3 rounded-xl bg-black/75 backdrop-blur-md border border-white/10 flex flex-col md:flex-row items-start md:items-center justify-between gap-3 text-xs font-mono">
          <div className="flex items-center gap-3">
            <div className="w-8 h-8 rounded-lg bg-red-500/20 border border-red-500/30 flex items-center justify-center">
              <AlertOctagon className="w-4 h-4 text-red-400 animate-pulse" />
            </div>
            <div>
              <div className="text-gray-400 text-[10px] uppercase tracking-wider">
                Active Intercepted Vector
              </div>
              <div className="text-white font-bold flex items-center gap-2">
                <span>{selectedArc?.threatType}</span>
                <span className="px-1.5 py-0.5 rounded bg-red-500/20 text-red-400 border border-red-500/30 text-[10px]">
                  {selectedArc?.eps.toLocaleString()} EPS
                </span>
              </div>
            </div>
          </div>

          <div className="flex items-center gap-4 text-gray-300">
            <div>
              <span className="text-gray-500">Origin: </span>
              <span className="text-rose-300 font-semibold">
                {selectedArc?.sourceName}
              </span>
            </div>
            <span className="text-gray-600">→</span>
            <div>
              <span className="text-gray-500">Target: </span>
              <span className="text-emerald-400 font-semibold">
                {selectedArc?.targetName}
              </span>
            </div>
          </div>

          {/* Quick switcher tabs for other arcs */}
          <div className="flex items-center gap-1.5">
            {SAMPLE_THREAT_ARCS.map((arc, i) => (
              <button
                key={arc.id}
                onClick={() => setSelectedArc(arc)}
                className={`w-6 h-6 rounded-md text-[11px] font-bold transition-all ${
                  selectedArc?.id === arc.id
                    ? "bg-red-500 text-white shadow-[0_0_10px_rgba(239,68,68,0.5)]"
                    : "bg-white/5 text-gray-400 hover:bg-white/10"
                }`}
              >
                {i + 1}
              </button>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
};
