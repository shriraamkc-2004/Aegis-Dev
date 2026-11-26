import React, { useEffect, useRef, useState } from "react";
import * as THREE from "three";
import {
  Server,
  Layers,
  ShieldCheck,
  AlertTriangle,
  Zap,
  Cpu,
  RefreshCw,
} from "lucide-react";

interface TopologyNode3D {
  id: string;
  name: string;
  tier: "edge" | "compute" | "data_ot";
  type: string;
  x: number;
  y: number;
  z: number;
  status: "healthy" | "anomalous" | "warning";
  ip: string;
  load: string;
  latency: string;
}

const TOPOLOGY_NODES: TopologyNode3D[] = [
  // TIER 1: EDGE & INGRESS (Z = 1.6)
  {
    id: "edge-01",
    name: "Cloudflare Ingress-WAF",
    tier: "edge",
    type: "WAF Proxy",
    x: -2.4,
    y: 1.2,
    z: 1.6,
    status: "healthy",
    ip: "104.21.48.12",
    load: "38%",
    latency: "4.2 ms",
  },
  {
    id: "edge-02",
    name: "BGP Gateway Router East",
    tier: "edge",
    type: "Core Router",
    x: 0,
    y: 1.2,
    z: 1.6,
    status: "anomalous",
    ip: "192.168.1.1",
    load: "92%",
    latency: "28.4 ms",
  },
  {
    id: "edge-03",
    name: "Envoy Load Balancer 02",
    tier: "edge",
    type: "Reverse Proxy",
    x: 2.4,
    y: 1.2,
    z: 1.6,
    status: "healthy",
    ip: "10.0.10.5",
    load: "44%",
    latency: "6.1 ms",
  },

  // TIER 2: COMPUTE & ANOMALY DETECTOR MESH (Z = 0.0)
  {
    id: "comp-01",
    name: "Aegis Hybrid Engine A",
    tier: "compute",
    type: "Inference Worker",
    x: -2.6,
    y: 0,
    z: 0.0,
    status: "healthy",
    ip: "10.0.20.11",
    load: "65%",
    latency: "12 ms",
  },
  {
    id: "comp-02",
    name: "ReAct SOAR Loop Daemon",
    tier: "compute",
    type: "Agent Orchestrator",
    x: -0.9,
    y: 0,
    z: 0.0,
    status: "healthy",
    ip: "10.0.20.12",
    load: "52%",
    latency: "8 ms",
  },
  {
    id: "comp-03",
    name: "Kafka Telemetry Ingest",
    tier: "compute",
    type: "Event Stream",
    x: 0.9,
    y: 0,
    z: 0.0,
    status: "warning",
    ip: "10.0.20.14",
    load: "81%",
    latency: "18 ms",
  },
  {
    id: "comp-04",
    name: "Sigma Rule Matcher 01",
    tier: "compute",
    type: "Rule Engine",
    x: 2.6,
    y: 0,
    z: 0.0,
    status: "healthy",
    ip: "10.0.20.18",
    load: "40%",
    latency: "5 ms",
  },

  // TIER 3: DATA VAULT & OT/SCADA (Z = -1.6)
  {
    id: "data-01",
    name: "PostgreSQL Event Vault",
    tier: "data_ot",
    type: "Primary DB",
    x: -2.2,
    y: -1.2,
    z: -1.6,
    status: "healthy",
    ip: "10.0.30.2",
    load: "58%",
    latency: "2.1 ms",
  },
  {
    id: "data-02",
    name: "Redis Ring Buffer",
    tier: "data_ot",
    type: "In-Memory Ring",
    x: -0.7,
    y: -1.2,
    z: -1.6,
    status: "healthy",
    ip: "10.0.30.5",
    load: "31%",
    latency: "0.8 ms",
  },
  {
    id: "data-03",
    name: "SCADA Substation PLC-01",
    tier: "data_ot",
    type: "Modbus Controller",
    x: 0.7,
    y: -1.2,
    z: -1.6,
    status: "anomalous",
    ip: "172.16.4.21",
    load: "89%",
    latency: "34 ms",
  },
  {
    id: "data-04",
    name: "Axis Perimeter CCTV NVR",
    tier: "data_ot",
    type: "Video Analytics",
    x: 2.2,
    y: -1.2,
    z: -1.6,
    status: "healthy",
    ip: "172.16.4.55",
    load: "48%",
    latency: "11 ms",
  },
];

const TOPOLOGY_LINKS = [
  { from: "edge-01", to: "comp-01" },
  { from: "edge-02", to: "comp-02" },
  { from: "edge-02", to: "comp-03" },
  { from: "edge-03", to: "comp-04" },
  { from: "comp-01", to: "data-01" },
  { from: "comp-02", to: "data-02" },
  { from: "comp-03", to: "data-03" },
  { from: "comp-04", to: "data-04" },
];

export const Aegis3DSpatialTopology: React.FC<{
  height?: string;
  className?: string;
}> = ({ height = "520px", className = "" }) => {
  const containerRef = useRef<HTMLDivElement>(null);
  const animFrameIdRef = useRef<number | null>(null);
  const [selectedNode, setSelectedNode] = useState<TopologyNode3D | null>(
    TOPOLOGY_NODES[1],
  );

  useEffect(() => {
    const container = containerRef.current;
    if (!container) return;

    // 1. SCENE
    const scene = new THREE.Scene();
    scene.fog = new THREE.FogExp2(0x030712, 0.035);

    const w = container.clientWidth || 800;
    const h = container.clientHeight || 520;
    const camera = new THREE.PerspectiveCamera(45, w / h, 0.1, 100);
    camera.position.set(0, 3.2, 7.5);
    camera.lookAt(0, 0, 0);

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
    const ambient = new THREE.AmbientLight(0xffffff, 0.6);
    scene.add(ambient);

    const dirLight = new THREE.DirectionalLight(0x06b6d4, 1.8);
    dirLight.position.set(6, 6, 6);
    scene.add(dirLight);

    // 4. SPATIAL TIERS MESH GROUP
    const worldGroup = new THREE.Group();
    scene.add(worldGroup);

    // 4a. 3 GLASS HORIZONTAL TIER PLANES
    const tierPlanes = [
      { z: 1.6, color: 0x38bdf8, label: "Edge Ingress" },
      { z: 0.0, color: 0x818cf8, label: "Compute Mesh" },
      { z: -1.6, color: 0x34d399, label: "Data & SCADA" },
    ];

    tierPlanes.forEach((t) => {
      const planeGeo = new THREE.PlaneGeometry(6.5, 3.2);
      const planeMat = new THREE.MeshBasicMaterial({
        color: t.color,
        transparent: true,
        opacity: 0.04,
        side: THREE.DoubleSide,
      });
      const plane = new THREE.Mesh(planeGeo, planeMat);
      plane.rotation.x = -Math.PI / 2.3;
      plane.position.set(0, t.z * 0.8, t.z);
      worldGroup.add(plane);

      // Grid outline on plane
      const wire = new THREE.LineSegments(
        new THREE.WireframeGeometry(planeGeo),
        new THREE.LineBasicMaterial({
          color: t.color,
          transparent: true,
          opacity: 0.12,
        }),
      );
      wire.rotation.copy(plane.rotation);
      wire.position.copy(plane.position);
      worldGroup.add(wire);
    });

    // 4b. 3D NODES
    const nodeMeshes: { mesh: THREE.Mesh; data: TopologyNode3D }[] = [];
    const nodeMap = new Map<string, THREE.Vector3>();

    TOPOLOGY_NODES.forEach((n) => {
      const pos = new THREE.Vector3(n.x, n.y * 0.9, n.z);
      nodeMap.set(n.id, pos);

      // Node geometry
      const isAnom = n.status === "anomalous";
      const isWarn = n.status === "warning";
      const color = isAnom ? 0xef4444 : isWarn ? 0xf59e0b : 0x10b981;

      const nodeGeo = new THREE.CylinderGeometry(0.2, 0.2, 0.28, 6);
      const nodeMat = new THREE.MeshStandardMaterial({
        color,
        emissive: color,
        emissiveIntensity: 0.9,
        roughness: 0.3,
        metalness: 0.8,
      });
      const mesh = new THREE.Mesh(nodeGeo, nodeMat);
      mesh.position.copy(pos);
      mesh.rotation.y = Math.PI / 6;
      worldGroup.add(mesh);

      // Outer bounding ring
      const ringGeo = new THREE.RingGeometry(0.26, 0.3, 16);
      const ringMat = new THREE.MeshBasicMaterial({
        color,
        transparent: true,
        opacity: 0.6,
        side: THREE.DoubleSide,
      });
      const ring = new THREE.Mesh(ringGeo, ringMat);
      ring.position.copy(pos);
      ring.rotation.x = Math.PI / 2;
      worldGroup.add(ring);

      nodeMeshes.push({ mesh, data: n });
    });

    // 4c. INTER-NODE 3D DATA CONDUITS WITH TRAVELING PACKETS
    const packets: {
      mesh: THREE.Mesh;
      start: THREE.Vector3;
      end: THREE.Vector3;
      progress: number;
    }[] = [];

    TOPOLOGY_LINKS.forEach((link) => {
      const start = nodeMap.get(link.from);
      const end = nodeMap.get(link.to);
      if (!start || !end) return;

      const lineGeo = new THREE.BufferGeometry().setFromPoints([start, end]);
      const lineMat = new THREE.LineBasicMaterial({
        color: 0x38bdf8,
        transparent: true,
        opacity: 0.25,
      });
      const line = new THREE.Line(lineGeo, lineMat);
      worldGroup.add(line);

      // Data Packet Mesh
      const pGeo = new THREE.SphereGeometry(0.04, 8, 8);
      const pMat = new THREE.MeshBasicMaterial({ color: 0x38bdf8 });
      const pMesh = new THREE.Mesh(pGeo, pMat);
      worldGroup.add(pMesh);

      packets.push({
        mesh: pMesh,
        start,
        end,
        progress: Math.random(),
      });
    });

    // 5. INTERACTION & RAYCASTING
    const raycaster = new THREE.Raycaster();
    const mouse = new THREE.Vector2();

    let isDragging = false;
    let prevX = 0;
    let prevY = 0;
    let rotY = 0;
    let rotX = 0;

    const onPointerDown = (e: PointerEvent) => {
      isDragging = true;
      prevX = e.clientX;
      prevY = e.clientY;

      // Raycast click
      const rect = container.getBoundingClientRect();
      mouse.x = ((e.clientX - rect.left) / rect.width) * 2 - 1;
      mouse.y = -(((e.clientY - rect.top) / rect.height) * 2 - 1);
      raycaster.setFromCamera(mouse, camera);

      const intersects = raycaster.intersectObjects(
        nodeMeshes.map((m) => m.mesh),
      );
      if (intersects.length > 0) {
        const hit = nodeMeshes.find((m) => m.mesh === intersects[0].object);
        if (hit) setSelectedNode(hit.data);
      }
    };

    const onPointerMove = (e: PointerEvent) => {
      if (!isDragging) return;
      const dx = e.clientX - prevX;
      const dy = e.clientY - prevY;
      rotY += dx * 0.006;
      rotX += dy * 0.006;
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

      // Damped rotation
      worldGroup.rotation.y += (rotY - worldGroup.rotation.y) * 0.08;
      worldGroup.rotation.x += (rotX - worldGroup.rotation.x) * 0.08;

      if (!isDragging) {
        rotY += 0.001;
      }

      // Animate packets
      packets.forEach((pkt) => {
        pkt.progress = (pkt.progress + 0.008) % 1;
        pkt.mesh.position.lerpVectors(pkt.start, pkt.end, pkt.progress);
      });

      // Animate node breathing
      nodeMeshes.forEach((item, idx) => {
        const isAnom = item.data.status === "anomalous";
        const speed = isAnom ? 10 : 3;
        const scale =
          1 + Math.sin(elapsed * speed + idx) * (isAnom ? 0.12 : 0.04);
        item.mesh.scale.set(scale, scale, scale);
      });

      renderer.render(scene, camera);
    };

    animate();

    const onResize = () => {
      if (!container) return;
      camera.aspect = container.clientWidth / container.clientHeight;
      camera.updateProjectionMatrix();
      renderer.setSize(container.clientWidth, container.clientHeight);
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
  }, []);

  return (
    <div
      className={`relative w-full rounded-2xl overflow-hidden bg-gradient-to-b from-[#030712] via-[#050b18] to-[#030712] border border-white/10 shadow-[0_20px_50px_rgba(0,0,0,0.8)] ${className}`}
      style={{ height }}
    >
      <div
        ref={containerRef}
        className="w-full h-full cursor-grab active:cursor-grabbing select-none"
      />

      {/* Top HUD */}
      <div className="absolute top-4 left-4 right-4 flex items-center justify-between pointer-events-none text-xs font-mono">
        <div className="flex items-center gap-2.5 px-3 py-1.5 rounded-lg bg-black/70 backdrop-blur-md border border-white/10">
          <Layers className="w-4 h-4 text-indigo-400" />
          <span className="font-bold text-white tracking-wide">
            3D SPATIAL TIER TOPOLOGY
          </span>
          <span className="text-gray-500">|</span>
          <span className="text-gray-300">11 INFRASTRUCTURE & SCADA NODES</span>
        </div>

        <div className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-black/70 backdrop-blur-md border border-white/10 text-gray-400">
          <span>Click any 3D Node to inspect Blast Radius</span>
        </div>
      </div>

      {/* Selected Node Inspector Flyout */}
      {selectedNode && (
        <div className="absolute bottom-4 left-4 right-4 md:right-auto md:w-96 pointer-events-auto">
          <div className="p-4 rounded-xl bg-black/85 backdrop-blur-xl border border-white/15 shadow-2xl text-xs font-mono">
            <div className="flex items-center justify-between mb-2">
              <span className="text-gray-400 text-[10px] uppercase tracking-wider">
                {selectedNode.tier.replace("_", " & ")} TIER
              </span>
              <span
                className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase ${
                  selectedNode.status === "anomalous"
                    ? "bg-red-500/20 text-red-400 border border-red-500/30"
                    : selectedNode.status === "warning"
                      ? "bg-amber-500/20 text-amber-400 border border-amber-500/30"
                      : "bg-emerald-500/20 text-emerald-400 border border-emerald-500/30"
                }`}
              >
                {selectedNode.status}
              </span>
            </div>

            <div className="text-white text-sm font-bold mb-3 flex items-center gap-2">
              <Server className="w-4 h-4 text-cyan-400" />
              <span>{selectedNode.name}</span>
            </div>

            <div className="grid grid-cols-2 gap-2 text-[11px] mb-3">
              <div className="p-2 rounded bg-white/5 border border-white/5">
                <span className="text-gray-400 block text-[10px]">Type</span>
                <span className="text-gray-200 font-semibold">
                  {selectedNode.type}
                </span>
              </div>
              <div className="p-2 rounded bg-white/5 border border-white/5">
                <span className="text-gray-400 block text-[10px]">
                  IP Address
                </span>
                <span className="text-cyan-300 font-semibold">
                  {selectedNode.ip}
                </span>
              </div>
              <div className="p-2 rounded bg-white/5 border border-white/5">
                <span className="text-gray-400 block text-[10px]">
                  Compute Load
                </span>
                <span className="text-amber-300 font-semibold">
                  {selectedNode.load}
                </span>
              </div>
              <div className="p-2 rounded bg-white/5 border border-white/5">
                <span className="text-gray-400 block text-[10px]">Latency</span>
                <span className="text-emerald-300 font-semibold">
                  {selectedNode.latency}
                </span>
              </div>
            </div>

            <button
              onClick={() =>
                alert(`Isolating ${selectedNode.name} at network boundary...`)
              }
              className="w-full py-1.5 rounded-lg bg-red-600/30 hover:bg-red-600/50 text-red-300 border border-red-500/40 text-[11px] font-bold transition-all"
            >
              Simulate Autonomous 3D Isolation
            </button>
          </div>
        </div>
      )}
    </div>
  );
};
