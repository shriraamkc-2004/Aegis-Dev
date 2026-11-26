import React, { useEffect, useRef } from "react";
import * as THREE from "three";

interface Aegis3DAmbientBackgroundProps {
  intensity?: "subtle" | "active" | "alert";
  className?: string;
}

export const Aegis3DAmbientBackground: React.FC<
  Aegis3DAmbientBackgroundProps
> = ({ intensity = "subtle", className = "" }) => {
  const containerRef = useRef<HTMLDivElement>(null);
  const animFrameIdRef = useRef<number | null>(null);

  useEffect(() => {
    const container = containerRef.current;
    if (!container) return;

    // 1. SCENE & CAMERA
    const scene = new THREE.Scene();
    scene.fog = new THREE.FogExp2(0x030712, 0.04);

    const w = container.clientWidth || window.innerWidth;
    const h = container.clientHeight || window.innerHeight;
    const camera = new THREE.PerspectiveCamera(60, w / h, 0.1, 100);
    camera.position.set(0, 3, 10);
    camera.lookAt(0, 0, 0);

    // 2. RENDERER
    const renderer = new THREE.WebGLRenderer({
      antialias: true,
      alpha: true,
      powerPreference: "low-power",
    });
    renderer.setSize(w, h);
    renderer.setPixelRatio(Math.min(window.devicePixelRatio, 1.5));
    renderer.setClearColor(0x000000, 0);
    container.innerHTML = "";
    container.appendChild(renderer.domElement);

    // 3. PERSPECTIVE CYBER GRID FLOOR (Wireframe terrain plane)
    const gridHelper = new THREE.GridHelper(60, 40, 0x06b6d4, 0x1e293b);
    gridHelper.position.y = -2.5;
    (gridHelper.material as THREE.Material).transparent = true;
    (gridHelper.material as THREE.Material).opacity = 0.18;
    scene.add(gridHelper);

    // 4. FLOATING TELEMETRY STARFIELD / PARTICLES
    const particleCount = 450;
    const geometry = new THREE.BufferGeometry();
    const positions = new Float32Array(particleCount * 3);
    const colors = new Float32Array(particleCount * 3);

    for (let i = 0; i < particleCount; i++) {
      positions[i * 3] = (Math.random() - 0.5) * 40;
      positions[i * 3 + 1] = Math.random() * 20 - 4;
      positions[i * 3 + 2] = (Math.random() - 0.5) * 40;

      // Colors: cyan, emerald, purple accents
      const rChoice = Math.random();
      if (rChoice < 0.6) {
        // Cyan
        colors[i * 3] = 0.05;
        colors[i * 3 + 1] = 0.7;
        colors[i * 3 + 2] = 0.9;
      } else if (rChoice < 0.85) {
        // Emerald
        colors[i * 3] = 0.1;
        colors[i * 3 + 1] = 0.8;
        colors[i * 3 + 2] = 0.4;
      } else {
        // Crimson alert spark
        colors[i * 3] = 0.9;
        colors[i * 3 + 1] = 0.2;
        colors[i * 3 + 2] = 0.3;
      }
    }

    geometry.setAttribute("position", new THREE.BufferAttribute(positions, 3));
    geometry.setAttribute("color", new THREE.BufferAttribute(colors, 3));

    const pMaterial = new THREE.PointsMaterial({
      size: 0.08,
      vertexColors: true,
      transparent: true,
      opacity: 0.65,
      blending: THREE.AdditiveBlending,
    });

    const particles = new THREE.Points(geometry, pMaterial);
    scene.add(particles);

    // 5. FLOATING WIREFRAME HEDRON NODES
    const polyGroup = new THREE.Group();
    scene.add(polyGroup);

    const polyGeo = new THREE.OctahedronGeometry(0.8, 0);
    const polyMat = new THREE.MeshBasicMaterial({
      color: 0x38bdf8,
      wireframe: true,
      transparent: true,
      opacity: 0.15,
    });

    const polys: {
      mesh: THREE.Mesh;
      rotSpeedX: number;
      rotSpeedY: number;
      initY: number;
    }[] = [];
    for (let i = 0; i < 5; i++) {
      const mesh = new THREE.Mesh(polyGeo, polyMat);
      mesh.position.set(
        (Math.random() - 0.5) * 22,
        Math.random() * 8 - 1,
        (Math.random() - 0.5) * 16 - 5,
      );
      polyGroup.add(mesh);
      polys.push({
        mesh,
        rotSpeedX: 0.005 + Math.random() * 0.008,
        rotSpeedY: 0.005 + Math.random() * 0.008,
        initY: mesh.position.y,
      });
    }

    // MOUSE PARALLAX TRACKING
    let mouseX = 0;
    let mouseY = 0;
    const onMouseMove = (e: MouseEvent) => {
      mouseX = (e.clientX / window.innerWidth) * 2 - 1;
      mouseY = -(e.clientY / window.innerHeight) * 2 + 1;
    };
    window.addEventListener("mousemove", onMouseMove);

    // ANIMATION LOOP
    const clock = new THREE.Clock();

    const animate = () => {
      animFrameIdRef.current = requestAnimationFrame(animate);
      const elapsed = clock.getElapsedTime();

      // Smooth camera parallax
      camera.position.x += (mouseX * 1.5 - camera.position.x) * 0.02;
      camera.position.y += (mouseY * 0.8 + 2.5 - camera.position.y) * 0.02;
      camera.lookAt(0, 0, 0);

      // Grid slow forward drift
      gridHelper.position.z = (elapsed * 0.8) % 1.5;

      // Gentle particle float
      particles.rotation.y = elapsed * 0.02;

      // Animate floating hedrons
      polys.forEach((p, idx) => {
        p.mesh.rotation.x += p.rotSpeedX;
        p.mesh.rotation.y += p.rotSpeedY;
        p.mesh.position.y = p.initY + Math.sin(elapsed * 0.8 + idx) * 0.3;
      });

      renderer.render(scene, camera);
    };

    animate();

    // RESIZE OBSERVER
    const handleResize = () => {
      if (!container) return;
      const newW = container.clientWidth || window.innerWidth;
      const newH = container.clientHeight || window.innerHeight;
      camera.aspect = newW / newH;
      camera.updateProjectionMatrix();
      renderer.setSize(newW, newH);
    };

    window.addEventListener("resize", handleResize);

    return () => {
      window.removeEventListener("mousemove", onMouseMove);
      window.removeEventListener("resize", handleResize);
      if (animFrameIdRef.current) cancelAnimationFrame(animFrameIdRef.current);
      renderer.dispose();
      scene.clear();
    };
  }, [intensity]);

  return (
    <div
      ref={containerRef}
      className={`fixed inset-0 pointer-events-none z-0 overflow-hidden ${className}`}
      style={{ opacity: intensity === "alert" ? 0.9 : 0.7 }}
    />
  );
};
