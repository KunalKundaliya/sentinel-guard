/**
 * SHADOWWATCH — Cinematic 3D Security Environment (Three.js)
 * Procedural watchtower sanctuary, vermilion moon, stepped threshold,
 * atmospheric fog, drifting threat particles, interactive lighting,
 * scroll-driven camera fly-through, and reduced-motion accessibility.
 */

const canvas = document.getElementById('sw-webgl-canvas');

const pulseWaves = [];
let reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
let resumeRender = null;

window.ShadowWatch3D = {
    pulse(severity = 'info') {
        pulseWaves.push({
            severity,
            startedAt: performance.now(),
        });
        resumeRender?.();
    },
    setReducedMotion(flag) {
        reducedMotion = Boolean(flag);
        resumeRender?.();
    },
};

function renderFallbackCanvas() {
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;
    const draw = () => {
        canvas.width = window.innerWidth;
        canvas.height = window.innerHeight;
        const grad = ctx.createRadialGradient(
            canvas.width * 0.72, canvas.height * 0.2, 20,
            canvas.width * 0.5, canvas.height * 0.5, Math.max(canvas.width, canvas.height) * 0.85
        );
        grad.addColorStop(0, 'rgba(217, 65, 52, 0.28)');
        grad.addColorStop(0.28, 'rgba(15, 23, 38, 0.92)');
        grad.addColorStop(1, '#05080e');
        ctx.fillStyle = grad;
        ctx.fillRect(0, 0, canvas.width, canvas.height);
    };
    draw();
    window.addEventListener('resize', draw);
}

async function initScene() {
    if (!canvas) return;

    try {
        const THREE = await import('https://cdn.jsdelivr.net/npm/three@0.170.0/build/three.module.js');

        const renderer = new THREE.WebGLRenderer({
            canvas,
            antialias: true,
            alpha: false,
            powerPreference: 'high-performance',
        });
        renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, window.innerWidth < 700 ? 1.25 : 1.75));
        renderer.setSize(window.innerWidth, window.innerHeight);
        renderer.toneMapping = THREE.ACESFilmicToneMapping;
        renderer.toneMappingExposure = 1.05;

        const scene = new THREE.Scene();
        scene.background = new THREE.Color(0x060911);
        scene.fog = new THREE.FogExp2(0x060911, 0.048);

        const camera = new THREE.PerspectiveCamera(46, window.innerWidth / window.innerHeight, 0.1, 160);
        camera.position.set(0, 2.35, 14.2);

        // --- Ambient & Directional Moonlight ---
        const ambient = new THREE.AmbientLight(0x1f2d47, 1.35);
        scene.add(ambient);

        const moonLight = new THREE.DirectionalLight(0xe2584a, 1.6);
        moonLight.position.set(8, 12, -16);
        scene.add(moonLight);

        const rimLight = new THREE.DirectionalLight(0x38bdf8, 0.55);
        rimLight.position.set(-10, 6, 8);
        scene.add(rimLight);

        // Interactive pointer-driven lantern light
        const pointerLight = new THREE.PointLight(0xff7849, 4.2, 16, 1.8);
        pointerLight.position.set(0, 2.5, 8);
        scene.add(pointerLight);

        // --- Vermilion Sentinel Moon ---
        const moonGroup = new THREE.Group();
        moonGroup.position.set(4.6, 5.2, -18);

        const moonGeo = new THREE.SphereGeometry(2.65, 40, 40);
        const moonMat = new THREE.MeshBasicMaterial({ color: 0xc94238 });
        const moonMesh = new THREE.Mesh(moonGeo, moonMat);
        moonGroup.add(moonMesh);

        const haloGeo = new THREE.RingGeometry(2.75, 4.4, 48);
        const haloMat = new THREE.MeshBasicMaterial({
            color: 0xd9463e,
            transparent: true,
            opacity: 0.14,
            side: THREE.DoubleSide,
        });
        const haloMesh = new THREE.Mesh(haloGeo, haloMat);
        moonGroup.add(haloMesh);
        scene.add(moonGroup);

        // --- Materials ---
        const obsidianMat = new THREE.MeshStandardMaterial({
            color: 0x0e141f,
            roughness: 0.85,
            metalness: 0.25,
        });
        const slateMat = new THREE.MeshStandardMaterial({
            color: 0x161f2e,
            roughness: 0.78,
            metalness: 0.3,
        });
        const vermilionMat = new THREE.MeshStandardMaterial({
            color: 0xb9352c,
            emissive: 0x5c1410,
            emissiveIntensity: 0.7,
            roughness: 0.45,
            metalness: 0.35,
        });
        const lanternGlowMat = new THREE.MeshBasicMaterial({ color: 0xf6ad55 });

        // --- Ground & Stepped Threshold Approach ---
        const ground = new THREE.Mesh(new THREE.PlaneGeometry(90, 90), obsidianMat);
        ground.rotation.x = -Math.PI / 2;
        ground.position.y = -0.3;
        scene.add(ground);

        for (let i = 0; i < 14; i++) {
            const step = new THREE.Mesh(new THREE.BoxGeometry(5.8 - i * 0.08, 0.16, 0.9), slateMat);
            step.position.set(0, -0.2 + i * 0.12, 8.5 - i * 0.82);
            scene.add(step);
        }

        // --- Cyber-Torii Threshold Gate ---
        const gateGroup = new THREE.Group();
        gateGroup.position.set(0, 0.9, 1.8);

        const pillarGeo = new THREE.CylinderGeometry(0.17, 0.21, 4.2, 16);
        const leftPillar = new THREE.Mesh(pillarGeo, vermilionMat);
        leftPillar.position.set(-2.2, 1.3, 0);
        const rightPillar = new THREE.Mesh(pillarGeo, vermilionMat);
        rightPillar.position.set(2.2, 1.3, 0);
        gateGroup.add(leftPillar, rightPillar);

        const topBeam = new THREE.Mesh(new THREE.BoxGeometry(6.4, 0.24, 0.42), vermilionMat);
        topBeam.position.set(0, 3.35, 0);
        const subBeam = new THREE.Mesh(new THREE.BoxGeometry(5.1, 0.15, 0.28), slateMat);
        subBeam.position.set(0, 2.75, 0);
        const centerStrut = new THREE.Mesh(new THREE.BoxGeometry(0.22, 0.55, 0.26), vermilionMat);
        centerStrut.position.set(0, 3.05, 0);
        gateGroup.add(topBeam, subBeam, centerStrut);

        scene.add(gateGroup);

        // --- Procedural Watchtower Sanctuary Silhouette ---
        const towerGroup = new THREE.Group();
        towerGroup.position.set(0, 1.3, -6.4);

        const tiers = [
            { w: 7.4, h: 1.8, d: 5.2, y: 0.7 },
            { w: 5.6, h: 1.6, d: 4.0, y: 2.5 },
            { w: 3.8, h: 1.4, d: 3.0, y: 4.1 },
        ];

        tiers.forEach((tier, idx) => {
            const body = new THREE.Mesh(new THREE.BoxGeometry(tier.w, tier.h, tier.d), slateMat);
            body.position.y = tier.y;
            towerGroup.add(body);

            // Eaves roof overhang
            const roof = new THREE.Mesh(new THREE.BoxGeometry(tier.w + 1.4, 0.22, tier.d + 1.2), obsidianMat);
            roof.position.y = tier.y + tier.h * 0.5 + 0.1;
            towerGroup.add(roof);

            // Warm sentinel window nodes
            const winCount = 3 - idx + 2;
            for (let w = 0; w < winCount; w++) {
                const win = new THREE.Mesh(new THREE.BoxGeometry(0.42, 0.26, 0.08), lanternGlowMat);
                const xOffset = (w - (winCount - 1) / 2) * 0.95;
                win.position.set(xOffset, tier.y + 0.08, tier.d * 0.5 + 0.02);
                towerGroup.add(win);
            }
        });

        const spire = new THREE.Mesh(new THREE.ConeGeometry(0.35, 1.4, 8), vermilionMat);
        spire.position.y = 5.6;
        towerGroup.add(spire);

        const towerBeacon = new THREE.PointLight(0xf6ad55, 3.2, 14, 1.5);
        towerBeacon.position.set(0, 2.2, 3.2);
        towerGroup.add(towerBeacon);

        scene.add(towerGroup);

        // --- Flanking Guard Lanterns ---
        [-2.9, 2.9].forEach((x) => {
            [6.4, 3.4].forEach((z, idx) => {
                const post = new THREE.Mesh(new THREE.BoxGeometry(0.22, 1.1, 0.22), obsidianMat);
                post.position.set(x, 0.35 + idx * 0.25, z);
                const lamp = new THREE.Mesh(new THREE.BoxGeometry(0.26, 0.28, 0.26), lanternGlowMat);
                lamp.position.set(x, 0.98 + idx * 0.25, z);
                scene.add(post, lamp);

                const pLight = new THREE.PointLight(0xffa94d, 1.4, 6.5, 2);
                pLight.position.copy(lamp.position);
                scene.add(pLight);
            });
        });

        // --- Threat Pulse Ring (expands on live SSE events/alerts) ---
        const pulseRingGeo = new THREE.RingGeometry(0.4, 0.52, 48);
        const pulseRingMat = new THREE.MeshBasicMaterial({
            color: 0xe2493f,
            transparent: true,
            opacity: 0.0,
            side: THREE.DoubleSide,
        });
        const pulseRing = new THREE.Mesh(pulseRingGeo, pulseRingMat);
        pulseRing.rotation.x = -Math.PI / 2;
        pulseRing.position.set(0, 0.2, 2.0);
        scene.add(pulseRing);

        // --- Floating Threat & Telemetry Particles ---
        const particleCount = reducedMotion ? 0 : (window.innerWidth < 700 ? 110 : 260);
        const positions = new Float32Array(particleCount * 3);
        const colors = new Float32Array(particleCount * 3);
        const speeds = new Float32Array(particleCount);

        const vermilionColor = new THREE.Color(0xe6493e);
        const iceColor = new THREE.Color(0x56ccf2);
        const emberColor = new THREE.Color(0xf6ad55);

        for (let i = 0; i < particleCount; i++) {
            positions[i * 3] = (Math.random() - 0.5) * 26;
            positions[i * 3 + 1] = Math.random() * 11 - 0.2;
            positions[i * 3 + 2] = (Math.random() - 0.5) * 32;
            speeds[i] = 0.004 + Math.random() * 0.012;

            const roll = Math.random();
            const c = roll < 0.45 ? vermilionColor : (roll < 0.78 ? iceColor : emberColor);
            colors[i * 3] = c.r;
            colors[i * 3 + 1] = c.g;
            colors[i * 3 + 2] = c.b;
        }

        const particleGeo = new THREE.BufferGeometry();
        particleGeo.setAttribute('position', new THREE.BufferAttribute(positions, 3));
        particleGeo.setAttribute('color', new THREE.BufferAttribute(colors, 3));

        const particleMat = new THREE.PointsMaterial({
            size: 0.085,
            vertexColors: true,
            transparent: true,
            opacity: 0.85,
            blending: THREE.AdditiveBlending,
            depthWrite: false,
        });

        const particles = new THREE.Points(particleGeo, particleMat);
        scene.add(particles);

        // --- Pointer & Scroll State ---
        let targetPointerX = 0;
        let targetPointerY = 0;
        let smoothPointerX = 0;
        let smoothPointerY = 0;
        let scrollProgress = 0;

        window.addEventListener('pointermove', (e) => {
            targetPointerX = (e.clientX / window.innerWidth) * 2 - 1;
            targetPointerY = -((e.clientY / window.innerHeight) * 2 - 1);
        }, { passive: true });

        const updateScroll = () => {
            const maxScroll = Math.max(1, document.documentElement.scrollHeight - window.innerHeight);
            scrollProgress = Math.min(1, Math.max(0, window.scrollY / maxScroll));
        };
        window.addEventListener('scroll', updateScroll, { passive: true });
        updateScroll();

        window.addEventListener('resize', () => {
            camera.aspect = window.innerWidth / window.innerHeight;
            camera.updateProjectionMatrix();
            renderer.setSize(window.innerWidth, window.innerHeight);
            renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, window.innerWidth < 700 ? 1.25 : 1.75));
            resumeRender?.();
        });

        // --- Animation Loop ---
        const clock = new THREE.Clock();
        let animationFrameId = null;

        function animate() {
            animationFrameId = null;
            if (document.hidden) return;

            const elapsed = clock.getElapsedTime();
            const now = performance.now();
            while (pulseWaves.length > 0 && now - pulseWaves[0].startedAt > 1400) {
                pulseWaves.shift();
            }
            if (reducedMotion && pulseWaves.length === 0) {
                renderer.render(scene, camera);
                return;
            }
            animationFrameId = requestAnimationFrame(animate);

            const lerpRate = reducedMotion ? 0.25 : 0.055;
            smoothPointerX += (targetPointerX - smoothPointerX) * lerpRate;
            smoothPointerY += (targetPointerY - smoothPointerY) * lerpRate;

            // Smooth camera movement along stepped approach as user scrolls
            const targetCamZ = reducedMotion ? 14.0 : (14.2 - scrollProgress * 8.4);
            const targetCamY = reducedMotion ? 2.35 : (2.35 + scrollProgress * 1.45 + Math.sin(elapsed * 0.4) * 0.06);
            const targetCamX = reducedMotion ? 0 : smoothPointerX * 0.85;

            camera.position.x += (targetCamX - camera.position.x) * 0.05;
            camera.position.y += (targetCamY - camera.position.y) * 0.05;
            camera.position.z += (targetCamZ - camera.position.z) * 0.06;

            camera.lookAt(
                reducedMotion ? 0 : smoothPointerX * 0.4,
                1.85 + scrollProgress * 0.7 + (reducedMotion ? 0 : smoothPointerY * 0.25),
                -4.5
            );

            // Interactive pointer light
            pointerLight.position.x = smoothPointerX * 5.2;
            pointerLight.position.y = 2.2 + smoothPointerY * 1.8;
            pointerLight.position.z = camera.position.z - 4.2;

            // Subtle moon glow breathing
            if (!reducedMotion) {
                haloMesh.scale.setScalar(1 + Math.sin(elapsed * 0.9) * 0.035);
            }

            // Drift threat particles gently
            if (!reducedMotion) {
                const posAttr = particleGeo.getAttribute('position');
                for (let i = 0; i < particleCount; i++) {
                    let y = posAttr.getY(i) + speeds[i];
                    let x = posAttr.getX(i) + Math.sin(elapsed * 0.5 + i) * 0.0025;
                    if (y > 10.8) {
                        y = -0.2;
                    }
                    posAttr.setY(i, y);
                    posAttr.setX(i, x);
                }
                posAttr.needsUpdate = true;
            }

            // Handle live SSE pulse shockwave
            if (pulseWaves.length > 0 && !reducedMotion) {
                const active = pulseWaves[pulseWaves.length - 1];
                const t = (now - active.startedAt) / 1400;
                const isHigh = active.severity === 'critical' || active.severity === 'high';
                pulseRingMat.color.setHex(isHigh ? 0xf43f5e : 0x38bdf8);
                pulseRingMat.opacity = (1 - t) * 0.65;
                pulseRing.scale.setScalar(1 + t * 11);
                pointerLight.intensity = 4.2 + (1 - t) * 3.5;
            } else {
                pulseRingMat.opacity = 0;
                pointerLight.intensity = 4.2;
            }

            renderer.render(scene, camera);
        }

        resumeRender = () => {
            if (!document.hidden && animationFrameId === null) animate();
        };
        document.addEventListener('visibilitychange', () => {
            if (document.hidden && animationFrameId !== null) {
                cancelAnimationFrame(animationFrameId);
                animationFrameId = null;
            } else {
                resumeRender?.();
            }
        });
        animate();
    } catch (err) {
        console.warn('[SHADOWWATCH 3D] Falling back to 2D atmospheric backdrop:', err);
        renderFallbackCanvas();
    }
}

initScene();
