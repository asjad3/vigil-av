/* Vigil motion: real-time 3D (Three.js) for the Overview hero, the live scan and the Agent orb.

   Everything here is progressive enhancement. app.js keeps a static fallback in place and only
   hides it once the first 3D frame is on screen, so a missing WebGL context, a failed module load
   or a lost GPU leaves the plain UI exactly as it was.

   Public API (window.VigilMotion):
     mount(el, { kind: 'hero' | 'scan' | 'orb', state })  -> handle | null (no WebGL)
     handle.setState(partial)   handle.destroy()
     setState(partial)          applies to the mounted instance
     stats()                    { fps, cpuMs, kind, particles, dpr } for diagnostics

   One WebGLRenderer, one Scene and one Camera are shared by every screen; only one screen is
   mounted at a time. The canvas moves into whichever element is mounted, the previous instance's
   geometry, materials and textures are disposed, and the renderer itself is released (context
   loss) after a short idle period. The loop runs only while the element is on screen, and the
   document is visible (WKWebView reports hidden when the window is occluded or minimised);
   prefers-reduced-motion renders single static frames. */
import * as THREE from './vendor/three.module.min.js';
import { RoomEnvironment } from './vendor/RoomEnvironment.js';

const DPR_CAP = 2;
const IDLE_RELEASE_MS = 30000;

const clamp = (x, a = 0, b = 1) => (x < a ? a : x > b ? b : x);
const lerp = (a, b, t) => a + (b - a) * t;
const smooth = (t) => t * t * (3 - 2 * t);
const easeOutCubic = (t) => 1 - Math.pow(1 - t, 3);
const easeInOutCubic = (t) => (t < 0.5 ? 4 * t * t * t : 1 - Math.pow(-2 * t + 2, 3) / 2);
const rnd = Math.random;
const TAU = Math.PI * 2;

const mqDark = window.matchMedia('(prefers-color-scheme: dark)');
const mqReduce = window.matchMedia('(prefers-reduced-motion: reduce)');

/* The colour the page paints behind the canvas (the glass refracts it, so it must match). */
function pageColor() {
  const v = getComputedStyle(document.documentElement).getPropertyValue('--pane-bg').trim();
  try { return new THREE.Color(v || (mqDark.matches ? '#1E1E1E' : '#F5F5F5')); }
  catch (e) { return new THREE.Color(mqDark.matches ? '#1E1E1E' : '#F5F5F5'); }
}

/* ───────── Palettes ───────── */
const PAL_SRC = {
  /* cool blue to teal */
  protected: { a: '#2f7dff', b: '#1fd6c4', tint: '#7cc4ff', glow: 1.0, halo: 0.55, irid: 0.5, env: 1.0, pulse: 0 },
  /* warm amber, breathing */
  attention: { a: '#ffa21a', b: '#ff6a2e', tint: '#ffbf70', glow: 1.0, halo: 0.55, irid: 0.35, env: 1.0, pulse: 1 },
  /* desaturated, dim, no glow */
  off: { a: '#8a909a', b: '#737a85', tint: '#cfd4da', glow: 0.1, halo: 0.0, irid: 0.1, env: 0.7, pulse: 0 },
  /* scan result colours */
  clean: { a: '#2fd158', b: '#22cfb0', tint: '#8fe6a8', glow: 1.0, halo: 0.55, irid: 0.5, env: 1.0, pulse: 0 },
  danger: { a: '#ff453a', b: '#ff7a5c', tint: '#ffa79e', glow: 1.15, halo: 0.7, irid: 0.3, env: 1.0, pulse: 0 },
};
const PAL = {};
for (const k of Object.keys(PAL_SRC)) {
  const s = PAL_SRC[k];
  PAL[k] = { a: new THREE.Color(s.a), b: new THREE.Color(s.b), tint: new THREE.Color(s.tint), glow: s.glow, halo: s.halo, irid: s.irid, env: s.env, pulse: s.pulse };
}
PAL.scan = PAL.protected;
PAL.threat = PAL.attention;

const clonePal = (p) => ({ a: p.a.clone(), b: p.b.clone(), tint: p.tint.clone(), glow: p.glow, halo: p.halo, irid: p.irid, env: p.env, pulse: p.pulse });

/* Eased cross-fade between named palettes (default 600ms). */
class Palette {
  constructor(name) { this.name = name; this.cur = clonePal(PAL[name]); this.from = null; this.to = null; this.t = 1; this.dur = 0.6; }
  set(name, dur = 0.6) {
    if (name === this.name || !PAL[name]) return;
    this.name = name; this.from = clonePal(this.cur); this.to = PAL[name]; this.t = 0; this.dur = Math.max(dur, 1e-3);
  }
  step(dt) {
    if (this.t >= 1 || !this.to) return;
    this.t = Math.min(1, this.t + dt / this.dur);
    const k = easeInOutCubic(this.t), f = this.from, o = this.to, c = this.cur;
    c.a.lerpColors(f.a, o.a, k); c.b.lerpColors(f.b, o.b, k); c.tint.lerpColors(f.tint, o.tint, k);
    c.glow = lerp(f.glow, o.glow, k); c.halo = lerp(f.halo, o.halo, k); c.irid = lerp(f.irid, o.irid, k);
    c.env = lerp(f.env, o.env, k); c.pulse = lerp(f.pulse, o.pulse, k);
  }
  snap() { if (this.to) { this.cur = clonePal(this.to); this.t = 1; } }
}

/* ───────── Glass shield geometry ───────── */
/* Right half of the outline as cubic segments [c1x, c1y, c2x, c2y, x, y], from the top centre
   down to the tip; the left half is its mirror image. */
const SHIELD_TOP = [0, 1.04];
const SHIELD_RIGHT = [
  [0.30, 1.03, 0.56, 0.78, 0.84, 0.72],    /* shoulder: soft S from the crown */
  [0.91, 0.72, 0.94, 0.68, 0.94, 0.58],    /* rounded corner */
  [0.94, -0.12, 0.36, -0.76, 0.17, -0.97], /* flank sweeping toward the tip */
  [0.11, -1.04, 0.05, -1.10, 0, -1.10],    /* softly rounded tip */
];
function shieldShape() {
  const s = new THREE.Shape();
  s.moveTo(SHIELD_TOP[0], SHIELD_TOP[1]);
  for (const q of SHIELD_RIGHT) s.bezierCurveTo(q[0], q[1], q[2], q[3], q[4], q[5]);
  for (let i = SHIELD_RIGHT.length - 1; i >= 0; i--) {
    const q = SHIELD_RIGHT[i];
    const st = i > 0 ? SHIELD_RIGHT[i - 1] : [0, 0, 0, 0, SHIELD_TOP[0], SHIELD_TOP[1]];
    s.bezierCurveTo(-q[2], q[3], -q[0], q[1], -st[4], st[5]);
  }
  return s;
}

/* Smooth the extrusion's normals across the bevel (ExtrudeGeometry is faceted), keeping the flat
   front/back caps exactly flat. */
function smoothNormals(geo) {
  const pos = geo.attributes.position, n = pos.count;
  const nor = new Float32Array(n * 3);
  const sums = new Map();
  const keys = new Array(n);
  const key = (i) => Math.round(pos.getX(i) * 2e4) + '_' + Math.round(pos.getY(i) * 2e4) + '_' + Math.round(pos.getZ(i) * 2e4);
  const a = new THREE.Vector3(), b = new THREE.Vector3(), c = new THREE.Vector3(), f = new THREE.Vector3();
  const cap = new Uint8Array(n);
  for (let i = 0; i < n; i += 3) {
    a.fromBufferAttribute(pos, i); b.fromBufferAttribute(pos, i + 1); c.fromBufferAttribute(pos, i + 2);
    f.subVectors(c, b).cross(a.clone().sub(b));
    const len = f.length() || 1;
    const isCap = Math.abs(f.z) / len > 0.9995;
    for (let j = 0; j < 3; j++) {
      const v = i + j;
      if (isCap) { cap[v] = 1; nor[v * 3 + 2] = f.z > 0 ? 1 : -1; continue; }
      const k = (keys[v] = key(v));
      let s = sums.get(k);
      if (!s) { s = [0, 0, 0]; sums.set(k, s); }
      s[0] += f.x; s[1] += f.y; s[2] += f.z;
    }
  }
  for (let v = 0; v < n; v++) {
    if (cap[v]) continue;
    const s = sums.get(keys[v]);
    const l = Math.hypot(s[0], s[1], s[2]) || 1;
    nor[v * 3] = s[0] / l; nor[v * 3 + 1] = s[1] / l; nor[v * 3 + 2] = s[2] / l;
  }
  geo.setAttribute('normal', new THREE.BufferAttribute(nor, 3));
}

function shieldGeometry() {
  const bevelSize = 0.15;
  const geo = new THREE.ExtrudeGeometry(shieldShape(), {
    depth: 0.30,
    bevelEnabled: true,
    bevelThickness: 0.2,
    bevelSize,
    bevelOffset: -bevelSize,          /* the widest contour equals the outline; the caps are inset */
    bevelSegments: 16,
    curveSegments: 44,
  });
  geo.center();
  smoothNormals(geo);
  return geo;
}

function glassMaterial(scale = 1) {
  const m = new THREE.MeshPhysicalMaterial({
    color: 0xffffff,
    metalness: 0,
    roughness: 0.12,
    transmission: 1,
    thickness: 1.15,
    ior: 1.45,
    attenuationColor: new THREE.Color('#7cc4ff'),
    attenuationDistance: 1.7 * scale,
    clearcoat: 1,
    clearcoatRoughness: 0.05,
    iridescence: 0.5,
    iridescenceIOR: 1.3,
    iridescenceThicknessRange: [140, 460],
    specularIntensity: 1,
  });
  m.dispersion = 0.35;
  return m;
}

/* Rendered into the transmission buffer only: the glass refracts it, the page never sees it. */
function transmissionOnly(mesh) {
  mesh.onBeforeRender = (r) => { mesh.material.colorWrite = r.getRenderTarget() !== null; };
}

const GLSL_UV_VERT = 'varying vec2 vUv; void main(){ vUv = uv; gl_Position = projectionMatrix * modelViewMatrix * vec4(position, 1.0); }';

/* What the glass refracts: the page colour with a soft, slowly drifting blue-to-teal light inside it. */
function makeBackdrop(planeSize, shieldScale) {
  const mat = new THREE.ShaderMaterial({
    uniforms: {
      uBase: { value: new THREE.Color() }, uA: { value: new THREE.Color() }, uB: { value: new THREE.Color() },
      uGlow: { value: 1 }, uTime: { value: 0 }, uExposure: { value: 1 }, uDark: { value: 0 },
      uPlane: { value: planeSize }, uS: { value: shieldScale },
    },
    vertexShader: GLSL_UV_VERT,
    fragmentShader: /* glsl */`
      varying vec2 vUv;
      uniform vec3 uBase, uA, uB; uniform float uGlow, uTime, uExposure, uDark, uPlane, uS;
      void main(){
        vec2 p = (vUv - 0.5) * uPlane / uS;               /* shield-space units */
        vec2 q = p - vec2(0.0, 0.08);
        float r = length(q * vec2(0.86, 0.70));
        float body = exp(-r * r * 2.6);
        float hot = exp(-r * r * 5.0);
        float g = clamp(0.5 + 0.5 * ((q.x * 0.62 - q.y * 0.78) / 1.15 + 0.16 * sin(uTime * 0.32 + q.y * 1.3 + q.x * 0.7)), 0.0, 1.0);
        vec3 c = mix(uA, uB, g);
        vec3 col = uBase * uExposure;
        /* a soft diagonal band of light for the bevel to bend */
        float band = exp(-pow((q.x * 0.78 + q.y * 0.62 - 0.55 + 0.22 * sin(uTime * 0.21)) * 2.2, 2.0));
        col += mix(uBase * 0.10, c * 0.22, uGlow) * band;
        float k = clamp(body * 0.86, 0.0, 1.0) * min(uGlow * 1.5, 1.0);
        col = mix(col, c * (0.85 + 0.7 * hot), k);
        col += c * hot * (0.25 + 0.55 * uDark) * uGlow;
        /* depth: a touch darker toward the bottom of the field */
        col *= 1.0 - 0.10 * smoothstep(0.0, 1.3, -q.y) * (1.0 - uDark * 0.5);
        gl_FragColor = vec4(col, 1.0);
        #include <colorspace_fragment>
      }`,
    depthWrite: false, depthTest: false,
  });
  const mesh = new THREE.Mesh(new THREE.PlaneGeometry(1, 1), mat);
  mesh.scale.set(planeSize, planeSize, 1);
  mesh.renderOrder = -10;
  mesh.frustumCulled = false;
  transmissionOnly(mesh);
  return mesh;
}

/* Soft coloured light behind the glass (visible around the silhouette). */
function makeHalo(radius) {
  const mat = new THREE.ShaderMaterial({
    uniforms: { uCol: { value: new THREE.Color() }, uAlpha: { value: 0 } },
    vertexShader: GLSL_UV_VERT,
    fragmentShader: /* glsl */`
      varying vec2 vUv; uniform vec3 uCol; uniform float uAlpha;
      void main(){
        float r = length(vUv - 0.5) * 2.0;
        float a = pow(max(1.0 - r, 0.0), 2.4) * uAlpha;
        /* dither: a faint glow on 8-bit output would otherwise band into rings */
        float n = fract(sin(dot(gl_FragCoord.xy, vec2(12.9898, 78.233))) * 43758.5453);
        a += (n - 0.5) / 255.0 * smoothstep(0.0, 0.006, a);
        gl_FragColor = vec4(uCol, a);
        #include <colorspace_fragment>
      }`,
    transparent: true, depthWrite: false, depthTest: true,
  });
  const mesh = new THREE.Mesh(new THREE.PlaneGeometry(1, 1), mat);
  mesh.scale.set(radius * 2, radius * 2, 1);
  mesh.frustumCulled = false;
  mesh.renderOrder = -1;
  return mesh;
}

/* Critically-damped-ish spring for pointer parallax. */
class Spring {
  constructor(k = 64, c = 13) { this.k = k; this.c = c; this.x = 0; this.v = 0; this.target = 0; }
  step(dt) {
    const h = Math.min(dt, 1 / 30);
    const n = Math.max(1, Math.ceil(h / 0.008)), s = h / n;
    for (let i = 0; i < n; i++) { this.v += ((this.target - this.x) * this.k - this.v * this.c) * s; this.x += this.v * s; }
  }
}

/* ───────── Shared runtime ───────── */
const rt = {
  renderer: null, failed: false, env: null, pmrem: null, releaseTimer: 0,
  scene: new THREE.Scene(), camera: new THREE.PerspectiveCamera(30, 1, 0.1, 4000),
  active: null, raf: 0, last: 0,
  fps: 0, cpuMs: 0, frames: 0,
};

function buildEnvironment() {
  if (rt.env) { rt.env.dispose(); rt.env = null; }
  if (!rt.pmrem) rt.pmrem = new THREE.PMREMGenerator(rt.renderer);
  const room = new RoomEnvironment();
  rt.env = rt.pmrem.fromScene(room, 0.04).texture;
  room.dispose();
  rt.scene.environment = rt.env;
}

function ensureRenderer() {
  if (rt.renderer) return rt.renderer;
  if (rt.failed) return null;
  try {
    const r = new THREE.WebGLRenderer({ antialias: true, alpha: true, premultipliedAlpha: true, powerPreference: 'high-performance' });
    if (!r.getContext()) throw new Error('no WebGL context');
    r.setClearColor(0x000000, 0);
    r.outputColorSpace = THREE.SRGBColorSpace;
    r.toneMapping = THREE.ACESFilmicToneMapping;
    r.toneMappingExposure = 1;
    rt.renderer = r;
    buildEnvironment();
    r.domElement.addEventListener('webglcontextlost', (e) => { e.preventDefault(); });
    r.domElement.addEventListener('webglcontextrestored', () => {
      try { buildEnvironment(); } catch (err) { /* keep going without reflections */ }
      kick();
    });
    return r;
  } catch (e) {
    console.warn('VigilMotion: WebGL unavailable', e && e.message);
    rt.failed = true;
    rt.renderer = null;
    return null;
  }
}

function releaseRenderer() {
  if (!rt.renderer || rt.active) return;
  try {
    if (rt.env) { rt.env.dispose(); rt.env = null; }
    rt.scene.environment = null;
    if (rt.pmrem) { rt.pmrem.dispose(); rt.pmrem = null; }
    rt.renderer.renderLists.dispose();
    rt.renderer.dispose();
    rt.renderer.forceContextLoss();
  } catch (e) { /* already gone */ }
  rt.renderer = null;
}

function shouldRun(a) { return !!a && a.ready && a.visible && !document.hidden && !a.dead; }

function frame(now) {
  rt.raf = 0;
  const a = rt.active;
  if (!a || !shouldRun(a) || mqReduce.matches) return;
  const raw = rt.last ? (now - rt.last) / 1000 : 1 / 60;
  const dt = Math.min(raw, 0.05);
  rt.last = now;
  const t0 = performance.now();
  a.tick(dt);
  rt.cpuMs = lerp(rt.cpuMs, performance.now() - t0, 0.08);
  if (raw > 0) rt.fps = lerp(rt.fps || 60, 1 / raw, 0.06);
  rt.frames++;
  rt.raf = requestAnimationFrame(frame);
}
function halt() { if (rt.raf) cancelAnimationFrame(rt.raf); rt.raf = 0; rt.last = 0; }
function kick() {
  const a = rt.active;
  if (!a || a.dead) return;
  if (mqReduce.matches) { a.renderStatic(); return; }
  if (rt.raf || !shouldRun(a)) return;
  rt.last = 0;
  rt.raf = requestAnimationFrame(frame);
}

document.addEventListener('visibilitychange', () => { if (document.hidden) halt(); else kick(); });
const onScheme = () => { if (rt.active) { rt.active.theme(); kick(); } };
const onReduce = () => { if (rt.active) { halt(); kick(); } };
for (const mq of [mqDark, mqReduce]) {
  const fn = mq === mqDark ? onScheme : onReduce;
  if (mq.addEventListener) mq.addEventListener('change', fn); else if (mq.addListener) mq.addListener(fn);
}

class Instance {
  constructor(el, kind, factory, state) {
    this.el = el; this.kind = kind; this.dead = false; this.ready = false; this.visible = true; this.t = 0; this.size = [0, 0]; this.firstFrame = false;
    const r = rt.renderer;
    this.root = new THREE.Group();
    rt.scene.add(this.root);
    const cam = rt.camera;
    cam.position.set(0, 0, 10); cam.up.set(0, 1, 0); cam.rotation.set(0, 0, 0); cam.zoom = 1;
    this.fx = factory({ root: this.root, camera: cam, scene: rt.scene, el, dark: mqDark.matches, reduce: mqReduce.matches, page: pageColor() });
    if (state) this.fx.setState(state);
    if (mqReduce.matches) this.fx.snap();
    el.classList.add('m3d');
    r.domElement.classList.add('m3d-canvas');
    el.appendChild(r.domElement);
    this.ro = new ResizeObserver(() => this.resize());
    this.ro.observe(el);
    this.io = new IntersectionObserver((es) => { this.visible = es[es.length - 1].isIntersecting; if (this.visible) kick(); else halt(); });
    this.io.observe(el);
    this.resize();
    /* Compile shaders off the main thread first so the route change never hitches. */
    const go = () => { if (this.dead || this.ready) return; this.ready = true; this.resize(); kick(); };
    if (r.compileAsync) { r.compileAsync(rt.scene, rt.camera).then(go, go); setTimeout(go, 4000); } else go();
  }
  resize() {
    if (this.dead || !rt.renderer) return;
    const w = this.el.clientWidth, h = this.el.clientHeight;
    if (!w || !h) return;
    const dpr = Math.min(window.devicePixelRatio || 1, DPR_CAP);
    rt.renderer.setPixelRatio(dpr);
    rt.renderer.setSize(w, h, false);
    this.size = [w, h];
    this.fx.resize(w, h, dpr);
    if (!this.ready) return;
    if (!this.firstFrame || mqReduce.matches || !shouldRun(this)) this.renderStatic();
    kick();
  }
  theme() {
    this.fx.theme(mqDark.matches, pageColor());
    if (mqReduce.matches) this.renderStatic();
  }
  draw() {
    if (this.dead || !this.ready || !rt.renderer || !this.size[0]) return;
    rt.renderer.render(rt.scene, rt.camera);
    if (!this.firstFrame) {
      this.firstFrame = true;
      requestAnimationFrame(() => { if (!this.dead) this.el.classList.add('live'); });
    }
  }
  tick(dt) { this.t += dt; this.fx.update(dt, this.t); this.draw(); }
  renderStatic() { if (this.dead) return; this.fx.snap(); this.fx.update(0, this.t); this.draw(); }
  setState(s) {
    if (this.dead) return;
    this.fx.setState(s);
    if (mqReduce.matches) this.renderStatic(); else kick();
  }
  destroy() {
    if (this.dead) return;
    this.dead = true;
    this.ro.disconnect(); this.io.disconnect();
    try { this.fx.dispose(); } catch (e) { console.warn(e); }
    rt.scene.remove(this.root);
    rt.scene.environmentIntensity = 1;
    this.root.traverse((o) => { if (o.geometry) o.geometry.dispose(); if (o.material) (Array.isArray(o.material) ? o.material : [o.material]).forEach((m) => m.dispose()); });
    const c = rt.renderer && rt.renderer.domElement;
    if (c && c.parentNode === this.el) this.el.removeChild(c);
    this.el.classList.remove('m3d', 'live');
    if (rt.active === this) { rt.active = null; halt(); }
    clearTimeout(rt.releaseTimer);
    rt.releaseTimer = setTimeout(releaseRenderer, IDLE_RELEASE_MS);
  }
}

/* ───────── Hero: glass shield ───────── */
function createHero({ root, camera, el, dark, page }) {
  const geo = shieldGeometry();
  const glass = glassMaterial(1);
  const shield = new THREE.Mesh(geo, glass);
  const pivot = new THREE.Group();
  pivot.add(shield);
  const back = makeBackdrop(16, 1);
  back.position.z = -0.25;
  const halo = makeHalo(1.7);
  halo.position.z = -1.1;
  const key = new THREE.DirectionalLight(0xffffff, 1.25);
  key.position.set(-2.6, 3.2, 4.2);
  const rim = new THREE.DirectionalLight(0xbfdcff, 0.7);
  rim.position.set(3.2, -1.2, 2.2);
  root.add(pivot, back, halo, key, rim);

  const pal = new Palette('off');
  let isDark = dark, pageCol = page;
  let ptrX = 0, ptrY = 0, hasPtr = false;
  const sx = new Spring(), sy = new Spring();
  const baseEnv = () => (isDark ? 0.85 : 1.0);

  function onMove(e) {
    const r = el.getBoundingClientRect();
    const cx = r.left + r.width / 2, cy = r.top + r.height / 2;
    ptrX = clamp((e.clientX - cx) / 460, -1, 1);
    ptrY = clamp((e.clientY - cy) / 360, -1, 1);
    hasPtr = true;
  }
  function onLeave() { ptrX = 0; ptrY = 0; }
  window.addEventListener('pointermove', onMove, { passive: true });
  document.addEventListener('pointerleave', onLeave);
  window.addEventListener('blur', onLeave);

  function applyTheme() {
    halo.material.blending = isDark ? THREE.AdditiveBlending : THREE.NormalBlending;
    back.material.uniforms.uBase.value.copy(pageCol);
    back.material.uniforms.uDark.value = isDark ? 1 : 0;
    back.material.uniforms.uExposure.value = isDark ? 1.0 : 1.12;
  }
  applyTheme();

  return {
    setState(s) { if (s && s.protection) pal.set(s.protection === 'protected' ? 'protected' : s.protection, 0.6); },
    snap() { pal.snap(); sx.x = sx.target = 0; sy.x = sy.target = 0; },
    resize(w, h) {
      camera.fov = 28; camera.aspect = w / h;
      const dH = (2.32 / 0.80 / 2) / Math.tan((camera.fov * Math.PI) / 360);
      const dW = (1.95 / 0.84 / 2) / (Math.tan((camera.fov * Math.PI) / 360) * camera.aspect);
      camera.position.set(0, 0, Math.max(dH, dW));
      camera.near = 0.5; camera.far = 40;
      camera.updateProjectionMatrix();
    },
    theme(d, p) { isDark = d; pageCol = p; applyTheme(); },
    update(dt, t) {
      pal.step(dt);
      const c = pal.cur;
      const breath = 0.5 - 0.5 * Math.cos((t * TAU) / 4.6);                 /* slow breathing */
      const pulse = 1 + c.pulse * (0.22 * breath - 0.06);
      const u = back.material.uniforms;
      u.uA.value.copy(c.a); u.uB.value.copy(c.b);
      u.uGlow.value = c.glow * pulse; u.uTime.value = t;
      glass.attenuationColor.copy(c.tint);
      glass.iridescence = c.irid;
      rt.scene.environmentIntensity = baseEnv() * c.env;
      halo.material.uniforms.uCol.value.copy(c.a).lerp(c.b, 0.35);
      halo.material.uniforms.uAlpha.value = c.halo * (isDark ? 0.34 : 0.26) * pulse;
      sx.target = hasPtr ? ptrY * 0.20 : 0; sy.target = hasPtr ? ptrX * 0.34 : 0;
      sx.step(dt); sy.step(dt);
      const yaw = Math.sin(t * 0.17) * 0.36;                                 /* very slow yaw sway */
      pivot.rotation.set(sx.x + Math.sin(t * 0.23) * 0.035, yaw + sy.x, Math.sin(t * 0.31) * 0.018);
      pivot.position.y = Math.sin(t * 0.72) * 0.055;                         /* float */
      key.position.x = -2.6 + Math.sin(t * 0.21) * 0.6;
    },
    dispose() {
      window.removeEventListener('pointermove', onMove);
      document.removeEventListener('pointerleave', onLeave);
      window.removeEventListener('blur', onLeave);
      geo.dispose(); glass.dispose();
    },
  };
}

/* ───────── Orb: iridescent glass sphere (Agent row) ───────── */
function createOrb({ root, camera }) {
  const mat = new THREE.ShaderMaterial({
    uniforms: { uT: { value: 0 }, uActive: { value: 0 }, uBeat: { value: 0 } },
    vertexShader: /* glsl */`
      varying vec3 vN; varying vec3 vV;
      void main(){
        vec4 mv = modelViewMatrix * vec4(position, 1.0);
        vN = normalize(normalMatrix * normal);
        vV = normalize(-mv.xyz);
        gl_Position = projectionMatrix * mv;
      }`,
    fragmentShader: /* glsl */`
      varying vec3 vN; varying vec3 vV;
      uniform float uT, uActive, uBeat;
      float flow(vec3 p, float t){
        float a = sin(p.x * 2.1 + t * 0.9 + sin(p.y * 1.7 - t * 0.6));
        float b = sin(p.y * 2.3 - t * 0.7 + sin(p.z * 1.9 + t * 0.5));
        float c = sin(p.z * 2.0 + t * 0.8 + sin(p.x * 1.6 - t * 0.4));
        return (a + b + c) / 6.0 + 0.5;
      }
      vec3 thin(float x){ return 0.5 + 0.5 * cos(6.28318 * (vec3(0.0, 0.33, 0.67) + x)); }
      void main(){
        vec3 n = normalize(vN), v = normalize(vV);
        float ndv = clamp(dot(n, v), 0.0, 1.0);
        float fres = pow(1.0 - ndv, 2.2);
        float sp = mix(0.55, 1.7, uActive);
        vec3 q = n * 1.25 - v * 0.55;
        float f1 = flow(q, uT * sp);
        float f2 = flow(q * 1.6 + 3.1, uT * sp * 1.3 + 1.7);
        vec3 deep = vec3(0.07, 0.10, 0.42);
        vec3 blue = vec3(0.18, 0.42, 1.00);
        vec3 cyan = vec3(0.25, 0.86, 0.95);
        vec3 viol = vec3(0.62, 0.38, 1.00);
        vec3 body = mix(deep, blue, smoothstep(0.25, 0.75, f1));
        body = mix(body, cyan, smoothstep(0.55, 0.95, f2) * 0.7);
        body = mix(body, viol, smoothstep(0.55, 0.9, 1.0 - f1) * 0.35);
        float glow = pow(ndv, 1.4);
        body *= 0.55 + 0.75 * glow;
        vec3 film = thin(fres * 0.9 + f1 * 0.35 + uT * 0.02 * sp);
        vec3 col = body + film * fres * (0.75 + 0.35 * uActive);
        col *= 1.02 + 0.5 * uActive + 0.18 * uBeat;
        vec3 L1 = normalize(vec3(-0.55, 0.65, 0.75));
        col += vec3(1.0) * pow(max(dot(reflect(-L1, n), v), 0.0), 60.0) * 0.95;
        col += vec3(0.85, 0.95, 1.0) * smoothstep(0.80, 0.97, dot(n, normalize(vec3(-0.45, 0.62, 0.64)))) * 0.28;
        col += vec3(0.7, 0.8, 1.0) * pow(max(dot(reflect(-normalize(vec3(0.7, -0.6, 0.5)), n), v), 0.0), 24.0) * 0.22;
        gl_FragColor = vec4(col, 1.0);
      }`,
  });
  const geo = new THREE.SphereGeometry(1, 64, 48);
  const orb = new THREE.Mesh(geo, mat);
  root.add(orb);
  let target = 0, active = 0, beat = 0;
  return {
    setState(s) { if (!s) return; if ('running' in s) target = s.running ? 1 : 0; if ('scanning' in s && !('running' in s)) target = s.scanning ? 1 : 0; },
    snap() { active = target; },
    resize(w, h) {
      camera.fov = 20; camera.aspect = w / h;
      camera.position.set(0, 0, 5.9);
      camera.near = 1; camera.far = 20;
      camera.updateProjectionMatrix();
    },
    theme() {},
    update(dt, t) {
      active += (target - active) * (1 - Math.exp(-dt / 0.35));
      const u = mat.uniforms;
      u.uActive.value = active;
      /* flow time advances faster while the agent runs */
      mat.userData.clock = (mat.userData.clock || 0) + dt * lerp(0.6, 1.9, active);
      u.uT.value = mat.userData.clock + 4.0;
      beat = active * (0.5 - 0.5 * Math.cos(t * 3.1));
      u.uBeat.value = beat;
      orb.rotation.y = t * 0.12;
    },
    dispose() { geo.dispose(); mat.dispose(); },
  };
}

/* ───────── Scan: converging particles around a glass core ───────── */
const MAX_PARTICLES = 3000;
const TAILS = 14;                         /* particles per stream: a comet-like streak along one curved path */
const TAIL_GAP = 0.017;                   /* seconds between them */

const PARTICLE_VERT = /* glsl */`
  attribute vec4 aA;  /* birth, life, kind, seed + tail index */
  attribute vec4 aB;  /* theta0, r0 (distance), swirl, size */
  uniform float uTime, uPx, uCoreR, uAlpha, uSqueeze;
  uniform vec2 uHalf;
  varying float vA; varying float vSeed; varying float vKind; varying float vGlow;
  void main(){
    float u = (uTime - aA.x) / aA.y;
    vKind = aA.z;
    float tail = floor(aA.w);
    vSeed = aA.w - tail;
    if (u < 0.0 || u > 1.0) { gl_Position = vec4(2.0, 2.0, 2.0, 1.0); gl_PointSize = 0.0; vA = 0.0; vGlow = 0.0; return; }
    vec2 p; float alpha; float size = aB.w; float glow = 0.0; float mask = 1.0;
    if (aA.z < 0.5) {
      /* inflow: drifts in slowly, then accelerates and curves into the core */
      float e = pow(u, 2.1);
      float rad = mix(aB.y, uCoreR * 0.5, e);
      float th = aB.x + aB.z * e;
      p = vec2(cos(th), sin(th) * uSqueeze) * rad;
      alpha = smoothstep(0.0, 0.16, u) * (1.0 - smoothstep(0.88, 1.0, u));
      size *= mix(0.9, 1.2, e) * (1.0 - 0.45 * smoothstep(0.9, 1.0, u));
      glow = e;
      mask = 1.0 - 0.92 * smoothstep(0.05, 0.5, -p.y / uHalf.y);
    } else {
      /* burst: leaves the core and thins out */
      float e = 1.0 - pow(1.0 - u, 3.0);
      float rad = uCoreR * 0.6 + aB.y * e;
      float th = aB.x + aB.z * e * 0.3;
      p = vec2(cos(th), sin(th) * uSqueeze * 1.15) * rad;
      alpha = (1.0 - u) * (1.0 - u) * smoothstep(0.0, 0.05, u);
      size *= (1.0 - 0.45 * u);
      glow = 1.0 - u;
      mask = 1.0 - 0.6 * smoothstep(0.35, 0.6, -p.y / uHalf.y);
    }
    alpha *= pow(0.9, tail); size *= max(0.35, 1.0 - 0.05 * tail);
    vec2 q = abs(p) / uHalf;
    float edge = 1.0 - smoothstep(0.7, 1.0, max(q.x, q.y));
    vA = alpha * edge * mask * uAlpha;
    vGlow = glow;
    gl_Position = projectionMatrix * modelViewMatrix * vec4(p, 6.0 * (aA.w - tail - 0.5), 1.0);
    gl_PointSize = size * uPx;
  }`;

const PARTICLE_FRAG = /* glsl */`
  uniform vec3 uCa, uCb, uCr; uniform float uLight;
  varying float vA; varying float vSeed; varying float vKind; varying float vGlow;
  void main(){
    float d = length(gl_PointCoord - 0.5) * 2.0;
    if (d > 1.0 || vA <= 0.001) discard;
    float a = exp(-d * d * 3.2) * (1.0 - smoothstep(0.75, 1.0, d));
    float hot = exp(-d * d * 16.0);
    vec3 c = vKind < 0.5 ? mix(uCa, uCb, vSeed) : uCr;
    vec3 col = c * (0.75 + 0.9 * vGlow);
    col = mix(col + vec3(hot * 0.55), col * 0.85, uLight);
    gl_FragColor = vec4(col, a * vA * mix(1.0, 1.35, uLight));
    #include <colorspace_fragment>
  }`;

function createScan({ root, camera, dark, page }) {
  const S = 44;                           /* shield scale: ~100px tall core, sits behind the percentage */
  const CORE_R = 54;
  const geo = shieldGeometry();
  const glass = glassMaterial(S);
  const shield = new THREE.Mesh(geo, glass);
  shield.scale.setScalar(S);
  const core = new THREE.Group();
  core.add(shield);
  const back = makeBackdrop(900, S);
  back.position.z = -0.25 * S;
  const halo = makeHalo(120);
  halo.position.z = -0.9 * S;
  const key = new THREE.DirectionalLight(0xffffff, 1.25);
  key.position.set(-115, 140, 190);
  const rim = new THREE.DirectionalLight(0xbfdcff, 0.7);
  rim.position.set(140, -50, 100);
  const sweepLight = new THREE.PointLight(0xffffff, 0, 0, 0);
  sweepLight.position.set(0, 0, 70);

  /* particles */
  const pgeo = new THREE.BufferGeometry();
  const A = new Float32Array(MAX_PARTICLES * 4), B = new Float32Array(MAX_PARTICLES * 4);
  for (let i = 0; i < MAX_PARTICLES; i++) { A[i * 4] = -1e4; A[i * 4 + 1] = 1; }
  const aA = new THREE.BufferAttribute(A, 4).setUsage(THREE.DynamicDrawUsage);
  const aB = new THREE.BufferAttribute(B, 4).setUsage(THREE.DynamicDrawUsage);
  pgeo.setAttribute('position', new THREE.BufferAttribute(new Float32Array(MAX_PARTICLES * 3), 3));
  pgeo.setAttribute('aA', aA); pgeo.setAttribute('aB', aB);
  const pmat = new THREE.ShaderMaterial({
    uniforms: {
      uTime: { value: 0 }, uPx: { value: 1 }, uCoreR: { value: CORE_R }, uAlpha: { value: 1 }, uSqueeze: { value: 0.6 },
      uHalf: { value: new THREE.Vector2(230, 100) }, uCa: { value: new THREE.Color() }, uCb: { value: new THREE.Color() },
      uCr: { value: new THREE.Color() }, uLight: { value: 0 },
    },
    vertexShader: PARTICLE_VERT, fragmentShader: PARTICLE_FRAG,
    transparent: true, depthWrite: false, depthTest: false,
  });
  const points = new THREE.Points(pgeo, pmat);
  points.frustumCulled = false;
  points.renderOrder = 5;

  /* light sweep through the core */
  const sweepMat = new THREE.ShaderMaterial({
    uniforms: { uCol: { value: new THREE.Color() }, uAmt: { value: 0 } },
    vertexShader: GLSL_UV_VERT,
    fragmentShader: /* glsl */`
      varying vec2 vUv; uniform vec3 uCol; uniform float uAmt;
      void main(){
        float y = abs(vUv.y - 0.5) * 2.0, x = abs(vUv.x - 0.5) * 2.0;
        float line = exp(-y * y * 120.0), soft = exp(-y * y * 9.0) * 0.16;
        float xf = 1.0 - smoothstep(0.45, 1.0, x);
        gl_FragColor = vec4(uCol, (line + soft) * xf * uAmt);
        #include <colorspace_fragment>
      }`,
    transparent: true, depthWrite: false, depthTest: false,
  });
  const sweep = new THREE.Mesh(new THREE.PlaneGeometry(1, 1), sweepMat);
  sweep.scale.set(150, 34, 1);
  sweep.position.z = 28;
  sweep.renderOrder = 6;
  sweep.frustumCulled = false;

  /* ripple rings for threats */
  const ripples = [0, 1].map(() => {
    const m = new THREE.ShaderMaterial({
      uniforms: { uCol: { value: new THREE.Color() }, uAmt: { value: 0 } },
      vertexShader: GLSL_UV_VERT,
      fragmentShader: /* glsl */`
        varying vec2 vUv; uniform vec3 uCol; uniform float uAmt;
        void main(){
          float r = length(vUv - 0.5) * 2.0;
          float ring = exp(-pow((r - 0.92) * 34.0, 2.0)) * (1.0 - smoothstep(0.9, 1.0, r));
          gl_FragColor = vec4(uCol, ring * uAmt);
          #include <colorspace_fragment>
        }`,
      transparent: true, depthWrite: false, depthTest: false,
    });
    const mesh = new THREE.Mesh(new THREE.PlaneGeometry(1, 1), m);
    mesh.visible = false; mesh.position.z = 24; mesh.renderOrder = 7; mesh.frustumCulled = false;
    mesh.userData.t = -1;
    return mesh;
  });

  root.add(back, halo, core, points, sweep, key, rim, sweepLight, ...ripples);

  const pal = new Palette('scan');
  let isDark = dark, pageCol = page, reduce = mqReduce.matches;
  const st = { scanning: false, done: false, files: -1, threats: -1, fps: 0, progress: 0, result: 'clean' };
  let head = 0, pending = 0, accum = 0, doneT = 0, flash = 0, pop = 0, ripIdx = 0, halfW = 230, halfH = 100;
  let clock = 0;

  const cA = new THREE.Color(), cB = new THREE.Color(), cR = new THREE.Color('#ff453a');
  const CA = { dark: new THREE.Color('#4da3ff'), light: new THREE.Color('#0a64e8') };
  const CB = { dark: new THREE.Color('#35e0c8'), light: new THREE.Color('#06a392') };
  const CR = { dark: new THREE.Color('#ff5a4d'), light: new THREE.Color('#e0281d') };

  function applyTheme() {
    pmat.blending = sweepMat.blending = isDark ? THREE.AdditiveBlending : THREE.NormalBlending;
    ripples.forEach((r) => { r.material.blending = isDark ? THREE.AdditiveBlending : THREE.NormalBlending; });
    halo.material.blending = isDark ? THREE.AdditiveBlending : THREE.NormalBlending;
    const k = isDark ? 'dark' : 'light';
    pmat.uniforms.uCa.value.copy(CA[k]); pmat.uniforms.uCb.value.copy(CB[k]); pmat.uniforms.uCr.value.copy(CR[k]);
    pmat.uniforms.uLight.value = isDark ? 0 : 1;
    sweepMat.uniforms.uCol.value.copy(isDark ? new THREE.Color('#9fd4ff') : new THREE.Color('#4f9bff'));
    ripples.forEach((r) => r.material.uniforms.uCol.value.copy(CR[k]));
    back.material.uniforms.uBase.value.copy(pageCol);
    back.material.uniforms.uDark.value = isDark ? 1 : 0;
    back.material.uniforms.uExposure.value = isDark ? 1.0 : 1.12;
  }
  applyTheme();

  function emitStreams(n, fps) {
    const speed = smooth(clamp(fps / 500));
    for (let k = 0; k < n; k++) {
      const th = -0.12 * Math.PI + rnd() * 1.24 * Math.PI;                  /* upper dome, a little below the horizon */
      const r0 = 150 + rnd() * 90;
      const swirl = (rnd() < 0.5 ? -1 : 1) * (0.7 + rnd() * 0.9);
      const life = lerp(3.6, 1.7, speed) * (0.85 + rnd() * 0.3);
      const size = 2.6 + rnd() * 2.0;
      const seed = rnd();
      for (let tl = 0; tl < TAILS; tl++) {
        const i = head; head = (head + 1) % MAX_PARTICLES;
        A[i * 4] = clock + tl * TAIL_GAP; A[i * 4 + 1] = life; A[i * 4 + 2] = 0; A[i * 4 + 3] = tl + seed * 0.999;
        B[i * 4] = th; B[i * 4 + 1] = r0; B[i * 4 + 2] = swirl; B[i * 4 + 3] = size;
      }
    }
    aA.needsUpdate = true; aB.needsUpdate = true;
  }
  function burst(n) {
    for (let k = 0; k < n; k++) {
      const i = head; head = (head + 1) % MAX_PARTICLES;
      A[i * 4] = clock + rnd() * 0.06; A[i * 4 + 1] = 1.1 + rnd() * 0.9; A[i * 4 + 2] = 1; A[i * 4 + 3] = rnd() * 0.999;
      B[i * 4] = rnd() * TAU; B[i * 4 + 1] = 60 + rnd() * 120; B[i * 4 + 2] = (rnd() - 0.5) * 1.4; B[i * 4 + 3] = 3 + rnd() * 3.5;
    }
    aA.needsUpdate = true; aB.needsUpdate = true;
    const r = ripples[ripIdx++ % ripples.length];
    r.userData.t = 0; r.visible = true;
    flash = 1;
  }

  function setDone(result) {
    st.done = true; st.scanning = false; st.result = result;
    pal.set(result === 'threat' ? 'threat' : 'clean', 0.9);
    pop = 1;
  }

  return {
    setState(s) {
      if (!s) return;
      if ('fps' in s || 'filesPerSec' in s) st.fps = s.filesPerSec != null ? s.filesPerSec : s.fps;
      if (typeof s.progress === 'number') st.progress = s.progress;
      if (typeof s.threats === 'number') {
        if (st.threats >= 0 && s.threats > st.threats && !reduce) burst(90);
        st.threats = s.threats;
      }
      if (s.done) {
        if (!st.done) setDone(s.result || (s.threats > 0 || s.threat ? 'threat' : 'clean'));
        return;
      }
      if ('scanning' in s) {
        if (s.scanning && st.done) { st.done = false; doneT = 0; pal.set('scan', 0.6); }
        st.scanning = !!s.scanning;
      }
      if (typeof s.files === 'number') {
        if (st.files >= 0 && s.files > st.files && !reduce) pending += Math.min(s.files - st.files, 600);
        st.files = s.files;
      }
    },
    snap() { pal.snap(); },
    resize(w, h, dpr) {
      halfW = w / 2; halfH = h / 2;
      const D = 760;
      camera.fov = (2 * Math.atan(h / 2 / D) * 180) / Math.PI; camera.aspect = w / h;
      camera.position.set(0, 0, D); camera.near = 100; camera.far = 1600;
      camera.updateProjectionMatrix();
      pmat.uniforms.uHalf.value.set(halfW, halfH);
      pmat.uniforms.uPx.value = dpr;
    },
    theme(d, p) { isDark = d; pageCol = p; applyTheme(); },
    update(dt, t) {
      reduce = mqReduce.matches;
      clock += dt;
      pal.step(dt);
      const c = pal.cur;
      flash = Math.max(0, flash - dt / 0.9);
      pop = Math.max(0, pop - dt / 1.4);
      if (st.done) doneT += dt;

      /* emission */
      if (st.scanning && !reduce) {
        const fps = st.fps;
        const maxRate = lerp(9, 46, smooth(clamp(fps / 400)));
        pending = Math.min(pending, maxRate * 0.7);
        const rel = Math.min(pending, maxRate * dt);
        pending -= rel;
        accum += rel + 2.5 * dt;                                              /* a faint trickle keeps it alive */
        const n = Math.floor(accum);
        if (n > 0) { accum -= n; emitStreams(n, fps); }
      }
      pmat.uniforms.uTime.value = clock;
      const fade = st.done ? 1 - smooth(clamp(doneT / 1.15)) : 1;
      pmat.uniforms.uAlpha.value = reduce ? 0 : fade;

      /* core */
      const glowBoost = 0.9 + 0.1 * st.progress + 0.35 * flash + 0.1 * Math.sin(clock * 1.7) * (st.scanning ? 1 : 0);
      const u = back.material.uniforms;
      cA.copy(c.a).lerp(cR, flash * 0.6); cB.copy(c.b).lerp(cR, flash * 0.45);
      u.uA.value.copy(cA); u.uB.value.copy(cB);
      u.uGlow.value = c.glow * glowBoost * (st.done ? 1 + 0.25 * easeOutCubic(1 - pop) * pop : 1); u.uTime.value = clock;
      glass.attenuationColor.copy(c.tint).lerp(cR, flash * 0.5);
      glass.iridescence = c.irid;
      rt.scene.environmentIntensity = (isDark ? 0.85 : 1.0) * c.env;
      halo.material.uniforms.uCol.value.copy(cA).lerp(cB, 0.35);
      halo.material.uniforms.uAlpha.value = c.halo * (isDark ? 0.30 : 0.20) * (0.85 + 0.4 * flash);
      const sc = S * (1 + 0.07 * Math.sin(pop * Math.PI) );
      shield.scale.setScalar(sc);
      core.rotation.set(Math.sin(clock * 0.31) * 0.10, Math.sin(clock * 0.19) * 0.30, Math.sin(clock * 0.27) * 0.02);
      core.position.y = Math.sin(clock * 0.8) * 1.6;

      /* sweep */
      const sw = st.scanning && !reduce ? 1 : 0;
      const y = 44 * Math.sin((clock * TAU) / 3.8);
      sweep.position.y = y;
      const near = 1 - smooth(clamp(Math.abs(y) / 50));
      sweepMat.uniforms.uAmt.value = sw * (0.12 + 0.34 * near) * (isDark ? 1 : 0.8);
      sweepLight.position.y = y;
      sweepLight.intensity = sw * (1.2 + 5.0 * near);

      /* ripples */
      for (const r of ripples) {
        if (r.userData.t < 0) continue;
        r.userData.t += dt;
        const k = r.userData.t / 1.15;
        if (k >= 1) { r.userData.t = -1; r.visible = false; continue; }
        const s = lerp(52, 98, easeOutCubic(k));
        r.scale.set(s * 2, s * 2, 1);
        r.material.uniforms.uAmt.value = Math.pow(1 - k, 1.6) * (isDark ? 0.9 : 0.8);
      }
    },
    particles() { let n = 0; for (let i = 0; i < MAX_PARTICLES; i++) { const u = (clock - A[i * 4]) / A[i * 4 + 1]; if (u >= 0 && u <= 1) n++; } return n; },
    dispose() { pgeo.dispose(); pmat.dispose(); geo.dispose(); glass.dispose(); sweepMat.dispose(); sweep.geometry.dispose(); ripples.forEach((r) => { r.material.dispose(); r.geometry.dispose(); }); },
  };
}

const FACTORIES = { hero: createHero, orb: createOrb, scan: createScan };

/* ───────── Public API ───────── */
function mount(el, opts = {}) {
  const kind = opts.kind || 'hero';
  const factory = FACTORIES[kind];
  if (!factory || !(el instanceof Element)) return null;
  clearTimeout(rt.releaseTimer);
  if (!ensureRenderer()) return null;
  if (rt.active) rt.active.destroy();
  let inst;
  try {
    inst = new Instance(el, kind, factory, opts.state);
  } catch (e) {
    console.warn('VigilMotion: could not start', kind, e);
    return null;
  }
  rt.active = inst;
  kick();
  return {
    kind,
    setState: (s) => inst.setState(s),
    destroy: () => inst.destroy(),
    get live() { return !inst.dead && inst.firstFrame; },
  };
}

const api = {
  ready: true,
  version: '1',
  mount,
  setState(s) { if (rt.active) rt.active.setState(s); },
  stats() {
    const a = rt.active;
    return {
      kind: a ? a.kind : null, fps: Math.round(rt.fps * 10) / 10, cpuMs: Math.round(rt.cpuMs * 100) / 100, frames: rt.frames,
      particles: a && a.fx.particles ? a.fx.particles() : 0, dpr: rt.renderer ? rt.renderer.getPixelRatio() : 0,
      size: a ? a.size : null, running: !!rt.raf, calls: rt.renderer ? rt.renderer.info.render.calls : 0,
      geometries: rt.renderer ? rt.renderer.info.memory.geometries : 0, textures: rt.renderer ? rt.renderer.info.memory.textures : 0,
    };
  },
  dispose() { if (rt.active) rt.active.destroy(); releaseRenderer(); },
};

window.VigilMotion = api;
window.dispatchEvent(new Event('vigil:motion'));
