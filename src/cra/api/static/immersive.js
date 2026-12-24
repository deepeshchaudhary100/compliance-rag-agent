// Intro effects: WebGL constellation, mouse and scroll parallax, scroll story, counters,
// spotlight borders, magnetic buttons. Self-contained (no libraries); nothing here is
// needed to use the tool, so every part fails quietly.
(() => {
  const reduced = window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
  const $ = (s, root = document) => root.querySelector(s);
  const $$ = (s, root = document) => [...root.querySelectorAll(s)];
  const mouse = { x: 0, y: 0, tx: 0, ty: 0 }; // -1..1, smoothed toward tx/ty
  let stats = null;

  // --- live numbers ---------------------------------------------------------------
  const pct = (v) => (typeof v === "number" ? Math.round(v * 100) : null);
  async function loadStats() {
    try {
      const r = await fetch("/api/stats");
      if (!r.ok) return;
      stats = await r.json();
    } catch {
      return;
    }
    const e = stats.eval || {};
    const values = {
      recall: pct(e.recall_at_5),
      faith: pct(e.faithfulness),
      inject: e.injection_total ? `${e.injection_passed}/${e.injection_total}` : null,
    };
    const fill = { recall: values.recall, faith: values.faith };
    for (const [k, v] of Object.entries(fill)) {
      const n = $(`[data-stat="${k}"]`);
      if (n && v !== null) countTo(n, v, "%");
    }
    const inj = $('[data-stat="inject"]');
    if (inj && values.inject) inj.textContent = values.inject;
    counters = {
      chunks: stats.chunks,
      sources: Object.keys(stats.sources || {}).length,
      recall: values.recall,
      faith: values.faith,
      inject: values.inject,
      rules: stats.rules,
      crosswalk: stats.crosswalk_controls,
    };
    $$(".chapter.in .num").forEach(runCounter);
    if (gl) buildScene(stats.sources || {});
  }
  let counters = {};

  function countTo(node, target, suffix = "") {
    if (reduced || typeof target !== "number") {
      node.textContent = `${typeof target === "number" ? target.toLocaleString() : target}${suffix}`;
      return;
    }
    const start = performance.now();
    const dur = 1100;
    const step = (t) => {
      const k = Math.min(1, (t - start) / dur);
      const eased = 1 - (1 - k) ** 3;
      node.textContent = `${Math.round(target * eased).toLocaleString()}${suffix}`;
      if (k < 1) requestAnimationFrame(step);
    };
    requestAnimationFrame(step);
  }

  function runCounter(node) {
    if (node.dataset.done) return;
    const v = counters[node.dataset.count];
    if (v === undefined || v === null) return;
    node.dataset.done = "1";
    if (typeof v === "number") countTo(node, v, node.dataset.suffix || "");
    else node.textContent = v;
  }

  // --- WebGL constellation ------------------------------------------------------------
  const canvas = $("#constellation");
  const labelBox = $("#hero-labels");
  let gl = null;
  let progPts, progLines, ptsBuf, lineBuf, nPts = 0, nLineVerts = 0, clusters = [];
  let heroVisible = true, pageVisible = !document.hidden, pulse = 0, zoom = 0, dpr = 1;

  // A cluster may stand for several indexed sources (ids); its size follows their chunks.
  const CLUSTERS = [
    { id: "nist-800-53r5", label: "NIST SP 800-53", color: [0.42, 0.65, 1.0], ids: ["nist-800-53r5"] },
    { id: "pci-dss-v4", label: "PCI DSS v4", color: [0.99, 0.69, 0.13], ids: ["pci-dss-v4"] },
    { id: "rbi", label: "RBI directions", color: [0.98, 0.44, 0.4], ids: ["rbi-itgrcap", "rbi-ppi", "rbi-pa", "rbi-dpsc", "rbi-pso-cyber"] },
    { id: "npci", label: "NPCI UPI · FASTag", color: [0.96, 0.55, 0.85], ids: ["npci-upi", "netc-fastag"] },
    { id: "gcp-security", label: "Google Cloud security", color: [0.31, 0.82, 0.65], ids: ["gcp-security"] },
    { id: "csf", label: "NIST CSF 2.0", color: [0.66, 0.56, 1.0], ids: [] },
    { id: "iso", label: "ISO/IEC 27001:2022", color: [0.5, 0.86, 0.96], ids: [] },
  ];
  // Crosswalk beams: which clusters NIST maps to, and how many beams to draw.
  const BEAMS = [["nist-800-53r5", "csf", 16], ["nist-800-53r5", "iso", 14], ["nist-800-53r5", "pci-dss-v4", 7], ["nist-800-53r5", "gcp-security", 7], ["pci-dss-v4", "rbi", 6], ["rbi", "npci", 6]];

  const VS_PTS = `#version 300 es
  in vec3 aPos; in vec3 aColor; in float aSeed;
  uniform mat4 uMvp; uniform float uTime; uniform float uPulse; uniform float uDpr;
  out vec3 vColor; out float vAlpha;
  void main() {
    vec3 p = aPos + 0.035 * vec3(sin(uTime * 0.7 + aSeed * 6.2), cos(uTime * 0.5 + aSeed * 4.1), sin(uTime * 0.6 + aSeed * 9.3));
    vec4 c = uMvp * vec4(p, 1.0);
    gl_Position = c;
    float d = clamp(1.0 - (c.w - 3.0) / 5.0, 0.2, 1.0);
    float tw = 0.75 + 0.25 * sin(uTime * 2.0 + aSeed * 40.0);
    gl_PointSize = (2.2 + 7.5 * d * (0.5 + 0.5 * fract(aSeed * 7.0))) * uDpr * (1.0 + 0.5 * uPulse);
    vColor = aColor * (1.35 + 0.9 * uPulse);
    vAlpha = d * tw;
  }`;
  const FS_PTS = `#version 300 es
  precision mediump float;
  in vec3 vColor; in float vAlpha; out vec4 o;
  void main() {
    vec2 q = gl_PointCoord * 2.0 - 1.0;
    float r = dot(q, q);
    if (r > 1.0) discard;
    float g = exp(-r * 3.2);
    o = vec4(vColor * g * vAlpha, g * vAlpha);
  }`;
  const VS_LINES = `#version 300 es
  in vec3 aPos; in vec3 aColor; in float aT; in float aSeed; in float aBeam;
  uniform mat4 uMvp; uniform float uTime;
  out vec3 vColor; out float vT; out float vSeed; out float vBeam; out float vDepth;
  void main() {
    vec4 c = uMvp * vec4(aPos, 1.0);
    gl_Position = c;
    vColor = aColor; vT = aT; vSeed = aSeed; vBeam = aBeam;
    vDepth = clamp(1.0 - (c.w - 3.0) / 5.0, 0.15, 1.0);
  }`;
  const FS_LINES = `#version 300 es
  precision mediump float;
  in vec3 vColor; in float vT; in float vSeed; in float vBeam; in float vDepth;
  uniform float uTime; uniform float uPulse; out vec4 o;
  void main() {
    float head = fract(uTime * (0.12 + 0.1 * fract(vSeed * 13.0)) + vSeed);
    float pulse = smoothstep(0.09, 0.0, abs(vT - head)) * vBeam;
    float a = (vBeam > 0.5 ? 0.16 : 0.10) + pulse * 1.1 + uPulse * 0.15 * vBeam;
    a *= vDepth;
    o = vec4(vColor * a, a);
  }`;

  function compile(vs, fs) {
    const make = (type, src) => {
      const s = gl.createShader(type);
      gl.shaderSource(s, src);
      gl.compileShader(s);
      if (!gl.getShaderParameter(s, gl.COMPILE_STATUS)) throw new Error(gl.getShaderInfoLog(s));
      return s;
    };
    const p = gl.createProgram();
    gl.attachShader(p, make(gl.VERTEX_SHADER, vs));
    gl.attachShader(p, make(gl.FRAGMENT_SHADER, fs));
    gl.linkProgram(p);
    if (!gl.getProgramParameter(p, gl.LINK_STATUS)) throw new Error(gl.getProgramInfoLog(p));
    return p;
  }

  // small seeded random, so the constellation looks the same on every visit
  function rng(seed) {
    let s = seed >>> 0;
    return () => ((s = (s * 1664525 + 1013904223) >>> 0) / 4294967296);
  }
  function gauss(r) {
    return Math.sqrt(-2 * Math.log(r() + 1e-9)) * Math.cos(2 * Math.PI * r());
  }

  function buildScene(sourceCounts) {
    const r = rng(42);
    const n = CLUSTERS.length;
    clusters = CLUSTERS.map((c, i) => {
      // centres on a tilted ring, NIST slightly forward as the hub
      const a = (i / n) * Math.PI * 2;
      const hub = c.id === "nist-800-53r5";
      const center = hub ? [0, 0.1, 0.2] : [Math.cos(a) * 1.6, Math.sin(a * 2) * 0.45, Math.sin(a) * 1.6];
      const chunks = c.ids.reduce((n, id) => n + (sourceCounts[id] || 0), 0);
      const count = c.ids.length ? Math.max(40, Math.min(190, Math.round(Math.sqrt(chunks || 400) * 3))) : 55;
      const pts = [];
      for (let k = 0; k < count; k++) {
        const spread = hub ? 0.5 : 0.36;
        pts.push([center[0] + gauss(r) * spread, center[1] + gauss(r) * spread * 0.8, center[2] + gauss(r) * spread]);
      }
      return { ...c, center, pts };
    });
    const ptsData = [];
    for (const c of clusters) for (const p of c.pts) ptsData.push(...p, ...c.color, r());
    nPts = ptsData.length / 7;

    const lineData = [];
    const seg = (a, b, color, seed, beam, t0 = 0, t1 = 1) => {
      lineData.push(...a, ...color, t0, seed, beam, ...b, ...color, t1, seed, beam);
    };
    for (const c of clusters) {
      // each point to its nearest neighbour in the cluster
      c.pts.forEach((p, i) => {
        let best = -1, bd = Infinity;
        c.pts.forEach((q, j) => {
          if (j === i) return;
          const d = (p[0] - q[0]) ** 2 + (p[1] - q[1]) ** 2 + (p[2] - q[2]) ** 2;
          if (d < bd) { bd = d; best = j; }
        });
        if (best > i || i % 3 === 0) seg(p, c.pts[best], c.color.map((v) => v * 0.8), r(), 0);
      });
    }
    const byId = Object.fromEntries(clusters.map((c) => [c.id, c]));
    for (const [from, to, count] of BEAMS) {
      const A = byId[from], B = byId[to];
      for (let k = 0; k < count; k++) {
        const a = A.pts[Math.floor(r() * A.pts.length)];
        const b = B.pts[Math.floor(r() * B.pts.length)];
        const mid = [(a[0] + b[0]) / 2, (a[1] + b[1]) / 2 + 0.5 + r() * 0.4, (a[2] + b[2]) / 2];
        const color = [(A.color[0] + B.color[0]) / 2, (A.color[1] + B.color[1]) / 2, (A.color[2] + B.color[2]) / 2];
        const seed = r();
        const STEPS = 14;
        let prev = a;
        for (let s = 1; s <= STEPS; s++) {
          const t = s / STEPS, u = 1 - t;
          const p = [0, 1, 2].map((d) => u * u * a[d] + 2 * u * t * mid[d] + t * t * b[d]);
          seg(prev, p, color, seed, 1, (s - 1) / STEPS, t);
          prev = p;
        }
      }
    }
    nLineVerts = lineData.length / 9;

    gl.bindBuffer(gl.ARRAY_BUFFER, ptsBuf);
    gl.bufferData(gl.ARRAY_BUFFER, new Float32Array(ptsData), gl.STATIC_DRAW);
    gl.bindBuffer(gl.ARRAY_BUFFER, lineBuf);
    gl.bufferData(gl.ARRAY_BUFFER, new Float32Array(lineData), gl.STATIC_DRAW);

    labelBox.replaceChildren(
      ...clusters.map((c) => {
        const s = document.createElement("span");
        s.textContent = c.label;
        s.style.setProperty("--dot", `rgb(${c.color.map((v) => Math.round(v * 255)).join(",")})`);
        return s;
      }),
    );
  }

  function attrib(prog, name, size, stride, offset) {
    const loc = gl.getAttribLocation(prog, name);
    if (loc < 0) return;
    gl.enableVertexAttribArray(loc);
    gl.vertexAttribPointer(loc, size, gl.FLOAT, false, stride * 4, offset * 4);
  }

  // column-major 4x4 matrices
  const mul = (a, b) => {
    const o = new Float32Array(16);
    for (let c = 0; c < 4; c++)
      for (let r = 0; r < 4; r++)
        o[c * 4 + r] = a[r] * b[c * 4] + a[4 + r] * b[c * 4 + 1] + a[8 + r] * b[c * 4 + 2] + a[12 + r] * b[c * 4 + 3];
    return o;
  };
  const persp = (fov, asp, n, f) => {
    const t = 1 / Math.tan(fov / 2);
    return new Float32Array([t / asp, 0, 0, 0, 0, t, 0, 0, 0, 0, (f + n) / (n - f), -1, 0, 0, (2 * f * n) / (n - f), 0]);
  };
  const rotX = (a) => new Float32Array([1, 0, 0, 0, 0, Math.cos(a), Math.sin(a), 0, 0, -Math.sin(a), Math.cos(a), 0, 0, 0, 0, 1]);
  const rotY = (a) => new Float32Array([Math.cos(a), 0, -Math.sin(a), 0, 0, 1, 0, 0, Math.sin(a), 0, Math.cos(a), 0, 0, 0, 0, 1]);
  const trans = (x, y, z) => new Float32Array([1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, x, y, z, 1]);

  function resize() {
    dpr = Math.min(window.devicePixelRatio || 1, 1.75);
    const w = canvas.clientWidth, h = canvas.clientHeight;
    canvas.width = Math.max(1, Math.round(w * dpr));
    canvas.height = Math.max(1, Math.round(h * dpr));
    gl.viewport(0, 0, canvas.width, canvas.height);
  }

  // Boxes (relative to the hero) that a constellation label must not show through.
  let blockers = [], labelW = [], frameNo = 0;
  function measureBlockers(spans) {
    const box = labelBox.getBoundingClientRect();
    blockers = [...document.querySelectorAll(".hero .glass-card, .hero-title, .hero-sub, .hero-cta")].map((el) => {
      const r = el.getBoundingClientRect();
      return { l: r.left - box.left, r: r.right - box.left, t: r.top - box.top, b: r.bottom - box.top };
    });
    labelW = [...spans].map((s) => s.offsetWidth);
  }

  let started = performance.now();
  function frame(now) {
    if (!gl) return;
    const t = (now - started) / 1000;
    mouse.x += (mouse.tx - mouse.x) * 0.06;
    mouse.y += (mouse.ty - mouse.y) * 0.06;
    pulse *= 0.94;
    const w = canvas.clientWidth, h = canvas.clientHeight;
    const proj = persp(0.82, w / Math.max(1, h), 0.1, 40);
    // shift the scene right on wide screens so the copy stays readable
    const shiftX = w > 900 ? 1.9 : 0;
    const view = trans(shiftX, 0, -6.2 - zoom * 2.5);
    const model = mul(rotX(0.32 + mouse.y * 0.22), rotY((reduced ? 0.6 : t * 0.05) + mouse.x * 0.45));
    const mvp = mul(proj, mul(view, model));

    gl.clearColor(0, 0, 0, 0);
    gl.clear(gl.COLOR_BUFFER_BIT);
    gl.enable(gl.BLEND);
    gl.blendFunc(gl.ONE, gl.ONE_MINUS_SRC_ALPHA);

    gl.useProgram(progLines);
    gl.bindBuffer(gl.ARRAY_BUFFER, lineBuf);
    attrib(progLines, "aPos", 3, 9, 0);
    attrib(progLines, "aColor", 3, 9, 3);
    attrib(progLines, "aT", 1, 9, 6);
    attrib(progLines, "aSeed", 1, 9, 7);
    attrib(progLines, "aBeam", 1, 9, 8);
    gl.uniformMatrix4fv(gl.getUniformLocation(progLines, "uMvp"), false, mvp);
    gl.uniform1f(gl.getUniformLocation(progLines, "uTime"), reduced ? 2 : t);
    gl.uniform1f(gl.getUniformLocation(progLines, "uPulse"), pulse);
    gl.drawArrays(gl.LINES, 0, nLineVerts);

    gl.useProgram(progPts);
    gl.bindBuffer(gl.ARRAY_BUFFER, ptsBuf);
    attrib(progPts, "aPos", 3, 7, 0);
    attrib(progPts, "aColor", 3, 7, 3);
    attrib(progPts, "aSeed", 1, 7, 6);
    gl.uniformMatrix4fv(gl.getUniformLocation(progPts, "uMvp"), false, mvp);
    gl.uniform1f(gl.getUniformLocation(progPts, "uTime"), reduced ? 2 : t);
    gl.uniform1f(gl.getUniformLocation(progPts, "uPulse"), pulse);
    gl.uniform1f(gl.getUniformLocation(progPts, "uDpr"), dpr);
    gl.drawArrays(gl.POINTS, 0, nPts);

    // labels follow their cluster centres, and fade out where the copy or a stat card
    // sits on top of them (measured every 30 frames: the cards move with the parallax)
    const spans = labelBox.children;
    if (frameNo++ % 30 === 0) measureBlockers(spans);
    clusters.forEach((c, i) => {
      const s = spans[i];
      if (!s) return;
      const [x, y, z] = c.center;
      const cx = mvp[0] * x + mvp[4] * y + mvp[8] * z + mvp[12];
      const cy = mvp[1] * x + mvp[5] * y + mvp[9] * z + mvp[13];
      const cw = mvp[3] * x + mvp[7] * y + mvp[11] * z + mvp[15];
      const sx = ((cx / cw) * 0.5 + 0.5) * w;
      const sy = (1 - ((cy / cw) * 0.5 + 0.5)) * h;
      const ly = sy - 34, half = (labelW[i] || 140) / 2 + 8;
      const covered = blockers.some((r) => sx + half > r.l && sx - half < r.r && ly + 30 > r.t && ly - 4 < r.b);
      s.style.transform = `translate3d(${sx.toFixed(1)}px, ${ly.toFixed(1)}px, 0) translateX(-50%)`;
      s.style.opacity = covered ? "0" : String(Math.max(0.15, Math.min(1, 1.6 - (cw - 4.2) / 2.5)));
    });

    if (!reduced && heroVisible && pageVisible) requestAnimationFrame(frame);
    else running = false;
  }
  let running = false;
  function kick() {
    if (!gl || running || reduced || !heroVisible || !pageVisible) return;
    running = true;
    requestAnimationFrame(frame);
  }

  function initGL() {
    if (!canvas) return;
    try {
      gl = canvas.getContext("webgl2", { antialias: true, alpha: true, premultipliedAlpha: true });
      if (!gl) return;
      progPts = compile(VS_PTS, FS_PTS);
      progLines = compile(VS_LINES, FS_LINES);
      ptsBuf = gl.createBuffer();
      lineBuf = gl.createBuffer();
      resize();
      buildScene({});
      new ResizeObserver(() => {
        resize();
        if (reduced) frame(performance.now());
      }).observe(canvas);
      if (reduced) frame(performance.now());
      else kick();
    } catch (e) {
      console.warn("constellation disabled:", e.message);
      gl = null;
    }
  }

  // --- hero visibility, pointer, scroll ------------------------------------------------
  const hero = $("#hero");
  if (hero) {
    new IntersectionObserver(([e]) => {
      heroVisible = e.isIntersecting;
      kick();
    }).observe(hero);
  }
  document.addEventListener("visibilitychange", () => {
    pageVisible = !document.hidden;
    kick();
  });

  const depthEls = $$(".depth");
  window.addEventListener(
    "pointermove",
    (e) => {
      mouse.tx = (e.clientX / innerWidth) * 2 - 1;
      mouse.ty = (e.clientY / innerHeight) * 2 - 1;
      if (reduced || !heroVisible) return;
      for (const el of depthEls) {
        const d = parseFloat(el.dataset.depth || "1");
        el.style.transform = `translate3d(${(-mouse.tx * d * 14).toFixed(1)}px, ${(-mouse.ty * d * 10).toFixed(1)}px, 0)`;
      }
    },
    { passive: true },
  );

  const bar = $("#scroll-progress");
  const heroCopy = $(".hero-copy");
  let ticking = false;
  function onScroll() {
    ticking = false;
    const max = document.documentElement.scrollHeight - innerHeight;
    if (bar) bar.style.transform = `scaleX(${max > 0 ? (scrollY / max).toFixed(4) : 0})`;
    if (hero && !reduced) {
      const k = Math.min(1, scrollY / Math.max(1, hero.offsetHeight));
      zoom = k;
      if (heroCopy) heroCopy.style.opacity = String(1 - k * 1.2);
      hero.style.setProperty("--k", k.toFixed(3));
    }
  }
  window.addEventListener(
    "scroll",
    () => {
      if (!ticking) {
        ticking = true;
        requestAnimationFrame(onScroll);
      }
    },
    { passive: true },
  );

  // --- scroll story ------------------------------------------------------------------
  const visual = $(".story-visual");
  const tiles = $(".sv-1 .tiles");
  if (tiles) {
    const r = rng(7);
    for (let i = 0; i < 72; i++) {
      const t = document.createElement("i");
      t.style.setProperty("--d", `${(i * 0.012).toFixed(3)}s`);
      t.style.setProperty("--o", (0.35 + r() * 0.6).toFixed(2));
      tiles.append(t);
    }
  }
  $$(".sv-2 .top5 i").forEach((el, i) => {
    el.style.setProperty("--d", `${0.4 + i * 0.12}s`);
    el.style.setProperty("--r", String(i));
  });
  const chapters = $$(".chapter");
  if ("IntersectionObserver" in window) {
    const reveal = new IntersectionObserver(
      (entries) => {
        for (const e of entries) {
          if (!e.isIntersecting) continue;
          e.target.classList.add("in");
          $$(".num", e.target).forEach(runCounter);
        }
      },
      { threshold: 0.25 },
    );
    chapters.forEach((c) => reveal.observe(c));
    const active = new IntersectionObserver(
      (entries) => {
        for (const e of entries) {
          if (!e.isIntersecting) continue;
          chapters.forEach((c) => c.classList.toggle("active", c === e.target));
          if (visual) visual.dataset.step = e.target.dataset.step;
        }
      },
      { rootMargin: "-45% 0px -45% 0px" },
    );
    chapters.forEach((c) => active.observe(c));
  } else {
    chapters.forEach((c) => c.classList.add("in"));
  }
  if (visual) visual.dataset.step = "1";

  // --- spotlight borders and magnetic buttons -----------------------------------------
  document.addEventListener(
    "pointermove",
    (e) => {
      const el = e.target.closest?.(".spot");
      if (!el) return;
      const b = el.getBoundingClientRect();
      el.style.setProperty("--mx", `${e.clientX - b.left}px`);
      el.style.setProperty("--my", `${e.clientY - b.top}px`);
    },
    { passive: true },
  );
  if (!reduced && window.matchMedia?.("(pointer: fine)").matches) {
    $$(".magnetic").forEach((el) => {
      el.addEventListener("pointermove", (e) => {
        const b = el.getBoundingClientRect();
        const dx = e.clientX - (b.left + b.width / 2);
        const dy = e.clientY - (b.top + b.height / 2);
        el.style.transform = `translate(${(dx * 0.22).toFixed(1)}px, ${(dy * 0.3).toFixed(1)}px)`;
      });
      el.addEventListener("pointerleave", () => (el.style.transform = ""));
    });
  }

  // --- hero buttons, and the constellation reacts to the agent's steps ------------------
  function toWorkbench(after) {
    $("#workbench")?.scrollIntoView({ behavior: reduced ? "auto" : "smooth", block: "start" });
    setTimeout(after, reduced ? 0 : 550);
  }
  $("#hero-ask")?.addEventListener("click", (e) => {
    e.preventDefault();
    toWorkbench(() => $("#question")?.focus({ preventScroll: true }));
  });
  $("#hero-demo")?.addEventListener("click", () =>
    toWorkbench(() => {
      $(".panel.findings")?.scrollIntoView({ behavior: reduced ? "auto" : "smooth", block: "nearest" });
      $("#demo-btn")?.click();
    }),
  );
  window.addEventListener("cra:step", () => {
    pulse = 1;
    kick();
  });

  // --- first-visit curtain -----------------------------------------------------------
  const curtain = $("#curtain");
  if (curtain) {
    let seen = false;
    try {
      // once per browser, not per visit
      seen = localStorage.getItem("cra-intro") === "1";
      localStorage.setItem("cra-intro", "1");
    } catch {
      // storage blocked: show it once per page load
    }
    if (reduced || seen || location.hash) {
      curtain.hidden = true;
    } else {
      const dismiss = () => {
        if (curtain.classList.contains("gone")) return;
        curtain.classList.add("gone");
        setTimeout(() => (curtain.hidden = true), 1100);
        removeEventListener("keydown", dismiss);
      };
      curtain.addEventListener("click", dismiss);
      addEventListener("keydown", dismiss);
      setTimeout(dismiss, 2200);
    }
  }

  // --- custom cursor over the intro (mouse and pen, not touch) ------------------------
  const cursor = $(".cursor");
  if (cursor && !reduced && window.matchMedia?.("(pointer: fine)").matches) {
    document.documentElement.classList.add("has-cursor");
    const dot = $(".cursor-dot", cursor), ring = $(".cursor-ring", cursor);
    const pos = { x: -100, y: -100, rx: -100, ry: -100 };
    let cursorOn = false;
    // Shown only while the pointer is over the intro. Checked on scroll too: the wheel
    // moves the page under a still pointer without any pointermove.
    const place = (target) => {
      const inIntro = !!target?.closest?.(".immersive, .curtain");
      cursor.classList.toggle("off", !inIntro);
      cursor.classList.toggle("hover", inIntro && !!target.closest("a, button, .chapter, .glass-card"));
    };
    addEventListener(
      "pointermove",
      (e) => {
        pos.x = e.clientX;
        pos.y = e.clientY;
        place(e.target);
        dot.style.transform = `translate3d(${pos.x}px, ${pos.y}px, 0)`;
        if (!cursorOn) {
          cursorOn = true;
          requestAnimationFrame(follow);
        }
      },
      { passive: true },
    );
    addEventListener("scroll", () => place(document.elementFromPoint(pos.x, pos.y)), { passive: true });
    document.documentElement.addEventListener("mouseleave", () => cursor.classList.add("off"));
    addEventListener("blur", () => cursor.classList.add("off"));
    const follow = () => {
      pos.rx += (pos.x - pos.rx) * 0.18;
      pos.ry += (pos.y - pos.ry) * 0.18;
      ring.style.transform = `translate3d(${pos.rx.toFixed(1)}px, ${pos.ry.toFixed(1)}px, 0)`;
      if (Math.abs(pos.x - pos.rx) + Math.abs(pos.y - pos.ry) > 0.3) requestAnimationFrame(follow);
      else cursorOn = false;
    };
  }

  // --- marquee: drifts on its own, speeds up with the scroll ---------------------------
  const rows = $$(".marquee-row").map((row) => {
    const track = $(".marquee-track", row);
    track.append(...[...track.children].map((n) => n.cloneNode(true))); // seamless loop
    return { track, dir: parseFloat(row.dataset.speed || "1"), x: 0 };
  });
  if (rows.length && !reduced) {
    let lastY = scrollY, vel = 0, visible = false;
    const marquee = $(".marquee");
    new IntersectionObserver(([e]) => {
      visible = e.isIntersecting;
      if (visible) requestAnimationFrame(drift);
    }).observe(marquee);
    const drift = () => {
      const dy = scrollY - lastY;
      lastY = scrollY;
      vel += (dy - vel) * 0.1;
      for (const r of rows) {
        const half = r.track.scrollWidth / 2;
        r.x -= r.dir * (0.6 + Math.min(18, Math.abs(vel)) * 0.9);
        if (r.x < -half) r.x += half;
        if (r.x > 0) r.x -= half;
        r.track.style.transform = `translate3d(${r.x.toFixed(1)}px, 0, 0) skewX(${(-vel * 0.15).toFixed(2)}deg)`;
      }
      if (visible && pageVisible) requestAnimationFrame(drift);
    };
  }

  // --- header turns dark while the intro is under it -----------------------------------
  const intro = $$(".immersive");
  if (intro.length && "IntersectionObserver" in window) {
    const on = new Set();
    const io = new IntersectionObserver(
      (entries) => {
        for (const e of entries) e.isIntersecting ? on.add(e.target) : on.delete(e.target);
        document.body.classList.toggle("over-intro", on.size > 0);
      },
      { rootMargin: "0px 0px -92% 0px" },
    );
    intro.forEach((el) => io.observe(el));
  }

  initGL();
  loadStats();
})();
