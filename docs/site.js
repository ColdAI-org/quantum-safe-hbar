// Cold Quantum open-source sites: the moving parts. No dependencies.
(() => {
  const reduce = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const $$ = (s, r = document) => [...r.querySelectorAll(s)];

  // Scroll progress and the navigation bar.
  const bar = document.querySelector(".progress");
  const nav = document.querySelector("nav.top");
  const onScroll = () => {
    const h = document.documentElement.scrollHeight - innerHeight;
    if (bar) bar.style.transform = `scaleX(${h > 0 ? scrollY / h : 0})`;
    if (nav) nav.classList.toggle("scrolled", scrollY > 30);
  };
  addEventListener("scroll", onScroll, { passive: true });
  onScroll();

  // Reveal on scroll, with a stagger for groups.
  const io = new IntersectionObserver((entries) => {
    for (const e of entries) {
      if (!e.isIntersecting) continue;
      e.target.classList.add("in");
      io.unobserve(e.target);
    }
  }, { threshold: 0.12, rootMargin: "0px 0px -6% 0px" });
  for (const group of $$("[data-stagger]")) {
    $$("[data-reveal]", group).forEach((el, i) => (el.style.transitionDelay = `${i * 90}ms`));
  }
  $$("[data-reveal]").forEach((el) => io.observe(el));

  // A spotlight that follows the pointer over cards.
  for (const c of $$(".card")) {
    c.addEventListener("pointermove", (e) => {
      const r = c.getBoundingClientRect();
      c.style.setProperty("--mx", `${e.clientX - r.left}px`);
      c.style.setProperty("--my", `${e.clientY - r.top}px`);
    });
  }

  // Counters: data-count="47168" data-decimals="0" data-suffix=" B".
  const fmt = (n, d) => n.toLocaleString("en-US", { minimumFractionDigits: d, maximumFractionDigits: d });
  const counted = new IntersectionObserver((entries) => {
    for (const e of entries) {
      if (!e.isIntersecting) continue;
      counted.unobserve(e.target);
      const el = e.target, end = parseFloat(el.dataset.count), d = +(el.dataset.decimals || 0);
      const pre = el.dataset.prefix || "", suf = el.dataset.suffix || "";
      if (reduce) { el.textContent = pre + fmt(end, d) + suf; continue; }
      const t0 = performance.now(), dur = 1600;
      const tick = (t) => {
        const k = Math.min(1, (t - t0) / dur), v = end * (1 - Math.pow(1 - k, 4));
        el.textContent = pre + fmt(v, d) + suf;
        if (k < 1) requestAnimationFrame(tick);
      };
      requestAnimationFrame(tick);
    }
  }, { threshold: 0.6 });
  // The page carries the final numbers, for readers without JavaScript and for
  // search engines; with motion allowed, they start at zero and count up.
  $$("[data-count]").forEach((el) => {
    if (!reduce) el.textContent = (el.dataset.prefix || "") + fmt(0, +(el.dataset.decimals || 0)) + (el.dataset.suffix || "");
    counted.observe(el);
  });

  // Terminals type themselves out when they come into view.
  const typed = new IntersectionObserver((entries) => {
    for (const e of entries) {
      if (!e.isIntersecting) continue;
      typed.unobserve(e.target);
      typeOut(e.target);
    }
  }, { threshold: 0.35 });
  function typeOut(pre) {
    const nodes = [];
    const walk = (n) => n.nodeType === 3 ? nodes.push(n) : n.childNodes.forEach(walk);
    walk(pre);
    const texts = nodes.map((n) => n.textContent);
    if (reduce) return;
    nodes.forEach((n) => (n.textContent = ""));
    const caret = document.createElement("span");
    caret.className = "caret";
    pre.appendChild(caret);
    let i = 0, j = 0;
    const step = () => {
      if (i >= nodes.length) { caret.remove(); return; }
      const ch = texts[i][j++];
      nodes[i].textContent += ch;
      nodes[i].parentNode.insertBefore(caret, nodes[i].nextSibling);
      if (j >= texts[i].length) { i++; j = 0; }
      setTimeout(step, ch === "\n" ? 140 : ch === " " ? 6 : 11);
    };
    step();
  }
  $$("pre[data-type]").forEach((p) => typed.observe(p));

  // Copy buttons.
  for (const b of $$("[data-copy]")) {
    b.addEventListener("click", async () => {
      try { await navigator.clipboard.writeText(b.dataset.copy); b.textContent = "Copied"; } catch { b.textContent = "Select and copy"; }
      setTimeout(() => (b.textContent = "Copy"), 1600);
    });
  }

  // Switches: role="switch" data-target="#id" toggles the class "on" there.
  for (const s of $$("[role=switch][data-target]")) {
    const target = document.querySelector(s.dataset.target);
    const set = (v) => { s.setAttribute("aria-checked", v); target?.classList.toggle("on", v); };
    s.addEventListener("click", () => set(s.getAttribute("aria-checked") !== "true"));
    s.addEventListener("keydown", (e) => { if (e.key === " " || e.key === "Enter") { e.preventDefault(); s.click(); } });
    if (s.dataset.auto && !reduce) {
      const auto = new IntersectionObserver(([e]) => {
        if (e.isIntersecting) { auto.disconnect(); setTimeout(() => set(true), 1200); }
      }, { threshold: 0.6 });
      auto.observe(target || s);
    }
  }

  // Steps light up one after another while visible.
  for (const list of $$("[data-cycle]")) {
    const items = $$("li", list);
    let k = -1, timer = null;
    const go = () => { items.forEach((li, i) => li.classList.toggle("on", i === k)); k = (k + 1) % items.length; };
    new IntersectionObserver(([e]) => {
      if (e.isIntersecting && !timer && !reduce) { k = 0; go(); timer = setInterval(go, 1700); }
      else if (!e.isIntersecting && timer) { clearInterval(timer); timer = null; }
    }, { threshold: 0.3 }).observe(list);
  }

  // Tabs: [data-tabs] with buttons [data-tab="id"] and panels [data-panel="id"].
  for (const tabs of $$("[data-tabs]")) {
    const btns = $$("[data-tab]", tabs), panels = $$("[data-panel]", tabs);
    const show = (id) => {
      btns.forEach((b) => b.setAttribute("aria-selected", b.dataset.tab === id));
      panels.forEach((p) => (p.hidden = p.dataset.panel !== id));
    };
    btns.forEach((b) => b.addEventListener("click", () => show(b.dataset.tab)));
    btns.forEach((b) => b.addEventListener("mouseenter", () => show(b.dataset.tab)));
  }

  // Animate a canvas only while it is on screen.
  function animate(canvas, draw) {
    const ctx = canvas.getContext("2d");
    let w = 0, h = 0, raf = 0, visible = true;
    const size = () => {
      const dpr = Math.min(2, devicePixelRatio || 1);
      w = canvas.clientWidth; h = canvas.clientHeight;
      canvas.width = Math.round(w * dpr); canvas.height = Math.round(h * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    };
    size();
    addEventListener("resize", size);
    const frame = (t) => { draw(ctx, w, h, t / 1000); if (visible && !reduce) raf = requestAnimationFrame(frame); };
    new IntersectionObserver(([e]) => {
      visible = e.isIntersecting;
      cancelAnimationFrame(raf);
      if (visible) raf = requestAnimationFrame(frame);
    }).observe(canvas);
    frame(performance.now());
  }

  // The hero: a slowly turning crystal lattice, the structure ML-KEM and
  // ML-DSA are built on, with pulses running along its edges.
  for (const canvas of $$("canvas.lattice")) {
    const N = 6, S = 1 / N, pts = [], edges = [];
    for (let x = 0; x <= N; x++) for (let y = 0; y <= N; y++) for (let z = 0; z <= N; z++) pts.push([x * S - .5, y * S - .5, z * S - .5]);
    const id = (x, y, z) => (x * (N + 1) + y) * (N + 1) + z;
    for (let x = 0; x <= N; x++) for (let y = 0; y <= N; y++) for (let z = 0; z <= N; z++) {
      if (x < N) edges.push([id(x, y, z), id(x + 1, y, z)]);
      if (y < N) edges.push([id(x, y, z), id(x, y + 1, z)]);
      if (z < N) edges.push([id(x, y, z), id(x, y, z + 1)]);
    }
    const pulses = [];
    let mx = 0, my = 0;
    addEventListener("pointermove", (e) => { mx = e.clientX / innerWidth - .5; my = e.clientY / innerHeight - .5; }, { passive: true });
    const accent = canvas.dataset.accent || "127,219,255";
    animate(canvas, (ctx, w, h, t) => {
      ctx.clearRect(0, 0, w, h);
      const wide = w > 980;
      // Behind the text on narrow screens: keep it quiet.
      ctx.globalAlpha = wide ? 1 : .32;
      const cx = wide ? w * .72 : w * .5, cy = h * (wide ? .48 : .38), sc = Math.min(w, h) * (wide ? .62 : .7);
      const ay = t * .09 + mx * .6, ax = .5 + Math.sin(t * .05) * .15 + my * .4;
      const cyR = Math.cos(ay), syR = Math.sin(ay), cxR = Math.cos(ax), sxR = Math.sin(ax);
      const proj = pts.map(([x, y, z]) => {
        const x1 = x * cyR - z * syR, z1 = x * syR + z * cyR;
        const y1 = y * cxR - z1 * sxR, z2 = y * sxR + z1 * cxR;
        const p = 1.6 / (2.4 - z2);
        return [cx + x1 * sc * p, cy + y1 * sc * p, z2];
      });
      for (const [a, b] of edges) {
        const A = proj[a], B = proj[b], d = (A[2] + B[2]) / 2 + .5;
        ctx.strokeStyle = `rgba(${accent},${.03 + d * .12})`;
        ctx.lineWidth = .6 + d * .6;
        ctx.beginPath(); ctx.moveTo(A[0], A[1]); ctx.lineTo(B[0], B[1]); ctx.stroke();
      }
      for (const P of proj) {
        const d = P[2] + .5;
        ctx.fillStyle = d > .5 ? `rgba(184,241,255,${.25 + d * .6})` : `rgba(167,139,250,${.2 + d * .5})`;
        ctx.beginPath(); ctx.arc(P[0], P[1], .8 + d * 2.1, 0, 7); ctx.fill();
      }
      if (Math.random() < .08 && pulses.length < 26) pulses.push({ e: edges[(Math.random() * edges.length) | 0], t0: t });
      for (let i = pulses.length - 1; i >= 0; i--) {
        const p = pulses[i], k = (t - p.t0) / 1.2;
        if (k > 1) { pulses.splice(i, 1); continue; }
        const A = proj[p.e[0]], B = proj[p.e[1]];
        const x = A[0] + (B[0] - A[0]) * k, y = A[1] + (B[1] - A[1]) * k;
        const g = ctx.createRadialGradient(x, y, 0, x, y, 14);
        g.addColorStop(0, `rgba(${accent},.95)`); g.addColorStop(1, `rgba(${accent},0)`);
        ctx.fillStyle = g; ctx.beginPath(); ctx.arc(x, y, 14, 0, 7); ctx.fill();
      }
    });
  }

  // Hedera: a hashgraph. Members gossip events that name their own last
  // event and another member's; once enough later events see an event, its
  // order is final.
  for (const canvas of $$("canvas.hashgraph")) {
    const members = 5, events = [], last = new Array(members).fill(null);
    let lastAdd = null;
    const add = (t0) => {
      const m = (Math.random() * members) | 0;
      let o = (Math.random() * members) | 0;
      if (o === m) o = (o + 1) % members;
      const e = { m, t0, self: last[m], other: last[o] };
      events.push(e); last[m] = e;
    };
    animate(canvas, (ctx, w, h, t) => {
      ctx.clearRect(0, 0, w, h);
      const pad = 40, col = (i) => pad + (w - 2 * pad) * (i + .5) / members, speed = 34, finalY = h * .3;
      if (lastAdd === null) {
        // Start with a full graph rather than an empty one.
        for (let k = h / speed; k > 0; k -= .32) add(t - k);
        lastAdd = t;
      }
      if (t - lastAdd > .32) { lastAdd = t; add(t); }
      const y = (e) => h - 26 - (t - e.t0) * speed;
      while (events.length && y(events[0]) < -20) events.shift();
      ctx.setLineDash([4, 6]);
      ctx.strokeStyle = "rgba(110,231,183,.35)";
      ctx.beginPath(); ctx.moveTo(14, finalY); ctx.lineTo(w - 14, finalY); ctx.stroke();
      ctx.setLineDash([]);
      ctx.fillStyle = "rgba(110,231,183,.8)"; ctx.font = "600 12px 'JetBrains Mono Variable', monospace";
      ctx.fillText("CONSENSUS · FINAL ORDER", 16, finalY - 8);
      for (let i = 0; i < members; i++) {
        ctx.strokeStyle = "rgba(127,219,255,.08)"; ctx.beginPath(); ctx.moveTo(col(i), 0); ctx.lineTo(col(i), h); ctx.stroke();
      }
      for (const e of events) {
        for (const p of [e.self, e.other]) {
          if (!p || !events.includes(p)) continue;
          ctx.strokeStyle = p === e.self ? "rgba(127,219,255,.35)" : "rgba(167,139,250,.45)";
          ctx.beginPath(); ctx.moveTo(col(e.m), y(e)); ctx.lineTo(col(p.m), y(p)); ctx.stroke();
        }
      }
      for (const e of events) {
        const yy = y(e), done = yy < finalY;
        ctx.fillStyle = done ? "#6ee7b7" : "#7fdbff";
        ctx.beginPath(); ctx.arc(col(e.m), yy, done ? 5 : 4.5, 0, 7); ctx.fill();
      }
      ctx.fillStyle = "rgba(140,155,181,.9)"; ctx.font = "600 11px 'JetBrains Mono Variable', monospace";
      for (let i = 0; i < members; i++) ctx.fillText(`node ${i + 1}`, col(i) - 20, h - 6);
    });
  }
})();
