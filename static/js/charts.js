/* charts.js — tiny dependency-free SVG charts (no CDN needed, CSP friendly). */
"use strict";

const Charts = (() => {
  const NS = "http://www.w3.org/2000/svg";
  const PALETTE = ["#19c37d", "#5cf0b0", "#0e8f5b", "#f2b544", "#8fd3ff", "#c6b4ff", "#f0566a", "#7fe7c4", "#3a6b57"];
  const STRENGTH = { Weak: "#f0566a", Moderate: "#f2b544", Strong: "#19c37d" };

  function el(tag, attrs = {}, text) {
    const n = document.createElementNS(NS, tag);
    for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v);
    if (text !== undefined) n.textContent = text;
    return n;
  }

  function widthOf(target, fallback) {
    const host = document.getElementById(target);
    return Math.max(260, Math.round((host && host.clientWidth) || fallback));
  }

  function mount(target, w, h) {
    const host = typeof target === "string" ? document.getElementById(target) : target;
    host.innerHTML = "";
    host.classList.add("chart");
    const svg = el("svg", { viewBox: `0 0 ${w} ${h}`, role: "img" });
    host.appendChild(svg);
    return { host, svg };
  }

  function empty(target, msg = "No data yet. Add a few passwords to see this chart.") {
    const host = document.getElementById(target);
    host.classList.add("chart");
    host.innerHTML = "";
    const p = document.createElement("p");
    p.className = "chart-empty";
    p.textContent = msg;
    host.appendChild(p);
  }

  function title(node, text) { node.appendChild(el("title", {}, text)); }

  /* Vertical bars: data = [{label, value}] */
  function bars(target, data, { height = 220, color } = {}) {
    if (!data.length || data.every((d) => !d.value)) return empty(target);
    const W = widthOf(target, 560), H = height, pad = { t: 18, r: 8, b: 34, l: 30 };
    const { svg } = mount(target, W, H);
    const max = Math.max(1, ...data.map((d) => d.value));
    const iw = W - pad.l - pad.r, ih = H - pad.t - pad.b;
    const step = iw / data.length, bw = Math.min(42, step * 0.62);
    const ticks = niceTicks(max);
    ticks.forEach((t) => {
      const y = pad.t + ih - (t / ticks[ticks.length - 1]) * ih;
      svg.appendChild(el("line", { x1: pad.l, x2: W - pad.r, y1: y, y2: y, class: "grid" }));
      svg.appendChild(el("text", { x: pad.l - 6, y: y + 4, "text-anchor": "end" }, t));
    });
    const top = ticks[ticks.length - 1];
    data.forEach((d, i) => {
      const h = (d.value / top) * ih;
      const x = pad.l + i * step + (step - bw) / 2, y = pad.t + ih - h;
      const r = el("rect", { x, y, width: bw, height: Math.max(h, 0.5), rx: 4, class: "bar" });
      if (color) r.style.fill = typeof color === "function" ? color(d, i) : color;
      title(r, `${d.label}: ${d.value}`);
      svg.appendChild(r);
      if (d.value) svg.appendChild(el("text", { x: x + bw / 2, y: y - 5, "text-anchor": "middle", class: "val" }, d.value));
      svg.appendChild(el("text", { x: x + bw / 2, y: H - pad.b + 16, "text-anchor": "middle" }, d.label));
    });
  }

  /* Horizontal bars: good for long labels */
  function hbars(target, data, { max: fixedMax, suffix = "", color } = {}) {
    if (!data.length) return empty(target);
    const rowH = 30, W = widthOf(target, 420), labelW = Math.min(150, W * 0.36), H = data.length * rowH + 8;
    const { svg } = mount(target, W, H);
    const max = fixedMax || Math.max(1, ...data.map((d) => d.value));
    data.forEach((d, i) => {
      const y = i * rowH + 4;
      const w = ((W - labelW - 50) * d.value) / max;
      svg.appendChild(el("text", { x: 0, y: y + 16 }, truncate(d.label, Math.floor(labelW / 7))));
      svg.appendChild(el("rect", { x: labelW, y: y + 4, width: W - labelW - 50, height: 16, rx: 8, fill: "#0e1311" }));
      const r = el("rect", { x: labelW, y: y + 4, width: Math.max(w, 2), height: 16, rx: 8, class: "bar" });
      if (color) r.style.fill = typeof color === "function" ? color(d, i) : color;
      title(r, `${d.label}: ${d.value}${suffix}`);
      svg.appendChild(r);
      svg.appendChild(el("text", { x: labelW + Math.max(w, 2) + 8, y: y + 16, class: "val" }, `${d.value}${suffix}`));
    });
  }

  /* Donut: data = [{label, value, color?}] */
  function donut(target, data, { center, centerLabel = "total" } = {}) {
    const total = data.reduce((s, d) => s + d.value, 0);
    if (!total) return empty(target);
    const S = 220, R = 92, r = 62, c = S / 2;
    const { host, svg } = mount(target, S, S);
    svg.style.maxWidth = "220px";
    svg.style.margin = "0 auto";
    let a0 = -Math.PI / 2;
    data.filter((d) => d.value).forEach((d, i) => {
      const a1 = a0 + (d.value / total) * Math.PI * 2;
      const large = a1 - a0 > Math.PI ? 1 : 0;
      const p = (rad, a) => `${c + rad * Math.cos(a)} ${c + rad * Math.sin(a)}`;
      const path = d.value === total
        ? `M ${c} ${c - R} A ${R} ${R} 0 1 1 ${c - 0.01} ${c - R} L ${c - 0.01} ${c - r} A ${r} ${r} 0 1 0 ${c} ${c - r} Z`
        : `M ${p(R, a0)} A ${R} ${R} 0 ${large} 1 ${p(R, a1)} L ${p(r, a1)} A ${r} ${r} 0 ${large} 0 ${p(r, a0)} Z`;
      const seg = el("path", { d: path, fill: d.color || PALETTE[i % PALETTE.length], stroke: "#0e1311", "stroke-width": 2 });
      title(seg, `${d.label}: ${d.value}`);
      svg.appendChild(seg);
      a0 = a1;
    });
    svg.appendChild(el("text", { x: c, y: c + 2, "text-anchor": "middle", class: "val", style: "font: 800 30px var(--f-display); fill: var(--text)" }, center ?? total));
    svg.appendChild(el("text", { x: c, y: c + 22, "text-anchor": "middle" }, centerLabel));
    const lg = document.createElement("div");
    lg.className = "legend";
    data.forEach((d, i) => {
      const s = document.createElement("span");
      const sw = document.createElement("i");
      sw.style.background = d.color || PALETTE[i % PALETTE.length];
      s.append(sw, `${d.label} (${d.value})`);
      lg.appendChild(s);
    });
    host.appendChild(lg);
  }

  /* Area/line chart for time series */
  function area(target, data, { height = 220 } = {}) {
    if (!data.length || data.every((d) => !d.value)) return empty(target);
    const W = widthOf(target, 760), H = height, pad = { t: 20, r: 18, b: 32, l: 30 };
    const { svg } = mount(target, W, H);
    const defs = el("defs");
    const g = el("linearGradient", { id: "areaGrad", x1: 0, x2: 0, y1: 0, y2: 1 });
    g.append(el("stop", { offset: "0%", "stop-color": "#19c37d", "stop-opacity": ".45" }),
             el("stop", { offset: "100%", "stop-color": "#19c37d", "stop-opacity": "0" }));
    defs.appendChild(g);
    svg.appendChild(defs);
    const ticks = niceTicks(Math.max(1, ...data.map((d) => d.value)));
    const top = ticks[ticks.length - 1];
    const iw = W - pad.l - pad.r, ih = H - pad.t - pad.b;
    const x = (i) => pad.l + (data.length === 1 ? iw / 2 : (i / (data.length - 1)) * iw);
    const y = (v) => pad.t + ih - (v / top) * ih;
    ticks.forEach((t) => {
      svg.appendChild(el("line", { x1: pad.l, x2: W - pad.r, y1: y(t), y2: y(t), class: "grid" }));
      svg.appendChild(el("text", { x: pad.l - 6, y: y(t) + 4, "text-anchor": "end" }, t));
    });
    const pts = data.map((d, i) => `${x(i)},${y(d.value)}`);
    svg.appendChild(el("path", { d: `M ${x(0)},${y(0)} L ${pts.join(" L ")} L ${x(data.length - 1)},${y(0)} Z`, class: "area" }));
    svg.appendChild(el("path", { d: `M ${pts.join(" L ")}`, class: "line" }));
    data.forEach((d, i) => {
      const dot = el("circle", { cx: x(i), cy: y(d.value), r: 4, class: "dot" });
      title(dot, `${d.label}: ${d.value}`);
      svg.appendChild(dot);
      const every = Math.ceil(data.length / Math.max(2, Math.floor(W / 70)));
      if (i % every === 0 || i === data.length - 1) svg.appendChild(el("text", { x: x(i), y: H - 10, "text-anchor": "middle" }, d.label));
    });
  }

  /* Ring gauge (security score) — echoes the vault dial on the lock screen */
  function gauge(target, value) {
    const S = 200, c = 100, R = 82;
    const { svg } = mount(target, S, S);
    svg.style.maxWidth = "200px";
    const circ = 2 * Math.PI * R;
    const v = value == null ? 0 : value;
    const color = value == null ? "#2d4038" : v >= 70 ? "#19c37d" : v >= 40 ? "#f2b544" : "#f0566a";
    for (let i = 0; i < 60; i++) {
      const a = (i / 60) * Math.PI * 2;
      const r1 = 96, r2 = i % 5 === 0 ? 90 : 93;
      svg.appendChild(el("line", { x1: c + r1 * Math.cos(a), y1: c + r1 * Math.sin(a), x2: c + r2 * Math.cos(a), y2: c + r2 * Math.sin(a), stroke: "#2d4038", "stroke-width": 1.5 }));
    }
    svg.appendChild(el("circle", { cx: c, cy: c, r: R, fill: "none", stroke: "#0e1311", "stroke-width": 12 }));
    const arc = el("circle", {
      cx: c, cy: c, r: R, fill: "none", stroke: color, "stroke-width": 12, "stroke-linecap": "round",
      "stroke-dasharray": `${(v / 100) * circ} ${circ}`, transform: `rotate(-90 ${c} ${c})`,
    });
    arc.style.filter = `drop-shadow(0 0 8px ${color})`;
    svg.appendChild(arc);
    svg.appendChild(el("text", { x: c, y: c + 12, "text-anchor": "middle", style: "font: 800 46px var(--f-display); fill: var(--text)" }, value == null ? "–" : Math.round(v)));
    svg.appendChild(el("text", { x: c, y: c + 34, "text-anchor": "middle" }, "out of 100"));
  }

  function niceTicks(max) {
    const steps = [1, 2, 5, 10, 20, 25, 50, 100, 200, 500, 1000];
    const step = steps.find((s) => max / s <= 4) || Math.ceil(max / 4);
    const out = [];
    for (let v = 0; v <= max + step - 1e-9 && out.length < 8; v += step) out.push(v);
    if (out[out.length - 1] < max) out.push(out[out.length - 1] + step);
    return out;
  }

  function truncate(s, n) { return s.length > n ? s.slice(0, n - 1) + "…" : s; }

  return { bars, hbars, donut, area, gauge, empty, STRENGTH, PALETTE };
})();

window.Charts = Charts;
