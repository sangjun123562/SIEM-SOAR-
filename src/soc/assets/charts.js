(function () {
  if (window.__bkCharts) return;
  window.__bkCharts = true;
  var NS = "http://www.w3.org/2000/svg";
  var reduce = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  function el(name, attrs, parent) {
    var e = document.createElementNS(NS, name);
    for (var k in attrs) e.setAttribute(k, attrs[k]);
    if (parent) parent.appendChild(e);
    return e;
  }
  function bezier(x1, y1, x2, y2) {
    function bx(t) { return 3 * x1 * t * (1 - t) * (1 - t) + 3 * x2 * t * t * (1 - t) + t * t * t; }
    function by(t) { return 3 * y1 * t * (1 - t) * (1 - t) + 3 * y2 * t * t * (1 - t) + t * t * t; }
    return function (x) {
      if (x <= 0) return 0;
      if (x >= 1) return 1;
      var lo = 0, hi = 1, t = x;
      for (var i = 0; i < 24; i++) { t = (lo + hi) / 2; if (bx(t) < x) lo = t; else hi = t; }
      return by(t);
    };
  }
  var easeReveal = bezier(0.85, 0, 0.15, 1);
  var easeOut = bezier(0.23, 1, 0.32, 1);

  // d3 curveMonotoneX 와 같은 단조 3차 베지어 (Fritsch-Carlson)
  function monotone(p) {
    var n = p.length, i;
    if (n === 0) return "";
    if (n === 1) return "M" + p[0][0] + "," + p[0][1];
    var dx = [], m = [], t = [];
    for (i = 0; i < n - 1; i++) {
      dx[i] = p[i + 1][0] - p[i][0];
      m[i] = dx[i] ? (p[i + 1][1] - p[i][1]) / dx[i] : 0;
    }
    t[0] = m[0];
    t[n - 1] = m[n - 2];
    for (i = 1; i < n - 1; i++) {
      if (m[i - 1] * m[i] <= 0) { t[i] = 0; }
      else {
        var w1 = 2 * dx[i] + dx[i - 1], w2 = dx[i] + 2 * dx[i - 1];
        t[i] = (w1 + w2) / (w1 / m[i - 1] + w2 / m[i]);
      }
    }
    var d = "M" + p[0][0] + "," + p[0][1];
    for (i = 0; i < n - 1; i++) {
      var h = dx[i] / 3;
      d += "C" + (p[i][0] + h) + "," + (p[i][1] + t[i] * h) + " " + (p[i + 1][0] - h) + "," + (p[i + 1][1] - t[i + 1] * h) + " " + p[i + 1][0] + "," + p[i + 1][1];
    }
    return d;
  }
  function niceMax(v) {
    var steps = [4, 8, 12, 20, 40, 60, 80, 100, 120, 200, 400, 800, 1000, 2000, 4000, 8000];
    for (var i = 0; i < steps.length; i++) if (v <= steps[i]) return steps[i];
    return Math.ceil(v / 1000) * 1000;
  }
  function setHover(on) {
    if (!!window.__bkHover === on) return;
    window.__bkHover = on;
    if (typeof updateAutoRefreshState === "function") updateAutoRefreshState();
  }
  function recentlyAnimated(key) {
    try {
      var t = Number(sessionStorage.getItem(key) || 0);
      return Date.now() - t < 20000;
    } catch (e) { return false; }
  }
  function markAnimated(key) { try { sessionStorage.setItem(key, String(Date.now())); } catch (e) {} }

  function linearPath(p) {
    var d = "M" + p[0][0] + "," + p[0][1];
    for (var i = 1; i < p.length; i++) d += "L" + p[i][0] + "," + p[i][1];
    return d;
  }
  /* ================= 면적 차트 ================= */
  function initArea(root) {
    var data = JSON.parse(root.getAttribute("data-chart"));
    var rows = data.rows, series = data.series, n = rows.length;
    var hidden = {};
    var H = data.height || 240, M = { l: 38, r: 16, t: 14, b: 30 };
    var uid = "bk" + Math.random().toString(36).slice(2, 8);
    var animKey = "bkAnim:" + (root.id || "area");

    var legend = document.createElement("div");
    legend.className = "bk-legend";
    root.appendChild(legend);
    series.forEach(function (s) {
      var b = document.createElement("button");
      b.type = "button";
      b.innerHTML = '<i style="background:' + s.color + '"></i>' + s.label;
      b.addEventListener("click", function () {
        hidden[s.key] = !hidden[s.key];
        b.classList.toggle("off", !!hidden[s.key]);
        draw(false);
      });
      legend.appendChild(b);
    });
    var svg = el("svg", { "class": "bk-svg", height: H });
    root.appendChild(svg);
    var tip = document.createElement("div");
    tip.className = "bk-tip";
    root.appendChild(tip);

    var W = 0, iw = 0, ih = 0, ymax = 4, xs = [], visible = [];
    var cross, pill, pillRect, pillText, dots = {}, halos = {};
    var cur = { x: 0, ys: {} }, target = { x: 0, ys: {} }, active = -1, raf = 0;
    var zoomFrame = 0;

    function X(i) { return n === 1 ? M.l + iw / 2 : M.l + (i * iw) / (n - 1); }
    function Y(v) { return M.t + ih - (v / ymax) * ih; }

    function draw(animate, previous) {
      cancelAnimationFrame(zoomFrame);
      while (svg.firstChild) svg.removeChild(svg.firstChild);
      W = Math.max(root.clientWidth, 280);
      svg.setAttribute("width", W);
      svg.setAttribute("viewBox", "0 0 " + W + " " + H);
      iw = W - M.l - M.r;
      ih = H - M.t - M.b;
      visible = series.filter(function (s) { return !hidden[s.key]; });
      var mx = 0;
      rows.forEach(function (r) { visible.forEach(function (s) { mx = Math.max(mx, r[s.key] || 0); }); });
      ymax = niceMax(Math.max(mx, 1));
      xs = rows.map(function (_, i) { return X(i); });
      (data.nightBands || []).forEach(function (band) {
        el("rect", {x:M.l+band[0]*iw,y:M.t,width:(band[1]-band[0])*iw,height:ih,
          fill:"rgb(var(--text-rgb) / 0.06)","pointer-events":"none","aria-label":"심야 23시~07시"},svg);
        var nl = el("text", {x:M.l+band[0]*iw+5,y:M.t+13,"font-size":"11","pointer-events":"none",style:"fill:var(--text-2)"},svg);
        nl.textContent = "심야";
      });

      var defs = el("defs", {}, svg);
      series.forEach(function (s) {
        var g = el("linearGradient", { id: uid + "f" + s.key, x1: "0", x2: "0", y1: "0", y2: "1" }, defs);
        el("stop", { offset: "0%", style: "stop-color:" + s.color + ";stop-opacity:0.18" }, g);
        el("stop", { offset: "100%", style: "stop-color:" + s.color + ";stop-opacity:0" }, g);
      });
      var cg = el("linearGradient", { id: uid + "x", gradientUnits: "userSpaceOnUse", x1: "0", x2: "0", y1: M.t, y2: M.t + ih }, defs);
      [[0, 0], [0.12, 1], [0.88, 1], [1, 0]].forEach(function (st) {
        el("stop", { offset: st[0], style: "stop-color:var(--text-3);stop-opacity:" + st[1] }, cg);
      });
      var clip = el("clipPath", { id: uid + "c" }, defs);
      var clipRect = el("rect", { x: 0, y: 0, width: animate ? 0 : W + 2, height: H }, clip);

      // 기준선과 중간·최대 눈금만 표시한다.
      for (var k = 0; k <= 4; k += 2) {
        var gy = M.t + ih - (ih * k) / 4;
        el("line", { x1: M.l, x2: W - M.r, y1: gy, y2: gy, stroke: "var(--line)", "stroke-width": 1, "stroke-dasharray": k === 0 ? "none" : "4 4" }, svg);
        var tx = el("text", { x: M.l - 8, y: gy + 4, "text-anchor": "end", fill: "var(--text-3)", "font-size": 11 }, svg);
        tx.textContent = Math.round((ymax * k) / 4);
      }
      // x 라벨 (겹치지 않게 간격 조정)
      var every = Math.max(1, Math.ceil(n / Math.max(2, Math.floor(iw / 70))));
      rows.forEach(function (r, i) {
        if (i !== n - 1 && (i % every !== 0 || n - 1 - i < every * 0.6)) return;
        var t = el("text", { x: xs[i], y: H - 8, "text-anchor": i === 0 ? "start" : i === n - 1 ? "end" : "middle", fill: "var(--text-3)", "font-size": 11 }, svg);
        t.textContent = r.t;
      });

      var layer = el("g", { "clip-path": "url(#" + uid + "c)" }, svg);
      var paths = [];
      visible.forEach(function (s) {
        var pts = rows.map(function (r, i) { return [xs[i], Y(r[s.key] || 0)]; });
        var line = linearPath(pts);
        function areaPath(points, contour) {
          return contour + "L" + points[points.length - 1][0] + "," + (M.t + ih)
            + "L" + points[0][0] + "," + (M.t + ih) + "Z";
        }
        var fill = el("path", { d: areaPath(pts, line), fill: "url(#" + uid + "f" + s.key + ")" }, layer);
        var stroke = el("path", { d: line, fill: "none", stroke: s.color, "stroke-width": 1.5, "stroke-linecap": "butt", "stroke-linejoin": "miter" }, layer);
        if (previous) {
          var from = rows.map(function (row) {
            var center = (row.start + row.end) / 2;
            var i = previous.rows.findIndex(function (item) { return item.start <= center && center < item.end; });
            var position = (center - previous.start) / (previous.end - previous.start);
            var value = i < 0 ? 0 : (previous.rows[i][s.key] || 0);
            return [M.l + Math.max(0, Math.min(1, position)) * iw, M.t + ih * (1 - value / previous.ymax)];
          });
          paths.push({from: from, to: pts, update: function (points) {
            var contour = linearPath(points);
            fill.setAttribute("d", areaPath(points, contour));
            stroke.setAttribute("d", contour);
          }});
        }
      });

      // 크로스헤어 · 점 · 날짜 필
      cross = el("line", { y1: M.t, y2: M.t + ih, stroke: "url(#" + uid + "x)", "stroke-width": 1, opacity: 0 }, svg);
      dots = {}; halos = {};
      visible.forEach(function (s) {
        halos[s.key] = el("circle", { r: 11, fill: s.color, opacity: 0 }, svg);
        dots[s.key] = el("circle", { r: 4.5, fill: s.color, stroke: "var(--surface)", "stroke-width": 2, opacity: 0 }, svg);
      });
      pill = el("g", { opacity: 0 }, svg);
      pillRect = el("rect", { height: 20, rx: 10, fill: "var(--text)" }, pill);
      pillText = el("text", { y: 14, "text-anchor": "middle", fill: "var(--bg)", "font-size": 11, "font-weight": 600 }, pill);

      var overlay = el("rect", { x: M.l, y: 0, width: iw, height: H, fill: "transparent", style: "cursor:crosshair;touch-action:pan-y" }, svg);
      overlay.addEventListener("pointermove", onMove);
      overlay.addEventListener("pointerdown", onMove);
      overlay.addEventListener("pointerleave", hide);
      overlay.addEventListener("click", function () {
        if (active >= 0 && rows[active] && rows[active].href) {
          window.location.href = rows[active].href;
        }
      });
      active = -1;
      tip.style.opacity = 0;

      if (paths.length) {
        var start = performance.now();
        (function zoom(ts) {
          var progress = Math.min(1, (ts - start) / 360);
          var eased = 1 - Math.pow(1 - progress, 3);
          paths.forEach(function (path) {
            path.update(path.to.map(function (point, index) {
              var old = path.from[index];
              return [old[0] + (point[0] - old[0]) * eased, old[1] + (point[1] - old[1]) * eased];
            }));
          });
          if (progress < 1) zoomFrame = requestAnimationFrame(zoom);
        })(start);
      }

      if (animate) {
        var t0 = null;
        (function step(ts) {
          if (t0 === null) t0 = ts;
          var p = Math.min(1, (ts - t0) / 1100);
          clipRect.setAttribute("width", easeReveal(p) * (W + 2));
          if (p < 1) requestAnimationFrame(step);
        })(performance.now());
      }
    }

    function onMove(e) {
      var r = svg.getBoundingClientRect();
      var x = e.clientX - r.left;
      var i = n === 1 ? 0 : Math.round(((x - M.l) / iw) * (n - 1));
      i = Math.max(0, Math.min(n - 1, i));
      if (i === active) return;
      var first = active === -1;
      active = i;
      if (e && e.currentTarget && e.currentTarget.style) {
        e.currentTarget.style.cursor = (rows[i] && rows[i].href) ? "pointer" : "crosshair";
      }
      target.x = xs[i];
      visible.forEach(function (s) { target.ys[s.key] = Y(rows[i][s.key] || 0); });
      if (first) {
        cur.x = target.x;
        visible.forEach(function (s) { cur.ys[s.key] = target.ys[s.key]; });
      }
      setHover(true);
      cross.setAttribute("opacity", 1);
      pill.setAttribute("opacity", 1);
      visible.forEach(function (s) { dots[s.key].setAttribute("opacity", 1); halos[s.key].setAttribute("opacity", 0.3); });
      renderTip(i);
      if (first) paint();
      if (!raf) raf = requestAnimationFrame(follow);
      if (reduce) { cur.x = target.x; visible.forEach(function (s) { cur.ys[s.key] = target.ys[s.key]; }); paint(); }
    }
    function hide() {
      active = -1;
      setHover(false);
      if (cross) cross.setAttribute("opacity", 0);
      if (pill) pill.setAttribute("opacity", 0);
      visible.forEach(function (s) { if (dots[s.key]) { dots[s.key].setAttribute("opacity", 0); halos[s.key].setAttribute("opacity", 0); } });
      tip.style.opacity = 0;
    }
    function follow() {
      raf = 0;
      var k = 0.32, moving = false;
      var dxp = target.x - cur.x;
      cur.x += dxp * k;
      if (Math.abs(dxp) > 0.3) moving = true; else cur.x = target.x;
      visible.forEach(function (s) {
        var d = target.ys[s.key] - cur.ys[s.key];
        cur.ys[s.key] += d * k;
        if (Math.abs(d) > 0.3) moving = true; else cur.ys[s.key] = target.ys[s.key];
      });
      paint();
      if (moving && active !== -1) raf = requestAnimationFrame(follow);
    }
    function paint() {
      cross.setAttribute("x1", cur.x); cross.setAttribute("x2", cur.x);
      visible.forEach(function (s) {
        dots[s.key].setAttribute("cx", cur.x); dots[s.key].setAttribute("cy", cur.ys[s.key]);
        halos[s.key].setAttribute("cx", cur.x); halos[s.key].setAttribute("cy", cur.ys[s.key]);
      });
      var label = rows[Math.max(0, active)] ? rows[Math.max(0, active)].t : "";
      pillText.textContent = label;
      var w = (pillText.getComputedTextLength ? pillText.getComputedTextLength() : 40) + 18;
      pillRect.setAttribute("width", w); pillRect.setAttribute("x", -w / 2);
      pillText.setAttribute("x", 0);
      var px = Math.max(w / 2, Math.min(W - w / 2, cur.x));
      pill.setAttribute("transform", "translate(" + px + "," + (M.t + ih + 4) + ")");
      var tw = tip.offsetWidth || 160;
      var left = cur.x + 16;
      if (left + tw > W) left = cur.x - 16 - tw;
      tip.style.transform = "translate(" + Math.max(0, left) + "px," + (M.t + 34) + "px)";
    }
    function renderTip(i) {
      var r = rows[i], total = 0;
      var html = '<div class="t">' + r.t + (r.span ? ' <span style="font-weight:400;color:var(--text-3);font-size:12px;">(' + r.span + ')</span>' : '') + "</div>";
      visible.forEach(function (s) {
        var v = r[s.key] || 0; total += v;
        html += '<div class="r"><i style="background:' + s.color + '"></i>' + s.label + "<b>" + v + "건</b></div>";
      });
      if (visible.length > 1) html += '<div class="r sum">합계<b>' + total + "건</b></div>";
      if (r.href) html += '<div class="r" style="margin-top:4px;color:var(--accent);font-size:12px;font-weight:600;">클릭하여 상세 로그 보기 →</div>';
      tip.innerHTML = html;
      tip.style.opacity = 1;
    }

    var animate = !reduce && !recentlyAnimated(animKey);
    draw(animate);
    if (animate) markAnimated(animKey);
    var panel = root.closest("#event-trend");
    if (panel) {
      var periodRequest;
      panel.addEventListener("click", async function (event) {
        var link = event.target.closest(".chart-periods .range-chip");
        if (!link || event.button !== 0 || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
        event.preventDefault();
        if (periodRequest) periodRequest.abort();
        if (link.hasAttribute("aria-current")) return;
        var request = new AbortController();
        periodRequest = request;
        window.__eventPeriodLoading = true;
        try {
          var response = await fetch(link.href, {signal: request.signal});
          if (!response.ok) throw Error("period response");
          var page = new DOMParser().parseFromString(await response.text(), "text/html");
          var incoming = page.getElementById(root.id);
          var subtitle = page.getElementById("event-trend-subtitle");
          if (!incoming || !subtitle) throw Error("period content");
          if (request.signal.aborted) return;
          var selected = new URL(link.href);
          var previous = {rows: rows, start: rows[0].start, end: rows[n - 1].end, ymax: ymax};
          var incomingData = JSON.parse(incoming.getAttribute("data-chart"));
          rows = incomingData.rows;
          data.nightBands = incomingData.nightBands || [];
          n = rows.length;
          root.setAttribute("data-chart", incoming.getAttribute("data-chart"));
          panel.querySelector("#event-trend-subtitle").textContent = subtitle.textContent;
          panel.querySelectorAll(".chart-periods .range-chip").forEach(function (tab) {
            tab.classList.toggle("active", tab === link);
            if (tab === link) tab.setAttribute("aria-current", "true");
            else tab.removeAttribute("aria-current");
          });
          document.querySelectorAll("#login-failures .chart-periods .range-chip").forEach(function (tab) {
            var url = new URL(tab.href);
            url.searchParams.set("et", selected.searchParams.get("et"));
            tab.href = url;
          });
          history.replaceState(history.state, "", selected);
          hide();
          draw(false, reduce ? null : previous);
          panel.querySelector("[role=status]").hidden = true;
        } catch (error) {
          if (request.signal.aborted) return;
          var status = panel.querySelector("[role=status]");
          status.textContent = "\uc9d1\uacc4 \ub2e8\uc704\ub97c \ubc14\uafb8\uc9c0 \ubabb\ud588\uc2b5\ub2c8\ub2e4. \ub2e4\uc2dc \uc2dc\ub3c4\ud574 \uc8fc\uc138\uc694.";
          status.hidden = false;
        } finally {
          if (periodRequest === request) {
            periodRequest = null;
            window.__eventPeriodLoading = false;
          }
        }
      });
    }
    var lastW = root.clientWidth, pending = 0;
    if (window.ResizeObserver) {
      new ResizeObserver(function () {
        if (Math.abs(root.clientWidth - lastW) < 2 || pending) return;
        pending = requestAnimationFrame(function () { pending = 0; lastW = root.clientWidth; draw(false); });
      }).observe(root);
    }
  }

  /* ================= 도넛 차트 ================= */
  function initDonut(root) {
    var d = JSON.parse(root.getAttribute("data-donut"));
    var items = d.items, total = 0;
    items.forEach(function (it) { total += it.value; });
    var R = 58, SW = 16, C = 2 * Math.PI * R, GAP = total > 0 && items.filter(function (i) { return i.value > 0; }).length > 1 ? 3 : 0;
    var animKey = "bkAnim:" + (root.id || "donut");

    root.innerHTML = '<div class="bk-donut-wrap"><svg viewBox="0 0 160 160" class="bk-donut-svg"></svg><div class="bk-donut-legend"></div></div>';
    var svg = root.querySelector("svg"), legend = root.querySelector(".bk-donut-legend");
    el("circle", { cx: 80, cy: 80, r: R, fill: "none", stroke: "var(--line-soft)", "stroke-width": SW }, svg);
    var segs = [], start = 0;
    items.forEach(function (it, idx) {
      var len = total ? (it.value / total) * C : 0;
      var seg = el("circle", { cx: 80, cy: 80, r: R, fill: "none", stroke: it.color, "stroke-width": SW, transform: "rotate(-90 80 80)", style: "transition:opacity 150ms,stroke-width 150ms;cursor:pointer" }, svg);
      segs.push({ el: seg, start: start, len: len });
      start += len;
      var row = document.createElement("div");
      row.className = "bk-donut-row";
      var pct = total ? Math.round((it.value / total) * 100) : 0;
      row.innerHTML = '<i style="background:' + it.color + '"></i><span>' + it.label + "</span><b>" + it.value.toLocaleString() + "건</b><em>" + pct + "%</em>";
      legend.appendChild(row);
      row.addEventListener("pointerenter", function () { focus(idx); });
      row.addEventListener("pointerleave", function () { focus(-1); });
      seg.addEventListener("pointerenter", function () { focus(idx); });
      seg.addEventListener("pointerleave", function () { focus(-1); });
      it._row = row;
    });
    var big = el("text", { x: 80, y: 84, "text-anchor": "middle", fill: "var(--text)", "font-size": 24, "font-weight": 650 }, svg);
    var sub = el("text", { x: 80, y: 102, "text-anchor": "middle", fill: "var(--text-3)", "font-size": 11 }, svg);
    function rest() { big.textContent = total.toLocaleString(); sub.textContent = "총 수집 이벤트"; }
    function focus(i) {
      segs.forEach(function (s, k) {
        s.el.style.opacity = i === -1 || i === k ? 1 : 0.28;
        s.el.setAttribute("stroke-width", i === k ? SW + 3 : SW);
        items[k]._row.classList.toggle("dim", i !== -1 && i !== k);
      });
      if (i === -1) { rest(); return; }
      big.textContent = items[i].value.toLocaleString();
      sub.textContent = items[i].label + " · " + (total ? Math.round((items[i].value / total) * 100) : 0) + "%";
    }
    function setProgress(p) {
      var vis = p * C;
      segs.forEach(function (s) {
        var a = Math.max(0, Math.min(s.len, vis - s.start));
        var drawLen = Math.max(0, a - (a > 0 ? GAP : 0));
        s.el.setAttribute("stroke-dasharray", drawLen + " " + C);
        s.el.setAttribute("stroke-dashoffset", -s.start);
      });
    }
    rest();
    if (!reduce && !recentlyAnimated(animKey)) {
      markAnimated(animKey);
      setProgress(0);
      var t0 = null;
      requestAnimationFrame(function step(ts) {
        if (t0 === null) t0 = ts;
        var p = Math.min(1, (ts - t0) / 900);
        setProgress(easeOut(p));
        if (p < 1) requestAnimationFrame(step);
      });
    } else { setProgress(1); }
  }

  function boot() {
    document.querySelectorAll(".bk-chart[data-chart]").forEach(function (r) { if (!r.__bk) { r.__bk = 1; initArea(r); } });
    document.querySelectorAll(".bk-donut[data-donut]").forEach(function (r) { if (!r.__bk) { r.__bk = 1; initDonut(r); } });
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", boot); else boot();
})();
