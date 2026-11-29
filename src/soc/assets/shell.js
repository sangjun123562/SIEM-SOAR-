
  function toggleTheme() {
    var next = document.documentElement.getAttribute("data-theme") === "light" ? "dark" : "light";
    document.documentElement.setAttribute("data-theme", next);
    try { localStorage.setItem("soc-theme", next); } catch (e) {}
  }
  function beginPracticeReset(event, form) {
    event.preventDefault();
    var typed = prompt("관제 로그·사건·승인 이력을 백업 없이 초기화하고 ERP 계정 잠금·로그인 실패 횟수를 리셋합니다. 원본 로그 파일과 ERP 계정은 유지됩니다. 계속하려면 '초기화'를 입력하세요.");
    if (typed === null || typed.trim() !== "초기화") return false;
    var button = form.querySelector("button");
    var status = form.querySelector(".practice-reset-status");
    button.disabled = true;
    button.textContent = "초기화 중…";
    status.textContent = "관제 기록과 ERP 로그인 상태를 초기화하고 있습니다.";
    fetch("http://" + location.hostname + ":18888/practice-reset", {
      method: "POST", credentials: "include",
      body: new URLSearchParams(new FormData(form)), signal: AbortSignal.timeout(120000)
    }).then(async function(response) {
      var text = await response.text();
      var result = new DOMParser().parseFromString(text, "text/html").querySelector("h1");
      if (!response.ok) throw new Error(result ? result.textContent : "초기화 실패. 현재 상태를 확인하세요.");
      status.textContent = "초기화 완료. 최신 상태를 불러옵니다.";
      location.href = "/";
    }).catch(function(error) {
      status.textContent = error.message;
      button.disabled = false; button.textContent = "관제 기록 초기화";
    });
    return false;
  }
    var activeEventChip = "all";
    var activePermFilter = "all";
    var searchTermSoc = "";
    var autoRefreshMs = __REFRESH_MS__;
    var autoRefreshLabel = "__REFRESH_SECONDS__초 자동 동기화";
    function isAutoRefreshPaused() {
      var sb = document.getElementById("socSearchBox");
      var modal = document.getElementById("holoModalBackdrop");
      var searching = sb && (document.activeElement === sb || (sb.value || "").trim().length > 0);
      var filteringIncidents = document.querySelector(".incident-filters:focus-within, main.content form:focus-within");
      var modalOpen = (modal && modal.classList.contains("open")) || document.querySelector(".request-card[open], .act-tbl details[open], .act-tbl .act-detail.is-open, .request-fold[open]");
      var scrolled = (window.scrollY || document.documentElement.scrollTop || 0) > 120;
      var manual = false;
      try { manual = sessionStorage.getItem("soc-refresh-paused") === "1"; } catch (e) {}
      return Boolean(manual || searching || filteringIncidents || modalOpen || scrolled || window.__bkHover || window.__eventPeriodLoading || window.__permStatusLoading);
    }
    window.addEventListener("scroll", function() { updateAutoRefreshState(); }, { passive: true });
    document.addEventListener("click", function(event) {
      var row = event.target.closest("#holoModalBody tr[data-incident-row]");
      if (!row || event.target.closest("a, button, input, select, textarea, label")) return;
      row.querySelector("a[data-incident-detail]").click();
    });
    document.addEventListener("click", function(event) {
      var toggle = event.target.closest(".act-toggle");
      if (!toggle) return;
      var detail = toggle.closest("tr").nextElementSibling;
      var open = detail.hidden;
      detail.hidden = !open;
      detail.classList.toggle("is-open", open);
      toggle.setAttribute("aria-expanded", String(open));
    });
    document.addEventListener("click", function(event) {
      var row = event.target.closest("tr[data-overview-incident]");
      if (row && !event.target.closest("a, button, input, select, textarea, label"))
        window.location.href = row.dataset.incidentHref;
    });
    document.addEventListener("keydown", function(event) {
      var row = event.target.closest("tr[data-overview-incident]");
      if (row && event.target === row && (event.key === "Enter" || event.key === " ")) {
        event.preventDefault();
        window.location.href = row.dataset.incidentHref;
      }
    });
    document.addEventListener("submit", function(event) {
      var form = event.target;
      if (!form.matches("form[action^='/incidents/'][action$='/approve']")) return;
      if (form.dataset.approvalSubmitting) {
        event.preventDefault();
        return;
      }
      form.dataset.approvalSubmitting = "true";
      if (event.submitter) event.submitter.setAttribute("aria-disabled", "true");
    });
    window.addEventListener("pageshow", function() {
      document.querySelectorAll("form[data-approval-submitting]").forEach(function(form) {
        delete form.dataset.approvalSubmitting;
        form.querySelector("[aria-disabled='true']")?.removeAttribute("aria-disabled");
      });
    });
    // 하루(1,440분)를 넘는 IP 차단은 실수로 길게 넣었을 수 있으니 한 번 더 확인한다.
    function confirmLongBlock(form) {
      var m = parseInt(form.duration_minutes.value, 10);
      if (!(m > 1440)) return true;
      var days = Math.round(m / 1440 * 10) / 10;
      return window.confirm("정말 " + days + "일(" + m.toLocaleString() + "분) 동안 이 단말을 차단할까요?\n차단은 해제하기 전까지 접속이 막힙니다.");
    }
    function toggleManualRefreshPause() {
      try {
        if (sessionStorage.getItem("soc-refresh-paused") === "1") sessionStorage.removeItem("soc-refresh-paused");
        else sessionStorage.setItem("soc-refresh-paused", "1");
      } catch (e) {}
      updateAutoRefreshState();
    }
    function updateAutoRefreshState() {
      if (!autoRefreshMs) return;
      var pill = document.getElementById("socSyncPill");
      if (!pill) return;
      if (!pill.__bound) {
        pill.__bound = true;
        pill.addEventListener("click", toggleManualRefreshPause);
        pill.addEventListener("keydown", function(e) { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); toggleManualRefreshPause(); } });
      }
      var manualPaused = false;
      try { manualPaused = sessionStorage.getItem("soc-refresh-paused") === "1"; } catch (e) {}
      if (manualPaused) {
        pill.innerHTML = '<span class="pulse-dot" style="background:var(--warn);"></span>자동 갱신 멈춤 · 눌러서 다시 시작';
        return;
      }
      if (isAutoRefreshPaused()) {
        pill.innerHTML = '<span class="pulse-dot" style="background:var(--warn);"></span>' + (window.__bkHover ? '차트 확인 중 · 일시정지' : ((window.scrollY || document.documentElement.scrollTop || 0) > 120 ? '아래로 내려서 일시정지' : '검색 중 · 일시정지'));
      } else {
        pill.innerHTML = '<span class="pulse-dot"></span>' + autoRefreshLabel;
      }
    }
    function applySocTableFilters(root = document) {
      var rows = root.querySelectorAll("table tbody tr:not(.perm-detail-row):not(.act-detail), .request-card");
      var shown = 0;
      var total = 0;
      var permShown = 0;
      var permTotal = 0;
      for (var i = 0; i < rows.length; i++) {
        var r = rows[i];
        var src = r.getAttribute("data-source");
        var permTags = r.getAttribute("data-perm-tags");
        if (src) total++;
        var okChip = true;
        if (permTags) {
          permTotal++;
          okChip = activePermFilter === "all" || permTags.split(" ").includes(activePermFilter);
        } else if (activeEventChip && activeEventChip !== "all" && src) {
          if (activeEventChip === "anomaly") {
            okChip = r.getAttribute("data-anomaly") === "1";
          } else if (activeEventChip === "flow") {
            okChip = !!r.getAttribute("data-flow");
          } else {
            okChip = src.split(" ").includes(activeEventChip);
          }
        }
        var txt = ((r.matches(".request-card") ? r.textContent : r.innerText) || "").toLowerCase();
        var okSearch = (!searchTermSoc || txt.indexOf(searchTermSoc) !== -1);
        var visible = okChip && okSearch;
        r.style.display = visible ? "" : "none";
        if (visible && src) shown++;
        if (visible && permTags) permShown++;
      }
      syncPermDetailVisibility();
      var fold = root.querySelector(".request-fold");
      if (fold) {
        var inside = Array.prototype.some.call(fold.querySelectorAll(".request-card"), function(c) { return c.style.display !== "none"; });
        fold.style.display = inside ? "" : "none";
        if (inside && (activeEventChip === "gateway" || searchTermSoc)) fold.open = true;
      }
      var cntEl = root.querySelector("#eventsFilterCount");
      if (cntEl && total > 0) {
        cntEl.innerText = "표시: " + shown + " / " + total + "건";
      }
      var permCount = root.querySelector("#permMatrixFilterCount");
      if (permCount) permCount.innerText = "표시: " + permShown + " / " + permTotal + "개 계정";
    }
    function toggleAllEventCards(btn) {
      var fold = document.querySelector(".request-fold");
      if (fold && btn && btn.getAttribute("aria-pressed") !== "true") fold.open = true;
      var cards = document.querySelectorAll(".request-card");
      var anyClosed = false;
      for (var i = 0; i < cards.length; i++) {
        if (cards[i].style.display !== "none" && !cards[i].open) {
          anyClosed = true;
          break;
        }
      }
      for (var j = 0; j < cards.length; j++) {
        if (cards[j].style.display !== "none") {
          cards[j].open = anyClosed;
        }
      }
      if (btn) {
        btn.innerText = anyClosed ? "모두 접기" : "모두 펼치기";
        btn.setAttribute("aria-pressed", anyClosed ? "true" : "false");
      }
      updateAutoRefreshState();
    }
    function syncPermDetailVisibility() {
      var selected = document.getElementById("perm-selection");
      if (selected) selected.nextElementSibling.hidden = selected.style.display === "none";
    }
    function setPermMatrixFilter(mode) {
      var panel = document.getElementById("perm-status");
      if (!panel) return;
      activePermFilter = mode || "all";
      panel.querySelectorAll("button[data-perm-filter]").forEach(function(button) {
        button.classList.toggle("active", button.getAttribute("data-perm-filter") === activePermFilter);
      });
      applySocTableFilters(panel);
    }
    function openRawForHash() {
      var h = window.location.hash;
      if (!h || h.length < 2) return;
      var el = document.getElementById(decodeURIComponent(h.slice(1)));
      var d = el && el.closest ? el.closest("details") : null;
      if (d) { d.open = true; el.scrollIntoView({ block: "start" }); }
    }
    window.addEventListener("hashchange", openRawForHash);
    window.addEventListener("DOMContentLoaded", openRawForHash);
    function pivotFilter(v) {
      var sb = document.getElementById("socSearchBox");
      if (!sb) return;
      sb.value = v;
      filterSocTables(v);
      sb.focus();
    }
    document.addEventListener("click", function(e) {
      var a = e.target.closest ? e.target.closest(".pv") : null;
      if (!a) return;
      e.preventDefault();
      pivotFilter(a.getAttribute("data-pv"));
    });
    function filterSocTables(q) {
      var rawQ = q || "";
      try { sessionStorage.setItem("sentinel_search_" + window.location.pathname, rawQ); } catch (e) {}
      searchTermSoc = rawQ.toLowerCase();
      applySocTableFilters();
      updateAutoRefreshState();
    }
    function setEventFilterChip(mode, skipSave) {
      activeEventChip = mode || "all";
      if (!skipSave) {
        try { sessionStorage.setItem("sentinel_events_filter", activeEventChip); } catch (e) {}
      }
      var btns = document.querySelectorAll("button.filter-chip[data-filter]");
      for (var i = 0; i < btns.length; i++) {
        var b = btns[i];
        if (b.getAttribute("data-filter") === activeEventChip) {
          b.classList.add("active");
        } else {
          b.classList.remove("active");
        }
      }
      applySocTableFilters();
    }
    function showCopyToast(msg) {
      var t = document.getElementById("holoCopyToast");
      if (!t) return;
      t.innerText = msg;
      t.classList.add("show");
      clearTimeout(t._timer);
      t._timer = setTimeout(function() { t.classList.remove("show"); }, 1600);
    }
    function fallbackCopy(val) {
      var ta = document.createElement("textarea");
      ta.value = val;
      ta.style.position = "fixed";
      ta.style.left = "-9999px";
      document.body.appendChild(ta);
      ta.select();
      try { document.execCommand("copy"); } catch (e) {}
      document.body.removeChild(ta);
    }
    function copyIdChip(btn, ev) {
      if (ev) ev.stopPropagation();
      var val = btn.getAttribute("data-copy") || "";
      if (!val) return;
      var done = function() {
        btn.classList.add("copied");
        showCopyToast("전체 ID 복사 완료: " + (val.length > 22 ? val.slice(0, 22) + "..." : val));
        clearTimeout(btn._cpTimer);
        btn._cpTimer = setTimeout(function() { btn.classList.remove("copied"); }, 1200);
      };
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(val).then(done, function() {
          fallbackCopy(val);
          done();
        });
      } else {
        fallbackCopy(val);
        done();
      }
    }
    (function() {
      var saved = null;
      try { saved = JSON.parse(sessionStorage.getItem("socAutoScroll") || "null"); sessionStorage.removeItem("socAutoScroll"); } catch (e) {}
      if (!saved || saved.p !== location.pathname + location.search) return;
      if ("scrollRestoration" in history) history.scrollRestoration = "manual";
      window.socRestoringScroll = true;
      window.addEventListener("load", function() {
        requestAnimationFrame(function() { window.scrollTo({top: saved.y, behavior: "instant"}); window.socRestoringScroll = false; });
      });
    })();
    window.addEventListener("DOMContentLoaded", function() {
      var sb = document.getElementById("socSearchBox");
      if (sb) {
        var savedQ = "";
        // 주소에 ?q=가 있으면(사건 상세의 '관련 바로가기') 그 값으로 바로 걸러 보여 준다.
        try { savedQ = new URLSearchParams(window.location.search).get("q") || sessionStorage.getItem("sentinel_search_" + window.location.pathname) || ""; } catch (e) {}
        if (savedQ) {
          sb.value = savedQ;
          searchTermSoc = savedQ.toLowerCase();
        }
      }
      if (document.querySelector(".filter-chip-bar button[data-filter]")) {
        var saved = "all";
        try { saved = sessionStorage.getItem("sentinel_events_filter") || "all"; } catch (e) {}
        setEventFilterChip(saved, true);
      } else if (searchTermSoc) {
        applySocTableFilters();
      }
      updateAutoRefreshState();
      if (autoRefreshMs > 0) {
        setInterval(function() {
          if (!isAutoRefreshPaused()) {
            // 자동 갱신 직전 스크롤 위치를 남겨 두고, 새 화면의 높이 계산(보드 등)이 끝난 뒤 그 자리로 되돌린다.
            try { sessionStorage.setItem("socAutoScroll", JSON.stringify({p: location.pathname + location.search, y: window.scrollY})); } catch (e) {}
            window.location.reload();
          }
        }, autoRefreshMs);
      }
    });
    let holoReturnFocus = null;
    function openHoloModal(title, badgeText, bodyHtml) {
      var bd = document.getElementById("holoModalBackdrop");
      if (!bd) return;
      if (!bd.classList.contains("open")) holoReturnFocus = document.activeElement;
      document.getElementById("holoModalTitle").innerText = title || "상세 정보";
      document.getElementById("holoModalBadge").innerText = badgeText || "상세";
      document.getElementById("holoModalBody").innerHTML = bodyHtml || "";
      bd.classList.add("open");
      bd.querySelector(".pop-close").focus();
    }
    function openHoloTemplate(tplId, title, badgeText) {
      var tpl = document.getElementById(tplId);
      if (!tpl) return;
      openHoloModal(title, badgeText, tpl.innerHTML);
    }
    function closeHoloModal() {
      var bd = document.getElementById("holoModalBackdrop");
      if (!bd || !bd.classList.contains("open")) return;
      bd.classList.remove("open");
      if (holoReturnFocus?.isConnected) holoReturnFocus.focus();
      holoReturnFocus = null;
    }
    window.addEventListener("keydown", function(e) {
      if (e.key === "Escape") closeHoloModal();
      var bd = document.getElementById("holoModalBackdrop");
      if (e.key !== "Tab" || !bd?.classList.contains("open")) return;
      var items = [...bd.querySelectorAll('button, a[href], input, select, textarea, summary, [tabindex]')]
        .filter(el => el.tabIndex >= 0 && !el.disabled && el.getClientRects().length);
      var first = items[0], last = items[items.length - 1];
      if (!bd.contains(document.activeElement) ||
          (e.shiftKey ? document.activeElement === first : document.activeElement === last)) {
        e.preventDefault();
        (e.shiftKey ? last : first)?.focus();
      }
    });
    function openShieldBriefing() {
      openHoloModal(
        "3계층 방어 구조",
        "SIEM · SOAR",
        "<div class='pop-stats three'>" +
        "<div class='pop-stat'><div class='k'><i class='d source-gateway'></i>1. Gateway · 방화벽</div>" +
        "<div class='note'>직접 우회 접근(<code>POLICY-CLIENT-CADDY-ONLY</code>)을 차단하고, 승인된 사건에는 <code>APR-*</code> DROP 규칙을 집행합니다.</div></div>" +
        "<div class='pop-stat'><div class='k'><i class='d source-caddy'></i>2. Caddy · TLS 프록시</div>" +
        "<div class='note'>HTTPS를 종단하고 고유 <code>request_id</code>를 부여해 ERP 인증 이벤트와 웹 요청을 1:1로 상관 분석합니다.</div></div>" +
        "<div class='pop-stat'><div class='k'><i class='d source-erp'></i>3. ERP · 탐지 엔진</div>" +
        "<div class='note'><code>RULE-ERP-LOGIN-BRUTE-001</code>(5분 내 5회 실패)과 신뢰 IP · 실시간(<code>live</code>) 검증을 통과하면 담당자 승인으로 차단합니다.</div></div>" +
        "</div>"
      );
    }
  