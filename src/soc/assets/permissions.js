
    (function() {
      var panel = document.getElementById("perm-status");
      var pending;
      var renderedSearch = window.location.search;

      async function loadPermStatus(url, link) {
        if (pending) pending.abort();
        var request = new AbortController();
        pending = request;
        window.__permStatusLoading = true;
        panel.setAttribute("aria-busy", "true");
        try {
          var response = await fetch(url, {signal: request.signal});
          if (!response.ok) throw new Error("permission status response");
          var page = new DOMParser().parseFromString(await response.text(), "text/html");
          var incoming = page.getElementById("perm-status");
          if (!incoming) throw new Error("permission status content");
          if (request.signal.aborted) return;

          var focused = link && document.activeElement === link;
          var rowKey = focused ? link.getAttribute("data-perm-detail") : null;
          var scrollTop = window.scrollY;
          if (link && url.search !== window.location.search) history.pushState(history.state, "", url);
          panel.replaceChildren(...incoming.childNodes);
          renderedSearch = url.search;
          setPermMatrixFilter(activePermFilter);
          if (focused) {
            var nextFocus = rowKey === null
              ? panel.querySelector(".perm-views a[aria-current='page']")
              : Array.from(panel.querySelectorAll("a[data-perm-detail]")).find(function(action) {
                  return action.getAttribute("data-perm-detail") === rowKey;
                });
            if (nextFocus) nextFocus.focus({preventScroll: true});
          }
          if (window.scrollY !== scrollTop) window.scrollTo({top: scrollTop, behavior: "instant"});
        } catch (error) {
          if (request.signal.aborted) return;
          var message = panel.querySelector("#perm-status-message");
          message.textContent = "권한 현황을 불러오지 못했습니다. 다시 시도해 주세요.";
          message.hidden = false;
        } finally {
          if (pending === request) {
            pending = null;
            window.__permStatusLoading = false;
            panel.removeAttribute("aria-busy");
          }
        }
      }

      panel.addEventListener("click", function(event) {
        var link = event.target.closest(".perm-views a, a[data-perm-detail]");
        if (!link || event.defaultPrevented || event.button !== 0 || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
        var url = new URL(link.href);
        event.preventDefault();
        if (!pending && url.search === renderedSearch && url.search === window.location.search) return;
        loadPermStatus(url, link);
      });
      window.addEventListener("popstate", function() {
        if (window.location.pathname === "/permissions" && (pending || window.location.search !== renderedSearch)) {
          loadPermStatus(new URL(window.location.href));
        }
      });
    })();
    