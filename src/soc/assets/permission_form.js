
    (function() {
      var accessMap = __ACCESS_JSON__;
      var metaMap = __META_JSON__;
      window.syncPermDocSelect = function() {
        var uSel = document.getElementById("permUserSelect");
        var dSel = document.getElementById("permDocSelect");
        var hint = document.getElementById("permUserScopeHint");
        if (!uSel || !dSel) return;
        var states = accessMap[uSel.value] || {};
        var meta = metaMap[uSel.value];
        var firstSelectable = null;
        for (var i = 0; i < dSel.options.length; i++) {
          var opt = dSel.options[i];
          var base = opt.getAttribute("data-base-label") || opt.textContent;
          var st = states[opt.value];
          if (st === "default") {
            opt.disabled = true;
            opt.textContent = base + " — 기본 열람 가능";
          } else if (st === "granted") {
            opt.disabled = true;
            opt.textContent = base + " — 이미 부여됨";
          } else {
            opt.disabled = false;
            opt.textContent = base;
            if (!firstSelectable) firstSelectable = opt.value;
          }
        }
        if (firstSelectable && (dSel.selectedOptions.length === 0 || dSel.selectedOptions[0].disabled)) {
          dSel.value = firstSelectable;
        }
        if (hint && meta) {
          hint.innerHTML = "<b>" + uSel.value + "</b> (" + meta.dept + " · " + meta.role + ") — 기본 열람 <b>" + meta.default_cnt + "건</b> · 특별 부여 <b>" + meta.granted_cnt + "건</b> · 추가 부여 가능 <b>" + meta.selectable_cnt + "건</b>";
        }
      };
      syncPermDocSelect();
    })();
    