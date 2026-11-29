(function(){
      var board=document.getElementById("incidentBoard");
      if(!board)return;
      var slot=document.getElementById("incidentSummary");
      if(slot)slot.innerHTML=board.dataset.summary;
      // 5초 자동 갱신 뒤에도 접은 묶음·펼친 줄을 그대로 유지한다.
      var KEY="socIncidentBoardState",st={closed:{},open:{}};
      try{var saved=JSON.parse(sessionStorage.getItem(KEY)||"null");if(saved)st=saved;}catch(e){}
      function save(){try{sessionStorage.setItem(KEY,JSON.stringify(st));}catch(e){}}
      board.querySelectorAll(".tgrp[data-grp]").forEach(function(g){
        var id=g.dataset.grp,def=g.classList.contains("is-watch");
        var closed=(id in st.closed)?st.closed[id]:def;
        g.classList.toggle("closed",closed);
      });
      board.querySelectorAll(".trow").forEach(function(r){
        if(st.open[r.dataset.key]){r.classList.add("open");r.querySelector(".trow-line").setAttribute("aria-expanded","true");}
      });
      function toggleRow(r,force){
        var on=force===undefined?!r.classList.contains("open"):force;
        r.classList.toggle("open",on);r.querySelector(".trow-line").setAttribute("aria-expanded",String(on));
        if(on)st.open[r.dataset.key]=1;else delete st.open[r.dataset.key];save();
      }
      board.addEventListener("click",function(e){
        var h=e.target.closest(".tgrp-h");
        if(h&&h.parentElement.dataset.grp){var g=h.parentElement;g.classList.toggle("closed");st.closed[g.dataset.grp]=g.classList.contains("closed");save();return;}
        if(e.target.closest("a,button,input,select,textarea,form,label"))return;
        var line=e.target.closest(".trow-line");
        if(line)toggleRow(line.parentElement);
      });
      board.addEventListener("keydown",function(e){
        if(e.key!=="Enter"&&e.key!==" ")return;
        var t=e.target;
        if(t.classList.contains("trow-line")){e.preventDefault();toggleRow(t.parentElement);}
        else if(t.classList.contains("tgrp-h")){e.preventDefault();t.click();}
      });
      document.querySelectorAll("[data-jump]").forEach(function(b){
        b.addEventListener("click",function(){
          // 한 번 누르면 그 묶음을 펼치고, 이미 다 펼쳐져 있으면 다시 접는다.
          var key=b.dataset.jump,groups=board.querySelectorAll(".tgrp.is-"+key+"[data-grp]");
          var allOpen=Array.prototype.every.call(groups,function(g){return !g.classList.contains("closed");});
          groups.forEach(function(g){g.classList.toggle("closed",allOpen);st.closed[g.dataset.grp]=allOpen;});
          b.setAttribute("aria-pressed",String(!allOpen));
          save();if(!allOpen&&groups[0])groups[0].scrollIntoView({block:"nearest"});
        });
      });
    })();