(function(){
        function bindChart(panel){
        var wrap=panel.querySelector(".lf-wrap"),tip=panel.querySelector("#lfTip");
        if(!wrap||!tip)return;
        wrap.querySelectorAll(".lf-col").forEach(function(col){
          col.addEventListener("pointerenter",function(e){
            var t=col.getAttribute("data-title")||"",
                f=col.getAttribute("data-fail")||"0",ok=col.getAttribute("data-ok")||"0",
                hr=col.getAttribute("data-href")||"";
            var h='<div class="t">'+t+'</div>';
            h+='<div class="r"><i style="background:var(--danger)"></i>실패<b>'+f+'건</b></div>';
            h+='<div class="r"><i style="background:var(--ok)"></i>성공<b>'+ok+'건</b></div>';
            if(hr)h+='<div class="r" style="margin-top:4px;color:var(--accent);font-size:12px;font-weight:600;">클릭하여 상세 로그 보기 →</div>';
            tip.innerHTML=h;tip.style.opacity="1";
            var wr=wrap.getBoundingClientRect(),cx=e.clientX-wr.left+wrap.scrollLeft;
            tip.style.left=Math.max(wrap.scrollLeft+110,Math.min(wrap.scrollLeft+wrap.clientWidth-110,cx))+"px";
            tip.style.top="8px";
            tip.style.transform="translateX(-50%)";
          });
          col.addEventListener("pointermove",function(e){
            var wr=wrap.getBoundingClientRect(),cx=e.clientX-wr.left+wrap.scrollLeft;
            tip.style.left=Math.max(wrap.scrollLeft+110,Math.min(wrap.scrollLeft+wrap.clientWidth-110,cx))+"px";
          });
          col.addEventListener("click",function(){
            var hr=col.getAttribute("data-href");
            if(hr)window.location.href=hr;
          });
        });
        wrap.onpointerleave=function(){tip.style.opacity="0";};
        var thr=wrap.querySelector(".lf-threshold");if(thr)thr.addEventListener("pointerenter",function(){tip.style.opacity="0";});
        }
        var panel=document.getElementById("login-failures"), pending, zoomFrame;
        if(!panel)return;
        function updateBars(incoming){
          var svg=panel.querySelector(".lf-svg");
          var old=Array.from(svg.querySelectorAll(".lf-col")).map(function(col){
            var bar=col.querySelector(".lf-bar"), hit=col.querySelector(".lf-hit");
            return {start:+col.dataset.start,end:+col.dataset.end,x:+hit.getAttribute("x"),w:+hit.getAttribute("width"),
              height:bar ? +bar.getAttribute("height") : 0};
          });
          cancelAnimationFrame(zoomFrame);
          svg.setAttribute("aria-label",incoming.getAttribute("aria-label"));
          svg.replaceChildren(...incoming.childNodes);
          panel.querySelector("#lfTip").style.opacity="0";
          if(!old.length||window.matchMedia("(prefers-reduced-motion: reduce)").matches)return;
          var first=old[0],last=old[old.length-1];
          var chartWidth=last.x+last.w-first.x;
          var bars=Array.from(svg.querySelectorAll(".lf-bar")).map(function(bar){
            var col=bar.parentElement, center=(+col.dataset.start + +col.dataset.end)/2;
            var match=old.find(function(item){return item.start<=center&&center<item.end;});
            var ratio=(center-first.start)/(last.end-first.start);
            var fromCenter=first.x+Math.max(0,Math.min(1,ratio))*chartWidth;
            var width=+bar.getAttribute("width"), height=+bar.getAttribute("height");
            return {bar:bar, x:+bar.getAttribute("x"), width:width, height:height,
              baseline:+bar.getAttribute("y")+height, fromCenter:fromCenter,
              fromWidth:match ? Math.min(width,match.w*0.56) : 0, fromHeight:match ? match.height : 0};
          });
          if(!bars.length)return;
          var start=performance.now();
          function frame(now){
            var p=Math.min(1,(now-start)/340), amount=1-Math.pow(1-p,3);
            bars.forEach(function(item){
              var width=item.fromWidth+(item.width-item.fromWidth)*amount;
              var height=item.fromHeight+(item.height-item.fromHeight)*amount;
              var center=item.fromCenter+(item.x+item.width/2-item.fromCenter)*amount;
              item.bar.setAttribute("x",center-width/2);
              item.bar.setAttribute("width",width);
              item.bar.setAttribute("y",item.baseline-height);
              item.bar.setAttribute("height",height);
            });
            if(p<1)zoomFrame=requestAnimationFrame(frame);
          }
          frame(start);
        }
        bindChart(panel);
        document.addEventListener("click",async function(e){
          var link=e.target.closest("#login-failures .range-chip");
          if(!link||e.button!==0||e.metaKey||e.ctrlKey||e.shiftKey||e.altKey)return;
          e.preventDefault();
          if(pending)pending.abort();
          if(link.hasAttribute("aria-current"))return;
          var request=new AbortController();
          pending=request;
          try{
            var response=await fetch(link.href,{signal:request.signal});
            if(!response.ok)throw Error("range response");
            var page=new DOMParser().parseFromString(await response.text(),"text/html");
            var next=page.getElementById("login-failures");
            var ranking=page.getElementById("login-failure-ranking");
            if(!next||!ranking)throw Error("range content");
            if(request.signal.aborted)return;
            var scrollY=window.scrollY;
            updateBars(next.querySelector(".lf-svg"));
            panel.querySelector("#login-trend-subtitle").textContent=next.querySelector("#login-trend-subtitle").textContent;
            panel.querySelector("#login-range-status").hidden=true;
            panel.querySelectorAll(".chart-periods .range-chip").forEach(function(tab){
              tab.classList.toggle("active",tab===link);
              if(tab===link)tab.setAttribute("aria-current","true");
              else tab.removeAttribute("aria-current");
            });
            document.getElementById("login-failure-ranking").replaceWith(ranking);
            bindChart(panel);
            document.querySelectorAll("#event-trend .range-chip").forEach(function(chip){
              var url=new URL(chip.href);
              url.searchParams.set("lf",new URL(link.href).searchParams.get("lf"));
              chip.href=url.href;
            });
            history.replaceState(history.state,"",link.href);
            if(window.scrollY!==scrollY)window.scrollTo({top:scrollY,behavior:"instant"});
          }catch(error){
            if(request.signal.aborted)return;
            var status=panel.querySelector("#login-range-status");
            status.hidden=false;
            status.textContent="집계 단위를 바꾸지 못했습니다. 다시 눌러 주세요.";
          }finally{
            if(pending===request)pending=null;
          }
        });
      })();