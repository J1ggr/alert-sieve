/* ============ Alert Sieve 降噪筛芯渲染器 v3（共用） ============
   来源：docs/demo-sieve-v3.html 同款实现（真透视圆筒筛网 + 前后遮挡 + 业务比例筛除）。
   接口与旧版兼容：initSieve(canvas,opts) → {el,update,highlight,setPaused,refresh,destroy}。
   update({nRaw,nEvents,dedup,autoFp,p0,p1,p2,queue}) —— 缺 queue 时自行推导 queue=nEvents-autoFp。
   四条硬约束：
   1. canvas 只画图形、不画文字—— 文字与数字全部由 DOM 承载。
   2. 颜色只从页面令牌 --core-* 读取（getComputedStyle 十六进制转 rgb），渲染器无颜色字面量。
   3. 3D 感来自真实遮挡：后半筛网 → 粒子按景深排序 → 前半筛网。
   4. reduced-motion / 手动暂停 / 离屏 / 后台标签页任一成立即停止重绘，退化静态结构图（固定种子）。 */
function initSieve(canvas,opts){
  var o=opts||{},onLayout=o.onLayout||function(){};
  var ctx=canvas.getContext("2d");
  var mq=window.matchMedia?window.matchMedia("(prefers-reduced-motion: reduce)"):null;
  var reduced=!!(mq&&mq.matches),paused=false,dead=false,inView=true,data=null;
  var W=0,H=0,dpr=1,G=null,parts=[],ripples=[],lastRip=[-9,-9,-9,-9];
  var fcur=[1,1,1,1,1],spawnAcc=0,t=0,last=0,raf=0,outPulse=0,hi=-1;
  var DISC=[.16,.36,.56,.76],K=.24,MAX=360,BEAM=.74;
  var KEYS=["line","accent","noise","ice","reject","p0","p1","p2"],pal={};
  function clamp(v,a,b){return v<a?a:v>b?b:v;}
  function lerp(a,b,k){return a+(b-a)*k;}
  function col(k,a){var c=pal[k]||[255,255,255];return "rgba("+c[0]+","+c[1]+","+c[2]+","+a+")";}
  function readPalette(){
    var cs=getComputedStyle(document.documentElement);
    KEYS.forEach(function(k){var h=cs.getPropertyValue("--core-"+k).trim(),v=parseInt(h.slice(1),16);
      pal[k]=isNaN(v)?[255,255,255]:[(v>>16)&255,(v>>8)&255,v&255];});
  }
  /* 束流半径：幸存比例^0.45 压缩显示（下限 .18），再加逐层阶梯收缩——批次 22 实测
     (45,689→14,399→≈14,399) 在旧 ^0.3+平尾公式下 L2 之后几乎不变；阶梯收缩让
     逐层收敛肉眼可辨（纯视觉，闸门数字仍是真实业务口径） */
  var TAPER=[1,.82,.68,.55];
  function fracs(){
    if(!data)return fcur;
    var a=clamp(Math.pow(data.nEvents/Math.max(1,data.nRaw),.45),.18,1);
    var b=clamp(a*Math.pow(Math.max(0,data.nEvents-data.autoFp)/Math.max(1,data.nEvents),.45),.18,1);
    return [1,a,b*TAPER[1],b*TAPER[2],b*TAPER[3]];
  }
  /* 几何：4 道圆筒筛网等距（x = 16/36/56/76%）；腔体是直筒，束流在筛网之间收窄 */
  function geo(){
    var Rmax=Math.min(H*.38,W*.12),g={cy:H*.5,Rmax:Rmax,x:[],R:[],rb:[],th:Math.max(5,Rmax*.09)},i;
    for(i=0;i<4;i++){g.x.push(W*DISC[i]);g.R.push(Rmax*(1-i*.085));}
    for(i=0;i<5;i++)g.rb.push(Rmax*BEAM*fcur[i]);
    return g;
  }
  function rbAt(g,x){
    if(x<=0)return g.rb[0];
    for(var i=0;i<4;i++){if(x<=g.x[i]){var r0=g.rb[i],r1=g.rb[i+1],x0=i?g.x[i-1]:0;return r0+(r1-r0)*((x-x0)/(g.x[i]-x0));}}
    return g.rb[4];
  }
  function sy(g,p){return g.cy+p.r*rbAt(g,p.x)*Math.sin(p.th);}   /* 屏幕 y：粒子绕轴旋转后的投影 */
  function dp(p){return p.r*Math.cos(p.th);}                        /* 景深：正 = 靠近观察者 */

  /* ---- 粒子：注入速率只决定"看起来多快"，筛除概率才是业务比例 ---- */
  /* 每层装饰性剔除比例：幸存粒子密度随层递减，配合束流收窄读出"越降越少"（视觉层，不改闸门数字） */
  var EXTRA=[.22,.2,.15,.3];
  function deflect(p,g,i,c){
    var s=Math.sin(p.th)>=0?1:-1;
    p.mode=1;p.c=c;p.dt=0;p.dx=p.x;p.dy=sy(g,p);
    p.tx=g.x[i]+g.th+Math.random()*36-6;
    p.ty=g.cy+s*g.R[i]*(1.02+Math.random()*.3);
    if(t-lastRip[i]>.16){lastRip[i]=t;ripples.push({i:i,k:0});}
  }
  function gate(p,g){
    var i=p.st;
    if(i===0){if(Math.random()<data.dedup/Math.max(1,data.nRaw))deflect(p,g,0,"noise");else p.c="ice";}
    else if(i===1){if(Math.random()<data.autoFp/Math.max(1,data.nEvents))deflect(p,g,1,"reject");}
    else if(i===2)p.ch=1;
    else{var r=Math.random()*data.queue;p.c=r<data.p0?"p0":(r<data.p0+data.p1?"p1":"p2");p.v*=1.3;}
    p.st++;
    if(Math.random()<EXTRA[Math.min(3,i)])deflect(p,g,Math.min(3,i),i%2?"reject":"noise");
  }
  function step(dt,g){
    var V=Math.max(240,W*.28),RATE=Math.min(320,Math.max(160,W*.22)),i,p;
    spawnAcc+=RATE*dt;
    while(spawnAcc>=1&&parts.length<MAX){
      spawnAcc--;
      parts.push({x:-6-Math.random()*14,r:Math.sqrt(Math.random())*.92,th:Math.random()*Math.PI*2,v:V*(.82+Math.random()*.36),
        st:0,mode:0,a:0,c:"noise",ch:0,dt:0,dx:0,dy:0,tx:0,ty:0,y:0,_d:0});
    }
    if(parts.length>=MAX)spawnAcc=Math.min(spawnAcc,1);
    for(i=parts.length-1;i>=0;i--){
      p=parts[i];
      if(p.mode===1){
        p.dt+=dt/.5;
        if(p.dt>=1){parts.splice(i,1);continue;}
        var e=1-Math.pow(1-p.dt,2);
        p.x=lerp(p.dx,p.tx,e);p.y=lerp(p.dy,p.ty,e)-Math.sin(p.dt*Math.PI)*5;p.a=.9*(1-p.dt);continue;
      }
      p.x+=p.v*dt;p.a=Math.min(.9,p.a+dt*4);
      while(p.st<4&&p.x>=g.x[p.st])gate(p,g);
      if(p.mode===1){p.y=sy(g,p);continue;}
      p.y=sy(g,p);
      if(p.x>W-40)p.a=Math.min(p.a,.9*(W-p.x)/40);
      if(p.x>=W-4){if(outPulse<.5)outPulse=1;parts.splice(i,1);continue;}
    }
    outPulse=Math.max(0,outPulse-dt*2.2);
    for(i=ripples.length-1;i>=0;i--){ripples[i].k+=dt/.6;if(ripples[i].k>=1)ripples.splice(i,1);}
  }

  /* ---- 绘制 ---- */
  function chamber(g){
    var i,x,gr=ctx.createLinearGradient(0,g.cy-g.Rmax,0,g.cy+g.Rmax);
    gr.addColorStop(0,col("accent",0));gr.addColorStop(.5,col("accent",.045));gr.addColorStop(1,col("accent",0));
    ctx.fillStyle=gr;ctx.fillRect(0,g.cy-g.Rmax,W,g.Rmax*2);
    ctx.strokeStyle=col("line",.5);ctx.lineWidth=1;
    ctx.beginPath();ctx.moveTo(0,g.cy-g.Rmax);ctx.lineTo(W,g.cy-g.Rmax);ctx.moveTo(0,g.cy+g.Rmax);ctx.lineTo(W,g.cy+g.Rmax);ctx.stroke();
    /* 底部刻度尺：仪器感，不发光 */
    ctx.strokeStyle=col("line",.3);ctx.beginPath();
    for(x=20;x<W-10;x+=26){var lg=((x-20)/26)%5===0;ctx.moveTo(x,g.cy+g.Rmax);ctx.lineTo(x,g.cy+g.Rmax+(lg?6:3));}
    ctx.stroke();
    /* 筛网位置导引线 */
    ctx.setLineDash([1,5]);ctx.strokeStyle=col("line",.2);
    for(i=0;i<4;i++){ctx.beginPath();ctx.moveTo(g.x[i],g.cy-g.Rmax);ctx.lineTo(g.x[i],g.cy+g.Rmax);ctx.stroke();}
    ctx.setLineDash([]);
    ctx.setLineDash([2,7]);ctx.strokeStyle=col("accent",.24);ctx.beginPath();ctx.moveTo(0,g.cy);ctx.lineTo(W,g.cy);ctx.stroke();ctx.setLineDash([]);
    ctx.fillStyle=col("accent",.35);ctx.fillRect(0,g.cy-g.Rmax,2,g.Rmax*2);
  }
  /* 信号束：L1 之后沿轴心的净流（宽度=束流半径），上下沿细亮线让它读作"玻璃管" */
  function beam(g){
    var gr=ctx.createLinearGradient(g.x[0],0,W,0),a=g.rb[1],b=g.rb[2],c=g.rb[4];
    gr.addColorStop(0,col("accent",.03));gr.addColorStop(.82,col("accent",.15));gr.addColorStop(1,col("accent",.04));
    ctx.fillStyle=gr;ctx.beginPath();
    ctx.moveTo(g.x[0],g.cy-a);ctx.lineTo(g.x[1],g.cy-b);ctx.lineTo(g.x[2],g.cy-b);ctx.lineTo(g.x[3],g.cy-c);ctx.lineTo(W-18,g.cy-c);
    ctx.lineTo(W-18,g.cy+c);ctx.lineTo(g.x[3],g.cy+c);ctx.lineTo(g.x[2],g.cy+b);ctx.lineTo(g.x[1],g.cy+b);ctx.lineTo(g.x[0],g.cy+a);
    ctx.closePath();ctx.fill();
    ctx.strokeStyle=col("accent",.26);ctx.lineWidth=1;ctx.beginPath();
    ctx.moveTo(g.x[0],g.cy-a);ctx.lineTo(g.x[1],g.cy-b);ctx.lineTo(g.x[2],g.cy-b);ctx.lineTo(g.x[3],g.cy-c);ctx.lineTo(W-18,g.cy-c);
    ctx.moveTo(g.x[0],g.cy+a);ctx.lineTo(g.x[1],g.cy+b);ctx.lineTo(g.x[2],g.cy+b);ctx.lineTo(g.x[3],g.cy+c);ctx.lineTo(W-18,g.cy+c);ctx.stroke();
    /* 流动虚线：粒子稀疏时也能看出流向 */
    ctx.setLineDash([10,22]);ctx.lineDashOffset=-t*70;ctx.strokeStyle=col("accent",.5);ctx.lineWidth=1.2;
    ctx.beginPath();ctx.moveTo(g.x[0],g.cy);ctx.lineTo(W-18,g.cy);ctx.stroke();ctx.setLineDash([]);ctx.lineDashOffset=0;
    /* 层间收窄光带：每道筛网两侧短亮标示意束流在该层变细 */
    var k;
    for(k=1;k<4;k++){ctx.strokeStyle=col("accent",.16);ctx.lineWidth=1.6;
      ctx.beginPath();ctx.moveTo(g.x[k]-2,g.cy-g.rb[k]);ctx.lineTo(g.x[k]+2,g.cy-g.rb[k]);
      ctx.moveTo(g.x[k]-2,g.cy+g.rb[k]);ctx.lineTo(g.x[k]+2,g.cy+g.rb[k]);ctx.stroke();}
  }
  /* 圆筒筛网：前半（近端，亮）与后半（远端，暗）分开画，中间夹粒子 → 真实遮挡 */
  function ring(g,i,front,anim){
    var x=g.x[i],x2=x+g.th,R=g.R[i],rx=R*K,cy=g.cy,act=(hi===i),m=act?1.6:1,j,a,c,s;
    ctx.lineWidth=1;
    if(!front){
      ctx.strokeStyle=col("line",.20*m);ctx.beginPath();ctx.ellipse(x,cy,rx,R,0,Math.PI/2,Math.PI*1.5);ctx.stroke();
      ctx.strokeStyle=col("line",.11*m);ctx.beginPath();ctx.ellipse(x2,cy,rx,R,0,Math.PI/2,Math.PI*1.5);ctx.stroke();
      ctx.beginPath();
      for(j=0;j<10;j++){a=Math.PI/2+Math.PI*(j+.5)/10;c=Math.cos(a);s=Math.sin(a);
        ctx.moveTo(x+rx*.34*c,cy+R*.34*s);ctx.lineTo(x+rx*c,cy+R*s);}
      ctx.strokeStyle=col("line",.11*m);ctx.stroke();
      ctx.strokeStyle=col("line",.22*m);ctx.beginPath();
      ctx.moveTo(x,cy-R);ctx.lineTo(x2,cy-R);ctx.moveTo(x,cy+R);ctx.lineTo(x2,cy+R);ctx.stroke();
      return;
    }
    ctx.strokeStyle=col("line",.40*m);ctx.beginPath();ctx.ellipse(x,cy,rx,R,0,-Math.PI/2,Math.PI/2);ctx.stroke();
    ctx.strokeStyle=col("line",.26*m);ctx.beginPath();ctx.ellipse(x2,cy,rx,R,0,-Math.PI/2,Math.PI/2);ctx.stroke();
    ctx.beginPath();
    for(j=0;j<10;j++){a=-Math.PI/2+Math.PI*(j+.5)/10;c=Math.cos(a);s=Math.sin(a);
      ctx.moveTo(x+rx*.34*c,cy+R*.34*s);ctx.lineTo(x+rx*c,cy+R*s);}
    ctx.strokeStyle=col("line",.28*m);ctx.stroke();
    ctx.beginPath();ctx.ellipse(x,cy,rx*.68,R*.68,0,-Math.PI/2,Math.PI/2);ctx.stroke();
    ctx.beginPath();ctx.ellipse(x,cy,rx*.34,R*.34,0,-Math.PI/2,Math.PI/2);ctx.stroke();
    /* 近端前缘：强调色亮边 */
    ctx.strokeStyle=col("accent",act?1:.82);ctx.lineWidth=act?2.2:1.4;
    ctx.beginPath();ctx.ellipse(x2,cy,rx,R,0,-Math.PI/2,Math.PI/2);ctx.stroke();
    /* 镜面高光弧 */
    ctx.strokeStyle=col("ice",act?.5:.26);ctx.lineWidth=1;
    ctx.beginPath();ctx.ellipse(x2,cy,rx,R,0,-Math.PI*.30,Math.PI*.06);ctx.stroke();
    /* 轴心毂 */
    ctx.strokeStyle=col("accent",.85);ctx.lineWidth=1.3;ctx.beginPath();ctx.ellipse(x,cy,rx*.12,R*.12,0,0,Math.PI*2);ctx.stroke();
    /* 外缘刻度 */
    ctx.strokeStyle=col("line",act?.85:.5);ctx.beginPath();
    for(j=0;j<24;j++){a=j/24*Math.PI*2;c=Math.cos(a);s=Math.sin(a);
      ctx.moveTo(x2+rx*c,cy+R*s);ctx.lineTo(x2+rx*1.09*c,cy+R*1.09*s);}
    ctx.stroke();
    if(!anim)return;
    /* 沿前缘运行的扫描亮点 */
    var ph=t*1.4+i*1.25,px=x2+rx*Math.cos(ph),py=cy+R*Math.sin(ph);
    ctx.lineCap="round";
    ctx.strokeStyle=col("accent",.16);ctx.lineWidth=4;ctx.beginPath();ctx.ellipse(x2,cy,rx,R,0,ph-.9,ph);ctx.stroke();
    ctx.strokeStyle=col("accent",.95);ctx.lineWidth=2;ctx.beginPath();ctx.ellipse(x2,cy,rx,R,0,ph-.26,ph);ctx.stroke();
    ctx.fillStyle=col("accent",.2);ctx.beginPath();ctx.arc(px,py,7,0,Math.PI*2);ctx.fill();
    ctx.fillStyle=col("accent",1);ctx.beginPath();ctx.arc(px,py,2.2,0,Math.PI*2);ctx.fill();
  }
  function drawParts(g,list){
    var i,j,p,order=list.slice();
    for(i=0;i<order.length;i++)order[i]._d=order[i].mode===1?0:dp(order[i]);
    order.sort(function(a,b){return a._d-b._d;});
    ctx.lineCap="round";
    for(i=0;i<order.length;i++){
      p=order[i];
      var a=p.a*(.55+.45*((p._d+1)/2)),y=p.y;
      if(p.mode===1){ctx.fillStyle=col(p.c,a*.85);ctx.beginPath();ctx.arc(p.x,y,1.5,0,Math.PI*2);ctx.fill();continue;}
      if(p.c==="noise"){ctx.strokeStyle=col("noise",a*.85);ctx.lineWidth=1.2;ctx.beginPath();ctx.moveTo(p.x-10,y);ctx.lineTo(p.x,y);ctx.stroke();continue;}
      ctx.strokeStyle=col(p.c,a);ctx.lineWidth=1.5;ctx.beginPath();ctx.moveTo(p.x-14,y);ctx.lineTo(p.x,y);ctx.stroke();
      ctx.fillStyle=col(p.c,a*.16);ctx.beginPath();ctx.arc(p.x,y,6,0,Math.PI*2);ctx.fill();
      ctx.fillStyle=col(p.c,a);ctx.beginPath();ctx.arc(p.x,y,1.9,0,Math.PI*2);ctx.fill();
    }
    /* L3：幸存粒子连线成链 */
    ctx.strokeStyle=col("accent",.4);ctx.lineWidth=1;
    for(i=0;i<order.length;i++)for(j=i+1;j<order.length;j++){var A=order[i],B=order[j];
      if(A.ch&&B.ch&&A.mode===0&&B.mode===0&&Math.abs(A.x-B.x)<80&&Math.abs(A.y-B.y)<60){
        ctx.globalAlpha=Math.min(A.a,B.a);ctx.beginPath();ctx.moveTo(A.x,A.y);ctx.lineTo(B.x,B.y);ctx.stroke();}}
    ctx.globalAlpha=1;
  }
  function drawRipples(g){
    ctx.lineWidth=1.4;
    for(var i=0;i<ripples.length;i++){var r=ripples[i],q=1+.3*r.k;
      ctx.strokeStyle=col("accent",.3*(1-r.k));ctx.beginPath();ctx.ellipse(g.x[r.i],g.cy,g.R[r.i]*K*q,g.R[r.i]*q,0,0,Math.PI*2);ctx.stroke();}
  }
  function drawOutlet(g){
    var c=g.rb[4],og=ctx.createLinearGradient(W-96,0,W,0),s;
    og.addColorStop(0,col("accent",0));og.addColorStop(1,col("accent",.10+.32*outPulse));
    ctx.fillStyle=og;ctx.fillRect(W-96,g.cy-c*1.4,96,c*2.8);
    var rg=ctx.createRadialGradient(W-16,g.cy,0,W-16,g.cy,26);
    rg.addColorStop(0,col("accent",.30+.25*outPulse));rg.addColorStop(1,col("accent",0));
    ctx.fillStyle=rg;ctx.beginPath();ctx.arc(W-16,g.cy,26,0,Math.PI*2);ctx.fill();
    ctx.save();ctx.translate(W-16,g.cy);ctx.rotate(Math.PI/4);
    s=5+outPulse*2.5;
    ctx.fillStyle=col("accent",.22);ctx.fillRect(-s*1.9,-s*1.9,s*3.8,s*3.8);
    ctx.fillStyle=col("accent",1);ctx.fillRect(-s,-s,s*2,s*2);ctx.restore();
  }
  function draw(g){
    var i;
    ctx.setTransform(dpr,0,0,dpr,0,0);ctx.clearRect(0,0,W,H);
    chamber(g);
    for(i=0;i<4;i++)ring(g,i,false,false);
    beam(g);
    drawParts(g,parts);
    for(i=0;i<4;i++)ring(g,i,true,true);
    drawRipples(g);drawOutlet(g);
  }
  /* 静态退化图：固定种子生成一批代表性粒子，保证"不动也能读懂流向" */
  function seedStatic(g){
    var s=20261207,rd=function(){s=(s*1664525+1013904223)>>>0;return s/4294967296;},arr=[],i,st,x,r,th;
    for(i=0;i<54;i++){
      x=rd()*W*.96;r=Math.sqrt(rd())*.9;th=rd()*Math.PI*2;st=0;
      while(st<4&&x>=g.x[st])st++;
      arr.push({x:x,r:r,th:th,mode:0,a:.72,c:st===0?"noise":"ice",ch:st>=2?1:0,y:g.cy+r*rbAt(g,x)*Math.sin(th)});
    }
    for(i=0;i<14;i++){
      st=i%2;x=g.x[st]+rd()*40-10;
      arr.push({x:x,r:1,th:0,mode:1,a:.5,c:st?"reject":"noise",ch:0,y:g.cy+(rd()<.5?-1:1)*g.R[st]*(1.05+rd()*.25)});
    }
    return arr;
  }
  function drawStatic(g){
    var i;
    ctx.setTransform(dpr,0,0,dpr,0,0);ctx.clearRect(0,0,W,H);
    chamber(g);
    for(i=0;i<4;i++)ring(g,i,false,false);
    beam(g);
    drawParts(g,seedStatic(g));
    for(i=0;i<4;i++)ring(g,i,true,false);
    drawOutlet(g);
  }

  function frame(ts){
    raf=requestAnimationFrame(frame);
    if(dead)return;
    if(reduced||paused||!inView||document.hidden||!W||!H||!data){last=ts;return;}
    var dt=Math.min(.05,(ts-last)/1000||0);last=ts;
    var ft=fracs(),i;
    for(i=0;i<5;i++)fcur[i]=lerp(fcur[i],ft[i],Math.min(1,dt*3));
    t+=dt;G=geo();draw(G);step(dt,G);
  }
  function resize(){
    var nw=canvas.clientWidth,nh=canvas.clientHeight;if(!nw||!nh)return;
    /* 计算样式宽度是未取整、未缩放的布局像素：大屏舞台被 transform:scale 后 getBoundingClientRect 会变小，不能用 */
    var fw=parseFloat(getComputedStyle(canvas).width)||nw,sc=1;
    try{sc=canvas.getBoundingClientRect().width/fw||1;}catch(e){sc=1;}
    dpr=Math.min(2.5,(window.devicePixelRatio||1)*sc);W=nw;H=nh;
    canvas.width=Math.round(W*dpr);canvas.height=Math.round(H*dpr);
    onLayout(DISC.map(function(d){return fw*d;}));   /* 层卡片中心 = 筛网中心 */
    if(data&&(reduced||paused)){G=geo();drawStatic(G);}
  }
  function rest(){if(data&&W&&H){G=geo();drawStatic(G);}}
  if(mq){var onMq=function(){reduced=!!mq.matches;parts=[];ripples=[];rest();last=performance.now();};
    if(mq.addEventListener)mq.addEventListener("change",onMq);else if(mq.addListener)mq.addListener(onMq);}
  if("IntersectionObserver" in window){new IntersectionObserver(function(en){inView=en[0].isIntersecting;last=performance.now();},{threshold:0}).observe(canvas);}
  if(window.ResizeObserver){new ResizeObserver(function(){resize();}).observe(canvas.parentElement||canvas);}
  else window.addEventListener("resize",resize);
  readPalette();resize();last=performance.now();raf=requestAnimationFrame(frame);
  return {
    el:canvas,
    /* 与现有 sieve-funnel.js 的 update({nRaw,nEvents,dedup,autoFp,p0,p1,p2}) 兼容：缺 queue 时自行推导 */
    update:function(d){data=d;if(data.queue==null)data.queue=Math.max(0,(d.nEvents||0)-(d.autoFp||0));
      fcur=fracs();rest();},  /* 静态退化（reduced-motion/暂停）也要用收窄后的束流半径，不等首帧 lerp */
    highlight:function(i){hi=i;rest();},
    setPaused:function(b){paused=!!b;parts=[];ripples=[];outPulse=0;rest();last=performance.now();},
    refresh:function(){readPalette();rest();},
    destroy:function(){dead=true;cancelAnimationFrame(raf);}
  };
}
window.initSieve = initSieve;
