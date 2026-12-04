/* ============ Alert Sieve 降噪筛漏斗渲染器（共用） ============
   index.html 事件看板侧栏 与 screen.html 大屏面板 共用同一套绘制逻辑（参数化尺寸+调色板）。
   动效=功能的可视化：粒子流量比映射真实降噪比例（L1 聚合去重 / L2 白名单=AI 误报自动滤除 /
   L3 攻击链拼装通过 / L4 AI 研判），闸门标注真实筛选数（数字滚动），底部汇成 P0/P1/P2 输出条。
   无障碍硬要求：prefers-reduced-motion: reduce 时粒子动画停止，退化为静态分层条形图（每层宽度=数量比例）。
   性能：单 canvas、粒子上限 120、document.hidden 自动暂停、面板离屏跳过绘制、宽度/数字缓动跟随真实数据。
   颜色无字面量：palette 由宿主页面从 CSS 令牌解析后传入（index 用 .events-layout 局部 --sp-*，screen 用 :root）。 */
(function (global) {
'use strict';
var MAXP = 120;                     /* 粒子上限 */
var NG = 4;                         /* 筛网闸门数 */
var PADX = 14, TOPZ = 30, OUTZ = 30;

function clamp(v, lo, hi) { return v < lo ? lo : (v > hi ? hi : v); }
function lerp(a, b, t) { return a + (b - a) * t; }
function fmtN(n) { return Math.round(n || 0).toLocaleString('en-US'); }
/* 层宽比例：面积感近似（开方压缩），下限 0.34 防止漏斗收成细缝 */
function frac(count, base) { return base > 0 ? clamp(Math.sqrt(count / base), 0.34, 1) : 1; }

function initSieve(canvas, opts) {
  var pal = (opts && opts.palette) || {};
  var ctx = canvas.getContext('2d');
  var mq = global.matchMedia ? global.matchMedia('(prefers-reduced-motion: reduce)') : null;
  var reduced = !!(mq && mq.matches);
  var data = null;
  /* 闸门滚动数字：disp=当前显示值，tgt=真实目标值 */
  var disp = { raw: 0, l1: 0, l2: 0, l3: 0, l4: 0 };
  var tgt = { raw: 0, l1: 0, l2: 0, l3: 0, l4: 0 };
  var fcur = [1, 1, 1, 1, 1];       /* 各层漏斗宽度比例（缓动跟随真实比例） */
  var particles = [];
  var raf = 0, last = 0, spawnAcc = 0, glowT = 0, outGlow = 0;
  var w = 0, h = 0, dpr = 1, ro = null, dead = false;

  var GATES = [
    function (v) { return 'L1 聚合 −' + fmtN(v); },
    function (v) { return 'L2 白名单 −' + fmtN(v); },
    function (v) { return 'L3 攻击链拼装 通过' + fmtN(v); },
    function (v) { return 'L4 AI研判 确证' + fmtN(v); }
  ];

  /* ---- 几何：yTop→barY 之间 4 道闸门均分，宽度按 stage 比例分段线性插值 ---- */
  function geo() {
    var yTop = TOPZ, yBot = h - OUTZ, region = Math.max(40, yBot - yTop);
    var ys = [];
    for (var i = 0; i < NG; i++) ys.push(yTop + region * (i + 1) / (NG + 1));
    return { yTop: yTop, barY: yBot + 8, ys: ys, W: Math.max(60, w - PADX * 2), cx: w / 2 };
  }
  function halfW(g, stage) { return g.W * (fcur[stage] || 1) / 2; }
  function halfAtY(g, y) {
    var st = [[g.yTop, 0], [g.ys[0], 1], [g.ys[1], 2], [g.ys[2], 3], [g.ys[3], 4], [g.barY, 4]];
    if (y <= g.yTop) return halfW(g, 0);
    for (var i = 0; i < st.length - 1; i++) {
      if (y <= st[i + 1][0]) {
        var t = (y - st[i][0]) / Math.max(1, st[i + 1][0] - st[i][0]);
        return halfW(g, st[i][1]) * (1 - t) + halfW(g, st[i + 1][1]) * t;
      }
    }
    return halfW(g, 4);
  }
  function targetFracs() {
    if (!data) return fcur;
    var raw = Math.max(1, data.nRaw);
    var afterWl = Math.max(0, data.nEvents - data.autoFp);
    return [1, frac(data.nEvents, raw), frac(afterWl, raw), frac(afterWl, raw), frac(afterWl, raw)];
  }

  function resize() {
    var nw = canvas.clientWidth, nh = canvas.clientHeight;
    if (!nw || !nh) return;
    dpr = global.devicePixelRatio || 1;
    var bw = Math.round(nw * dpr), bh = Math.round(nh * dpr);
    if (canvas.width !== bw || canvas.height !== bh) { canvas.width = bw; canvas.height = bh; }
    w = nw; h = nh;
    if (reduced) drawStatic();
  }

  /* ---- 粒子：生成率∝n_raw，闸门按真实过滤比例随机消散，幸存者优先级着色 ---- */
  function spawn(g) {
    particles.push({ x: g.cx + (Math.random() - 0.5) * g.W * 0.9, y: g.yTop - 4,
      v: 85 + Math.random() * 55, a: 0.95, s: 2.2, gate: 0, dying: false, c: pal.accent });
  }
  function assignPriority(p) {
    var tot = (data.p0 || 0) + (data.p1 || 0) + (data.p2 || 0);
    if (tot <= 0) return;
    var r = Math.random() * tot;
    if (r < data.p0) { p.c = pal.p0; }
    else if (r < data.p0 + data.p1) { p.c = pal.p1; }
    else { p.c = pal.p2; }
  }
  function step(dt) {
    var g = geo();
    if (data.nRaw > 0) {
      spawnAcc += clamp(2 + data.nRaw / 4000, 3, 10) * dt;   /* 流量比∝原始告警量，封顶 */
      while (spawnAcc >= 1 && particles.length < MAXP) { spawnAcc--; spawn(g); }
      if (particles.length >= MAXP) spawnAcc = Math.min(spawnAcc, 1);
    }
    for (var i = particles.length - 1; i >= 0; i--) {
      var p = particles[i];
      p.y += p.v * dt;
      while (p.gate < NG && p.y >= g.ys[p.gate]) {
        if (p.gate === 0 && Math.random() < data.dedup / Math.max(1, data.nRaw)) p.dying = true;
        else if (p.gate === 1 && Math.random() < data.autoFp / Math.max(1, data.nEvents)) p.dying = true;
        else if (p.gate === NG - 1) assignPriority(p);
        p.gate++;
      }
      if (p.dying) { p.a -= dt * 2.4; p.s = Math.max(0.6, p.s - dt * 1.5); }
      if (p.y >= g.barY) { outGlow = Math.min(1, outGlow + dt * 4); p.a -= dt * 3; }
      if (p.a <= 0) particles.splice(i, 1);
    }
    outGlow = Math.max(0, outGlow - dt * 0.8);
  }

  function draw() {
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);
    if (!data) return;
    var g = geo();
    /* 顶部：原始告警涌入（真实数字滚动） */
    ctx.font = '11px Consolas,"Microsoft YaHei",monospace';
    ctx.textAlign = 'center'; ctx.fillStyle = pal.sub;
    ctx.fillText('原始告警 ' + fmtN(disp.raw), g.cx, 14);
    /* 漏斗壁（两道折线，宽度=各层幸存比例） */
    ctx.strokeStyle = pal.line; ctx.lineWidth = 1.5; ctx.setLineDash([]);
    [g.cx - halfW(g, 0), g.cx + halfW(g, 0)].forEach(function (x0, side) {
      ctx.beginPath(); ctx.moveTo(x0, g.yTop);
      for (var i = 0; i < NG; i++) ctx.lineTo(g.cx + (side ? 1 : -1) * halfW(g, i + 1), g.ys[i]);
      ctx.lineTo(g.cx + (side ? 1 : -1) * halfW(g, 4), g.barY);
      ctx.stroke();
    });
    /* 闸门：筛网虚线 + 中心发光节点（2s 周期脉冲，逐闸门相位错开）+ 真实筛选数标注 */
    for (var i = 0; i < NG; i++) {
      var y = g.ys[i], hw = halfW(g, i + 1);
      var pulse = 0.4 + 0.4 * Math.sin(glowT * Math.PI - i * 1.1);
      ctx.setLineDash([3, 4]); ctx.strokeStyle = pal.line; ctx.lineWidth = 1;
      ctx.beginPath(); ctx.moveTo(g.cx - hw, y); ctx.lineTo(g.cx + hw, y); ctx.stroke();
      ctx.setLineDash([]);
      ctx.save();
      ctx.globalAlpha = pulse;
      ctx.shadowColor = pal.accent; ctx.shadowBlur = 10 * pulse;
      ctx.fillStyle = pal.accent;
      ctx.beginPath();
      ctx.moveTo(g.cx, y - 5); ctx.lineTo(g.cx + 5, y); ctx.lineTo(g.cx, y + 5); ctx.lineTo(g.cx - 5, y);
      ctx.closePath(); ctx.fill();
      ctx.restore();
      ctx.textAlign = 'right'; ctx.fillStyle = pal.ink;
      ctx.fillText(GATES[i](disp['l' + (i + 1)]), w - PADX + 8, y - 6);
    }
    /* 底部输出条：P0/P1/P2 三段（宽度=真实计数占比），P0 段微光 */
    var tot = (data.p0 || 0) + (data.p1 || 0) + (data.p2 || 0);
    var bw = halfW(g, 4) * 2, bx = g.cx - bw / 2, by = g.barY;
    if (tot > 0) {
      var seq = [['p0', data.p0], ['p1', data.p1], ['p2', data.p2]];
      var ox = bx;
      ctx.save();
      if (outGlow > 0) { ctx.shadowColor = pal.accent; ctx.shadowBlur = 12 * outGlow; }
      seq.forEach(function (sg) {
        var sw = bw * (sg[1] / tot);
        if (sw > 0.5) { ctx.fillStyle = pal[sg[0]]; ctx.fillRect(ox, by, sw, 10); }
        ox += sw;
      });
      ctx.restore();
      /* 段内短标签（段宽足够才放，不遮挡） */
      ox = bx;
      ctx.font = '10px Consolas,"Microsoft YaHei",monospace'; ctx.textAlign = 'center';
      seq.forEach(function (sg) {
        var sw = bw * (sg[1] / tot);
        if (sw >= 30) { ctx.fillStyle = pal[sg[0]]; ctx.fillText(sg[0].toUpperCase(), ox + sw / 2, by + 20); }
        ox += sw;
      });
    }
    /* 粒子（P0 幸存者红色高亮辉光） */
    particles.forEach(function (p) {
      ctx.globalAlpha = clamp(p.a, 0, 1);
      if (p.c === pal.p0) { ctx.shadowColor = pal.p0; ctx.shadowBlur = 7; }
      else ctx.shadowBlur = 0;
      ctx.fillStyle = p.c;
      ctx.beginPath(); ctx.arc(p.x, p.y, p.s, 0, Math.PI * 2); ctx.fill();
      ctx.shadowBlur = 0;
    });
    ctx.globalAlpha = 1;
  }

  /* ---- 静态替代（reduced-motion）：分层条形图，每层宽度=数量比例 ---- */
  function drawStatic() {
    if (!data || !w || !h) return;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);
    var afterWl = Math.max(0, data.nEvents - data.autoFp);
    var rows = [
      ['原始涌入', data.nRaw, pal.accent],
      ['L1 聚合后', data.nEvents, pal.accent],
      ['L2 白名单后', afterWl, pal.accent],
      ['输出队列', (data.p0 || 0) + (data.p1 || 0) + (data.p2 || 0), pal.accent]
    ];
    var maxv = Math.max(1, rows[0][1]);
    var y = 12, lh = 15, barH = 9;
    ctx.font = '11px Consolas,"Microsoft YaHei",monospace';
    rows.forEach(function (r) {
      ctx.textAlign = 'left'; ctx.fillStyle = pal.sub;
      ctx.fillText(r[0], PADX, y + lh - 4);
      ctx.textAlign = 'right'; ctx.fillStyle = pal.ink;
      ctx.fillText(fmtN(r[1]), w - PADX, y + lh - 4);
      var bwv = (w - PADX * 2) * clamp(r[1] / maxv, 0, 1);
      if (bwv > 0) { ctx.fillStyle = r[2]; ctx.globalAlpha = 0.75; ctx.fillRect(PADX, y + lh, bwv, barH); ctx.globalAlpha = 1; }
      y += lh + barH + 8;
    });
    /* 输出段：P0/P1/P2 比例条 + 计数（颜色+文字双编码） */
    var tot = (data.p0 || 0) + (data.p1 || 0) + (data.p2 || 0);
    if (tot > 0) {
      y += 4;
      ctx.textAlign = 'left'; ctx.fillStyle = pal.sub;
      ctx.fillText('P0/P1/P2 队列', PADX, y + lh - 4);
      var bx = PADX, bmax = w - PADX * 2;
      [['p0', data.p0], ['p1', data.p1], ['p2', data.p2]].forEach(function (sg) {
        var sw = bmax * (sg[1] / tot);
        if (sw > 0.5) { ctx.fillStyle = pal[sg[0]]; ctx.fillRect(bx, y + lh, Math.max(1, sw - 2), barH); }
        if (sw >= 34) {
          ctx.textAlign = 'left'; ctx.fillStyle = pal[sg[0]];
          ctx.fillText(sg[0].toUpperCase() + ' ' + fmtN(sg[1]), bx, y + lh + barH + 11);
        }
        bx += sw;
      });
    }
  }

  /* ---- 主循环 ---- */
  function frame(ts) {
    raf = global.requestAnimationFrame(frame);
    if (dead || reduced) return;                 /* 静态模式不走 rAF 绘制 */
    if (document.hidden || !canvas.isConnected || !canvas.clientWidth) { last = ts; return; }
    var dt = Math.min(0.05, (ts - last) / 1000 || 0);
    last = ts;
    if (!data) return;
    var sp = Math.min(1, dt * 5);
    for (var k in tgt) disp[k] = lerp(disp[k], tgt[k], sp);
    var ft = targetFracs();
    for (var i = 0; i < 5; i++) fcur[i] = lerp(fcur[i], ft[i], Math.min(1, dt * 3));
    glowT += dt;
    draw();
    step(dt);
  }

  /* ---- 对外：update(真实数据) / destroy ---- */
  function update(d) {
    data = d;
    tgt = { raw: d.nRaw, l1: d.dedup, l2: d.autoFp,
      l3: Math.max(0, d.nEvents - d.autoFp), l4: d.threat };
    if (reduced) {
      disp = { raw: d.nRaw, l1: d.dedup, l2: d.autoFp, l3: tgt.l3, l4: d.threat };
      fcur = targetFracs();
      resize(); drawStatic();
    }
  }
  if (mq) {
    var onMq = function () {
      reduced = !!mq.matches; particles = [];
      if (reduced) { if (data) { update(data); } }
      else last = performance.now();
    };
    if (mq.addEventListener) mq.addEventListener('change', onMq);
    else if (mq.addListener) mq.addListener(onMq);
  }
  if (global.ResizeObserver) {
    ro = new ResizeObserver(function () { resize(); });
    ro.observe(canvas.parentElement || canvas);
  } else global.addEventListener('resize', resize);

  resize();
  last = performance.now();
  raf = global.requestAnimationFrame(frame);

  return {
    el: canvas,
    update: update,
    destroy: function () {
      dead = true;
      global.cancelAnimationFrame(raf);
      if (ro) ro.disconnect();
    }
  };
}
global.initSieve = initSieve;
})(window);
