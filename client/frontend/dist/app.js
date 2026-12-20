(function () {
  'use strict';

  const appApi = () => (window.go && window.go.main && window.go.main.App) ? window.go.main.App : null;
  const $ = (id) => document.getElementById(id);
  const clamp = (v, min, max) => Math.max(min, Math.min(max, v));
  const easeOutExpo = (t) => (t === 1 ? 1 : 1 - Math.pow(2, -10 * t));

  const ORDER_KEY = 'phprelay_bento_order_v1';

  let config = {
    active_profile_id: 'preview-node',
    listen_addr: '127.0.0.1:18080',
    enable_connect_mitm: false,
    routing_mode: 'single',
    routing_rules: [],
    profiles: [{
      id: 'preview-node',
      name: 'Demo PHP Gateway',
      endpoint: 'https://relay.example.com/relay.php',
      secret: 'demo-configured',
      encrypt: true,
      timeout_sec: 20,
      follow_redirects: true,
      insecure_skip_verify: false,
      disabled: false,
    }],
  };

  let serverStatus = {
    running: false,
    listen_addr: '127.0.0.1:18080',
    routing_mode: 'single',
    total_requests: 0,
    failed_requests: 0,
    failover_count: 0,
    total_bytes_in: 0,
    total_bytes_out: 0,
    up_speed_bps: 0,
    down_speed_bps: 0,
    req_per_sec: 0,
    speed_history: [],
    nodes: [],
  };
  let heroChartMode = 'traffic';

  let globalTunnel = { enabled: false, bypass: '', addr: '' };
  let caInfo = { exists: false, cert_path: '', fingerprint: '', not_after: '' };
  let latencySamples = [42, 38, 51, 36, 44, 33, 41, 29, 37, 32];
  let lastPing = null;
  let logs = [];
  let logFilter = 'all';
  let editingId = '';
  let toastTimer = null;
  let isAggregated = false;
  let activeOriginEl = null;
  let activePanelEl = null;
  let lastNavTop = 0;

  // Dynamic gateway tasks for Spatial Card Expansion (6 items => 4 + 2 wrapping grid)
  function buildTasks() {
    const active = getActiveProfile();
    const hasSecret = !!(active && active.secret && active.secret.length >= 16);
    const isHttps = !!(active && /^https:\/\//i.test(active.endpoint));
    const encOn = !!(active && active.encrypt);
    const pingOk = !!(lastPing && lastPing.ok);
    const running = !!serverStatus.running;
    const tested = (serverStatus.total_requests || 0) > 0;

    return [
      { id: 't1', title: '配置强随机密钥', tag: hasSecret ? 'done' : 'todo', tagText: hasSecret ? '已完成' : '待处理', desc: '确保本地与 server/relay.php 中的 RELAY_SECRET 完全一致（建议 ≥ 32 字节）。', action: 'tab:nodes', cta: '打开节点配置' },
      { id: 't2', title: '启用 HTTPS 端点', tag: isHttps ? 'done' : 'todo', tagText: isHttps ? '已加密' : '建议开启', desc: '生产环境建议启用 REQUIRE_HTTPS，避免明文暴露请求元信息。', action: 'tab:nodes', cta: '检查端点 URL' },
      { id: 't3', title: 'AES-256-GCM 封装', tag: encOn ? 'done' : 'todo', tagText: encOn ? '已开启' : '未开启', desc: '为 JSON 载荷叠加端到端 12B IV + 16B Tag 认证加密。', action: 'tab:nodes', cta: '切换加密选项' },
      { id: 't4', title: '远端节点 Ping 探测', tag: pingOk ? 'done' : 'todo', tagText: pingOk ? `${lastPing.latency_ms}ms` : '未探测', desc: '校验 PHP 版本、cURL、OpenSSL 扩展及执行超时限制。', action: 'ping', cta: '立即探测' },
      { id: 't5', title: '启动本地转发网关', tag: running ? 'done' : 'todo', tagText: running ? '运行中' : '已停止', desc: '监听本地回环端口，提供 Query / Prefix / Header 三种调用模式。', action: 'toggle', cta: running ? '停止网关' : '启动网关' },
      { id: 't6', title: '发起端到端请求测试', tag: tested ? 'done' : 'todo', tagText: tested ? `已完成 ${serverStatus.total_requests} 次` : '待验证', desc: '通过请求测试器发送真实 GET/POST 并核对响应头与耗时。', action: 'tab:tester', cta: '前往测试器' },
    ];
  }

  function showToast(msg) {
    const el = $('toast');
    el.textContent = msg;
    el.classList.add('show');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.remove('show'), 2600);
  }

  function formatBytes(n) {
    if (!n || n <= 0) return '0 B';
    const units = ['B', 'KB', 'MB', 'GB'];
    let i = 0;
    let val = n;
    while (val >= 1024 && i < units.length - 1) { val /= 1024; i++; }
    return `${val.toFixed(i === 0 ? 0 : 1)} ${units[i]}`;
  }

  function getActiveProfile() {
    if (!config.profiles || config.profiles.length === 0) return null;
    return config.profiles.find((p) => p.id === config.active_profile_id) || config.profiles[0];
  }

  /* ==================== 1. Liquid Glass Droplet Nav Pill ==================== */
  function moveLiquidPill(targetBtn, immediate = false) {
    const head = $('navLiquidPill');
    const trail = $('navLiquidTrail');
    if (!head || !trail || !targetBtn) return;

    const top = targetBtn.offsetTop;
    const h = targetBtn.offsetHeight;

    if (immediate) {
      head.style.transition = 'none';
      trail.style.transition = 'none';
      head.style.transform = `translate3d(0, ${top}px, 0)`;
      head.style.height = `${h}px`;
      trail.style.transform = `translate3d(0, ${top}px, 0)`;
      trail.style.height = `${h}px`;
      lastNavTop = top;
      requestAnimationFrame(() => {
        head.style.transition = '';
        trail.style.transition = '';
      });
      return;
    }

    // Stretch droplet bridge along travel direction during transition
    const minY = Math.min(lastNavTop, top);
    const stretchH = Math.abs(top - lastNavTop) + h;
    trail.style.transform = `translate3d(0, ${minY}px, 0)`;
    trail.style.height = `${stretchH}px`;

    head.style.transform = `translate3d(0, ${top}px, 0)`;
    head.style.height = `${h}px`;

    // Contract droplet smoothly into destination
    setTimeout(() => {
      trail.style.transform = `translate3d(0, ${top}px, 0)`;
      trail.style.height = `${h}px`;
    }, 125);

    lastNavTop = top;
  }

  function switchTab(tabName) {
    const navBtns = Array.from(document.querySelectorAll('.nav-btn'));
    navBtns.forEach((btn) => {
      const isActive = btn.dataset.tab === tabName;
      btn.classList.toggle('active', isActive);
      if (isActive) moveLiquidPill(btn);
    });

    document.querySelectorAll('.dock-item[data-dock-action^="tab:"]').forEach((d) => {
      d.classList.toggle('active', d.dataset.dockAction === `tab:${tabName}`);
    });

    document.querySelectorAll('.tab-panel').forEach((panel) => {
      panel.classList.toggle('active', panel.id === `tab-${tabName}`);
    });

    if (tabName === 'dashboard') {
      requestAnimationFrame(() => {
        updateSegmented($('chartModeSeg'));
        runDataAwakening(false);
      });
    }
    if (tabName === 'nodes') requestAnimationFrame(() => updateSegmented($('routingModeSeg')));
    if (tabName === 'rules') requestAnimationFrame(() => renderRules());
    if (tabName === 'tester') requestAnimationFrame(() => updateSegmented($('testerSeg')));
    if (tabName === 'logs') requestAnimationFrame(() => updateSegmented($('logFilterSeg')));
  }

  /* ==================== 04. Sliding Highlight Segmented Control ==================== */
  function updateSegmented(container) {
    if (!container) return;
    const thumb = container.querySelector('.seg-thumb');
    const active = container.querySelector('.seg-btn.active');
    if (!thumb || !active) return;
    thumb.style.width = `${active.offsetWidth}px`;
    thumb.style.transform = `translate3d(${active.offsetLeft - 3}px, 0, 0)`;
  }

  function initSegmented(container, onSelect) {
    if (!container) return;
    container.querySelectorAll('.seg-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        container.querySelectorAll('.seg-btn').forEach((b) => b.classList.toggle('active', b === btn));
        updateSegmented(container);
        if (onSelect) onSelect(btn);
      });
    });
    updateSegmented(container);
  }

  /* ==================== 2. Spotlight + Edge Glow + 3D Tilt (<=4deg) ==================== */
  function initSpotlightAndTilt() {
    document.querySelectorAll('.spotlight-card').forEach((card) => {
      if (card.dataset.spotBound) return;
      card.dataset.spotBound = '1';
      const maxTilt = Math.min(4, parseFloat(card.dataset.tiltMax || '3.5'));

      card.addEventListener('pointermove', (e) => {
        if (card.classList.contains('dragging') || isAggregated) return;
        const rect = card.getBoundingClientRect();
        const x = e.clientX - rect.left;
        const y = e.clientY - rect.top;
        const px = clamp(x / rect.width, 0, 1);
        const py = clamp(y / rect.height, 0, 1);

        card.style.setProperty('--mx', `${x}px`);
        card.style.setProperty('--my', `${y}px`);
        card.style.setProperty('--spot-alpha', '1');
        card.style.setProperty('--ry', `${((px - 0.5) * 2 * maxTilt).toFixed(2)}deg`);
        card.style.setProperty('--rx', `${((0.5 - py) * 2 * maxTilt).toFixed(2)}deg`);
      });

      card.addEventListener('pointerleave', () => {
        card.style.setProperty('--spot-alpha', '0');
        card.style.setProperty('--rx', '0deg');
        card.style.setProperty('--ry', '0deg');
      });
    });
  }

  /* ==================== 5. Floating Glass Dock (Magnification Wave) ==================== */
  function initGlassDock() {
    const dock = $('glassDock');
    const items = Array.from(dock.querySelectorAll('.dock-item'));

    dock.addEventListener('pointermove', (e) => {
      items.forEach((item) => {
        const rect = item.getBoundingClientRect();
        const center = rect.left + rect.width / 2;
        const dist = e.clientX - center;
        const absDist = Math.abs(dist);
        const influence = Math.exp(-(absDist * absDist) / (2 * 64 * 64));
        const scale = 1 + influence * 0.52;
        const lift = -influence * 13;
        // Subtle horizontal repulsion so neighbors gently flow left/right
        const nudge = dist === 0 ? 0 : (Math.sign(dist) * -1) * Math.sin(clamp(absDist / 90, 0, 1) * Math.PI) * 5;
        item.style.transition = 'transform 0.08s linear';
        item.style.transform = `translate3d(${nudge.toFixed(1)}px, ${lift.toFixed(1)}px, 0) scale(${scale.toFixed(3)})`;
      });
    });

    dock.addEventListener('pointerleave', () => {
      items.forEach((item) => {
        item.style.transition = 'transform 0.36s cubic-bezier(0.22, 1.3, 0.36, 1)';
        item.style.transform = 'translate3d(0, 0, 0) scale(1)';
      });
    });

    items.forEach((item) => {
      item.addEventListener('click', () => {
        const action = item.dataset.dockAction || '';
        if (action.startsWith('tab:')) {
          switchTab(action.slice(4));
        } else if (action === 'tasks') {
          openTasksSpatialPanel($('tasksSourceCard'));
        } else if (action === 'aggregate') {
          switchTab('dashboard');
          toggleAggregate();
        } else if (action === 'ping') {
          pingActive();
        }
      });
    });
  }

  /* ==================== 01. Data Awakening (Count-Up + SVG Draw) ==================== */
  function animateNumber(el, target, formatter, duration = 900) {
    if (!el) return;
    const startVal = 0;
    const startTime = performance.now();
    function tick(now) {
      const t = clamp((now - startTime) / duration, 0, 1);
      const val = startVal + (target - startVal) * easeOutExpo(t);
      el.textContent = formatter(val);
      if (t < 1) requestAnimationFrame(tick);
      else el.textContent = formatter(target);
    }
    requestAnimationFrame(tick);
  }

  function formatSpeed(bps) {
    return `${formatBytes(bps)}/s`;
  }

  function renderTrafficChart(history, animateDraw = false) {
    const svgW = 560;
    const svgH = 156;
    const padX = 12;
    const padTop = 18;
    const padBot = 18;
    const pts = (history && history.length >= 2) ? history : Array.from({ length: 12 }, () => ({ up_bps: 0, down_bps: 0 }));
    const maxV = Math.max(1024, ...pts.map((p) => Math.max(p.down_bps || 0, p.up_bps || 0)));

    const buildLine = (key) => {
      const coords = pts.map((p, i) => ({
        x: padX + (i / (pts.length - 1)) * (svgW - padX * 2),
        y: padTop + (1 - ((p[key] || 0) / maxV)) * (svgH - padTop - padBot),
      }));
      let d = `M ${coords[0].x.toFixed(1)},${coords[0].y.toFixed(1)}`;
      for (let i = 1; i < coords.length; i++) {
        const prev = coords[i - 1];
        const cur = coords[i];
        const cx = (prev.x + cur.x) / 2;
        d += ` C ${cx.toFixed(1)},${prev.y.toFixed(1)} ${cx.toFixed(1)},${cur.y.toFixed(1)} ${cur.x.toFixed(1)},${cur.y.toFixed(1)}`;
      }
      return { d, coords };
    };

    const down = buildLine('down_bps');
    const up = buildLine('up_bps');
    const line = $('trendLinePath');
    const upLine = $('trendUpLinePath');
    const area = $('trendAreaPath');
    const dotsGroup = $('trendDots');
    if (!line || !area || !upLine || !dotsGroup) return;

    line.setAttribute('d', down.d);
    upLine.setAttribute('d', up.d);
    upLine.style.display = '';
    area.setAttribute('d', `${down.d} L ${down.coords[down.coords.length - 1].x.toFixed(1)},${svgH - 8} L ${down.coords[0].x.toFixed(1)},${svgH - 8} Z`);
    area.classList.add('drawn');
    dotsGroup.innerHTML = '';

    $('chartLegendText').textContent = '青色下行 ↓ · 紫色虚线上行 ↑（每秒实时刷新）';
    const peak = Math.max(...pts.map((p) => Math.max(p.down_bps || 0, p.up_bps || 0)));
    $('chartAvgLabel').textContent = `峰值 ${formatSpeed(peak)}`;

    if (animateDraw) {
      const len = line.getTotalLength();
      line.style.transition = 'none';
      line.style.strokeDasharray = `${len}`;
      line.style.strokeDashoffset = `${len}`;
      line.getBoundingClientRect();
      line.style.transition = 'stroke-dashoffset 0.8s cubic-bezier(0.16, 1, 0.3, 1)';
      line.style.strokeDashoffset = '0';
    } else {
      line.style.strokeDasharray = '';
      line.style.strokeDashoffset = '';
    }
  }

  function renderHeroChart(animateDraw = false) {
    if (heroChartMode === 'traffic') {
      renderTrafficChart(serverStatus.speed_history || [], animateDraw);
    } else {
      const upLine = $('trendUpLinePath');
      if (upLine) upLine.style.display = 'none';
      $('chartLegendText').textContent = '远端 Ping 采样延迟曲线（左至右数据唤醒绘制）';
      renderTrendChart(latencySamples, animateDraw);
    }
  }

  function renderTrendChart(samples, animateDraw = true) {
    const svgW = 560;
    const svgH = 156;
    const padX = 16;
    const padTop = 20;
    const padBot = 20;
    const pts = samples.length >= 2 ? samples : [35, 38, 34, 40];
    const minV = Math.max(0, Math.min(...pts) - 8);
    const maxV = Math.max(minV + 12, Math.max(...pts) + 8);

    const coords = pts.map((v, i) => {
      const x = padX + (i / (pts.length - 1)) * (svgW - padX * 2);
      const y = padTop + (1 - (v - minV) / (maxV - minV)) * (svgH - padTop - padBot);
      return { x, y, v };
    });

    // Smooth cubic bezier path
    let d = `M ${coords[0].x.toFixed(1)},${coords[0].y.toFixed(1)}`;
    for (let i = 1; i < coords.length; i++) {
      const prev = coords[i - 1];
      const cur = coords[i];
      const cx = (prev.x + cur.x) / 2;
      d += ` C ${cx.toFixed(1)},${prev.y.toFixed(1)} ${cx.toFixed(1)},${cur.y.toFixed(1)} ${cur.x.toFixed(1)},${cur.y.toFixed(1)}`;
    }

    const line = $('trendLinePath');
    const area = $('trendAreaPath');
    const dotsGroup = $('trendDots');
    if (!line || !area || !dotsGroup) return;

    line.setAttribute('d', d);
    const areaD = `${d} L ${coords[coords.length - 1].x.toFixed(1)},${svgH - 8} L ${coords[0].x.toFixed(1)},${svgH - 8} Z`;
    area.setAttribute('d', areaD);

    dotsGroup.innerHTML = '';
    coords.forEach((c, idx) => {
      const dot = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
      dot.setAttribute('cx', c.x.toFixed(1));
      dot.setAttribute('cy', c.y.toFixed(1));
      dot.setAttribute('r', '3.5');
      dot.setAttribute('class', 'trend-dot');
      if (animateDraw) {
        dot.style.transitionDelay = `${240 + idx * 55}ms`;
      } else {
        dot.classList.add('drawn');
      }
      dotsGroup.appendChild(dot);
    });

    const avg = Math.round(pts.reduce((a, b) => a + b, 0) / pts.length);
    $('chartAvgLabel').textContent = `平均 ${avg} ms`;

    if (animateDraw) {
      area.classList.remove('drawn');
      const len = line.getTotalLength();
      line.style.transition = 'none';
      line.style.strokeDasharray = `${len}`;
      line.style.strokeDashoffset = `${len}`;
      line.getBoundingClientRect(); // force reflow
      line.style.transition = 'stroke-dashoffset 1.05s cubic-bezier(0.16, 1, 0.3, 1)';
      line.style.strokeDashoffset = '0';
      requestAnimationFrame(() => {
        area.classList.add('drawn');
        dotsGroup.querySelectorAll('.trend-dot').forEach((el) => el.classList.add('drawn'));
      });
    } else {
      line.style.strokeDasharray = '';
      line.style.strokeDashoffset = '';
      area.classList.add('drawn');
    }
  }

  function animateMiniSparks() {
    document.querySelectorAll('.mini-spark .wake-path').forEach((p, idx) => {
      const len = p.getTotalLength();
      p.style.transition = 'none';
      p.style.strokeDasharray = `${len}`;
      p.style.strokeDashoffset = `${len}`;
      p.getBoundingClientRect();
      p.style.transition = `stroke-dashoffset 0.85s cubic-bezier(0.16, 1, 0.3, 1) ${120 + idx * 80}ms`;
      p.style.strokeDashoffset = '0';
    });
  }

  function runDataAwakening(forceReplay = true) {
    const items = Array.from(document.querySelectorAll('#bentoGrid .wake-item'));
    if (forceReplay) {
      items.forEach((el) => {
        el.classList.remove('awakened');
        el.style.transitionDelay = '0ms';
      });
      // Force layout reset
      void $('bentoGrid').offsetHeight;
    }

    items.forEach((el, idx) => {
      el.style.transitionDelay = `${idx * 55}ms`;
      requestAnimationFrame(() => el.classList.add('awakened'));
      setTimeout(() => { el.style.transitionDelay = '0ms'; }, 750 + idx * 60);
    });

    const totalReq = serverStatus.total_requests || 0;
    const latestLat = lastPing && lastPing.ok ? lastPing.latency_ms : (latencySamples.length ? latencySamples[latencySamples.length - 1] : 0);

    animateNumber($('statTotal'), totalReq, (v) => String(Math.round(v)), 850);
    if (lastPing && lastPing.ok) {
      animateNumber($('statLatency'), latestLat, (v) => `${Math.round(v)} ms`, 800);
    }

    renderHeroChart(true);
    animateMiniSparks();
  }

  /* ==================== 02. Free Module Drag (FLIP Reflow) ==================== */
  function loadSavedOrder() {
    try {
      const saved = JSON.parse(localStorage.getItem(ORDER_KEY) || 'null');
      if (!Array.isArray(saved) || saved.length === 0) return;
      const grid = $('bentoGrid');
      saved.forEach((id) => {
        const el = grid.querySelector(`.bento-item[data-module-id="${id}"]`);
        if (el) grid.appendChild(el);
      });
    } catch (_) {}
  }

  function saveCurrentOrder() {
    const ids = Array.from($('bentoGrid').children).map((el) => el.dataset.moduleId);
    try { localStorage.setItem(ORDER_KEY, JSON.stringify(ids)); } catch (_) {}
  }

  function flipSiblings(grid, mutate, excludeEl) {
    const items = Array.from(grid.children).filter((el) => el !== excludeEl);
    const first = new Map(items.map((el) => [el, el.getBoundingClientRect()]));
    mutate();
    items.forEach((el) => {
      const f = first.get(el);
      const l = el.getBoundingClientRect();
      const dx = f.left - l.left;
      const dy = f.top - l.top;
      if (Math.abs(dx) > 0.5 || Math.abs(dy) > 0.5) {
        el.animate(
          [
            { transform: `translate3d(${dx}px, ${dy}px, 0)` },
            { transform: 'translate3d(0, 0, 0)' },
          ],
          { duration: 380, easing: 'cubic-bezier(0.22, 1.15, 0.36, 1)' }
        );
      }
    });
  }

  function initFreeModuleDrag() {
    const grid = $('bentoGrid');
    let draggingEl = null;
    let startX = 0;
    let startY = 0;
    let origRect = null;
    let moved = false;
    let lastSwapAt = 0;

    grid.addEventListener('pointerdown', (e) => {
      if (isAggregated) return;
      if (e.button !== 0) return;
      // Ignore buttons, inputs, code snippets inside cards
      if (e.target.closest('button, input, textarea, select, a, code')) return;

      const card = e.target.closest('.bento-item');
      if (!card || !grid.contains(card)) return;

      draggingEl = card;
      startX = e.clientX;
      startY = e.clientY;
      origRect = card.getBoundingClientRect();
      moved = false;
      card.setPointerCapture(e.pointerId);
    });

    grid.addEventListener('pointermove', (e) => {
      if (!draggingEl) return;
      const dx = e.clientX - startX;
      const dy = e.clientY - startY;

      if (!moved && Math.hypot(dx, dy) > 6) {
        moved = true;
        draggingEl.classList.add('dragging');
      }
      if (!moved) return;

      draggingEl.style.transform = `translate3d(${dx}px, ${dy}px, 0) scale(1.035)`;

      const now = performance.now();
      if (now - lastSwapAt < 110) return;

      // Hit test underlying card center
      const siblings = Array.from(grid.children).filter((el) => el !== draggingEl);
      for (const target of siblings) {
        const r = target.getBoundingClientRect();
        if (e.clientX >= r.left && e.clientX <= r.right && e.clientY >= r.top && e.clientY <= r.bottom) {
          lastSwapAt = now;
          const all = Array.from(grid.children);
          const dragIdx = all.indexOf(draggingEl);
          const tgtIdx = all.indexOf(target);
          flipSiblings(grid, () => {
            if (dragIdx < tgtIdx) grid.insertBefore(draggingEl, target.nextSibling);
            else grid.insertBefore(draggingEl, target);
          }, draggingEl);

          // Re-anchor origin delta so card stays stuck to cursor after DOM swap
          const newRect = draggingEl.getBoundingClientRect();
          startX += (newRect.left - origRect.left);
          startY += (newRect.top - origRect.top);
          origRect = newRect;
          draggingEl.style.transform = `translate3d(${e.clientX - startX}px, ${e.clientY - startY}px, 0) scale(1.035)`;
          break;
        }
      }
    });

    function endDrag(e) {
      if (!draggingEl) return;
      const card = draggingEl;
      const wasDragged = moved;
      draggingEl = null;

      try { card.releasePointerCapture(e.pointerId); } catch (_) {}

      if (wasDragged) {
        card.classList.remove('dragging');
        const currentTransform = card.style.transform;
        card.style.transform = '';
        card.animate(
          [
            { transform: currentTransform },
            { transform: 'perspective(1100px) rotateX(0deg) rotateY(0deg) scale(1)' },
          ],
          { duration: 420, easing: 'cubic-bezier(0.22, 1.25, 0.36, 1)' }
        );
        saveCurrentOrder();
        showToast('模块布局已更新并保存');
      } else {
        // Short click! Trigger 3D flip OR Spatial Expansion
        if (card.classList.contains('flip-module')) {
          card.classList.toggle('flipped');
        } else if (card.id === 'tasksSourceCard') {
          openTasksSpatialPanel(card);
        }
      }
    }

    grid.addEventListener('pointerup', endDrag);
    grid.addEventListener('pointercancel', endDrag);
  }

  /* ==================== 06. One-Click Aggregation (FLIP 3D Stack) ==================== */
  function toggleAggregate() {
    const grid = $('bentoGrid');
    const items = Array.from(grid.children);
    const gridRect = grid.getBoundingClientRect();
    const centerX = gridRect.left + gridRect.width / 2;
    const centerY = gridRect.top + Math.min(gridRect.height / 2, 240);

    isAggregated = !isAggregated;
    grid.classList.toggle('aggregated', isAggregated);
    $('deckHint').classList.toggle('show', isAggregated);
    $('aggregateBtnText').textContent = isAggregated ? '散开布局' : '一键聚合';

    if (isAggregated) {
      items.forEach((el, i) => {
        el.classList.remove('flipped');
        const r = el.getBoundingClientRect();
        const tx = centerX - (r.left + r.width / 2);
        const ty = centerY - (r.top + r.height / 2) - i * 4;
        const rotZ = (i - (items.length - 1) / 2) * 3.8;
        const scale = 0.56 - i * 0.014;
        el.style.zIndex = String(items.length - i + 10);
        el.style.transition = `transform 0.68s cubic-bezier(0.22, 1.22, 0.36, 1) ${i * 35}ms, box-shadow 0.5s ease`;
        el.style.transform = `perspective(1200px) translate3d(${tx.toFixed(1)}px, ${ty.toFixed(1)}px, ${(items.length - i) * 18}px) rotateX(12deg) rotateY(-8deg) rotateZ(${rotZ.toFixed(1)}deg) scale(${scale.toFixed(3)})`;
      });
      showToast('已聚合为 3D 模块堆叠');
    } else {
      items.forEach((el, i) => {
        el.style.transition = `transform 0.72s cubic-bezier(0.22, 1.28, 0.36, 1) ${i * 38}ms`;
        el.style.transform = '';
        el.style.zIndex = '';
        setTimeout(() => { el.style.transition = ''; }, 920);
      });
      showToast('已弹性散开恢复原布局');
    }
  }

  /* ==================== 4 & 05. Spatial Card Expansion & Origin Detail Modal ==================== */
  function openSpatialFromOrigin(panelEl, originEl) {
    if (!panelEl || !originEl) return;
    activePanelEl = panelEl;
    activeOriginEl = originEl;

    $('appShell').classList.add('spatial-dimmed');
    $('spatialBackdrop').classList.add('open');

    // Measure final centered rect cleanly
    panelEl.style.transition = 'none';
    panelEl.style.opacity = '0';
    panelEl.style.transform = 'translate(-50%, -50%) scale(1)';
    panelEl.classList.add('open');
    const finalRect = panelEl.getBoundingClientRect();
    const oRect = originEl.getBoundingClientRect();

    const dx = (oRect.left + oRect.width / 2) - (finalRect.left + finalRect.width / 2);
    const dy = (oRect.top + oRect.height / 2) - (finalRect.top + finalRect.height / 2);
    const sx = clamp(oRect.width / finalRect.width, 0.14, 1);
    const sy = clamp(oRect.height / finalRect.height, 0.14, 1);

    panelEl.animate(
      [
        {
          opacity: 0.35,
          transform: `translate(calc(-50% + ${dx.toFixed(1)}px), calc(-50% + ${dy.toFixed(1)}px)) scale(${sx.toFixed(3)}, ${sy.toFixed(3)})`,
        },
        {
          opacity: 1,
          transform: 'translate(-50%, -50%) scale(1, 1)',
        },
      ],
      { duration: 480, easing: 'cubic-bezier(0.18, 1.12, 0.3, 1)', fill: 'forwards' }
    );
    panelEl.style.opacity = '1';
  }

  function closeSpatialToOrigin() {
    if (!activePanelEl) return;
    const panelEl = activePanelEl;
    const originEl = activeOriginEl;
    activePanelEl = null;
    activeOriginEl = null;

    $('appShell').classList.remove('spatial-dimmed');
    $('spatialBackdrop').classList.remove('open');

    if (originEl) {
      const finalRect = panelEl.getBoundingClientRect();
      const oRect = originEl.getBoundingClientRect();
      const dx = (oRect.left + oRect.width / 2) - (finalRect.left + finalRect.width / 2);
      const dy = (oRect.top + oRect.height / 2) - (finalRect.top + finalRect.height / 2);
      const sx = clamp(oRect.width / finalRect.width, 0.14, 1);
      const sy = clamp(oRect.height / finalRect.height, 0.14, 1);

      const anim = panelEl.animate(
        [
          { opacity: 1, transform: 'translate(-50%, -50%) scale(1, 1)' },
          {
            opacity: 0,
            transform: `translate(calc(-50% + ${dx.toFixed(1)}px), calc(-50% + ${dy.toFixed(1)}px)) scale(${sx.toFixed(3)}, ${sy.toFixed(3)})`,
          },
        ],
        { duration: 340, easing: 'cubic-bezier(0.4, 0, 0.2, 1)', fill: 'forwards' }
      );
      anim.onfinish = () => {
        panelEl.classList.remove('open');
        panelEl.style.opacity = '0';
        anim.cancel();
      };
    } else {
      panelEl.classList.remove('open');
    }
  }

  function renderTaskViews() {
    const tasks = buildTasks();
    const doneCount = tasks.filter((t) => t.tag === 'done').length;
    $('taskCountChip').textContent = `${doneCount}/${tasks.length} 完成 · 点击展开`;

    // Mini preview strip (top 3 tasks)
    const strip = $('taskPreviewStrip');
    strip.innerHTML = '';
    tasks.slice(0, 3).forEach((t) => {
      const el = document.createElement('div');
      el.className = 'task-mini';
      el.innerHTML = `
        <div class="task-mini-title"></div>
        <div class="task-mini-status"><span class="task-dot ${t.tag === 'done' ? 'done' : ''}"></span><span></span></div>
      `;
      el.querySelector('.task-mini-title').textContent = t.title;
      el.querySelector('.task-mini-status span:last-child').textContent = t.tagText;
      strip.appendChild(el);
    });

    // Full 4-column wrapping spatial panel
    const grid = $('spatialTaskGrid');
    grid.innerHTML = '';
    tasks.forEach((t, idx) => {
      const card = document.createElement('div');
      card.className = 'spatial-task-card';
      card.style.transitionDelay = `${70 + idx * 55}ms`;
      card.innerHTML = `
        <div class="task-card-top">
          <span class="task-card-tag ${t.tag}">${t.tagText}</span>
          <span style="font-size:11px;color:#64748b;">0${idx + 1}</span>
        </div>
        <div class="task-card-title"></div>
        <div class="task-card-desc"></div>
        <div class="task-card-foot">
          <span>${t.cta}</span>
          <span>→</span>
        </div>
      `;
      card.querySelector('.task-card-title').textContent = t.title;
      card.querySelector('.task-card-desc').textContent = t.desc;
      card.style.cursor = 'pointer';
      card.addEventListener('click', () => {
        closeSpatialToOrigin();
        setTimeout(() => {
          if (t.action.startsWith('tab:')) switchTab(t.action.slice(4));
          else if (t.action === 'ping') pingActive();
          else if (t.action === 'toggle') toggleServer();
        }, 200);
      });
      grid.appendChild(card);
    });
  }

  function openTasksSpatialPanel(originEl) {
    renderTaskViews();
    openSpatialFromOrigin($('tasksOverlayPanel'), originEl || $('tasksSourceCard'));
  }

  function openDetailModal(originEl, eyebrow, title, sections) {
    $('detailEyebrow').textContent = eyebrow;
    $('detailTitle').textContent = title;
    const body = $('detailBody');
    body.innerHTML = '';
    sections.forEach((s) => {
      const box = document.createElement('div');
      box.className = 'detail-kv';
      box.innerHTML = `<h3></h3><p></p>`;
      box.querySelector('h3').textContent = s.title;
      box.querySelector('p').textContent = s.text;
      body.appendChild(box);
    });
    openSpatialFromOrigin($('detailModal'), originEl);
  }

  /* ==================== State Rendering ==================== */
  function renderCAInfo() {
    if (!$('caStatusText')) return;
    $('caStatusText').textContent = caInfo && caInfo.exists ? '已生成' : '未生成';
    $('caStatusText').style.color = caInfo && caInfo.exists ? '#6ee7b7' : '#fde68a';
    $('caCertPath').textContent = caInfo && caInfo.cert_path ? caInfo.cert_path : '-';
    $('caFingerprint').textContent = caInfo && caInfo.fingerprint ? caInfo.fingerprint : '-';
    $('caNotAfter').textContent = caInfo && caInfo.not_after ? caInfo.not_after : '-';
  }

  function renderGlobalTunnel() {
    const chk = $('globalTunnelToggle');
    const sub = $('globalTunnelSub');
    if (chk) chk.checked = !!globalTunnel.enabled;
    if (sub) {
      sub.textContent = globalTunnel.enabled
        ? `运行中 · 已防环排除节点`
        : '已关闭 · 4层防环就绪';
      sub.classList.toggle('active', !!globalTunnel.enabled);
      sub.title = globalTunnel.bypass ? `Bypass: ${globalTunnel.bypass}` : '';
    }
  }

  function renderSidebarAndStatus() {
    const active = getActiveProfile();
    $('sidebarNodeName').textContent = active ? active.name : '未配置节点';
    $('sidebarNodeUrl').textContent = active ? active.endpoint : '-';

    const encBadge = $('sidebarEncBadge');
    if (active && active.encrypt) {
      encBadge.textContent = 'AES-256-GCM';
      encBadge.className = 'badge enc';
    } else {
      encBadge.textContent = 'HMAC 明文';
      encBadge.className = 'badge';
    }
    $('headerEnvLabel').textContent = (active && active.encrypt ? 'HMAC-SHA256 · AES-256-GCM' : 'HMAC-SHA256 · PLAIN JSON') + (config.enable_connect_mitm ? ' · CONNECT-MITM' : '');
    const mitmToggle = $('connectMitmToggle');
    if (mitmToggle) {
      mitmToggle.checked = !!config.enable_connect_mitm;
      $('connectMitmLabel').textContent = config.enable_connect_mitm ? '已开启（即时生效）' : '已关闭';
    }
    $('backEncState').textContent = (active && active.encrypt ? 'AES-256-GCM' : '仅 HMAC') + (config.enable_connect_mitm ? ' + MITM' : '');
    renderCAInfo();
    renderGlobalTunnel();

    const running = !!serverStatus.running;
    $('sidebarStateBadge').textContent = running ? '运行中' : '已停止';
    $('sidebarStateBadge').className = running ? 'badge ok' : 'badge';
    $('headerLiveDot').classList.toggle('online', running);
    $('miniStatusFill').classList.toggle('online', running);

    $('toggleServerBtn').textContent = running ? '停止本地网关' : '启动本地网关';
    $('dashToggleBtn').textContent = running ? '停止网关' : '启动网关';
    $('statStatus').textContent = running ? '运行中' : '已停止';
    $('statStatus').style.color = running ? '#6ee7b7' : '#f1f5f9';

    const addr = running ? (serverStatus.listen_addr || config.listen_addr) : (config.listen_addr || '127.0.0.1:18080');
    $('statAddr').textContent = running ? `http://${addr}` : `计划监听：${addr}`;

    const total = serverStatus.total_requests || 0;
    const failed = serverStatus.failed_requests || 0;
    $('statTotal').textContent = String(total);
    $('statFailed').textContent = String(failed);
    const rate = total > 0 ? Math.round(((total - failed) / total) * 100) : 100;
    $('statSuccessRate').textContent = `${rate}%`;

    const upBps = serverStatus.up_speed_bps || 0;
    const downBps = serverStatus.down_speed_bps || 0;
    const totalIn = serverStatus.total_bytes_in || 0;
    const totalOut = serverStatus.total_bytes_out || 0;
    if ($('statLiveDown')) $('statLiveDown').textContent = `↓ ${formatSpeed(downBps)}`;
    if ($('statTrafficMeta')) $('statTrafficMeta').textContent = `↑ ${formatSpeed(upBps)} · 累计 ↑ ${formatBytes(totalIn)} / ↓ ${formatBytes(totalOut)}`;
    if ($('backBytesIn')) $('backBytesIn').textContent = formatBytes(totalIn);
    if ($('backBytesOut')) $('backBytesOut').textContent = formatBytes(totalOut);
    if ($('backReqRate')) $('backReqRate').textContent = `${serverStatus.req_per_sec || 0} req/s`;
    if ($('backFailovers')) $('backFailovers').textContent = `${serverStatus.failover_count || 0} 次`;

    renderRoutingBanner();

    $('exampleQuery').textContent = `curl "http://${addr}/__relay/proxy?url=https://httpbin.org/get"`;
    $('examplePrefix').textContent = `curl "http://${addr}/__relay/r/https/httpbin.org/get"`;
    $('exampleHeader').textContent = `curl -H "X-Target-URL: https://httpbin.org/get" "http://${addr}/"`;

    updateBackBarChart();
    renderTaskViews();
  }

  function updateBackBarChart() {
    let c2 = 0, c3 = 0, c4 = 0, c5 = 0;
    logs.forEach((l) => {
      const s = l.status || 0;
      if (s >= 200 && s < 300) c2++;
      else if (s >= 300 && s < 400) c3++;
      else if (s >= 400 && s < 500) c4++;
      else if (s >= 500 || l.error) c5++;
    });
    const max = Math.max(1, c2, c3, c4, c5);
    const setBar = (id, val) => {
      const h = val === 0 ? 6 : Math.max(10, Math.round((val / max) * 54));
      const el = $(id);
      if (!el) return;
      el.setAttribute('height', String(h));
      el.setAttribute('y', String(68 - h));
    };
    setBar('bar2xx', c2);
    setBar('bar3xx', c3);
    setBar('bar4xx', c4);
    setBar('bar5xx', c5);
  }

  function renderRoutingBanner() {
    const mode = config.routing_mode || 'single';
    const seg = $('routingModeSeg');
    if (seg) {
      seg.querySelectorAll('.seg-btn').forEach((b) => b.classList.toggle('active', b.dataset.routing === mode));
      updateSegmented(seg);
    }
    const titleEl = $('routingBannerTitle');
    const descEl = $('routingBannerDesc');
    if (!titleEl || !descEl) return;
    if (mode === 'round_robin') {
      titleEl.textContent = '多节点轮询 (Round-Robin)';
      descEl.textContent = '每次请求按顺序轮转到下一个已启用节点；单节点失败会自动尝试下一个节点。';
    } else if (mode === 'failover') {
      titleEl.textContent = '故障自动切换 (Failover)';
      descEl.textContent = '优先使用当前主节点，一旦连接失败或超时，自动无缝切换到下一个已启用节点。';
    } else {
      titleEl.textContent = '单节点固定 (Single)';
      descEl.textContent = '仅使用当前选中主节点转发请求。';
    }
  }

  function nodeNameById(id) {
    const p = (config.profiles || []).find((x) => x.id === id);
    return p ? p.name : (id || '-');
  }

  function renderRuleNodeOptions() {
    const sel = $('ruleNodeSelect');
    if (!sel) return;
    const prev = sel.value;
    sel.innerHTML = '';
    const placeholder = document.createElement('option');
    placeholder.value = '';
    placeholder.textContent = '选择目标节点...';
    sel.appendChild(placeholder);
    (config.profiles || []).forEach((p) => {
      const opt = document.createElement('option');
      opt.value = p.id;
      opt.textContent = p.name + (p.disabled ? ' (已停用)' : '');
      sel.appendChild(opt);
    });
    if (prev) sel.value = prev;
    if (!sel.value && config.profiles && config.profiles.length > 0) {
      sel.value = config.active_profile_id || config.profiles[0].id;
    }
    sel.disabled = $('ruleAction').value !== 'node';
  }

  async function persistRules(nextRules, toastMsg) {
    const api = appApi();
    if (!api) {
      config.routing_rules = nextRules;
      renderRules();
      if (toastMsg) showToast(toastMsg);
      return;
    }
    try {
      config = await api.SaveRoutingRules(nextRules);
      renderRules();
      if (toastMsg) showToast(toastMsg);
    } catch (err) {
      showToast(`保存规则失败：${err}`);
    }
  }

  function renderRules() {
    renderRuleNodeOptions();
    const tbody = $('rulesTableBody');
    if (!tbody) return;
    const rules = config.routing_rules || [];
    if (rules.length === 0) {
      tbody.innerHTML = '<tr class="empty-row"><td colspan="7">暂无分流规则（默认全部流量走节点调度策略）</td></tr>';
      return;
    }
    tbody.innerHTML = '';
    rules.forEach((r, idx) => {
      const tr = document.createElement('tr');
      const actionLabel = r.action === 'direct' ? '直连' : r.action === 'block' ? '拦截' : '指定节点';
      const actionCls = r.action === 'direct' ? 'rule-action-direct' : r.action === 'block' ? 'rule-action-block' : 'rule-action-node';

      const tdIdx = document.createElement('td');
      tdIdx.className = 'tabular';
      tdIdx.textContent = `#${idx + 1}`;

      const tdEn = document.createElement('td');
      const chk = document.createElement('input');
      chk.type = 'checkbox';
      chk.checked = !!r.enabled;
      chk.style.width = 'auto';
      chk.style.accentColor = '#38bdf8';
      chk.addEventListener('change', () => {
        const next = rules.map((x, i) => i === idx ? { ...x, enabled: chk.checked } : x);
        persistRules(next, chk.checked ? '规则已启用' : '规则已停用');
      });
      tdEn.appendChild(chk);

      const tdPat = document.createElement('td');
      const codeEl = document.createElement('code');
      codeEl.textContent = r.pattern;
      tdPat.appendChild(codeEl);

      const tdAct = document.createElement('td');
      const pill = document.createElement('span');
      pill.className = `rule-action-pill ${actionCls}`;
      pill.textContent = actionLabel;
      tdAct.appendChild(pill);

      const tdNode = document.createElement('td');
      tdNode.textContent = r.action === 'node' ? nodeNameById(r.node_id) : '-';

      const tdNote = document.createElement('td');
      tdNote.style.color = '#94a3b8';
      tdNote.textContent = r.note || '';

      const tdOps = document.createElement('td');
      const ops = document.createElement('div');
      ops.className = 'rule-ops';
      const btnUp = document.createElement('button');
      btnUp.className = 'btn btn-sm';
      btnUp.textContent = '↑';
      btnUp.disabled = idx === 0;
      btnUp.addEventListener('click', () => {
        const next = [...rules];
        [next[idx - 1], next[idx]] = [next[idx], next[idx - 1]];
        persistRules(next, '优先级已上移');
      });
      const btnDn = document.createElement('button');
      btnDn.className = 'btn btn-sm';
      btnDn.textContent = '↓';
      btnDn.disabled = idx === rules.length - 1;
      btnDn.addEventListener('click', () => {
        const next = [...rules];
        [next[idx], next[idx + 1]] = [next[idx + 1], next[idx]];
        persistRules(next, '优先级已下移');
      });
      const btnDel = document.createElement('button');
      btnDel.className = 'btn btn-sm btn-danger';
      btnDel.textContent = '删';
      btnDel.addEventListener('click', () => {
        const next = rules.filter((_, i) => i !== idx);
        persistRules(next, '规则已删除');
      });
      ops.append(btnUp, btnDn, btnDel);
      tdOps.appendChild(ops);

      tr.append(tdIdx, tdEn, tdPat, tdAct, tdNode, tdNote, tdOps);
      tbody.appendChild(tr);
    });
  }

  function renderNodeList() {
    const list = $('nodeList');
    list.innerHTML = '';
    const statsById = new Map((serverStatus.nodes || []).map((n) => [n.id, n]));
    (config.profiles || []).forEach((p) => {
      const st = statsById.get(p.id);
      const health = st ? st.health : 'unknown';
      const item = document.createElement('div');
      item.className = 'node-item' + (p.id === config.active_profile_id ? ' active' : '');
      item.innerHTML = `
        <div class="node-item-head">
          <div class="node-item-name"><span class="node-health-dot ${health}"></span><span class="node-name-txt"></span></div>
          <label class="node-mini-toggle" title="是否参与轮询/故障切换">
            <input type="checkbox" ${p.disabled ? '' : 'checked'} />
            <span>${p.disabled ? '已停用' : '启用'}</span>
          </label>
        </div>
        <div class="node-item-url"></div>
        <div class="node-item-stats tabular"></div>
      `;
      item.querySelector('.node-name-txt').textContent = p.name + (p.id === config.active_profile_id ? ' (主)' : '');
      item.querySelector('.node-item-url').textContent = p.endpoint;
      const statsEl = item.querySelector('.node-item-stats');
      if (st) {
        statsEl.textContent = `请求 ${st.requests} · 失败 ${st.failures} · ↑${formatBytes(st.bytes_in)} ↓${formatBytes(st.bytes_out)}` + (st.last_latency_ms ? ` · ${st.last_latency_ms}ms` : '');
      } else {
        statsEl.textContent = '暂无流量统计';
      }

      const chk = item.querySelector('input[type="checkbox"]');
      chk.addEventListener('click', async (e) => {
        e.stopPropagation();
        const api = appApi();
        if (!api) {
          p.disabled = !chk.checked;
          renderNodeList();
          return;
        }
        try {
          config = await api.SetProfileDisabled(p.id, !chk.checked);
          renderNodeList();
          showToast(chk.checked ? `已启用节点：${p.name}` : `已停用节点：${p.name}`);
        } catch (err) {
          chk.checked = !chk.checked;
          showToast(`操作失败：${err}`);
        }
      });

      item.addEventListener('click', async () => {
        fillNodeForm(p);
        const api = appApi();
        if (api && p.id !== config.active_profile_id) {
          try {
            config = await api.SetActiveProfile(p.id);
            renderSidebarAndStatus();
            renderNodeList();
            showToast(`已设为主节点：${p.name}`);
          } catch (err) {
            showToast(`切换失败：${err}`);
          }
        }
      });
      list.appendChild(item);
    });
  }

  function fillNodeForm(p) {
    editingId = p ? (p.id || '') : '';
    $('nodeFormTitle').textContent = p && p.id ? '编辑节点' : '新建节点';
    $('nodeId').value = editingId;
    $('nodeName').value = p ? (p.name || '') : '';
    $('nodeEndpoint').value = p ? (p.endpoint || '') : '';
    $('nodeSecret').value = p ? (p.secret || '') : '';
    $('nodeTimeout').value = p && p.timeout_sec ? p.timeout_sec : 20;
    $('nodeEncrypt').checked = p ? !!p.encrypt : true;
    $('nodeRedirects').checked = p ? p.follow_redirects !== false : true;
    $('nodeInsecure').checked = p ? !!p.insecure_skip_verify : false;
    if ($('nodeEnabled')) $('nodeEnabled').checked = p ? !p.disabled : true;
    $('deleteNodeBtn').disabled = !editingId || (config.profiles || []).length <= 1;
  }

  function readNodeForm() {
    return {
      id: $('nodeId').value.trim(),
      name: $('nodeName').value.trim(),
      endpoint: $('nodeEndpoint').value.trim(),
      secret: $('nodeSecret').value.trim(),
      timeout_sec: parseInt($('nodeTimeout').value, 10) || 20,
      encrypt: $('nodeEncrypt').checked,
      follow_redirects: $('nodeRedirects').checked,
      insecure_skip_verify: $('nodeInsecure').checked,
      disabled: $('nodeEnabled') ? !$('nodeEnabled').checked : false,
    };
  }

  function renderPingResult(res) {
    lastPing = res;
    const chip = $('pingStatusChip');
    if (res.ok) {
      chip.textContent = `正常 · ${res.latency_ms} ms`;
      chip.className = 'chip ok';
      animateNumber($('statLatency'), res.latency_ms, (v) => `${Math.round(v)} ms`, 600);
      $('statPhpVer').textContent = `PHP ${res.php_version || '-'}`;
      $('pingPhp').textContent = res.php_version || '-';
      $('pingCurl').textContent = `${res.curl ? 'cURL ✓' : 'cURL ✗'} / ${res.openssl ? 'SSL ✓' : 'SSL ✗'}`;
      $('pingOpenSSL').textContent = res.openssl ? '已启用' : '缺失';
      $('pingMaxExec').textContent = res.max_execution_time ? `${res.max_execution_time}s` : '无限制';
      $('pingMem').textContent = res.memory_limit || '-';
      $('pingPrivate').textContent = res.allow_private_targets ? '允许' : '已拦截 (SSRF)';
      $('pingAllowlist').textContent = res.allowlist_count > 0 ? `${res.allowlist_count} 条` : '不限公网';
      $('pingReqEnc').textContent = res.encryption_required ? '强制开启' : '可选';

      $('backPhpVer').textContent = res.php_version || '-';
      $('backMaxExec').textContent = res.max_execution_time ? `${res.max_execution_time}s` : '无限制';
      $('backMemLimit').textContent = res.memory_limit || '-';
      $('backExt').textContent = `${res.curl ? '✓' : '✗'} / ${res.openssl ? '✓' : '✗'}`;

      latencySamples.push(res.latency_ms);
      if (latencySamples.length > 14) latencySamples.shift();
      renderTrendChart(latencySamples, true);
    } else {
      chip.textContent = '连接失败';
      chip.className = 'chip err';
      $('statLatency').textContent = '失败';
      $('statPhpVer').textContent = res.error || '请检查配置';
      showToast(`探测失败：${res.error || '未知错误'}`);
    }
    renderTaskViews();
  }

  function statusClass(code) {
    if (code >= 200 && code < 300) return 'status-2xx';
    if (code >= 300 && code < 400) return 'status-3xx';
    if (code >= 400 && code < 500) return 'status-4xx';
    return 'status-5xx';
  }

  function renderLogs() {
    const tbody = $('logsTableBody');
    const filtered = (logs || []).filter((entry) => {
      if (logFilter === 'ok') return entry.status >= 200 && entry.status < 300;
      if (logFilter === 'err') return entry.status >= 400 || !!entry.error;
      return true;
    });
    if (filtered.length === 0) {
      tbody.innerHTML = '<tr class="empty-row"><td colspan="8">暂无匹配的请求日志</td></tr>';
      return;
    }
    tbody.innerHTML = '';
    [...filtered].reverse().forEach((entry) => {
      const tr = document.createElement('tr');
      const code = entry.status || 0;
      tr.innerHTML = `
        <td class="tabular">${entry.time || ''}</td>
        <td>${entry.mode || ''}</td>
        <td><strong>${entry.method || ''}</strong></td>
        <td class="log-node"></td>
        <td><span class="status-pill ${statusClass(code)}">${code || '-'}</span></td>
        <td class="tabular">${entry.duration_ms != null ? entry.duration_ms + 'ms' : '-'}</td>
        <td class="tabular">↑${formatBytes(entry.bytes_in || 0)} / ↓${formatBytes(entry.bytes_out || 0)}</td>
        <td class="log-detail"></td>
      `;
      const nodeTd = tr.querySelector('.log-node');
      nodeTd.textContent = entry.node_name || '-';
      if (entry.node_name && entry.failed_over) {
        const tag = document.createElement('span');
        tag.className = 'failover-tag';
        tag.textContent = '切换';
        nodeTd.appendChild(tag);
      }
      tr.querySelector('.log-detail').textContent = entry.error ? `${entry.target_url || ''} — ${entry.error}` : (entry.target_url || '');
      tbody.appendChild(tr);
    });
  }

  /* ==================== Backend Actions ==================== */
  async function refreshStatus() {
    const api = appApi();
    if (!api) return;
    try {
      serverStatus = await api.GetStatus();
      renderSidebarAndStatus();
    } catch (_) {}
  }

  async function toggleServer() {
    const api = appApi();
    if (!api) {
      serverStatus.running = !serverStatus.running;
      renderSidebarAndStatus();
      showToast(serverStatus.running ? '预览模式：已模拟启动网关' : '预览模式：已停止网关');
      return;
    }
    try {
      serverStatus = serverStatus.running ? await api.StopServer() : await api.StartServer();
      globalTunnel = await api.GetGlobalTunnelStatus();
      renderSidebarAndStatus();
      showToast(serverStatus.running ? `本地网关已启动：http://${serverStatus.listen_addr}` : '本地网关已停止（已自动恢复系统代理）');
    } catch (err) {
      showToast(`操作失败：${err}`);
    }
  }

  async function pingActive() {
    const api = appApi();
    if (!api) {
      const fakeLat = 28 + Math.round(Math.random() * 24);
      renderPingResult({ ok: true, latency_ms: fakeLat, php_version: '8.3.12', curl: true, openssl: true, max_execution_time: 30, memory_limit: '256M', allow_private_targets: false, allowlist_count: 0, encryption_required: true });
      showToast(`预览探测完成：${fakeLat} ms`);
      return;
    }
    $('pingStatusChip').textContent = '探测中...';
    $('pingStatusChip').className = 'chip';
    try {
      const res = await api.PingActive();
      renderPingResult(res);
      if (res.ok) showToast(`节点在线，延迟 ${res.latency_ms} ms`);
    } catch (err) {
      showToast(`探测异常：${err}`);
    }
  }

  /* ==================== Bootstrap ==================== */
  async function init() {
    loadSavedOrder();

    // Custom frameless window controls
    const rt = () => window.runtime || null;
    if ($('winMinBtn')) {
      $('winMinBtn').addEventListener('click', () => {
        if (rt() && rt().WindowMinimise) rt().WindowMinimise();
      });
    }
    if ($('winMaxBtn')) {
      $('winMaxBtn').addEventListener('click', () => {
        if (rt() && rt().WindowToggleMaximise) rt().WindowToggleMaximise();
      });
    }
    if ($('winCloseBtn')) {
      $('winCloseBtn').addEventListener('click', () => {
        if (rt() && rt().Quit) rt().Quit();
      });
    }
    if ($('titlebar')) {
      $('titlebar').addEventListener('dblclick', (e) => {
        if (e.target.closest('.titlebar-controls')) return;
        if (rt() && rt().WindowToggleMaximise) rt().WindowToggleMaximise();
      });
    }

    // Sidebar nav clicks
    document.querySelectorAll('.nav-btn').forEach((btn) => {
      btn.addEventListener('click', () => switchTab(btn.dataset.tab));
    });

    // Click-expand-from-origin triggers
    $('expandProtocolBtn').addEventListener('click', (e) => {
      e.stopPropagation();
      openDetailModal(e.currentTarget, 'PROTOCOL SPEC', 'relay.php 认证与加密协议详情', [
        { title: '双向 HMAC-SHA256 防重放', text: '每次请求与响应均携带 X-Relay-Ts、X-Relay-Nonce、X-Relay-Enc 与 X-Relay-Sig。服务端验证 ±300 秒时间窗口并使用恒定时间 hash_equals 比对签名。' },
        { title: 'AES-256-GCM 载荷封装', text: '派生密钥为 SHA-256(RELAY_SECRET)，传输格式为 base64(12B 随机 IV || 16B GCM Tag || 密文)，Go 与 PHP 字节级互通。' },
        { title: 'SSRF 与 DNS 重绑定防护', text: '服务端默认拦截私网、回环、链路本地及保留 IP，并使用 CURLOPT_RESOLVE 固定解析 IP，在每一次 3xx 重定向跳转前重新校验目标。' },
      ]);
    });

    $('expandLimitsBtn').addEventListener('click', (e) => {
      e.stopPropagation();
      openDetailModal(e.currentTarget, 'BOUNDARIES & COMPLIANCE', '架构边界与合规提示', [
        { title: '无状态 PHP 与 CONNECT 隧道', text: 'PHP-FPM / CGI 短生命周期进程无法维持底层 TUN/VPN 虚拟网卡或原始 HTTPS CONNECT TCP 隧道。本方案通过 /__relay/proxy?url=https://... 网关模式转发 HTTP/HTTPS 请求，无需安装根证书。' },
        { title: '主机商条款与授权范围', text: '请仅在你拥有或明确获授权的服务器上部署 server/relay.php，并严格遵守主机商服务条款（例如共享主机禁止代理/转发的相关规定）。' },
      ]);
    });

    $('closeTasksBtn').addEventListener('click', closeSpatialToOrigin);
    $('closeDetailBtn').addEventListener('click', closeSpatialToOrigin);
    $('spatialBackdrop').addEventListener('click', closeSpatialToOrigin);

    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') {
        if (activePanelEl) closeSpatialToOrigin();
        else if (isAggregated) toggleAggregate();
      }
    });

    // Click aggregated stack to scatter
    $('bentoGrid').addEventListener('click', (e) => {
      if (isAggregated && e.target.closest('.bento-item')) {
        e.stopPropagation();
        toggleAggregate();
      }
    });

    $('replayWakeBtn').addEventListener('click', () => {
      runDataAwakening(true);
      showToast('已重播数据唤醒动效');
    });
    $('aggregateBtn').addEventListener('click', toggleAggregate);
    $('toggleServerBtn').addEventListener('click', toggleServer);
    $('dashToggleBtn').addEventListener('click', toggleServer);
    $('dashPingBtn').addEventListener('click', pingActive);

    if ($('globalTunnelToggle')) {
      $('globalTunnelToggle').addEventListener('change', async (e) => {
        const enable = e.target.checked;
        const api = appApi();
        if (!api) {
          globalTunnel.enabled = enable;
          renderGlobalTunnel();
          showToast(enable ? '预览模式：已开启全局代理' : '预览模式：已关闭全局代理');
          return;
        }
        if (enable && !config.enable_connect_mitm) {
          showToast('提示：建议在「节点配置」开启 HTTPS CONNECT 终止并信任 ca.crt');
        }
        try {
          globalTunnel = await api.SetGlobalTunnel(enable);
          serverStatus = await api.GetStatus();
          renderSidebarAndStatus();
          showToast(enable
            ? `全局代理已开启（已排除所有 relay.php 节点与内网防环，退出自动恢复）`
            : '全局代理已关闭，已恢复原始系统代理设置');
        } catch (err) {
          e.target.checked = !enable;
          showToast(`全局代理切换失败：${err}`);
        }
      });
    }

    $('saveListenBtn').addEventListener('click', async () => {
      const addr = $('listenAddrInput').value.trim();
      const api = appApi();
      if (!api) {
        config.listen_addr = addr;
        renderSidebarAndStatus();
        showToast('监听地址已更新（预览）');
        return;
      }
      try {
        config = await api.SetListenAddr(addr);
        renderSidebarAndStatus();
        showToast('监听地址已保存（重启网关生效）');
      } catch (err) {
        showToast(`保存失败：${err}`);
      }
    });

    $('newNodeBtn').addEventListener('click', () => fillNodeForm(null));
    $('genSecretBtn').addEventListener('click', async () => {
      const api = appApi();
      if (api) {
        $('nodeSecret').value = await api.GenerateSecret();
      } else {
        const arr = new Uint8Array(32);
        crypto.getRandomValues(arr);
        $('nodeSecret').value = Array.from(arr).map((b) => b.toString(16).padStart(2, '0')).join('');
      }
      showToast('已生成 64 位强随机密钥');
    });

    $('nodeForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const p = readNodeForm();
      const api = appApi();
      if (!api) {
        showToast('预览模式：未持久化到本地磁盘');
        return;
      }
      try {
        config = await api.SaveProfile(p);
        renderSidebarAndStatus();
        renderNodeList();
        const saved = config.profiles.find((x) => x.endpoint === p.endpoint && x.name === p.name) || getActiveProfile();
        if (saved) fillNodeForm(saved);
        showToast('节点配置已保存');
      } catch (err) {
        showToast(`保存失败：${err}`);
      }
    });

    $('deleteNodeBtn').addEventListener('click', async () => {
      const api = appApi();
      if (!api || !editingId) return;
      try {
        config = await api.DeleteProfile(editingId);
        renderSidebarAndStatus();
        renderNodeList();
        fillNodeForm(getActiveProfile());
        showToast('节点已删除');
      } catch (err) {
        showToast(`删除失败：${err}`);
      }
    });

    $('testNodeBtn').addEventListener('click', async () => {
      const api = appApi();
      if (!api) { pingActive(); return; }
      try {
        const res = await api.PingProfile(readNodeForm());
        renderPingResult(res);
        if (res.ok) showToast(`连通正常：PHP ${res.php_version} · ${res.latency_ms} ms`);
      } catch (err) {
        showToast(`测试失败：${err}`);
      }
    });

    // Experimental HTTPS CONNECT Termination & Local CA controls
    $('connectMitmToggle').addEventListener('change', async (e) => {
      const enabled = e.target.checked;
      const api = appApi();
      if (!api) {
        config.enable_connect_mitm = enabled;
        renderSidebarAndStatus();
        showToast(enabled ? '预览：已开启 CONNECT 终止模式' : '预览：已关闭 CONNECT 终止模式');
        return;
      }
      try {
        config = await api.SetConnectMITM(enabled);
        caInfo = await api.GetCAInfo();
        renderSidebarAndStatus();
        showToast(enabled ? '已实时开启 HTTPS CONNECT 终止（无需重启网关）' : '已实时关闭 HTTPS CONNECT 终止');
      } catch (err) {
        e.target.checked = !enabled;
        showToast(`切换失败：${err}`);
      }
    });

    $('ensureCaBtn').addEventListener('click', async () => {
      const api = appApi();
      if (!api) { showToast('请在桌面端 EXE 中生成 CA'); return; }
      try {
        caInfo = await api.EnsureCA();
        renderCAInfo();
        showToast('本地 CA 已就绪');
      } catch (err) {
        showToast(`生成 CA 失败：${err}`);
      }
    });

    $('regenCaBtn').addEventListener('click', async () => {
      const api = appApi();
      if (!api) { showToast('请在桌面端 EXE 中重新生成 CA'); return; }
      try {
        caInfo = await api.RegenerateCA();
        renderCAInfo();
        showToast('已重新生成 CA（如已导入旧证书，请替换并重启网关）');
      } catch (err) {
        showToast(`重新生成失败：${err}`);
      }
    });

    $('copyCaPathBtn').addEventListener('click', async () => {
      if (!caInfo || !caInfo.cert_path) { showToast('请先生成 CA 证书'); return; }
      try {
        await navigator.clipboard.writeText(caInfo.cert_path);
        showToast('已复制 ca.crt 路径');
      } catch (_) {
        showToast('复制失败，请手动复制');
      }
    });

    $('copyCaInstallCmdBtn').addEventListener('click', async () => {
      if (!caInfo || !caInfo.cert_path) { showToast('请先生成 CA 证书'); return; }
      const cmd = `certutil -user -addstore Root "${caInfo.cert_path}"`;
      try {
        await navigator.clipboard.writeText(cmd);
        showToast('已复制当前用户信任命令，请在终端自行确认执行');
      } catch (_) {
        showToast('复制失败，请手动复制');
      }
    });

    // Hero chart mode switch (Real-time traffic vs Latency)
    initSegmented($('chartModeSeg'), (btn) => {
      heroChartMode = btn.dataset.chart || 'traffic';
      renderHeroChart(true);
    });

    // Multi-node routing mode switch
    initSegmented($('routingModeSeg'), async (btn) => {
      const mode = btn.dataset.routing || 'single';
      const api = appApi();
      if (!api) {
        config.routing_mode = mode;
        renderRoutingBanner();
        showToast(`预览模式已切换调度：${mode}`);
        return;
      }
      try {
        config = await api.SetRoutingMode(mode);
        renderRoutingBanner();
        showToast(mode === 'round_robin' ? '已启用多节点轮询（即时生效）' : mode === 'failover' ? '已启用故障自动切换（即时生效）' : '已切换为单节点固定');
      } catch (err) {
        showToast(`切换失败：${err}`);
      }
    });

    // Routing rules controls
    if ($('ruleAction')) {
      $('ruleAction').addEventListener('change', () => {
        $('ruleNodeSelect').disabled = $('ruleAction').value !== 'node';
      });
    }
    if ($('ruleForm')) {
      $('ruleForm').addEventListener('submit', async (e) => {
        e.preventDefault();
        const pattern = $('rulePattern').value.trim();
        const action = $('ruleAction').value;
        const nodeId = action === 'node' ? $('ruleNodeSelect').value : '';
        const note = $('ruleNote').value.trim();
        if (!pattern) return;
        if (action === 'node' && !nodeId) {
          showToast('请先选择一个目标节点');
          return;
        }
        const newRule = {
          id: '',
          pattern,
          action,
          node_id: nodeId,
          enabled: true,
          note,
        };
        const next = [...(config.routing_rules || []), newRule];
        await persistRules(next, '已添加分流规则（即时生效）');
        $('rulePattern').value = '';
        $('ruleNote').value = '';
      });
    }
    if ($('addLanPresetBtn')) {
      $('addLanPresetBtn').addEventListener('click', async () => {
        const presets = [
          { pattern: 'localhost', action: 'direct', note: '本机回环' },
          { pattern: '127.0.0.1', action: 'direct', note: '本机回环' },
          { pattern: '192.168.0.0/16', action: 'direct', note: '局域网' },
          { pattern: '10.0.0.0/8', action: 'direct', note: '内网' },
          { pattern: '172.16.0.0/12', action: 'direct', note: '内网' },
        ];
        const existing = new Set((config.routing_rules || []).map((r) => r.pattern.toLowerCase()));
        const toAdd = presets
          .filter((p) => !existing.has(p.pattern))
          .map((p) => ({ id: '', pattern: p.pattern, action: p.action, node_id: '', enabled: true, note: p.note }));
        if (toAdd.length === 0) {
          showToast('内网直连预设已全部存在');
          return;
        }
        await persistRules([...(config.routing_rules || []), ...toAdd], `已添加 ${toAdd.length} 条内网直连规则`);
      });
    }
    if ($('ruleTestBtn')) {
      $('ruleTestBtn').addEventListener('click', async () => {
        const target = $('ruleTestInput').value.trim();
        if (!target) return;
        const api = appApi();
        const outEl = $('ruleTestResult');
        if (!api) {
          outEl.textContent = '请在桌面端 EXE 中运行规则匹配测试';
          return;
        }
        const m = await api.TestRoutingRule(target);
        if (!m.matched) {
          outEl.textContent = `主机 ${m.host || target} 未命中任何规则 → 使用默认调度策略（${config.routing_mode || 'single'}）`;
        } else if (m.action === 'direct') {
          outEl.textContent = `主机 ${m.host} 命中规则「${m.rule.pattern}」→ 直连（不走节点）`;
        } else if (m.action === 'block') {
          outEl.textContent = `主机 ${m.host} 命中规则「${m.rule.pattern}」→ 拦截 (403)`;
        } else {
          outEl.textContent = `主机 ${m.host} 命中规则「${m.rule.pattern}」→ 指定走节点「${nodeNameById(m.node_id)}」`;
        }
      });
    }

    // Tester segmented control
    initSegmented($('testerSeg'), (btn) => {
      const showBody = btn.dataset.seg === 'body';
      $('testRespBody').classList.toggle('hidden', !showBody);
      $('testRespHeaders').classList.toggle('hidden', showBody);
    });

    // Log filter segmented control
    initSegmented($('logFilterSeg'), (btn) => {
      logFilter = btn.dataset.filter || 'all';
      renderLogs();
    });

    $('sendTestBtn').addEventListener('click', async () => {
      const api = appApi();
      if (!api) {
        showToast('请通过桌面端 EXE 发起真实转发请求');
        return;
      }
      $('sendTestBtn').disabled = true;
      $('testRespBody').textContent = '请求中...';
      try {
        const res = await api.TestRequest({
          method: $('testMethod').value,
          url: $('testUrl').value.trim(),
          headers_json: $('testHeaders').value,
          body: $('testBody').value,
        });
        const pills = $('testMetaPills');
        if (!res.ok) {
          pills.innerHTML = '<span class="chip err">失败</span>';
          $('testRespHeaders').textContent = '-';
          $('testRespBody').textContent = res.error || '未知错误';
          return;
        }
        pills.innerHTML = `
          <span class="chip ${res.status < 400 ? 'ok' : 'err'}">HTTP ${res.status}</span>
          <span class="chip">远端 ${res.remote_ms}ms</span>
          <span class="chip">总计 ${res.total_ms}ms</span>
          <span class="chip">${formatBytes(res.wire_req_bytes)} ↑ / ${formatBytes(res.wire_res_bytes)} ↓</span>
        `;
        $('testRespHeaders').textContent = JSON.stringify(res.headers || {}, null, 2);
        let bodyOut = res.body || '';
        if (!res.is_binary) {
          try { bodyOut = JSON.stringify(JSON.parse(bodyOut), null, 2); } catch (_) {}
        }
        $('testRespBody').textContent = bodyOut || '(空响应体)';
      } catch (err) {
        $('testRespBody').textContent = String(err);
      } finally {
        $('sendTestBtn').disabled = false;
      }
    });

    $('clearLogsBtn').addEventListener('click', async () => {
      const api = appApi();
      if (api) await api.ClearLogs();
      logs = [];
      renderLogs();
      updateBackBarChart();
    });

    document.querySelectorAll('.copy-btn').forEach((btn) => {
      btn.addEventListener('click', async (e) => {
        e.stopPropagation();
        const target = $(btn.dataset.copyTarget);
        if (!target) return;
        try {
          await navigator.clipboard.writeText(target.textContent);
          showToast('已复制到剪贴板');
        } catch (_) {
          showToast('复制失败，请手动复制');
        }
      });
    });

    // Hydrate from Wails backend if present
    const api = appApi();
    if (api) {
      config = await api.GetConfig();
      caInfo = await api.GetCAInfo();
      globalTunnel = await api.GetGlobalTunnelStatus();
      serverStatus = await api.GetStatus();
      logs = await api.GetLogs();
      const cfgPath = await api.GetConfigPath();
      $('configPathHint').textContent = cfgPath;
      $('configPathHint').title = cfgPath;
      if (window.runtime && window.runtime.EventsOn) {
        window.runtime.EventsOn('relay:log', (entry) => {
          logs.push(entry);
          if (logs.length > 200) logs.shift();
          renderLogs();
        });
        window.runtime.EventsOn('relay:stats', (st) => {
          serverStatus = st;
          renderSidebarAndStatus();
          renderNodeList();
          if (heroChartMode === 'traffic') {
            renderTrafficChart(serverStatus.speed_history || [], false);
          }
        });
      }
      setInterval(refreshStatus, 3000);
    }

    $('listenAddrInput').value = config.listen_addr || '127.0.0.1:18080';
    renderSidebarAndStatus();
    renderNodeList();
    renderRules();
    fillNodeForm(getActiveProfile());
    renderLogs();

    // Initialize motion systems
    initSpotlightAndTilt();
    initGlassDock();
    initFreeModuleDrag();

    const activeNav = document.querySelector('.nav-btn.active');
    moveLiquidPill(activeNav, true);
    window.addEventListener('resize', () => {
      moveLiquidPill(document.querySelector('.nav-btn.active'), true);
      updateSegmented($('chartModeSeg'));
      updateSegmented($('routingModeSeg'));
      updateSegmented($('testerSeg'));
      updateSegmented($('logFilterSeg'));
    });

    // Trigger Data Awakening on initial load
    requestAnimationFrame(() => runDataAwakening(true));
  }

  document.addEventListener('DOMContentLoaded', init);
})();
