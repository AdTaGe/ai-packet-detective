/**
 * AI Paket Dedektifi — Frontend İstemci Uygulaması (Vanilla JS)
 *
 * Görevleri:
 *  1. FastAPI WebSocket (/ws/packets) üzerinden canlı paket ve IDS uyarılarını almak
 *  2. Sekmeli kokpit (Trafik / Uyarılar / Grafikler), protokol filtresi, arama ve oto-kaydırma
 *  3. Chart.js protokol dağılımı + protokol sayıları + en çok konuşan IP'ler (rAF ile kısılmış)
 *  4. Gemini AI güvenlik analisti (kart tabanlı sohbet ve tek tıkla paket/uyarı açıklama)
 *  5. XSS güvenliği: Tüm paket/kullanıcı/AI verilerini DOM'a eklemeden önce HTML-escape etmek
 */

(() => {
  'use strict';

  // =========================================================================
  // UYGULAMA DURUMU (STATE)
  // =========================================================================
  const MAX_UI_PACKETS = 500;
  const MAX_UI_ALERTS = 100;
  const TOP_TALKERS_LIMIT = 8;
  const BANNER_AUTO_HIDE_MS = 5000;
  const AI_MODE_STORAGE_KEY = 'ai_packet_detective_ai_mode';

  function loadSavedAIMode() {
    try {
      const saved = window.localStorage.getItem(AI_MODE_STORAGE_KEY);
      return saved === 'egitim' ? 'egitim' : 'soc';
    } catch (_) {
      return 'soc';
    }
  }

  const state = {
    ws: null,
    wsConnected: false,
    reconnectTimer: null,
    isSniffing: false,
    userStopped: false, // Kullanıcı Durdur'a bastıysa gecikmeli is_running=true olaylarını yok say
    activeInterface: null,
    aiConfigured: false,
    aiBusy: false,
    aiMode: loadSavedAIMode(), // 'soc' | 'egitim'

    activeTab: 'traffic', // 'traffic' | 'alerts' | 'charts'
    unreadAlerts: 0,

    packets: [],        // Yakalanan son 500 paket
    alerts: [],         // Tetiklenen son uyarılar
    protocolCounts: {}, // Protokol dağılımı sayacı
    totalPackets: 0,
    lastDns: '-',

    selectedProtocol: 'ALL',
    searchQuery: '',
    autoScroll: true,

    selectedPacket: null, // Modalda açık olan paket
    chatHistory: [],      // AI sohbet bağlamı için kısa geçmiş
  };

  // Protokol renk haritası (index.html gömülü rozet paletiyle uyumlu)
  const PROTOCOL_COLORS = {
    TCP: '#60A5FA',
    UDP: '#A78BFA',
    DNS: '#F59E0B',
    HTTP: '#EF4444',
    HTTPS: '#10B981',
    ICMP: '#22D3EE',
    ARP: '#F472B6',
    OTHER: '#64748B',
  };
  const CHART_EMPTY_COLOR = '#1E293B';
  const CHART_FONT_FAMILY = '"JetBrains Mono", ui-monospace, Consolas, monospace';
  const KNOWN_PROTOCOLS = ['TCP', 'UDP', 'DNS', 'HTTP', 'HTTPS', 'ICMP', 'ARP'];
  const AI_MODEL_LABEL = 'gemini-2.5-pro';
  const AI_MODE_LABELS = { soc: 'SOC', egitim: 'EĞİTİM' };

  const REDUCED_MOTION = Boolean(
    window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches
  );

  function protoClass(proto) {
    return `proto-badge proto-${KNOWN_PROTOCOLS.includes(proto) ? proto : 'OTHER'}`;
  }

  function protoColor(proto) {
    return PROTOCOL_COLORS[proto] || PROTOCOL_COLORS.OTHER;
  }

  function nowStamp() {
    return new Date().toLocaleTimeString('tr-TR', { hour12: false });
  }

  function formatPercent(ratio) {
    const pct = ratio * 100;
    if (pct <= 0) return '0%';
    if (pct < 0.1) return '<0.1%';
    return pct >= 10 ? `${Math.round(pct)}%` : `${pct.toFixed(1)}%`;
  }

  // =========================================================================
  // DOM REFERANSLARI
  // =========================================================================
  const el = {
    connectionBadge: document.getElementById('connectionBadge'),
    connectionDot: document.getElementById('connectionDot'),
    connectionText: document.getElementById('connectionText'),
    interfaceSelect: document.getElementById('interfaceSelect'),
    refreshIfacesBtn: document.getElementById('refreshIfacesBtn'),
    startBtn: document.getElementById('startBtn'),
    stopBtn: document.getElementById('stopBtn'),
    clearBtn: document.getElementById('clearBtn'),

    systemBanner: document.getElementById('systemBanner'),
    systemBannerText: document.getElementById('systemBannerText'),
    systemBannerIcon: document.getElementById('systemBannerIcon'),
    systemBannerClose: document.getElementById('systemBannerClose'),

    statTotalPackets: document.getElementById('statTotalPackets'),
    statActiveProtocols: document.getElementById('statActiveProtocols'),
    statTotalAlerts: document.getElementById('statTotalAlerts'),
    statLastDns: document.getElementById('statLastDns'),

    mainTablist: document.getElementById('mainTablist'),
    tabBtnTraffic: document.getElementById('tabBtnTraffic'),
    tabBtnAlerts: document.getElementById('tabBtnAlerts'),
    tabBtnCharts: document.getElementById('tabBtnCharts'),
    alertsUnreadBadge: document.getElementById('alertsUnreadBadge'),
    panelTraffic: document.getElementById('panelTraffic'),
    panelAlerts: document.getElementById('panelAlerts'),
    panelCharts: document.getElementById('panelCharts'),

    protocolPills: document.getElementById('protocolPills'),
    searchInput: document.getElementById('searchInput'),
    autoScrollToggle: document.getElementById('autoScrollToggle'),
    visibleCountBadge: document.getElementById('visibleCountBadge'),
    packetTableWrapper: document.getElementById('packetTableWrapper'),
    packetTableBody: document.getElementById('packetTableBody'),

    alertsContainer: document.getElementById('alertsContainer'),
    alertsEmpty: document.getElementById('alertsEmpty'),

    chartSubtitle: document.getElementById('chartSubtitle'),
    protocolStatsList: document.getElementById('protocolStatsList'),
    talkersSubtitle: document.getElementById('talkersSubtitle'),
    topTalkersList: document.getElementById('topTalkersList'),

    aiStatusBadge: document.getElementById('aiStatusBadge'),
    aiModeToggle: document.getElementById('aiModeToggle'),
    chatMessages: document.getElementById('chatMessages'),
    chatForm: document.getElementById('chatForm'),
    chatInput: document.getElementById('chatInput'),
    chatSendBtn: document.getElementById('chatSendBtn'),

    packetModal: document.getElementById('packetModal'),
    modalTitle: document.getElementById('modalTitle'),
    modalProtoBadge: document.getElementById('modalProtoBadge'),
    modalBody: document.getElementById('modalBody'),
    closeModalBtn: document.getElementById('closeModalBtn'),
    modalCloseFooterBtn: document.getElementById('modalCloseFooterBtn'),
    modalExplainBtn: document.getElementById('modalExplainBtn'),
  };

  // =========================================================================
  // GÜVENLİK YARDIMCILARI (XSS KORUMASI & GÜVENLİ MARKDOWN)
  // =========================================================================
  function escapeHtml(value) {
    if (value === null || value === undefined) return '';
    return String(value)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function renderSafeMarkdown(rawText) {
    if (!rawText) return '';

    // 1) Önce tüm HTML özel karakterlerini kaçış karakterine çevir (XSS önleme)
    const escaped = escapeHtml(rawText).replace(/\r\n/g, '\n');

    // 2) Kod bloklarını (```...```) geçici yer tutuculara ayır
    const codeBlocks = [];
    const withPlaceholders = escaped.replace(/```[a-zA-Z0-9_-]*\n?([\s\S]*?)```/g, (_, code) => {
      const idx = codeBlocks.length;
      codeBlocks.push(`<pre><code>${code.trimEnd()}</code></pre>`);
      return `@@CODEBLOCK_${idx}@@`;
    });

    const formatInline = (line) =>
      line
        .replace(/`([^`]+)`/g, '<code>$1</code>')
        .replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>')
        .replace(/__([^_]+)__/g, '<strong>$1</strong>')
        .replace(/(^|[^*])\*([^*]+)\*(?!\*)/g, '$1<em>$2</em>');

    const lines = withPlaceholders.split('\n');
    const htmlParts = [];
    let listType = null; // 'ul' | 'ol' | null

    const closeList = () => {
      if (listType) {
        htmlParts.push(`</${listType}>`);
        listType = null;
      }
    };

    for (const rawLine of lines) {
      const trimmed = rawLine.trim();

      if (!trimmed) {
        closeList();
        continue;
      }

      const codeMatch = trimmed.match(/^@@CODEBLOCK_(\d+)@@$/);
      if (codeMatch) {
        closeList();
        htmlParts.push(codeBlocks[Number(codeMatch[1])]);
        continue;
      }

      // #..###### başlıklar (boşluksuz "###Başlık" dahil, "#1" gibi sayılar hariç) → amber alt başlık
      const headingMatch = trimmed.match(/^(#{1,6})(?:\s+|(?=[^\s#\d]))(.+?)\s*#*$/);
      if (headingMatch) {
        closeList();
        const level = Math.min(headingMatch[1].length, 3);
        htmlParts.push(`<h4 class="md-heading md-h${level}">${formatInline(headingMatch[2])}</h4>`);
        continue;
      }

      const ulMatch = trimmed.replace(/^([-*]\s+)#{1,6}\s+/, '$1').match(/^[-*]\s+(.+)$/);
      if (ulMatch) {
        if (listType !== 'ul') {
          closeList();
          htmlParts.push('<ul>');
          listType = 'ul';
        }
        htmlParts.push(`<li>${formatInline(ulMatch[1])}</li>`);
        continue;
      }

      const olMatch = trimmed.match(/^\d+\.\s+(.+)$/);
      if (olMatch) {
        if (listType !== 'ol') {
          closeList();
          htmlParts.push('<ol>');
          listType = 'ol';
        }
        htmlParts.push(`<li>${formatInline(olMatch[1])}</li>`);
        continue;
      }

      closeList();
      htmlParts.push(`<p>${formatInline(trimmed)}</p>`);
    }

    closeList();

    return htmlParts
      .join('')
      .replace(/@@CODEBLOCK_(\d+)@@/g, (_, idx) => codeBlocks[Number(idx)] || '');
  }

  // =========================================================================
  // SEKMELER & OKUNMAMIŞ UYARI ROZETİ
  // =========================================================================
  const TABS = [
    { key: 'traffic', btn: el.tabBtnTraffic, panel: el.panelTraffic },
    { key: 'alerts', btn: el.tabBtnAlerts, panel: el.panelAlerts },
    { key: 'charts', btn: el.tabBtnCharts, panel: el.panelCharts },
  ];

  function updateUnreadAlertsBadge() {
    if (!el.alertsUnreadBadge) return;
    if (state.unreadAlerts > 0) {
      el.alertsUnreadBadge.textContent = state.unreadAlerts > 99 ? '99+' : String(state.unreadAlerts);
      el.alertsUnreadBadge.hidden = false;
    } else {
      el.alertsUnreadBadge.textContent = '0';
      el.alertsUnreadBadge.hidden = true;
    }
  }

  function activateTab(tabKey, { focus = false } = {}) {
    const target = TABS.find((t) => t.key === tabKey) || TABS[0];
    state.activeTab = target.key;

    for (const tab of TABS) {
      const isSelected = tab.key === target.key;
      if (tab.btn) {
        tab.btn.setAttribute('aria-selected', String(isSelected));
        tab.btn.tabIndex = isSelected ? 0 : -1;
      }
      if (tab.panel) {
        tab.panel.hidden = !isSelected;
      }
    }

    if (focus && target.btn) {
      target.btn.focus();
    }

    if (target.key === 'alerts') {
      state.unreadAlerts = 0;
      updateUnreadAlertsBadge();
    } else if (target.key === 'charts') {
      scheduleAnalyticsUpdate();
      requestAnimationFrame(() => {
        if (protocolChart) {
          protocolChart.resize();
          protocolChart.update('none');
        }
      });
    } else if (target.key === 'traffic' && state.autoScroll && el.packetTableWrapper) {
      requestAnimationFrame(() => {
        el.packetTableWrapper.scrollTop = el.packetTableWrapper.scrollHeight;
      });
    }
  }

  // =========================================================================
  // CHART.JS PROTOKOL DAĞILIMI + PROTOKOL SAYILARI + EN ÇOK KONUŞAN IP'LER
  // =========================================================================
  let protocolChart = null;
  let analyticsUpdatePending = false;

  function initProtocolChart() {
    const canvas = document.getElementById('protocolChart');
    if (!canvas || typeof Chart === 'undefined') return;

    protocolChart = new Chart(canvas.getContext('2d'), {
      type: 'doughnut',
      data: {
        labels: ['Veri Yok'],
        datasets: [
          {
            data: [1],
            backgroundColor: [CHART_EMPTY_COLOR],
            borderColor: '#0F131B',
            borderWidth: 2,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        cutout: '66%',
        animation: REDUCED_MOTION ? false : { duration: 180 },
        plugins: {
          legend: {
            position: 'bottom',
            labels: {
              color: '#94A3B8',
              boxWidth: 10,
              boxHeight: 10,
              padding: 12,
              font: { size: 11, family: CHART_FONT_FAMILY },
            },
          },
          tooltip: {
            backgroundColor: '#0B0E14',
            borderColor: '#1E293B',
            borderWidth: 1,
            cornerRadius: 4,
            titleColor: '#94A3B8',
            bodyColor: '#E2E8F0',
            titleFont: { family: CHART_FONT_FAMILY, size: 11 },
            bodyFont: { family: CHART_FONT_FAMILY, size: 12 },
          },
        },
      },
    });
  }

  function renderProtocolStatsList(entries) {
    if (!el.protocolStatsList) return;
    if (entries.length === 0) {
      el.protocolStatsList.innerHTML = '<li class="list-empty">Henüz veri yok.</li>';
      return;
    }

    const total = entries.reduce((sum, [, count]) => sum + count, 0) || 1;
    el.protocolStatsList.innerHTML = entries
      .map(([proto, count]) => {
        const ratio = count / total;
        const pctWidth = Math.max(2, Math.min(100, ratio * 100));
        const color = protoColor(proto);
        const safeProto = escapeHtml(proto);
        return `
          <li class="stat-row">
            <span class="swatch" style="background:${color}" aria-hidden="true"></span>
            <div class="stat-name">
              <span class="${protoClass(proto)}">${safeProto}</span>
              <div class="bar mt-1" aria-hidden="true"><span style="width:${pctWidth.toFixed(1)}%;background:${color}"></span></div>
            </div>
            <span class="stat-num">${escapeHtml(count.toLocaleString('tr-TR'))}</span>
            <span class="stat-pct">${escapeHtml(formatPercent(ratio))}</span>
          </li>
        `;
      })
      .join('');
  }

  function renderTopTalkersList() {
    if (!el.topTalkersList) return;

    const pktCount = state.packets.length;
    if (el.talkersSubtitle) {
      el.talkersSubtitle.textContent = `son ${pktCount.toLocaleString('tr-TR')} paket`;
    }

    if (pktCount === 0) {
      el.topTalkersList.innerHTML = '<li class="list-empty">Henüz veri yok.</li>';
      return;
    }

    const ipCounts = new Map();
    let totalHits = 0;
    const isValidIp = (val) => Boolean(val && val !== '-' && val !== 'N/A' && val !== 'Bilinmiyor');

    for (const pkt of state.packets) {
      if (isValidIp(pkt.src_ip)) {
        ipCounts.set(pkt.src_ip, (ipCounts.get(pkt.src_ip) || 0) + 1);
        totalHits += 1;
      }
      if (isValidIp(pkt.dst_ip)) {
        ipCounts.set(pkt.dst_ip, (ipCounts.get(pkt.dst_ip) || 0) + 1);
        totalHits += 1;
      }
    }

    const top = Array.from(ipCounts.entries())
      .sort((a, b) => b[1] - a[1])
      .slice(0, TOP_TALKERS_LIMIT);

    if (top.length === 0 || totalHits === 0) {
      el.topTalkersList.innerHTML = '<li class="list-empty">Henüz veri yok.</li>';
      return;
    }

    el.topTalkersList.innerHTML = top
      .map(([ip, count], index) => {
        const ratio = count / totalHits;
        const pctWidth = Math.max(2, Math.min(100, ratio * 100));
        const safeIp = escapeHtml(ip);
        return `
          <li class="talker-row">
            <span class="talker-rank">${index + 1}.</span>
            <div class="stat-name" title="${safeIp}">
              <div>${safeIp}</div>
              <div class="bar mt-1" aria-hidden="true"><span style="width:${pctWidth.toFixed(1)}%"></span></div>
            </div>
            <span class="stat-num">${escapeHtml(count.toLocaleString('tr-TR'))} pkt</span>
            <span class="stat-pct">${escapeHtml(formatPercent(ratio))}</span>
          </li>
        `;
      })
      .join('');
  }

  function scheduleAnalyticsUpdate() {
    if (analyticsUpdatePending) return;
    analyticsUpdatePending = true;
    requestAnimationFrame(() => {
      analyticsUpdatePending = false;
      const entries = Object.entries(state.protocolCounts)
        .filter(([, count]) => count > 0)
        .sort((a, b) => b[1] - a[1]);

      if (protocolChart) {
        if (entries.length === 0) {
          protocolChart.data.labels = ['Veri Yok'];
          protocolChart.data.datasets[0].data = [1];
          protocolChart.data.datasets[0].backgroundColor = [CHART_EMPTY_COLOR];
        } else {
          protocolChart.data.labels = entries.map(([proto]) => proto);
          protocolChart.data.datasets[0].data = entries.map(([, count]) => count);
          protocolChart.data.datasets[0].backgroundColor = entries.map(([proto]) => protoColor(proto));
        }
        protocolChart.update('none');
      }

      if (el.chartSubtitle) {
        el.chartSubtitle.textContent = `${state.totalPackets.toLocaleString('tr-TR')} paket`;
      }

      renderProtocolStatsList(entries);
      renderTopTalkersList();
    });
  }

  // =========================================================================
  // SİSTEM BİLDİRİMİ & DURUM GÖSTERGELERİ
  // =========================================================================
  let bannerTimer = null;

  function showBanner(message, type = 'error') {
    if (!el.systemBanner) return;
    if (bannerTimer) {
      clearTimeout(bannerTimer);
      bannerTimer = null;
    }

    const kind = type === 'error' || type === 'warning' ? type : 'success';
    const tags = { error: 'HATA', warning: 'UYARI', success: 'OK' };
    el.systemBannerText.textContent = message;
    if (el.systemBannerIcon) el.systemBannerIcon.textContent = tags[kind];
    el.systemBanner.classList.remove('hidden', 'banner-error', 'banner-warning', 'banner-success');
    el.systemBanner.classList.add(`banner-${kind}`);

    bannerTimer = setTimeout(() => {
      hideBanner();
    }, BANNER_AUTO_HIDE_MS);
  }

  function hideBanner() {
    if (bannerTimer) {
      clearTimeout(bannerTimer);
      bannerTimer = null;
    }
    if (el.systemBanner) {
      el.systemBanner.classList.add('hidden');
    }
  }

  function updateConnectionUI() {
    let connState;
    if (!state.wsConnected) {
      connState = 'offline';
      el.connectionText.textContent = 'BAĞLANTI YOK';
    } else if (state.isSniffing) {
      connState = 'live';
      el.connectionText.textContent = 'DİNLENİYOR';
    } else {
      connState = 'ready';
      el.connectionText.textContent = 'HAZIR';
    }
    el.connectionDot.className = `status-dot is-${connState}`;
    if (el.connectionBadge) el.connectionBadge.dataset.state = connState;

    el.startBtn.disabled = !state.wsConnected || state.isSniffing;
    el.stopBtn.disabled = !state.isSniffing;
    el.interfaceSelect.disabled = state.isSniffing;
  }

  function updateAIStatusBadge(configured) {
    state.aiConfigured = Boolean(configured);
    if (!el.aiStatusBadge) return;
    if (state.aiConfigured) {
      el.aiStatusBadge.textContent = 'API HAZIR';
      el.aiStatusBadge.className = 'tag tag-ok';
    } else {
      el.aiStatusBadge.textContent = 'API ANAHTARI EKSİK';
      el.aiStatusBadge.className = 'tag tag-warn';
    }
  }

  function updateAIModeUI() {
    if (!el.aiModeToggle) return;
    el.aiModeToggle.querySelectorAll('.ai-mode-btn').forEach((btn) => {
      const isActive = btn.dataset.aiMode === state.aiMode;
      btn.setAttribute('aria-pressed', String(isActive));
      btn.classList.toggle('is-active', isActive);
    });
  }

  function setAIMode(mode) {
    state.aiMode = mode === 'egitim' ? 'egitim' : 'soc';
    try {
      window.localStorage.setItem(AI_MODE_STORAGE_KEY, state.aiMode);
    } catch (_) {
      // Depolama kapalıysa yalnızca oturum içi state güncellenir
    }
    updateAIModeUI();
  }

  function updateStatsCards() {
    el.statTotalPackets.textContent = state.totalPackets.toLocaleString('tr-TR');
    const activeProtoCount = Object.values(state.protocolCounts).filter((v) => v > 0).length;
    el.statActiveProtocols.textContent = String(activeProtoCount);
    el.statTotalAlerts.textContent = String(state.alerts.length);
    el.statTotalAlerts.classList.toggle('is-hot', state.alerts.length > 0);
    el.statLastDns.textContent = state.lastDns || '-';
    el.statLastDns.title = state.lastDns || '-';
    scheduleAnalyticsUpdate();
  }

  // =========================================================================
  // AĞ ARAYÜZLERİ VE SNIFFER REST KONTROLLERİ
  // =========================================================================
  async function loadInterfaces() {
    try {
      const res = await fetch('/api/interfaces');
      const data = await res.json();
      const interfaces = data.interfaces || [];

      el.interfaceSelect.innerHTML = '';
      if (interfaces.length === 0) {
        const opt = document.createElement('option');
        opt.value = '';
        opt.textContent = 'Uygun ağ arayüzü bulunamadı';
        el.interfaceSelect.appendChild(opt);
      } else {
        interfaces.forEach((iface) => {
          const opt = document.createElement('option');
          opt.value = iface.id;
          const prefix = iface.is_up ? '● ' : '○ ';
          opt.textContent = `${prefix}${iface.label}`;
          opt.dataset.label = iface.label;
          el.interfaceSelect.appendChild(opt);
        });
      }

      if (data.active_interface) {
        el.interfaceSelect.value = data.active_interface;
      }
      const backendRunning = Boolean(data.is_running);
      if (!(backendRunning && state.userStopped)) {
        state.isSniffing = backendRunning;
      }
      state.activeInterface = data.active_interface || null;
      updateAIStatusBadge(data.ai_configured);
      updateConnectionUI();
    } catch (_) {
      showBanner('Ağ arayüzleri alınamadı. Sunucunun çalıştığından emin olun.', 'error');
    }
  }

  async function startSniffer() {
    const selectedId = el.interfaceSelect.value;
    if (!selectedId) {
      showBanner('Lütfen dinlemek için listeden bir ağ arayüzü seçin.', 'warning');
      return;
    }

    const selectedOption = el.interfaceSelect.options[el.interfaceSelect.selectedIndex];
    const selectedLabel = selectedOption?.dataset?.label || selectedOption?.textContent || selectedId;

    hideBanner();
    state.userStopped = false;
    el.startBtn.disabled = true;

    try {
      const res = await fetch('/api/sniffer/start', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ interface: selectedId, label: selectedLabel }),
      });
      const data = await res.json();

      if (!res.ok || !data.ok) {
        showBanner(data.error || 'Paket yakalama başlatılamadı.', 'error');
        state.isSniffing = false;
      } else {
        state.isSniffing = true;
        state.activeInterface = selectedId;
        showBanner(data.message || 'Paket yakalama başlatıldı.', 'success');
      }
    } catch (_) {
      showBanner('Sunucuya bağlanılamadı. Backend çalışıyor mu kontrol edin.', 'error');
      state.isSniffing = false;
    } finally {
      updateConnectionUI();
    }
  }

  async function stopSniffer() {
    // İyimser (anında) durdurma: fetch yanıtını beklemeden UI'ı ve akışı hemen durdur
    state.userStopped = true;
    state.isSniffing = false;
    updateConnectionUI();

    try {
      const res = await fetch('/api/sniffer/stop', { method: 'POST' });
      if (!res.ok) {
        showBanner('Sniffer durdurulurken sunucu hatası oluştu.', 'error');
      }
    } catch (_) {
      showBanner('Sniffer durdurulurken bağlantı hatası oluştu.', 'error');
    }
  }

  async function clearAllData() {
    try {
      await fetch('/api/sniffer/clear', { method: 'POST' });
    } catch (_) {
      // Sunucu yanıt vermese de yerel ekranı temizle
    }
    resetLocalTrafficUI();
  }

  function resetLocalTrafficUI() {
    state.packets = [];
    state.alerts = [];
    state.protocolCounts = {};
    state.totalPackets = 0;
    state.lastDns = '-';
    state.unreadAlerts = 0;
    updateUnreadAlertsBadge();
    renderPacketTable();
    renderAlertsList();
    updateStatsCards();
  }

  // =========================================================================
  // PAKET TABLOSU FİLTRELEME VE GÜVENLİ RENDER
  // =========================================================================
  function matchesFilter(pkt) {
    if (state.selectedProtocol !== 'ALL' && pkt.protocol !== state.selectedProtocol) {
      return false;
    }
    if (state.searchQuery) {
      const q = state.searchQuery.toLowerCase();
      const haystack = [
        pkt.src_ip,
        pkt.dst_ip,
        pkt.src_port,
        pkt.dst_port,
        pkt.protocol,
        pkt.tcp_flags,
        pkt.info,
        pkt.dns_query,
        pkt.payload_preview,
      ]
        .filter(Boolean)
        .join(' ')
        .toLowerCase();
      return haystack.includes(q);
    }
    return true;
  }

  function formatEndpoint(ip, port) {
    const safeIp = escapeHtml(ip || '-');
    if (port !== null && port !== undefined && port !== '') {
      return `${safeIp}<span class="ep-sep">:</span><span class="ep-port">${escapeHtml(port)}</span>`;
    }
    return safeIp;
  }

  function createPacketRowElement(pkt, animate = false) {
    const tr = document.createElement('tr');
    tr.className = animate ? 'packet-row row-new' : 'packet-row';
    tr.dataset.packetId = String(pkt.id);
    tr.tabIndex = 0;

    const proto = pkt.protocol || 'OTHER';
    const safeProto = escapeHtml(proto);
    const badgeClass = protoClass(proto);

    const flagChip = pkt.tcp_flags
      ? `<span class="flag-chip">${escapeHtml(pkt.tcp_flags)}</span>`
      : '';

    tr.innerHTML = `
      <td class="col-no">${escapeHtml(pkt.id)}</td>
      <td class="col-time">${escapeHtml(pkt.timestamp)}</td>
      <td>${formatEndpoint(pkt.src_ip, pkt.src_port)}</td>
      <td>${formatEndpoint(pkt.dst_ip, pkt.dst_port)}</td>
      <td><span class="${badgeClass}">${safeProto}</span></td>
      <td class="col-info" title="${escapeHtml(pkt.info || '')}">${flagChip}${escapeHtml(pkt.info || '-')}</td>
      <td class="t-right">
        <button type="button" class="row-ai-btn btn btn-xs" aria-label="Paket ${escapeHtml(pkt.id)} için AI analizi">AI</button>
      </td>
    `;

    tr.addEventListener('click', () => openPacketModal(pkt));
    tr.addEventListener('keydown', (ev) => {
      if (ev.target !== tr) return;
      if (ev.key === 'Enter' || ev.key === ' ') {
        ev.preventDefault();
        openPacketModal(pkt);
      }
    });

    const aiBtn = tr.querySelector('.row-ai-btn');
    if (aiBtn) {
      aiBtn.addEventListener('click', (ev) => {
        ev.stopPropagation();
        requestExplainPacket(pkt, null);
      });
    }

    return tr;
  }

  function renderPacketTable() {
    el.packetTableBody.innerHTML = '';
    const filtered = state.packets.filter(matchesFilter);
    el.visibleCountBadge.textContent = `${filtered.length} görünür`;

    if (filtered.length === 0) {
      const emptyTr = document.createElement('tr');
      emptyTr.id = 'tableEmptyRow';
      emptyTr.innerHTML = `
        <td colspan="7" class="table-empty">
          ${state.packets.length === 0
            ? 'Bir ağ arayüzü seçip <strong>Başlat</strong> ile canlı paket yakalamayı başlatın.'
            : 'Seçili protokol veya arama filtresine uyan paket bulunamadı.'}
        </td>
      `;
      el.packetTableBody.appendChild(emptyTr);
      return;
    }

    const fragment = document.createDocumentFragment();
    for (const pkt of filtered) {
      fragment.appendChild(createPacketRowElement(pkt, false));
    }
    el.packetTableBody.appendChild(fragment);

    if (state.autoScroll) {
      el.packetTableWrapper.scrollTop = el.packetTableWrapper.scrollHeight;
    }
  }

  function appendPacketToUI(pkt) {
    state.packets.push(pkt);
    if (state.packets.length > MAX_UI_PACKETS) {
      state.packets.shift();
    }

    if (!matchesFilter(pkt)) {
      return;
    }

    const emptyRow = document.getElementById('tableEmptyRow');
    if (emptyRow) emptyRow.remove();

    el.packetTableBody.appendChild(createPacketRowElement(pkt, true));

    while (el.packetTableBody.children.length > MAX_UI_PACKETS) {
      el.packetTableBody.removeChild(el.packetTableBody.firstElementChild);
    }

    el.visibleCountBadge.textContent = `${el.packetTableBody.children.length} görünür`;

    if (state.autoScroll) {
      el.packetTableWrapper.scrollTop = el.packetTableWrapper.scrollHeight;
    }
  }

  // =========================================================================
  // CANLI GÜVENLİK UYARILARI (ALERTS)
  // =========================================================================
  function createAlertCardElement(alertObj) {
    const severity = ['critical', 'high', 'medium'].includes(alertObj.severity)
      ? alertObj.severity
      : 'medium';

    const severityLabels = {
      critical: 'KRİTİK',
      high: 'YÜKSEK',
      medium: 'ORTA',
    };

    const metaParts = [];
    if (alertObj.src_ip || alertObj.dst_ip) {
      metaParts.push(`${alertObj.src_ip || '-'} → ${alertObj.dst_ip || '-'}`);
    }
    if (alertObj.protocol) {
      metaParts.push(alertObj.protocol);
    }
    const metaHtml = metaParts.length > 0
      ? `<div class="alert-meta">${escapeHtml(metaParts.join(' · '))}</div>`
      : '';

    const card = document.createElement('div');
    card.className = `alert-card alert-${severity}`;
    card.innerHTML = `
      <span class="sev-tag sev-${severity}">${severityLabels[severity]}</span>
      <div class="alert-main">
        <div class="alert-line">
          <span class="alert-title">${escapeHtml(alertObj.title)}</span>
          <span class="alert-time">${escapeHtml(alertObj.timestamp)}</span>
        </div>
        <p class="alert-desc" title="${escapeHtml(alertObj.description)}">${escapeHtml(alertObj.description)}</p>
        ${metaHtml}
      </div>
      <button type="button" class="alert-ai-btn btn btn-xs">AI'a Sor</button>
    `;

    const askBtn = card.querySelector('.alert-ai-btn');
    if (askBtn) {
      askBtn.addEventListener('click', () => {
        const pkt = alertObj.packet_snapshot || {
          id: alertObj.packet_id,
          timestamp: alertObj.timestamp,
          src_ip: alertObj.src_ip,
          dst_ip: alertObj.dst_ip,
          protocol: alertObj.protocol,
        };
        requestExplainPacket(pkt, alertObj);
      });
    }

    return card;
  }

  function renderAlertsList() {
    el.alertsContainer.innerHTML = '';
    if (state.alerts.length === 0) {
      el.alertsContainer.innerHTML = `
        <div id="alertsEmpty" class="empty-state">Henüz anomali veya güvenlik uyarısı tetiklenmedi.</div>
      `;
      return;
    }

    const fragment = document.createDocumentFragment();
    for (let i = state.alerts.length - 1; i >= 0; i--) {
      fragment.appendChild(createAlertCardElement(state.alerts[i]));
    }
    el.alertsContainer.appendChild(fragment);
  }

  function prependAlertToUI(alertObj) {
    state.alerts.push(alertObj);
    if (state.alerts.length > MAX_UI_ALERTS) {
      state.alerts.shift();
    }

    const empty = document.getElementById('alertsEmpty');
    if (empty) empty.remove();

    el.alertsContainer.prepend(createAlertCardElement(alertObj));
    while (el.alertsContainer.children.length > MAX_UI_ALERTS) {
      el.alertsContainer.removeChild(el.alertsContainer.lastElementChild);
    }

    if (state.activeTab !== 'alerts') {
      state.unreadAlerts += 1;
      updateUnreadAlertsBadge();
    }

    updateStatsCards();
  }

  // =========================================================================
  // PAKET DETAY MODALI
  // =========================================================================
  let modalReturnFocus = null;

  function openPacketModal(pkt) {
    state.selectedPacket = pkt;
    el.modalTitle.textContent = `PAKET #${pkt.id} · DETAY`;

    const proto = pkt.protocol || 'OTHER';
    el.modalProtoBadge.textContent = proto;
    el.modalProtoBadge.className = protoClass(proto);

    const fields = [
      ['Zaman Damgası', pkt.timestamp],
      ['Paket Boyutu', `${pkt.length ?? '-'} Byte`],
      ['Kaynak IP', pkt.src_ip],
      ['Kaynak Port', pkt.src_port ?? '-'],
      ['Hedef IP', pkt.dst_ip],
      ['Hedef Port', pkt.dst_port ?? '-'],
      ['Kaynak MAC', pkt.src_mac || '-'],
      ['Hedef MAC', pkt.dst_mac || '-'],
      ['TCP Bayrakları', pkt.tcp_flags || '-'],
      ['TTL / Hop Limit', pkt.ttl ?? '-'],
    ];

    const gridHtml = fields
      .map(
        ([label, val]) => `
          <div class="kv">
            <dt>${escapeHtml(label)}</dt>
            <dd>${escapeHtml(val)}</dd>
          </div>
        `
      )
      .join('');

    const payloadSection = pkt.payload_preview
      ? `
        <div>
          <div class="payload-head">Düz Metin Yük Önizlemesi<span>ilk 200 karakter</span></div>
          <pre class="payload-pre">${escapeHtml(pkt.payload_preview)}</pre>
        </div>
      `
      : `
        <div class="payload-none">
          Okunabilir şifresiz yük (cleartext payload) yok — şifreli TLS/HTTPS veya yalnızca başlık paketi olabilir.
        </div>
      `;

    el.modalBody.innerHTML = `
      <div class="kv-summary">
        <div class="kv-label">Özet Bilgi</div>
        <div class="kv-value">${escapeHtml(pkt.info || '-')}</div>
      </div>
      <dl class="kv-grid">${gridHtml}</dl>
      ${payloadSection}
    `;

    const wasHidden = el.packetModal.classList.contains('hidden');
    if (wasHidden) modalReturnFocus = document.activeElement;
    el.packetModal.classList.remove('hidden');
    el.closeModalBtn.focus();
  }

  function closePacketModal() {
    const wasOpen = !el.packetModal.classList.contains('hidden');
    el.packetModal.classList.add('hidden');
    state.selectedPacket = null;
    if (wasOpen && modalReturnFocus && document.contains(modalReturnFocus)) {
      modalReturnFocus.focus();
    }
    modalReturnFocus = null;
  }

  // =========================================================================
  // AI GÜVENLİK ANALİSTİ (ANALİZ KARTLARI & PAKET/UYARI AÇIKLAMA)
  // =========================================================================
  function ensureBootMessage() {
    if (!el.chatMessages) return;
    const existing = el.chatMessages.querySelector('.msg-system');
    if (existing) {
      existing.querySelectorAll('[data-boot-time]').forEach((node) => {
        node.textContent = nowStamp();
      });
      return;
    }

    const row = document.createElement('div');
    row.className = 'msg-system';
    row.innerHTML = `
      <span class="msg-time">${escapeHtml(nowStamp())}</span>
      <span>Sistem hazır. Soru yazın veya bir paket/uyarı seçip analiz isteyin.</span>
    `;
    el.chatMessages.appendChild(row);
  }

  function appendChatMessage(role, content, isError = false, mode = state.aiMode, model = AI_MODEL_LABEL) {
    const entry = document.createElement('div');
    const stamp = escapeHtml(nowStamp());
    const modeLabel = escapeHtml(AI_MODE_LABELS[mode] || AI_MODE_LABELS.soc);

    if (role === 'user') {
      entry.className = 'msg-query';
      entry.innerHTML = `
        <div class="msg-query-head">
          <span>SORGU</span>
          <span class="msg-time">${stamp}</span>
        </div>
        <div class="msg-query-text">${escapeHtml(content)}</div>
      `;
    } else if (isError) {
      entry.className = 'msg-card is-error';
      entry.innerHTML = `
        <div class="msg-meta">
          <span class="msg-who">HATA</span>
          <span aria-hidden="true">·</span>
          <span class="msg-time">${stamp}</span>
        </div>
        <div class="msg-error-text">${escapeHtml(content)}</div>
      `;
    } else {
      entry.className = 'msg-card';
      entry.innerHTML = `
        <div class="msg-meta">
          <span class="msg-who">ANALİST</span>
          <span aria-hidden="true">·</span>
          <span class="msg-time">${stamp}</span>
          <span aria-hidden="true">·</span>
          <span>${escapeHtml(model)}</span>
          <span class="mode-chip">${modeLabel}</span>
        </div>
        <div class="md-content">${renderSafeMarkdown(content)}</div>
      `;
    }

    el.chatMessages.appendChild(entry);
    el.chatMessages.scrollTop = el.chatMessages.scrollHeight;
    return entry;
  }

  function appendLoadingRow(label = 'Ağ trafiği analiz ediliyor', mode = state.aiMode) {
    const entry = document.createElement('div');
    const modeLabel = escapeHtml(AI_MODE_LABELS[mode] || AI_MODE_LABELS.soc);
    entry.className = 'msg-loading';
    entry.setAttribute('aria-busy', 'true');
    entry.innerHTML = `
      <div>${escapeHtml(label)} · <span class="mode-chip">${modeLabel}</span></div>
      <div class="loading-bar" aria-hidden="true"><span></span></div>
    `;
    el.chatMessages.appendChild(entry);
    el.chatMessages.scrollTop = el.chatMessages.scrollHeight;
    return entry;
  }

  function setAIBusy(busy) {
    state.aiBusy = busy;
    el.chatSendBtn.disabled = busy;
    el.chatInput.disabled = busy;
    document.querySelectorAll('.quick-prompt-btn').forEach((btn) => {
      btn.disabled = busy;
    });
  }

  async function sendAIChat(questionText) {
    const question = (questionText || '').trim();
    if (!question || state.aiBusy) return;

    appendChatMessage('user', question);
    el.chatInput.value = '';
    setAIBusy(true);
    const requestMode = state.aiMode;
    const loadingEl = appendLoadingRow('Gemini analiz ediyor', requestMode);

    try {
      const res = await fetch('/api/ai/chat', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          question,
          history: state.chatHistory.slice(-6),
          mode: requestMode,
        }),
      });
      const data = await res.json();
      loadingEl.remove();

      if (!data.ok) {
        appendChatMessage('assistant', data.error || 'Yapay zeka yanıtı alınamadı.', true, requestMode);
        if (data.code === 'MISSING_API_KEY') updateAIStatusBadge(false);
      } else {
        appendChatMessage('assistant', data.answer, false, requestMode, data.model || AI_MODEL_LABEL);
        updateAIStatusBadge(true);
        state.chatHistory.push({ role: 'user', content: question });
        state.chatHistory.push({ role: 'assistant', content: data.answer });
        if (state.chatHistory.length > 12) {
          state.chatHistory = state.chatHistory.slice(-12);
        }
      }
    } catch (_) {
      loadingEl.remove();
      appendChatMessage('assistant', 'AI sunucu ucuna ulaşılamadı. Backend çalışıyor mu kontrol edin.', true, requestMode);
    } finally {
      setAIBusy(false);
      el.chatInput.focus();
    }
  }

  async function requestExplainPacket(packetObj, alertObj = null) {
    if (state.aiBusy) return;
    closePacketModal();

    const summaryPrompt = alertObj
      ? `[Uyarı Analizi] ${alertObj.title} (${packetObj.src_ip} -> ${packetObj.dst_ip})`
      : `[Paket #${packetObj.id}] ${packetObj.protocol} ${packetObj.src_ip} -> ${packetObj.dst_ip} paketini açıkla`;

    appendChatMessage('user', summaryPrompt);
    setAIBusy(true);
    const requestMode = state.aiMode;
    const loadingEl = appendLoadingRow(
      alertObj ? 'Güvenlik uyarısı inceleniyor' : 'Paket detayları yorumlanıyor',
      requestMode
    );

    try {
      const res = await fetch('/api/ai/explain-packet', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ packet: packetObj, alert: alertObj, mode: requestMode }),
      });
      const data = await res.json();
      loadingEl.remove();

      if (!data.ok) {
        appendChatMessage('assistant', data.error || 'Paket analizi alınamadı.', true, requestMode);
        if (data.code === 'MISSING_API_KEY') updateAIStatusBadge(false);
      } else {
        appendChatMessage('assistant', data.answer, false, requestMode, data.model || AI_MODEL_LABEL);
        updateAIStatusBadge(true);
        state.chatHistory.push({ role: 'user', content: summaryPrompt });
        state.chatHistory.push({ role: 'assistant', content: data.answer });
        if (state.chatHistory.length > 12) {
          state.chatHistory = state.chatHistory.slice(-12);
        }
      }
    } catch (_) {
      loadingEl.remove();
      appendChatMessage('assistant', 'Paket açıklaması alınırken sunucu bağlantı hatası oluştu.', true, requestMode);
    } finally {
      setAIBusy(false);
    }
  }

  // =========================================================================
  // WEBSOCKET CANLI VERİ AKIŞI
  // =========================================================================
  function connectWebSocket() {
    if (state.reconnectTimer) {
      clearTimeout(state.reconnectTimer);
      state.reconnectTimer = null;
    }

    const wsProtocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const wsUrl = `${wsProtocol}//${window.location.host}/ws/packets`;
    const ws = new WebSocket(wsUrl);
    state.ws = ws;

    ws.addEventListener('open', () => {
      state.wsConnected = true;
      updateConnectionUI();
    });

    ws.addEventListener('message', (event) => {
      let msg;
      try {
        msg = JSON.parse(event.data);
      } catch (_) {
        return;
      }

      switch (msg.type) {
        case 'init': {
          const initRunning = Boolean(msg.is_running);
          state.isSniffing = state.userStopped && initRunning ? false : initRunning;
          state.activeInterface = msg.interface || null;
          state.packets = Array.isArray(msg.packets) ? msg.packets.slice(-MAX_UI_PACKETS) : [];
          state.alerts = Array.isArray(msg.alerts) ? msg.alerts.slice(-MAX_UI_ALERTS) : [];
          // init snapshot'taki eski uyarılar okunmamış sayılmaz
          state.unreadAlerts = 0;
          updateUnreadAlertsBadge();

          if (msg.stats) {
            state.totalPackets = msg.stats.total_packets || 0;
            state.protocolCounts = msg.stats.protocol_counts || {};
            state.lastDns = msg.stats.last_dns || '-';
          }
          if (msg.interface && el.interfaceSelect.options.length > 0) {
            el.interfaceSelect.value = msg.interface;
          }
          updateAIStatusBadge(msg.ai_configured);
          updateConnectionUI();
          renderPacketTable();
          renderAlertsList();
          updateStatsCards();
          break;
        }

        case 'packet': {
          // Sniffing kapalıyken kuyruktan gecikmeli gelen paketleri yok say
          if (!state.isSniffing) break;
          if (msg.stats) {
            state.totalPackets = msg.stats.total_packets || state.totalPackets + 1;
            state.protocolCounts = msg.stats.protocol_counts || state.protocolCounts;
            state.lastDns = msg.stats.last_dns || state.lastDns;
          }
          if (msg.packet) {
            appendPacketToUI(msg.packet);
          }
          updateStatsCards();
          break;
        }

        case 'alert': {
          // Sniffing kapalıyken gecikmeli gelen uyarıları yok say
          if (!state.isSniffing) break;
          if (msg.alert) {
            prependAlertToUI(msg.alert);
          }
          break;
        }

        case 'status': {
          const nextRunning = Boolean(msg.is_running);
          // Kullanıcı Durdur'a bastıktan sonra gecikmeli gelen is_running=true olayını yok say
          if (nextRunning && state.userStopped) {
            break;
          }
          state.isSniffing = nextRunning;
          state.activeInterface = msg.interface || state.activeInterface;
          updateConnectionUI();
          break;
        }

        case 'cleared': {
          resetLocalTrafficUI();
          break;
        }

        case 'error': {
          if (msg.message) {
            showBanner(msg.message, 'error');
          }
          break;
        }
      }
    });

    ws.addEventListener('close', () => {
      state.wsConnected = false;
      updateConnectionUI();
      state.reconnectTimer = setTimeout(connectWebSocket, 2500);
    });

    ws.addEventListener('error', () => {
      ws.close();
    });
  }

  // =========================================================================
  // OLAY DİNLEYİCİLERİ VE BAŞLATMA
  // =========================================================================
  function bindEvents() {
    el.refreshIfacesBtn.addEventListener('click', loadInterfaces);
    el.startBtn.addEventListener('click', startSniffer);
    el.stopBtn.addEventListener('click', stopSniffer);
    el.clearBtn.addEventListener('click', clearAllData);
    el.systemBannerClose.addEventListener('click', hideBanner);

    // Sekme tıklama ve klavye gezintisi (Sol/Sağ/Home/End)
    if (el.mainTablist) {
      el.mainTablist.addEventListener('click', (ev) => {
        const btn = ev.target.closest('[role="tab"]');
        if (!btn) return;
        activateTab(btn.dataset.tab);
      });

      el.mainTablist.addEventListener('keydown', (ev) => {
        const btn = ev.target.closest('[role="tab"]');
        if (!btn) return;
        const currentIdx = TABS.findIndex((t) => t.btn === btn);
        if (currentIdx === -1) return;

        let nextIdx = null;
        if (ev.key === 'ArrowRight') {
          nextIdx = (currentIdx + 1) % TABS.length;
        } else if (ev.key === 'ArrowLeft') {
          nextIdx = (currentIdx - 1 + TABS.length) % TABS.length;
        } else if (ev.key === 'Home') {
          nextIdx = 0;
        } else if (ev.key === 'End') {
          nextIdx = TABS.length - 1;
        }

        if (nextIdx !== null) {
          ev.preventDefault();
          activateTab(TABS[nextIdx].key, { focus: true });
        }
      });
    }

    // Protokol filtre hapları
    el.protocolPills.addEventListener('click', (ev) => {
      const btn = ev.target.closest('.proto-pill');
      if (!btn) return;
      el.protocolPills.querySelectorAll('.proto-pill').forEach((b) => {
        b.classList.remove('active');
        b.setAttribute('aria-pressed', 'false');
      });
      btn.classList.add('active');
      btn.setAttribute('aria-pressed', 'true');
      state.selectedProtocol = btn.dataset.proto || 'ALL';
      renderPacketTable();
    });

    // IP / metin arama kutusu
    el.searchInput.addEventListener('input', (ev) => {
      state.searchQuery = ev.target.value.trim();
      renderPacketTable();
    });

    // Otomatik kaydırma anahtarı
    el.autoScrollToggle.addEventListener('change', (ev) => {
      state.autoScroll = Boolean(ev.target.checked);
    });

    // AI analiz modu geçiş anahtarı (SOC Uzman | Eğitim)
    if (el.aiModeToggle) {
      el.aiModeToggle.addEventListener('click', (ev) => {
        const btn = ev.target.closest('.ai-mode-btn');
        if (!btn) return;
        setAIMode(btn.dataset.aiMode);
      });
    }

    // AI hızlı soru butonları
    document.querySelectorAll('.quick-prompt-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        const prompt = btn.dataset.prompt;
        if (prompt) sendAIChat(prompt);
      });
    });

    // AI sohbet formu
    el.chatForm.addEventListener('submit', (ev) => {
      ev.preventDefault();
      sendAIChat(el.chatInput.value);
    });

    el.chatInput.addEventListener('keydown', (ev) => {
      if (ev.key === 'Enter' && !ev.shiftKey && !ev.isComposing) {
        ev.preventDefault();
        sendAIChat(el.chatInput.value);
      }
    });

    // Paket detay modalı
    el.closeModalBtn.addEventListener('click', closePacketModal);
    el.modalCloseFooterBtn.addEventListener('click', closePacketModal);
    el.packetModal.addEventListener('click', (ev) => {
      if (ev.target === el.packetModal) closePacketModal();
    });
    document.addEventListener('keydown', (ev) => {
      if (ev.key === 'Escape' && !el.packetModal.classList.contains('hidden')) {
        closePacketModal();
      }
    });
    el.modalExplainBtn.addEventListener('click', () => {
      if (state.selectedPacket) {
        requestExplainPacket(state.selectedPacket, null);
      }
    });
  }

  function bootstrap() {
    ensureBootMessage();
    initProtocolChart();
    updateAIModeUI();
    updateUnreadAlertsBadge();
    bindEvents();
    loadInterfaces();
    connectWebSocket();
  }

  document.addEventListener('DOMContentLoaded', bootstrap);
})();
