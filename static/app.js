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
  const MAX_PCAP_BYTES = 50 * 1024 * 1024;
  const AI_MODE_STORAGE_KEY = 'ai_packet_detective_ai_mode';
  const AI_PROVIDER_STORAGE_KEY = 'ai_packet_detective_ai_provider';

  function loadSavedAIMode() {
    try {
      const saved = window.localStorage.getItem(AI_MODE_STORAGE_KEY);
      return saved === 'egitim' ? 'egitim' : 'soc';
    } catch (_) {
      return 'soc';
    }
  }

  function loadSavedAIProvider() {
    try {
      const saved = window.localStorage.getItem(AI_PROVIDER_STORAGE_KEY);
      return saved === 'ollama' ? 'ollama' : 'gemini';
    } catch (_) {
      return 'gemini';
    }
  }

  const state = {
    ws: null,
    wsConnected: false,
    reconnectTimer: null,
    isSniffing: false,
    pcapUploading: false,
    userStopped: false, // Kullanıcı Durdur'a bastıysa gecikmeli is_running=true olaylarını yok say
    activeInterface: null,
    activeInterfaceLabel: null,
    sourceKind: null, // null | 'live' | 'pcap'
    aiConfigured: false,
    ollamaModel: 'llama3.2',
    ollamaAvailable: null,
    aiBusy: false,
    aiMode: loadSavedAIMode(), // 'soc' | 'egitim'
    aiProvider: loadSavedAIProvider(), // 'gemini' | 'ollama'

    activeTab: 'traffic', // 'traffic' | 'alerts' | 'flows' | 'files' | 'charts' | 'history'
    unreadAlerts: 0,

    packets: [],        // Yakalanan son 500 paket
    alerts: [],         // Tetiklenen son uyarılar
    protocolCounts: {}, // Protokol dağılımı sayacı
    topTalkers: null,   // Oturum genelinde en çok konuşan IP'ler (büyük PCAP'lerde tüm dosya)
    totalPackets: 0,
    totalAlerts: 0,
    lastDns: '-',

    selectedProtocol: 'ALL',
    searchQuery: '',
    parsedFilter: null,
    autoScroll: true,

    flows: [],
    flowsTotal: 0,
    flowsSort: 'bytes', // 'bytes' | 'packets' | 'duration' | 'start'
    flowsQuery: '',
    flowsTimer: null,

    carvedFiles: [],
    carvedSkipped: 0,
    carvedTotalBytes: 0,

    rulesStatus: null,

    historySessions: [],
    historyDetail: null,
    historyLoading: false,

    selectedPacket: null, // İnceleyicide açık olan paket
    inspectorMode: 'inspect', // 'inspect' | 'stream'
    inspectorData: null,
    timelineShowBytes: false,
    timelineTimer: null,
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

  function formatHumanBytes(bytes) {
    const n = Number(bytes || 0);
    if (!Number.isFinite(n) || n <= 0) return '0 B';
    if (n < 1024) return `${Math.round(n)} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(2)} MB`;
    return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB`;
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
    pcapFileInput: document.getElementById('pcapFileInput'),
    uploadPcapBtn: document.getElementById('uploadPcapBtn'),
    exportPcapBtn: document.getElementById('exportPcapBtn'),
    reportDropdown: document.getElementById('reportDropdown'),
    exportReportBtn: document.getElementById('exportReportBtn'),
    exportReportMenu: document.getElementById('exportReportMenu'),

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
    tabBtnFlows: document.getElementById('tabBtnFlows'),
    tabBtnFiles: document.getElementById('tabBtnFiles'),
    tabBtnCharts: document.getElementById('tabBtnCharts'),
    tabBtnHistory: document.getElementById('tabBtnHistory'),
    alertsUnreadBadge: document.getElementById('alertsUnreadBadge'),
    filesCountBadge: document.getElementById('filesCountBadge'),
    panelTraffic: document.getElementById('panelTraffic'),
    panelAlerts: document.getElementById('panelAlerts'),
    panelFlows: document.getElementById('panelFlows'),
    panelFiles: document.getElementById('panelFiles'),
    panelCharts: document.getElementById('panelCharts'),
    panelHistory: document.getElementById('panelHistory'),

    rulesSummaryText: document.getElementById('rulesSummaryText'),
    reloadRulesBtn: document.getElementById('reloadRulesBtn'),
    rulesErrorsDetails: document.getElementById('rulesErrorsDetails'),
    rulesErrorsSummary: document.getElementById('rulesErrorsSummary'),
    rulesErrorsList: document.getElementById('rulesErrorsList'),

    flowsSearchInput: document.getElementById('flowsSearchInput'),
    flowsCountBadge: document.getElementById('flowsCountBadge'),
    refreshFlowsBtn: document.getElementById('refreshFlowsBtn'),
    flowsTableBody: document.getElementById('flowsTableBody'),

    filesSummaryMeta: document.getElementById('filesSummaryMeta'),
    refreshFilesBtn: document.getElementById('refreshFilesBtn'),
    filesTableBody: document.getElementById('filesTableBody'),

    protocolPills: document.getElementById('protocolPills'),
    searchInput: document.getElementById('searchInput'),
    queryErrorHint: document.getElementById('queryErrorHint'),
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
    timelineSubtitle: document.getElementById('timelineSubtitle'),
    timelineBytesToggle: document.getElementById('timelineBytesToggle'),
    timelineEmpty: document.getElementById('timelineEmpty'),

    saveHistoryBtn: document.getElementById('saveHistoryBtn'),
    refreshHistoryBtn: document.getElementById('refreshHistoryBtn'),
    historyListView: document.getElementById('historyListView'),
    historyDetailView: document.getElementById('historyDetailView'),

    aiStatusBadge: document.getElementById('aiStatusBadge'),
    aiModeToggle: document.getElementById('aiModeToggle'),
    aiProviderSelect: document.getElementById('aiProviderSelect'),
    aiModelHint: document.getElementById('aiModelHint'),
    chatMessages: document.getElementById('chatMessages'),
    chatForm: document.getElementById('chatForm'),
    chatInput: document.getElementById('chatInput'),
    chatSendBtn: document.getElementById('chatSendBtn'),

    packetModal: document.getElementById('packetModal'),
    inspectorPanel: document.getElementById('inspectorPanel'),
    modalTitle: document.getElementById('modalTitle'),
    modalMetaLine: document.getElementById('modalMetaLine'),
    modalProtoBadge: document.getElementById('modalProtoBadge'),
    modalBody: document.getElementById('modalBody'),
    closeModalBtn: document.getElementById('closeModalBtn'),
    modalCloseFooterBtn: document.getElementById('modalCloseFooterBtn'),
    modalExplainBtn: document.getElementById('modalExplainBtn'),
    modalFollowStreamBtn: document.getElementById('modalFollowStreamBtn'),
    modalStreamBackBtn: document.getElementById('modalStreamBackBtn'),

    intelDrawer: document.getElementById('intelDrawer'),
    intelDrawerIp: document.getElementById('intelDrawerIp'),
    intelDrawerBody: document.getElementById('intelDrawerBody'),
    closeIntelDrawerBtn: document.getElementById('closeIntelDrawerBtn'),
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

  /**
   * IP adresinin genel (dış / internet) bir adres olup olmadığını yerel olarak kontrol eder.
   * Özel (RFC 1918), loopback, link-local, multicast, rezerve, CGNAT ve dokümantasyon
   * (RFC 5737) IP'leri ile MAC adresleri tıklanabilir yapılmaz.
   */
  function isExternalIp(rawIp) {
    if (!rawIp || typeof rawIp !== 'string') return false;
    const ip = rawIp.trim();
    if (!ip || ip === '-') return false;

    // IPv4 kontrolü
    const v4 = ip.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
    if (v4) {
      const a = Number(v4[1]);
      const b = Number(v4[2]);
      const c = Number(v4[3]);
      const d = Number(v4[4]);
      if (a > 255 || b > 255 || c > 255 || d > 255) return false;
      if (a === 0 || a === 10 || a === 127) return false;
      if (a === 100 && b >= 64 && b <= 127) return false; // CGNAT
      if (a === 169 && b === 254) return false;           // Link-local
      if (a === 172 && b >= 16 && b <= 31) return false;  // RFC 1918
      if (a === 192 && b === 0 && (c === 0 || c === 2)) return false; // IETF / TEST-NET-1
      if (a === 192 && b === 168) return false;           // RFC 1918
      if (a === 198 && (b === 18 || b === 19)) return false; // Benchmarking
      if (a === 198 && b === 51 && c === 100) return false;  // TEST-NET-2
      if (a === 203 && b === 0 && c === 113) return false;   // TEST-NET-3
      if (a >= 224) return false;                         // Multicast & Reserved
      return true;
    }

    // MAC adreslerini IPv6 ile karıştırma (xx:xx:xx:xx:xx:xx)
    if (/^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}$/.test(ip)) return false;

    // IPv6 kontrolü
    if (ip.includes(':') && /^[0-9a-fA-F:]+$/.test(ip)) {
      const lower = ip.toLowerCase();
      if (lower === '::' || lower === '::1') return false;
      if (lower.startsWith('fe8') || lower.startsWith('fe9') || lower.startsWith('fea') || lower.startsWith('feb')) {
        return false; // Link-local fe80::/10
      }
      if (lower.startsWith('fc') || lower.startsWith('fd')) return false; // ULA özel
      if (lower.startsWith('ff')) return false;                           // Multicast
      if (lower.startsWith('2001:db8:')) return false;                    // Dokümantasyon
      return true;
    }

    return false;
  }

  function countryCodeToFlag(countryCode) {
    if (!countryCode || typeof countryCode !== 'string') return '';
    const upper = countryCode.trim().toUpperCase();
    if (!/^[A-Z]{2}$/.test(upper)) return '';
    return String.fromCodePoint(
      0x1F1E6 + (upper.charCodeAt(0) - 65),
      0x1F1E6 + (upper.charCodeAt(1) - 65)
    );
  }

  function renderIpHtml(ip) {
    const safeIp = escapeHtml(ip || '-');
    if (!isExternalIp(ip)) return safeIp;
    return `<button type="button" class="ip-intel-btn" data-ip="${safeIp}" title="${safeIp} — GeoIP ve tehdit istihbaratı">${safeIp}</button>`;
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
    { key: 'flows', btn: el.tabBtnFlows, panel: el.panelFlows },
    { key: 'files', btn: el.tabBtnFiles, panel: el.panelFiles },
    { key: 'charts', btn: el.tabBtnCharts, panel: el.panelCharts },
    { key: 'history', btn: el.tabBtnHistory, panel: el.panelHistory },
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
      loadRulesStatus();
    } else if (target.key === 'flows') {
      fetchFlows();
    } else if (target.key === 'files') {
      fetchFiles();
    } else if (target.key === 'charts') {
      scheduleAnalyticsUpdate();
      fetchTimeline();
      requestAnimationFrame(() => {
        if (protocolChart) {
          protocolChart.resize();
          protocolChart.update('none');
        }
        if (timelineChart) {
          timelineChart.resize();
          timelineChart.update('none');
        }
      });
    } else if (target.key === 'traffic' && state.autoScroll && el.packetTableWrapper) {
      requestAnimationFrame(() => {
        el.packetTableWrapper.scrollTop = el.packetTableWrapper.scrollHeight;
      });
    } else if (target.key === 'history') {
      loadHistorySessions();
    }

    syncTimelinePolling();
    syncFlowsPolling();
  }

  // =========================================================================
  // CHART.JS PROTOKOL DAĞILIMI + PROTOKOL SAYILARI + EN ÇOK KONUŞAN IP'LER
  // =========================================================================
  let protocolChart = null;
  let timelineChart = null;
  let timelineRequestSeq = 0;
  let analyticsUpdatePending = false;

  function formatEpochHMS(epochSeconds) {
    const d = new Date(Number(epochSeconds) * 1000);
    if (Number.isNaN(d.getTime())) return '--:--:--';
    return d.toLocaleTimeString('tr-TR', { hour12: false });
  }

  function initTimelineChart() {
    const canvas = document.getElementById('timelineChart');
    if (!canvas || typeof Chart === 'undefined') return;

    timelineChart = new Chart(canvas.getContext('2d'), {
      type: 'line',
      data: {
        labels: [],
        datasets: [
          {
            label: 'Paket/sn',
            data: [],
            borderColor: '#F59E0B',
            backgroundColor: 'rgba(245, 158, 11, 0.12)',
            fill: true,
            tension: 0.2,
            pointRadius: 0,
            pointHitRadius: 8,
            borderWidth: 2,
            yAxisID: 'y',
          },
          {
            label: 'Bayt/sn',
            data: [],
            borderColor: 'rgba(34, 211, 238, 0.85)',
            backgroundColor: 'transparent',
            fill: false,
            tension: 0.2,
            pointRadius: 0,
            pointHitRadius: 8,
            borderWidth: 1.5,
            yAxisID: 'yBytes',
            hidden: !state.timelineShowBytes,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        animation: false,
        interaction: { mode: 'index', intersect: false },
        plugins: {
          legend: { display: false },
          tooltip: {
            backgroundColor: '#0B0E14',
            borderColor: '#1E293B',
            borderWidth: 1,
            cornerRadius: 4,
            titleColor: '#94A3B8',
            bodyColor: '#E2E8F0',
            titleFont: { family: CHART_FONT_FAMILY, size: 11 },
            bodyFont: { family: CHART_FONT_FAMILY, size: 11.5 },
          },
        },
        scales: {
          x: {
            type: 'category',
            grid: { color: 'rgba(30, 41, 59, 0.55)' },
            ticks: {
              color: '#7C8BA1',
              maxTicksLimit: 8,
              autoSkip: true,
              font: { family: CHART_FONT_FAMILY, size: 11 },
            },
          },
          y: {
            position: 'left',
            beginAtZero: true,
            grid: { color: 'rgba(30, 41, 59, 0.55)' },
            ticks: {
              color: '#7C8BA1',
              precision: 0,
              font: { family: CHART_FONT_FAMILY, size: 11 },
            },
          },
          yBytes: {
            position: 'right',
            beginAtZero: true,
            display: state.timelineShowBytes,
            grid: { drawOnChartArea: false },
            ticks: {
              color: '#67E8F9',
              font: { family: CHART_FONT_FAMILY, size: 11 },
            },
          },
        },
      },
    });
  }

  function renderTimelineData(data) {
    const points = Array.isArray(data && data.points) ? data.points : [];
    const bucketSeconds = Number((data && data.bucket_seconds) || 1);

    if (el.timelineSubtitle) {
      el.timelineSubtitle.textContent =
        bucketSeconds > 1 ? `paket/sn · ${bucketSeconds} sn aralık` : 'paket/sn';
    }
    if (el.timelineEmpty) {
      el.timelineEmpty.classList.toggle('hidden', points.length > 0);
    }

    if (!timelineChart) return;
    timelineChart.data.labels = points.map((pt) => formatEpochHMS(pt.t));
    timelineChart.data.datasets[0].data = points.map((pt) => Number(pt.packets || 0));
    timelineChart.data.datasets[1].data = points.map((pt) => Number(pt.bytes || 0));
    timelineChart.data.datasets[1].hidden = !state.timelineShowBytes;
    if (timelineChart.options && timelineChart.options.scales && timelineChart.options.scales.yBytes) {
      timelineChart.options.scales.yBytes.display = state.timelineShowBytes;
    }
    timelineChart.update('none');
  }

  async function fetchTimeline() {
    const seq = ++timelineRequestSeq;
    try {
      const res = await fetch('/api/timeline');
      if (!res.ok) return;
      const data = await res.json();
      if (seq !== timelineRequestSeq) return;
      renderTimelineData(data);
    } catch (_) {
      // Sessiz geç; sunucu geçici olarak yanıt vermeyebilir
    }
  }

  function toggleTimelineBytes() {
    state.timelineShowBytes = !state.timelineShowBytes;
    if (el.timelineBytesToggle) {
      el.timelineBytesToggle.setAttribute('aria-pressed', String(state.timelineShowBytes));
      el.timelineBytesToggle.classList.toggle('is-active', state.timelineShowBytes);
    }
    if (timelineChart) {
      timelineChart.data.datasets[1].hidden = !state.timelineShowBytes;
      if (timelineChart.options && timelineChart.options.scales && timelineChart.options.scales.yBytes) {
        timelineChart.options.scales.yBytes.display = state.timelineShowBytes;
      }
      timelineChart.update('none');
    }
  }

  function syncTimelinePolling() {
    const shouldPoll = state.activeTab === 'charts' && state.isSniffing;
    if (shouldPoll && !state.timelineTimer) {
      state.timelineTimer = setInterval(() => {
        if (state.activeTab === 'charts' && state.isSniffing) {
          fetchTimeline();
        } else {
          syncTimelinePolling();
        }
      }, 2000);
    } else if (!shouldPoll && state.timelineTimer) {
      clearInterval(state.timelineTimer);
      state.timelineTimer = null;
    }
  }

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
    const useFullTalkers =
      Array.isArray(state.topTalkers) &&
      state.topTalkers.length > 0 &&
      state.totalPackets > pktCount;

    let top = [];
    let totalHits = 0;

    if (useFullTalkers) {
      if (el.talkersSubtitle) {
        el.talkersSubtitle.textContent = `tüm oturum (${state.totalPackets.toLocaleString('tr-TR')} pkt)`;
      }
      top = state.topTalkers.slice(0, TOP_TALKERS_LIMIT);
      totalHits = top.reduce((sum, [, count]) => sum + Number(count || 0), 0);
    } else {
      if (el.talkersSubtitle) {
        el.talkersSubtitle.textContent = `son ${pktCount.toLocaleString('tr-TR')} paket`;
      }

      if (pktCount === 0) {
        el.topTalkersList.innerHTML = '<li class="list-empty">Henüz veri yok.</li>';
        return;
      }

      const ipCounts = new Map();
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

      top = Array.from(ipCounts.entries())
        .sort((a, b) => b[1] - a[1])
        .slice(0, TOP_TALKERS_LIMIT);
    }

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
              <div>${renderIpHtml(ip)}</div>
              <div class="bar mt-1" aria-hidden="true"><span style="width:${pctWidth.toFixed(1)}%"></span></div>
            </div>
            <span class="stat-num">${escapeHtml(Number(count).toLocaleString('tr-TR'))} pkt</span>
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

    el.startBtn.disabled = !state.wsConnected || state.isSniffing || state.pcapUploading;
    el.stopBtn.disabled = !state.isSniffing;
    el.interfaceSelect.disabled = state.isSniffing || state.pcapUploading;
    if (el.uploadPcapBtn) {
      el.uploadPcapBtn.disabled = state.isSniffing || state.pcapUploading;
      el.uploadPcapBtn.textContent = state.pcapUploading ? 'Yükleniyor...' : 'PCAP Yükle';
    }
    syncTimelinePolling();
    syncFlowsPolling();
  }

  function updateAIStatusBadge(configured) {
    if (configured !== undefined) {
      state.aiConfigured = Boolean(configured);
    }
    if (!el.aiStatusBadge) return;

    if (state.aiProvider === 'ollama') {
      if (state.ollamaAvailable === true) {
        el.aiStatusBadge.textContent = 'OLLAMA HAZIR';
        el.aiStatusBadge.className = 'tag tag-ok';
      } else if (state.ollamaAvailable === false) {
        el.aiStatusBadge.textContent = 'OLLAMA KAPALI';
        el.aiStatusBadge.className = 'tag tag-warn';
      } else {
        el.aiStatusBadge.textContent = 'YEREL LLM';
        el.aiStatusBadge.className = 'tag';
      }
      return;
    }

    if (state.aiConfigured) {
      el.aiStatusBadge.textContent = 'API HAZIR';
      el.aiStatusBadge.className = 'tag tag-ok';
    } else {
      el.aiStatusBadge.textContent = 'API ANAHTARI EKSİK';
      el.aiStatusBadge.className = 'tag tag-warn';
    }
  }

  function updateAIProviderUI() {
    if (el.aiProviderSelect) {
      el.aiProviderSelect.value = state.aiProvider;
    }
    if (el.aiModelHint) {
      el.aiModelHint.textContent =
        state.aiProvider === 'ollama'
          ? `ollama · ${state.ollamaModel}`
          : 'gemini-2.5-pro → 2.5-flash';
    }
    updateAIStatusBadge();
  }

  function setAIProvider(provider) {
    state.aiProvider = provider === 'ollama' ? 'ollama' : 'gemini';
    try {
      window.localStorage.setItem(AI_PROVIDER_STORAGE_KEY, state.aiProvider);
    } catch (_) {
      // Depolama kapalıysa yalnızca oturum içi state güncellenir
    }
    updateAIProviderUI();
  }

  async function loadAIProviders() {
    try {
      const res = await fetch('/api/ai/providers');
      if (!res.ok) return;
      const data = await res.json();
      if (data.gemini) {
        state.aiConfigured = Boolean(data.gemini.configured);
      }
      if (data.ollama) {
        if (data.ollama.model) state.ollamaModel = String(data.ollama.model);
        if (typeof data.ollama.available === 'boolean') {
          state.ollamaAvailable = data.ollama.available;
        }
      }
      updateAIProviderUI();
    } catch (_) {
      // Sessiz geç; /api/interfaces ve WebSocket init temel durumu zaten verir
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
    const displayedAlerts = Math.max(state.totalAlerts, state.alerts.length);
    el.statTotalAlerts.textContent = displayedAlerts.toLocaleString('tr-TR');
    el.statTotalAlerts.classList.toggle('is-hot', displayedAlerts > 0);
    el.statLastDns.textContent = state.lastDns || '-';
    el.statLastDns.title = state.lastDns || '-';
    scheduleAnalyticsUpdate();
  }

  function syncSourceLabelOption(sourceKind, label) {
    if (!el.interfaceSelect) return;
    const existing = el.interfaceSelect.querySelector('option[data-pcap-option="true"]');
    if (existing) existing.remove();

    if (sourceKind === 'pcap' && label) {
      const opt = document.createElement('option');
      opt.value = '__pcap__';
      opt.dataset.pcapOption = 'true';
      opt.textContent = label;
      el.interfaceSelect.insertBefore(opt, el.interfaceSelect.firstChild);
      el.interfaceSelect.value = '__pcap__';
    }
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
      state.activeInterfaceLabel = data.active_interface_label || null;
      state.sourceKind = data.source_kind || null;
      if (data.ollama_model) {
        state.ollamaModel = String(data.ollama_model);
      }
      syncSourceLabelOption(state.sourceKind, state.activeInterfaceLabel);
      updateAIStatusBadge(data.ai_configured);
      updateAIProviderUI();
      updateConnectionUI();
    } catch (_) {
      showBanner('Ağ arayüzleri alınamadı. Sunucunun çalıştığından emin olun.', 'error');
    }
  }

  async function startSniffer() {
    const selectedId = el.interfaceSelect.value;
    if (!selectedId || selectedId === '__pcap__') {
      showBanner('Canlı yakalama başlatmak için listeden bir ağ arayüzü seçin.', 'warning');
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
        state.sourceKind = 'live';
        state.activeInterfaceLabel = data.interface_label || selectedLabel;
        syncSourceLabelOption('live', null);
        el.interfaceSelect.value = selectedId;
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
      } else {
        const data = await res.json().catch(() => ({}));
        if (data.saved_session_id && state.activeTab === 'history') {
          loadHistorySessions();
        }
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
    state.topTalkers = null;
    state.totalPackets = 0;
    state.totalAlerts = 0;
    state.lastDns = '-';
    state.unreadAlerts = 0;
    if (state.sourceKind === 'pcap') {
      state.sourceKind = null;
      state.activeInterfaceLabel = null;
      syncSourceLabelOption(null, null);
    }
    updateUnreadAlertsBadge();
    renderPacketTable();
    renderAlertsList();
    updateStatsCards();
    renderTimelineData({ bucket_seconds: 1, points: [] });
    state.flows = [];
    state.flowsTotal = 0;
    renderFlowsTable();
    state.carvedFiles = [];
    state.carvedSkipped = 0;
    state.carvedTotalBytes = 0;
    renderFilesTable();
    if (state.activeTab === 'charts') {
      fetchTimeline();
    } else if (state.activeTab === 'flows') {
      fetchFlows();
    } else if (state.activeTab === 'files') {
      fetchFiles();
    }
  }

  // =========================================================================
  // PCAP YÜKLEME / DIŞA AKTARIM VE OTURUM RAPORU İNDİRME
  // =========================================================================
  function parseDownloadFilename(contentDisposition, fallback) {
    if (!contentDisposition) return fallback;
    const match = contentDisposition.match(/filename="?([^";]+)"?/i);
    return match && match[1] ? match[1].trim() : fallback;
  }

  function triggerBlobDownload(blob, filename) {
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  async function uploadPcapFile(file) {
    if (!file) return;
    if (state.isSniffing) {
      showBanner('Canlı yakalama aktifken PCAP yüklenemez. Önce Durdur butonuna basın.', 'warning');
      return;
    }
    const lowerName = (file.name || '').toLowerCase();
    if (!lowerName.endsWith('.pcap') && !lowerName.endsWith('.pcapng')) {
      showBanner('Yalnızca .pcap veya .pcapng uzantılı yakalama dosyaları yüklenebilir.', 'warning');
      return;
    }
    if (file.size > MAX_PCAP_BYTES) {
      showBanner('Dosya 50 MB sınırını aşıyor. Daha küçük bir PCAP dosyası seçin.', 'error');
      return;
    }

    state.pcapUploading = true;
    updateConnectionUI();
    showBanner(`PCAP dosyası analiz ediliyor: ${file.name}...`, 'warning');

    try {
      const res = await fetch(`/api/pcap/upload?filename=${encodeURIComponent(file.name)}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/octet-stream' },
        body: file,
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data.ok) {
        showBanner(data.error || 'PCAP dosyası yüklenemedi.', 'error');
        return;
      }

      const label = data.source_label || `PCAP: ${file.name}`;
      const suffix = data.truncated ? ' (dosya sonu kesikti, okunan paketler yüklendi)' : '';
      showBanner(
        `${label} yüklendi — ${Number(data.packets_parsed || 0).toLocaleString('tr-TR')} paket, ` +
        `${Number(data.alerts || 0).toLocaleString('tr-TR')} uyarı${suffix}.`,
        'success'
      );
      if (state.activeTab === 'history') {
        loadHistorySessions();
      }
    } catch (_) {
      showBanner('PCAP yüklenirken sunucuya ulaşılamadı.', 'error');
    } finally {
      state.pcapUploading = false;
      if (el.pcapFileInput) el.pcapFileInput.value = '';
      updateConnectionUI();
    }
  }

  async function exportPcapFile() {
    try {
      const res = await fetch('/api/pcap/export');
      if (!res.ok) {
        const data = await res.json().catch(() => ({}));
        showBanner(data.error || 'Dışa aktarılacak paket bulunamadı.', 'warning');
        return;
      }
      const blob = await res.blob();
      const fname = parseDownloadFilename(
        res.headers.get('content-disposition'),
        'ai-packet-detective.pcap'
      );
      triggerBlobDownload(blob, fname);
      showBanner(`PCAP indirildi: ${fname}`, 'success');
    } catch (_) {
      showBanner('PCAP dışa aktarılırken bağlantı hatası oluştu.', 'error');
    }
  }

  function closeReportMenu() {
    if (!el.exportReportMenu || !el.exportReportBtn) return;
    el.exportReportMenu.classList.add('hidden');
    el.exportReportBtn.setAttribute('aria-expanded', 'false');
  }

  function toggleReportMenu() {
    if (!el.exportReportMenu || !el.exportReportBtn) return;
    const willOpen = el.exportReportMenu.classList.contains('hidden');
    el.exportReportMenu.classList.toggle('hidden', !willOpen);
    el.exportReportBtn.setAttribute('aria-expanded', String(willOpen));
  }

  async function exportSessionReport(format) {
    closeReportMenu();
    try {
      const res = await fetch(`/api/report?format=${encodeURIComponent(format)}`);
      if (!res.ok) {
        const data = await res.json().catch(() => ({}));
        showBanner(data.error || 'Oturum raporu oluşturulamadı.', 'error');
        return;
      }
      const blob = await res.blob();
      const fname = parseDownloadFilename(
        res.headers.get('content-disposition'),
        `ai-packet-detective-report.${format}`
      );
      triggerBlobDownload(blob, fname);
      showBanner(`Rapor indirildi: ${fname}`, 'success');
    } catch (_) {
      showBanner('Rapor indirilirken bağlantı hatası oluştu.', 'error');
    }
  }

  // =========================================================================
  // PAKET TABLOSU FİLTRELEME (backend/filters.py İLE BİREBİR) VE GÜVENLİ RENDER
  // =========================================================================
  const FILTER_ALLOWED_PROTOCOLS = new Set([
    'tcp', 'udp', 'dns', 'http', 'https', 'icmp', 'arp', 'quic',
  ]);
  const FILTER_STRUCTURED_KEYS = new Set(['proto', 'ip', 'port', 'alert']);
  const QUERY_DEBOUNCE_MS = 150;
  let queryDebounceTimer = null;

  function parseIPv4BigInt(raw) {
    const parts = raw.split('.');
    if (parts.length !== 4) return null;
    let acc = 0n;
    for (const part of parts) {
      if (!/^\d{1,3}$/.test(part)) return null;
      const num = Number(part);
      if (num < 0 || num > 255 || String(num) !== part) return null;
      acc = (acc << 8n) | BigInt(num);
    }
    return acc;
  }

  function parseIPv6BigInt(raw) {
    if (!raw || !raw.includes(':')) return null;
    const dblSplit = raw.split('::');
    if (dblSplit.length > 2) return null;

    const parseGroups = (segment) => {
      if (!segment) return [];
      const parts = segment.split(':');
      const out = [];
      for (let i = 0; i < parts.length; i++) {
        const part = parts[i];
        if (i === parts.length - 1 && part.includes('.')) {
          const v4 = parseIPv4BigInt(part);
          if (v4 === null) return null;
          out.push(Number((v4 >> 16n) & 0xffffn));
          out.push(Number(v4 & 0xffffn));
        } else {
          if (!/^[0-9a-fA-F]{1,4}$/.test(part)) return null;
          out.push(parseInt(part, 16));
        }
      }
      return out;
    };

    const left = parseGroups(dblSplit[0]);
    if (left === null) return null;
    let groups;
    if (dblSplit.length === 2) {
      const right = parseGroups(dblSplit[1]);
      if (right === null) return null;
      const missing = 8 - (left.length + right.length);
      if (missing < 1) return null;
      groups = [...left, ...new Array(missing).fill(0), ...right];
    } else {
      if (left.length !== 8) return null;
      groups = left;
    }

    let acc = 0n;
    for (const g of groups) {
      acc = (acc << 16n) | BigInt(g);
    }
    return acc;
  }

  function parseIpAddress(raw) {
    if (!raw || typeof raw !== 'string') return null;
    const trimmed = raw.trim();
    if (!trimmed || trimmed === '-') return null;
    // MAC adreslerini IPv6 ile karıştırma
    if (/^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}$/.test(trimmed)) return null;
    if (trimmed.includes('.')) {
      const v4 = parseIPv4BigInt(trimmed);
      if (v4 !== null) return { version: 4, value: v4 };
    }
    if (trimmed.includes(':')) {
      const v6 = parseIPv6BigInt(trimmed);
      if (v6 !== null) return { version: 6, value: v6 };
    }
    return null;
  }

  function parseIpRule(rawVal) {
    if (!rawVal) return null;
    if (rawVal.includes('/')) {
      const pieces = rawVal.split('/');
      if (pieces.length !== 2) return null;
      const addr = parseIpAddress(pieces[0]);
      if (!addr || !/^\d+$/.test(pieces[1])) return null;
      const prefix = Number(pieces[1]);
      const bits = addr.version === 4 ? 32 : 128;
      if (prefix < 0 || prefix > bits) return null;
      const allOnes = (1n << BigInt(bits)) - 1n;
      const mask = prefix === 0 ? 0n : ((allOnes << BigInt(bits - prefix)) & allOnes);
      return {
        isNetwork: true,
        version: addr.version,
        network: addr.value & mask,
        mask,
      };
    }
    const addr = parseIpAddress(rawVal);
    if (!addr) return null;
    return { isNetwork: false, version: addr.version, value: addr.value };
  }

  function parseFilterQuery(text) {
    const raw = (text || '').trim();
    const result = {
      raw,
      protocols: [],
      ips: [],
      ports: [],
      alerts: [],
      terms: [],
      errors: [],
    };
    if (!raw) return result;

    for (const token of raw.split(/\s+/)) {
      const lower = token.toLowerCase();
      const colonIdx = lower.indexOf(':');
      const key = colonIdx > 0 ? lower.slice(0, colonIdx) : '';
      const val = colonIdx > 0 ? lower.slice(colonIdx + 1) : '';

      if (colonIdx > 0 && FILTER_STRUCTURED_KEYS.has(key)) {
        if (key === 'proto') {
          if (!val) {
            result.errors.push("Geçersiz protokol filtresi: 'proto:' değeri boş olamaz.");
          } else if (!FILTER_ALLOWED_PROTOCOLS.has(val)) {
            result.errors.push(
              `Geçersiz protokol: '${val}' (desteklenenler: arp, dns, http, https, icmp, quic, tcp, udp).`
            );
          } else {
            result.protocols.push(val);
          }
        } else if (key === 'ip') {
          const rawVal = token.slice(colonIdx + 1);
          if (!rawVal) {
            result.errors.push("Geçersiz IP filtresi: 'ip:' değeri boş olamaz.");
          } else {
            const rule = parseIpRule(rawVal);
            if (!rule) {
              result.errors.push(
                `Geçersiz IP veya CIDR adresi: '${rawVal}' (ör. ip:192.0.2.10 veya ip:192.0.2.0/24).`
              );
            } else {
              result.ips.push(rule);
            }
          }
        } else if (key === 'port') {
          if (!val || !/^\d+$/.test(val)) {
            result.errors.push(
              `Geçersiz port numarası: '${val}' (0-65535 arası tam sayı olmalı).`
            );
          } else {
            const portNum = Number(val);
            if (portNum >= 0 && portNum <= 65535) {
              result.ports.push(portNum);
            } else {
              result.errors.push(`Port aralığı dışında: '${val}' (0-65535 arası olmalı).`);
            }
          }
        } else if (key === 'alert') {
          if (val === 'true') {
            result.alerts.push(true);
          } else if (val === 'false') {
            result.alerts.push(false);
          } else {
            result.errors.push(
              `Geçersiz uyarı değeri: '${val}' ('true' veya 'false' olmalı).`
            );
          }
        }
      } else {
        result.terms.push(lower);
      }
    }

    return result;
  }

  function packetHasAlert(pkt) {
    if (!pkt) return false;
    if (pkt.has_alert) return true;
    if (Array.isArray(pkt.alert_ids) && pkt.alert_ids.length > 0) return true;
    return Boolean(pkt.alert);
  }

  function matchesParsedFilter(pkt, flt) {
    if (!flt) return true;
    if (
      flt.protocols.length === 0 &&
      flt.ips.length === 0 &&
      flt.ports.length === 0 &&
      flt.alerts.length === 0 &&
      flt.terms.length === 0
    ) {
      return true;
    }

    // 1) Protokol
    if (flt.protocols.length > 0) {
      const pktProto = String(pkt.protocol || '').trim().toLowerCase();
      const infoLower = String(pkt.info || '').toLowerCase();
      for (const wanted of flt.protocols) {
        if (wanted === 'quic') {
          if (!(pktProto === 'quic' || (pktProto === 'https' && infoLower.includes('quic')))) {
            return false;
          }
        } else if (pktProto !== wanted) {
          return false;
        }
      }
    }

    // 2) IP / CIDR
    if (flt.ips.length > 0) {
      const candidates = [parseIpAddress(pkt.src_ip), parseIpAddress(pkt.dst_ip)].filter(Boolean);
      if (candidates.length === 0) return false;
      for (const rule of flt.ips) {
        const ok = candidates.some((cand) => {
          if (cand.version !== rule.version) return false;
          return rule.isNetwork
            ? (cand.value & rule.mask) === rule.network
            : cand.value === rule.value;
        });
        if (!ok) return false;
      }
    }

    // 3) Port
    if (flt.ports.length > 0) {
      const sp = pkt.src_port !== null && pkt.src_port !== undefined ? Number(pkt.src_port) : null;
      const dp = pkt.dst_port !== null && pkt.dst_port !== undefined ? Number(pkt.dst_port) : null;
      for (const wantedPort of flt.ports) {
        if (wantedPort !== sp && wantedPort !== dp) return false;
      }
    }

    // 4) Uyarı durumu
    if (flt.alerts.length > 0) {
      const hasAlert = packetHasAlert(pkt);
      for (const wantedAlert of flt.alerts) {
        if (hasAlert !== wantedAlert) return false;
      }
    }

    // 5) Serbest metin kelimeleri
    if (flt.terms.length > 0) {
      const parts = [
        pkt.src_ip,
        pkt.dst_ip,
        pkt.src_port,
        pkt.dst_port,
        pkt.protocol,
        pkt.info,
        pkt.tcp_flags,
        pkt.dns_query,
        pkt.sni,
        pkt.remote_hostname,
        pkt.ja3,
      ].filter((v) => v !== null && v !== undefined && v !== '');
      if (pkt.src_ip && pkt.src_port !== null && pkt.src_port !== undefined) {
        parts.push(`${pkt.src_ip}:${pkt.src_port}`);
      }
      if (pkt.dst_ip && pkt.dst_port !== null && pkt.dst_port !== undefined) {
        parts.push(`${pkt.dst_ip}:${pkt.dst_port}`);
      }
      const haystack = parts.join(' ').toLowerCase();
      for (const term of flt.terms) {
        if (!haystack.includes(term)) return false;
      }
    }

    return true;
  }

  function updateQueryErrorUI(errors) {
    if (!el.queryErrorHint || !el.searchInput) return;
    if (errors && errors.length > 0) {
      el.queryErrorHint.textContent = errors.join(' · ');
      el.queryErrorHint.classList.remove('hidden');
      el.searchInput.classList.add('is-invalid');
      el.searchInput.setAttribute('aria-invalid', 'true');
    } else {
      el.queryErrorHint.textContent = '';
      el.queryErrorHint.classList.add('hidden');
      el.searchInput.classList.remove('is-invalid');
      el.searchInput.removeAttribute('aria-invalid');
    }
  }

  function updateVisibleCountBadge(visibleCount) {
    if (!el.visibleCountBadge) return;
    const total = state.packets.length;
    el.visibleCountBadge.textContent = `${visibleCount} / ${total}`;
  }

  function matchesFilter(pkt) {
    if (state.selectedProtocol !== 'ALL' && pkt.protocol !== state.selectedProtocol) {
      return false;
    }
    if (state.parsedFilter) {
      return matchesParsedFilter(pkt, state.parsedFilter);
    }
    return true;
  }

  function formatEndpoint(ip, port) {
    const ipHtml = renderIpHtml(ip || '-');
    if (port !== null && port !== undefined && port !== '') {
      return `${ipHtml}<span class="ep-sep">:</span><span class="ep-port">${escapeHtml(port)}</span>`;
    }
    return ipHtml;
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

    const rawInfo = pkt.info || '-';
    const remoteHost = pkt.remote_hostname ? String(pkt.remote_hostname) : '';
    const showRemoteHost =
      Boolean(remoteHost) &&
      !pkt.sni &&
      !rawInfo.toLowerCase().includes(remoteHost.toLowerCase());
    const infoTitle = showRemoteHost ? `${rawInfo} · ${remoteHost}` : rawInfo;
    const remoteHostHtml = showRemoteHost
      ? `<span class="info-host"> · ${escapeHtml(remoteHost)}</span>`
      : '';

    tr.innerHTML = `
      <td class="col-no">${escapeHtml(pkt.id)}</td>
      <td class="col-time">${escapeHtml(pkt.timestamp)}</td>
      <td>${formatEndpoint(pkt.src_ip, pkt.src_port)}</td>
      <td>${formatEndpoint(pkt.dst_ip, pkt.dst_port)}</td>
      <td><span class="${badgeClass}">${safeProto}</span></td>
      <td class="col-info" title="${escapeHtml(infoTitle)}">${flagChip}${escapeHtml(rawInfo)}${remoteHostHtml}</td>
      <td class="t-right">
        <button type="button" class="row-ai-btn btn btn-xs" aria-label="Paket ${escapeHtml(pkt.id)} için AI analizi">AI</button>
      </td>
    `;

    tr.addEventListener('click', (ev) => {
      if (ev.target.closest('.ip-intel-btn')) return;
      openPacketModal(pkt);
    });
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
    updateVisibleCountBadge(filtered.length);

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
    let evictedId = null;
    if (state.packets.length > MAX_UI_PACKETS) {
      const evicted = state.packets.shift();
      evictedId = evicted ? String(evicted.id) : null;
    }

    // Tampondan düşen en eski paket tabloda görünüyorsa DOM'dan da kaldır
    if (evictedId && el.packetTableBody.firstElementChild) {
      const firstRow = el.packetTableBody.firstElementChild;
      if (firstRow.dataset && firstRow.dataset.packetId === evictedId) {
        el.packetTableBody.removeChild(firstRow);
      }
    }

    const emptyRow = document.getElementById('tableEmptyRow');
    if (!matchesFilter(pkt)) {
      const currentVisible = emptyRow ? 0 : el.packetTableBody.children.length;
      updateVisibleCountBadge(currentVisible);
      return;
    }

    if (emptyRow) emptyRow.remove();

    el.packetTableBody.appendChild(createPacketRowElement(pkt, true));

    while (el.packetTableBody.children.length > MAX_UI_PACKETS) {
      el.packetTableBody.removeChild(el.packetTableBody.firstElementChild);
    }

    updateVisibleCountBadge(el.packetTableBody.children.length);

    if (state.autoScroll) {
      el.packetTableWrapper.scrollTop = el.packetTableWrapper.scrollHeight;
    }
  }

  // =========================================================================
  // CANLI GÜVENLİK UYARILARI (ALERTS)
  // =========================================================================
  function createAlertCardElement(alertObj) {
    const severity = ['critical', 'high', 'medium', 'low'].includes(alertObj.severity)
      ? alertObj.severity
      : 'medium';

    const severityLabels = {
      critical: 'KRİTİK',
      high: 'YÜKSEK',
      medium: 'ORTA',
      low: 'DÜŞÜK',
    };

    const metaChunks = [];
    if (alertObj.src_ip || alertObj.dst_ip) {
      metaChunks.push(`${renderIpHtml(alertObj.src_ip || '-')} → ${renderIpHtml(alertObj.dst_ip || '-')}`);
    }
    if (alertObj.protocol) {
      metaChunks.push(escapeHtml(alertObj.protocol));
    }
    const metaHtml = metaChunks.length > 0
      ? `<div class="alert-meta">${metaChunks.join(' · ')}</div>`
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
    state.totalAlerts = Math.max(state.totalAlerts + 1, state.alerts.length);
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
  // HARİCİ ÖZEL IDS KURALLARI (rules.yaml)
  // =========================================================================
  function renderRulesStatus(data) {
    if (!data) return;
    state.rulesStatus = data;
    const rules = Array.isArray(data.rules) ? data.rules : [];
    const activeCount = rules.filter((r) => r && r.enabled).length;
    const errors = Array.isArray(data.errors) ? data.errors : [];

    if (el.rulesSummaryText) {
      el.rulesSummaryText.textContent = '';
      const baseText = document.createTextNode(`Özel kurallar: ${activeCount} aktif · `);
      const errSpan = document.createElement('span');
      if (errors.length > 0) errSpan.className = 'has-err';
      errSpan.textContent = `${errors.length} hata`;
      el.rulesSummaryText.appendChild(baseText);
      el.rulesSummaryText.appendChild(errSpan);
    }

    if (el.rulesErrorsDetails && el.rulesErrorsList) {
      if (errors.length > 0) {
        if (el.rulesErrorsSummary) {
          el.rulesErrorsSummary.textContent = `${errors.length} kural doğrulama hatası (ayrıntılar için tıklayın)`;
        }
        el.rulesErrorsList.textContent = '';
        for (const errMsg of errors) {
          const li = document.createElement('li');
          li.textContent = String(errMsg);
          el.rulesErrorsList.appendChild(li);
        }
        el.rulesErrorsDetails.classList.remove('hidden');
      } else {
        el.rulesErrorsDetails.classList.add('hidden');
        el.rulesErrorsDetails.open = false;
        el.rulesErrorsList.textContent = '';
      }
    }
  }

  async function loadRulesStatus() {
    try {
      const res = await fetch('/api/rules');
      if (!res.ok) return;
      const data = await res.json().catch(() => null);
      if (data && data.ok) {
        renderRulesStatus(data);
      }
    } catch (_) {
      // Sessiz geç
    }
  }

  async function reloadCustomRules() {
    if (el.reloadRulesBtn) el.reloadRulesBtn.disabled = true;
    try {
      const res = await fetch('/api/rules/reload', { method: 'POST' });
      const data = await res.json().catch(() => ({ ok: false }));
      if (!res.ok || !data.ok) {
        showBanner(data.error || 'Kurallar yeniden yüklenemedi.', 'error');
        return;
      }
      renderRulesStatus(data);
      const rules = Array.isArray(data.rules) ? data.rules : [];
      const activeCount = rules.filter((r) => r && r.enabled).length;
      const errors = Array.isArray(data.errors) ? data.errors : [];
      if (errors.length > 0) {
        if (el.rulesErrorsDetails) el.rulesErrorsDetails.open = true;
        showBanner(`Kurallar yüklendi (${activeCount} aktif), ancak ${errors.length} hata bulundu.`, 'warning');
      } else {
        showBanner(`Kurallar başarıyla yeniden yüklendi (${activeCount} aktif kural).`, 'success');
      }
    } catch (_) {
      showBanner('Kurallar yeniden yüklenirken sunucuya ulaşılamadı.', 'error');
    } finally {
      if (el.reloadRulesBtn) el.reloadRulesBtn.disabled = false;
    }
  }

  // =========================================================================
  // BAĞLANTI ÖZETİ (ZEEK conn.log TARZI)
  // =========================================================================
  const CONN_STATE_TOOLTIPS = {
    S0: 'SYN gönderildi, yanıt yok (bağlantı kurulamadı)',
    REJ: "Bağlantı reddedildi (SYN'e RST ile yanıt verildi)",
    S1: 'Bağlantı kuruldu, henüz kapanmadı',
    SF: 'Normal bağlantı kurulumu ve çift yönlü kapanış (FIN)',
    RSTO: 'Bağlantı başlatıcı tarafından sıfırlandı (RST)',
    RSTR: 'Bağlantı hedef sunucu tarafından sıfırlandı (RST)',
    OTH: 'Diğer / akış ortasından yakalandı',
    '-': 'Bağlantısız protokol (TCP durum makinesi yok)',
  };

  let flowsRequestSeq = 0;
  let flowsSearchTimer = null;

  function updateFlowSortHeaders() {
    if (!el.panelFlows) return;
    const labels = {
      start: 'Başlangıç',
      duration: 'Süre',
      bytes: 'Giden / Gelen',
      packets: 'Paket',
    };
    el.panelFlows.querySelectorAll('[data-flow-sort]').forEach((btn) => {
      const key = btn.dataset.flowSort;
      const active = key === state.flowsSort;
      btn.classList.toggle('is-sorted', active);
      btn.textContent = active ? `${labels[key] || key} ↓` : (labels[key] || key);
    });
  }

  function applyFlowFilterToPackets(flow) {
    if (!flow) return;
    const tokens = [];
    if (flow.orig_h && flow.orig_h !== '-') tokens.push(`ip:${flow.orig_h}`);
    if (flow.resp_h && flow.resp_h !== '-' && flow.resp_h !== flow.orig_h) {
      tokens.push(`ip:${flow.resp_h}`);
    }
    if ((flow.proto === 'tcp' || flow.proto === 'udp') && flow.resp_p !== null && flow.resp_p !== undefined) {
      tokens.push(`port:${flow.resp_p}`);
    }
    const queryStr = tokens.join(' ');

    // Protokol filtresini TÜMÜ'ye çek
    state.selectedProtocol = 'ALL';
    if (el.protocolPills) {
      el.protocolPills.querySelectorAll('.proto-pill').forEach((b) => {
        const isAll = b.dataset.proto === 'ALL';
        b.classList.toggle('active', isAll);
        b.setAttribute('aria-pressed', String(isAll));
      });
    }

    if (el.searchInput) {
      el.searchInput.value = queryStr;
    }
    state.searchQuery = queryStr;
    const parsed = parseFilterQuery(queryStr);
    state.parsedFilter = queryStr ? parsed : null;
    updateQueryErrorUI(parsed.errors);
    renderPacketTable();
    activateTab('traffic');
  }

  function renderFlowsTable() {
    if (!el.flowsTableBody) return;
    if (el.flowsCountBadge) {
      el.flowsCountBadge.textContent = `${Number(state.flowsTotal || 0).toLocaleString('tr-TR')} akış`;
    }
    updateFlowSortHeaders();

    el.flowsTableBody.textContent = '';
    const rows = Array.isArray(state.flows) ? state.flows : [];
    if (rows.length === 0) {
      const tr = document.createElement('tr');
      const td = document.createElement('td');
      td.colSpan = 9;
      td.className = 'table-empty';
      td.textContent = state.flowsQuery
        ? 'Arama ölçütüne uyan bağlantı akışı bulunamadı.'
        : 'Henüz bağlantı özeti yok. Canlı yakalama başlatın veya bir PCAP yükleyin.';
      tr.appendChild(td);
      el.flowsTableBody.appendChild(tr);
      return;
    }

    const fragment = document.createDocumentFragment();
    for (const flow of rows) {
      const tr = document.createElement('tr');
      tr.className = 'flow-row';
      tr.tabIndex = 0;

      const protoUpper = String(flow.proto || 'other').toUpperCase();
      const serviceText = flow.service && flow.service !== '-' ? String(flow.service) : '';
      const origText = formatEndpointText(flow.orig_h, flow.orig_p);
      const respText = formatEndpointText(flow.resp_h, flow.resp_p);
      const origBytes = Number(flow.orig_bytes || 0);
      const respBytes = Number(flow.resp_bytes || 0);
      const isHighOutbound = origBytes >= 1024 * 1024 && origBytes >= 10 * respBytes;
      const connCode = String(flow.conn_state || '-');
      const connTip = CONN_STATE_TOOLTIPS[connCode] || connCode;
      const alertCnt = Number(flow.alerts || 0);

      let connChipCls = 'chip chip-muted';
      if (connCode === 'SF' || connCode === 'S1') connChipCls = 'chip chip-ok';
      else if (connCode === 'REJ' || connCode === 'RSTO' || connCode === 'RSTR') connChipCls = 'chip chip-red';
      else if (connCode === 'S0') connChipCls = 'chip chip-amber';

      const durationStr = `${Number(flow.duration || 0).toFixed(2)}s`;
      const highOutChip = isHighOutbound
        ? ' <span class="chip chip-amber" title="Giden veri ≥ 1 MB ve gelen verinin en az 10 katı (olası veri sızıntısı)">Yüksek giden</span>'
        : '';

      tr.innerHTML = `
        <td class="col-time">${escapeHtml(formatEpochHMS(flow.ts))}</td>
        <td>
          <span class="cell-stack">
            <span class="${protoClass(protoUpper)}">${escapeHtml(protoUpper)}</span>
            ${serviceText ? `<span class="chip">${escapeHtml(serviceText)}</span>` : ''}
          </span>
        </td>
        <td title="${escapeHtml(origText)} → ${escapeHtml(respText)}">${escapeHtml(origText)} <span class="ep-sep">→</span> ${escapeHtml(respText)}</td>
        <td class="col-info" title="${escapeHtml(flow.hostname || '-')}">${escapeHtml(flow.hostname || '-')}</td>
        <td class="t-right">${escapeHtml(durationStr)}</td>
        <td class="t-right">${escapeHtml(formatHumanBytes(origBytes))} <span class="ep-sep">/</span> ${escapeHtml(formatHumanBytes(respBytes))}${highOutChip}</td>
        <td class="t-right">${escapeHtml(Number(flow.orig_pkts || 0).toLocaleString('tr-TR'))} <span class="ep-sep">/</span> ${escapeHtml(Number(flow.resp_pkts || 0).toLocaleString('tr-TR'))}</td>
        <td><span class="${connChipCls}" title="${escapeHtml(connTip)}">${escapeHtml(connCode)}</span></td>
        <td class="t-right">${alertCnt > 0 ? `<span class="chip chip-red">${escapeHtml(alertCnt)}</span>` : '<span class="col-no">0</span>'}</td>
      `;

      tr.addEventListener('click', () => applyFlowFilterToPackets(flow));
      tr.addEventListener('keydown', (ev) => {
        if (ev.key === 'Enter' || ev.key === ' ') {
          ev.preventDefault();
          applyFlowFilterToPackets(flow);
        }
      });

      fragment.appendChild(tr);
    }
    el.flowsTableBody.appendChild(fragment);
  }

  async function fetchFlows() {
    const seq = ++flowsRequestSeq;
    try {
      const params = new URLSearchParams({
        sort: state.flowsSort || 'bytes',
        limit: '200',
        q: state.flowsQuery || '',
      });
      const res = await fetch(`/api/flows?${params.toString()}`);
      if (!res.ok) return;
      const data = await res.json().catch(() => null);
      if (seq !== flowsRequestSeq || !data || !data.ok) return;
      state.flows = Array.isArray(data.flows) ? data.flows : [];
      state.flowsTotal = Number(data.total || 0);
      renderFlowsTable();
    } catch (_) {
      // Sessiz geç
    }
  }

  function syncFlowsPolling() {
    const shouldPoll = state.activeTab === 'flows' && state.isSniffing;
    if (shouldPoll && !state.flowsTimer) {
      state.flowsTimer = setInterval(() => {
        if (state.activeTab === 'flows' && state.isSniffing) {
          fetchFlows();
        } else {
          syncFlowsPolling();
        }
      }, 3000);
    } else if (!shouldPoll && state.flowsTimer) {
      clearInterval(state.flowsTimer);
      state.flowsTimer = null;
    }
  }

  // =========================================================================
  // ÇIKARILAN DOSYALAR (HTTP FILE CARVING + SHA-256)
  // =========================================================================
  const EXEC_MIMES = new Set([
    'application/vnd.microsoft.portable-executable',
    'application/x-elf',
  ]);
  const ARCHIVE_MIMES = new Set([
    'application/zip',
    'application/gzip',
    'application/x-7z-compressed',
    'application/vnd.rar',
  ]);

  let filesRequestSeq = 0;

  function updateFilesBadge() {
    if (!el.filesCountBadge) return;
    const count = state.carvedFiles.length;
    if (count > 0) {
      el.filesCountBadge.textContent = String(count);
      el.filesCountBadge.hidden = false;
    } else {
      el.filesCountBadge.textContent = '0';
      el.filesCountBadge.hidden = true;
    }
  }

  async function copyHashToClipboard(hashValue, buttonEl) {
    if (!hashValue) return;
    try {
      if (!navigator.clipboard || typeof navigator.clipboard.writeText !== 'function') {
        throw new Error('Pano API kullanılamıyor');
      }
      await navigator.clipboard.writeText(hashValue);
      if (buttonEl) {
        const orig = buttonEl.textContent;
        buttonEl.textContent = 'Kopyalandı';
        setTimeout(() => {
          buttonEl.textContent = orig;
        }, 1500);
      }
    } catch (_) {
      showBanner('SHA-256 özeti panoya kopyalanamadı. Tarayıcı pano iznini kontrol edin.', 'warning');
    }
  }

  function renderFilesTable() {
    updateFilesBadge();
    if (el.filesSummaryMeta) {
      const count = state.carvedFiles.length;
      const totalStr = formatHumanBytes(state.carvedTotalBytes);
      const skipPart = state.carvedSkipped > 0 ? ` · ${state.carvedSkipped} atlandı` : '';
      el.filesSummaryMeta.textContent = `${count} dosya (${totalStr}${skipPart}) · oturum temizlendiğinde silinir`;
    }
    if (!el.filesTableBody) return;

    el.filesTableBody.textContent = '';
    if (state.carvedFiles.length === 0) {
      const tr = document.createElement('tr');
      const td = document.createElement('td');
      td.colSpan = 6;
      td.className = 'table-empty';
      td.textContent = 'Henüz çıkarılan dosya yok — şifresiz HTTP üzerinden aktarılan dosyalar burada görünür.';
      tr.appendChild(td);
      el.filesTableBody.appendChild(tr);
      return;
    }

    const fragment = document.createDocumentFragment();
    for (const f of state.carvedFiles) {
      const tr = document.createElement('tr');
      const mime = String(f.mime || 'application/octet-stream');
      const sha = String(f.sha256 || '');
      const shortSha = sha.length > 12 ? `${sha.slice(0, 12)}…` : (sha || '-');
      const srcEp = formatEndpointText(f.src_ip, f.src_port);
      const dstEp = formatEndpointText(f.dst_ip, f.dst_port);

      let warnChip = '';
      if (EXEC_MIMES.has(mime)) {
        warnChip = '<span class="chip chip-red">Çalıştırılabilir</span>';
      } else if (ARCHIVE_MIMES.has(mime)) {
        warnChip = '<span class="chip chip-amber">Arşiv</span>';
      }
      const truncChip = f.truncated ? '<span class="chip chip-amber">Kesildi</span>' : '';

      const safeId = encodeURIComponent(String(f.id || ''));
      const safeFilename = escapeHtml(f.filename || 'file');

      tr.innerHTML = `
        <td class="col-time">${escapeHtml(f.timestamp || '-')}</td>
        <td>
          <span class="cell-stack">
            <span class="file-name" title="${safeFilename}${f.uri ? ` (${escapeHtml(f.uri)})` : ''}">${safeFilename}</span>
            <span class="chip">${escapeHtml(mime)}</span>
            ${warnChip}${truncChip}
          </span>
        </td>
        <td title="${escapeHtml(srcEp)} → ${escapeHtml(dstEp)}">${escapeHtml(srcEp)} <span class="ep-sep">→</span> ${escapeHtml(dstEp)}</td>
        <td class="t-right">${escapeHtml(formatHumanBytes(f.size))}</td>
        <td title="${escapeHtml(sha)}">${escapeHtml(shortSha)}</td>
        <td class="t-right">
          <span class="file-actions">
            <a class="btn btn-xs" href="/api/files/${safeId}/download" download="${safeFilename}">İndir</a>
            <button type="button" class="btn btn-xs copy-hash-btn">Hash Kopyala</button>
          </span>
        </td>
      `;

      const copyBtn = tr.querySelector('.copy-hash-btn');
      if (copyBtn) {
        copyBtn.addEventListener('click', () => copyHashToClipboard(sha, copyBtn));
      }
      fragment.appendChild(tr);
    }
    el.filesTableBody.appendChild(fragment);
  }

  async function fetchFiles() {
    const seq = ++filesRequestSeq;
    try {
      const res = await fetch('/api/files');
      if (!res.ok) return;
      const data = await res.json().catch(() => null);
      if (seq !== filesRequestSeq || !data || !data.ok) return;
      state.carvedFiles = Array.isArray(data.files) ? data.files : [];
      state.carvedSkipped = Number(data.skipped || 0);
      state.carvedTotalBytes = Number(data.total_bytes || 0);
      renderFilesTable();
    } catch (_) {
      // Sessiz geç
    }
  }

  function prependCarvedFile(fileMeta) {
    if (!fileMeta || !fileMeta.id) return;
    if (state.carvedFiles.some((f) => f.id === fileMeta.id)) return;
    state.carvedFiles.unshift(fileMeta);
    if (state.carvedFiles.length > 500) {
      state.carvedFiles.pop();
    }
    state.carvedTotalBytes += Number(fileMeta.size || 0);
    renderFilesTable();
  }

  // =========================================================================
  // OTURUM GEÇMİŞİ (SQLite — SALT OKUNUR İNCELEME)
  // =========================================================================
  function showHistoryListView() {
    state.historyDetail = null;
    if (el.historyDetailView) el.historyDetailView.classList.add('hidden');
    if (el.historyListView) el.historyListView.classList.remove('hidden');
  }

  function renderHistoryList() {
    if (!el.historyListView) return;
    const sessions = state.historySessions || [];
    if (sessions.length === 0) {
      el.historyListView.innerHTML = `
        <div class="empty-state">
          Henüz kaydedilmiş oturum geçmişi yok. Canlı yakalamayı durdurduğunuzda, PCAP yüklediğinizde veya "Oturumu Kaydet" ile kayıt oluşur.
        </div>
      `;
      return;
    }

    el.historyListView.innerHTML = sessions
      .map((item) => {
        const isPcap = item.source_type === 'pcap';
        const badgeCls = isPcap ? 'source-badge source-pcap' : 'source-badge source-live';
        const badgeText = isPcap ? 'PCAP' : 'CANLI';
        const pktCount = Number(item.total_packets || 0).toLocaleString('tr-TR');
        const alertCount = Number(item.alert_count || 0);
        const alertCls = alertCount > 0 ? 'is-hot' : '';
        return `
          <div class="history-item" data-session-id="${escapeHtml(item.id)}">
            <div class="history-main">
              <div class="history-head-line">
                <span class="${badgeCls}">${badgeText}</span>
                <span class="history-source" title="${escapeHtml(item.source)}">${escapeHtml(item.source || 'Oturum')}</span>
              </div>
              <div class="history-meta">
                <span>${escapeHtml(item.created_at || '-')}</span>
                <span>${escapeHtml(pktCount)} paket</span>
                <span class="${alertCls}">${escapeHtml(alertCount.toLocaleString('tr-TR'))} uyarı</span>
              </div>
            </div>
            <div class="history-actions">
              <button type="button" class="btn btn-xs history-view-btn" data-session-id="${escapeHtml(item.id)}">Görüntüle</button>
              <button type="button" class="btn btn-xs btn-danger-xs history-delete-btn" data-session-id="${escapeHtml(item.id)}">Sil</button>
            </div>
          </div>
        `;
      })
      .join('');
  }

  function renderHistoryDetail(session) {
    if (!el.historyDetailView || !el.historyListView) return;
    state.historyDetail = session;

    const isPcap = session.source_type === 'pcap';
    const badgeCls = isPcap ? 'source-badge source-pcap' : 'source-badge source-live';
    const badgeText = isPcap ? 'PCAP' : 'CANLI';
    const pktCount = Number(session.total_packets || 0).toLocaleString('tr-TR');
    const alertCount = Number(session.alert_count || 0).toLocaleString('tr-TR');

    // Protokol dağılımı
    const protoEntries = Object.entries(session.protocol_counts || {})
      .filter(([, count]) => Number(count) > 0)
      .sort((a, b) => Number(b[1]) - Number(a[1]));
    const protoTotal = protoEntries.reduce((sum, [, count]) => sum + Number(count), 0) || 1;
    const protoListHtml =
      protoEntries.length > 0
        ? protoEntries
            .map(([proto, count]) => {
              const ratio = Number(count) / protoTotal;
              const pctWidth = Math.max(2, Math.min(100, ratio * 100));
              const color = protoColor(proto);
              return `
                <li class="stat-row">
                  <span class="swatch" style="background:${color}" aria-hidden="true"></span>
                  <div class="stat-name">
                    <span class="${protoClass(proto)}">${escapeHtml(proto)}</span>
                    <div class="bar mt-1" aria-hidden="true"><span style="width:${pctWidth.toFixed(1)}%;background:${color}"></span></div>
                  </div>
                  <span class="stat-num">${escapeHtml(Number(count).toLocaleString('tr-TR'))}</span>
                  <span class="stat-pct">${escapeHtml(formatPercent(ratio))}</span>
                </li>
              `;
            })
            .join('')
        : '<li class="list-empty">Kayıtlı protokol verisi yok.</li>';

    // En çok konuşan IP'ler
    const talkers = Array.isArray(session.top_talkers) ? session.top_talkers : [];
    const talkerTotal = talkers.reduce((sum, item) => {
      const cnt = Array.isArray(item) ? Number(item[1] || 0) : Number(item && item.packets ? item.packets : 0);
      return sum + cnt;
    }, 0) || 1;
    const talkersListHtml =
      talkers.length > 0
        ? talkers
            .slice(0, 10)
            .map((item, idx) => {
              const ip = Array.isArray(item) ? item[0] : (item && item.ip) || '-';
              const cnt = Array.isArray(item) ? Number(item[1] || 0) : Number((item && item.packets) || 0);
              const ratio = cnt / talkerTotal;
              const pctWidth = Math.max(2, Math.min(100, ratio * 100));
              return `
                <li class="talker-row">
                  <span class="talker-rank">${idx + 1}.</span>
                  <div class="stat-name" title="${escapeHtml(ip)}">
                    <div>${escapeHtml(ip)}</div>
                    <div class="bar mt-1" aria-hidden="true"><span style="width:${pctWidth.toFixed(1)}%"></span></div>
                  </div>
                  <span class="stat-num">${escapeHtml(cnt.toLocaleString('tr-TR'))} pkt</span>
                  <span class="stat-pct">${escapeHtml(formatPercent(ratio))}</span>
                </li>
              `;
            })
            .join('')
        : '<li class="list-empty">Kayıtlı IP trafiği yok.</li>';

    // IDS uyarıları (salt okunur)
    const alerts = Array.isArray(session.alerts) ? session.alerts : [];
    const sevLabels = { critical: 'KRİTİK', high: 'YÜKSEK', medium: 'ORTA', low: 'DÜŞÜK' };
    const alertsHtml =
      alerts.length > 0
        ? alerts
            .map((a) => {
              const sev = ['critical', 'high', 'medium', 'low'].includes(a.severity) ? a.severity : 'medium';
              return `
                <div class="alert-card alert-${sev}">
                  <span class="sev-tag sev-${sev}">${sevLabels[sev]}</span>
                  <div class="alert-main">
                    <div class="alert-line">
                      <span class="alert-title">${escapeHtml(a.title || 'IDS Uyarısı')}</span>
                      <span class="alert-time">${escapeHtml(a.timestamp || '-')}</span>
                    </div>
                    <p class="alert-desc">${escapeHtml(a.description || '')}</p>
                    <div class="alert-meta">${escapeHtml(a.src_ip || '-')} → ${escapeHtml(a.dst_ip || '-')} · ${escapeHtml(a.protocol || '-')}</div>
                  </div>
                </div>
              `;
            })
            .join('')
        : '<div class="list-empty">Bu oturumda IDS uyarısı tetiklenmedi.</div>';

    // AI özeti
    const aiHtml = session.ai_summary
      ? `<div class="md-content">${renderSafeMarkdown(session.ai_summary)}</div>`
      : '<div class="list-empty">Bu oturum için kayıtlı AI özeti yok.</div>';

    el.historyDetailView.innerHTML = `
      <div class="history-detail-head">
        <button id="historyBackBtn" type="button" class="btn btn-xs">← Listeye Dön</button>
        <div class="history-detail-title">
          <div class="history-head-line">
            <span class="${badgeCls}">${badgeText}</span>
            <span class="history-source">${escapeHtml(session.source || 'Oturum')}</span>
          </div>
          <div class="history-meta">
            <span>Başlangıç: ${escapeHtml(session.created_at || '-')}</span>
            <span>Bitiş: ${escapeHtml(session.ended_at || '-')}</span>
            <span>${escapeHtml(pktCount)} paket</span>
            <span class="${Number(session.alert_count || 0) > 0 ? 'is-hot' : ''}">${escapeHtml(alertCount)} uyarı</span>
          </div>
        </div>
      </div>

      <div class="history-detail-grid">
        <div class="card">
          <div class="card-head">
            <h3 class="card-title">Protokol Dağılımı</h3>
            <span class="card-meta">adet · %</span>
          </div>
          <ul class="stat-list">${protoListHtml}</ul>
        </div>
        <div class="card">
          <div class="card-head">
            <h3 class="card-title">En Çok Konuşan IP'ler</h3>
            <span class="card-meta">ilk 10</span>
          </div>
          <ol class="stat-list">${talkersListHtml}</ol>
        </div>
      </div>

      <div class="card">
        <div class="card-head">
          <h3 class="card-title">IDS Güvenlik Uyarıları</h3>
          <span class="card-meta">${escapeHtml(alerts.length.toLocaleString('tr-TR'))} kayıt</span>
        </div>
        <div class="history-detail-alerts">${alertsHtml}</div>
      </div>

      <div class="card">
        <div class="card-head">
          <h3 class="card-title">Son AI Özeti</h3>
          <span class="card-meta">salt okunur</span>
        </div>
        <div class="history-detail-ai">${aiHtml}</div>
      </div>
    `;

    const backBtn = el.historyDetailView.querySelector('#historyBackBtn');
    if (backBtn) {
      backBtn.addEventListener('click', showHistoryListView);
    }

    el.historyListView.classList.add('hidden');
    el.historyDetailView.classList.remove('hidden');
  }

  async function loadHistorySessions() {
    if (!el.historyListView) return;
    state.historyLoading = true;
    showHistoryListView();
    try {
      const res = await fetch('/api/history');
      const data = await res.json().catch(() => ({ ok: false }));
      if (!res.ok || !data.ok) {
        showBanner(data.error || 'Oturum geçmişi yüklenemedi.', 'error');
        return;
      }
      state.historySessions = Array.isArray(data.sessions) ? data.sessions : [];
      renderHistoryList();
    } catch (_) {
      showBanner('Oturum geçmişine ulaşılamadı.', 'error');
    } finally {
      state.historyLoading = false;
    }
  }

  async function saveCurrentSessionHistory() {
    try {
      const res = await fetch('/api/history/save', { method: 'POST' });
      const data = await res.json().catch(() => ({ ok: false }));
      if (!res.ok || !data.ok) {
        showBanner(data.error || 'Oturum kaydedilemedi.', 'warning');
        return;
      }
      showBanner('Mevcut oturum geçmişe kaydedildi.', 'success');
      await loadHistorySessions();
    } catch (_) {
      showBanner('Oturum kaydedilirken bağlantı hatası oluştu.', 'error');
    }
  }

  async function viewHistorySession(sessionId) {
    try {
      const res = await fetch(`/api/history/${encodeURIComponent(sessionId)}`);
      const data = await res.json().catch(() => ({ ok: false }));
      if (!res.ok || !data.ok || !data.session) {
        showBanner(data.error || 'Oturum kaydı alınamadı.', 'error');
        return;
      }
      renderHistoryDetail(data.session);
    } catch (_) {
      showBanner('Oturum detayı alınırken bağlantı hatası oluştu.', 'error');
    }
  }

  async function deleteHistorySession(sessionId) {
    if (!window.confirm('Bu oturum kaydı kalıcı olarak silinsin mi?')) {
      return;
    }
    try {
      const res = await fetch(`/api/history/${encodeURIComponent(sessionId)}`, {
        method: 'DELETE',
      });
      const data = await res.json().catch(() => ({ ok: false }));
      if (!res.ok || !data.ok) {
        showBanner(data.error || 'Oturum kaydı silinemedi.', 'error');
        return;
      }
      showBanner('Oturum kaydı silindi.', 'success');
      await loadHistorySessions();
    } catch (_) {
      showBanner('Oturum silinirken bağlantı hatası oluştu.', 'error');
    }
  }

  // =========================================================================
  // PAKET İNCELEYİCİ VE KONUŞMA TAKİBİ (FOLLOW STREAM) ÇEKMECESİ
  // =========================================================================
  let modalReturnFocus = null;
  let inspectorRequestSeq = 0;

  function formatEndpointText(ip, port) {
    const base = ip || '-';
    if (port !== null && port !== undefined && port !== '') {
      return base.includes(':') ? `[${base}]:${port}` : `${base}:${port}`;
    }
    return base;
  }

  function renderInspectorHeaderMeta(pkt) {
    if (!el.modalMetaLine) return;
    el.modalMetaLine.textContent = '';

    const summarySpan = document.createElement('span');
    const srcText = formatEndpointText(pkt.src_ip, pkt.src_port);
    const dstText = formatEndpointText(pkt.dst_ip, pkt.dst_port);
    const lenText = pkt.length !== null && pkt.length !== undefined ? `${pkt.length} B` : '- B';
    summarySpan.textContent = `${pkt.timestamp || '-'} · ${srcText} → ${dstText} · ${lenText}`;
    el.modalMetaLine.appendChild(summarySpan);

    const hostLabel = pkt.sni || pkt.remote_hostname;
    if (hostLabel) {
      const chip = document.createElement('span');
      chip.className = 'inspector-host-chip';
      chip.textContent = pkt.sni ? `SNI: ${pkt.sni}` : String(hostLabel);
      el.modalMetaLine.appendChild(chip);
    }
  }

  function setFollowStreamButtonState(streamInfo, loading = false) {
    if (!el.modalFollowStreamBtn) return;
    if (loading) {
      el.modalFollowStreamBtn.disabled = true;
      el.modalFollowStreamBtn.title = 'Paket inceleniyor...';
      return;
    }
    const available = Boolean(streamInfo && streamInfo.available);
    el.modalFollowStreamBtn.disabled = !available;
    el.modalFollowStreamBtn.title = available
      ? `Bu ${streamInfo.protocol || 'TCP/UDP'} konuşmasını takip et`
      : 'Yalnızca TCP veya UDP paketlerinde konuşma takip edilebilir';
  }

  function renderInspectorError(message) {
    if (!el.modalBody) return;
    el.modalBody.textContent = '';
    const box = document.createElement('div');
    box.className = 'intel-error';
    box.textContent = message;
    el.modalBody.appendChild(box);
  }

  function renderInspectorLoading(text) {
    if (!el.modalBody) return;
    el.modalBody.textContent = '';
    const wrap = document.createElement('div');
    wrap.className = 'msg-loading';
    wrap.setAttribute('aria-busy', 'true');

    const label = document.createElement('div');
    label.textContent = text;
    const bar = document.createElement('div');
    bar.className = 'loading-bar';
    bar.setAttribute('aria-hidden', 'true');
    bar.appendChild(document.createElement('span'));

    wrap.appendChild(label);
    wrap.appendChild(bar);
    el.modalBody.appendChild(wrap);
  }

  function renderInspectorView(data) {
    if (!el.modalBody || !data) return;
    state.inspectorMode = 'inspect';
    if (el.inspectorPanel) el.inspectorPanel.classList.remove('is-stream-view');
    if (el.modalStreamBackBtn) el.modalStreamBackBtn.classList.add('hidden');
    if (el.modalFollowStreamBtn) el.modalFollowStreamBtn.classList.remove('hidden');

    const pkt = data.packet || state.selectedPacket || {};
    el.modalTitle.textContent = `PAKET #${pkt.id ?? '-'} · İNCELEYİCİ`;
    const proto = pkt.protocol || 'OTHER';
    el.modalProtoBadge.textContent = proto;
    el.modalProtoBadge.className = protoClass(proto);
    renderInspectorHeaderMeta(pkt);
    setFollowStreamButtonState(data.stream, false);

    el.modalBody.textContent = '';

    // 1) Özet bilgi kutusu
    const summaryBox = document.createElement('div');
    summaryBox.className = 'kv-summary';
    const summaryLabel = document.createElement('div');
    summaryLabel.className = 'kv-label';
    summaryLabel.textContent = 'Özet Bilgi';
    const summaryVal = document.createElement('div');
    summaryVal.className = 'kv-value';
    summaryVal.textContent = pkt.info || '-';
    summaryBox.appendChild(summaryLabel);
    summaryBox.appendChild(summaryVal);
    el.modalBody.appendChild(summaryBox);

    // 2) Katmanlar (ilk iki katman açık)
    const layers = Array.isArray(data.layers) ? data.layers : [];
    const layersSection = document.createElement('section');
    const layersHeading = document.createElement('div');
    layersHeading.className = 'inspector-section-title';
    const layersTitle = document.createElement('span');
    layersTitle.textContent = 'Katmanlar';
    const layersCount = document.createElement('span');
    layersCount.className = 'inspector-section-meta';
    layersCount.textContent = `${layers.length} katman`;
    layersHeading.appendChild(layersTitle);
    layersHeading.appendChild(layersCount);
    layersSection.appendChild(layersHeading);

    const layersList = document.createElement('div');
    layersList.className = 'layers-list';

    if (layers.length === 0) {
      const noneDiv = document.createElement('div');
      noneDiv.className = 'payload-none';
      noneDiv.textContent = 'Ayrıştırılabilir protokol katmanı bulunamadı.';
      layersList.appendChild(noneDiv);
    } else {
      layers.forEach((layer, idx) => {
        const details = document.createElement('details');
        details.className = 'layer-block';
        if (idx < 2 || layer.name === 'TLS') details.open = true;

        const fields = Array.isArray(layer.fields) ? layer.fields : [];
        const summary = document.createElement('summary');
        summary.className = 'layer-summary';
        const left = document.createElement('span');
        left.className = 'layer-summary-left';
        left.textContent = String(layer.name || 'Katman');
        const right = document.createElement('span');
        right.className = 'layer-summary-count';
        right.textContent = `${fields.length} alan`;
        summary.appendChild(left);
        summary.appendChild(right);
        details.appendChild(summary);

        const dl = document.createElement('dl');
        dl.className = 'layer-kv';
        fields.forEach((pair) => {
          const key = String(pair && pair[0] !== undefined ? pair[0] : '-');
          const val = String(pair && pair[1] !== undefined ? pair[1] : '-');
          const dt = document.createElement('dt');
          dt.textContent = key;
          const dd = document.createElement('dd');

          if (layer.name === 'TLS' && key === 'ja3' && data.ja3) {
            const stack = document.createElement('span');
            stack.className = 'cell-stack';
            const hashSpan = document.createElement('span');
            hashSpan.textContent = val;
            stack.appendChild(hashSpan);

            const status = data.ja3.status;
            const chip = document.createElement('span');
            if (status === 'blocklisted') {
              chip.className = 'chip chip-red';
              chip.textContent = 'Engelli listede';
            } else if (status === 'rare') {
              chip.className = 'chip chip-amber';
              chip.textContent = 'Nadir';
            } else {
              chip.className = 'chip chip-muted';
              chip.textContent = 'Yaygın';
            }
            stack.appendChild(chip);
            dd.appendChild(stack);
          } else if (layer.name === 'TLS' && key === 'ja3_string') {
            const wrap = document.createElement('div');
            wrap.className = 'ja3-mono-wrap';
            wrap.textContent = val;
            dd.appendChild(wrap);
          } else {
            dd.textContent = val;
          }
          dl.appendChild(dt);
          dl.appendChild(dd);
        });
        details.appendChild(dl);

        if (layer.name === 'TLS' && data.ja3) {
          const note = document.createElement('div');
          note.className = 'ja3-note';
          note.textContent =
            'Not: Modern Chrome tarayıcıları TLS uzantı sırasını rastgele değiştirdiği için JA3 parmak izi oturumlar arasında farklılık gösterebilir (JA4 uygulanmadı).';
          details.appendChild(note);
        }

        layersList.appendChild(details);
      });
    }
    layersSection.appendChild(layersList);
    el.modalBody.appendChild(layersSection);

    // 3) Hex + ASCII dökümü (textContent ile XSS-güvenli)
    const hexInfo = data.hex || { lines: [], length: 0, truncated: false };
    const hexSection = document.createElement('section');
    const hexHeading = document.createElement('div');
    hexHeading.className = 'inspector-section-title';
    const hexTitle = document.createElement('span');
    hexTitle.textContent = 'Hex + ASCII';
    const hexMeta = document.createElement('span');
    hexMeta.className = 'inspector-section-meta';
    const totalLen = Number(hexInfo.length || 0);
    hexMeta.textContent = hexInfo.truncated
      ? `${totalLen.toLocaleString('tr-TR')} bayt (ilk 4096 bayt gösteriliyor)`
      : `${totalLen.toLocaleString('tr-TR')} bayt`;
    hexHeading.appendChild(hexTitle);
    hexHeading.appendChild(hexMeta);
    hexSection.appendChild(hexHeading);

    const lines = Array.isArray(hexInfo.lines) ? hexInfo.lines : [];
    if (lines.length > 0) {
      const pre = document.createElement('pre');
      pre.className = 'hex-pre';
      pre.textContent = lines.join('\n');
      hexSection.appendChild(pre);
    } else {
      const noneHex = document.createElement('div');
      noneHex.className = 'payload-none';
      noneHex.textContent = 'Ham bayt verisi yok.';
      hexSection.appendChild(noneHex);
    }
    el.modalBody.appendChild(hexSection);
  }

  function renderFollowStreamData(data) {
    if (!el.modalBody || !data) return;

    el.modalTitle.textContent = `KONUŞMA TAKİBİ · ${data.protocol || 'STREAM'}`;
    if (el.modalMetaLine) {
      el.modalMetaLine.textContent = '';
      const span = document.createElement('span');
      const pktCnt = Number(data.packet_count || 0).toLocaleString('tr-TR');
      const totalB = Number(data.total_bytes || 0).toLocaleString('tr-TR');
      span.textContent = `${data.client || '-'} ⇄ ${data.server || '-'} · ${pktCnt} paket · ${totalB} B`;
      el.modalMetaLine.appendChild(span);
    }

    el.modalBody.textContent = '';

    // Halka tampon sınırı notu
    const bufferNote = document.createElement('div');
    bufferNote.className = 'stream-note';
    bufferNote.textContent =
      'Not: Akış yalnızca bellekteki son 500 paketlik halka tampondan oluşturulur; uzun konuşmaların daha eski parçaları eksik olabilir.';
    el.modalBody.appendChild(bufferNote);

    if (data.truncated) {
      const truncNote = document.createElement('div');
      truncNote.className = 'stream-note is-warn';
      truncNote.textContent =
        'Uyarı: Konuşma yükü 256 KB üst sınırına ulaştığı için kalan kısım kesildi.';
      el.modalBody.appendChild(truncNote);
    }

    const segments = Array.isArray(data.segments) ? data.segments : [];
    if (segments.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'payload-none';
      empty.textContent =
        'Bu konuşmada uygulama yükü (payload) içeren paket bulunamadı (yalnızca el sıkışma veya kontrol paketleri olabilir).';
      el.modalBody.appendChild(empty);
      return;
    }

    const list = document.createElement('div');
    list.className = 'stream-list';
    segments.forEach((seg) => {
      const isClient = seg.dir === 'client';
      const card = document.createElement('div');
      card.className = `stream-seg ${isClient ? 'stream-client' : 'stream-server'}`;

      const head = document.createElement('div');
      head.className = 'stream-seg-head';
      const dirLabel = document.createElement('span');
      dirLabel.textContent = isClient ? 'İstemci → Sunucu' : 'Sunucu → İstemci';
      const sizeLabel = document.createElement('span');
      sizeLabel.textContent = `${Number(seg.bytes || 0).toLocaleString('tr-TR')} B`;
      head.appendChild(dirLabel);
      head.appendChild(sizeLabel);

      const pre = document.createElement('pre');
      pre.className = 'stream-pre';
      pre.textContent = String(seg.text || '');

      card.appendChild(head);
      card.appendChild(pre);
      list.appendChild(card);
    });
    el.modalBody.appendChild(list);
  }

  async function openFollowStreamView() {
    if (!state.selectedPacket) return;
    const pkt = state.selectedPacket;
    const seq = ++inspectorRequestSeq;

    state.inspectorMode = 'stream';
    if (el.inspectorPanel) el.inspectorPanel.classList.add('is-stream-view');
    if (el.modalStreamBackBtn) el.modalStreamBackBtn.classList.remove('hidden');
    if (el.modalFollowStreamBtn) el.modalFollowStreamBtn.classList.add('hidden');
    el.modalTitle.textContent = `KONUŞMA TAKİBİ · PAKET #${pkt.id}`;
    renderInspectorLoading('Konuşma akışı tampondaki paketlerden birleştiriliyor...');

    try {
      const res = await fetch(`/api/packets/${encodeURIComponent(pkt.id)}/stream`);
      const data = await res.json().catch(() => ({ ok: false, error: 'Sunucu yanıtı okunamadı.' }));
      if (seq !== inspectorRequestSeq || state.inspectorMode !== 'stream') return;
      if (!res.ok || !data.ok) {
        renderInspectorError(
          data.error ||
            (res.status === 404
              ? 'Bu paket artık son 500 paketlik halka tampondan çıktığı için konuşma takip edilemiyor.'
              : 'Konuşma akışı oluşturulamadı.')
        );
        return;
      }
      renderFollowStreamData(data);
    } catch (_) {
      if (seq !== inspectorRequestSeq) return;
      renderInspectorError('Konuşma akışı alınırken sunucuya ulaşılamadı.');
    }
  }

  async function openPacketModal(pkt) {
    if (!pkt || !el.packetModal) return;
    const seq = ++inspectorRequestSeq;
    state.selectedPacket = pkt;
    state.inspectorMode = 'inspect';
    state.inspectorData = null;

    if (el.inspectorPanel) el.inspectorPanel.classList.remove('is-stream-view');
    if (el.modalStreamBackBtn) el.modalStreamBackBtn.classList.add('hidden');
    if (el.modalFollowStreamBtn) el.modalFollowStreamBtn.classList.remove('hidden');

    el.modalTitle.textContent = `PAKET #${pkt.id} · İNCELEYİCİ`;
    const proto = pkt.protocol || 'OTHER';
    el.modalProtoBadge.textContent = proto;
    el.modalProtoBadge.className = protoClass(proto);
    renderInspectorHeaderMeta(pkt);
    setFollowStreamButtonState(null, true);
    renderInspectorLoading('Paket katmanları ve hex dökümü yükleniyor...');

    const wasHidden = el.packetModal.classList.contains('hidden');
    if (wasHidden) modalReturnFocus = document.activeElement;
    el.packetModal.classList.remove('hidden');
    el.closeModalBtn.focus();

    try {
      const res = await fetch(`/api/packets/${encodeURIComponent(pkt.id)}/inspect`);
      const data = await res.json().catch(() => ({ ok: false, error: 'Sunucu yanıtı okunamadı.' }));
      if (seq !== inspectorRequestSeq) return;
      if (!res.ok || !data.ok) {
        setFollowStreamButtonState(null, false);
        renderInspectorError(
          data.error ||
            (res.status === 404
              ? 'Bu paket artık son 500 paketlik halka tampondan çıktığı için incelenemiyor.'
              : 'Paket detayları alınamadı.')
        );
        return;
      }
      state.inspectorData = data;
      renderInspectorView(data);
    } catch (_) {
      if (seq !== inspectorRequestSeq) return;
      setFollowStreamButtonState(null, false);
      renderInspectorError('Paket inceleme servisine ulaşılamadı.');
    }
  }

  function closePacketModal() {
    if (!el.packetModal) return;
    const wasOpen = !el.packetModal.classList.contains('hidden');
    inspectorRequestSeq += 1;
    el.packetModal.classList.add('hidden');
    if (el.inspectorPanel) el.inspectorPanel.classList.remove('is-stream-view');
    state.selectedPacket = null;
    state.inspectorMode = 'inspect';
    state.inspectorData = null;
    if (wasOpen && modalReturnFocus && document.contains(modalReturnFocus)) {
      modalReturnFocus.focus();
    }
    modalReturnFocus = null;
  }

  // =========================================================================
  // IP TEHDİT İSTİHBARATI & GEOIP ÇEKMECESİ
  // =========================================================================
  let intelReturnFocus = null;
  let intelRequestSeq = 0;

  function renderIntelDrawerContent(data) {
    if (!el.intelDrawerBody) return;

    if (!data || !data.ok) {
      el.intelDrawerBody.innerHTML = `
        <div class="intel-error">${escapeHtml((data && data.error) || 'IP bilgisi alınamadı.')}</div>
      `;
      return;
    }

    if (data.scope === 'private') {
      el.intelDrawerBody.innerHTML = `
        <div class="intel-card">
          <div class="kv-label">Kapsam</div>
          <div class="kv-value">${escapeHtml(data.scope_label || 'Özel / Yerel Ağ')}</div>
          <p class="intel-note">${escapeHtml(data.note || 'Bu IP adresi özel aralıkta olduğundan dış sorgu yapılmadı.')}</p>
        </div>
      `;
      return;
    }

    const flag = countryCodeToFlag(data.countryCode);
    const countryName = data.country || 'Bilinmiyor';
    const countryCodeText = data.countryCode ? ` (${data.countryCode})` : '';
    const locationStr = [data.city, data.regionName].filter(Boolean).join(', ') || '-';
    const ispStr = data.isp || '-';
    const asnOrg = [data.as, data.org].filter(Boolean).join(' · ') || '-';

    let repHtml = '';
    if (data.reputation && typeof data.reputation.abuseConfidenceScore === 'number') {
      const score = data.reputation.abuseConfidenceScore;
      const badgeCls = score >= 75 ? 'rep-high' : score >= 25 ? 'rep-med' : 'rep-low';
      const reports = data.reputation.totalReports ?? 0;
      const usage = data.reputation.usageType || '-';
      const lastRep = data.reputation.lastReportedAt || 'Kayıt yok';
      repHtml = `
        <div class="intel-card">
          <div class="kv-label">AbuseIPDB İtibar Skoru</div>
          <span class="rep-badge ${badgeCls}">Risk Skoru: %${escapeHtml(score)}</span>
          <dl class="kv-grid">
            <div class="kv">
              <dt>Toplam Rapor</dt>
              <dd>${escapeHtml(reports)}</dd>
            </div>
            <div class="kv">
              <dt>Kullanım Türü</dt>
              <dd>${escapeHtml(usage)}</dd>
            </div>
          </dl>
          <div class="intel-note">Son rapor: ${escapeHtml(lastRep)}</div>
        </div>
      `;
    } else {
      const note = data.reputation_note || 'AbuseIPDB anahtarı tanımlı değil';
      repHtml = `
        <div class="intel-card">
          <div class="kv-label">AbuseIPDB İtibar</div>
          <span class="rep-badge rep-none">${escapeHtml(note)}</span>
        </div>
      `;
    }

    const cacheTag = data.cached ? 'Önbellekten (1 sa TTL)' : 'Canlı sorgu (ip-api.com)';

    el.intelDrawerBody.innerHTML = `
      <div class="intel-card">
        <div class="kv-label">Ülke / Konum</div>
        <div class="intel-country">
          ${flag ? `<span class="intel-flag" aria-hidden="true">${escapeHtml(flag)}</span>` : ''}
          <span>${escapeHtml(countryName + countryCodeText)}</span>
        </div>
        <div class="intel-note">${escapeHtml(locationStr)}</div>
      </div>

      <dl class="kv-grid">
        <div class="kv">
          <dt>ISP</dt>
          <dd>${escapeHtml(ispStr)}</dd>
        </div>
        <div class="kv">
          <dt>ASN / Kurum</dt>
          <dd>${escapeHtml(asnOrg)}</dd>
        </div>
      </dl>

      <div class="intel-card">
        <div class="rdns-row">
          <div class="kv-label" style="margin-bottom:0">Ters DNS (PTR)</div>
          <button id="intelRdnsBtn" type="button" class="btn btn-xs" data-ip="${escapeHtml(data.ip || '')}">Sorgula</button>
        </div>
        <div id="intelRdnsVal" class="intel-note">İsteğe bağlı — tıkladığınızda sistem DNS çözümleyicinize PTR sorgusu gönderilir.</div>
      </div>

      ${repHtml}

      <div class="intel-note">${escapeHtml(cacheTag)}</div>
    `;

    const rdnsBtn = el.intelDrawerBody.querySelector('#intelRdnsBtn');
    const rdnsVal = el.intelDrawerBody.querySelector('#intelRdnsVal');
    if (rdnsBtn && rdnsVal) {
      rdnsBtn.addEventListener('click', async () => {
        const targetIp = rdnsBtn.dataset.ip;
        if (!targetIp) return;
        rdnsBtn.disabled = true;
        rdnsVal.className = 'intel-note';
        rdnsVal.textContent = 'PTR kaydı sorgulanıyor...';
        try {
          const res = await fetch(`/api/rdns/${encodeURIComponent(targetIp)}`);
          const rdata = await res.json().catch(() => ({ ok: false }));
          if (!res.ok || !rdata.ok) {
            rdnsVal.textContent = rdata.error || 'Ters DNS sorgusu başarısız oldu.';
          } else if (rdata.hostname) {
            rdnsVal.className = 'rdns-val';
            rdnsVal.textContent = rdata.cached
              ? `${rdata.hostname} (önbellek)`
              : rdata.hostname;
          } else {
            rdnsVal.textContent = 'Bu IP için PTR alan adı kaydı bulunamadı.';
          }
        } catch (_) {
          rdnsVal.textContent = 'Ters DNS servisine ulaşılamadı.';
        } finally {
          rdnsBtn.disabled = false;
        }
      });
    }
  }

  async function openIntelDrawer(ip) {
    if (!el.intelDrawer || !ip) return;
    const seq = ++intelRequestSeq;

    const wasHidden = el.intelDrawer.classList.contains('hidden');
    if (wasHidden) intelReturnFocus = document.activeElement;

    el.intelDrawerIp.textContent = ip;
    el.intelDrawerBody.innerHTML = `
      <div class="msg-loading" aria-busy="true">
        <div>${escapeHtml(ip)} için GeoIP ve tehdit istihbaratı sorgulanıyor...</div>
        <div class="loading-bar" aria-hidden="true"><span></span></div>
      </div>
    `;
    el.intelDrawer.classList.remove('hidden');
    if (el.closeIntelDrawerBtn) el.closeIntelDrawerBtn.focus();

    try {
      const res = await fetch(`/api/intel/${encodeURIComponent(ip)}`);
      const data = await res.json().catch(() => ({ ok: false, error: 'Sunucu yanıtı okunamadı.' }));
      if (seq !== intelRequestSeq) return;
      renderIntelDrawerContent(data);
    } catch (_) {
      if (seq !== intelRequestSeq) return;
      renderIntelDrawerContent({ ok: false, error: 'İstihbarat servisine ulaşılamadı.' });
    }
  }

  function closeIntelDrawer() {
    if (!el.intelDrawer) return;
    const wasOpen = !el.intelDrawer.classList.contains('hidden');
    el.intelDrawer.classList.add('hidden');
    if (wasOpen && intelReturnFocus && document.contains(intelReturnFocus)) {
      intelReturnFocus.focus();
    }
    intelReturnFocus = null;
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

  function appendChatMessage(
    role,
    content,
    isError = false,
    mode = state.aiMode,
    model = AI_MODEL_LABEL,
    provider = state.aiProvider
  ) {
    const entry = document.createElement('div');
    const stamp = escapeHtml(nowStamp());
    const modeLabel = escapeHtml(AI_MODE_LABELS[mode] || AI_MODE_LABELS.soc);
    const providerLabel = provider === 'ollama' ? 'Ollama' : 'Gemini';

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
          <span aria-hidden="true">·</span>
          <span>${escapeHtml(providerLabel)}</span>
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
          <span>${escapeHtml(providerLabel)} / ${escapeHtml(model)}</span>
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
    if (el.aiProviderSelect) el.aiProviderSelect.disabled = busy;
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
    const requestProvider = state.aiProvider;
    const loadingEl = appendLoadingRow(
      requestProvider === 'ollama' ? 'Ollama analiz ediyor' : 'Gemini analiz ediyor',
      requestMode
    );

    try {
      const res = await fetch('/api/ai/chat', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          question,
          history: state.chatHistory.slice(-6),
          mode: requestMode,
          provider: requestProvider,
        }),
      });
      const data = await res.json();
      loadingEl.remove();

      const answeredProvider = data.provider || requestProvider;
      if (!data.ok) {
        appendChatMessage(
          'assistant',
          data.error || 'Yapay zeka yanıtı alınamadı.',
          true,
          requestMode,
          data.model || AI_MODEL_LABEL,
          answeredProvider
        );
        if (data.code === 'MISSING_API_KEY') updateAIStatusBadge(false);
        if (data.code === 'OLLAMA_UNAVAILABLE') {
          state.ollamaAvailable = false;
          updateAIStatusBadge();
        }
      } else {
        const defaultModel = answeredProvider === 'ollama' ? state.ollamaModel : AI_MODEL_LABEL;
        appendChatMessage('assistant', data.answer, false, requestMode, data.model || defaultModel, answeredProvider);
        if (answeredProvider === 'ollama') {
          state.ollamaAvailable = true;
          updateAIStatusBadge();
        } else {
          updateAIStatusBadge(true);
        }
        state.chatHistory.push({ role: 'user', content: question });
        state.chatHistory.push({ role: 'assistant', content: data.answer });
        if (state.chatHistory.length > 12) {
          state.chatHistory = state.chatHistory.slice(-12);
        }
      }
    } catch (_) {
      loadingEl.remove();
      appendChatMessage(
        'assistant',
        'AI sunucu ucuna ulaşılamadı. Backend çalışıyor mu kontrol edin.',
        true,
        requestMode,
        AI_MODEL_LABEL,
        requestProvider
      );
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
    const requestProvider = state.aiProvider;
    const loadingEl = appendLoadingRow(
      alertObj ? 'Güvenlik uyarısı inceleniyor' : 'Paket detayları yorumlanıyor',
      requestMode
    );

    try {
      const res = await fetch('/api/ai/explain-packet', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          packet: packetObj,
          alert: alertObj,
          mode: requestMode,
          provider: requestProvider,
        }),
      });
      const data = await res.json();
      loadingEl.remove();

      const answeredProvider = data.provider || requestProvider;
      if (!data.ok) {
        appendChatMessage(
          'assistant',
          data.error || 'Paket analizi alınamadı.',
          true,
          requestMode,
          data.model || AI_MODEL_LABEL,
          answeredProvider
        );
        if (data.code === 'MISSING_API_KEY') updateAIStatusBadge(false);
        if (data.code === 'OLLAMA_UNAVAILABLE') {
          state.ollamaAvailable = false;
          updateAIStatusBadge();
        }
      } else {
        const defaultModel = answeredProvider === 'ollama' ? state.ollamaModel : AI_MODEL_LABEL;
        appendChatMessage('assistant', data.answer, false, requestMode, data.model || defaultModel, answeredProvider);
        if (answeredProvider === 'ollama') {
          state.ollamaAvailable = true;
          updateAIStatusBadge();
        } else {
          updateAIStatusBadge(true);
        }
        state.chatHistory.push({ role: 'user', content: summaryPrompt });
        state.chatHistory.push({ role: 'assistant', content: data.answer });
        if (state.chatHistory.length > 12) {
          state.chatHistory = state.chatHistory.slice(-12);
        }
      }
    } catch (_) {
      loadingEl.remove();
      appendChatMessage(
        'assistant',
        'Paket açıklaması alınırken sunucu bağlantı hatası oluştu.',
        true,
        requestMode,
        AI_MODEL_LABEL,
        requestProvider
      );
    } finally {
      setAIBusy(false);
    }
  }

  // =========================================================================
  // WEBSOCKET CANLI VERİ AKIŞI
  // =========================================================================
  function applySnapshot(msg, { isReload = false } = {}) {
    const snapRunning = Boolean(msg.is_running);
    state.isSniffing = state.userStopped && snapRunning ? false : snapRunning;
    state.activeInterface = msg.interface || null;
    state.activeInterfaceLabel = msg.interface_label || null;
    state.sourceKind = msg.source_kind || null;
    state.packets = Array.isArray(msg.packets) ? msg.packets.slice(-MAX_UI_PACKETS) : [];
    state.alerts = Array.isArray(msg.alerts) ? msg.alerts.slice(-MAX_UI_ALERTS) : [];

    if (msg.stats) {
      state.totalPackets = msg.stats.total_packets || 0;
      state.protocolCounts = msg.stats.protocol_counts || {};
      state.totalAlerts = msg.stats.alert_count ?? state.alerts.length;
      state.lastDns = msg.stats.last_dns || '-';
      state.topTalkers = Array.isArray(msg.stats.top_talkers) ? msg.stats.top_talkers : null;
    } else {
      state.totalAlerts = state.alerts.length;
      state.topTalkers = null;
    }

    // init snapshot'taki eski uyarılar okunmamış sayılmaz; yeni PCAP yüklemesinde okunmamış göster
    state.unreadAlerts = isReload && state.activeTab !== 'alerts' ? state.totalAlerts : 0;
    updateUnreadAlertsBadge();

    if (state.sourceKind === 'pcap' && state.activeInterfaceLabel) {
      syncSourceLabelOption('pcap', state.activeInterfaceLabel);
    } else {
      syncSourceLabelOption(state.sourceKind, null);
      if (msg.interface && el.interfaceSelect.options.length > 0) {
        el.interfaceSelect.value = msg.interface;
      }
    }

    if (msg.ai_configured !== undefined) {
      updateAIStatusBadge(msg.ai_configured);
    }
    updateConnectionUI();
    renderPacketTable();
    renderAlertsList();
    updateStatsCards();
    if (isReload || state.activeTab === 'charts') {
      fetchTimeline();
    }
    if (isReload || state.activeTab === 'flows') {
      fetchFlows();
    }
    fetchFiles();
  }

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
          applySnapshot(msg, { isReload: false });
          break;
        }

        case 'reload': {
          applySnapshot(msg, { isReload: true });
          break;
        }

        case 'packet': {
          // Sniffing kapalıyken kuyruktan gecikmeli gelen paketleri yok say
          if (!state.isSniffing) break;
          if (msg.stats) {
            state.totalPackets = msg.stats.total_packets || state.totalPackets + 1;
            state.protocolCounts = msg.stats.protocol_counts || state.protocolCounts;
            if (msg.stats.alert_count !== undefined) {
              state.totalAlerts = msg.stats.alert_count;
            }
            state.lastDns = msg.stats.last_dns || state.lastDns;
          }
          state.topTalkers = null;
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

        case 'file': {
          if (!state.isSniffing) break;
          if (msg.file) {
            prependCarvedFile(msg.file);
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

    // PCAP yükleme ve dışa aktarım
    if (el.uploadPcapBtn && el.pcapFileInput) {
      el.uploadPcapBtn.addEventListener('click', () => el.pcapFileInput.click());
      el.pcapFileInput.addEventListener('change', (ev) => {
        const file = ev.target.files && ev.target.files[0];
        if (file) uploadPcapFile(file);
      });
    }
    if (el.exportPcapBtn) {
      el.exportPcapBtn.addEventListener('click', exportPcapFile);
    }

    // Rapor İndir açılır menüsü
    if (el.exportReportBtn && el.exportReportMenu) {
      el.exportReportBtn.addEventListener('click', (ev) => {
        ev.stopPropagation();
        toggleReportMenu();
      });
      el.exportReportMenu.addEventListener('click', (ev) => {
        const item = ev.target.closest('[data-report-format]');
        if (!item) return;
        exportSessionReport(item.dataset.reportFormat);
      });
      document.addEventListener('click', (ev) => {
        if (el.reportDropdown && !el.reportDropdown.contains(ev.target)) {
          closeReportMenu();
        }
      });
    }

    // Dış IP tıklama (trafik tablosu, IDS uyarıları, en çok konuşan IP'ler)
    const handleIpIntelClick = (ev) => {
      const btn = ev.target.closest('.ip-intel-btn');
      if (!btn) return;
      ev.stopPropagation();
      const ip = btn.dataset.ip;
      if (ip) openIntelDrawer(ip);
    };
    if (el.packetTableBody) el.packetTableBody.addEventListener('click', handleIpIntelClick);
    if (el.alertsContainer) el.alertsContainer.addEventListener('click', handleIpIntelClick);
    if (el.topTalkersList) el.topTalkersList.addEventListener('click', handleIpIntelClick);

    // IP tehdit istihbaratı çekmecesi kapatma
    if (el.closeIntelDrawerBtn) {
      el.closeIntelDrawerBtn.addEventListener('click', closeIntelDrawer);
    }
    if (el.intelDrawer) {
      el.intelDrawer.addEventListener('click', (ev) => {
        if (ev.target === el.intelDrawer) closeIntelDrawer();
      });
    }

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

    // Yapılandırılmış paket filtre sorgu çubuğu (~150 ms debounce)
    el.searchInput.addEventListener('input', (ev) => {
      const rawValue = ev.target.value;
      if (queryDebounceTimer) {
        clearTimeout(queryDebounceTimer);
      }
      queryDebounceTimer = setTimeout(() => {
        queryDebounceTimer = null;
        state.searchQuery = rawValue.trim();
        const parsed = parseFilterQuery(state.searchQuery);
        state.parsedFilter = state.searchQuery ? parsed : null;
        updateQueryErrorUI(parsed.errors);
        renderPacketTable();
      }, QUERY_DEBOUNCE_MS);
    });

    // Harici özel kuralları yeniden yükle
    if (el.reloadRulesBtn) {
      el.reloadRulesBtn.addEventListener('click', reloadCustomRules);
    }

    // Bağlantı Özeti arama, sıralama ve yenileme
    if (el.flowsSearchInput) {
      el.flowsSearchInput.addEventListener('input', (ev) => {
        const val = ev.target.value;
        if (flowsSearchTimer) clearTimeout(flowsSearchTimer);
        flowsSearchTimer = setTimeout(() => {
          flowsSearchTimer = null;
          state.flowsQuery = val.trim();
          fetchFlows();
        }, 180);
      });
    }
    if (el.refreshFlowsBtn) {
      el.refreshFlowsBtn.addEventListener('click', fetchFlows);
    }
    if (el.panelFlows) {
      el.panelFlows.addEventListener('click', (ev) => {
        const sortBtn = ev.target.closest('[data-flow-sort]');
        if (!sortBtn) return;
        const nextSort = sortBtn.dataset.flowSort;
        if (nextSort && nextSort !== state.flowsSort) {
          state.flowsSort = nextSort;
          fetchFlows();
        }
      });
    }

    // Çıkarılan Dosyalar yenileme
    if (el.refreshFilesBtn) {
      el.refreshFilesBtn.addEventListener('click', fetchFiles);
    }

    // Oturum geçmişi kontrolleri
    if (el.saveHistoryBtn) {
      el.saveHistoryBtn.addEventListener('click', saveCurrentSessionHistory);
    }
    if (el.refreshHistoryBtn) {
      el.refreshHistoryBtn.addEventListener('click', loadHistorySessions);
    }
    if (el.historyListView) {
      el.historyListView.addEventListener('click', (ev) => {
        const viewBtn = ev.target.closest('.history-view-btn');
        if (viewBtn && viewBtn.dataset.sessionId) {
          viewHistorySession(viewBtn.dataset.sessionId);
          return;
        }
        const delBtn = ev.target.closest('.history-delete-btn');
        if (delBtn && delBtn.dataset.sessionId) {
          deleteHistorySession(delBtn.dataset.sessionId);
        }
      });
    }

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

    // AI sağlayıcı seçici (Gemini | Ollama)
    if (el.aiProviderSelect) {
      el.aiProviderSelect.addEventListener('change', (ev) => {
        setAIProvider(ev.target.value);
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

    // Paket inceleyici & konuşma takibi çekmecesi
    el.closeModalBtn.addEventListener('click', closePacketModal);
    el.modalCloseFooterBtn.addEventListener('click', closePacketModal);
    if (el.modalFollowStreamBtn) {
      el.modalFollowStreamBtn.addEventListener('click', openFollowStreamView);
    }
    if (el.modalStreamBackBtn) {
      el.modalStreamBackBtn.addEventListener('click', () => {
        if (state.inspectorData) {
          renderInspectorView(state.inspectorData);
        } else if (state.selectedPacket) {
          openPacketModal(state.selectedPacket);
        }
      });
    }
    if (el.timelineBytesToggle) {
      el.timelineBytesToggle.addEventListener('click', toggleTimelineBytes);
    }
    el.packetModal.addEventListener('click', (ev) => {
      if (ev.target === el.packetModal) closePacketModal();
    });
    document.addEventListener('keydown', (ev) => {
      if (ev.key !== 'Escape') return;
      if (el.exportReportMenu && !el.exportReportMenu.classList.contains('hidden')) {
        closeReportMenu();
      }
      if (el.intelDrawer && !el.intelDrawer.classList.contains('hidden')) {
        closeIntelDrawer();
      }
      if (!el.packetModal.classList.contains('hidden')) {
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
    initTimelineChart();
    updateAIModeUI();
    updateAIProviderUI();
    updateUnreadAlertsBadge();
    bindEvents();
    loadInterfaces();
    loadAIProviders();
    loadRulesStatus();
    connectWebSocket();
  }

  document.addEventListener('DOMContentLoaded', bootstrap);
})();
