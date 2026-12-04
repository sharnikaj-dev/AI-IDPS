(function () {
  "use strict";

  const page = document.body.dataset.page || "";
  const sidebar = document.getElementById("sidebar");
  const menuToggle = document.getElementById("menuToggle");
  const globalStatus = document.getElementById("globalMonitorStatus");
  const csrfToken = document.querySelector('meta[name="csrf-token"]')?.content || "";

  if (menuToggle && sidebar) {
    menuToggle.addEventListener("click", () => {
      sidebar.classList.toggle("open");
    });
  }

  function escapeHtml(text) {
    const div = document.createElement("div");
    div.textContent = text == null ? "" : String(text);
    return div.innerHTML;
  }

  function showFeedback(element, message, isError) {
    if (!element) return;
    element.textContent = message || "";
    element.className = `alert-banner ${isError ? "alert-error" : "alert-success"}`;
    element.classList.remove("hidden");
  }

  function hideFeedback(element) {
    if (!element) return;
    element.textContent = "";
    element.classList.add("hidden");
  }

  function setLoading(element, loading) {
    if (!element) return;
    element.classList.toggle("hidden", !loading);
  }

  function setBusy(button, busy, busyLabel) {
    if (!button) return;
    if (busy) {
      if (!button.dataset.originalLabel) button.dataset.originalLabel = button.textContent;
      button.textContent = busyLabel || "Working…";
      button.disabled = true;
      button.classList.add("is-busy");
    } else {
      if (button.dataset.originalLabel) button.textContent = button.dataset.originalLabel;
      button.disabled = false;
      button.classList.remove("is-busy");
    }
  }

  function requestHeaders(withJson) {
    const headers = {};
    if (withJson) headers["Content-Type"] = "application/json";
    if (csrfToken) headers["X-CSRF-Token"] = csrfToken;
    return headers;
  }

  async function apiFetch(url, options) {
    const config = options || {};
    const body = config.body;
    const response = await fetch(url, {
      method: config.method || "GET",
      headers: {
        ...requestHeaders(Boolean(config.json)),
        ...(config.headers || {}),
      },
      body: body,
      credentials: "same-origin",
    });
    let data = null;
    try {
      data = await response.json();
    } catch (_) {
      data = null;
    }
    if (!response.ok) {
      const message = data && (data.error || data.message);
      throw new Error(message || `Request failed (HTTP ${response.status})`);
    }
    return data;
  }

  function apiPost(url, payload) {
    const hasBody = payload !== undefined;
    return apiFetch(url, {
      method: "POST",
      json: hasBody,
      body: hasBody ? JSON.stringify(payload) : undefined,
    });
  }

  function severityBadge(severity) {
    if (severity === "HIGH") return '<span class="badge badge-danger">HIGH</span>';
    if (severity === "MEDIUM") return '<span class="badge badge-warning">MEDIUM</span>';
    return '<span class="badge badge-info">LOW</span>';
  }

  function actionBadge(action) {
    if (action === "Blocked") return '<span class="badge badge-danger">Blocked</span>';
    if (action === "Rate-limited") return '<span class="badge badge-warning">Rate-limited</span>';
    return '<span class="badge badge-success">Logged</span>';
  }

  function predictionBadge(prediction) {
    if (prediction === "Normal") return '<span class="badge badge-success">Normal</span>';
    return `<span class="badge badge-danger">${escapeHtml(prediction)}</span>`;
  }

  function updateGlobalStatus(running) {
    if (!globalStatus) return;
    globalStatus.textContent = running ? "Monitoring Active" : "Stopped";
    globalStatus.className = `status-pill ${running ? "status-running" : "status-stopped"}`;
  }

  async function startReplay(options) {
    const data = await apiPost("/api/start", options || {});
    updateGlobalStatus(true);
    return data;
  }

  async function stopReplay() {
    const data = await apiPost("/api/stop");
    updateGlobalStatus(false);
    return data;
  }

  function chartFallback(canvas) {
    const box = canvas && canvas.parentElement;
    if (box && !box.querySelector(".chart-fallback")) {
      const note = document.createElement("div");
      note.className = "chart-fallback";
      note.textContent = "Chart library unavailable. The numeric tables below still show the latest data.";
      box.appendChild(note);
    }
    return null;
  }

  function buildChart(canvas, config) {
    if (!canvas) return null;
    if (typeof Chart === "undefined") return chartFallback(canvas);
    return new Chart(canvas.getContext("2d"), config);
  }

  // ---------------- Start Monitoring Page ----------------
  if (page === "monitor") {
    const startBtn = document.getElementById("startMonitorBtn");
    const stopBtn = document.getElementById("stopMonitorBtn");
    const feedback = document.getElementById("monitorFeedback");
    const progressText = document.getElementById("monitorProgressText");
    const progressBar = document.getElementById("monitorProgressBar");

    function updateProgress(position, total) {
      if (progressText) progressText.textContent = `${position} / ${total}`;
      if (progressBar) progressBar.style.width = `${total ? (position / total) * 100 : 0}%`;
    }

    if (startBtn) {
      startBtn.addEventListener("click", async () => {
        setBusy(startBtn, true, "Starting…");
        hideFeedback(feedback);
        try {
          const payload = {
            speed_ms: Number(document.getElementById("speedMs").value || 1000),
            batch_size: Number(document.getElementById("batchSize").value || 5),
            block_threshold: Number(document.getElementById("blockThreshold").value || 0.9),
            limit_threshold: Number(document.getElementById("limitThreshold").value || 0.6),
            reset: Boolean(document.getElementById("resetReplay").checked),
          };
          const data = await startReplay(payload);
          showFeedback(
            feedback,
            `Monitoring started (${data.total} records queued at ${data.speed_ms} ms interval).`,
            false
          );
          updateProgress(data.pos, data.total);
        } catch (error) {
          showFeedback(feedback, error.message, true);
        } finally {
          setBusy(startBtn, false);
        }
      });
    }

    if (stopBtn) {
      stopBtn.addEventListener("click", async () => {
        setBusy(stopBtn, true, "Stopping…");
        try {
          const data = await stopReplay();
          showFeedback(feedback, `Monitoring stopped at record ${data.pos} / ${data.total}.`, false);
        } catch (error) {
          showFeedback(feedback, error.message, true);
        } finally {
          setBusy(stopBtn, false);
        }
      });
    }
  }

  // ---------------- Dashboard Page ----------------
  let timelineChart = null;
  let attackChart = null;
  let dashboardPollInterval = 1200;
  let dashboardPollHandle = null;

  function initDashboardCharts() {
    timelineChart = buildChart(document.getElementById("trafficTimelineChart"), {
      type: "line",
      data: {
        labels: [],
        datasets: [
          {
            label: "Normal",
            data: [],
            borderColor: "#16a34a",
            backgroundColor: "rgba(134, 239, 172, 0.35)",
            tension: 0.3,
            fill: true,
          },
          {
            label: "Attack",
            data: [],
            borderColor: "#e11d48",
            backgroundColor: "rgba(253, 164, 175, 0.38)",
            tension: 0.3,
            fill: true,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { labels: { color: "#334155" } } },
        scales: {
          x: { ticks: { color: "#94a3b8" }, grid: { color: "rgba(148,163,184,0.1)" } },
          y: {
            beginAtZero: true,
            ticks: { color: "#94a3b8", precision: 0 },
            grid: { color: "rgba(148,163,184,0.1)" },
          },
        },
      },
    });

    attackChart = buildChart(document.getElementById("attackTypeChart"), {
      type: "bar",
      data: {
        labels: ["DoS", "Probe", "R2L", "U2R"],
        datasets: [
          {
            label: "Detected Threats",
            data: [0, 0, 0, 0],
            backgroundColor: ["#fda4af", "#fcd34d", "#93c5fd", "#d8b4fe"],
            borderColor: ["#e11d48", "#d97706", "#2563eb", "#9333ea"],
            borderWidth: 1,
            borderRadius: 6,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: {
          x: { ticks: { color: "#94a3b8" }, grid: { display: false } },
          y: {
            beginAtZero: true,
            ticks: { color: "#94a3b8", precision: 0 },
            grid: { color: "rgba(148,163,184,0.1)" },
          },
        },
      },
    });
  }

  async function refreshDashboard() {
    const loading = document.getElementById("dashLoading");
    setLoading(loading, true);
    try {
      const stats = await apiFetch("/api/stats");
      updateGlobalStatus(stats.running);
      if (stats.speed_ms) dashboardPollInterval = stats.speed_ms;

      const setText = (id, value) => {
        const element = document.getElementById(id);
        if (element) element.textContent = value;
      };
      setText("kpiFlows", Number(stats.flows_analysed).toLocaleString());
      setText("kpiThreats", Number(stats.threats_detected).toLocaleString());
      setText("kpiBlocked", Number(stats.blocked_ips).toLocaleString());
      setText("kpiAccuracy", `${stats.model_accuracy}%`);
      setText("dashProgressInfo", `Processed: ${stats.position} / ${stats.total}`);

      if (timelineChart && stats.timeline) {
        timelineChart.data.labels = stats.timeline.labels;
        timelineChart.data.datasets[0].data = stats.timeline.normal;
        timelineChart.data.datasets[1].data = stats.timeline.attack;
        timelineChart.update("none");
      }
      if (attackChart && stats.attack_counts) {
        attackChart.data.datasets[0].data = [
          stats.attack_counts.DoS || 0,
          stats.attack_counts.Probe || 0,
          stats.attack_counts.R2L || 0,
          stats.attack_counts.U2R || 0,
        ];
        attackChart.update("none");
      }

      const tbody = document.getElementById("dashRecentAlerts");
      if (tbody) {
        if (!stats.recent_alerts || stats.recent_alerts.length === 0) {
          tbody.innerHTML =
            '<tr><td colspan="8" class="empty-cell">No alerts recorded yet. Start monitoring to analyse traffic.</td></tr>';
        } else {
          tbody.innerHTML = stats.recent_alerts
            .map(
              (alert) => `
              <tr>
                <td class="mono">A-${1000 + alert.alert_id}</td>
                <td>${escapeHtml(alert.alert_time)}</td>
                <td class="mono">${escapeHtml(alert.src_ip)}</td>
                <td>${escapeHtml(alert.service)}</td>
                <td><span class="badge badge-info">${escapeHtml(alert.attack_type)}</span></td>
                <td>${(Number(alert.confidence) * 100).toFixed(1)}%</td>
                <td>${severityBadge(alert.severity)}</td>
                <td>${actionBadge(alert.action_taken)}</td>
              </tr>`
            )
            .join("");
        }
      }
      return stats;
    } finally {
      setLoading(loading, false);
    }
  }

  if (page === "dashboard") {
    const feedback = document.getElementById("dashFeedback");
    initDashboardCharts();
    refreshDashboard().catch((error) => showFeedback(feedback, error.message, true));

    const startBtn = document.getElementById("dashStartBtn");
    const stopBtn = document.getElementById("dashStopBtn");

    if (startBtn) {
      startBtn.addEventListener("click", async () => {
        setBusy(startBtn, true, "Starting…");
        hideFeedback(feedback);
        try {
          await startReplay();
          await refreshDashboard();
          showFeedback(feedback, "Traffic replay started.", false);
        } catch (error) {
          showFeedback(feedback, error.message, true);
        } finally {
          setBusy(startBtn, false);
        }
      });
    }
    if (stopBtn) {
      stopBtn.addEventListener("click", async () => {
        setBusy(stopBtn, true, "Stopping…");
        try {
          await stopReplay();
          await refreshDashboard();
          showFeedback(feedback, "Traffic replay stopped.", false);
        } catch (error) {
          showFeedback(feedback, error.message, true);
        } finally {
          setBusy(stopBtn, false);
        }
      });
    }

    async function dashboardTick() {
      try {
        const next = await apiFetch("/api/next");
        if (next.speed_ms) dashboardPollInterval = next.speed_ms;
        await refreshDashboard();
      } catch (error) {
        showFeedback(feedback, error.message, true);
        dashboardPollInterval = 3000;
      }
      dashboardPollHandle = setTimeout(dashboardTick, dashboardPollInterval);
    }
    dashboardPollHandle = setTimeout(dashboardTick, dashboardPollInterval);
    window.addEventListener("beforeunload", () => clearTimeout(dashboardPollHandle));
  }

  // ---------------- Live Monitor Page ----------------
  function prependLiveRow(tbody, result) {
    const emptyRow = document.getElementById("liveEmptyRow");
    if (emptyRow) emptyRow.remove();

    const tr = document.createElement("tr");
    tr.innerHTML = `
      <td>${escapeHtml(result.time)}</td>
      <td class="mono">${escapeHtml(result.src_ip)}</td>
      <td class="mono">${escapeHtml(result.dst_ip)}</td>
      <td>${escapeHtml(result.protocol)}</td>
      <td>${escapeHtml(result.service)}</td>
      <td>${predictionBadge(result.prediction)}</td>
      <td>${Number(result.confidence).toFixed(1)}%</td>
      <td>${actionBadge(result.action)}</td>
    `;
    tbody.prepend(tr);
    while (tbody.rows.length > 25) tbody.deleteRow(-1);
  }

  if (page === "live") {
    const tbody = document.getElementById("liveBody");
    const counter = document.getElementById("liveCounter");
    const startBtn = document.getElementById("liveStartBtn");
    const stopBtn = document.getElementById("liveStopBtn");
    const feedback = document.getElementById("liveFeedback");
    let livePollInterval = 1000;
    let livePollHandle = null;

    if (startBtn) {
      startBtn.addEventListener("click", async () => {
        setBusy(startBtn, true, "Starting…");
        hideFeedback(feedback);
        try {
          const data = await startReplay();
          livePollInterval = data.speed_ms || livePollInterval;
          showFeedback(feedback, "Live replay started.", false);
        } catch (error) {
          showFeedback(feedback, error.message, true);
        } finally {
          setBusy(startBtn, false);
        }
      });
    }
    if (stopBtn) {
      stopBtn.addEventListener("click", async () => {
        setBusy(stopBtn, true, "Stopping…");
        try {
          await stopReplay();
          showFeedback(feedback, "Live replay stopped.", false);
        } catch (error) {
          showFeedback(feedback, error.message, true);
        } finally {
          setBusy(stopBtn, false);
        }
      });
    }

    async function liveTick() {
      try {
        const data = await apiFetch("/api/next");
        updateGlobalStatus(data.running);
        if (data.speed_ms) livePollInterval = data.speed_ms;
        if (counter && data.total) {
          counter.textContent = `Processed: ${data.position} / ${data.total}`;
        }
        if (tbody && data.results && data.results.length > 0) {
          data.results.forEach((result) => prependLiveRow(tbody, result));
        }
      } catch (error) {
        showFeedback(feedback, error.message, true);
        livePollInterval = 3000;
      }
      livePollHandle = setTimeout(liveTick, livePollInterval);
    }
    livePollHandle = setTimeout(liveTick, livePollInterval);
    window.addEventListener("beforeunload", () => clearTimeout(livePollHandle));
  }

  // ---------------- Alerts Page ----------------
  if (page === "alerts") {
    let currentSeverity = "ALL";
    const filterGroup = document.getElementById("severityFilterGroup");
    const tbody = document.getElementById("alertsTableBody");
    const feedback = document.getElementById("alertsFeedback");

    async function loadAlerts(severity) {
      try {
        const data = await apiFetch(`/api/alerts?severity=${encodeURIComponent(severity)}`);
        hideFeedback(feedback);
        if (!data.alerts || data.alerts.length === 0) {
          tbody.innerHTML =
            '<tr><td colspan="8" class="empty-cell">No alerts found for this filter.</td></tr>';
          return;
        }
        tbody.innerHTML = data.alerts
          .map(
            (alert) => `
            <tr>
              <td class="mono">A-${1000 + alert.alert_id}</td>
              <td>${escapeHtml(alert.alert_time)}</td>
              <td class="mono">${escapeHtml(alert.src_ip)}</td>
              <td>${escapeHtml(alert.protocol)} / ${escapeHtml(alert.service)}</td>
              <td><span class="badge badge-info">${escapeHtml(alert.attack_type)}</span></td>
              <td>${(Number(alert.confidence) * 100).toFixed(1)}%</td>
              <td>${severityBadge(alert.severity)}</td>
              <td>${actionBadge(alert.action_taken)}</td>
            </tr>`
          )
          .join("");
      } catch (error) {
        showFeedback(feedback, error.message, true);
      }
    }

    if (filterGroup) {
      filterGroup.addEventListener("click", (event) => {
        const button = event.target.closest("button[data-severity]");
        if (!button) return;
        currentSeverity = button.dataset.severity;
        filterGroup.querySelectorAll("button").forEach((item) => {
          item.className = `btn btn-sm ${item === button ? "btn-primary" : "btn-outline"}`;
        });
        loadAlerts(currentSeverity);
      });
    }
    setInterval(() => loadAlerts(currentSeverity), 3000);
  }

  // ---------------- Blocked IPs Page ----------------
  if (page === "blocked") {
    const tbody = document.getElementById("blockedTableBody");
    const refreshBtn = document.getElementById("refreshBlockedBtn");
    const feedback = document.getElementById("blockedFeedback");

    async function loadBlocked() {
      try {
        const data = await apiFetch("/api/blocked");
        hideFeedback(feedback);
        if (!data.blocked || data.blocked.length === 0) {
          tbody.innerHTML =
            '<tr><td colspan="6" class="empty-cell">No IP addresses have been blocked yet.</td></tr>';
          return;
        }
        tbody.innerHTML = data.blocked
          .map((item) => {
            const isBlocked = item.status === "Blocked";
            return `
              <tr data-block-id="${item.block_id}">
                <td class="mono">B-${item.block_id}</td>
                <td class="mono">${escapeHtml(item.ip_address)}</td>
                <td><span class="badge badge-info">${escapeHtml(item.reason)}</span></td>
                <td>${escapeHtml(item.blocked_at)}</td>
                <td><span class="badge ${isBlocked ? "badge-danger" : "badge-success"}">${escapeHtml(item.status)}</span></td>
                <td>
                  ${
                    isBlocked
                      ? `<button type="button" class="btn btn-outline btn-sm unblock-btn" data-id="${item.block_id}">Unblock</button>`
                      : `<button type="button" class="btn btn-danger btn-sm reblock-btn" data-id="${item.block_id}">Re-block</button>`
                  }
                </td>
              </tr>`;
          })
          .join("");
      } catch (error) {
        showFeedback(feedback, error.message, true);
      }
    }

    if (tbody) {
      tbody.addEventListener("click", async (event) => {
        const unblockBtn = event.target.closest(".unblock-btn");
        const reblockBtn = event.target.closest(".reblock-btn");
        if (!unblockBtn && !reblockBtn) return;
        const button = unblockBtn || reblockBtn;
        setBusy(button, true);
        try {
          const endpoint = unblockBtn ? "unblock" : "reblock";
          const data = await apiPost(`/api/${endpoint}/${button.dataset.id}`);
          showFeedback(feedback, `Block ID ${data.block_id} is now ${data.status}.`, false);
          await loadBlocked();
        } catch (error) {
          showFeedback(feedback, error.message, true);
        } finally {
          await loadBlocked();
        }
      });
    }

    if (refreshBtn) {
      refreshBtn.addEventListener("click", () => {
        setBusy(refreshBtn, true, "Refreshing…");
        loadBlocked().finally(() => setBusy(refreshBtn, false));
      });
      loadBlocked();
    }
  }

  // ---------------- Reports Page ----------------
  if (page === "reports") {
    const form = document.getElementById("reportFilterForm");
    const startInput = document.getElementById("reportStart");
    const endInput = document.getElementById("reportEnd");
    const csvLink = document.getElementById("downloadCsvBtn");
    const tbody = document.getElementById("reportTableBody");
    const feedback = document.getElementById("reportFeedback");
    const loading = document.getElementById("reportLoading");

    async function loadReport() {
      const start = startInput ? startInput.value : "";
      const end = endInput ? endInput.value : "";
      if (!start || !end) {
        showFeedback(feedback, "Select both a start date and an end date.", true);
        return;
      }
      if (csvLink) {
        csvLink.href = `/api/report/csv?start=${encodeURIComponent(start)}&end=${encodeURIComponent(end)}`;
      }
      setLoading(loading, true);
      hideFeedback(feedback);
      try {
        const report = await apiFetch(
          `/api/report?start=${encodeURIComponent(start)}&end=${encodeURIComponent(end)}`
        );
        const setText = (id, value) => {
          const element = document.getElementById(id);
          if (element) element.textContent = value;
        };
        setText("repFlows", Number(report.total_flows).toLocaleString());
        setText("repThreats", Number(report.total_threats).toLocaleString());
        setText("repBlocked", Number(report.total_blocked).toLocaleString());
        setText("repLimitedLogged", `${report.total_rate_limited} / ${report.total_logged}`);
        tbody.innerHTML = report.breakdown
          .map(
            (row) => `
              <tr>
                <td><strong>${escapeHtml(row.attack_type)}</strong></td>
                <td>${row.detected}</td>
                <td><span class="badge badge-danger">${row.blocked}</span></td>
                <td><span class="badge badge-warning">${row.rate_limited}</span></td>
                <td><span class="badge badge-success">${row.logged}</span></td>
              </tr>`
          )
          .join("");
      } catch (error) {
        showFeedback(feedback, error.message, true);
      } finally {
        setLoading(loading, false);
      }
    }

    if (form) {
      form.addEventListener("submit", (event) => {
        event.preventDefault();
        loadReport();
      });
    }
    loadReport();
  }

  // Sync topbar status pill once on page load; silence network errors here.
  if (globalStatus) {
    apiFetch("/api/stats")
      .then((stats) => updateGlobalStatus(stats.running))
      .catch(() => {});
  }
})();
