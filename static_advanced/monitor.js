document.addEventListener("DOMContentLoaded", () => {
  // --- Element Refs ---
  const mainView = document.getElementById("mainView");
  const detailsView = document.getElementById("detailsView");
  const monitorListDiv = document.getElementById("monitorList"); // This will now correctly find the element
  const addApiModal = document.getElementById("addApiModal");
  const reportModal = document.getElementById("reportModal");
  const addApiForm = document.getElementById("addApiForm");
  const addApiBtn = document.getElementById("addApiBtn");
  const cancelBtn = document.getElementById("cancelBtn");
  const modalTitle = document.getElementById("modalTitle");
  const modalSubmitBtn = document.getElementById("modalSubmitBtn");
  const apiEditId = document.getElementById("apiEditId");
  let detailChart = null;

  // --- Utility Functions ---
  const formatLatency = (ms) =>
    ms === null || ms === undefined ? "N/A" : `${ms.toFixed(2)} ms`;

  // --- Core Functions ---
  async function fetchMonitors() {
    monitorListDiv.innerHTML = '<p class="placeholder">Loading monitors...</p>';
    try {
      // Add a cache-busting parameter to ensure fresh data
      const response = await fetch(
        `/api/advanced/monitors?_=${new Date().getTime()}`
      );
      // ✅ Robust check to prevent JSON parsing errors on 404/500 responses
      if (!response.ok) {
        throw new Error(`Server responded with status: ${response.status}`);
      }
      const monitors = await response.json();
      renderMonitorList(monitors);
    } catch (error) {
      console.error("Fetch Monitors Error:", error);
      monitorListDiv.innerHTML =
        '<p class="placeholder error">Failed to load monitors. Check server connection and API routes.</p>';
    }
  }

  async function handleFormSubmit(e) {
    e.preventDefault();
    const editId = apiEditId.value;
    const payload = {
      url: document.getElementById("apiUrl").value,
      category: document.getElementById("apiCategory").value,
      header_name: document.getElementById("apiHeaderName").value,
      header_value: document.getElementById("apiHeaderValue").value,
      check_frequency_minutes: document.getElementById("apiFrequency").value,
      notification_email: document.getElementById("apiEmail").value,
    };
    const url = editId
      ? "/api/advanced/update_monitor"
      : "/api/advanced/add_monitor";
    if (editId) payload.id = parseInt(editId, 10);

    try {
      const response = await fetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      if (!response.ok) {
        const err = await response.json();
        throw new Error(err.error || "Failed to save monitor.");
      }
      closeModal();
      fetchMonitors();
    } catch (error) {
      alert(`Error: ${error.message}`);
    }
  }

  // --- Render Functions ---
  function renderMonitorList(monitors) {
    if (!monitors || monitors.length === 0) {
      monitorListDiv.innerHTML =
        '<p class="placeholder">No APIs are being monitored. Add one to get started!</p>';
      return;
    }
    const categorized = monitors.reduce((acc, m) => {
      const category = m.category || "Uncategorized";
      if (!acc[category]) acc[category] = [];
      acc[category].push(m);
      return acc;
    }, {});

    monitorListDiv.innerHTML = Object.entries(categorized)
      .map(
        ([category, items]) => `
            <div class="category-group">
                <h3>${category}</h3>
                ${items.map(renderMonitorItem).join("")}
            </div>
        `
      )
      .join("");
  }

  function renderMonitorItem(monitor) {
    const statusClass = `status-${(
      monitor.last_status || "pending"
    ).toLowerCase()}`;
    const uptime = monitor.uptime_pct_24h;
    const latency = monitor.avg_latency_24h;

    return `
        <div class="monitor-item" data-id="${monitor.id}">
            <div class="monitor-info">
                <span class="status-indicator ${statusClass}"></span>
                <span class="monitor-url">${monitor.url}</span>
            </div>
            <div class="monitor-details">
                <span class="monitor-stat">Uptime (24h): <strong>${uptime.toFixed(
                  2
                )}%</strong></span>
                <span class="monitor-stat">Avg Latency: <strong>${latency.toFixed(
                  2
                )} ms</strong></span>
                <span class="monitor-status">${
                  monitor.last_status || "Pending"
                }</span>
            </div>
        </div>
    `;
  }

  async function showDetailsView(apiId) {
    mainView.classList.add("hidden");
    detailsView.classList.remove("hidden");
    detailsView.innerHTML = '<p class="placeholder">Loading details...</p>';

    try {
      const [monitorRes, historyRes] = await Promise.all([
        fetch(`/api/advanced/monitors?_=${new Date().getTime()}`).then((res) =>
          res.json()
        ),
        fetch(`/api/advanced/history?id=${apiId}`).then((res) => res.json()),
      ]);
      const monitor = monitorRes.find((m) => m.id === parseInt(apiId, 10));
      renderDetails(
        monitor,
        historyRes.history,
        historyRes.total_pages,
        historyRes.current_page
      );
    } catch (error) {
      console.error("Error showing details view:", error);
      detailsView.innerHTML =
        '<p class="placeholder error">Failed to load details.</p>';
    }
  }

  function renderDetails(monitor, history, totalPages, currentPage) {
    const latest = history[0] || {};
    let certCardHtml = "<p>N/A (Not an HTTPS site or check failed)</p>";
    if (latest.tls_cert_subject) {
      const expiresDate = new Date(latest.tls_cert_valid_until);
      const isExpired = expiresDate < new Date();
      certCardHtml = `
        <div class="cert-details">
            <p><strong>Subject:</strong> ${latest.tls_cert_subject}</p>
            <p><strong>Issuer:</strong> ${latest.tls_cert_issuer}</p>
            <p><strong>Expiry:</strong> <span class="${
              isExpired ? "status-down" : ""
            }">${expiresDate.toLocaleDateString()}</span></p>
        </div>`;
    }

    detailsView.innerHTML = `
        <header class="details-header">
            <div>
                <button id="backBtn" class="button-secondary">&larr; Back to List</button>
                <h2>${monitor.url}</h2>
                <p><strong>Type:</strong> ${
                  latest.url_type || "N/A"
                } | <strong>Category:</strong> ${
      monitor.category || "Uncategorized"
    }</p>
            </div>
            <div class="header-actions">
                <button class="button-secondary edit-btn" data-id="${
                  monitor.id
                }">Edit</button>
                <button class="button-secondary delete-btn" data-id="${
                  monitor.id
                }">Delete</button>
            </div>
        </header>
        <div class="details-grid">
            <div class="metric-card"><h4>Current Status</h4><p class="status-${(
              monitor.last_status || "pending"
            ).toLowerCase()}">${monitor.last_status}</p></div>
            <div class="metric-card"><h4>Avg. Latency (24h)</h4><p>${formatLatency(
              monitor.avg_latency_24h
            )}</p></div>
            <div class="metric-card"><h4>Uptime (24h)</h4><p>${monitor.uptime_pct_24h.toFixed(
              2
            )} %</p></div>
            <div class="metric-card large-card">
                <h4>Certificate</h4>
                ${certCardHtml}
            </div>
        </div>
        <h3>Latency History</h3>
        <div class="chart-container-large"><canvas id="detailLatencyChart"></canvas></div>
        <h3>Check History</h3>
        <table class="history-log-table">
            <thead><tr><th>Timestamp</th><th>Status</th><th>Latency</th><th>Details</th></tr></thead>
            <tbody id="historyLogBody"></tbody>
        </table>
        <div id="historyPagination" class="pagination-controls"></div>
    `;
    renderHistoryChart(history);
    renderHistoryTable(history);
    renderPagination(monitor.id, totalPages, currentPage);
  }

  function renderHistoryTable(history) {
    const tableBody = document.getElementById("historyLogBody");
    if (!history || history.length === 0) {
      tableBody.innerHTML =
        '<tr><td colspan="4" class="placeholder">No history yet.</td></tr>';
      return;
    }
    tableBody.innerHTML = history
      .map(
        (h) => `
            <tr>
                <td>${new Date(h.timestamp).toLocaleString()}</td>
                <td><span class="status-indicator status-${
                  h.is_up ? "up" : "down"
                }"></span> ${h.status_code || "ERR"}</td>
                <td>${
                  h.total_latency_ms
                    ? `${h.total_latency_ms.toFixed(2)} ms`
                    : "N/A"
                }</td>
                <td><button class="report-btn" data-log-id="${
                  h.id
                }">View Full Report</button></td>
            </tr>
        `
      )
      .join("");
  }

  function renderPagination(apiId, totalPages, currentPage) {
    const controls = document.getElementById("historyPagination");
    if (totalPages <= 1) {
      controls.innerHTML = "";
      return;
    }
    let buttons = Array.from(
      { length: totalPages },
      (_, i) =>
        `<button data-page="${i + 1}" class="${
          i + 1 === currentPage ? "active" : ""
        }">${i + 1}</button>`
    ).join("");
    controls.innerHTML = `
            <button data-page="${currentPage - 1}" ${
      currentPage === 1 ? "disabled" : ""
    }>Prev</button>
            ${buttons}
            <button data-page="${currentPage + 1}" ${
      currentPage === totalPages ? "disabled" : ""
    }>Next</button>
        `;
    controls
      .querySelectorAll("button")
      .forEach((btn) =>
        btn.addEventListener("click", () =>
          fetchHistoryPage(apiId, btn.dataset.page)
        )
      );
  }

  async function fetchHistoryPage(apiId, page) {
    try {
      const response = await fetch(
        `/api/advanced/history?id=${apiId}&page=${page}`
      );
      const data = await response.json();
      renderHistoryTable(data.history);
      renderPagination(apiId, data.total_pages, data.current_page);
    } catch (error) {
      console.error("Failed to fetch history page:", error);
    }
  }

  async function showReport(logId) {
    try {
      const response = await fetch(`/api/advanced/log_details/${logId}`);
      if (!response.ok) throw new Error("Log not found.");
      const log = await response.json();

      let certHtml = `<div class="report-section"><h4>TLS Certificate</h4><p>No certificate information available (not an HTTPS URL or check failed).</p></div>`;
      if (log.tls_cert_subject) {
        certHtml = `
          <div class="report-section">
              <h4>TLS Certificate</h4>
              <p><strong><span class="emoji">🔐</span> Cipher:</strong> ${
                log.tls_cipher || "N/A"
              }</p>
              <p><strong><span class="emoji">📌</span> Subject:</strong> ${
                log.tls_cert_subject
              }</p>
              <p><strong><span class="emoji">📌</span> Issuer:</strong> ${
                log.tls_cert_issuer
              }</p>
              <p><strong><span class="emoji">🌐</span> SANs:</strong> ${
                log.tls_cert_sans || "None"
              }</p>
              <p><strong><span class="emoji">⏳</span> Valid From:</strong> ${new Date(
                log.tls_cert_valid_from
              ).toLocaleString()}</p>
              <p><strong><span class="emoji">⏳</span> Valid Until:</strong> ${new Date(
                log.tls_cert_valid_until
              ).toLocaleString()}</p>
          </div>
        `;
      }

      document.getElementById("reportModalContent").innerHTML = `
        <button id="closeReportBtn" class="modal-close-btn">&times;</button>
        <h3>Full Status Report</h3>
        <p class="report-meta"><strong>URL Type:</strong> ${
          log.url_type
        } | <strong>Checked on:</strong> ${new Date(
        log.timestamp
      ).toLocaleString()}</p>
        <div class="report-grid">
            <div class="report-section">
                <h4>Status</h4>
                <p><span class="status-indicator status-${
                  log.is_up ? "up" : "down"
                }"></span> ${log.status_code || "ERR"}</p>
                ${
                  log.error_message
                    ? `<p><strong>Error:</strong> ${log.error_message}</p>`
                    : ""
                }
                <h4>Latency Breakdown</h4>
                <ul>
                    <li><strong>Total:</strong> ${formatLatency(
                      log.total_latency_ms
                    )}</li>
                    <li><strong>DNS / TCP / TLS:</strong> ${formatLatency(
                      log.dns_latency_ms
                    )} / ${formatLatency(
        log.tcp_latency_ms
      )} / ${formatLatency(log.tls_latency_ms)}</li>
                    <li><strong>Server / Download:</strong> ${formatLatency(
                      log.server_processing_latency_ms
                    )} / ${formatLatency(log.content_download_latency_ms)}</li>
                </ul>
            </div>
            ${certHtml}
        </div>
      `;
      reportModal.classList.remove("hidden");
    } catch (error) {
      alert(`Error: ${error.message}`);
    }
  }

  function renderHistoryChart(history) {
    const ctx = document.getElementById("detailLatencyChart").getContext("2d");
    const reversedHistory = [...history].reverse();
    if (detailChart) detailChart.destroy();
    detailChart = new Chart(ctx, {
      type: "line",
      data: {
        labels: reversedHistory.map((h) =>
          new Date(h.timestamp).toLocaleTimeString()
        ),
        datasets: [
          {
            label: "Latency (ms)",
            data: reversedHistory.map((h) => h.total_latency_ms || 0),
            borderColor: "#58A6FF",
            backgroundColor: "rgba(88, 166, 255, 0.1)",
            fill: true,
            tension: 0.4,
            pointRadius: reversedHistory.map((h) => (h.is_up ? 3 : 5)),
            pointBackgroundColor: reversedHistory.map((h) =>
              h.is_up ? "#238636" : "#DA3633"
            ),
            pointBorderColor: "#0D1117",
            pointHoverRadius: 7,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        scales: {
          y: {
            beginAtZero: true,
            ticks: { color: "#8B949E", font: { weight: "600" } },
            grid: { color: "#30363D" },
          },
          x: {
            ticks: { color: "#8B949E", font: { weight: "600" } },
            grid: { color: "#30363D" },
          },
        },
        plugins: {
          legend: { display: false },
          tooltip: {
            backgroundColor: "#161B22",
            titleFont: { size: 14, weight: "bold" },
            bodyFont: { size: 12 },
            padding: 10,
            cornerRadius: 6,
          },
        },
      },
    });
  }

  // --- Modal Controls ---
  function openModal(monitor = null) {
    addApiForm.reset();
    if (monitor) {
      modalTitle.textContent = "Edit Monitor";
      modalSubmitBtn.textContent = "Save Changes";
      apiEditId.value = monitor.id;
      document.getElementById("apiUrl").value = monitor.url;
      document.getElementById("apiCategory").value = monitor.category || "";
      document.getElementById("apiHeaderName").value = monitor.header_name || "";
      document.getElementById("apiHeaderValue").value = monitor.header_value || "";
      document.getElementById("apiFrequency").value = monitor.check_frequency_minutes;
      document.getElementById("apiEmail").value = monitor.notification_email || "";
    } else {
      modalTitle.textContent = "Add New Monitor";
      modalSubmitBtn.textContent = "Add Monitor";
      apiEditId.value = "";
    }
    addApiModal.classList.remove("hidden");
  }

  function closeModal() {
    addApiModal.classList.add("hidden");
  }

  function closeReportModal() {
    reportModal.classList.add("hidden");
  }

  // --- Event Listeners ---
  addApiBtn.addEventListener("click", () => openModal());
  cancelBtn.addEventListener("click", closeModal);
  addApiModal.addEventListener("click", (e) => e.target === addApiModal && closeModal());
  reportModal.addEventListener("click", (e) => e.target === reportModal && closeReportModal());
  addApiForm.addEventListener("submit", handleFormSubmit);

  monitorListDiv.addEventListener("click", (e) => {
    const item = e.target.closest(".monitor-item");
    if (item) {
      showDetailsView(item.dataset.id);
    }
  });

  detailsView.addEventListener("click", async (e) => {
    const backBtn = e.target.closest("#backBtn");
    const editBtn = e.target.closest(".edit-btn");
    const deleteBtn = e.target.closest(".delete-btn");
    const reportBtn = e.target.closest(".report-btn");

    if (backBtn) {
      detailsView.classList.add("hidden");
      mainView.classList.remove("hidden");
      fetchMonitors();
    } else if (editBtn) {
        const apiId = parseInt(editBtn.dataset.id, 10);
        const res = await fetch(`/api/advanced/monitors?_=${new Date().getTime()}`);
        const monitors = await res.json();
        const monitorToEdit = monitors.find(m => m.id === apiId);
        openModal(monitorToEdit);
    } else if (deleteBtn) {
      const apiId = parseInt(deleteBtn.dataset.id, 10);
      if (confirm("Are you sure you want to delete this monitor? This action cannot be undone.")) {
        await fetch("/api/advanced/delete_monitor", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ id: apiId }),
        });
        detailsView.classList.add("hidden");
        mainView.classList.remove("hidden");
        fetchMonitors();
      }
    } else if (reportBtn) {
      showReport(parseInt(reportBtn.dataset.logId, 10));
    }
  });

  document.body.addEventListener("click", (e) => {
    if (e.target.id === "closeReportBtn") {
      closeReportModal();
    }
  });

  // --- Initial Load ---
  fetchMonitors();
});