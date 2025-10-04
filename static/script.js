// --- Global State ---
let currentLogsPage = 1,
  currentUrlsPage = 1,
  latencyChart = null;

// --- Theme Management ---
function initTheme() {
  const theme = localStorage.getItem('theme') || 'light';
  document.documentElement.setAttribute('data-theme', theme);
  updateThemeToggleIcon(theme);
}

function updateThemeToggleIcon(theme) {
  const icon = document.getElementById('themeToggle').querySelector('i');
  if (theme === 'dark') {
    icon.className = 'ri-moon-line';
  } else {
    icon.className = 'ri-sun-line';
  }
}

function toggleTheme() {
  const currentTheme = document.documentElement.getAttribute('data-theme');
  const newTheme = currentTheme === 'dark' ? 'light' : 'dark';
  document.documentElement.setAttribute('data-theme', newTheme);
  localStorage.setItem('theme', newTheme);
  updateThemeToggleIcon(newTheme);
  
  // Update chart theme if it exists
  if (latencyChart) {
    latencyChart.options.scales.y.grid.color = newTheme === 'dark' ? 'rgba(255, 255, 255, 0.1)' : 'rgba(0, 0, 0, 0.1)';
    latencyChart.options.scales.x.grid.color = newTheme === 'dark' ? 'rgba(255, 255, 255, 0.1)' : 'rgba(0, 0, 0, 0.1)';
    latencyChart.options.scales.y.ticks.color = newTheme === 'dark' ? '#e2e8f0' : '#2d3748';
    latencyChart.options.scales.x.ticks.color = newTheme === 'dark' ? '#e2e8f0' : '#2d3748';
    latencyChart.update();
  }
}

// Initialize theme on load
document.addEventListener('DOMContentLoaded', () => {
  initTheme();
  document.getElementById('themeToggle').addEventListener('click', toggleTheme);
});

// --- Main Functions ---
async function checkLatency(urlFromClick = null) {
  const url = urlFromClick || document.getElementById("urlInput").value;
  if (!url) {
    alert("Please enter an API URL");
    return;
  }
  const checkButton = document.getElementById("checkButton"),
    headerName = document.getElementById("headerNameInput").value,
    headerValue = document.getElementById("headerValueInput").value;
  checkButton.disabled = true;
  checkButton.classList.add("loading");
  document.getElementById("result").innerHTML = `
    <div class="placeholder">
      <i class="ri-loader-4-line" style="animation: spinner 1s linear infinite; font-size: 24px; margin-bottom: 8px;"></i>
      <p>Running check...</p>
    </div>
  `;
  try {
    const response = await fetch(`/check_api`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        api_url: url,
        header_name: headerName,
        header_value: headerValue
      })
    });
    const data = await response.json();
    renderResult(data);
    updateChart(url);
    loadLastLogs();
    loadUrlsList();
  } catch (err) {
    document.getElementById(
      "result"
    ).innerHTML = `<span style="color:red">Error: ${err}</span>`;
  } finally {
    checkButton.disabled = false;
    checkButton.classList.remove("loading");
  }
}

async function updateChart(url) {
  try {
    const response = await fetch(`/chart_data?url=${encodeURIComponent(url)}`);
    const chartData = await response.json();
    const ctx = document.getElementById("latencyChart").getContext("2d");
    if (latencyChart) latencyChart.destroy();
    latencyChart = new Chart(ctx, {
      type: "line",
      data: {
        labels: chartData.labels.map(l => new Date(l).toLocaleTimeString()),
        datasets: [
          {
            label: "Latency (ms)",
            data: chartData.data,
            borderColor: "#58A6FF",
            backgroundColor: "rgba(88, 166, 255, 0.1)",
            fill: true,
            tension: 0.4
          }
        ]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        scales: {
          y: {
            beginAtZero: true,
            ticks: { color: "#8B949E" },
            grid: { color: "#30363D" }
          },
          x: {
            ticks: { color: "#8B949E" },
            grid: { color: "#30363D" }
          }
        },
        plugins: { legend: { display: false } }
      }
    });
  } catch (error) {
    console.error("Chart update failed:", error);
  }
}

async function loadLastLogs(page = 1) {
  currentLogsPage = page;
  try {
    const response = await fetch(`/last_logs?page=${page}`);
    const data = await response.json();
    const logsDiv = document.getElementById("logs");
    if (data.logs.length === 0) {
      logsDiv.innerHTML = '<p class="placeholder">No logs yet.</p>';
      return;
    }
    logsDiv.innerHTML = data.logs
      .map(
        log => `
      <div class="log-row" data-url="${log.api_url}" data-header-name="${log.header_name ||
          ""}" data-header-value="${log.header_value || ""}">
        <span class="status-indicator status-${log.up ? "up" : "down"}"></span>
        <span class="log-url">${log.api_url}</span>
        <span class="log-time">${new Date(
          log.timestamp
        ).toLocaleTimeString()}</span>
        <span class="log-latency">${(log.total_latency_ms || 0)
          .toFixed(2)} ms</span>
      </div>
    `
      )
      .join("");
    renderPagination(
      "logs-pagination",
      data.total_pages,
      data.current_page,
      loadLastLogs
    );
  } catch (err) {
    console.error("Failed to load logs", err);
  }
}

async function loadUrlsList(page = 1) {
  currentUrlsPage = page;
  try {
    const response = await fetch(`/monitored_urls`);
    let data = await response.json();
    data = data.urls_data || [];
    const listDiv = document.getElementById("urls-list");
    if (data.length === 0) {
      listDiv.innerHTML = '<p class="placeholder">No URLs monitored yet.</p>';
      return;
    }
    listDiv.innerHTML = data
      .map(
        item => `
            <div class="url-tag" data-url="${item.api_url}" data-header-name="${item.header_name ||
          ""}" data-header-value="${item.header_value || ""}">
                <span class="status-indicator status-${item.up
                  ? "up"
                  : "down"}"></span>
                <span>${item.api_url}</span>
            </div>
        `
      )
      .join("");
  } catch (err) {
    console.error("Failed to load URLs", err);
  }
}

function renderPagination(containerId, totalPages, currentPage, callback) {
  const container = document.getElementById(containerId);
  if (totalPages <= 1) {
    container.innerHTML = "";
    return;
  }
  let buttonsHtml = Array.from(
    { length: totalPages },
    (_, i) =>
      `<button class="${i + 1 === currentPage
        ? "active"
        : ""}" onclick="${callback.name}(${i + 1})">${i + 1}</button>`
  ).join("");
  container.innerHTML = `
    <button onclick="${callback.name}(${currentPage - 1})" ${currentPage === 1
    ? "disabled"
    : ""}>Prev</button>
    ${buttonsHtml}
    <button onclick="${callback.name}(${currentPage + 1})" ${currentPage ===
  totalPages
    ? "disabled"
    : ""}>Next</button>
  `;
}

function renderResult(data) {
  const resultDiv = document.getElementById("result");
  const statusClass = data.up ? "status-up" : "status-down";
  const statusText = data.up
    ? `Up (${data.status_code})`
    : `Down (${data.status_code || "Error"})`;
  const format = ms =>
    ms === null || ms === undefined ? "0.00" : ms.toFixed(2);

  let certHtml = "";
  if (data.certificate_details && data.certificate_details.subject) {
    const cert = data.certificate_details;
    certHtml = `
            <h4>TLS Certificate</h4>
            <p><strong>Subject:</strong> ${cert.subject}</p>
            <p><strong>Issuer:</strong> ${cert.issuer}</p>
            <p><strong>Expires:</strong> ${new Date(
              cert.valid_until
            ).toLocaleDateString()}</p>
        `;
  }

  resultDiv.innerHTML = `
        <div class="result-header">
            <div>
                <span class="status-indicator ${statusClass}"></span>
                <span class="status-text">${statusText}</span>
            </div>
            <span class="url-type">${data.url_type}</span>
        </div>
        <div class="result-details">
            <h4>Latency Breakdown</h4>
            <p><strong>Total:</strong> ${format(data.total_latency_ms)} ms</p>
            <p><strong>DNS / TCP / TLS:</strong> ${format(
              data.dns_latency_ms
            )} / ${format(data.tcp_latency_ms)} / ${format(
    data.tls_latency_ms
  )} ms</p>
            <p><strong>Server / Download:</strong> ${format(
              data.server_processing_latency_ms
            )} / ${format(data.content_download_latency_ms)} ms</p>
            ${certHtml}
        </div>
        ${data.error
          ? `<p class="error-message"><strong>Error:</strong> ${data.error}</p>`
          : ""}
    `;
}

// --- Init & Event Listeners ---
document.addEventListener("DOMContentLoaded", () => {
  loadLastLogs();
  loadUrlsList();
  document.getElementById("urlInput").addEventListener("keypress", e => {
    if (e.key === "Enter") checkLatency();
  });
});

document.addEventListener("click", function(event) {
  const clickableTarget = event.target.closest(".url-tag, .log-row");
  if (clickableTarget) {
    const url = clickableTarget.dataset.url;
    const headerName = clickableTarget.dataset.headerName;
    const headerValue = clickableTarget.dataset.headerValue;
    if (url) {
      document.getElementById("urlInput").value = url;
      document.getElementById("headerNameInput").value = headerName;
      document.getElementById("headerValueInput").value = headerValue;
      checkLatency(url);
    }
  }
});
