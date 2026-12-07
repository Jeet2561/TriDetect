const $ = (id) => document.getElementById(id);

const PLOT_LAYOUT = {
  paper_bgcolor: "rgba(0,0,0,0)",
  plot_bgcolor: "rgba(0,0,0,0)",
  font: { color: "#cfc4e6", family: "Inter, system-ui, sans-serif", size: 12 },
  margin: { l: 56, r: 18, t: 18, b: 48 },
  height: 310,
};

const PLOT_CONFIG = { displayModeBar: false, responsive: true };

function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function isNumber(value) {
  return Number.isFinite(Number(value)) && value !== null && value !== "";
}

function percent(value, digits = 2) {
  if (!isNumber(value)) return "n/a";
  return `${(Number(value) * 100).toFixed(digits)}%`;
}

function fixed(value, digits = 4) {
  if (!isNumber(value)) return "n/a";
  return Number(value).toFixed(digits);
}

function setStatus(prefix, message, kind = "") {
  const box = $(`${prefix}-status`);
  box.hidden = !message;
  box.className = `status ${kind}`.trim();
  box.textContent = message;
}

function setBusy(button, busy, label) {
  if (!button) return;
  if (busy) {
    button.dataset.label = button.textContent;
    button.textContent = label || "Working…";
    button.disabled = true;
  } else {
    button.textContent = button.dataset.label || button.textContent;
    button.disabled = false;
  }
}

async function request(url, options = {}) {
  const response = await fetch(url, options);
  const text = await response.text();
  let payload;
  try {
    payload = text ? JSON.parse(text) : {};
  } catch {
    payload = { error: text };
  }
  if (!response.ok) {
    const detail = payload.error || payload.detail || `Request failed (${response.status})`;
    throw new Error(typeof detail === "string" ? detail : JSON.stringify(detail));
  }
  return payload;
}

function metricCard(label, value, className = "") {
  return `<div class="metric ${className}"><span>${escapeHtml(label)}</span><strong>${escapeHtml(value)}</strong></div>`;
}

function badge(value, kind) {
  return `<span class="badge ${kind}">${escapeHtml(value)}</span>`;
}

function renderMetricGrid(target, metrics, extra = []) {
  const cells = [...extra];
  if (metrics) {
    cells.push(
      metricCard("Accuracy", percent(metrics.accuracy), "accent"),
      metricCard("Precision", percent(metrics.precision)),
      metricCard("Recall", percent(metrics.recall)),
      metricCard("F1", percent(metrics.f1)),
      metricCard("ROC-AUC", fixed(metrics.roc_auc)),
      metricCard("Test rows", Number(metrics.test_rows || 0).toLocaleString(), "safe")
    );
  }
  target.innerHTML = cells.join("");
}

function renderFeatureChart(target, features) {
  if (!window.Plotly) return;
  const entries = Object.entries(features || {}).slice(0, 10).reverse();
  if (!entries.length) {
    target.innerHTML = `<p class="muted">No feature importances returned.</p>`;
    return;
  }
  Plotly.newPlot(
    target,
    [
      {
        type: "bar",
        orientation: "h",
        x: entries.map(([, value]) => value),
        y: entries.map(([name]) => name),
        marker: { color: "#a78bfa" },
        hovertemplate: "%{y}: %{x:.4f}<extra></extra>",
      },
    ],
    {
      ...PLOT_LAYOUT,
      margin: { l: 160, r: 18, t: 18, b: 44 },
      xaxis: { title: "Importance" },
    },
    PLOT_CONFIG
  );
}

function renderProbabilityChart(target, series, xTitle) {
  if (!window.Plotly) return;
  if (!series || !series.length) {
    target.innerHTML = `<p class="muted">No probability values returned.</p>`;
    return;
  }
  Plotly.newPlot(
    target,
    [
      {
        type: "histogram",
        x: series,
        nbinsx: 25,
        marker: { color: "#34d399" },
        hovertemplate: "%{x:.2f}: %{y} rows<extra></extra>",
      },
    ],
    {
      ...PLOT_LAYOUT,
      xaxis: { title: xTitle, range: [0, 1] },
      yaxis: { title: "Rows" },
      shapes: [
        {
          type: "line",
          x0: 0.5,
          x1: 0.5,
          y0: 0,
          y1: 1,
          yref: "paper",
          line: { color: "#fb7185", dash: "dash", width: 2 },
        },
      ],
    },
    PLOT_CONFIG
  );
}

function verdictBlock({ label, headline, className, meta }) {
  return `<div>
      <div class="label">${escapeHtml(label)}</div>
      <div class="headline ${className}">${escapeHtml(headline)}</div>
    </div>
    <div class="meta">${meta}</div>`;
}

function renderPe(data) {
  const malicious = data.prediction === "Malicious";
  $("pe-verdict").innerHTML = verdictBlock({
    label: "Verdict",
    headline: data.prediction || "Unknown",
    className: malicious ? "danger" : "safe",
    meta: `Malicious probability <b>${percent(data.probability_malicious)}</b><br />${
      data.actual ? `Actual label: ${escapeHtml(data.actual)}` : "Held-out sample or upload"
    }`,
  });

  renderMetricGrid($("pe-metrics"), data.metrics);
  renderFeatureChart($("pe-features"), data.top_features);

  const report = [
    ["Model", data.model || "Random Forest"],
    ["Malicious probability", percent(data.probability_malicious)],
    ["Benign probability", percent(data.probability_benign)],
    ["Missing features", (data.missing_features || []).length || "0"],
  ];
  $("pe-report").innerHTML = report
    .map(([key, value]) => `<div class="row"><span>${key}</span><b>${escapeHtml(value)}</b></div>`)
    .join("");

  $("pe-results").hidden = false;
}

function renderBatch(prefix, data, options) {
  const total = Number(data[options.totalKey] || 0);
  const hits = Number(data[options.hitKey] || 0);
  const clean = Number(data[options.cleanKey] || 0);
  const ratio = data[options.ratioKey];
  const level = data.overall_threat_level || "Unknown";
  const levelClass = level === "High" ? "danger" : level === "Medium" ? "warn" : "safe";

  $(`${prefix}-verdict`).innerHTML = verdictBlock({
    label: "Overall threat level",
    headline: level,
    className: levelClass,
    meta: `<b>${hits.toLocaleString()}</b> flagged of ${total.toLocaleString()} rows<br />${
      data.model ? escapeHtml(data.model) : "Random Forest"
    }`,
  });

  renderMetricGrid($(`${prefix}-metrics`), data.metrics, [
    metricCard(options.totalLabel, total.toLocaleString(), "accent"),
    metricCard(options.hitLabel, hits.toLocaleString(), "danger"),
    metricCard(options.cleanLabel, clean.toLocaleString(), "safe"),
    metricCard(options.ratioLabel, percent(ratio), "accent"),
  ]);

  renderProbabilityChart($(`${prefix}-chart`), data[options.seriesKey], options.probabilityTitle);
  renderFeatureChart($(`${prefix}-features`), data.top_features);

  const rows = data.rows || [];
  $(`${prefix}-count`).textContent = `${total.toLocaleString()} rows scored · showing the top ${rows.length}`;
  $(`${prefix}-rows`).innerHTML = rows
    .map((row) => {
      const bad = row.prediction !== "Benign" && row.prediction !== "Normal";
      const probability = row[options.probabilityKey];
      const actual = row.actual
        ? badge(row.actual, row.actual === "Normal" || row.actual === "Benign" ? "good" : "bad")
        : "—";
      return `<tr>
        <td>${escapeHtml(row.row)}</td>
        <td>${badge(row.prediction, bad ? "bad" : "good")}</td>
        <td>${percent(probability)}</td>
        <td>${actual}</td>
      </tr>`;
    })
    .join("");

  $(`${prefix}-results`).hidden = false;
}

function renderApi(data) {
  renderBatch("api", data, {
    totalKey: "total_rows",
    hitKey: "malicious_detected",
    cleanKey: "benign_rows",
    ratioKey: "malicious_ratio",
    seriesKey: "probability_series",
    probabilityKey: "probability_malicious",
    probabilityTitle: "Malicious probability",
    totalLabel: "API records",
    hitLabel: "Malicious",
    cleanLabel: "Benign",
    ratioLabel: "Malicious ratio",
  });
}

function renderNetwork(data) {
  renderBatch("network", data, {
    totalKey: "total_flows",
    hitKey: "intrusions_detected",
    cleanKey: "normal_flows",
    ratioKey: "anomaly_ratio",
    seriesKey: "flow_scores",
    probabilityKey: "probability_intrusion",
    probabilityTitle: "Intrusion probability",
    totalLabel: "Flows",
    hitLabel: "Intrusions",
    cleanLabel: "Normal",
    ratioLabel: "Anomaly ratio",
  });
}

function scrollToResults(prefix) {
  $(`${prefix}-results`).scrollIntoView({ behavior: "smooth", block: "start" });
}

async function runDemo(prefix, endpoint, button, message) {
  setBusy(button, true, "Analysing…");
  setStatus(
    prefix,
    `${message} The first run trains the model, which can take up to a minute on a cold serverless function.`
  );
  try {
    const data = await request(endpoint, { method: "POST" });
    setStatus(prefix, "Analysis complete.", "success");
    if (prefix === "pe") renderPe(data);
    else if (prefix === "api") renderApi(data);
    else renderNetwork(data);
    scrollToResults(prefix);
  } catch (error) {
    setStatus(prefix, String(error.message || error), "error");
  } finally {
    setBusy(button, false);
  }
}

async function runUpload(prefix, endpoint, input, button, emptyMessage) {
  if (!input.files?.length) {
    setStatus(prefix, emptyMessage, "error");
    return;
  }
  const form = new FormData();
  form.append("file", input.files[0]);
  setBusy(button, true, "Scanning…");
  setStatus(prefix, `Uploading ${input.files[0].name} and scoring it…`);
  try {
    const data = await request(endpoint, { method: "POST", body: form });
    setStatus(prefix, "Analysis complete.", "success");
    if (prefix === "pe") renderPe(data);
    else if (prefix === "api") renderApi(data);
    else renderNetwork(data);
    scrollToResults(prefix);
  } catch (error) {
    setStatus(prefix, String(error.message || error), "error");
  } finally {
    setBusy(button, false);
  }
}

document.querySelectorAll(".tab").forEach((tab) => {
  tab.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach((item) => item.classList.remove("active"));
    document.querySelectorAll(".panel").forEach((panel) => panel.classList.remove("active"));
    tab.classList.add("active");
    $(`panel-${tab.dataset.tab}`).classList.add("active");
  });
});

$("pe-demo").addEventListener("click", () =>
  runDemo("pe", "/predict_pe_sample", $("pe-demo"), "Scoring the bundled PE sample.")
);
$("pe-form").addEventListener("submit", (event) => {
  event.preventDefault();
  runUpload("pe", "/predict_file", $("pe-file"), event.submitter || $("pe-form").querySelector("button"), "Choose an .exe or .dll file first.");
});

$("api-demo").addEventListener("click", () =>
  runDemo("api", "/predict_api", $("api-demo"), "Scoring the bundled API-call sample.")
);
$("api-form").addEventListener("submit", (event) => {
  event.preventDefault();
  runUpload("api", "/predict_api", $("api-file"), event.submitter || $("api-form").querySelector("button"), "Choose an API-call CSV first.");
});

$("network-demo").addEventListener("click", () =>
  runDemo("network", "/predict_traffic", $("network-demo"), "Scoring the bundled network-flow sample.")
);
$("network-form").addEventListener("submit", (event) => {
  event.preventDefault();
  runUpload("network", "/predict_traffic", $("network-file"), event.submitter || $("network-form").querySelector("button"), "Choose a network-flow CSV first.");
});
