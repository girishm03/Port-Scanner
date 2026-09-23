/**
 * Cyber Sentinel - Web Dashboard Frontend Client
 * Handles real-time Server-Sent Events (SSE), reactive UI updates,
 * dynamic risk scorecard rendering, and report exports.
 */

let currentScanId = null;
let eventSource = null;
let scanResults = [];

// Quick Presets
function setPreset(type) {
    const targetInput = document.getElementById("targetInput");
    const portsInput = document.getElementById("portsInput");
    const commonCheck = document.getElementById("commonPortsCheck");

    if (type === "localhost") {
        targetInput.value = "127.0.0.1";
        portsInput.value = "";
        commonCheck.checked = true;
    } else if (type === "web_db") {
        portsInput.value = "80,443,3306,5432,6379,27017,8080";
        commonCheck.checked = false;
    } else if (type === "remote_access") {
        portsInput.value = "21,22,23,3389,5900";
        commonCheck.checked = false;
    } else if (type === "top100") {
        portsInput.value = "1-100";
        commonCheck.checked = false;
    }
}

// Logging helper
function appendLog(message, isError = false) {
    const logsBody = document.getElementById("logsBody");
    const line = document.createElement("div");
    line.className = "log-line" + (isError ? " text-danger" : "");
    const time = new Date().toLocaleTimeString();
    line.textContent = `[${time}] ${message}`;
    logsBody.appendChild(line);
    logsBody.scrollTop = logsBody.scrollHeight;
}

function clearLogs() {
    document.getElementById("logsBody").innerHTML = "";
}

// Start Scan Action
async function startScan() {
    const target = document.getElementById("targetInput").value.trim();
    const ports = document.getElementById("portsInput").value.trim();
    const useCommon = document.getElementById("commonPortsCheck").checked;
    const engine = document.getElementById("engineSelect").value;
    const threads = parseInt(document.getElementById("threadsInput").value) || 50;
    const timeout = parseFloat(document.getElementById("timeoutInput").value) || 1.0;
    const detectBanner = document.getElementById("bannerCheck").checked;

    if (!target) {
        alert("Please enter a target IP, domain, or CIDR network.");
        return;
    }

    if (!ports && !useCommon) {
        alert("Please specify a port range/list or check 'Top Common Ports'.");
        return;
    }

    // Reset UI
    scanResults = [];
    document.getElementById("resultsTableBody").innerHTML = "";
    document.getElementById("findingsContainer").innerHTML = "";
    document.getElementById("progressSection").classList.remove("hidden");
    document.getElementById("metricsGrid").classList.add("hidden");
    document.getElementById("findingsSection").classList.add("hidden");
    document.getElementById("resultsSection").classList.remove("hidden");

    document.getElementById("startScanBtn").classList.add("hidden");
    document.getElementById("stopScanBtn").classList.remove("hidden");

    document.getElementById("systemStatusText").textContent = "Scanning active...";
    document.getElementById("systemStatusDot").style.backgroundColor = "#00F0FF";
    document.getElementById("liveTarget").textContent = target;

    appendLog(`[INIT] Dispatching scan command for target: ${target} (Engine: ${engine.toUpperCase()})`);

    try {
        const response = await fetch("/api/scan/start", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                target: target,
                ports: ports,
                use_common: useCommon,
                engine: engine,
                threads: threads,
                timeout: timeout,
                detect_banner: detectBanner
            })
        });

        const data = await response.json();
        if (!response.ok) {
            throw new Error(data.error || "Failed to start scan");
        }

        currentScanId = data.scan_id;
        appendLog(`[JOB] Scan registered: ID ${currentScanId} | Targets: ${data.hosts_count} | Ports: ${data.ports_count}`);

        // Listen for live SSE stream
        listenToScanStream(currentScanId);

    } catch (err) {
        appendLog(`[ERROR] ${err.message}`, true);
        resetScanButtons();
    }
}

// Stop Scan Action
async function stopScan() {
    if (!currentScanId) return;
    appendLog("[ABORT] Sending stop signal to scan job...");
    try {
        await fetch(`/api/scan/${currentScanId}/stop`, { method: "POST" });
    } catch (err) {
        appendLog(`[ERROR] Failed to send stop signal: ${err.message}`, true);
    }
}

// Listen to Server-Sent Events (SSE)
function listenToScanStream(scanId) {
    if (eventSource) {
        eventSource.close();
    }

    eventSource = new EventSource(`/api/scan/${scanId}/stream`);

    eventSource.onmessage = function (e) {
        try {
            const data = JSON.parse(e.data);

            if (data.type === "progress") {
                const pct = data.percent;
                document.getElementById("progressBarFill").style.width = `${pct}%`;
                document.getElementById("scanPhaseText").textContent = `Scanning in progress... (${pct}%)`;
                document.getElementById("scanMetricsText").textContent = `${data.completed} / ${data.total} ports (${pct}%)`;
                document.getElementById("liveOpenCount").textContent = data.open_count;

                if (data.port_result) {
                    addResultRow(data.port_result);
                }
            } else if (data.type === "log") {
                appendLog(data.message);
            } else if (data.type === "complete") {
                appendLog(`[SUCCESS] Scan job ${scanId} completed in ${data.duration} seconds! Discovered ${data.open_count} open port(s).`);
                onScanComplete(data);
                eventSource.close();
            } else if (data.type === "cancelled") {
                appendLog(`[STOPPED] Scan job ${scanId} was cancelled by user.`);
                resetScanButtons();
                eventSource.close();
            } else if (data.type === "error") {
                appendLog(`[ERROR] ${data.message}`, true);
                resetScanButtons();
                eventSource.close();
            }
        } catch (err) {
            console.error("Error processing SSE message:", err);
        }
    };

    eventSource.onerror = function () {
        // SSE disconnected
        eventSource.close();
        resetScanButtons();
    };
}

// Render dynamic results row
function addResultRow(result) {
    scanResults.push(result);
    const tbody = document.getElementById("resultsTableBody");
    const tr = document.createElement("tr");

    let riskBadge = "";
    if (result.port in riskMap) {
        const risk = riskMap[result.port];
        riskBadge = `<span class="badge-risk risk-${risk.toLowerCase()}">${risk}</span>`;
    }

    let sslBadge = "";
    if (result.ssl_info) {
        sslBadge = `
            <div class="ssl-pill" title="Cipher: ${result.ssl_info.cipher} | TLS ${result.ssl_info.tls_version}">
                🔒 TLS: <strong>${result.ssl_info.subject}</strong> (${result.ssl_info.days_remaining}d remaining)
            </div>
        `;
    }

    tr.innerHTML = `
        <td class="mono">${result.host || "Target"}</td>
        <td class="mono font-bold" style="color: var(--cyan);">${result.port}/${result.protocol.toLowerCase()}</td>
        <td><span class="badge-open">${result.state}</span></td>
        <td><strong>${result.service}</strong> ${riskBadge}</td>
        <td class="mono text-muted" style="font-size: 13px;">${result.banner || "N/A"} ${sslBadge}</td>
    `;

    tbody.appendChild(tr);
}

// Map for quick client badge evaluation
const riskMap = {
    21: "HIGH",
    23: "CRITICAL",
    69: "HIGH",
    80: "LOW",
    135: "MEDIUM",
    139: "MEDIUM",
    445: "HIGH",
    1433: "HIGH",
    3306: "HIGH",
    3389: "HIGH",
    5432: "HIGH",
    5900: "HIGH",
    6379: "CRITICAL",
    9200: "HIGH",
    27017: "CRITICAL"
};

// Scan completion handler
function onScanComplete(data) {
    resetScanButtons();

    document.getElementById("progressBarFill").style.width = "100%";
    document.getElementById("scanPhaseText").textContent = "Scan Finished!";
    document.getElementById("systemStatusText").textContent = "Engine Ready";
    document.getElementById("systemStatusDot").style.backgroundColor = "#10B981";

    // Show Metrics Grid
    document.getElementById("metricsGrid").classList.remove("hidden");
    const scorecard = data.scorecard;

    if (scorecard) {
        const gradeBadge = document.getElementById("postureGrade");
        gradeBadge.textContent = scorecard.grade;
        gradeBadge.style.color = scorecard.color;
        gradeBadge.style.borderColor = scorecard.color;

        const label = document.getElementById("postureLabel");
        label.textContent = scorecard.status_label;
        label.style.color = scorecard.color;

        document.getElementById("postureScore").textContent = `Score: ${scorecard.score}/100`;

        document.getElementById("metricOpenCount").textContent = data.open_count;
        document.getElementById("metricDuration").textContent = `${data.duration}s`;

        const totalIssues = scorecard.counts.total_issues;
        document.getElementById("metricRiskCount").textContent = totalIssues;
        document.getElementById("metricRiskSub").textContent = `${scorecard.counts.critical} Critical, ${scorecard.counts.high} High`;

        // Render Security Findings Cards
        renderFindings(scorecard.findings);
    }
}

function renderFindings(findings) {
    const container = document.getElementById("findingsContainer");
    container.innerHTML = "";

    if (!findings || findings.length === 0) {
        container.innerHTML = `
            <div class="empty-state">
                <span class="icon">🛡️</span>
                <h3>No Critical Security Misconfigurations Discovered!</h3>
                <p>None of the detected open ports matched known cleartext or risky database profiles.</p>
            </div>
        `;
        document.getElementById("findingsSection").classList.remove("hidden");
        return;
    }

    document.getElementById("findingsSection").classList.remove("hidden");

    findings.forEach(f => {
        const card = document.createElement("div");
        card.className = `finding-card ${f.severity}`;
        card.innerHTML = `
            <div class="finding-title-row">
                <span class="badge-risk risk-${f.severity.toLowerCase()}">${f.severity}</span>
                <h3>Port ${f.port} (${f.service}): ${f.title}</h3>
            </div>
            <p class="finding-desc">${f.description}</p>
            <div class="finding-remediation">
                <strong>Remediation Advice:</strong> ${f.remediation}
            </div>
        `;
        container.appendChild(card);
    });
}

function filterResultsTable() {
    const query = document.getElementById("tableSearch").value.toLowerCase();
    const rows = document.getElementById("resultsTableBody").getElementsByTagName("tr");

    for (let row of rows) {
        const text = row.innerText.toLowerCase();
        row.style.display = text.includes(query) ? "" : "none";
    }
}

function resetScanButtons() {
    document.getElementById("startScanBtn").classList.remove("hidden");
    document.getElementById("stopScanBtn").classList.add("hidden");
}

function exportDownload(format) {
    if (!currentScanId) {
        alert("Please run a scan first before exporting.");
        return;
    }
    window.location.href = `/api/scan/${currentScanId}/export/${format}`;
}
