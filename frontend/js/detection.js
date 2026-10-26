/* Threat Detection page: dataset replay, CSV upload and manual JSON input. */
"use strict";

(() => {
    const M = MLIDS;
    const $ = (id) => document.getElementById(id);

    /* ---------------------------------------------------------- tabs */
    function initTabs() {
        const tabs = document.querySelectorAll('.tab[role="tab"]');
        tabs.forEach((tab) => tab.addEventListener("click", () => {
            tabs.forEach((t) => {
                const selected = t === tab;
                t.setAttribute("aria-selected", String(selected));
                $(t.getAttribute("aria-controls")).hidden = !selected;
            });
        }));
    }

    /* ---------------------------------------------------------- result */
    function showResult(r, { groundTruth } = {}) {
        const attack = r.prediction === "ATTACK";
        const truth = groundTruth ?? r.ground_truth;
        const predictedClass = r.attack_type || "BENIGN";
        let truthHtml = '<span class="muted">Not available for this input</span>';
        if (truth) {
            const ok = truth === predictedClass;
            truthHtml = `${M.esc(truth)} · <span class="badge ${ok ? "benign" : "attack"}">${ok ? "Correct" : "Incorrect"}</span>`;
        }
        const incident = r.incident
            ? `<a href="/incidents?open=${r.incident.id}">${M.incidentId(r.incident.id)}</a> ${M.statusBadge(r.incident.status)}`
            : '<span class="muted">None (benign or below incident threshold)</span>';
        $("resultSubtitle").textContent = `Detection #${r.id} · ${M.fmtTime(r.created_at)}`;
        $("resultBox").innerHTML = `
            <div class="result-hero ${attack ? "attack" : "benign"}">
                <div class="result-icon ${attack ? "tone-danger" : "tone-success"}">
                    <svg class="icon"><use href="#${attack ? "i-alert" : "i-check"}"/></svg></div>
                <div>
                    <div class="verdict ${attack ? "attack" : "benign"}">${attack ? M.esc(r.attack_type) : "Benign traffic"}</div>
                    <div class="subtle">${attack ? "Classified as attack" : "No attack detected"} ·
                        ${attack ? "P(attack)" : "P(benign)"} = ${M.fmtScore(r.confidence)}</div>
                </div>
            </div>
            <dl class="kv mt">
                <dt>Severity</dt><dd>${M.severityBadge(r.severity)}</dd>
                <dt>Severity rule</dt><dd class="subtle">${M.esc(r.severity_reason || "—")}</dd>
                <dt>Ground truth</dt><dd>${truthHtml}</dd>
                <dt>Incident</dt><dd>${incident}</dd>
                <dt>Source</dt><dd>${M.esc(M.sourceLabel(r.source))} · ${M.esc(r.source_ref || "")}</dd>
                <dt>Model</dt><dd class="mono">${M.esc(r.model_version || "—")}</dd>
                ${r.elapsed_ms ? `<dt>Server time</dt><dd>${Number(r.elapsed_ms).toFixed(1)} ms (validate + predict + store)</dd>` : ""}
            </dl>
            <h3 class="mt-lg subtle">Top class scores</h3>
            <div id="topClasses" class="mt"></div>
            <p class="subtle mt">Scores are Random Forest class probabilities. They were well calibrated on the CICIDS2017
                test split (ECE &lt; 0.01) but are not the probability that a real-world incident is malicious.</p>
            <div class="panel-actions mt"><button class="btn sm" id="explainBtn">Explain this prediction</button>
                <a class="btn sm ghost" href="/history?q=${r.id}">Open in log</a></div>`;
        Explain.renderTopClasses($("topClasses"), r.top_classes);
        $("explainPanel").hidden = true;
        $("explainBtn").addEventListener("click", () => {
            $("explainPanel").hidden = false;
            Explain.load(r.id, $("explainBox"), $("explainSubtitle"));
            $("explainPanel").scrollIntoView({ behavior: "smooth", block: "start" });
        });
    }

    function showError(title, err) {
        let detail = "";
        const d = err.data && (err.data.details || (err.data.errors && Object.values(err.data.errors)[0]));
        if (d) {
            const parts = [];
            if (d.missing && d.missing.length) parts.push(`Missing: ${d.missing.slice(0, 8).join(", ")}${d.missing_count > 8 ? ` (+${d.missing_count - 8} more)` : ""}`);
            if (d.unexpected && d.unexpected.length) parts.push(`Unknown: ${d.unexpected.slice(0, 8).join(", ")}`);
            if (d.invalid_values) parts.push("Invalid: " + Object.entries(d.invalid_values).slice(0, 8).map(([k, v]) => `${k} ${v}`).join("; "));
            detail = parts.map((p) => `<li>${M.esc(p)}</li>`).join("");
        }
        $("resultSubtitle").textContent = "Input rejected";
        $("resultBox").innerHTML = `<div class="error-state"><strong>${M.esc(title)}</strong><br>${M.esc(err.message)}
            ${detail ? `<ul>${detail}</ul>` : ""}</div>`;
    }

    /* ---------------------------------------------------------- replay */
    async function loadLabels() {
        try {
            const { labels } = await M.api("/api/replay/labels");
            const sel = $("replayLabel");
            for (const [label, n] of Object.entries(labels)) {
                const opt = document.createElement("option");
                opt.value = label;
                opt.textContent = `${label} (${n} samples)`;
                sel.appendChild(opt);
            }
        } catch (err) {
            M.toast("Replay samples unavailable", err.message, "warn");
        }
    }

    async function runReplay(ev) {
        const restore = M.busy(ev.currentTarget, "Analyzing…");
        try {
            const label = $("replayLabel").value;
            const r = await M.api("/api/detect-real", {
                method: "POST", body: label ? { label } : {}, headers: { "Idempotency-Key": M.uuid() },
            });
            showResult(r);
            M.refreshNavCounts();
        } catch (err) {
            showError("Detection failed", err);
        } finally {
            restore();
        }
    }

    /* ---------------------------------------------------------- upload */
    async function runUpload(ev) {
        ev.preventDefault();
        const file = $("uploadFile").files[0];
        if (!file) return;
        if (file.size > 5 * 1024 * 1024) {
            M.toast("File too large", "The limit is 5 MB.", "error");
            return;
        }
        const restore = M.busy($("uploadBtn"), "Uploading…");
        const form = new FormData();
        form.append("file", file);
        try {
            const r = await M.api("/api/upload", { method: "POST", form, timeout: 120000,
                                                   headers: { "Idempotency-Key": M.uuid() } });
            showBatch(r);
            M.refreshNavCounts();
        } catch (err) {
            if (err.data && err.data.errors) showBatch(err.data);
            showError("Upload failed", err);
        } finally {
            restore();
        }
    }

    function showBatch(r) {
        $("batchPanel").hidden = false;
        $("batchSubtitle").textContent = `${r.file || "upload"} · ${M.fmtNum(r.rows)} rows`;
        $("batchMetrics").innerHTML = `
            <div class="metric"><div class="label">Valid rows</div><div class="value">${M.fmtNum(r.valid_rows)}</div></div>
            <div class="metric"><div class="label">Rejected rows</div><div class="value">${M.fmtNum(r.invalid_rows)}</div></div>
            <div class="metric"><div class="label">Attacks</div><div class="value">${M.fmtNum(r.attacks)}</div></div>
            <div class="metric"><div class="label">Benign</div><div class="value">${M.fmtNum(r.benign)}</div></div>`;
        const rows = r.results || [];
        $("batchBody").innerHTML = rows.length ? rows.map((x) => `<tr>
                <td class="mono">${x.row + 2}</td><td class="mono">#${x.id ?? "—"}</td>
                <td>${M.predictionBadge(x.prediction)}</td><td>${M.esc(x.attack_type || "—")}</td>
                <td class="num">${M.fmtScore(x.confidence)}</td><td>${M.severityBadge(x.severity)}</td>
                <td>${x.ground_truth ? M.esc(x.ground_truth) + ((x.ground_truth === (x.attack_type || "BENIGN")) ? " ✓" : " ✗") : '<span class="muted">—</span>'}</td>
            </tr>`).join("") : M.emptyRow(7, "No valid rows");
        const errs = Object.entries(r.errors || {});
        $("batchErrors").innerHTML = errs.length ? `<div class="notice warn"><strong>Rejected rows (first ${errs.length})</strong>
            <ul>${errs.map(([row, e]) => `<li>Row ${M.esc(row)}: ${M.esc(e.error)}${e.missing && e.missing.length ? " — missing " + M.esc(e.missing.slice(0, 5).join(", ")) : ""}${e.invalid_values ? " — " + M.esc(Object.entries(e.invalid_values).slice(0, 3).map(([k, v]) => `${k} ${v}`).join("; ")) : ""}</li>`).join("")}</ul></div>` : "";
        if (rows.length) {
            $("resultSubtitle").textContent = "Batch analysis complete";
            $("resultBox").innerHTML = `<div class="notice">${M.fmtNum(r.valid_rows)} flows classified and recorded:
                ${M.fmtNum(r.attacks)} attack(s), ${M.fmtNum(r.benign)} benign. See batch results below.</div>`;
        }
    }

    /* ---------------------------------------------------------- manual */
    async function fillSample(ev) {
        const restore = M.busy(ev.currentTarget, "Loading…");
        try {
            const s = await M.api("/api/replay/sample");
            $("manualJson").value = JSON.stringify(s.features, null, 2);
            M.toast("Sample loaded", `Held-out sample #${s.sample_id}, true label: ${s.label}. Not yet classified.`);
        } catch (err) {
            M.toast("Could not load sample", err.message, "error");
        } finally {
            restore();
        }
    }

    async function showSchema() {
        try {
            const s = await M.api("/api/schema");
            $("manualJson").value = JSON.stringify(Object.fromEntries(s.required_features.map((f) => [f, null])), null, 2);
            M.toast("Template inserted", `${s.required_features.length} required features. Replace every null with a number.`);
        } catch (err) {
            M.toast("Schema unavailable", err.message, "error");
        }
    }

    async function runManual(ev) {
        let features;
        try {
            features = JSON.parse($("manualJson").value);
        } catch (err) {
            showError("Invalid JSON", { message: err.message });
            return;
        }
        const restore = M.busy(ev.currentTarget, "Classifying…");
        try {
            const r = await M.api("/api/predict", { method: "POST", body: { features },
                                                    headers: { "Idempotency-Key": M.uuid() } });
            const det = await M.api(`/api/detections/${r.results[0].id}`);
            showResult(det);
            M.refreshNavCounts();
        } catch (err) {
            showError("Prediction refused", err);
        } finally {
            restore();
        }
    }

    document.addEventListener("DOMContentLoaded", () => {
        initTabs();
        loadLabels();
        $("replayBtn").addEventListener("click", runReplay);
        $("uploadForm").addEventListener("submit", runUpload);
        $("fillSampleBtn").addEventListener("click", fillSample);
        $("showSchemaBtn").addEventListener("click", showSchema);
        $("manualBtn").addEventListener("click", runManual);
    });
})();
