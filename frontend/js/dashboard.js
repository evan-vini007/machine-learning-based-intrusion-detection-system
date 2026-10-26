/* Overview dashboard. */
"use strict";

(() => {
    const M = MLIDS;
    const $ = (id) => document.getElementById(id);
    let lastSignature = null;

    function bucketLabel(bucket, kind) {
        // bucket is a UTC prefix: "YYYY-MM-DDTHH" (hour) or "YYYY-MM-DD" (day)
        const iso = kind === "hour" ? `${bucket}:00:00Z` : `${bucket}T00:00:00Z`;
        const d = new Date(iso);
        if (isNaN(d)) return bucket;
        return kind === "hour"
            ? d.toLocaleString(undefined, { month: "short", day: "2-digit", hour: "2-digit" })
            : d.toLocaleDateString(undefined, { month: "short", day: "2-digit" });
    }

    function renderKpis(d) {
        $("kpiTotal").textContent = M.fmtNum(d.total);
        $("kpiBenign").textContent = M.fmtNum(d.benign);
        $("kpiAttacks").textContent = M.fmtNum(d.attacks);
        $("kpiOpen").textContent = M.fmtNum(d.incidents.open);
        const pct = (n) => (d.total ? `${((n / d.total) * 100).toFixed(1)}% of analyzed flows` : "No flows yet");
        $("kpiBenignNote").textContent = pct(d.benign);
        $("kpiAttacksNote").textContent = pct(d.attacks);
        $("kpiOpenNote").innerHTML = `${M.fmtNum(d.incidents.new)} new · ${M.fmtNum(d.incidents.investigating)} investigating`;
    }

    function renderTrend(d) {
        const pts = d.trend.points;
        $("trendSubtitle").textContent = pts.length
            ? `Detections per ${d.trend.bucket} (local time), most recent ${pts.length} buckets`
            : "No detections recorded yet";
        Charts.upsert("trendChart", () => ({
            type: "bar",
            data: { labels: [], datasets: [
                { label: "Attack", data: [], backgroundColor: Charts.COLORS.accent, stack: "s", borderRadius: 3 },
                { label: "Benign", data: [], backgroundColor: Charts.COLORS.benign, stack: "s", borderRadius: 3 },
            ] },
            options: {
                plugins: { legend: { position: "bottom" } },
                scales: { x: { stacked: true, grid: { display: false } },
                          y: { stacked: true, beginAtZero: true, ticks: { precision: 0 } } },
            },
        }), (chart) => {
            chart.data.labels = pts.map((p) => bucketLabel(p.bucket, d.trend.bucket));
            chart.data.datasets[0].data = pts.map((p) => p.attacks);
            chart.data.datasets[1].data = pts.map((p) => p.benign);
        });
    }

    function renderSeverity(d) {
        const order = ["critical", "high", "medium", "low", "info"];
        const values = order.map((k) => d.severity_distribution[k] || 0);
        Charts.upsert("severityChart", () => ({
            type: "bar",
            data: { labels: order.map((s) => s[0].toUpperCase() + s.slice(1)),
                    datasets: [{ data: [], backgroundColor: order.map((s) => Charts.SEVERITY_COLORS[s]),
                                 borderRadius: 4 }] },
            options: { plugins: { legend: { display: false } },
                       scales: { x: { grid: { display: false } },
                                 y: { beginAtZero: true, ticks: { precision: 0 } } } },
        }), (chart) => { chart.data.datasets[0].data = values; });
    }

    function renderAttackBars(d) {
        const items = Object.entries(d.attack_distribution)
            .map(([label, value]) => ({ label: label === "null" ? "Unknown" : label, value, tone: "pos" }));
        M.renderBars($("attackBars"), items);
    }

    function renderEval(d) {
        const box = $("evalMetrics");
        const m = d.model_metrics;
        if (!m) {
            box.innerHTML = '<div class="empty-state"><strong>No evaluation available</strong>Run training/train_final.py</div>';
            $("evalNote").textContent = "";
            return;
        }
        box.innerHTML = `
            <div class="metric"><div class="label">Macro F1 (multiclass)</div><div class="value">${M.fmtScore(m.macro_f1)}</div></div>
            <div class="metric"><div class="label">Attack recall (binary)</div><div class="value">${M.fmtPct(m.attack_recall)}</div></div>
            <div class="metric"><div class="label">False-positive rate</div><div class="value">${M.fmtPct(m.false_positive_rate, 3)}</div></div>
            <div class="metric"><div class="label">Test flows</div><div class="value">${M.fmtNum(m.test_rows)}</div></div>`;
        $("evalSubtitle").textContent = `Held-out test split · ${m.model_version || ""}`;
        $("evalNote").innerHTML = m.stale
            ? '<span class="badge sev medium">Stale</span> These metrics belong to a different model version than the one loaded.'
            : `Evaluated ${M.esc(M.fmtTime(m.evaluated_at, false))} on de-duplicated CICIDS2017 data. Dataset results do not guarantee real-network performance.`;
    }

    function renderMonitor(d) {
        $("lastDetection").textContent = d.last_at ? M.fmtTime(d.last_at) : "No detections yet";
        const src = Object.entries(d.source_distribution).map(([k, v]) => `${M.sourceLabel(k)}: ${M.fmtNum(v)}`);
        $("sourceMix").textContent = src.length ? src.join(" · ") : "—";
        const r = d.replay_accuracy;
        $("replayAccuracy").textContent = r.labelled_detections
            ? `${r.class_correct}/${r.labelled_detections} class correct (${M.fmtPct(r.class_correct / r.labelled_detections, 1)}) on labelled samples`
            : "No labelled samples analyzed yet";
    }

    function renderRecent(d) {
        const body = $("recentBody");
        if (!d.recent.length) {
            body.innerHTML = M.emptyRow(8, "No detections yet", " Use “Analyze test sample” or the Threat Detection page.");
            return;
        }
        body.innerHTML = d.recent.map((r) => `
            <tr>
                <td class="mono">#${r.id}</td>
                <td class="nowrap">${M.esc(M.fmtTime(r.created_at))}</td>
                <td>${M.esc(M.sourceLabel(r.source))}</td>
                <td>${M.predictionBadge(r.prediction, r.attack_score)}</td>
                <td>${M.esc(r.attack_type || "—")}</td>
                <td class="num">${M.fmtScore(r.confidence)}</td>
                <td>${M.severityBadge(r.severity)}</td>
                <td>${r.prediction === "ATTACK" ? '<a href="/incidents">View queue</a>' : '<span class="muted">—</span>'}</td>
            </tr>`).join("");
    }

    async function load() {
        let d;
        try {
            d = await M.api("/api/overview");
        } catch (err) {
            $("recentBody").innerHTML = M.errorRow(8, `Could not load dashboard data: ${err.message}`);
            return;
        }
        // skip DOM work when nothing changed since the last poll
        const signature = `${d.total}|${d.last_at}|${d.incidents.open}|${d.incidents.resolved}`;
        if (signature === lastSignature) return;
        lastSignature = signature;
        renderKpis(d);
        renderTrend(d);
        renderSeverity(d);
        renderAttackBars(d);
        renderEval(d);
        renderMonitor(d);
        renderRecent(d);
        M.refreshNavCounts();
    }

    async function quickReplay(ev) {
        const restore = M.busy(ev.currentTarget, "Analyzing…");
        try {
            const r = await M.api("/api/detect-real", { method: "POST", body: {},
                                                         headers: { "Idempotency-Key": M.uuid() } });
            const verdict = r.prediction === "ATTACK" ? `ATTACK · ${r.attack_type}` : "BENIGN";
            M.toast(`Detection #${r.id}: ${verdict}`,
                    `Ground truth: ${r.ground_truth} (${r.correct ? "correct" : "incorrect"}). Severity: ${r.severity}.`,
                    r.correct ? "success" : "warn");
            lastSignature = null;
            await load();
        } catch (err) {
            M.toast("Detection failed", err.message, "error");
        } finally {
            restore();
        }
    }

    document.addEventListener("DOMContentLoaded", () => {
        const btn = $("quickReplayBtn");
        if (btn) btn.addEventListener("click", quickReplay);
        M.poll(load, 15000);
    });
})();
