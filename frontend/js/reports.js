/* Reports & Audit page and the printable report. */
"use strict";

const Reports = (() => {
    const M = MLIDS;
    const $ = (id) => document.getElementById(id);

    /* Build API filter params from a form or from the page's query string. */
    function paramsFrom(source) {
        const get = (k) => (source instanceof URLSearchParams ? source.get(k) : new FormData(source).get(k)) || "";
        const p = new URLSearchParams();
        const range = get("range") || "all";
        const now = new Date();
        const iso = (d) => d.toISOString().replace(/\.\d{3}Z$/, "Z");
        if (range === "24h") p.set("date_from", iso(new Date(now - 864e5)));
        if (range === "7d") p.set("date_from", iso(new Date(now - 7 * 864e5)));
        if (range === "30d") p.set("date_from", iso(new Date(now - 30 * 864e5)));
        if (range === "custom") {
            if (get("from")) p.set("date_from", M.localDayToUtc(get("from")));
            if (get("to")) p.set("date_to", M.localDayToUtc(get("to"), true));
        }
        if (source instanceof URLSearchParams) {
            if (get("date_from")) p.set("date_from", get("date_from"));
            if (get("date_to")) p.set("date_to", get("date_to"));
        }
        if (get("attack_type")) p.set("attack_type", get("attack_type"));
        if (get("source")) p.set("source", get("source"));
        return p;
    }

    function describe(p) {
        const from = p.get("date_from"), to = p.get("date_to");
        const range = from || to
            ? `${from ? M.fmtTime(from, false) : "beginning"} – ${to ? M.fmtTime(to, false) : "now"}`
            : "All time";
        return `${range} · ${p.get("attack_type") || "all categories"} · ${p.get("source") ? M.sourceLabel(p.get("source")) : "all sources"}`;
    }

    function bucketLabel(bucket, kind) {
        const d = new Date(kind === "hour" ? `${bucket}:00:00Z` : `${bucket}T00:00:00Z`);
        if (isNaN(d)) return bucket;
        return kind === "hour" ? d.toLocaleString(undefined, { month: "short", day: "2-digit", hour: "2-digit" })
                               : d.toLocaleDateString(undefined, { month: "short", day: "2-digit" });
    }

    async function loadSummary(p) {
        const s = await M.api(`/api/reports/summary?${p}`);
        $("rTotal").textContent = M.fmtNum(s.total);
        $("rAttacks").textContent = M.fmtNum(s.attacks);
        $("rBenign").textContent = M.fmtNum(s.benign);
        $("rAttackPct").textContent = s.total ? `${((s.attacks / s.total) * 100).toFixed(1)}% of detections` : "";
        const r = s.replay_accuracy;
        $("rReplay").textContent = r.labelled_detections ? M.fmtPct(r.class_correct / r.labelled_detections, 1) : "—";
        $("rReplayNote").textContent = r.labelled_detections
            ? `${r.class_correct}/${r.labelled_detections} records with a known true label` : "No labelled records in range";
        $("rTrendSub").textContent = s.trend.points.length ? `Per ${s.trend.bucket}, local time` : "No detections in range";

        Charts.upsert("reportTrend", () => ({
            type: "bar",
            data: { labels: [], datasets: [
                { label: "Attack", data: [], backgroundColor: Charts.COLORS.accent, stack: "s", borderRadius: 3 },
                { label: "Benign", data: [], backgroundColor: Charts.COLORS.benign, stack: "s", borderRadius: 3 }] },
            options: { plugins: { legend: { position: "bottom" } },
                       scales: { x: { stacked: true, grid: { display: false } }, y: { stacked: true, beginAtZero: true, ticks: { precision: 0 } } } },
        }), (chart) => {
            chart.data.labels = s.trend.points.map((pt) => bucketLabel(pt.bucket, s.trend.bucket));
            chart.data.datasets[0].data = s.trend.points.map((pt) => pt.attacks);
            chart.data.datasets[1].data = s.trend.points.map((pt) => pt.benign);
        });

        const attacks = Object.entries(s.attack_distribution);
        Charts.upsert("reportAttackChart", () => ({
            type: "doughnut",
            data: { labels: [], datasets: [{ data: [], backgroundColor: Charts.PALETTE, borderColor: "#ffffff", borderWidth: 2 }] },
            options: { cutout: "62%", plugins: { legend: { position: "right" } } },
        }), (chart) => {
            chart.data.labels = attacks.map(([k]) => k);
            chart.data.datasets[0].data = attacks.map(([, v]) => v);
        });

        const sevOrder = ["critical", "high", "medium", "low", "info"];
        M.renderBars($("sevBars"), sevOrder.filter((k) => s.severity_distribution[k])
            .map((k) => ({ label: k[0].toUpperCase() + k.slice(1), value: s.severity_distribution[k], tone: `sev-${k}` })));
        M.renderBars($("srcBars"), Object.entries(s.source_distribution)
            .map(([k, v]) => ({ label: M.sourceLabel(k), value: v })));
        return s;
    }

    async function loadAudit(page = 1) {
        try {
            const a = await M.api(`/api/audit?page=${page}&page_size=15`);
            $("auditBody").innerHTML = a.items.length ? a.items.map((e) => `<tr>
                <td class="nowrap">${M.esc(M.fmtTime(e.created_at))}</td><td>${M.esc(e.actor)}</td>
                <td>${M.esc(e.action.replace(/_/g, " "))}</td><td class="mono">${M.esc(e.target || "—")}</td>
                <td class="mono subtle">${M.esc(e.details ? JSON.stringify(e.details) : "")}</td></tr>`).join("")
                : M.emptyRow(5, "No audit records yet");
            M.renderPager($("auditPager"), a, loadAudit);
        } catch (err) {
            $("auditBody").innerHTML = M.errorRow(5, err.message);
        }
    }

    async function initPage() {
        const form = $("reportFilters");
        try {
            const f = await M.api("/api/detections/facets");
            for (const v of f.attack_types) $("reportAttack").add(new Option(v, v));
            for (const v of f.sources) $("reportSource").add(new Option(M.sourceLabel(v), v));
        } catch (_) { /* optional */ }

        const refresh = async () => {
            const custom = $("rangeSelect").value === "custom";
            $("fromWrap").hidden = !custom;
            $("toWrap").hidden = !custom;
            const p = paramsFrom(form);
            $("rangeLabel").textContent = describe(p);
            $("printLink").href = `/reports/print?${p}`;
            try {
                await loadSummary(p);
            } catch (err) {
                M.toast("Could not load report", err.message, "error");
            }
        };
        form.addEventListener("change", refresh);
        $("dlCsv").addEventListener("click", () => { location.href = `/api/export/detections.csv?${paramsFrom(form)}`; });
        $("dlJson").addEventListener("click", () => { location.href = `/api/export/detections.json?${paramsFrom(form)}`; });
        await refresh();
        loadAudit();
    }

    /* ------------------------------------------------------ printable report */
    async function initPrint() {
        const qs = new URLSearchParams(location.search);
        const p = paramsFrom(qs);
        $("pScope").textContent = describe(p);
        $("pGenerated").textContent = new Date().toLocaleString();
        $("printBtn").addEventListener("click", () => window.print());
        try {
            const [s, list, model, inc] = await Promise.all([
                M.api(`/api/reports/summary?${p}`),
                M.api(`/api/detections?${p}&page_size=100&sort=time&order=desc`),
                M.api("/api/model"),
                M.api("/api/incidents?status=open&page_size=100"),
            ]);
            $("pSummary").innerHTML = [
                ["Detections", M.fmtNum(s.total)], ["Attack flows", M.fmtNum(s.attacks)],
                ["Benign flows", M.fmtNum(s.benign)], ["Open incidents (all time)", M.fmtNum(inc.total)],
            ].map(([k, v]) => `<div class="metric"><div class="label">${k}</div><div class="value">${v}</div></div>`).join("");
            const attacks = Object.entries(s.attack_distribution);
            $("pAttacks").innerHTML = attacks.length ? attacks.map(([k, v]) =>
                `<tr><td>${M.esc(k)}</td><td class="num">${M.fmtNum(v)}</td><td class="num">${((v / (s.attacks || 1)) * 100).toFixed(1)}%</td></tr>`).join("")
                : M.emptyRow(3, "No attacks in range");
            const sev = ["critical", "high", "medium", "low", "info"].filter((k) => s.severity_distribution[k]);
            $("pSeverity").innerHTML = sev.map((k) => `<tr><td>${M.severityBadge(k)}</td><td class="num">${M.fmtNum(s.severity_distribution[k])}</td></tr>`).join("") || M.emptyRow(2, "No data");
            $("pIncidents").innerHTML = inc.items.length ? inc.items.map((i) => `<tr><td class="mono">${M.incidentId(i.id)}</td>
                <td>${M.esc(i.attack_type || "—")}</td><td>${M.severityBadge(i.severity)}</td><td>${M.statusBadge(i.status)}</td>
                <td>${M.esc(M.fmtTime(i.created_at, false))}</td></tr>`).join("") : M.emptyRow(5, "No open incidents");
            $("pDetections").innerHTML = list.items.length ? list.items.map((r) => `<tr><td class="mono">#${r.id}</td>
                <td class="nowrap">${M.esc(M.fmtTime(r.created_at))}</td><td>${M.esc(M.sourceLabel(r.source))}</td>
                <td>${M.predictionBadge(r.prediction)}</td><td>${M.esc(r.attack_type || "—")}</td>
                <td class="num">${M.fmtScore(r.confidence)}</td><td>${M.severityBadge(r.severity)}</td></tr>`).join("")
                : M.emptyRow(7, "No detections in range");
            $("pDetNote").textContent = list.total > list.items.length
                ? `Showing the ${list.items.length} most recent of ${M.fmtNum(list.total)} detections. Use CSV export for the full list.` : "";
            const ev = model.evaluation;
            if (ev) {
                const t = ev.final_model.test;
                $("pModel").innerHTML = `<dl class="kv">
                    <dt>Model version</dt><dd class="mono">${M.esc(ev.model_version)}</dd>
                    <dt>Evaluation</dt><dd>${M.fmtNum(t.n_samples)} held-out, de-duplicated CICIDS2017 flows</dd>
                    <dt>Attack recall / FPR</dt><dd>${M.fmtPct(t.binary.attack_recall)} / ${M.fmtPct(t.binary.false_positive_rate, 3)}</dd>
                    <dt>Multiclass accuracy / macro F1</dt><dd>${M.fmtPct(t.accuracy)} / ${M.fmtScore(t.macro_f1)}</dd></dl>`;
            }
        } catch (err) {
            $("pError").innerHTML = `<div class="error-state">Could not build report: ${M.esc(err.message)}</div>`;
        }
    }

    document.addEventListener("DOMContentLoaded", () => {
        if (document.body.classList.contains("print-page")) initPrint();
        else initPage();
    });

    return { paramsFrom };
})();
