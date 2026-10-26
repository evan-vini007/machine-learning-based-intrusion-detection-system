/* Model Intelligence page: everything shown comes from results/evaluation/*.json via /api/model. */
"use strict";

(() => {
    const M = MLIDS;
    const $ = (id) => document.getElementById(id);
    const metric = (label, value, hint = "") =>
        `<div class="metric"><div class="label">${M.esc(label)}</div><div class="value">${value}</div>${hint ? `<div class="hint">${M.esc(hint)}</div>` : ""}</div>`;
    const kv = (pairs) => pairs.map(([k, v]) => `<dt>${M.esc(k)}</dt><dd>${v}</dd>`).join("");

    function renderCard(model, ev) {
        if (!model.loaded) {
            $("modelCard").innerHTML = kv([["Status", `<span class="badge attack">Unavailable</span> ${M.esc(model.error)}`]]);
            return;
        }
        $("modelCard").innerHTML = kv([
            ["Version", `<span class="mono">${M.esc(model.model_version)}</span>`],
            ["Algorithm", M.esc(model.algorithm)],
            ["Trees", M.esc(model.params.n_estimators)],
            ["Features used", `${model.n_features} of ${ev ? ev.final_model.n_features + Object.keys(ev.final_model.dropped_features).length : "?"}`],
            ["Classes", `${model.classes.length} (incl. BENIGN)`],
            ["Attack threshold", `P(attack) ≥ ${model.attack_threshold}`],
            ["Training rows", M.fmtNum(model.training_rows)],
            ["Trained", M.esc(M.fmtTime(model.trained_at))],
            ["Artifact", `<span class="mono">${M.esc(model.artifact)}</span>`],
            ["SHA-256", `<span class="mono" title="${M.esc(model.sha256)}">${M.esc(model.sha256.slice(0, 16))}…</span>`],
            ["scikit-learn", M.esc(model.sklearn_version)],
            ["Load time", `${Number(model.load_seconds).toFixed(2)} s`],
        ]);
    }

    function renderHeadline(model, ev) {
        const t = ev.final_model.test;
        const b = t.binary;
        $("testSubtitle").textContent = `${M.fmtNum(t.n_samples)} held-out flows · evaluated ${M.fmtTime(ev.generated_at, false)}`;
        $("staleChip").hidden = !(model.loaded && model.model_version !== ev.model_version);
        $("binaryMetrics").innerHTML =
            metric("Attack recall", M.fmtPct(b.attack_recall), `${M.fmtNum(b.confusion.fn)} attacks missed`) +
            metric("Attack precision", M.fmtPct(b.attack_precision)) +
            metric("False-positive rate", M.fmtPct(b.false_positive_rate, 3), `${M.fmtNum(b.confusion.fp)} false alerts / ${M.fmtNum(b.confusion.fp + b.confusion.tn)} benign`) +
            metric("False-negative rate", M.fmtPct(b.false_negative_rate, 3)) +
            metric("Binary accuracy", M.fmtPct(b.accuracy));
        $("multiMetrics").innerHTML =
            metric("Accuracy", M.fmtPct(t.accuracy)) +
            metric("Macro F1", M.fmtScore(t.macro_f1), "Unweighted mean over 12 classes") +
            metric("Weighted F1", M.fmtScore(t.weighted_f1)) +
            metric("Calibration error", Number(t.calibration.top_class_ece).toFixed(4), "ECE of top-class score");
    }

    function renderComparison(ev, audit) {
        const rows = [];
        const fmtRow = (name, n, acc, f1, rec, fpr, note) => `<tr><td>${name}</td><td class="num">${M.fmtNum(n)}</td>
            <td class="num">${acc == null ? "—" : M.fmtPct(acc)}</td><td class="num">${f1 == null ? "—" : M.fmtScore(f1)}</td>
            <td class="num">${rec == null ? "—" : M.fmtPct(rec)}</td><td class="num">${fpr == null ? "—" : M.fmtPct(fpr, 3)}</td>
            <td class="subtle">${note}</td></tr>`;
        if (audit && audit.available) {
            rows.push(fmtRow("Original multiclass model — original protocol", audit.historical_test_rows,
                audit.historical_accuracy, audit.historical_macro_f1, null, null,
                `Reproduced the recorded 99.75% / 0.9315. Class-capped test set (23% benign); ${M.fmtPct(audit.test_rows_duplicated_in_train, 1)} of test rows duplicated in training. Not comparable with the rows below.`));
        }
        const h = ev.historical_artifact_comparison;
        if (h && h.rows) {
            rows.push(fmtRow("Original multiclass model", h.rows, h.historical_artifact.accuracy, h.historical_artifact.macro_f1,
                h.historical_artifact.binary.attack_recall, h.historical_artifact.binary.false_positive_rate,
                "New test rows never in the original training file"));
            rows.push(fmtRow("<strong>New model</strong>", h.rows, h.new_model.accuracy, h.new_model.macro_f1,
                h.new_model.binary.attack_recall, h.new_model.binary.false_positive_rate, "Same rows as above"));
        }
        const base = ev.baseline_same_protocol.test;
        rows.push(fmtRow("Original configuration retrained (78 features)", base.n_samples, base.accuracy, base.macro_f1,
            base.binary.attack_recall, base.binary.false_positive_rate, "Same training data and test split as the new model"));
        const t = ev.final_model.test;
        rows.push(fmtRow("<strong>New model (61 features, tuned threshold)</strong>", t.n_samples, t.accuracy, t.macro_f1,
            t.binary.attack_recall, t.binary.false_positive_rate, "Selected on validation; test used once"));
        $("compareBody").innerHTML = rows.join("");
    }

    function renderPerClass(ev) {
        const pc = ev.final_model.test.per_class;
        $("perClassBody").innerHTML = Object.entries(pc).map(([c, v]) => `<tr>
            <td>${M.esc(c)}</td><td class="num">${v.precision.toFixed(4)}</td><td class="num">${v.recall.toFixed(4)}</td>
            <td class="num">${v.f1 < 0.9 ? `<span class="badge sev medium">${v.f1.toFixed(4)}</span>` : v.f1.toFixed(4)}</td>
            <td class="num">${M.fmtNum(v.support)}</td></tr>`).join("");
    }

    function renderConfusion(ev) {
        const { labels, matrix } = ev.final_model.test.confusion_matrix;
        const short = (l) => l.replace("Web Attack - ", "Web ").replace("DoS ", "DoS ");
        const table = document.createElement("table");
        table.className = "cm";
        table.innerHTML = `<thead><tr><th>True ↓ / Pred →</th>${labels.map((l) => `<th class="col" title="${M.esc(l)}">${M.esc(short(l))}</th>`).join("")}</tr></thead>`;
        const tbody = document.createElement("tbody");
        matrix.forEach((row, i) => {
            const total = row.reduce((a, b) => a + b, 0) || 1;
            const tr = document.createElement("tr");
            tr.innerHTML = `<th title="${M.esc(labels[i])}">${M.esc(short(labels[i]))}</th>`;
            row.forEach((n, j) => {
                const td = document.createElement("td");
                const frac = n / total;
                td.textContent = n === 0 ? "" : frac >= 0.995 ? "100" : frac < 0.0001 ? "<0.01" : (frac * 100).toFixed(frac < 0.01 ? 2 : 1);
                td.title = `True ${labels[i]} → predicted ${labels[j]}: ${n.toLocaleString()} flows (${(frac * 100).toFixed(2)}%)`;
                if (n > 0) {
                    const alpha = Math.max(0.12, Math.sqrt(frac));
                    // diagonal (correct) in rose, errors in danger red; dark text stays readable up to alpha 1
                    td.style.backgroundColor = i === j ? `rgba(232,121,169,${alpha * 0.75})` : `rgba(198,61,80,${alpha * 0.6})`;
                }
                tr.appendChild(td);
            });
            tbody.appendChild(tr);
        });
        table.appendChild(tbody);
        $("cmBox").innerHTML = "";
        $("cmBox").appendChild(table);
    }

    function renderImportance(ev) {
        M.renderBars($("importanceBars"), ev.feature_importance.slice(0, 15).map((f) => ({
            label: f.feature, value: f.mdi_importance,
        })), { valueFmt: (v) => Number(v).toFixed(4) });
    }

    function renderThreshold(ev) {
        const table = ev.final_model.threshold_table_validation;
        const chosen = ev.final_model.attack_threshold;
        $("thresholdSubtitle").textContent = `Validation split · selected threshold ${chosen} (highest recall with FPR ≤ 0.1%)`;
        Charts.upsert("thresholdChart", () => ({
            type: "line",
            data: { labels: [], datasets: [
                { label: "Attack recall (%)", data: [], borderColor: Charts.COLORS.success, borderWidth: 2, pointRadius: 0, yAxisID: "y" },
                { label: "False-positive rate (%)", data: [], borderColor: Charts.COLORS.accent, borderWidth: 2, pointRadius: 0, yAxisID: "y1" },
            ] },
            options: {
                interaction: { mode: "index", intersect: false },
                plugins: { legend: { position: "bottom" } },
                scales: {
                    x: { title: { display: true, text: "Threshold on P(attack)" }, ticks: { maxTicksLimit: 10 } },
                    y: { title: { display: true, text: "Recall %" } },
                    y1: { position: "right", title: { display: true, text: "FPR %" }, grid: { drawOnChartArea: false } },
                },
            },
        }), (chart) => {
            chart.data.labels = table.map((r) => r.threshold.toFixed(2));
            chart.data.datasets[0].data = table.map((r) => r.attack_recall * 100);
            chart.data.datasets[1].data = table.map((r) => r.false_positive_rate * 100);
        });
    }

    function renderAudit(audit, dataset) {
        const s = dataset.splits || {};
        const pairs = [
            ["Raw rows", M.fmtNum(dataset.raw_rows)],
            ["Duplicates removed", M.fmtNum(dataset.exact_duplicates_removed)],
            ["Rows after dedup", M.fmtNum(dataset.rows_after_dedup)],
            ["Train / val / test", `${M.fmtNum(s.train)} / ${M.fmtNum(s.val)} / ${M.fmtNum(s.test)}`],
        ];
        if (audit.available) {
            pairs.push(["Original test rows duplicated in train", M.fmtPct(audit.test_rows_duplicated_in_train, 1)]);
            pairs.push(["Original demo rows seen by binary model", M.fmtPct(audit.demo_rows_seen_by_binary_model, 1)]);
        }
        $("auditBox").innerHTML = kv(pairs);
    }

    function renderPerf(ev, runtime) {
        const p = ev.performance;
        const pairs = [
            ["Artifact size", `${p.artifact_size_mb.toFixed(1)} MB (compressed)`],
            ["Artifact load", `${p.artifact_load_seconds.toFixed(2)} s`],
            ["1-flow latency (offline)", `median ${p.single_flow_latency_ms_median.toFixed(1)} ms · p95 ${p.single_flow_latency_ms_p95.toFixed(1)} ms`],
            ["Batch throughput", `${M.fmtNum(Math.round(p.test_batch_throughput_flows_per_s))} flows/s`],
        ];
        pairs.push(["Live server inference", runtime.count
            ? `median ${runtime.median_ms.toFixed(1)} ms · p95 ${runtime.p95_ms.toFixed(1)} ms (${M.fmtNum(runtime.count)} samples)`
            : "No predictions served yet by this server process"]);
        $("perfBox").innerHTML = kv(pairs);
    }

    function renderRare(ev) {
        const r = ev.final_model.rare_unseen_attacks;
        $("rareBox").innerHTML = `<div class="table-wrap"><table class="data"><thead><tr><th>Class</th><th class="num">Flagged as attack</th></tr></thead><tbody>
            ${Object.entries(r).map(([k, v]) => `<tr><td>${M.esc(k)}</td><td class="num">${v.flagged_as_attack} / ${v.rows}</td></tr>`).join("")}
            </tbody></table></div>
            <p class="subtle mt">A supervised classifier mostly fails on attack types it never saw. This is a real limitation for novel attacks.</p>`;
    }

    function renderMethod(ev) {
        const m = ev.methodology;
        $("methodBox").innerHTML = `<dl class="kv">
            ${kv([["Dataset", M.esc(m.dataset)], ["De-duplication", M.esc(m.deduplication)], ["Split", M.esc(m.split)],
                  ["Model selection", M.esc(m.model_selection)], ["Threshold", M.esc(m.threshold)],
                  ["Test usage", M.esc(m.test_usage)], ["Rare classes", M.esc(m.rare_classes)]])}</dl>
            <h3 class="subtle mt">Limitations</h3><ul>${m.limitations.map((l) => `<li>${M.esc(l)}</li>`).join("")}
            <li>“Destination Port” is among the most influential features; port-based shortcuts may not transfer to other networks.</li></ul>`;
    }

    async function load() {
        let data;
        try {
            data = await M.api("/api/model");
        } catch (err) {
            $("modelError").innerHTML = `<div class="error-state">Could not load model information: ${M.esc(err.message)}</div>`;
            return;
        }
        const ev = data.evaluation;
        renderCard(data.model, ev);
        if (!ev) {
            $("modelError").innerHTML = '<div class="notice warn">No evaluation results found (results/evaluation/final_evaluation.json). Run <span class="mono">python -m training.train_final</span>.</div>';
            return;
        }
        renderHeadline(data.model, ev);
        renderComparison(ev, data.historical_audit);
        renderPerClass(ev);
        renderConfusion(ev);
        renderImportance(ev);
        renderThreshold(ev);
        renderAudit(data.historical_audit, data.dataset);
        renderPerf(ev, data.runtime_latency);
        renderRare(ev);
        renderMethod(ev);
    }

    document.addEventListener("DOMContentLoaded", load);
})();
