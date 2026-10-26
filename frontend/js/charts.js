/* Chart.js theme + helpers that update charts in place instead of rebuilding them. */
"use strict";

const Charts = (() => {
    // mirrors the tokens in css/style.css (white + light pink theme)
    const COLORS = {
        accent: "#d9578b",      // rose: attack / highlighted series
        accentSoft: "#f6c9dc",
        success: "#23865b",
        benign: "#8fcfae",      // soft green for benign volume so attacks stand out
        warning: "#b7791f",
        danger: "#c63d50",
        info: "#5576a8",
        critical: "#9e1f3a",
        text: "#766b74",
        grid: "#f3e4eb",
    };
    // categorical palette for attack classes: rose tones balanced with distinct neutrals
    const PALETTE = ["#d9578b", "#5576a8", "#e879a9", "#b7791f", "#23865b", "#9e1f3a",
                     "#f2a7c6", "#8a7f88", "#7e9cc9", "#c7477b", "#d9b26b", "#b9aeb6"];
    const SEVERITY_COLORS = { critical: COLORS.critical, high: COLORS.danger, medium: COLORS.warning,
                              low: COLORS.info, info: "#cdbfc8" };

    const available = typeof window.Chart !== "undefined";
    if (available) {
        Chart.defaults.color = COLORS.text;
        Chart.defaults.font.family = '"Segoe UI", Inter, system-ui, sans-serif';
        Chart.defaults.font.size = 12;
        Chart.defaults.borderColor = COLORS.grid;
        Chart.defaults.animation.duration = 250;
        Chart.defaults.plugins.legend.labels.boxWidth = 12;
        Chart.defaults.plugins.tooltip.backgroundColor = "#ffffff";
        Chart.defaults.plugins.tooltip.titleColor = "#29232b";
        Chart.defaults.plugins.tooltip.bodyColor = "#4a4049";
        Chart.defaults.plugins.tooltip.borderColor = "#f1dce5";
        Chart.defaults.plugins.tooltip.padding = 10;
        Chart.defaults.plugins.tooltip.borderWidth = 1;
        Chart.defaults.maintainAspectRatio = false;
    }

    const registry = new Map();

    /* Create the chart once, afterwards only replace data and call update(). */
    function upsert(canvasId, build, applyData) {
        if (!available) {
            const c = document.getElementById(canvasId);
            if (c && c.parentElement) {
                c.parentElement.innerHTML = '<div class="empty-state">Charts unavailable (Chart.js failed to load).</div>';
            }
            return null;
        }
        let chart = registry.get(canvasId);
        if (!chart) {
            const canvas = document.getElementById(canvasId);
            if (!canvas) return null;
            chart = new Chart(canvas, build());
            registry.set(canvasId, chart);
        }
        applyData(chart);
        chart.update();
        return chart;
    }

    return { COLORS, PALETTE, SEVERITY_COLORS, upsert, available };
})();
