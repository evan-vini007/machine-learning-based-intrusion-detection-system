// =========================================================
// ML-IDS DASHBOARD
// =========================================================


async function loadStats() {

    try {

        const response =
            await fetch("/api/stats");

        const data =
            await response.json();


        document.getElementById(
            "totalEvents"
        ).textContent = data.total;


        document.getElementById(
            "attackEvents"
        ).textContent = data.attacks;


        document.getElementById(
            "safeEvents"
        ).textContent = data.benign;


    } catch (error) {

        console.error(
            "Stats error:",
            error
        );

    }
}


// =========================================================
// ACTIVITY
// =========================================================

async function loadActivity() {

    try {

        const response =
            await fetch("/api/history");

        const data =
            await response.json();


        const container =
            document.getElementById(
                "activityList"
            );


        if (!data.length) {

            container.innerHTML = `
                <div class="empty">
                    No detection events yet.
                    <br>
                    Run a real test scan.
                </div>
            `;

            return;
        }


        const latest =
            data.slice(-5).reverse();


        container.innerHTML =
            latest.map(row => {

                const attack =
                    row.prediction === "ATTACK";


                return `

                    <div class="activity-row">

                        <div class="activity-icon ${
                            attack ? "danger" : ""
                        }">

                            ${attack ? "!" : "✓"}

                        </div>


                        <div class="activity-text">

                            <strong>
                                ${
                                    attack
                                    ? row.attack_type
                                    : "Benign Traffic"
                                }
                            </strong>

                            <span>
                                ${
                                    row.confidence
                                }% confidence
                            </span>

                        </div>


                        <div class="activity-time">

                            ${
                                row.timestamp
                            }

                        </div>

                    </div>

                `;

            }).join("");


    } catch (error) {

        console.error(
            "Activity error:",
            error
        );

    }

}


// =========================================================
// REAL TEST SCAN
// =========================================================

async function runTestScan() {

    const button =
        document.querySelector(
            ".btn-primary"
        );


    button.disabled = true;

    button.textContent =
        "SCANNING...";


    try {

        const response =
            await fetch(
                "/api/test-sample"
            );


        const data =
            await response.json();


        if (!data.success) {

            alert(
                "Detection failed: " +
                data.error
            );

            return;
        }


        const result =
            data.result;


        const container =
            document.getElementById(
                "dashboardResult"
            );


        const attack =
            result.prediction === "ATTACK";


        container.innerHTML = `

            <div class="result-card ${
                attack
                ? "danger"
                : "safe"
            }">

                <div class="result-status">

                    <div class="status-icon">

                        ${
                            attack
                            ? "⚠"
                            : "✓"
                        }

                    </div>


                    <div>

                        <h3>
                            ${
                                attack
                                ? "THREAT DETECTED"
                                : "TRAFFIC ALLOWED"
                            }
                        </h3>

                        <p>
                            Real CICIDS2017 test sample analyzed
                        </p>

                    </div>

                </div>


                <div class="result-grid">

                    <div class="result-item">

                        <span>
                            Prediction
                        </span>

                        <strong>
                            ${result.prediction}
                        </strong>

                    </div>


                    <div class="result-item">

                        <span>
                            Attack Type
                        </span>

                        <strong>
                            ${result.attack_type}
                        </strong>

                    </div>


                    <div class="result-item">

                        <span>
                            Confidence
                        </span>

                        <strong>
                            ${
                                (
                                    result.confidence
                                    * 100
                                ).toFixed(2)
                            }%
                        </strong>

                    </div>


                    <div class="result-item">

                        <span>
                            Risk
                        </span>

                        <strong>
                            ${result.risk}
                        </strong>

                    </div>


                    <div class="result-item">

                        <span>
                            Action
                        </span>

                        <strong>
                            ${result.status}
                        </strong>

                    </div>

                </div>

            </div>

        `;


        await loadStats();
        await loadActivity();


    } catch (error) {

        console.error(error);

        alert(
            "Unable to contact IDS server."
        );

    }


    button.disabled = false;

    button.textContent =
        "RUN REAL TEST";
}


// =========================================================
// INITIALIZE
// =========================================================

loadStats();
loadActivity();

setInterval(
    loadStats,
    10000
);

setInterval(
    loadActivity,
    10000
);