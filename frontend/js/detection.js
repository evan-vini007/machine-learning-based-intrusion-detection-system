document.addEventListener("DOMContentLoaded", function () {

    console.log("================================");
    console.log("ML-IDS DETECTION JS STARTED");
    console.log("================================");


    const button =
        document.getElementById("runTestBtn");


    if (!button) {

        console.error(
            "❌ runTestBtn NOT FOUND"
        );

        return;
    }


    console.log(
        "✅ Detection button found"
    );


    button.addEventListener(
        "click",
        runRealDetection
    );


    async function runRealDetection() {

        console.log(
            "🚀 Starting real detection..."
        );


        button.disabled = true;

        button.innerHTML =
            "⏳ ANALYZING REAL CICIDS2017 SAMPLE...";


        try {

            /*
             * IMPORTANT
             *
             * Use the SAME Flask server
             * that served this page.
             */

            const apiUrl =
                window.location.origin +
                "/api/detect-real";


            console.log(
                "Request URL:",
                apiUrl
            );


            const response =
                await fetch(
                    apiUrl,
                    {
                        method: "GET",

                        headers: {
                            "Accept":
                                "application/json"
                        },

                        cache: "no-store"
                    }
                );


            console.log(
                "HTTP Status:",
                response.status
            );


            if (!response.ok) {

                const text =
                    await response.text();

                console.error(
                    "Backend response:",
                    text
                );

                throw new Error(
                    "Backend returned HTTP " +
                    response.status
                );
            }


            const result =
                await response.json();


            console.log(
                "================================"
            );

            console.log(
                "REAL MODEL RESULT"
            );

            console.log(
                result
            );

            console.log(
                "================================"
            );


            if (!result.success) {

                throw new Error(
                    result.error ||
                    "Detection failed"
                );
            }


            // =========================================
            // UPDATE PREDICTION
            // =========================================

            setText(
                "predictionText",
                result.prediction
            );


            setText(
                "attackType",
                result.attack_type
            );


            setText(
                "confidence",
                formatConfidence(
                    result.confidence
                )
            );


            setText(
                "risk",
                result.risk
            );


            setText(
                "status",
                result.status
            );


            setText(
                "sampleIndex",
                result.sample_index
            );


            setText(
                "detectionId",
                "#" + result.id
            );


            setText(
                "detectionTime",
                result.timestamp
            );


            // =========================================
            // CONFIDENCE
            // =========================================

            const percentage =
                result.confidence * 100;


            setText(
                "confidenceLabel",
                percentage.toFixed(2) + "%"
            );


            const bar =
                document.getElementById(
                    "confidenceBar"
                );


            if (bar) {

                bar.style.width =
                    percentage + "%";
            }


            // =========================================
            // PREDICTION BADGE
            // =========================================

            const badge =
                document.getElementById(
                    "prediction"
                );


            if (badge) {

                badge.className =
                    "badge";


                if (
                    result.prediction ===
                    "ATTACK"
                ) {

                    badge.classList.add(
                        "badge-attack"
                    );

                    badge.textContent =
                        "🔴 ATTACK";

                } else {

                    badge.classList.add(
                        "badge-benign"
                    );

                    badge.textContent =
                        "🟢 BENIGN";
                }
            }


            // =========================================
            // RISK COLOR
            // =========================================

            const riskElement =
                document.getElementById(
                    "risk"
                );


            if (riskElement) {

                riskElement.className =
                    "value";


                if (
                    result.risk ===
                    "HIGH"
                ) {

                    riskElement.classList.add(
                        "high"
                    );

                } else if (
                    result.risk ===
                    "MEDIUM"
                ) {

                    riskElement.classList.add(
                        "medium"
                    );

                } else {

                    riskElement.classList.add(
                        "low"
                    );
                }
            }


            console.log(
                "✅ Detection completed"
            );

            console.log(
                "✅ Detection saved"
            );


        } catch (error) {

            console.error(
                "❌ ML-IDS CONNECTION ERROR"
            );

            console.error(
                error
            );


            alert(
                "Unable to communicate with the ML-IDS backend.\n\n" +
                "Backend test:\n" +
                window.location.origin +
                "/api/test"
            );


        } finally {

            button.disabled = false;

            button.innerHTML =
                "🚀 RUN REAL TEST SAMPLE";
        }

    }


    function setText(
        id,
        value
    ) {

        const element =
            document.getElementById(id);


        if (element) {

            element.textContent =
                value ?? "—";
        }
    }


    function formatConfidence(
        value
    ) {

        return (
            Number(value) * 100
        ).toFixed(2) + "%";
    }

});