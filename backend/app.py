from flask import Flask, render_template, jsonify
from pathlib import Path
from datetime import datetime
import json
import random
import pandas as pd

from backend.predictor import predict_traffic


# =========================================================
# PROJECT PATHS
# =========================================================

BASE_DIR = Path(__file__).resolve().parent.parent

DATA_FILE = (
    BASE_DIR
    / "data"
    / "processed"
    / "X_test.csv"
)

HISTORY_FILE = (
    BASE_DIR
    / "data"
    / "processed"
    / "detection_history.json"
)


# =========================================================
# FLASK APP
# =========================================================

app = Flask(
    __name__,
    template_folder=str(
        BASE_DIR / "frontend" / "templates"
    ),
    static_folder=str(
        BASE_DIR / "frontend"
    ),
    static_url_path="/static"
)


# =========================================================
# PAGE ROUTES
# =========================================================

@app.route("/")
def dashboard():

    return render_template(
        "dashboard.html"
    )


@app.route("/detection")
def detection():

    return render_template(
        "detection.html"
    )


@app.route("/history")
def history():

    return render_template(
        "history.html"
    )


@app.route("/analytics")
def analytics():

    return render_template(
        "analytics.html"
    )


# =========================================================
# HISTORY STORAGE
# =========================================================

def load_history():

    if not HISTORY_FILE.exists():

        return []

    try:

        with open(
            HISTORY_FILE,
            "r",
            encoding="utf-8"
        ) as file:

            data = json.load(file)

        if isinstance(data, list):

            return data

        return []

    except Exception as error:

        print(
            "History read error:",
            error
        )

        return []


def save_history(history):

    HISTORY_FILE.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    temporary_file = (
        HISTORY_FILE.with_suffix(".tmp")
    )

    try:

        with open(
            temporary_file,
            "w",
            encoding="utf-8"
        ) as file:

            json.dump(
                history,
                file,
                indent=4
            )

        temporary_file.replace(
            HISTORY_FILE
        )

    except Exception as error:

        print(
            "History save error:",
            error
        )

        if temporary_file.exists():

            temporary_file.unlink()

        raise


# =========================================================
# BACKEND TEST
# =========================================================

@app.route("/api/test")
def api_test():

    return jsonify({

        "success": True,

        "message":
            "ML-IDS backend is connected",

        "server":
            "Flask",

        "time":
            datetime.now().strftime(
                "%Y-%m-%d %H:%M:%S"
            )

    })


# =========================================================
# REAL ML DETECTION
# =========================================================

@app.route(
    "/api/detect-real",
    methods=["GET"]
)
def detect_real():

    try:

        print()
        print("=" * 60)
        print("REAL ML-IDS DETECTION REQUEST")
        print("=" * 60)


        # -------------------------------------------------
        # CHECK DATASET
        # -------------------------------------------------

        if not DATA_FILE.exists():

            return jsonify({

                "success": False,

                "error":
                    f"X_test.csv not found at "
                    f"{DATA_FILE}"

            }), 500


        # -------------------------------------------------
        # LOAD DATASET
        # -------------------------------------------------

        df = pd.read_csv(
            DATA_FILE
        )


        print(
            "Dataset loaded:",
            len(df),
            "rows"
        )


        if df.empty:

            return jsonify({

                "success": False,

                "error":
                    "X_test.csv contains no rows"

            }), 500


        # -------------------------------------------------
        # RANDOM REAL TEST SAMPLE
        # -------------------------------------------------

        sample_index = random.randrange(
            len(df)
        )


        sample = (
            df.iloc[sample_index]
            .to_dict()
        )


        print(
            "Testing row:",
            sample_index
        )


        # -------------------------------------------------
        # ACTUAL RANDOM FOREST PREDICTION
        # -------------------------------------------------

        result = predict_traffic(
            sample
        )


        prediction = str(
            result.get(
                "prediction",
                "UNKNOWN"
            )
        ).upper()


        attack_type = result.get(
            "attack_type",
            "None"
        )


        confidence = float(
            result.get(
                "confidence",
                0
            )
        )


        risk = str(
            result.get(
                "risk",
                "LOW"
            )
        ).upper()


        status = result.get(
            "status"
        )


        if not status:

            if prediction == "ATTACK":

                status = "BLOCKED"

            else:

                status = "ALLOWED"


        # -------------------------------------------------
        # LOAD EXISTING HISTORY
        # -------------------------------------------------

        history = load_history()


        # -------------------------------------------------
        # GENERATE SAFE ID
        # -------------------------------------------------

        if history:

            existing_ids = []

            for item in history:

                try:

                    existing_ids.append(
                        int(
                            item.get(
                                "id",
                                0
                            )
                        )
                    )

                except Exception:

                    pass


            detection_id = (
                max(existing_ids) + 1
                if existing_ids
                else 1
            )

        else:

            detection_id = 1


        # -------------------------------------------------
        # CREATE DETECTION RECORD
        # -------------------------------------------------

        detection = {

            "id":
                detection_id,

            "timestamp":
                datetime.now().strftime(
                    "%Y-%m-%d %H:%M:%S"
                ),

            "sample_index":
                int(sample_index),

            "prediction":
                prediction,

            "attack_type":
                str(attack_type),

            "confidence":
                confidence,

            "risk":
                risk,

            "status":
                str(status)

        }


        # -------------------------------------------------
        # SAVE
        # -------------------------------------------------

        history.append(
            detection
        )

        save_history(
            history
        )


        print()
        print("-" * 60)
        print(
            "Prediction :",
            prediction
        )
        print(
            "Attack     :",
            attack_type
        )
        print(
            "Confidence :",
            f"{confidence * 100:.2f}%"
        )
        print(
            "Risk       :",
            risk
        )
        print(
            "Status     :",
            status
        )
        print(
            "History    :",
            len(history),
            "records"
        )
        print(
            "Saved      : YES"
        )
        print("-" * 60)


        # -------------------------------------------------
        # RETURN RESULT
        # -------------------------------------------------

        return jsonify({

            "success": True,

            **detection

        })


    except Exception as error:

        print()
        print("BACKEND ERROR:")
        print(error)


        return jsonify({

            "success": False,

            "error":
                str(error)

        }), 500


# =========================================================
# HISTORY API
# =========================================================

@app.route("/api/history")
def api_history():

    history = load_history()

    return jsonify(
        history[::-1]
    )


# =========================================================
# DASHBOARD STATS
# =========================================================

@app.route("/api/stats")
def api_stats():

    history = load_history()


    attacks = [

        item
        for item in history

        if str(
            item.get(
                "prediction",
                ""
            )
        ).upper() == "ATTACK"

    ]


    benign = [

        item
        for item in history

        if str(
            item.get(
                "prediction",
                ""
            )
        ).upper() == "BENIGN"

    ]


    high = [

        item
        for item in history

        if str(
            item.get(
                "risk",
                ""
            )
        ).upper() in [
            "HIGH",
            "CRITICAL"
        ]

    ]


    medium = [

        item
        for item in history

        if str(
            item.get(
                "risk",
                ""
            )
        ).upper() == "MEDIUM"

    ]


    low = [

        item
        for item in history

        if str(
            item.get(
                "risk",
                ""
            )
        ).upper() == "LOW"

    ]


    blocked = [

        item
        for item in history

        if str(
            item.get(
                "status",
                ""
            )
        ).upper() == "BLOCKED"

    ]


    attack_types = {}


    for item in attacks:

        attack = str(
            item.get(
                "attack_type",
                "Unknown"
            )
        )


        if attack.lower() == "none":

            continue


        attack_types[attack] = (
            attack_types.get(
                attack,
                0
            ) + 1
        )


    return jsonify({

        "total":
            len(history),

        "attacks":
            len(attacks),

        "benign":
            len(benign),

        "blocked":
            len(blocked),

        "high":
            len(high),

        "medium":
            len(medium),

        "low":
            len(low),

        "attack_types":
            attack_types,

        "recent":
            history[-10:][::-1]

    })


# =========================================================
# ANALYTICS API
# =========================================================

@app.route("/api/analytics")
def api_analytics():

    history = load_history()


    # -----------------------------------------------------
    # BASIC COUNTS
    # -----------------------------------------------------

    total_events = len(
        history
    )


    attacks = [

        item
        for item in history

        if str(
            item.get(
                "prediction",
                ""
            )
        ).upper() == "ATTACK"

    ]


    benign = [

        item
        for item in history

        if str(
            item.get(
                "prediction",
                ""
            )
        ).upper() == "BENIGN"

    ]


    blocked = [

        item
        for item in history

        if str(
            item.get(
                "status",
                ""
            )
        ).upper() == "BLOCKED"

    ]


    # -----------------------------------------------------
    # RISK COUNTS
    # -----------------------------------------------------

    risk_distribution = {

        "LOW": 0,

        "MEDIUM": 0,

        "HIGH": 0,

        "CRITICAL": 0

    }


    for item in history:

        risk = str(
            item.get(
                "risk",
                "LOW"
            )
        ).upper()


        if risk in risk_distribution:

            risk_distribution[risk] += 1


    # -----------------------------------------------------
    # ATTACK DISTRIBUTION
    # -----------------------------------------------------

    attack_distribution = {}


    for item in attacks:

        attack_type = str(
            item.get(
                "attack_type",
                "Unknown"
            )
        )


        if attack_type.lower() == "none":

            continue


        attack_distribution[
            attack_type
        ] = (

            attack_distribution.get(
                attack_type,
                0
            ) + 1

        )


    # -----------------------------------------------------
    # DETECTION ACTIVITY
    # -----------------------------------------------------

    activity = []


    for item in history:

        timestamp = item.get(
            "timestamp",
            ""
        )


        activity.append({

            "time":
                timestamp,

            "count":
                1

        })


    # -----------------------------------------------------
    # RECENT DETECTIONS
    # -----------------------------------------------------

    recent = (
        history[-10:][::-1]
    )


    # -----------------------------------------------------
    # RESPONSE
    # -----------------------------------------------------

    return jsonify({

        "success": True,

        "total_events":
            total_events,

        "total":
            total_events,

        "attacks":
            len(attacks),

        "total_attacks":
            len(attacks),

        "benign":
            len(benign),

        "total_benign":
            len(benign),

        "blocked":
            len(blocked),

        "total_blocked":
            len(blocked),

        "risk_distribution":
            risk_distribution,

        "risk_levels":
            risk_distribution,

        "attack_distribution": [

            {

                "attack_type":
                    attack,

                "type":
                    attack,

                "label":
                    attack,

                "count":
                    count,

                "value":
                    count

            }

            for attack, count
            in attack_distribution.items()

        ],

        "attack_categories": [

            {

                "attack_type":
                    attack,

                "count":
                    count

            }

            for attack, count
            in attack_distribution.items()

        ],

        "activity":
            activity,

        "detection_activity":
            activity,

        "recent_detections":
            recent,

        "history":
            recent,

        "detections":
            recent

    })


# =========================================================
# CLEAR HISTORY
# =========================================================

@app.route(
    "/api/history/clear",
    methods=["POST"]
)
def clear_history():

    save_history([])


    print(
        "Detection history cleared."
    )


    return jsonify({

        "success": True,

        "message":
            "Detection history cleared"

    })


# =========================================================
# RUN SERVER
# =========================================================

if __name__ == "__main__":

    print()
    print("=" * 60)
    print(
        "        ML-IDS SECURITY OPERATIONS CENTER"
    )
    print("=" * 60)

    print()

    print(
        "Dashboard : "
        "http://127.0.0.1:5000"
    )

    print(
        "Detection : "
        "http://127.0.0.1:5000/detection"
    )

    print(
        "History   : "
        "http://127.0.0.1:5000/history"
    )

    print(
        "Analytics : "
        "http://127.0.0.1:5000/analytics"
    )

    print(
        "API Test  : "
        "http://127.0.0.1:5000/api/test"
    )

    print(
        "Analytics API : "
        "http://127.0.0.1:5000/api/analytics"
    )

    print("=" * 60)
    print()


    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True
    )