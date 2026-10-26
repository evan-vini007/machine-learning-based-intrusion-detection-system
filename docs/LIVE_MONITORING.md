# Live network monitoring — status and integration design

## Current status: not implemented

The repository contains an empty `capture/` folder and `scapy` in the original
virtual environment, but **no flow collector**. The application therefore runs in
**offline analysis mode** only and says so in the UI (`Live capture: not installed`)
and in `/api/health` and `/api/monitoring/status`.

Why it was not built in this upgrade:

1. The model consumes the 78 bidirectional flow statistics produced by
   **CICFlowMeter** (flow timeouts, active/idle periods, bulk statistics, header
   lengths, `Init_Win_bytes_*`, …). A home-made scapy extractor would compute these
   differently, and the model would silently receive out-of-distribution inputs.
   Feature parity must be validated before any live prediction is trusted.
2. Packet capture on Windows needs Npcap and administrator rights.
3. Capture must only be performed on networks you own or are authorised to monitor.

## Recommended integration

```
[authorised interface] -> CICFlowMeter (Java, official) -> flow CSV files (rolling)
        -> collector service (new: capture/collector.py)
             - watches the output folder, reads only completed rows
             - maps CICFlowMeter column names to the training schema
             - POSTs batches to /api/predict with "ref" = flow id / 5-tuple hash
        -> ML-IDS API (validation, prediction, severity, incidents)
```

Design rules for the collector:

* **Separate process.** Collection failures must never block or crash the web app;
  the app only sees validated API requests.
* **Explicit mode.** Add a `source = "live_capture"` value and a start/stop control
  that reports real state (last flow time, flows/min, errors), never a static
  "LIVE" badge.
* **Schema validation.** Before enabling, replay a CICIDS2017 PCAP through the
  collector and compare its features with the published CSVs; reject the
  integration if distributions differ materially.
* **Privacy.** Send only the flow statistics; do not store payloads. If IPs are
  needed for investigation, store them in a separate, access-controlled field.
* **Back-pressure.** Batch up to `MLIDS_MAX_BATCH_ROWS` flows per request and drop
  (with a counter) rather than queue unboundedly.

Until such a validated collector exists, CSV upload of CICFlowMeter output is the
supported way to analyse traffic captured elsewhere.
