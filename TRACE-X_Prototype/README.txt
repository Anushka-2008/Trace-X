TRACE-X — QUISHING-TO-INCIDENT INTELLIGENCE
Prototype based on your TRACE-X idea submission PPT.

RUN ON WINDOWS
1. Extract this ZIP.
2. Install Python 3.10 or 3.11 from https://www.python.org/downloads/ and enable "Add Python to PATH".
3. Double-click run.bat. First run installs the required packages (internet required).
4. Wait until the terminal says TRACE-X starting.
5. Open http://127.0.0.1:8000 in Chrome or Edge.
6. Keep the terminal open during the demo. Ctrl+C stops the server.

IMPLEMENTED FEATURES
- QR image upload and decoding using OpenCV.
- URL normalization (scheme, host and path).
- Explainable URL heuristic checks and 0–100 triage score.
- Safety: suspicious destinations are NOT opened, fetched or redirected.
- Authentication CSV import (timestamp, user, status, ip).
- SQLite event storage, created automatically as trace_x.db.
- 60-minute event correlation and incident candidate scoring.
- Incident cards with uncertainty disclaimer.
- Event timeline with timestamp, source, type, severity and summary.
- Evidence relationship diagram.
- Analyst JSON report: http://127.0.0.1:8000/api/report
- CSV export button on dashboard.
- Synthetic demo incident preloaded on first run.

DEMO SCRIPT
1. Start app; show the preloaded synthetic incident and timeline.
2. URL tab: enter https://secure-login-example.invalid/verify and click Analyze URL.
   Expected: High risk due to account-action wording and reserved demo domain.
3. Auth logs tab: upload sample_auth_logs.csv and click Import & correlate.
   Expected: four events added and shown in timeline.
4. QR tab: upload a QR PNG/JPG containing a URL. QR is decoded and analyzed without opening its destination.
5. Click Run correlation; show incident cards, timeline, CSV export and JSON report.

CSV EXAMPLE
timestamp,user,status,ip
2026-12-28T18:00:00+00:00,student.demo,failed,198.51.100.24

IMPORTANT LIMITATIONS — BE HONEST WITH JUDGES
- This is a working academic prototype, not a production SOC platform.
- URL checks are transparent heuristics, not a trained ML model or live threat-intelligence lookup.
- Redirect chains are not followed because suspicious destinations must not be opened automatically.
- Authentication input is controlled CSV/synthetic data; no live identity-provider integration.
- Correlation uses a prototype 60-minute time window. Its score is an investigation-priority score, NOT a probability or proof of compromise.
- Evidence graph is an explanatory prototype visualization.
- Do not upload real sensitive login logs for the public demo.

TROUBLESHOOTING
- If 'py' is not recognized, reinstall Python and enable PATH.
- If port 8000 is busy, close the other application using it.
- If package installation fails, check internet and run: python -m pip install -r requirements.txt
- If QR cannot be decoded, use a clear, high-resolution PNG/JPG QR image.

PPT ALIGNMENT
Capture: QR, URL and authentication log intake.
Analyze: QR decode, URL normalization and rule-based indicators.
Correlate: time-window rules and evidence scoring.
Explain: incident candidates, timeline, relationship map and analyst report.
