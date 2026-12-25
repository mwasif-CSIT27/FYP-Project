# Defense Guard: Hybrid ML-NIDPS

Defense Guard combines Suricata telemetry with machine-learning inference, decision fusion, role-aware explanations, and a SOC dashboard. Detection and response recommendations are advisory; response actions require operator approval.

## Repository layout

- `nidps_pipeline/` - Ingestion, inference, fusion, explainability, dashboard, training, tests, models, and reports.
- `start_system/` - Unified application entry point and Windows live launcher.
- `deploy/windows/` - Windows/IIS deployment templates and validation scripts.
- `research_paper/` - Research metrics and publication tables.
- `APEX_IDS2026_Dataset_Analysis_Report.pdf` - Dataset analysis report.

See [the pipeline guide](nidps_pipeline/README.md) for architecture, configuration, testing, and deployment details.

## Docker Compose (local development)

Docker Desktop or another Docker Engine must be running. Compose starts the app, Redis, and PostgreSQL; the app waits until both data services pass their health checks. Redis/PostgreSQL persistence uses named volumes. Only the dashboard is published, bound to localhost; Redis and PostgreSQL stay on the private Compose network.

```powershell
Copy-Item docker/.env.example docker/.env
notepad docker/.env
# Set NIDPS_DB_PASSWORD to a generated value, e.g. python -c "import secrets; print(secrets.token_urlsafe(32))"
docker compose --project-directory . -f docker/compose.yaml --env-file docker/.env up --build -d
docker compose --project-directory . -f docker/compose.yaml --env-file docker/.env ps
```

Open `http://127.0.0.1:8000`. View startup output with `docker compose --project-directory . -f docker/compose.yaml --env-file docker/.env logs -f app`; verify Redis with `docker compose --project-directory . -f docker/compose.yaml --env-file docker/.env exec redis redis-cli ping`.

This Compose setup is for local development, not production: its Redis service has no ACL password. Live Suricata capture remains on the Windows host; the app container can read EVE logs from `nidps_pipeline/suricata/logs`. For production deployment requirements, use the pipeline guide.

## Quick start (Windows)

Create a virtual environment and install the project dependencies:

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r nidps_pipeline\requirements.txt
```

Run the unit tests:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s nidps_pipeline\tests -p "test_*.py"
```

Start the complete live system. The launcher lists active capture interfaces so you can select one; it exits without starting downstream layers if live capture cannot start:

```powershell
.\.venv\Scripts\python.exe start_system\app.py
```

Open the dashboard at `http://127.0.0.1:8000`. The launcher also reports the selected capture adapter and its private IP. The dashboard reads real stored pipeline records and refreshes from the running system; existing database history is retained. On the first visit in development, create the SOC Manager account in the setup screen; later visits require that username and password. Production sign-in remains Microsoft Entra ID. The dashboard's network topology uses only stored live pipeline decisions.

The app stays bound to loopback. A private `192.168.x.x` capture-interface address is not itself a dashboard URL: access from other devices is enabled only through the authenticated HTTPS reverse proxy configured with `NIDPS_PUBLIC_BASE_URL` and Entra ID. When that production endpoint is configured, the launcher prints it; otherwise LAN access is explicitly reported as disabled. Do not bind the dashboard directly to `0.0.0.0` or expose port 8000 over plain HTTP.

The first-run screen can optionally offer a browser download of the Manager credentials as a plaintext `.txt` file after you explicitly confirm. Move it to an approved password vault and securely remove the download; credentials are not stored in the repository. For organizational deployment, use the placeholder-only [production environment template](deploy/windows/production.env.example) and follow the deployment gates in [the pipeline guide](nidps_pipeline/README.md).

You can select a known adapter without the prompt using `--interface "Ethernet"`. `--no-suricata` is an explicit partial mode that starts Layers 2-6 without live Layer 1 capture. For preflight or other options, run `.\.venv\Scripts\python.exe start_system\app.py --help`.

While running, the terminal refreshes a fixed live-status panel every 10 seconds instead of appending status lines. It shows capture/EVE freshness, ingestion and inference totals, fusion/XAI progress, dashboard readiness, and the latest layer error.

Keep local secrets in an untracked `.env` file. Never commit production credentials or real network data.
