# ML-Powered Malware and Intrusion Detection System

A live cybersecurity dashboard that combines three machine-learning detectors in
one interface:

| Detector | Input | Model | Bundled sample |
| --- | --- | --- | --- |
| **PE malware** | Windows `.exe` / `.dll` | Random Forest on PE headers, sections, imports and data directories | 5,000 labelled PE files |
| **API-call behaviour** | CSV of Windows API function flags | Random Forest on API-call frequency features | 1,999 samples × 250 API features |
| **Network intrusion** | CSV of network flow features | Random Forest with one-hot encoded protocol/service/flag columns | 6,000 labelled flows |

The Flask backend performs inference. The Streamlit frontend provides uploads,
charts, explanations, live system sweeps and a local packet sniffer.

## Held-out performance

Reported by the app after training on the bundled samples (80/20 stratified
split). Values are recomputed each time the models train, so they can vary
slightly with configuration.

| Detector | Accuracy | Precision | Recall | F1 | ROC-AUC |
| --- | ---: | ---: | ---: | ---: | ---: |
| PE malware | 98.8% | 98.7% | 99.7% | 99.2% | 0.994 |
| API-call malware | 98.5% | 84.6% | 91.7% | 88.0% | 0.962 |
| Network intrusion | 98.3% | 98.4% | 98.7% | 98.5% | 0.999 |

These numbers describe the compact demo slices, not production traffic. Re-train
on a full, recent dataset before relying on the system operationally.

## Features

- **Three independent detectors** with per-model accuracy, precision, recall,
  F1, ROC-AUC and confusion matrices shown in the dashboard.
- **PE static analysis** with `pefile`; no executable is stored or committed.
- **API-call behaviour analysis** from uploaded CSVs.
- **Network flow analysis** with categorical protocol/service/flag handling.
- **Bundled demo buttons** for all three detectors, so the deployed app is
  usable without uploading anything.
- **Live system sweep** over a server-side directory (local use).
- **Live packet sniffer** with an optional Scapy capture and a simulated-flow
  fallback when packet capture is unavailable.
- **Admin panel** with a SQLite scan history.

## Architecture

```text
                    +---------------------------+
  browser  -------> |  Streamlit frontend :PORT  |
                    |  uploads, charts, history |
                    +-------------+-------------+
                                  | HTTP (127.0.0.1:5000)
                    +-------------v-------------+
                    |  Flask backend / REST API |
                    |  PE | API-call | network  |
                    |  Random Forest detectors  |
                    +-------------+-------------+
                                  |
                    +-------------v-------------+
                    |  data/samples/*.csv       |
                    |  compact training slices  |
                    +---------------------------+
```

Models are trained lazily on first use and cached for the lifetime of the
backend process.

## Quick start (local)

Requires Python 3.12.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# Terminal 1 - API
python backend/app.py

# Terminal 2 - dashboard
streamlit run frontend/app.py
```

Open <http://localhost:8501>.

On Linux/macOS you can start both processes with `bash start.sh`. Set
`PORT` if you do not want the default `8501`.

### Optional: live packet capture

The sniffer uses Scapy when it is installed. It is intentionally not a hard
dependency because capture permissions are unavailable on most hosting
platforms.

```bash
pip install scapy
```

Without Scapy (or without capture permissions) the sniffer generates simulated
flows so the tab still demonstrates the detection pipeline.

## Deploy on Render

1. Push this repository to GitHub.
2. In Render: **New → Blueprint**, select the repository, and apply
   [`render.yaml`](render.yaml).
3. Set `IDS_ADMIN_PASSWORD` when prompted (or later in **Environment**).
4. Wait for the first build. The app is served on the Render URL; Flask stays
   private on `127.0.0.1:5000`.

Render's free tier has 512 MB RAM and sleeps after inactivity. The first
request after a cold start trains the detector it needs, which takes a few
seconds. Model size is deliberately small (`IDS_N_ESTIMATORS`, `IDS_MAX_DEPTH`,
`IDS_MAX_ROWS`).

## Deploy on Vercel

Streamlit cannot run on Vercel's serverless runtime, so this repository ships a
static dashboard in `public/` that calls the Flask API. The root `app.py`
re-exports the Flask application, and `vercel.json` uses Vercel's `services`
model: `tridetect-api` runs the Flask app (`entrypoint: app:app`) and
`dashboard` serves `public/`. Rewrites send the detector and admin endpoints to
the Python service and everything else to the dashboard.

1. Push this repository to GitHub.
2. In Vercel: **Add New → Project → Import Git Repository**, select the
   repository and press **Deploy**. No framework or build settings are needed.
3. Set `VERCEL_SUPPORT_LARGE_FUNCTIONS=1` in **Settings → Environment
   Variables** before the first deploy; it lets the pandas/scikit-learn stack
   fit in one function bundle.
4. Open the generated `*.vercel.app` URL. The dashboard is served from
   `public/`; `/predict_pe_sample`, `/predict_api`, `/predict_traffic` and
   `/predict_file` run as serverless functions.
5. Optionally set `IDS_ADMIN_PASSWORD` in **Settings → Environment Variables**.

Things to know about the Vercel deployment:

- The service installs `requirements-vercel.txt`, a slim runtime set without
  Streamlit, Plotly or Waitress.
- `.vercelignore` keeps local-only paths out of the upload. `/models/` is
  anchored to the repository root on purpose: the trained artefacts there are
  excluded, but the `backend/models/` Python package must ship.
- Functions can only write to `/tmp`, which is what the upload helper and
  SQLite log database use. Logs and trained models do not persist between
  invocations.
- Request bodies are capped at about 4.5 MB. The first detector request trains
  its model and is the slowest; later requests reuse it while the function
  instance stays warm.
- Live directory sweeps and packet capture are local-only features.

To preview the Vercel setup locally (static files plus the Python function), run:

```powershell
npx vercel dev
```

The dashboard is then served on the local Vercel URL with the API mounted on
the same origin.

## API

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/` | Health check and endpoint list |
| GET | `/model_info` | Detector status and holdout metrics (when trained) |
| POST | `/predict_file` | PE malware prediction (`multipart/form-data`, field `file`) |
| POST | `/predict_pe_sample` | Score one held-out PE row |
| POST | `/predict_api` | API-call CSV prediction (omit the file for the demo) |
| POST | `/predict_traffic` | Network flow CSV prediction (omit the file for the demo) |
| POST | `/scan_directory` | Recursively scan a server-side directory |
| POST | `/start_sniffing` | Start local packet capture |
| GET | `/get_sniff_results` | Fetch and score captured flows |
| POST | `/admin_login` | Admin password check |
| GET | `/admin_logs` | Recent scan history |

Example:

```bash
curl -X POST http://127.0.0.1:5000/predict_api \
  -F "file=@data/samples/api_calls_sample.csv"
```

## Project layout

```text
ML_IDS/
├── app.py                     # Vercel entrypoint (re-exports backend.app)
├── backend/
│   ├── app.py                 # Flask API
│   ├── database.py            # SQLite scan history
│   ├── models/
│   │   ├── common.py          # shared training/inference pipeline
│   │   ├── malware_model.py   # PE detector
│   │   ├── api_model.py       # API-call detector
│   │   └── intrusion_model.py # network detector
│   └── utils/
│       ├── pe_parser.py       # PE feature extraction
│       ├── live_scanner.py    # directory sweep
│       └── packet_sniffer.py  # optional Scapy capture
├── frontend/app.py            # Streamlit dashboard (local)
├── public/                    # static dashboard for Vercel
├── data/samples/              # compact demo datasets (committed)
├── tests/                     # pytest suite
├── start.sh                   # Flask + Streamlit for Render
├── render.yaml                # Render blueprint
└── vercel.json                # Vercel services config
```

## Data

The full datasets used for the original coursework are **not** committed.
Only compact, stratified slices in `data/samples/` are shipped so the
repository stays small and clones quickly.

To train on a full dataset, set the matching environment variable:

```bash
IDS_PE_FILE=/path/to/dataset_malwares.csv
IDS_API_FILE=/path/to/API_Functions.csv
IDS_NETWORK_FILE=/path/to/networkintrusion.csv
```

A larger file is sampled to `IDS_MAX_ROWS` rows with stratification before
training.

See [`data/README.md`](data/README.md) for details.

## Tests

```bash
python -m pytest -q
```

The test suite trains small models (`IDS_FAST=1`) and exercises all three
detectors plus the Flask endpoints.

## Security notes

- Executables (`.exe`, `.dll`) and the SQLite log database are ignored by git.
- Uploaded files are written to a temporary path and removed after inference.
- The admin password defaults to `admin123` for local demos. Set
  `IDS_ADMIN_PASSWORD` before exposing the app.
- Do not upload real malware to a public deployment; use the bundled samples or
  known-benign executables.

## Acknowledgements

Built from the malware detection, API-call analysis and network intrusion
coursework assignments. Dataset slices are derived from a labelled PE corpus,
an API function call corpus, and NSL-KDD-style network flow features.
