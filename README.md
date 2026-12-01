# Auto-patching

Subject 2.3, Automatic Vulnerability Remediation.

## Project structure

```
api/         FastAPI app: jobs, language detection, status
ui/          Streamlit upload and result page
scanner/     SAST tools and the finding format
patcher/     Prompt builder and the Ollama call
sandbox/     Docker image and validation loop
validation/  Patch validation: git apply, functional test, scanner re-run (see validation/README.md)
corpus/dev/  32 development cases for experimentation
benchmark/   Sealed final evaluation cases (currently empty)
model-compare/ Shared model evaluation harness and methodology
docs/        Business plan and notes
tests/       Automated tests (run by CI)
data/        Runtime data (data/uploads is not committed)
```

Some folders are empty on purpose. Each is filled by the sprint that builds that stage.

## Setup

Requirements: Python 3.11 or newer, and Git.

```bash
git clone https://github.com/Zakaria01T/auto-patching.git
cd auto-patching

python -m venv .venv

# Mac / Linux / Git Bash
source .venv/bin/activate
# Windows PowerShell
.venv\Scripts\Activate.ps1

pip install -r requirements.txt
```

Semgrep, Bandit, Flawfinder, and cppcheck are installed separately. Commands and versions are in [docs/scanners.md](docs/scanners.md).

Copy `.env.example` to `.env` and fill in your own values.

## Start the project

Run each command in its own terminal, with the virtual environment active.

**1. API**

```bash
uvicorn api.main:app --reload
```

Check it: open http://localhost:8000/health. It should show `{"status":"ok"}`.

**2. Upload page**

```bash
streamlit run ui/app.py
```

Streamlit prints a local address (usually http://localhost:8501). The upload page should open there.

By default the page calls the API at `http://localhost:8000`, so nothing else is needed when the API runs on your machine with the command above.

**If the API runs elsewhere** (another port or another computer), set `API_URL` before starting Streamlit:

```bash
# Mac / Linux / Git Bash
API_URL=http://host:port streamlit run ui/app.py

# Windows PowerShell
$env:API_URL = "http://host:port"
streamlit run ui/app.py
```

## API (sprint 2: upload and language detection)

Windows PowerShell: use `curl.exe`. On Mac/Linux use `curl`.

### Upload a file

```
curl.exe -F "file=@docs/samples/sample.py" http://localhost:8000/jobs
curl.exe -F "file=@docs/samples/sample.c" http://localhost:8000/jobs
curl.exe -F "file=@docs/samples/notes.txt" http://localhost:8000/jobs
```

In the current scan-only API, `sample.py` gives `"language":"python"`,
`sample.c` gives `"language":"c"`, and `notes.txt` gives the legacy
`"status":"rejected"` response.

### Read a job

```
curl.exe http://localhost:8000/jobs/<id>
```

An unknown id returns 404.

## Sprint 4 job contract (pending sign-off)

Each job keeps its `id`, `language` and `filename`. An invalid upload returns a
4xx error before a job ID is issued. An admitted job starts in `scanning`.
A completed scan with zero findings ends in `accepted` with a null `diff` and
empty `attempts`. Findings move the job to `patching`, then `validating`.
Validation can accept the patch, return to `patching` for a retry, or end in
`needs_human`. Unrecoverable scan or generation errors also end in `needs_human`.

`findings` and `attempts` start as empty arrays. The scanner supplies the
original findings, and each generation attempt adds an ordered record, including
failed attempts. The current candidate's unified `diff` and human-readable
`explanation` may be `null` until available. The `decision` stays `null`
until the job reaches a terminal state. The canonical contract includes examples
and a comparison with the current scan-only API and UI. [Sprint 4 job contract](docs/job.md)

See [P2 candidate assembly](docs/patching.md) for function reinsertion, patch
publication, and the handoff to P3.

## Run the tests

```bash
python -m pytest
```
## Model Configuration (Sprint 1 - P5 si driss)
- **Ollama Tag:** `qwen2.5-coder:7b` (base model decided by the team on 2026-11-03, see [docs/model.md](docs/model.md))
- **Config File:** `configs/model.yaml`

## LoRA training

LoRA fine-tuning is part of the project: an adapter is trained and compared with the prompted model. Training runs on a free Kaggle notebook (two Tesla T4 GPUs), with Colab as the backup. Details and the checks behind this are in [docs/training.md](docs/training.md) and [docs/costs.md](docs/costs.md).

Rebuild the combined gold, Python, and C training rows with `python training/build_rows.py`. The command writes `training/rows.jsonl` and `training/dataset_report.json`; the exclusion method and other project decisions are recorded in [DECISIONS.md](DECISIONS.md).

## Team rules

- Model weights and uploaded files are never committed.
- Add every new package to `requirements.txt` with an exact version (`name==x.y.z`).

## Reproducible repair evaluation

See [model-compare](model-compare/README.md) for the five metrics, isolated DEV
execution, model comparison reports and the explicitly authorized final procedure.

For the selected-only final protocol, DEV evidence audit, freeze and authorization gate, see [evaluation/README.md](evaluation/README.md). The legacy comparison CLI is DEV-only.
