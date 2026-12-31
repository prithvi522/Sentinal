# Quick start

From the repository root in PowerShell:

```powershell
python -m venv backend\.venv
.\backend\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r backend\requirements.txt

cd frontend
npm install
npm run dev
```

Then open http://127.0.0.1:5175.

From `frontend/`, `npm run dev` starts FastAPI on `127.0.0.1:8001` and Vite on `127.0.0.1:5175`. The launcher reuses an existing SentinelAI API on port `8001` and rejects a different service on that port. Press `Ctrl+C` to stop the local stack.

You can also run `npm run dev` from `backend/`; it starts the same full stack and prints the frontend URL. To start only the backend, remain in `backend/` and run:

```powershell
npm run dev:api
```

If PowerShell blocks virtual-environment activation, run `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` once in that terminal and retry.

Optional AI and threat-intelligence keys belong in `backend/.env`. Start from `backend/.env.example`; never commit the resulting `.env` file.
