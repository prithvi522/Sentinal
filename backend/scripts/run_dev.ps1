# Run backend and frontend from the backend folder.
# Usage: from backend/, run .\scripts\run_dev.ps1

$ErrorActionPreference = 'Stop'

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$backendDir = Join-Path $repoRoot 'backend'
$frontendDir = Join-Path $repoRoot 'frontend'
$venvActivate = Join-Path $backendDir '.venv\Scripts\Activate.ps1'

if (Test-Path $venvActivate) {
    & $venvActivate
} else {
    Write-Host 'backend/.venv not found. Create it first with Python 3.14 or 3.11, then install requirements.' -ForegroundColor Yellow
}

if (-not $env:DATABASE_URL) {
    $env:DATABASE_URL = 'sqlite:///./dev.db'
}

$backendPort = 8000
if ($env:SENTINEL_BACKEND_PORT) {
    $backendPort = [int]$env:SENTINEL_BACKEND_PORT
}
if ($backendPort -lt 1 -or $backendPort -gt 65535) {
    throw 'SENTINEL_BACKEND_PORT must be between 1 and 65535.'
}

Write-Host "Using DATABASE_URL=$env:DATABASE_URL"
Write-Host "Starting backend on port $backendPort"

Start-Job -Name SentinelBackend -ScriptBlock {
    param($backendDir, $databaseUrl, $chatgptKey, $openaiKey, $geminiKey, $backendPort)
    Set-Location $backendDir
    $env:DATABASE_URL = $databaseUrl
    $env:CHATGPT_API_KEY = $chatgptKey
    $env:OPENAI_API_KEY = $openaiKey
    $env:GEMINI_API_KEY = $geminiKey
    & .\.venv\Scripts\python.exe -m uvicorn app.main:app --reload --host 0.0.0.0 --port $backendPort
} -ArgumentList $backendDir, $env:DATABASE_URL, $env:CHATGPT_API_KEY, $env:OPENAI_API_KEY, $env:GEMINI_API_KEY, $backendPort | Out-Null

Set-Location $frontendDir
npm run dev -- --host
