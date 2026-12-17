"""Explicit, isolated Feature 1–13 demonstration job coordinator.

Demo state is intentionally held in bounded process memory. Each example runs in
a short-lived child process with its own temporary SQLite database and workspace,
so existing engine persistence cannot write into the operational database.
"""
from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
import uuid
from collections import deque
from pathlib import Path
from typing import Any


FEATURES = tuple(range(1, 14))
HISTORY_LIMIT = 50
MAX_RESULT_BYTES = 256_000
MAX_STORED_JOBS = 10
FEATURE_TIMEOUT_SECONDS = 90


class DemoJobConflict(RuntimeError):
    pass


class DemoJobNotFound(KeyError):
    pass


class FeatureDemoCoordinator:
    def __init__(self) -> None:
        self._jobs: dict[str, dict[str, Any]] = {}
        self._history: deque[dict[str, Any]] = deque(maxlen=HISTORY_LIMIT)
        self._latest: dict[int, dict[str, Any]] = {}
        self._active_job_id: str | None = None
        self._tasks: dict[str, asyncio.Task] = {}
        self._processes: dict[str, asyncio.subprocess.Process] = {}
        self._cancelled: set[str] = set()
        self._lock = asyncio.Lock()

    def state(self) -> dict[str, Any]:
        return {
            "mode": "DEMONSTRATION MODE",
            "source_type": "SYNTHETIC_FIXTURE",
            "active_job_id": self._active_job_id,
            "features": [
                {"feature_number": number, "status": self._latest.get(number, {}).get("status", "NOT_RUN"),
                 "latest_run": self._latest.get(number)}
                for number in FEATURES
            ],
            "history": list(self._history),
            "jobs": list(self._jobs.values())[-MAX_STORED_JOBS:],
        }

    async def start(self, *, feature_number: int | None, requested_by: str) -> dict[str, Any]:
        if feature_number is not None and feature_number not in FEATURES:
            raise ValueError("feature_number must be between 1 and 13")
        async with self._lock:
            if self._active_job_id is not None:
                raise DemoJobConflict("A demonstration job is already running.")
            job_id = uuid.uuid4().hex
            numbers = list(FEATURES) if feature_number is None else [feature_number]
            job = {
                "job_id": job_id, "run_id": job_id,
                "status": "RUNNING", "requested_by": requested_by,
                "source_type": "SYNTHETIC_FIXTURE", "demonstration_mode": True,
                "run_all": feature_number is None, "feature_number": feature_number,
                "progress_percent": 0, "current_feature": None,
                "features": [{"feature_number": number, "status": "NOT_RUN", "progress_percent": 0,
                              "result": None, "error": None} for number in numbers],
                "created_at": _now(), "completed_at": None,
            }
            self._jobs[job_id] = job
            self._active_job_id = job_id
            task = asyncio.create_task(self._execute(job_id), name=f"feature-demo-{job_id}")
            self._tasks[job_id] = task
            return _copy(job)

    async def get_job(self, job_id: str) -> dict[str, Any]:
        job = self._jobs.get(job_id)
        if job is None:
            raise DemoJobNotFound(job_id)
        return _copy(job)

    async def cancel(self, job_id: str) -> dict[str, Any]:
        async with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                raise DemoJobNotFound(job_id)
            if job["status"] != "RUNNING":
                return _copy(job)
            self._cancelled.add(job_id)
            process = self._processes.get(job_id)
            if process is not None and process.returncode is None:
                process.kill()
            task = self._tasks.get(job_id)
        if task:
            await asyncio.gather(task, return_exceptions=True)
        return await self.get_job(job_id)

    async def clear(self) -> dict[str, int]:
        async with self._lock:
            if self._active_job_id is not None:
                raise DemoJobConflict("Stop the active demonstration job before clearing demo results.")
            count = len(self._history)
            self._history.clear()
            self._latest.clear()
            self._jobs.clear()
            self._cancelled.clear()
            return {"cleared_demo_runs": count, "operational_data_modified": 0}

    async def _execute(self, job_id: str) -> None:
        job = self._jobs[job_id]
        feature_rows = job["features"]
        try:
            for index, row in enumerate(feature_rows):
                if job_id in self._cancelled:
                    row["status"] = "CANCELLED"
                    for remaining in feature_rows[index + 1:]:
                        remaining["status"] = "CANCELLED"
                    job["status"] = "CANCELLED"
                    break
                number = row["feature_number"]
                row.update(status="RUNNING", progress_percent=5, started_at=_now())
                job["current_feature"] = number
                self._latest[number] = _copy(row)
                try:
                    result = await self._run_child(job_id, number)
                    if job_id in self._cancelled:
                        row.update(status="CANCELLED", error="Cancelled by administrator.")
                    else:
                        status = result.pop("status", "PASSED")
                        if status not in {"PASSED", "BLOCKED", "FAILED"}:
                            status = "FAILED"
                        row.update(status=status, progress_percent=100 if status == "PASSED" else 0,
                                   result=result, error=result.get("reason") if status != "PASSED" else None)
                except asyncio.TimeoutError:
                    row.update(status="BLOCKED", error=f"Demo worker exceeded the {FEATURE_TIMEOUT_SECONDS}s per-feature limit.")
                except Exception as exc:
                    row.update(status="CANCELLED" if job_id in self._cancelled else "FAILED",
                               error="Cancelled by administrator." if job_id in self._cancelled else f"{type(exc).__name__}: {exc}"[:1000])
                row["completed_at"] = _now()
                self._latest[number] = _copy(row)
                self._history.appendleft({"run_id": f"{job_id}:{number}", "job_id": job_id,
                                          "feature_number": number, "status": row["status"],
                                          "source_type": "SYNTHETIC_FIXTURE", "created_at": row.get("started_at"),
                                          "completed_at": row["completed_at"], "summary": _summary(row)})
                job["progress_percent"] = int(((index + 1) / len(feature_rows)) * 100)
                if row["status"] in {"FAILED", "BLOCKED"} and job["run_all"]:
                    # Continue the sequence while retaining the failed/blocked status for this feature.
                    continue
            if job["status"] == "RUNNING":
                if job_id in self._cancelled or any(item["status"] == "CANCELLED" for item in feature_rows):
                    job["status"] = "CANCELLED"
                elif any(item["status"] == "FAILED" for item in feature_rows):
                    job["status"] = "FAILED"
                elif any(item["status"] == "BLOCKED" for item in feature_rows):
                    job["status"] = "BLOCKED"
                else:
                    job["status"] = "PASSED"
        finally:
            job["completed_at"] = _now()
            job["current_feature"] = None
            if self._active_job_id == job_id:
                self._active_job_id = None
            self._tasks.pop(job_id, None)
            self._processes.pop(job_id, None)
            completed_ids = [key for key, value in self._jobs.items() if value["status"] != "RUNNING"]
            for old_id in completed_ids[:-MAX_STORED_JOBS]:
                self._jobs.pop(old_id, None)
                self._cancelled.discard(old_id)

    async def _run_child(self, job_id: str, feature_number: int) -> dict[str, Any]:
        repo = Path(__file__).resolve().parents[3]
        backend_root = repo / "backend"
        with tempfile.TemporaryDirectory(prefix=f"sih-demo-{feature_number}-") as workdir:
            root = Path(workdir)
            db_path = (root / "isolated.sqlite").as_posix()
            env = os.environ.copy()
            env.update({
                "DATABASE_URL": f"sqlite:///{db_path}",
                "ENVIRONMENT": "test",
                "PROTECTED_NETWORK_CIDRS": "192.0.2.0/24,2001:db8:1::/64",
                "PYTHONPATH": str(backend_root),
                "SENTINEL_DEMO_WORKDIR": str(root),
                "XDG_CONFIG_HOME": str(root / "scapy-config"),
                "XDG_CACHE_HOME": str(root / "scapy-cache"),
            })
            process = await asyncio.create_subprocess_exec(
                sys.executable, "-m", "app.services.feature_demo_worker",
                "--feature", str(feature_number), "--run-id", f"{job_id}-{feature_number}",
                cwd=str(backend_root), env=env,
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
                limit=MAX_RESULT_BYTES + 1,
            )
            self._processes[job_id] = process

            async def read_output() -> dict[str, Any]:
                result: dict[str, Any] | None = None
                total = 0
                while True:
                    line = await process.stdout.readline()
                    if not line:
                        break
                    total += len(line)
                    if total > MAX_RESULT_BYTES:
                        raise RuntimeError("Demo worker output exceeded the result-size limit.")
                    try:
                        item = json.loads(line.decode("utf-8"))
                    except (UnicodeDecodeError, json.JSONDecodeError):
                        continue
                    if isinstance(item, dict) and item.get("event") == "progress":
                        job = self._jobs.get(job_id)
                        if job:
                            feature = next((entry for entry in job["features"]
                                            if entry["feature_number"] == feature_number), None)
                            if feature and feature["status"] == "RUNNING":
                                feature["progress_percent"] = max(feature["progress_percent"],
                                    min(95, max(5, int(item.get("percent", 5)))))
                                feature["stage"] = str(item.get("stage") or "Processing fixture")[:120]
                    elif isinstance(item, dict):
                        result = item
                if result is None:
                    raise RuntimeError("Demo worker did not return a result.")
                return result

            async def read_error() -> bytes:
                return await process.stderr.read()

            output_task = asyncio.create_task(read_output())
            error_task = asyncio.create_task(read_error())
            try:
                result, stderr = await asyncio.wait_for(
                    asyncio.gather(output_task, error_task), timeout=FEATURE_TIMEOUT_SECONDS,
                )
                await process.wait()
            except BaseException:
                if process.returncode is None:
                    process.kill()
                await process.wait()
                await asyncio.gather(output_task, error_task, return_exceptions=True)
                raise
            if process.returncode != 0:
                detail = stderr.decode("utf-8", errors="replace")[-2000:]
                raise RuntimeError(detail or f"Demo worker exited with code {process.returncode}.")
            return result


def _now() -> str:
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).isoformat()


def _copy(value: Any) -> Any:
    return json.loads(json.dumps(value, default=str))


def _summary(row: dict[str, Any]) -> str:
    result = row.get("result") or {}
    summary = result.get("summary")
    return str(summary or row.get("error") or row["status"])[:500]


feature_demo_coordinator = FeatureDemoCoordinator()
