"""Offline, synthetic benchmark for Feature 10 correlation throughput.

The script uses a disposable SQLite database and RFC 3849 documentation addresses.
It never contacts a feed, monitored host, DNS resolver, or reputation service.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import struct
import sys
import tempfile
import time
import tracemalloc
import uuid
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BACKEND_ROOT = ROOT / "backend"
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from sqlalchemy import create_engine, func
from sqlalchemy.orm import sessionmaker

from app.api.v1.router import api_router  # Registers all existing model modules with Base.
from app.db.session import Base
from app.models.threat_intelligence_ioc import ThreatIntelCorrelation, ThreatIntelFeed
from app.models.traffic_capture import TrafficCapture
from app.schemas.threat_intelligence_ioc import ThreatIntelConfigurationPayload
from app.services import sih_threat_intelligence as service_module
from app.services.sih_threat_intelligence import SihThreatIntelligence
from app.services.unidirectional import ingestion


def _arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--observations", type=int, default=2000, help="Synthetic packet metadata records (1–500000).")
    parser.add_argument("--indicators", type=int, default=1000, help="Synthetic IPv6 IOCs (1–250000).")
    parser.add_argument("--batch-size", type=int, default=250, help="Configured correlation batch size (1–1000).")
    args = parser.parse_args()
    if not 1 <= args.observations <= 500_000:
        parser.error("--observations must be between 1 and 500000")
    if not 1 <= args.indicators <= 250_000:
        parser.error("--indicators must be between 1 and 250000")
    if not 1 <= args.batch_size <= 1000:
        parser.error("--batch-size must be between 1 and 1000")
    if 2 * args.observations > 1_000_000:
        parser.error("the maximum configured correlations per run is 1000000")
    return args


async def _correlate(service: SihThreatIntelligence, capture_id: str) -> str:
    job = await service.create_correlation_job(capture_id=capture_id, requested_by="offline-benchmark")
    await service._jobs[job["job_id"]]
    return job["job_id"]


def main() -> None:
    args = _arguments()
    capture_id = uuid.uuid4().hex
    with tempfile.TemporaryDirectory(prefix="sih-f10-benchmark-") as temporary:
        temp = Path(temporary)
        database_engine = create_engine(f"sqlite:///{temp / 'benchmark.sqlite'}", connect_args={"check_same_thread": False})
        try:
            Base.metadata.create_all(database_engine)
            factory = sessionmaker(autocommit=False, autoflush=False, bind=database_engine)
            service_module.SessionLocal = factory
            ingestion.SessionLocal = factory
            ingestion.CAPTURE_STORAGE_DIR = temp / "capture-metadata"
            ingestion.CAPTURE_STORAGE_DIR.mkdir()
            SihThreatIntelligence._detector_history = staticmethod(lambda _capture_id: [])

            service = SihThreatIntelligence()
            configuration = ThreatIntelConfigurationPayload.model_validate({
                "max_upload_bytes": 50_000_000,
                "max_records_per_import": args.indicators,
                "correlation_batch_size": args.batch_size,
                "max_correlations_per_run": max(100, 2 * args.observations),
                "correlation_retention_days": 1,
                "import_history_retention_days": 1,
                "invalid_ioc_retention_days": 1,
                "expired_ioc_retention_days": 1,
            })
            service.save_configuration(configuration, "offline-benchmark")

            source_records = [
                {"type": "IPV6", "value": f"2001:db8::{index:x}", "reference": f"fixture-{index}"}
                for index in range(1, args.indicators + 1)
            ]
            import_result = service.import_upload(
                json.dumps({"iocs": source_records}, separators=(",", ":")).encode(),
                file_name="synthetic-documentation-addresses.json", source_name="offline-synthetic-benchmark",
                requested_format="JSON", csv_mapping=None, imported_by="offline-benchmark",
            )
            db = factory()
            try:
                SihThreatIntelligence.approve_feed(db, import_result["feed_id"], "offline-benchmark")
                SihThreatIntelligence.set_feed_enabled(db, import_result["feed_id"], True)
                db.add(TrafficCapture(
                    capture_id=capture_id, file_name="synthetic-sidecar-fixture", status="COMPLETED",
                    file_size_bytes=args.observations, packet_count=args.observations,
                    byte_count=args.observations, flow_count=args.observations,
                    flow_summaries=[], packet_metadata_count=args.observations,
                    packet_metadata_truncated=False,
                ))
                db.commit()
            finally:
                db.close()

            packets_path, offsets_path = ingestion.capture_paths(capture_id)
            observed_at = datetime.now(timezone.utc).isoformat()
            with packets_path.open("wb") as packets_file, offsets_path.open("wb") as offsets_file:
                for index in range(args.observations):
                    offsets_file.write(struct.pack("<Q", packets_file.tell()))
                    packet = {
                        "packet_number": index + 1, "timestamp": observed_at,
                        "flow_id": f"fixture-flow-{index + 1}",
                        "source_ip": f"2001:db8::{(index % args.indicators) + 1:x}",
                        "destination_ip": "2001:db8:ffff::1", "protocol": "TCP",
                    }
                    packets_file.write((json.dumps(packet, separators=(",", ":")) + "\n").encode())

            tracemalloc.start()
            cpu_started = time.process_time()
            wall_started = time.perf_counter()
            job_id = asyncio.run(_correlate(service, capture_id))
            wall_seconds = time.perf_counter() - wall_started
            cpu_seconds = time.process_time() - cpu_started
            _, peak_bytes = tracemalloc.get_traced_memory()
            tracemalloc.stop()

            db = factory()
            try:
                job = service.list_jobs(db, limit=1, offset=0)["items"][0]
                correlation_rows = db.query(func.count(ThreatIntelCorrelation.correlation_id)).filter(
                    ThreatIntelCorrelation.job_id == job_id,
                ).scalar() or 0
                feed_count = db.query(func.count(ThreatIntelFeed.feed_id)).scalar() or 0
            finally:
                db.close()
            print(json.dumps({
                "benchmark": "synthetic_offline_feature10_correlation",
                "network_requests": 0,
                "database": "temporary SQLite; deleted after run",
                "capture_metadata": "synthetic JSONL sidecar with one matched and one unmatched observed IP field per packet",
                "ioc_count": args.indicators,
                "packet_observations": args.observations,
                "configured_batch_size": args.batch_size,
                "job_state": job["state"],
                "observed_fields_evaluated": job["observations_evaluated"],
                "correlation_rows_created": int(correlation_rows),
                "matches": job["matches"],
                "no_matches": job["no_matches"],
                "records_truncated": job["records_truncated"],
                "wall_seconds": round(wall_seconds, 6),
                "observed_fields_per_second": round(job["observations_evaluated"] / wall_seconds, 2) if wall_seconds else None,
                "process_cpu_seconds": round(cpu_seconds, 6),
                "python_traced_peak_bytes": peak_bytes,
                "temporary_feed_count": int(feed_count),
            }, indent=2))
        finally:
            database_engine.dispose()


if __name__ == "__main__":
    main()
