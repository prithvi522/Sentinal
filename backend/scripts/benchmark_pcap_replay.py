"""Run a measured, packet-by-packet PCAP replay through the SIH engine."""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.core.config import settings
from app.db.migrations import ensure_capture_directional_statistics_column
from app.db.session import Base, engine
from app.main import pcap_replay
from app.services.unidirectional import ingestion
from app.services.unidirectional.engine import traffic_engine


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


async def run(path: Path, speed: float) -> dict:
    if not path.is_file():
        raise ValueError(f"PCAP file does not exist: {path}")
    if path.stat().st_size > settings.max_pcap_size_bytes:
        raise ValueError("PCAP exceeds MAX_PCAP_SIZE_BYTES")
    with path.open("rb") as capture:
        if not ingestion.is_supported_pcap_signature(capture.read(4)):
            raise ValueError("File signature is not PCAP or PCAPNG")
    if ingestion.PcapReader is None:
        raise RuntimeError(ingestion.PARSER_INITIALIZATION_ERROR or "Scapy PCAP parser is unavailable")

    # Match the development backend's additive startup schema behavior. Existing rows are retained.
    Base.metadata.create_all(bind=engine)
    ensure_capture_directional_statistics_column(engine)
    await traffic_engine.start_workers("pcap_replay")
    await pcap_replay.start(
        path,
        file_name=path.name,
        file_sha256=file_sha256(path),
        speed=speed,
        owns_file=False,
    )
    while pcap_replay.task is not None:
        await asyncio.sleep(0.1)
    return pcap_replay.overview()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pcap", type=Path, help="Path to a real PCAP or PCAPNG capture")
    parser.add_argument("--speed", type=float, default=0, help="Replay multiplier (0 means as fast as possible; max 100)")
    args = parser.parse_args()
    if args.speed < 0 or args.speed > 100:
        parser.error("--speed must be between 0 and 100")

    async def execute() -> int:
        try:
            report = await run(args.pcap.resolve(), args.speed)
            print(json.dumps(report, indent=2, sort_keys=True))
            return 0 if report["state"] == "COMPLETED" else 1
        finally:
            await pcap_replay.shutdown()
            await traffic_engine.shutdown()

    raise SystemExit(asyncio.run(execute()))


if __name__ == "__main__":
    main()
