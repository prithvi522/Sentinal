from __future__ import annotations

import json

from fastapi import APIRouter, Depends
from pydantic import BaseModel

from app.db.session import SessionLocal, engine
from app.api.deps import require_role
from app.models.user import User
from app.models.vulnerability import VulnerabilityScan
from app.services.unidirectional import ingestion

router = APIRouter()
administrator = require_role({"admin"})


class ExecRequest(BaseModel):
    command: str


@router.post('/exec')
def exec_command(req: ExecRequest, _: User = Depends(administrator)):
    """Expose a small read-only status and scan-history view; this is not a shell."""
    command = req.command.strip().lower()
    if command in {'status', 'health'}:
        database_status = 'connected'
        try:
            with engine.connect() as connection:
                connection.exec_driver_sql('SELECT 1')
        except Exception as exc:
            database_status = 'unavailable'
            database_reason = f'{type(exc).__name__}: {exc}'[:300]
        else:
            database_reason = None
        pcap = ingestion.check_storage_health()
        return {
            'status': 'ok' if database_status == 'connected' and pcap['status'] == 'healthy' else 'degraded',
            'output': json.dumps({
                'database': database_status,
                'database_reason': database_reason,
                'pcap_parser': pcap['parser'],
                'pcap_parser_reason': pcap.get('parser_reason'),
                'metadata_storage': pcap['metadata_storage'],
                'metadata_storage_reason': pcap.get('metadata_storage_reason'),
                'reason': pcap.get('reason'),
            }),
        }
    if command == 'list scans':
        db = SessionLocal()
        try:
            scans = db.query(VulnerabilityScan).order_by(VulnerabilityScan.created_at.desc()).limit(100).all()
            return {
                'status': 'ok',
                'output': json.dumps([
                    {
                        'id': item.id,
                        'filename': item.filename,
                        'severity': item.severity,
                        'risk_score': item.risk_score,
                        'created_at': item.created_at.isoformat(),
                    }
                    for item in scans
                ]),
            }
        except Exception as exc:
            db.rollback()
            return {'status': 'error', 'output': f'{type(exc).__name__}: {exc}'[:300]}
        finally:
            db.close()
    if not command:
        return {'output': 'No command provided', 'status': 'error'}
    return {'output': 'Unsupported command. Available read-only commands: status, health, list scans.', 'status': 'unsupported'}
