from __future__ import annotations

import asyncio
from collections import Counter
from datetime import datetime

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.models.audit_log import AuditLog
from app.models.threat_event import ThreatEvent
from app.models.vulnerability import VulnerabilityScan
from app.services.ai_provider import ai_provider
from app.services.threat_intelligence import ThreatIntelligence
from app.services.threat_event_filter import exclude_simulated_threat_events, serialize_threat_event


class SecurityDashboard:
    MODULE_LABELS = {
        "vulnerability_intelligence": "Vulnerability Intel",
        "ai_analyst": "AI Analyst",
        "prompt_firewall": "Prompt Firewall",
        "attack_simulator": "Attack Simulator",
        "threat_hunter": "Threat Hunter",
        "incident_response": "Incident Response",
        "ai_copilot": "Security Copilot",
        "reporting": "Reporting",
        "dashboard": "Dashboard",
        "auth": "Auth",
        "system": "System",
    }

    @staticmethod
    def derive_security_score(total_scans: int, avg_risk: float | None, total_threats: int) -> int | None:
        if total_scans <= 0 and total_threats <= 0:
            return None
        return max(0, 100 - int(float(avg_risk or 0) * 0.85) - min(25, total_threats // 4))

    @staticmethod
    def _heatmap(rows: list[ThreatEvent]) -> list[dict]:
        buckets = Counter()
        for row in rows:
            hour = row.created_at.strftime("%H:00")
            buckets[(hour, row.severity)] += 1

        return [
            {"time": time_bucket, "severity": severity, "value": count}
            for (time_bucket, severity), count in buckets.items()
        ]

    @staticmethod
    def _module_for_path(path: str) -> str:
        if "/security/scan-code" in path:
            return "ai_analyst"
        if "/intelligence/" in path:
            return "vulnerability_intelligence"
        if "/prompt-firewall/" in path:
            return "prompt_firewall"
        if "/attack-simulator/" in path or "/simulate-attack" in path:
            return "attack_simulator"
        if "/threats/" in path:
            return "threat_hunter"
        if "/incidents/" in path:
            return "incident_response"
        if "/copilot/" in path:
            return "ai_copilot"
        if "/reports/" in path:
            return "reporting"
        if "/dashboard/" in path:
            return "dashboard"
        if "/auth/" in path:
            return "auth"
        return "system"

    @staticmethod
    def _module_statuses(activity_rows: list[AuditLog]) -> list[dict]:
        modules = [
            ("vulnerability_intelligence", "Vulnerability Intel"),
            ("ai_analyst", "AI Analyst"),
            ("prompt_firewall", "Prompt Firewall"),
            ("attack_simulator", "Attack Simulator"),
            ("threat_hunter", "Threat Hunter"),
            ("incident_response", "Incident Response"),
            ("ai_copilot", "Security Copilot"),
            ("reporting", "Reporting"),
        ]
        tracked_modules = {name for name, _ in modules}
        by_module: dict[str, AuditLog] = {}
        for item in activity_rows:
            module = SecurityDashboard._module_for_path(item.request_path)
            if module in tracked_modules and module not in by_module:
                by_module[module] = item

        status_rows = []
        for module, label in modules:
            item = by_module.get(module)
            if not item:
                status_rows.append(
                    {
                        "module": module,
                        "label": label,
                        "state": "idle",
                        "last_seen_at": None,
                        "last_action": None,
                        "last_status_code": None,
                    }
                )
                continue

            state = "request_failed" if item.status_code >= 400 else "request_succeeded"

            status_rows.append(
                {
                    "module": module,
                    "label": label,
                    "state": state,
                    "measurement": "most_recent_audited_api_request",
                    "last_seen_at": item.created_at.isoformat(),
                    "last_action": item.action,
                    "last_status_code": item.status_code,
                }
            )

        return status_rows

    @staticmethod
    async def build_overview(db: Session) -> dict:
        total_scans = db.query(func.count(VulnerabilityScan.id)).scalar() or 0
        avg_risk = db.query(func.avg(VulnerabilityScan.risk_score)).scalar()
        real_threats = exclude_simulated_threat_events(db.query(ThreatEvent))
        total_threats = real_threats.count()
        all_severity_distribution = dict(
            real_threats.with_entities(ThreatEvent.severity, func.count(ThreatEvent.id))
            .group_by(ThreatEvent.severity)
            .all()
        )
        high_scans = db.query(func.count(VulnerabilityScan.id)).filter(VulnerabilityScan.severity.in_(["high", "critical"])).scalar() or 0

        recent_threats = (
            real_threats
            .order_by(ThreatEvent.created_at.desc())
            .limit(20)
            .all()
        )
        recent_scans = (
            db.query(VulnerabilityScan)
            .order_by(VulnerabilityScan.created_at.desc())
            .limit(8)
            .all()
        )
        recent_activity = (
            db.query(AuditLog)
            .order_by(AuditLog.created_at.desc())
            .limit(40)
            .all()
        )
        attack_events = []
        for threat in recent_threats:
            metadata = threat.event_metadata or {}
            attack = metadata.get("attack") if isinstance(metadata, dict) else None
            if isinstance(attack, dict):
                attack_events.append(attack)

        # Release the DB connection before any awaited enrichment work runs.
        db.close()

        unique_recent_ips = []
        seen_ips = set()
        for threat in recent_threats:
            if threat.source_ip not in seen_ips and threat.source_ip:
                seen_ips.add(threat.source_ip)
                unique_recent_ips.append(threat.source_ip)
        unique_recent_ips = unique_recent_ips[:5]

        intel_profiles = []
        if unique_recent_ips:
            intel_profiles = await asyncio.gather(
                *(ThreatIntelligence.enrich_ip(source_ip) for source_ip in unique_recent_ips)
            )

        severity_distribution = Counter([t.severity for t in recent_threats])
        attack_timeline = Counter([t.created_at.strftime("%H:00") for t in recent_threats])
        heatmap = SecurityDashboard._heatmap(recent_threats)
        activity_timeline = Counter([SecurityDashboard._module_for_path(item.request_path) for item in recent_activity])
        module_statuses = SecurityDashboard._module_statuses(recent_activity)

        security_score = SecurityDashboard.derive_security_score(total_scans, avg_risk, total_threats)
        score_available = security_score is not None
        score_basis = []
        if total_scans:
            score_basis.append("vulnerability_scan_risk_average")
        if total_threats:
            score_basis.append("non_simulated_threat_event_count")
        total_attacks_blocked = sum(1 for item in attack_events if str(item.get("status", "")).lower() == "blocked")
        critical_alerts = sum(count for severity, count in all_severity_distribution.items() if str(severity).lower() == "critical")
        active_threats = sum(count for severity, count in all_severity_distribution.items() if str(severity).lower() in {"high", "critical"})
        scored_attack_events = [item for item in attack_events if isinstance(item.get("risk_score"), (int, float))]
        ai_risk_score = round(sum(float(item["risk_score"]) for item in scored_attack_events) / len(scored_attack_events), 2) if scored_attack_events else None
        severity_rank = {"low": 1, "medium": 2, "high": 3, "critical": 4}
        observed_severities = [str(severity).lower() for severity, count in all_severity_distribution.items() if count and str(severity).lower() in severity_rank]
        ai_threat_level = max(observed_severities, key=severity_rank.get).upper() if observed_severities else "UNAVAILABLE"
        firewall_status = None
        system_integrity = None
        vulnerabilities_detected = None

        fallback = {
            "recommendations": [
                "Prioritize remediation of high and critical findings.",
                "Investigate repeated failed logins and normalize suspicious IP reputation spikes.",
                "Increase prompt firewall enforcement on risky AI inputs.",
            ]
        }

        if score_available:
            ai_result = await ai_provider.complete_json(
                system_prompt="You are a SOC dashboard analyst producing short enterprise remediation recommendations.",
                user_prompt=(
                    f"Derived security score: {security_score}\n"
                    f"Total scans: {total_scans}\n"
                    f"Average risk: {avg_risk}\n"
                    f"Total non-simulated threat events: {total_threats}\n"
                    f"Recent severity counts: {dict(severity_distribution)}\n"
                ),
                fallback=fallback,
            )
        else:
            ai_result = {"recommendations": []}

        return {
            "security_score": security_score,
            "security_score_available": score_available,
            "security_score_method": "derived_snapshot_v1" if score_available else None,
            "security_score_formula": "max(0, 100 - int(avg_scan_risk * 0.85) - min(25, non_simulated_event_count // 4))" if score_available else None,
            "security_score_basis": score_basis,
            "calculated_at": datetime.utcnow().isoformat(),
            "total_scans": total_scans,
            "avg_risk": round(float(avg_risk), 2) if avg_risk is not None else None,
            "total_threats": total_threats,
            "high_scans": high_scans,
            "active_scans": None,
            "severity_distribution": [{"severity": s, "count": c} for s, c in severity_distribution.items()],
            "attack_timeline": [{"bucket": bucket, "count": count} for bucket, count in attack_timeline.items()],
            "risk_heatmap": heatmap,
            "activity_timeline": [{"module": module, "count": count} for module, count in activity_timeline.items()],
            "module_statuses": module_statuses,
            "recent_activity": [
                {
                    "id": item.id,
                    "module": SecurityDashboard._module_for_path(item.request_path),
                    "action": item.action,
                    "request_path": item.request_path,
                    "status_code": item.status_code,
                    "ip_address": item.ip_address,
                    "role": item.role,
                    "created_at": item.created_at.isoformat(),
                }
                for item in recent_activity
            ],
            "recent_threats": [serialize_threat_event(t) for t in recent_threats],
            "threat_intel": intel_profiles,
            "threat_reputation_avg": round(sum(profile["threat_reputation_score"] for profile in intel_profiles if profile.get("threat_reputation_score") is not None) / len([profile for profile in intel_profiles if profile.get("threat_reputation_score") is not None]), 2) if any(profile.get("threat_reputation_score") is not None for profile in intel_profiles) else None,
            "total_attacks_blocked": None,
            "recent_attacks_marked_blocked": total_attacks_blocked,
            "active_threats": active_threats,
            "ai_risk_score": ai_risk_score,
            "critical_alerts": critical_alerts,
            "firewall_status": firewall_status,
            "ai_threat_level": ai_threat_level,
            "system_integrity": system_integrity,
            "vulnerabilities_detected": vulnerabilities_detected,
            "ai_recommendations": ai_result.get("recommendations", fallback["recommendations"]),
            "scan_status": {
                "available": score_available,
                "healthy": None,
                "message": "Derived from stored scan and non-simulated event records" if score_available else "No scan or non-simulated threat records are available",
            },
        }
