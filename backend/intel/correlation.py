"""
Relational Threat Entity, Campaign Correlation, and Incident Management Engine.
Uses SQLite tables (portable to PostgreSQL) with strict provenance:
- Never claims a shared phone prefix or hosting IP proves a common scam campaign.
- Clearly marks correlations as 'candidate' vs 'seeded_reference' vs 'moderator_verified'.
"""

import hashlib
import json
import sqlite3
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _entity_id(entity_type: str, value: str) -> str:
    digest = hashlib.sha256(f"{entity_type.upper()}:{value.strip().lower()}".encode("utf-8")).hexdigest()[:12].upper()
    return f"IND-{digest}"


def init_correlation_tables(db_path: str, seed_entities: Optional[Dict[str, Dict[str, Any]]] = None) -> None:
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS threat_entities (
                entity_id TEXT PRIMARY KEY,
                entity_value TEXT NOT NULL,
                entity_type TEXT NOT NULL,
                verification_status TEXT NOT NULL DEFAULT 'UNVERIFIED',
                confidence INTEGER NOT NULL DEFAULT 0,
                report_count INTEGER NOT NULL DEFAULT 0,
                campaign_name TEXT,
                cluster_code TEXT,
                source TEXT NOT NULL DEFAULT 'observed_scan',
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                UNIQUE(entity_type, entity_value)
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS entity_relationships (
                rel_id TEXT PRIMARY KEY,
                source_id TEXT NOT NULL,
                source_label TEXT NOT NULL,
                target_id TEXT NOT NULL,
                target_label TEXT NOT NULL,
                relation_type TEXT NOT NULL,
                strength TEXT NOT NULL DEFAULT 'observed',
                created_at TEXT NOT NULL,
                UNIQUE(source_id, target_id, relation_type)
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scam_campaigns (
                campaign_id TEXT PRIMARY KEY,
                code TEXT UNIQUE NOT NULL,
                name TEXT NOT NULL,
                category TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'candidate',
                risk_level TEXT NOT NULL DEFAULT 'HIGH',
                description TEXT NOT NULL,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS campaign_indicators (
                campaign_id TEXT NOT NULL,
                entity_id TEXT NOT NULL,
                overlap_count INTEGER NOT NULL DEFAULT 1,
                PRIMARY KEY (campaign_id, entity_id)
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS incidents (
                incident_id TEXT PRIMARY KEY,
                owner_key TEXT,
                scan_id TEXT,
                title TEXT NOT NULL,
                category TEXT NOT NULL,
                severity TEXT NOT NULL DEFAULT 'high',
                status TEXT NOT NULL DEFAULT 'open',
                notes TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS incident_events (
                event_id TEXT PRIMARY KEY,
                incident_id TEXT NOT NULL,
                event_type TEXT NOT NULL,
                detail TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (incident_id) REFERENCES incidents(incident_id) ON DELETE CASCADE
            )
            """
        )

        # Seed clearly-labelled demo reference fixtures once (never overwrites observed records)
        now = _utc_now()
        if seed_entities:
            campaign_meta = {
                "TaskScam-Mule-101": (
                    "Task & advance-fee pattern (Reference)",
                    "Employment & Task Fraud",
                    "CRITICAL",
                    "Reference case illustrating fake daily-earning tasks linked to deposit UPI IDs and recruiter contacts.",
                ),
                "TradingTrap-204": (
                    "Guaranteed-return trading pattern (Reference)",
                    "Financial & Investment Fraud",
                    "CRITICAL",
                    "Reference case illustrating guaranteed crypto/trading pitches redirecting to spoofed reward sites.",
                ),
                "CourierFraud-309": (
                    "Courier & customs impersonation (Reference)",
                    "E-commerce & Delivery Fraud",
                    "HIGH",
                    "Reference case illustrating parcel-seizure fear tactics demanding urgent clearance fees.",
                ),
                "BankMule-412": (
                    "Fake bank KYC phishing pattern (Reference)",
                    "Digital Communication Fraud",
                    "HIGH",
                    "Reference case illustrating fake KYC verification domains and impersonated support numbers.",
                ),
            }
            for code, (cname, cat, risk, desc) in campaign_meta.items():
                cid = f"CAMP-{code}"
                conn.execute(
                    """
                    INSERT OR IGNORE INTO scam_campaigns (
                        campaign_id, code, name, category, status, risk_level, description, first_seen, last_seen
                    ) VALUES (?, ?, ?, ?, 'seeded_reference', ?, ?, ?, ?)
                    """,
                    (cid, code, cname, cat, risk, desc, now, now),
                )

            for value, info in seed_entities.items():
                eid = _entity_id(info["type"], value)
                conn.execute(
                    """
                    INSERT OR IGNORE INTO threat_entities (
                        entity_id, entity_value, entity_type, verification_status,
                        confidence, report_count, campaign_name, cluster_code,
                        source, first_seen, last_seen
                    ) VALUES (?, ?, ?, 'VERIFIED_FRAUD', ?, 0, ?, ?, 'demo_seed_intelligence', ?, ?)
                    """,
                    (
                        eid,
                        value.lower(),
                        info["type"],
                        int(info.get("confidence", 90)),
                        info.get("campaign", ""),
                        info.get("cluster", ""),
                        now,
                        now,
                    ),
                )
                cluster = info.get("cluster")
                if cluster:
                    cid = f"CAMP-{cluster}"
                    conn.execute(
                        "INSERT OR IGNORE INTO campaign_indicators (campaign_id, entity_id, overlap_count) VALUES (?, ?, 1)",
                        (cid, eid),
                    )
                    conn.execute(
                        """
                        INSERT OR IGNORE INTO entity_relationships (
                            rel_id, source_id, source_label, target_id, target_label, relation_type, strength, created_at
                        ) VALUES (?, ?, ?, ?, ?, 'associated_with_campaign', 'seeded_reference', ?)
                        """,
                        (
                            uuid.uuid4().hex[:14],
                            cid,
                            cluster,
                            eid,
                            value.lower(),
                            now,
                        ),
                    )
        conn.commit()
    finally:
        conn.close()


def record_scan_correlations(
    db_path: str,
    scan_id: str,
    upis: List[str],
    phones: List[str],
    handles: List[str],
    urls: List[str],
    domain_intels: List[Dict[str, Any]],
    risk_score: int,
    scam_type: str,
) -> List[Dict[str, Any]]:
    """
    Indexes extracted indicators, adds traceable relationships, and returns related campaigns.
    Never promotes a lone shared prefix/IP to a fraud campaign.
    """
    now = _utc_now()
    extracted: List[tuple[str, str]] = []
    for u in upis[:10]:
        extracted.append(("UPI", u.lower()))
    for p in phones[:10]:
        extracted.append(("PHONE", p))
    for h in handles[:10]:
        extracted.append(("HANDLE", h.lower()))
    for u in urls[:5]:
        extracted.append(("URL", u))
        host = (urlparse(u).hostname or "").lower().removeprefix("www.")
        if host:
            extracted.append(("DOMAIN", host))

    if not extracted:
        return []

    conn = sqlite3.connect(db_path)
    related_campaigns: List[Dict[str, Any]] = []
    try:
        entity_ids: List[str] = []
        for etype, val in extracted:
            eid = _entity_id(etype, val)
            entity_ids.append(eid)
            existing = conn.execute(
                "SELECT report_count, verification_status, source FROM threat_entities WHERE entity_id = ?",
                (eid,),
            ).fetchone()
            if existing:
                conn.execute(
                    "UPDATE threat_entities SET report_count = report_count + 1, last_seen = ? WHERE entity_id = ?",
                    (now, eid),
                )
            else:
                vstatus = "SUSPICIOUS" if risk_score >= 60 else "UNVERIFIED"
                conn.execute(
                    """
                    INSERT OR IGNORE INTO threat_entities (
                        entity_id, entity_value, entity_type, verification_status,
                        confidence, report_count, campaign_name, cluster_code,
                        source, first_seen, last_seen
                    ) VALUES (?, ?, ?, ?, ?, 1, ?, NULL, 'observed_scan', ?, ?)
                    """,
                    (eid, val, etype, vstatus, min(risk_score, 75), scam_type[:100], now, now),
                )

            # URL -> belongs_to -> Domain edge
            if etype == "URL":
                host = (urlparse(val).hostname or "").lower().removeprefix("www.")
                if host:
                    dom_id = _entity_id("DOMAIN", host)
                    conn.execute(
                        """
                        INSERT OR IGNORE INTO entity_relationships (
                            rel_id, source_id, source_label, target_id, target_label, relation_type, strength, created_at
                        ) VALUES (?, ?, ?, ?, ?, 'belongs_to_domain', 'observed', ?)
                        """,
                        (uuid.uuid4().hex[:14], eid, val[:80], dom_id, host, now),
                    )

        # Domain lookalike edges
        for di in domain_intels:
            if di.get("lookalike_of") and di.get("hostname"):
                dom_id = _entity_id("DOMAIN", di["hostname"])
                brand_id = f"BRAND-{di['lookalike_of'].upper()}"
                conn.execute(
                    """
                    INSERT OR IGNORE INTO entity_relationships (
                        rel_id, source_id, source_label, target_id, target_label, relation_type, strength, created_at
                    ) VALUES (?, ?, ?, ?, ?, 'lookalike_of_brand', 'heuristic', ?)
                    """,
                    (uuid.uuid4().hex[:14], dom_id, di["hostname"], brand_id, di["lookalike_of"], now),
                )

        # Link overlapping high-risk entities observed together inside the same scan
        if risk_score >= 60 and len(entity_ids) >= 2:
            primary_id = entity_ids[0]
            primary_label = extracted[0][1][:80]
            for (etype, val), eid in list(zip(extracted, entity_ids))[1:5]:
                if eid == primary_id:
                    continue
                conn.execute(
                    """
                    INSERT OR IGNORE INTO entity_relationships (
                        rel_id, source_id, source_label, target_id, target_label, relation_type, strength, created_at
                    ) VALUES (?, ?, ?, ?, ?, 'co_observed_in_scan', 'candidate', ?)
                    """,
                    (uuid.uuid4().hex[:14], primary_id, primary_label, eid, val[:80], now),
                )

        # Look up matching campaigns by exact indicator overlap
        placeholders = ",".join("?" for _ in entity_ids)
        rows = conn.execute(
            f"""
            SELECT DISTINCT c.campaign_id, c.code, c.name, c.category, c.status, c.risk_level, c.description
            FROM scam_campaigns c
            JOIN campaign_indicators ci ON ci.campaign_id = c.campaign_id
            WHERE ci.entity_id IN ({placeholders})
            """,
            entity_ids,
        ).fetchall()
        for r in rows:
            related_campaigns.append({
                "campaign_id": r[0],
                "code": r[1],
                "name": r[2],
                "category": r[3],
                "status": r[4],
                "risk_level": r[5],
                "description": r[6],
            })

        conn.commit()
    finally:
        conn.close()
    return related_campaigns


def list_entities(
    db_path: str,
    query: str = "",
    entity_type: str = "",
    status: str = "",
    limit: int = 100,
) -> List[Dict[str, Any]]:
    bounded = max(1, min(limit, 200))
    clauses: List[str] = []
    params: List[Any] = []
    if query.strip():
        clauses.append("(entity_value LIKE ? OR campaign_name LIKE ? OR cluster_code LIKE ?)")
        q = f"%{query.strip().lower()}%"
        params.extend([q, q, q])
    if entity_type.strip() and entity_type.upper() != "ALL":
        clauses.append("entity_type = ?")
        params.append(entity_type.upper())
    if status.strip() and status.upper() != "ALL":
        clauses.append("verification_status = ?")
        params.append(status.upper())

    where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    conn = sqlite3.connect(db_path)
    try:
        rows = conn.execute(
            f"""
            SELECT entity_id, entity_value, entity_type, verification_status, confidence,
                   report_count, campaign_name, cluster_code, source, first_seen, last_seen
            FROM threat_entities
            {where}
            ORDER BY (CASE source WHEN 'demo_seed_intelligence' THEN 0 ELSE 1 END) DESC,
                     report_count DESC, last_seen DESC
            LIMIT ?
            """,
            params + [bounded],
        ).fetchall()
        return [
            {
                "id": r[0],
                "value": r[1],
                "type": r[2],
                "status": r[3],
                "confidence": r[4],
                "reportsCount": r[5],
                "campaign": r[6] or "Unassigned",
                "cluster": r[7] or "—",
                "source": r[8],
                "firstSeen": r[9],
                "lastSeen": r[10],
                "isDemoData": r[8] == "demo_seed_intelligence",
            }
            for r in rows
        ]
    finally:
        conn.close()


def list_campaigns_with_graph(db_path: str) -> List[Dict[str, Any]]:
    conn = sqlite3.connect(db_path)
    try:
        campaigns = conn.execute(
            "SELECT campaign_id, code, name, category, status, risk_level, description, first_seen, last_seen "
            "FROM scam_campaigns ORDER BY first_seen DESC"
        ).fetchall()
        result: List[Dict[str, Any]] = []
        for c in campaigns:
            cid, code, name, cat, cstatus, risk, desc, fseen, lseen = c
            ind_rows = conn.execute(
                """
                SELECT te.entity_id, te.entity_value, te.entity_type, te.verification_status, te.report_count
                FROM campaign_indicators ci
                JOIN threat_entities te ON te.entity_id = ci.entity_id
                WHERE ci.campaign_id = ?
                """,
                (cid,),
            ).fetchall()
            nodes = [{"id": cid, "label": code, "type": "campaign", "status": cstatus}]
            links = []
            for er in ind_rows:
                nodes.append({
                    "id": er[0],
                    "label": er[1],
                    "type": er[2].lower(),
                    "status": er[3],
                    "reportsCount": er[4],
                })
                links.append({
                    "source": cid,
                    "target": er[0],
                    "relationship": "linked_indicator" if cstatus != "seeded_reference" else "seeded_fixture",
                })
            result.append({
                "id": cid,
                "code": code,
                "name": name,
                "category": cat,
                "status": cstatus,
                "risk": risk,
                "description": desc,
                "activeEntitiesCount": len(ind_rows),
                "firstSeen": fseen,
                "lastSeen": lseen,
                "nodes": nodes,
                "links": links,
                "isDemoData": cstatus == "seeded_reference",
            })
        return result
    finally:
        conn.close()


# ============================================================
# INCIDENT MANAGEMENT PERSISTENCE
# ============================================================

def create_incident(
    db_path: str,
    title: str,
    category: str,
    severity: str,
    owner_key: Optional[str] = None,
    scan_id: Optional[str] = None,
    notes: str = "",
) -> Dict[str, Any]:
    now = _utc_now()
    iid = "INC-" + uuid.uuid4().hex[:8].upper()
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            """
            INSERT INTO incidents (incident_id, owner_key, scan_id, title, category, severity, status, notes, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, 'open', ?, ?, ?)
            """,
            (iid, owner_key, scan_id, title[:160], category[:80], severity[:20], notes[:2000], now, now),
        )
        conn.execute(
            "INSERT INTO incident_events (event_id, incident_id, event_type, detail, created_at) VALUES (?, ?, 'created', ?, ?)",
            (uuid.uuid4().hex[:14], iid, f"Incident opened ({severity} severity).", now),
        )
        conn.commit()
    finally:
        conn.close()
    return get_incident(db_path, iid) or {}


def list_incidents(db_path: str, owner_key: Optional[str] = None, include_all: bool = False) -> List[Dict[str, Any]]:
    conn = sqlite3.connect(db_path)
    try:
        if include_all:
            rows = conn.execute(
                "SELECT incident_id, scan_id, title, category, severity, status, notes, created_at, updated_at "
                "FROM incidents ORDER BY updated_at DESC LIMIT 100"
            ).fetchall()
        elif owner_key:
            rows = conn.execute(
                "SELECT incident_id, scan_id, title, category, severity, status, notes, created_at, updated_at "
                "FROM incidents WHERE owner_key = ? ORDER BY updated_at DESC LIMIT 100",
                (owner_key,),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT incident_id, scan_id, title, category, severity, status, notes, created_at, updated_at "
                "FROM incidents WHERE owner_key IS NULL OR owner_key = '' ORDER BY updated_at DESC LIMIT 100"
            ).fetchall()
        out = []
        for r in rows:
            events = conn.execute(
                "SELECT event_id, event_type, detail, created_at FROM incident_events WHERE incident_id = ? ORDER BY created_at DESC LIMIT 20",
                (r[0],),
            ).fetchall()
            out.append({
                "incident_id": r[0],
                "scan_id": r[1],
                "title": r[2],
                "category": r[3],
                "severity": r[4],
                "status": r[5],
                "notes": r[6],
                "created_at": r[7],
                "updated_at": r[8],
                "events": [{"event_id": e[0], "type": e[1], "detail": e[2], "created_at": e[3]} for e in events],
            })
        return out
    finally:
        conn.close()


def get_incident(db_path: str, incident_id: str) -> Optional[Dict[str, Any]]:
    conn = sqlite3.connect(db_path)
    try:
        r = conn.execute(
            "SELECT incident_id, owner_key, scan_id, title, category, severity, status, notes, created_at, updated_at "
            "FROM incidents WHERE incident_id = ?",
            (incident_id,),
        ).fetchone()
        if not r:
            return None
        events = conn.execute(
            "SELECT event_id, event_type, detail, created_at FROM incident_events WHERE incident_id = ? ORDER BY created_at DESC LIMIT 30",
            (incident_id,),
        ).fetchall()
        return {
            "incident_id": r[0],
            "owner_key": r[1],
            "scan_id": r[2],
            "title": r[3],
            "category": r[4],
            "severity": r[5],
            "status": r[6],
            "notes": r[7],
            "created_at": r[8],
            "updated_at": r[9],
            "events": [{"event_id": e[0], "type": e[1], "detail": e[2], "created_at": e[3]} for e in events],
        }
    finally:
        conn.close()


def update_incident(
    db_path: str,
    incident_id: str,
    status: Optional[str] = None,
    notes: Optional[str] = None,
    event_note: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    now = _utc_now()
    conn = sqlite3.connect(db_path)
    try:
        existing = conn.execute("SELECT status, notes FROM incidents WHERE incident_id = ?", (incident_id,)).fetchone()
        if not existing:
            return None
        new_status = status if status in ("open", "investigating", "resolved") else existing[0]
        new_notes = notes[:2000] if notes is not None else existing[1]
        conn.execute(
            "UPDATE incidents SET status = ?, notes = ?, updated_at = ? WHERE incident_id = ?",
            (new_status, new_notes, now, incident_id),
        )
        if status and status != existing[0]:
            conn.execute(
                "INSERT INTO incident_events (event_id, incident_id, event_type, detail, created_at) VALUES (?, ?, 'status_changed', ?, ?)",
                (uuid.uuid4().hex[:14], incident_id, f"Status updated from {existing[0]} to {new_status}.", now),
            )
        if event_note:
            conn.execute(
                "INSERT INTO incident_events (event_id, incident_id, event_type, detail, created_at) VALUES (?, ?, 'note_added', ?, ?)",
                (uuid.uuid4().hex[:14], incident_id, event_note[:400], now),
            )
        conn.commit()
    finally:
        conn.close()
    return get_incident(db_path, incident_id)
