"""
Session Database
Persistent storage for honeypot sessions, commands, credentials, and analysis data.
Uses SQLAlchemy + aiosqlite for async SQLite access.
"""

import asyncio
import json
from datetime import datetime, timedelta
from typing import Dict, List, Any, Optional

from core.timeutil import utcnow

from sqlalchemy import (
    Column,
    Integer,
    String,
    Float,
    Boolean,
    Text,
    DateTime,
    ForeignKey,
    create_engine,
    Index,
)
from sqlalchemy.ext.asyncio import create_async_engine, AsyncSession
from sqlalchemy.orm import declarative_base, relationship, sessionmaker
from sqlalchemy import select, func, desc, and_

Base = declarative_base()


class SessionRecord(Base):
    __tablename__ = "sessions"

    id = Column(Integer, primary_key=True, autoincrement=True)
    session_id = Column(String(36), unique=True, nullable=False, index=True)
    source_ip = Column(String(45), nullable=False, index=True)
    source_port = Column(Integer)
    target_service = Column(String(20), nullable=False, index=True)
    target_port = Column(Integer)
    start_time = Column(DateTime, default=utcnow, index=True)
    end_time = Column(DateTime)
    duration = Column(Float, default=0)
    successful_auth = Column(Boolean, default=False)
    auth_username = Column(String(255))
    auth_password = Column(String(255))
    threat_level = Column(String(20), default="INFO")
    threat_score = Column(Integer, default=0)
    attacker_type = Column(String(30), default="unknown")
    geolocation = Column(Text, default="{}")
    tags = Column(Text, default="[]")

    commands = relationship(
        "CommandRecord", back_populates="session", cascade="all, delete-orphan"
    )
    credentials = relationship(
        "CredentialRecord", back_populates="session", cascade="all, delete-orphan"
    )
    downloads = relationship(
        "DownloadRecord", back_populates="session", cascade="all, delete-orphan"
    )


class CommandRecord(Base):
    __tablename__ = "commands"

    id = Column(Integer, primary_key=True, autoincrement=True)
    session_id = Column(
        String(36), ForeignKey("sessions.session_id"), nullable=False, index=True
    )
    command = Column(Text, nullable=False)
    timestamp = Column(DateTime, default=utcnow)
    indicators = Column(Text, default="[]")

    session = relationship("SessionRecord", back_populates="commands")


class CredentialRecord(Base):
    __tablename__ = "credentials"

    id = Column(Integer, primary_key=True, autoincrement=True)
    session_id = Column(
        String(36), ForeignKey("sessions.session_id"), nullable=False, index=True
    )
    username = Column(String(255))
    password = Column(String(255))
    success = Column(Boolean, default=False)
    timestamp = Column(DateTime, default=utcnow)

    session = relationship("SessionRecord", back_populates="credentials")


class DownloadRecord(Base):
    __tablename__ = "downloads"

    id = Column(Integer, primary_key=True, autoincrement=True)
    session_id = Column(
        String(36), ForeignKey("sessions.session_id"), nullable=False, index=True
    )
    url = Column(Text)
    sha256 = Column(String(64))
    size = Column(Integer)
    timestamp = Column(DateTime, default=utcnow)

    session = relationship("SessionRecord", back_populates="downloads")


class AlertRecord(Base):
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, autoincrement=True)
    timestamp = Column(DateTime, default=utcnow, index=True)
    level = Column(String(20), nullable=False)
    message = Column(Text, nullable=False)
    source_ip = Column(String(45))
    session_id = Column(String(36))
    alert_metadata = Column(Text, default="{}")


class AttackerProfileRecord(Base):
    __tablename__ = "attacker_profiles"

    id = Column(Integer, primary_key=True, autoincrement=True)
    ip_address = Column(String(45), unique=True, nullable=False, index=True)
    first_seen = Column(DateTime, default=utcnow)
    last_seen = Column(DateTime, default=utcnow)
    total_sessions = Column(Integer, default=0)
    services_targeted = Column(Text, default="[]")
    threat_score_avg = Column(Float, default=0)
    attacker_type = Column(String(30), default="unknown")
    geolocation = Column(Text, default="{}")
    behavioral_fingerprint = Column(Text, default="{}")
    tags = Column(Text, default="[]")


class CampaignRecord(Base):
    __tablename__ = "campaigns"

    id = Column(Integer, primary_key=True, autoincrement=True)
    campaign_id = Column(String(36), unique=True, nullable=False, index=True)
    name = Column(String(255))
    first_seen = Column(DateTime, default=utcnow)
    last_seen = Column(DateTime, default=utcnow)
    session_ids = Column(Text, default="[]")
    ip_addresses = Column(Text, default="[]")
    shared_credentials = Column(Text, default="[]")
    shared_commands = Column(Text, default="[]")
    indicators = Column(Text, default="{}")


# Add indexes
Index("idx_sessions_ip_service", SessionRecord.source_ip, SessionRecord.target_service)
Index("idx_sessions_start_time", SessionRecord.start_time)
Index("idx_alerts_level", AlertRecord.level)


class SessionDatabase:
    """Async database interface for honeypot session data."""

    def __init__(self, db_path: str = "data/sessions.db"):
        self.db_path = db_path
        self.engine = None
        self.async_session = None

    async def initialize(self):
        """Create engine and tables."""
        self.engine = create_async_engine(
            f"sqlite+aiosqlite:///{self.db_path}", echo=False
        )
        async with self.engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        self.async_session = sessionmaker(
            self.engine, class_=AsyncSession, expire_on_commit=False
        )

    async def close(self):
        """Close database connection."""
        if self.engine:
            await self.engine.dispose()

    async def save_session(self, session_data: Dict[str, Any]):
        """Save a complete session to the database."""
        async with self.async_session() as db:
            record = SessionRecord(
                session_id=session_data["session_id"],
                source_ip=session_data["source_ip"],
                source_port=session_data.get("source_port", 0),
                target_service=session_data["target_service"],
                target_port=session_data.get("target_port", 0),
                start_time=(
                    datetime.fromisoformat(session_data["timestamp"])
                    if isinstance(session_data.get("timestamp"), str)
                    else session_data.get("timestamp", utcnow())
                ),
                end_time=utcnow(),
                duration=session_data.get("duration", 0),
                successful_auth=session_data.get("successful_auth", False),
                auth_username=session_data.get("auth_details", {}).get("username", ""),
                auth_password=session_data.get("auth_details", {}).get("password", ""),
                threat_level=(
                    session_data.get("threat_level", "INFO")
                    if isinstance(session_data.get("threat_level"), str)
                    else str(session_data.get("threat_level", 0))
                ),
                threat_score=session_data.get("threat_score", 0),
                attacker_type=session_data.get("attacker_type", "unknown"),
                geolocation=json.dumps(session_data.get("geolocation", {})),
                tags=json.dumps(session_data.get("tags", [])),
            )
            db.add(record)

            # Save commands
            for cmd in session_data.get("commands_executed", []):
                cmd_record = CommandRecord(
                    session_id=session_data["session_id"],
                    command=cmd.get("command", ""),
                    timestamp=(
                        datetime.fromisoformat(cmd["timestamp"])
                        if isinstance(cmd.get("timestamp"), str)
                        else utcnow()
                    ),
                    indicators=json.dumps(cmd.get("indicators", [])),
                )
                db.add(cmd_record)

            # Save credentials
            for cred in session_data.get("credentials_attempted", []):
                cred_record = CredentialRecord(
                    session_id=session_data["session_id"],
                    username=cred.get("username", ""),
                    password=cred.get("password", ""),
                    success=cred.get("success", False),
                    timestamp=(
                        datetime.fromisoformat(cred["timestamp"])
                        if isinstance(cred.get("timestamp"), str)
                        else utcnow()
                    ),
                )
                db.add(cred_record)

            # Save downloads
            for dl in session_data.get("files_downloaded", []):
                dl_record = DownloadRecord(
                    session_id=session_data["session_id"],
                    url=dl.get("url", ""),
                    sha256=dl.get("sha256", ""),
                    size=dl.get("size", 0),
                    timestamp=(
                        datetime.fromisoformat(dl["timestamp"])
                        if isinstance(dl.get("timestamp"), str)
                        else utcnow()
                    ),
                )
                db.add(dl_record)

            await db.commit()

    async def save_command(
        self, session_id: str, command: str, indicators: List[str] = None
    ):
        """Save a single command."""
        async with self.async_session() as db:
            record = CommandRecord(
                session_id=session_id,
                command=command,
                indicators=json.dumps(indicators or []),
            )
            db.add(record)
            await db.commit()

    async def save_alert(
        self,
        level: str,
        message: str,
        source_ip: str = None,
        session_id: str = None,
        metadata: Dict = None,
    ):
        """Save an alert."""
        async with self.async_session() as db:
            record = AlertRecord(
                level=level,
                message=message,
                source_ip=source_ip,
                session_id=session_id,
                alert_metadata=json.dumps(metadata or {}),
            )
            db.add(record)
            await db.commit()

    async def get_sessions(
        self, filters: Dict[str, Any] = None, limit: int = 50, offset: int = 0
    ) -> List[Dict]:
        """Get sessions with optional filters."""
        async with self.async_session() as db:
            query = select(SessionRecord).order_by(desc(SessionRecord.start_time))

            if filters:
                conditions = []
                if "source_ip" in filters:
                    conditions.append(SessionRecord.source_ip == filters["source_ip"])
                if "target_service" in filters:
                    conditions.append(
                        SessionRecord.target_service == filters["target_service"]
                    )
                if "min_threat_score" in filters:
                    conditions.append(
                        SessionRecord.threat_score >= filters["min_threat_score"]
                    )
                if "since" in filters:
                    conditions.append(SessionRecord.start_time >= filters["since"])
                if conditions:
                    query = query.where(and_(*conditions))

            query = query.limit(limit).offset(offset)
            result = await db.execute(query)
            sessions = result.scalars().all()

            return [self._session_to_dict(s) for s in sessions]

    async def get_session(self, session_id: str) -> Optional[Dict]:
        """Get a single session with all related data."""
        async with self.async_session() as db:
            result = await db.execute(
                select(SessionRecord).where(SessionRecord.session_id == session_id)
            )
            session = result.scalar_one_or_none()
            if not session:
                return None

            session_dict = self._session_to_dict(session)

            # Load commands
            cmd_result = await db.execute(
                select(CommandRecord)
                .where(CommandRecord.session_id == session_id)
                .order_by(CommandRecord.timestamp)
            )
            session_dict["commands"] = [
                {
                    "command": c.command,
                    "timestamp": c.timestamp.isoformat(),
                    "indicators": json.loads(c.indicators),
                }
                for c in cmd_result.scalars().all()
            ]

            # Load credentials
            cred_result = await db.execute(
                select(CredentialRecord).where(
                    CredentialRecord.session_id == session_id
                )
            )
            session_dict["credentials"] = [
                {
                    "username": c.username,
                    "password": c.password,
                    "success": c.success,
                    "timestamp": c.timestamp.isoformat(),
                }
                for c in cred_result.scalars().all()
            ]

            # Load downloads
            dl_result = await db.execute(
                select(DownloadRecord).where(DownloadRecord.session_id == session_id)
            )
            session_dict["downloads"] = [
                {
                    "url": d.url,
                    "sha256": d.sha256,
                    "size": d.size,
                    "timestamp": d.timestamp.isoformat(),
                }
                for d in dl_result.scalars().all()
            ]

            return session_dict

    async def get_attacker_profile(self, ip: str) -> Optional[Dict]:
        """Get or create an attacker profile."""
        async with self.async_session() as db:
            result = await db.execute(
                select(AttackerProfileRecord).where(
                    AttackerProfileRecord.ip_address == ip
                )
            )
            profile = result.scalar_one_or_none()
            if not profile:
                return None

            return {
                "ip_address": profile.ip_address,
                "first_seen": profile.first_seen.isoformat(),
                "last_seen": profile.last_seen.isoformat(),
                "total_sessions": profile.total_sessions,
                "services_targeted": json.loads(profile.services_targeted),
                "threat_score_avg": profile.threat_score_avg,
                "attacker_type": profile.attacker_type,
                "geolocation": json.loads(profile.geolocation),
                "behavioral_fingerprint": json.loads(profile.behavioral_fingerprint),
                "tags": json.loads(profile.tags),
            }

    async def update_attacker_profile(self, ip: str, data: Dict[str, Any]):
        """Update or create an attacker profile."""
        async with self.async_session() as db:
            result = await db.execute(
                select(AttackerProfileRecord).where(
                    AttackerProfileRecord.ip_address == ip
                )
            )
            profile = result.scalar_one_or_none()

            if profile:
                profile.last_seen = utcnow()
                profile.total_sessions = data.get(
                    "total_sessions", profile.total_sessions
                )
                profile.services_targeted = json.dumps(
                    data.get("services_targeted", json.loads(profile.services_targeted))
                )
                profile.threat_score_avg = data.get(
                    "threat_score_avg", profile.threat_score_avg
                )
                profile.attacker_type = data.get("attacker_type", profile.attacker_type)
                if "geolocation" in data:
                    profile.geolocation = json.dumps(data["geolocation"])
                if "behavioral_fingerprint" in data:
                    profile.behavioral_fingerprint = json.dumps(
                        data["behavioral_fingerprint"]
                    )
                if "tags" in data:
                    profile.tags = json.dumps(data["tags"])
            else:
                profile = AttackerProfileRecord(
                    ip_address=ip,
                    total_sessions=data.get("total_sessions", 1),
                    services_targeted=json.dumps(data.get("services_targeted", [])),
                    threat_score_avg=data.get("threat_score_avg", 0),
                    attacker_type=data.get("attacker_type", "unknown"),
                    geolocation=json.dumps(data.get("geolocation", {})),
                    behavioral_fingerprint=json.dumps(
                        data.get("behavioral_fingerprint", {})
                    ),
                    tags=json.dumps(data.get("tags", [])),
                )
                db.add(profile)

            await db.commit()

    async def save_campaign(self, campaign_data: Dict[str, Any]):
        """Save or update a campaign."""
        async with self.async_session() as db:
            cid = campaign_data["campaign_id"]
            result = await db.execute(
                select(CampaignRecord).where(CampaignRecord.campaign_id == cid)
            )
            existing = result.scalar_one_or_none()

            if existing:
                existing.last_seen = utcnow()
                existing.session_ids = json.dumps(campaign_data.get("session_ids", []))
                existing.ip_addresses = json.dumps(
                    campaign_data.get("ip_addresses", [])
                )
                existing.shared_credentials = json.dumps(
                    campaign_data.get("shared_credentials", [])
                )
                existing.shared_commands = json.dumps(
                    campaign_data.get("shared_commands", [])
                )
                existing.indicators = json.dumps(campaign_data.get("indicators", {}))
            else:
                record = CampaignRecord(
                    campaign_id=cid,
                    name=campaign_data.get("name", f"Campaign-{cid[:8]}"),
                    session_ids=json.dumps(campaign_data.get("session_ids", [])),
                    ip_addresses=json.dumps(campaign_data.get("ip_addresses", [])),
                    shared_credentials=json.dumps(
                        campaign_data.get("shared_credentials", [])
                    ),
                    shared_commands=json.dumps(
                        campaign_data.get("shared_commands", [])
                    ),
                    indicators=json.dumps(campaign_data.get("indicators", {})),
                )
                db.add(record)

            await db.commit()

    async def get_campaigns(self, limit: int = 50) -> List[Dict]:
        """Get all campaigns."""
        async with self.async_session() as db:
            result = await db.execute(
                select(CampaignRecord)
                .order_by(desc(CampaignRecord.last_seen))
                .limit(limit)
            )
            campaigns = result.scalars().all()
            return [
                {
                    "campaign_id": c.campaign_id,
                    "name": c.name,
                    "first_seen": c.first_seen.isoformat(),
                    "last_seen": c.last_seen.isoformat(),
                    "session_ids": json.loads(c.session_ids),
                    "ip_addresses": json.loads(c.ip_addresses),
                    "shared_credentials": json.loads(c.shared_credentials),
                    "shared_commands": json.loads(c.shared_commands),
                    "indicators": json.loads(c.indicators),
                }
                for c in campaigns
            ]

    async def get_stats(self) -> Dict[str, Any]:
        """Get aggregate statistics."""
        async with self.async_session() as db:
            total_sessions = (
                await db.execute(select(func.count(SessionRecord.id)))
            ).scalar() or 0

            unique_ips = (
                await db.execute(
                    select(func.count(func.distinct(SessionRecord.source_ip)))
                )
            ).scalar() or 0

            total_commands = (
                await db.execute(select(func.count(CommandRecord.id)))
            ).scalar() or 0

            total_alerts = (
                await db.execute(select(func.count(AlertRecord.id)))
            ).scalar() or 0

            total_downloads = (
                await db.execute(select(func.count(DownloadRecord.id)))
            ).scalar() or 0

            # Sessions by service
            svc_result = await db.execute(
                select(
                    SessionRecord.target_service, func.count(SessionRecord.id)
                ).group_by(SessionRecord.target_service)
            )
            services = {row[0]: row[1] for row in svc_result.all()}

            # Sessions last 24h
            since_24h = utcnow() - timedelta(hours=24)
            recent = (
                await db.execute(
                    select(func.count(SessionRecord.id)).where(
                        SessionRecord.start_time >= since_24h
                    )
                )
            ).scalar() or 0

            # Avg threat score
            avg_score = (
                await db.execute(select(func.avg(SessionRecord.threat_score)))
            ).scalar() or 0

            # Total campaigns
            total_campaigns = (
                await db.execute(select(func.count(CampaignRecord.id)))
            ).scalar() or 0

            return {
                "total_sessions": total_sessions,
                "unique_attackers": unique_ips,
                "total_commands": total_commands,
                "total_alerts": total_alerts,
                "total_downloads": total_downloads,
                "services": services,
                "sessions_24h": recent,
                "avg_threat_score": round(float(avg_score), 1),
                "total_campaigns": total_campaigns,
            }

    async def get_recent_sessions(self, limit: int = 20) -> List[Dict]:
        """Get most recent sessions."""
        return await self.get_sessions(limit=limit)

    async def get_alerts(self, limit: int = 50, level: str = None) -> List[Dict]:
        """Get alerts with optional level filter."""
        async with self.async_session() as db:
            query = select(AlertRecord).order_by(desc(AlertRecord.timestamp))
            if level:
                query = query.where(AlertRecord.level == level)
            query = query.limit(limit)

            result = await db.execute(query)
            alerts = result.scalars().all()
            return [
                {
                    "id": a.id,
                    "timestamp": a.timestamp.isoformat(),
                    "level": a.level,
                    "message": a.message,
                    "source_ip": a.source_ip,
                    "session_id": a.session_id,
                    "metadata": json.loads(a.alert_metadata),
                }
                for a in alerts
            ]

    async def get_attackers(self, limit: int = 50) -> List[Dict]:
        """Get attacker profiles."""
        async with self.async_session() as db:
            result = await db.execute(
                select(AttackerProfileRecord)
                .order_by(desc(AttackerProfileRecord.last_seen))
                .limit(limit)
            )
            profiles = result.scalars().all()
            return [
                {
                    "ip_address": p.ip_address,
                    "first_seen": p.first_seen.isoformat(),
                    "last_seen": p.last_seen.isoformat(),
                    "total_sessions": p.total_sessions,
                    "services_targeted": json.loads(p.services_targeted),
                    "threat_score_avg": p.threat_score_avg,
                    "attacker_type": p.attacker_type,
                    "geolocation": json.loads(p.geolocation),
                    "tags": json.loads(p.tags),
                }
                for p in profiles
            ]

    def _session_to_dict(self, record: SessionRecord) -> Dict:
        """Convert a SessionRecord to dict."""
        return {
            "session_id": record.session_id,
            "source_ip": record.source_ip,
            "source_port": record.source_port,
            "target_service": record.target_service,
            "target_port": record.target_port,
            "start_time": record.start_time.isoformat() if record.start_time else None,
            "end_time": record.end_time.isoformat() if record.end_time else None,
            "duration": record.duration,
            "successful_auth": record.successful_auth,
            "auth_username": record.auth_username,
            "threat_level": record.threat_level,
            "threat_score": record.threat_score,
            "attacker_type": record.attacker_type,
            "geolocation": json.loads(record.geolocation) if record.geolocation else {},
            "tags": json.loads(record.tags) if record.tags else [],
        }
