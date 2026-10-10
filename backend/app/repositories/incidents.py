from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.security import Incident, IncidentStatus


class IncidentRepository:
    def __init__(self, db: Session):
        self.db = db

    def get(self, incident_id: str) -> Incident | None:
        return self.db.get(Incident, incident_id)

    def list(self, *, status: IncidentStatus | None, limit: int, offset: int):
        filters = [Incident.status == status] if status else []
        total = self.db.scalar(select(func.count()).select_from(Incident).where(*filters)) or 0
        items = self.db.scalars(
            select(Incident).where(*filters).order_by(Incident.created_at.desc()).limit(limit).offset(offset)
        ).all()
        return items, total
