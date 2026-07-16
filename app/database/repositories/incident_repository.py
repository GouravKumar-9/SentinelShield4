"""
Incident Repository
"""

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database.models import Incident


class IncidentRepository:

    @staticmethod
    def create(
        db: Session,
        title: str,
        severity: str,
    ) -> Incident:

        incident = Incident(
            title=title,
            severity=severity,
        )

        db.add(incident)
        db.commit()
        db.refresh(incident)

        return incident

    @staticmethod
    def get_all(db: Session):

        return db.scalars(select(Incident)).all()