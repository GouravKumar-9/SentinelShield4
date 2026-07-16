"""
Event Repository
"""

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database.models import Event


class EventRepository:

    @staticmethod
    def create(
        db: Session,
        event_type: str,
        source: str,
        details: str,
    ) -> Event:

        event = Event(
            event_type=event_type,
            source=source,
            details=details,
        )

        db.add(event)
        db.commit()
        db.refresh(event)

        return event

    @staticmethod
    def get_all(db: Session):

        return db.scalars(select(Event)).all()