"""
Alert Repository
"""

from typing import List

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database.models import Alert


class AlertRepository:

    @staticmethod
    def create(
        db: Session,
        rule_name: str,
        severity: str,
        source_ip: str,
        destination_ip: str,
        description: str,
    ) -> Alert:

        alert = Alert(
            rule_name=rule_name,
            severity=severity,
            source_ip=source_ip,
            destination_ip=destination_ip,
            description=description,
        )

        db.add(alert)
        db.commit()
        db.refresh(alert)

        return alert

    @staticmethod
    def get_all(db: Session) -> List[Alert]:

        return db.scalars(select(Alert)).all()

    @staticmethod
    def get_by_id(
        db: Session,
        alert_id: int,
    ) -> Alert | None:

        return db.get(Alert, alert_id)

    @staticmethod
    def delete(
        db: Session,
        alert_id: int,
    ) -> bool:

        alert = db.get(Alert, alert_id)

        if alert is None:
            return False

        db.delete(alert)
        db.commit()

        return True