"""
Asset Repository
"""

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database.models import Asset


class AssetRepository:

    @staticmethod
    def create(
        db: Session,
        hostname: str,
        operating_system: str,
        ip_address: str,
    ) -> Asset:

        asset = Asset(
            hostname=hostname,
            operating_system=operating_system,
            ip_address=ip_address,
        )

        db.add(asset)
        db.commit()
        db.refresh(asset)

        return asset

    @staticmethod
    def get_all(db: Session):

        return db.scalars(select(Asset)).all()