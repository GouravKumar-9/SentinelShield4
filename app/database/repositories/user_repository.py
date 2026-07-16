"""
User Repository
"""

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database.models import User


class UserRepository:

    @staticmethod
    def create(
        db: Session,
        username: str,
        password_hash: str,
        role: str = "analyst",
    ) -> User:

        user = User(
            username=username,
            password_hash=password_hash,
            role=role,
        )

        db.add(user)
        db.commit()
        db.refresh(user)

        return user

    @staticmethod
    def get_all(db: Session):

        return db.scalars(select(User)).all()

    @staticmethod
    def get_by_username(
        db: Session,
        username: str,
    ) -> User | None:

        return db.scalar(
            select(User).where(User.username == username)
        )