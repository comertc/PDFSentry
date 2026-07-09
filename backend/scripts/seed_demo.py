import os

from sqlalchemy import select

from app.database import SessionLocal
from app.models import User
from app.security import hash_password


def main() -> None:
    password = os.getenv("DEMO_PASSWORD")
    if not password or len(password) < 12:
        raise SystemExit("DEMO_PASSWORD must contain at least 12 characters")
    with SessionLocal() as db:
        if db.scalar(select(User).where(User.email == "demo@pdfsentry.local")):
            print("Demo user already exists")
            return
        db.add(
            User(
                email="demo@pdfsentry.local",
                password_hash=hash_password(password),
            )
        )
        db.commit()
    print("Created demo@pdfsentry.local")


if __name__ == "__main__":
    main()
