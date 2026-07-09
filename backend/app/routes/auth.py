from fastapi import APIRouter, HTTPException, Request, status
from sqlalchemy import select

from app.audit import record_event
from app.dependencies import CurrentUser, Database
from app.models import User
from app.schemas import LoginRequest, RegisterRequest, TokenResponse, UserResponse
from app.security import (
    client_key,
    create_access_token,
    hash_password,
    rate_limiter,
    verify_password,
)

router = APIRouter(prefix="/api/auth", tags=["auth"])


@router.post("/register", response_model=TokenResponse, status_code=status.HTTP_201_CREATED)
def register(body: RegisterRequest, request: Request, db: Database) -> TokenResponse:
    rate_limiter.check(client_key(request, "register"), limit=5, window_seconds=60)
    email = body.email.lower()
    if db.scalar(select(User.id).where(User.email == email)):
        raise HTTPException(status_code=409, detail="Email is already registered")
    user = User(email=email, password_hash=hash_password(body.password))
    db.add(user)
    db.flush()
    record_event(db, "USER_REGISTERED", request, user_id=user.id)
    db.commit()
    token, expires = create_access_token(user.id)
    return TokenResponse(
        access_token=token, expires_in=expires, user=UserResponse.model_validate(user)
    )


@router.post("/login", response_model=TokenResponse)
def login(body: LoginRequest, request: Request, db: Database) -> TokenResponse:
    rate_limiter.check(client_key(request, "login"), limit=10, window_seconds=60)
    user = db.scalar(select(User).where(User.email == body.email.lower()))
    if not user or not verify_password(body.password, user.password_hash):
        record_event(db, "LOGIN_FAILED", request, details={"email": body.email.lower()})
        db.commit()
        raise HTTPException(status_code=401, detail="Invalid email or password")
    record_event(db, "LOGIN_SUCCESS", request, user_id=user.id)
    db.commit()
    token, expires = create_access_token(user.id)
    return TokenResponse(
        access_token=token, expires_in=expires, user=UserResponse.model_validate(user)
    )


@router.get("/me", response_model=UserResponse)
def me(user: CurrentUser) -> User:
    return user
