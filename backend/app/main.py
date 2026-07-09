from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.config import get_settings
from app.routes.audit_events import router as audit_router
from app.routes.auth import router as auth_router
from app.routes.reports import router as reports_router
from app.routes.system import router as system_router
from app.routes.uploads import router as uploads_router

settings = get_settings()
app = FastAPI(title="PDFSentry API", version="0.1.0", docs_url="/api/docs")
app.add_middleware(
    CORSMiddleware,
    allow_origins=list(settings.cors_origins),
    allow_credentials=False,
    allow_methods=["GET", "POST", "DELETE"],
    allow_headers=["Authorization", "Content-Type"],
)
app.include_router(auth_router)
app.include_router(uploads_router)
app.include_router(audit_router)
app.include_router(system_router)
app.include_router(reports_router)


@app.get("/api/health")
def health() -> dict[str, str]:
    return {"status": "ok"}
