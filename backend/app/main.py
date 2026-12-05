from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.config import get_settings
from app.database import initialize_database
from app.routes.security import router as security_router
from app.routes.dashboard import router as dashboard_router
from app.routes.auth import router as auth_router
settings = get_settings()


@asynccontextmanager
async def lifespan(app: FastAPI):
    initialize_database()
    yield


app = FastAPI(
    title=settings.app_name,
    description="A policy-enforcing security gateway for AI-agent tool actions.",
    version="0.2.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type", "Authorization", "X-Aegis-Key", "X-Kavach-CSRF"],
)


app.include_router(security_router)
app.include_router(dashboard_router)
app.include_router(auth_router)


@app.get("/", tags=["system"])
def root():
    return {
        "name": settings.app_name,
        "version": "0.2.0",
        "status": "running",
        "milestone": "M2 - execution gateway",
    }


@app.get("/health", tags=["system"])
def health():
    return {"status": "healthy", "service": "aegis-api"}


@app.get("/ready", tags=["system"])
def readiness():
    return {"status": "ready", "database": "initialized"}
