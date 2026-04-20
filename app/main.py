from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from contextlib import asynccontextmanager
import logging

from app.database import engine, Base, SessionLocal
from app.routers.auth import router as auth_router
from app.services.permission_service import PermissionService
from app.models import auth, demandeur, provider

# Configuration du logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

Base.metadata.create_all(bind=engine)

@asynccontextmanager
async def lifespan(app: FastAPI):
    db = SessionLocal()
    try:
        perm_service = PermissionService(db)
        perm_service.initialize_default_permissions()
        perm_service.initialize_default_roles()
        logger.info("✅ Permissions et rôles initialisés")
    except Exception as e:
        logger.error(f"❌ Erreur initialisation permissions: {e}")
    finally:
        db.close()
    yield
    logger.info("🛑 Application arrêtée")

app = FastAPI(
    title="Service Platform - Auth API",
    description="API d'authentification avec gestion des rôles et inscription demandeur/provider",
    version="2.0.0",
    lifespan=lifespan
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth_router, prefix="/api/v1")

@app.get("/")
async def root():
    return {
        "message": "Auth API",
        "version": "2.0.0",
        "features": [
            "Inscription demandeur (formulaire, pas JSON)",
            "Inscription prestataire (formulaire, pas JSON)",
            "Login JWT avec permissions (formulaire)",
            "Refresh token (formulaire)",
            "Logout (formulaire)",
            "Sélection rôle via query parameter"
        ]
    }

@app.get("/health")
async def health_check():
    return {"status": "healthy", "timestamp": datetime.now(timezone.utc).isoformat()}