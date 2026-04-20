from sqlalchemy.orm import Session, joinedload
from fastapi import HTTPException, status
from datetime import datetime, timedelta, timezone
from typing import Optional
import logging

from app.models.auth import User, Role, RefreshToken, LoginAttempt, AuditLog
from app.models.demandeur import Demandeur
from app.models.provider import Provider
from app.schemas.auth import (
    DemandeurRegisterRequest,
    PrestataireRegisterRequest,
    RegisterResponse,
    LoginRequest,
    LoginResponse,
    UserInfo
)
from app.core.security import (
    get_password_hash, verify_password, create_access_token,
    create_refresh_token, hash_token
)
from app.config import settings

logger = logging.getLogger(__name__)

class AuthService:
    def __init__(self, db: Session):
        self.db = db
    
    def get_role_by_name(self, role_name: str) -> Role:
        role = self.db.query(Role).filter(Role.name == role_name).first()
        if not role:
            raise HTTPException(status_code=500, detail=f"Role '{role_name}' not found")
        return role
    
    def check_email_exists(self, email: str) -> bool:
        return self.db.query(User).filter(User.email == email).first() is not None
    
    def check_username_exists(self, username: str) -> bool:
        return self.db.query(User).filter(User.username == username).first() is not None
    
    def _validate_unique_fields(self, email: str, username: str):
        errors = []
        if self.check_email_exists(email):
            errors.append("Email déjà utilisé")
        if self.check_username_exists(username):
            errors.append("Username déjà pris")
        if errors:
            raise HTTPException(status_code=400, detail="; ".join(errors))
    
    def _log_audit(self, user_id: int, action: str, entity: str, entity_id: int, details: str = None):
        try:
            audit = AuditLog(
                user_id=user_id, 
                action=action, 
                entity=entity,
                entity_id=entity_id, 
                details=details,
                ip_address=None
            )
            self.db.add(audit)
            self.db.commit()
        except Exception as e:
            logger.error(f"Erreur audit log: {e}")
            self.db.rollback()
    
    def _log_login_attempt(self, user_id: Optional[int], ip: Optional[str], success: bool):
        try:
            attempt = LoginAttempt(user_id=user_id, ip_address=ip, success=success)
            self.db.add(attempt)
            self.db.commit()
        except Exception as e:
            logger.error(f"Erreur login attempt: {e}")
            self.db.rollback()
    
    def register_demandeur(self, data: DemandeurRegisterRequest) -> RegisterResponse:
        try:
            self._validate_unique_fields(data.email, data.username)
            role = self.get_role_by_name("demandeur")
            
            user = User(
                username=data.username,
                email=data.email,
                hashed_password=get_password_hash(data.password),
                phone_number=data.phone_number,
                role_id=role.id,
                status='ACTIVE',
                is_active=True
            )
            self.db.add(user)
            self.db.flush()
            
            demandeur = Demandeur(
                user_id=user.id,
                first_name=data.first_name,
                last_name=data.last_name,
                phone=data.phone_number,
                status='ACTIVE'
            )
            self.db.add(demandeur)
            
            self.db.commit()
            self.db.refresh(user)
            
            self._log_audit(user.id, "USER_REGISTERED", "User", user.id, "Type: demandeur")
            
            return RegisterResponse(
                message="Inscription demandeur réussie",
                user_id=user.id,
                email=user.email,
                status=user.status,
                redirect_to="/login"
            )
        except HTTPException:
            raise
        except Exception as e:
            logger.error(f"Erreur inscription demandeur: {str(e)}")
            self.db.rollback()
            raise HTTPException(status_code=500, detail="Erreur interne lors de l'inscription")
    
    def register_prestataire(self, data: PrestataireRegisterRequest) -> RegisterResponse:
        try:
            self._validate_unique_fields(data.email, data.username)
            role = self.get_role_by_name("prestataire")
            
            user = User(
                username=data.username,
                email=data.email,
                hashed_password=get_password_hash(data.password),
                phone_number=data.phone_number,
                role_id=role.id,
                status='ACTIVE',
                is_active=True
            )
            self.db.add(user)
            self.db.flush()
            
            categories = data.service_categories.upper().strip()
            
            prestataire = Provider(
                user_id=user.id,
                first_name=data.first_name,
                last_name=data.last_name,
                phone=data.phone_number,
                bio=data.bio,
                experience_years=data.experience_years,
                service_categories=categories,
                status='ACTIVE',
                is_verified=True,
                is_available=True
            )
            self.db.add(prestataire)
            
            self.db.commit()
            self.db.refresh(user)
            
            self._log_audit(user.id, "PROVIDER_REGISTERED", "User", user.id, f"Type: prestataire, Categories: {categories}")
            
            return RegisterResponse(
                message="Inscription prestataire réussie",
                user_id=user.id,
                email=user.email,
                status=user.status,
                redirect_to="/login",
                note=None
            )
        except HTTPException:
            raise
        except Exception as e:
            logger.error(f"Erreur inscription prestataire: {str(e)}")
            self.db.rollback()
            raise HTTPException(status_code=500, detail="Erreur interne lors de l'inscription")
    
    def login(self, data: LoginRequest, ip_address: str = None) -> LoginResponse:
        user = self.db.query(User).options(
            joinedload(User.role).joinedload(Role.permissions)
        ).filter(User.email == data.email).first()
        
        if not user or not verify_password(data.password, user.hashed_password):
            if user:
                self._log_login_attempt(user.id, ip_address, False)
            raise HTTPException(status_code=401, detail="Email ou mot de passe incorrect")
        
        if user.status == 'PENDING':
            raise HTTPException(status_code=403, detail="Compte en attente de validation")
        elif user.status == 'SUSPENDED':
            raise HTTPException(status_code=403, detail="Compte suspendu")
        elif user.status == 'BANNED':
            raise HTTPException(status_code=403, detail="Compte banni")
        elif not user.is_active:
            raise HTTPException(status_code=403, detail="Compte inactif")
        
        self._log_login_attempt(user.id, ip_address, True)
        
        access_token = create_access_token(data={
            "sub": str(user.id), "email": user.email,
            "role": user.role.name, "username": user.username
        })
        refresh_token = create_refresh_token(data={"sub": str(user.id)})
        
        db_token = RefreshToken(
            user_id=user.id,
            token_hash=hash_token(refresh_token),
            expires_at=datetime.now(timezone.utc) + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS),
            revoked=False
        )
        self.db.add(db_token)
        self.db.commit()
        
        permissions = [p.code_name for p in user.role.permissions] if user.role else []
        
        redirect_map = {
            "demandeur": "/dashboard/demandeur",
            "prestataire": "/dashboard/prestataire",
            "admin": "/admin/dashboard"
        }
        
        return LoginResponse(
            access_token=access_token,
            refresh_token=refresh_token,
            token_type="bearer",
            expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
            user=UserInfo(
                id=user.id, username=user.username, email=user.email,
                role=user.role.name, status=user.status,
                is_active=user.is_active, permissions=permissions
            ),
            redirect_to=redirect_map.get(user.role.name, "/dashboard")
        )
    
    def refresh_access_token(self, refresh_token: str) -> dict:
        from app.core.security import decode_token
        
        payload = decode_token(refresh_token)
        if not payload or payload.get("type") != "refresh":
            raise HTTPException(status_code=401, detail="Refresh token invalide")
        
        token_hash = hash_token(refresh_token)
        db_token = self.db.query(RefreshToken).filter(
            RefreshToken.token_hash == token_hash,
            RefreshToken.revoked == False,
            RefreshToken.expires_at > datetime.now(timezone.utc)
        ).first()
        
        if not db_token:
            raise HTTPException(status_code=401, detail="Token invalide ou expiré")
        
        user = self.db.query(User).options(joinedload(User.role)).filter(
            User.id == int(payload.get("sub")), User.status == 'ACTIVE'
        ).first()
        
        if not user:
            raise HTTPException(status_code=401, detail="Utilisateur non trouvé")
        
        new_access_token = create_access_token(data={
            "sub": str(user.id), "email": user.email,
            "role": user.role.name, "username": user.username
        })
        
        return {
            "access_token": new_access_token,
            "token_type": "bearer",
            "expires_in": settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60
        }
    
    def logout(self, refresh_token: str):
        from app.core.security import decode_token
        payload = decode_token(refresh_token)
        if payload and payload.get("type") == "refresh":
            self.db.query(RefreshToken).filter(
                RefreshToken.token_hash == hash_token(refresh_token)
            ).update({"revoked": True})
            self.db.commit()
        return {"message": "Déconnexion réussie"}
    
    def change_password(self, user_id: int, current_password: str, new_password: str):
        user = self.db.query(User).filter(User.id == user_id).first()
        if not user:
            raise HTTPException(status_code=404, detail="Utilisateur non trouvé")
        
        if not verify_password(current_password, user.hashed_password):
            raise HTTPException(status_code=400, detail="Mot de passe actuel incorrect")
        
        user.hashed_password = get_password_hash(new_password)
        self.db.commit()
        
        self.db.query(RefreshToken).filter(
            RefreshToken.user_id == user_id
        ).update({"revoked": True})
        self.db.commit()
        
        self._log_audit(user_id, "PASSWORD_CHANGED", "User", user_id)
        
        return {"message": "Mot de passe modifié avec succès"}
    
    def initiate_password_reset(self, email: str):
        user = self.db.query(User).filter(User.email == email).first()
        if not user:
            return {"message": "Si cet email existe, un lien de réinitialisation a été envoyé"}
        
        reset_token = create_access_token(
            data={"sub": str(user.id), "type": "password_reset"},
            expires_delta=timedelta(minutes=15)
        )
        
        self._log_audit(user.id, "PASSWORD_RESET_REQUESTED", "User", user.id)
        
        return {
            "message": "Si cet email existe, un lien de réinitialisation a été envoyé",
            "reset_token": reset_token
        }