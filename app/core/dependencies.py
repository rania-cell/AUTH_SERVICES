from fastapi import Depends, HTTPException, status, Request
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy.orm import Session, joinedload
from typing import Optional, List

from app.database import get_db
from app.models.auth import User, Role
from app.core.security import decode_token
from app.core.permissions import PermissionCode

security = HTTPBearer(auto_error=False)

async def get_current_user(
    request: Request,
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security),
    db: Session = Depends(get_db)
) -> User:
    token = None
    
    if credentials:
        token = credentials.credentials
    else:
        token = request.cookies.get("access_token")
    
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token manquant",
            headers={"WWW-Authenticate": "Bearer"},
        )
    
    payload = decode_token(token)
    if not payload or payload.get("type") != "access":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token invalide",
            headers={"WWW-Authenticate": "Bearer"},
        )
    
    user_id = int(payload.get("sub"))
    user = db.query(User).options(
        joinedload(User.role).joinedload(Role.permissions)
    ).filter(User.id == user_id).first()
    
    if not user:
        raise HTTPException(status_code=401, detail="Utilisateur non trouvé")
    
    if user.status == 'PENDING':
        raise HTTPException(status_code=403, detail="Compte en attente de validation")
    elif user.status == 'SUSPENDED':
        raise HTTPException(status_code=403, detail="Compte suspendu")
    elif user.status == 'BANNED':
        raise HTTPException(status_code=403, detail="Compte banni")
    elif not user.is_active:
        raise HTTPException(status_code=403, detail="Compte inactif")
    
    return user

class PermissionChecker:
    def __init__(self, required_permissions: List[PermissionCode], allow_owner: bool = False):
        self.required_permissions = required_permissions
        self.allow_owner = allow_owner
    
    async def __call__(self, current_user: User = Depends(get_current_user)) -> User:
        if current_user.role and current_user.role.name == "admin":
            return current_user
        
        if not current_user.role:
            raise HTTPException(status_code=403, detail="Aucun rôle attribué")
        
        user_permissions = {p.code_name for p in current_user.role.permissions}
        
        for perm in self.required_permissions:
            if perm.value in user_permissions:
                return current_user
            if self.allow_owner and perm.value.endswith("_own"):
                all_version = perm.value.replace("_own", "_all")
                if all_version in user_permissions:
                    return current_user
        
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Permissions requises: {[p.value for p in self.required_permissions]}"
        )

def require_permissions(*permissions: PermissionCode, allow_owner: bool = False):
    return Depends(PermissionChecker(list(permissions), allow_owner))

def require_role(role_names: List[str]):
    def checker(current_user: User = Depends(get_current_user)):
        if current_user.role and current_user.role.name == "admin":
            return current_user
        if not current_user.role or current_user.role.name not in role_names:
            raise HTTPException(status_code=403, detail=f"Rôle requis: {', '.join(role_names)}")
        return current_user
    return Depends(checker)

require_demandeur = require_role(["demandeur"])
require_prestataire = require_role(["prestataire"])
require_admin = require_role(["admin"])
require_authenticated = require_role(["demandeur", "prestataire", "admin"])