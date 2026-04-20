from fastapi import APIRouter, Depends, status, Request, Response, Form, HTTPException
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.orm import Session
from typing import Optional
from app.database import get_db
from app.schemas.auth import (
    DemandeurRegisterRequest, PrestataireRegisterRequest,
    RegisterResponse, LoginRequest, LoginResponse,
    RefreshTokenRequest, RefreshTokenResponse,
    UserProfileResponse, PasswordChangeRequest
)
from app.services.auth_service import AuthService
from app.core.dependencies import get_current_user

router = APIRouter(prefix="/auth", tags=["Authentication"])

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/login")

@router.get("/select-role")
async def select_role(role: str):
    role = role.lower().strip()
    if role == "demandeur":
        return {
            "next_step": "register_demandeur",
            "redirect_to": "/register/demandeur",
            "required_fields": ["username", "email", "phone_number", "password", "confirm_password"],
            "optional_fields": ["first_name", "last_name"],
            "message": "Redirection inscription demandeur"
        }
    elif role == "prestataire":
        return {
            "next_step": "register_prestataire",
            "redirect_to": "/register/prestataire",
            "required_fields": ["username", "email", "phone_number", "password", "confirm_password", "service_categories"],
            "optional_fields": ["first_name", "last_name", "bio", "experience_years"],
            "message": "Redirection inscription prestataire"
        }
    else:
        return {
            "error": "Rôle invalide",
            "available_roles": ["demandeur", "prestataire"]
        }

@router.post("/register/demandeur", response_model=RegisterResponse, status_code=status.HTTP_201_CREATED)
async def register_demandeur(
    username: str = Form(..., min_length=3, max_length=100),
    email: str = Form(...),
    phone_number: str = Form(..., min_length=8, max_length=20),
    password: str = Form(..., min_length=8, max_length=72),
    confirm_password: str = Form(..., min_length=8, max_length=72),
    first_name: Optional[str] = Form(None, max_length=100),
    last_name: Optional[str] = Form(None, max_length=100),
    db: Session = Depends(get_db)
):
    if password != confirm_password:
        raise HTTPException(status_code=400, detail="Les mots de passe ne correspondent pas")
    
    data = DemandeurRegisterRequest(
        username=username,
        email=email,
        phone_number=phone_number,
        password=password,
        confirm_password=confirm_password,
        first_name=first_name,
        last_name=last_name
    )
    
    auth_service = AuthService(db)
    return auth_service.register_demandeur(data)

@router.post("/register/prestataire", response_model=RegisterResponse, status_code=status.HTTP_201_CREATED)
async def register_prestataire(
    username: str = Form(..., min_length=3, max_length=100),
    email: str = Form(...),
    phone_number: str = Form(..., min_length=8, max_length=20),
    password: str = Form(..., min_length=8, max_length=72),
    confirm_password: str = Form(..., min_length=8, max_length=72),
    service_categories: str = Form(..., description="Ex: PLOMBERIE,ELECTRICITE"),
    bio: Optional[str] = Form(None, max_length=1000),
    experience_years: Optional[int] = Form(None, ge=0, le=50),
    first_name: Optional[str] = Form(None, max_length=100),
    last_name: Optional[str] = Form(None, max_length=100),
    db: Session = Depends(get_db)
):
    if password != confirm_password:
        raise HTTPException(status_code=400, detail="Les mots de passe ne correspondent pas")
    
    categories_clean = ','.join([
        cat.strip().upper() 
        for cat in service_categories.split(',') 
        if cat.strip()
    ])
    
    data = PrestataireRegisterRequest(
        username=username,
        email=email,
        phone_number=phone_number,
        password=password,
        confirm_password=confirm_password,
        service_categories=categories_clean,
        bio=bio,
        experience_years=experience_years,
        first_name=first_name,
        last_name=last_name
    )
    
    auth_service = AuthService(db)
    return auth_service.register_prestataire(data)

@router.post("/login", response_model=LoginResponse)
async def login(
    request: Request,
    email: str = Form(...),
    password: str = Form(...),
    db: Session = Depends(get_db)
):
    auth_service = AuthService(db)
    client_ip = request.client.host if request.client else None
    
    credentials = LoginRequest(email=email, password=password)
    return auth_service.login(credentials, ip_address=client_ip)

@router.post("/refresh-token", response_model=RefreshTokenResponse)
async def refresh_token(
    refresh_token: str = Form(...),
    db: Session = Depends(get_db)
):
    auth_service = AuthService(db)
    result = auth_service.refresh_access_token(refresh_token)
    return RefreshTokenResponse(**result)

@router.post("/logout")
async def logout(
    response: Response,
    refresh_token: str = Form(...),
    db: Session = Depends(get_db)
):
    auth_service = AuthService(db)
    auth_service.logout(refresh_token)
    response.delete_cookie("access_token")
    return {"message": "Déconnexion réussie"}

@router.get("/me")
async def get_my_profile(current_user = Depends(get_current_user)):
    return {
        "id": current_user.id,
        "username": current_user.username,
        "email": current_user.email,
        "phone_number": current_user.phone_number,
        "first_name": current_user.demandeur_profile.first_name if current_user.demandeur_profile else (
            current_user.provider_profile.first_name if current_user.provider_profile else None
        ),
        "last_name": current_user.demandeur_profile.last_name if current_user.demandeur_profile else (
            current_user.provider_profile.last_name if current_user.provider_profile else None
        ),
        "role": current_user.role.name if current_user.role else None,
        "status": current_user.status,
        "is_active": current_user.is_active,
        "created_at": current_user.created_at
    }

@router.get("/me/permissions")
async def get_my_permissions(current_user = Depends(get_current_user)):
    permissions = [p.code_name for p in current_user.role.permissions] if current_user.role else []
    return {
        "role": current_user.role.name if current_user.role else None,
        "permissions": permissions,
        "is_admin": current_user.role.name == "admin" if current_user.role else False
    }

@router.post("/change-password")
async def change_password(
    current_password: str = Form(...),
    new_password: str = Form(..., min_length=8, max_length=72),
    confirm_new_password: str = Form(..., min_length=8, max_length=72),
    current_user = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    if new_password != confirm_new_password:
        raise HTTPException(status_code=400, detail="Les nouveaux mots de passe ne correspondent pas")
    
    auth_service = AuthService(db)
    return auth_service.change_password(
        user_id=current_user.id,
        current_password=current_password,
        new_password=new_password
    )

@router.post("/password-reset-request")
async def password_reset_request(
    email: str = Form(...),
    db: Session = Depends(get_db)
):
    auth_service = AuthService(db)
    return auth_service.initiate_password_reset(email)

@router.get("/check-email")
async def check_email_exists(email: str, db: Session = Depends(get_db)):
    auth_service = AuthService(db)
    exists = auth_service.check_email_exists(email)
    return {"email": email, "exists": exists}

@router.get("/check-username")
async def check_username_exists(username: str, db: Session = Depends(get_db)):
    auth_service = AuthService(db)
    exists = auth_service.check_username_exists(username)
    return {"username": username, "exists": exists}