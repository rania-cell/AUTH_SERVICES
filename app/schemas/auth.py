from pydantic import BaseModel, EmailStr, field_validator, Field
from typing import Optional, List
from datetime import datetime
from enum import Enum

class UserRole(str, Enum):
    DEMANDEUR = "demandeur"
    PRESTATAIRE = "prestataire"

class RoleSelectionResponse(BaseModel):
    next_step: str
    redirect_to: str
    required_fields: List[str]
    optional_fields: List[str] = []
    message: str

class DemandeurRegisterRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=100)
    email: EmailStr
    phone_number: str = Field(..., min_length=8, max_length=20)
    password: str = Field(..., min_length=8, max_length=72)
    confirm_password: str = Field(..., min_length=8, max_length=72)
    first_name: Optional[str] = Field(None, max_length=100)
    last_name: Optional[str] = Field(None, max_length=100)
    
    @field_validator('confirm_password')
    @classmethod
    def passwords_match(cls, v, info):
        if 'password' in info.data and v != info.data['password']:
            raise ValueError('Les mots de passe ne correspondent pas')
        return v

class PrestataireRegisterRequest(DemandeurRegisterRequest):
    service_categories: str = Field(..., min_length=1)
    bio: Optional[str] = Field(None, max_length=1000)
    experience_years: Optional[int] = Field(None, ge=0, le=50)

class RegisterResponse(BaseModel):
    message: str
    user_id: int
    email: str
    status: str
    redirect_to: str = "/login"
    note: Optional[str] = None

class LoginRequest(BaseModel):
    email: EmailStr
    password: str

class UserInfo(BaseModel):
    id: int
    username: str
    email: str
    role: str
    status: str
    is_active: bool
    permissions: List[str] = []

class LoginResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int
    user: UserInfo
    redirect_to: str

class RefreshTokenRequest(BaseModel):
    refresh_token: str

class RefreshTokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
class UserProfileResponse(BaseModel):
    id: int
    username: str
    email: str
    phone_number: Optional[str]
    first_name: Optional[str] = None
    last_name: Optional[str] = None
    role: str  # ✅ Doit être string, pas objet
    status: str
    is_active: bool
    created_at: datetime
    
    class Config:
        from_attributes = True

class PasswordResetRequest(BaseModel):
    email: EmailStr

class PasswordChangeRequest(BaseModel):
    current_password: str
    new_password: str = Field(..., min_length=8, max_length=72)
    confirm_new_password: str = Field(..., min_length=8, max_length=72)
    
    @field_validator('confirm_new_password')
    @classmethod
    def passwords_match(cls, v, info):
        if 'new_password' in info.data and v != info.data['new_password']:
            raise ValueError('Les mots de passe ne correspondent pas')
        return v