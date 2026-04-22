from sqlalchemy import (
    Column, BigInteger, String, Boolean, DateTime, 
    ForeignKey, Text
)
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func
from app.database import Base

class Role(Base):
    __tablename__ = "role"
    
    id = Column(BigInteger, primary_key=True, autoincrement=True)
    name = Column(String(100), unique=True, nullable=False)
    description = Column(Text)
    
    users = relationship("User", back_populates="role")
    permissions = relationship("Permission", secondary="role_permission", back_populates="roles")

class Permission(Base):
    __tablename__ = "permission"
    
    id = Column(BigInteger, primary_key=True, autoincrement=True)
    code_name = Column(String(100), unique=True, nullable=False)
    description = Column(Text)
    module = Column(String(100))
    
    roles = relationship("Role", secondary="role_permission", back_populates="permissions")

class RolePermission(Base):
    __tablename__ = "role_permission"
    
    role_id = Column(BigInteger, ForeignKey("role.id", ondelete="CASCADE"), primary_key=True)
    permission_id = Column(BigInteger, ForeignKey("permission.id", ondelete="CASCADE"), primary_key=True)

class User(Base):
    __tablename__ = "users"
    
    id = Column(BigInteger, primary_key=True, autoincrement=True)
    # ❌ SUPPRIMÉ : username = Column(String(100), unique=True, nullable=False, index=True)
    email = Column(String(255), unique=True, nullable=False, index=True)
    hashed_password = Column(Text, nullable=False)
    phone_number = Column(String(20))
    
    role_id = Column(BigInteger, ForeignKey("role.id"))
    status = Column(String(20), default='PENDING')
    is_active = Column(Boolean, default=True)
    
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())
    
    role = relationship("Role", back_populates="users")
    refresh_tokens = relationship("RefreshToken", back_populates="user", cascade="all, delete-orphan")
    
    demandeur_profile = relationship("Demandeur", back_populates="user", uselist=False, cascade="all, delete-orphan")
    provider_profile = relationship("Provider", back_populates="user", uselist=False, cascade="all, delete-orphan")

class RefreshToken(Base):
    __tablename__ = "refresh_token"
    
    id = Column(BigInteger, primary_key=True, autoincrement=True)
    user_id = Column(BigInteger, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    token_hash = Column(Text, nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    revoked = Column(Boolean, default=False)
    
    user = relationship("User", back_populates="refresh_tokens")

class LoginAttempt(Base):
    __tablename__ = "login_attempt"
    
    id = Column(BigInteger, primary_key=True, autoincrement=True)
    user_id = Column(BigInteger, ForeignKey("users.id", ondelete="CASCADE"))
    ip_address = Column(String(50))
    success = Column(Boolean, default=False)
    attempt_time = Column(DateTime(timezone=True), server_default=func.now())

class AuditLog(Base):
    __tablename__ = "audit_log"
    
    id = Column(BigInteger, primary_key=True, autoincrement=True)
    user_id = Column(BigInteger, ForeignKey("users.id"))
    action = Column(String(200))
    entity = Column(String(200))
    entity_id = Column(BigInteger)
    details = Column(Text)
    ip_address = Column(String(50))
    created_at = Column(DateTime(timezone=True), server_default=func.now())