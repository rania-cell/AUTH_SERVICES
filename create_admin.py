#!/usr/bin/env python3
import sys
import os
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from app.database import SessionLocal
from app.models.auth import User
from app.core.security import get_password_hash
from app.services.auth_service import AuthService

def create_admin_fast(username, email, phone, password):
    db = SessionLocal()
    try:
        auth_service = AuthService(db)
        role = auth_service.get_role_by_name("admin")
        
        if auth_service.check_email_exists(email):
            print("❌ Email déjà utilisé")
            return
        
        if auth_service.check_username_exists(username):
            print("❌ Username déjà pris")
            return
        
        user = User(
            username=username,
            email=email,
            hashed_password=get_password_hash(password),
            phone_number=phone,
            role_id=role.id,
            status='ACTIVE',
            is_active=True
        )
        
        db.add(user)
        db.commit()
        db.refresh(user)
        
        print(f"✅ Admin créé: {user.username} (ID: {user.id})")
        
    except Exception as e:
        print(f"❌ Erreur: {e}")
        db.rollback()
    finally:
        db.close()

if __name__ == "__main__":
    # Valeurs par défaut - modifiez-les !
    create_admin_fast(
        username="superadmin",
        email="admin@monapp.com",
        phone="12345678",
        password="admin12345"
    )