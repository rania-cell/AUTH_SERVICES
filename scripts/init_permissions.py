#!/usr/bin/env python3
import sys
import os
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.database import SessionLocal
from app.services.permission_service import PermissionService

def main():
    db = SessionLocal()
    try:
        perm_service = PermissionService(db)
        perm_service.initialize_default_permissions()
        perm_service.initialize_default_roles()
        print("✅ Rôles et permissions initialisés")
    finally:
        db.close()

if __name__ == "__main__":
    main()