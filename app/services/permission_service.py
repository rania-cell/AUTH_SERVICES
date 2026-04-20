from sqlalchemy.orm import Session
from typing import List

from app.models.auth import Role, Permission, RolePermission
from app.core.permissions import PermissionCode, DEFAULT_ROLE_PERMISSIONS

class PermissionService:
    def __init__(self, db: Session):
        self.db = db
    
    def initialize_default_permissions(self):
        for perm_code in PermissionCode:
            existing = self.db.query(Permission).filter(
                Permission.code_name == perm_code.value
            ).first()
            if not existing:
                parts = perm_code.value.split('_')
                module = parts[0] if len(parts) > 0 else 'general'
                self.db.add(Permission(
                    code_name=perm_code.value,
                    description=perm_code.value.replace('_', ' ').title(),
                    module=module
                ))
        self.db.commit()
    
    def initialize_default_roles(self):
        for role_name, permissions in DEFAULT_ROLE_PERMISSIONS.items():
            role = self.db.query(Role).filter(Role.name == role_name).first()
            if not role:
                role = Role(name=role_name, description=f"Role {role_name}")
                self.db.add(role)
                self.db.flush()
            
            perm_codes = [p.value for p in permissions]
            perm_objects = self.db.query(Permission).filter(
                Permission.code_name.in_(perm_codes)
            ).all()
            
            existing_links = self.db.query(RolePermission.permission_id).filter(
                RolePermission.role_id == role.id
            ).all()
            existing_ids = {p[0] for p in existing_links}
            
            for perm in perm_objects:
                if perm.id not in existing_ids:
                    self.db.add(RolePermission(role_id=role.id, permission_id=perm.id))
            
            self.db.commit()
    
    def get_user_permissions(self, user_id: int) -> List[str]:
        from app.models.auth import User
        user = self.db.query(User).filter(User.id == user_id).first()
        if not user or not user.role:
            return []
        return [p.code_name for p in user.role.permissions]