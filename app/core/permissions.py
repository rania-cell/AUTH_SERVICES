from enum import Enum
from typing import List, Dict

class PermissionCode(str, Enum):
    USER_VIEW_OWN = "user_view_own"
    USER_EDIT_OWN = "user_edit_own"
    USER_DELETE_OWN = "user_delete_own"
    
    DEMANDE_CREATE = "demande_create"
    DEMANDE_VIEW_OWN = "demande_view_own"
    DEMANDE_EDIT_OWN = "demande_edit_own"
    DEMANDE_CANCEL_OWN = "demande_cancel_own"
    
    SERVICE_CREATE_OWN = "service_create_own"
    SERVICE_EDIT_OWN = "service_edit_own"
    SERVICE_DELETE_OWN = "service_delete_own"
    SERVICE_PUBLISH_OWN = "service_publish_own"
    DEMANDE_RESPOND = "demande_respond"
    DEMANDE_VIEW_RECEIVED = "demande_view_received"
    
    USER_VIEW_ALL = "user_view_all"
    USER_EDIT_ALL = "user_edit_all"
    USER_DELETE_ALL = "user_delete_all"
    USER_STATUS_MANAGE = "user_status_manage"
    PROVIDER_VERIFY = "provider_verify"
    AUDIT_VIEW = "audit_view"
    ROLE_MANAGE = "role_manage"

DEFAULT_ROLE_PERMISSIONS: Dict[str, List[PermissionCode]] = {
    "demandeur": [
        PermissionCode.USER_VIEW_OWN,
        PermissionCode.USER_EDIT_OWN,
        PermissionCode.USER_DELETE_OWN,
        PermissionCode.DEMANDE_CREATE,
        PermissionCode.DEMANDE_VIEW_OWN,
        PermissionCode.DEMANDE_EDIT_OWN,
        PermissionCode.DEMANDE_CANCEL_OWN,
    ],
    "prestataire": [
        PermissionCode.USER_VIEW_OWN,
        PermissionCode.USER_EDIT_OWN,
        PermissionCode.USER_DELETE_OWN,
        PermissionCode.SERVICE_CREATE_OWN,
        PermissionCode.SERVICE_EDIT_OWN,
        PermissionCode.SERVICE_DELETE_OWN,
        PermissionCode.SERVICE_PUBLISH_OWN,
        PermissionCode.DEMANDE_RESPOND,
        PermissionCode.DEMANDE_VIEW_RECEIVED,
    ],
    "admin": [
        PermissionCode.USER_VIEW_ALL,
        PermissionCode.USER_EDIT_ALL,
        PermissionCode.USER_DELETE_ALL,
        PermissionCode.USER_STATUS_MANAGE,
        PermissionCode.PROVIDER_VERIFY,
        PermissionCode.AUDIT_VIEW,
        PermissionCode.ROLE_MANAGE,
        PermissionCode.USER_VIEW_OWN,
        PermissionCode.USER_EDIT_OWN,
    ]
}