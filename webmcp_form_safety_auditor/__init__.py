"""WebMCP Form Safety Auditor: audits navigator.modelContext and declarative WebMCP forms."""
from .core import (
    AuditFinding,
    SafetyAuditReport,
    audit_webmcp_surface,
    extract_declarative_forms,
    extract_model_context_tools,
)

__version__ = "0.1.0"
__all__ = [
    "AuditFinding",
    "SafetyAuditReport",
    "audit_webmcp_surface",
    "extract_declarative_forms",
    "extract_model_context_tools",
]
