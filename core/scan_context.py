"""
Shared scan context passed between orchestration helpers.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, Optional


@dataclass
class ScanContext:
    target_url: str
    api_base_url: str
    profile: str = "standard"
    i_have_permission: bool = False
    api_base_confirmed: bool = True
    homepage_response: Optional[Any] = None
    frontend_baseline_404: Optional[Any] = None
    api_baseline_404: Optional[Any] = None
    metadata: Dict[str, Any] = field(default_factory=dict)
