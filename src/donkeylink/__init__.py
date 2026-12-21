"""DonkeyLink MVP prototype. 让 AI 安全指挥本地电脑（原型）。"""
from .core import (PRESETS, PRESET_LABELS, Agent, AuditLog, DonkeyLinkError,
                   FileGateway, MCPBridge, PairingManager, PermissionDenied,
                   RugPullAlert, TaskRunner)

__version__ = "0.1.0"
__all__ = ["PRESETS", "PRESET_LABELS", "Agent", "AuditLog", "DonkeyLinkError",
           "FileGateway", "MCPBridge", "PairingManager", "PermissionDenied",
           "RugPullAlert", "TaskRunner", "__version__"]
