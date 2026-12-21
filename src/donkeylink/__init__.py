"""DonkeyLink MVP prototype. 让 AI 安全指挥本地电脑（原型）。"""
from .core import (PRESETS, PRESET_LABELS, Agent, AuditLog, DonkeyLinkError,
                   FileGateway, MCPBridge, PairingManager, PermissionDenied,
                   RugPullAlert, TaskRunner)
from .safeguards import (ApprovalGate, OfflineQueue, RateLimiter,
                         RecoveryCodes, ReconnectPolicy, RelayQuota,
                         ResourceCaps, SafeguardError, UpdateManager,
                         Watchdog, assess_installer_trust, diagnostic_bundle)

__version__ = "0.2.0"
__all__ = ["PRESETS", "PRESET_LABELS", "Agent", "AuditLog", "DonkeyLinkError",
           "FileGateway", "MCPBridge", "PairingManager", "PermissionDenied",
           "RugPullAlert", "TaskRunner", "ApprovalGate", "OfflineQueue",
           "RateLimiter", "RecoveryCodes", "ReconnectPolicy", "RelayQuota",
           "ResourceCaps", "SafeguardError", "UpdateManager", "Watchdog",
           "assess_installer_trust", "diagnostic_bundle", "__version__"]
