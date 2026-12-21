"""DonkeyLink. 让 AI 安全指挥本地电脑。"""
from .core import (PRESETS, PRESET_LABELS, Agent, AuditLog, DonkeyLinkError,
                   FileGateway, MCPBridge, PairingManager, PermissionDenied,
                   RugPullAlert, TaskRunner)
from .autostart import Autostart
from .crypto import CryptoError, generate_keypair
from .qr import QrCode, QrError, encode_qr
from .relay import (AgentConnector, RelayError, RemoteClient,
                    make_relay_server, pack_pairing_payload,
                    unpack_pairing_payload)
from .desktop import DesktopController, ScanScheduler
from .settings import Settings, SettingsStore
from .safeguards import (ApprovalGate, OfflineQueue, RateLimiter,
                         RecoveryCodes, ReconnectPolicy, RelayQuota,
                         ResourceCaps, SafeguardError, UpdateManager,
                         Watchdog, assess_installer_trust, diagnostic_bundle)

__version__ = "0.4.0"
__all__ = ["PRESETS", "PRESET_LABELS", "Agent", "AuditLog", "DonkeyLinkError",
           "FileGateway", "MCPBridge", "PairingManager", "PermissionDenied",
           "RugPullAlert", "TaskRunner", "ApprovalGate", "OfflineQueue",
           "RateLimiter", "RecoveryCodes", "ReconnectPolicy", "RelayQuota",
           "ResourceCaps", "SafeguardError", "UpdateManager", "Watchdog",
           "assess_installer_trust", "diagnostic_bundle", "Autostart",
           "DesktopController", "ScanScheduler", "Settings",
           "SettingsStore", "CryptoError", "generate_keypair", "QrCode",
           "QrError", "encode_qr", "AgentConnector", "RelayError",
           "RemoteClient", "make_relay_server", "pack_pairing_payload",
           "unpack_pairing_payload", "__version__"]
