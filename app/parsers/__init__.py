"""Automated Artifact Extraction & Multi-Engine Parsing."""

from .account_profiling import (
    AccountProfilingParser,
    RecentDocEntry,
    SAMAccountEntry,
    TypedPathEntry,
    UserAssistEntry,
    rot13_decode,
)
from .base import BaseParser, NormalizedEvent
from .browser_forensics import (
    BrowserBookmarkEntry,
    BrowserCookieEntry,
    BrowserDownloadEntry,
    BrowserForensicsParser,
    BrowserHistoryEntry,
    BrowserSessionEntry,
    is_dark_web_url,
)
from .critical_events import (
    CRITICAL_EVENT_CATALOG,
    CriticalEvent,
    CriticalEventFilter,
)
from .evtx_sidecar import (
    EvtxSidecarRunner,
    SigmaAlert,
    parse_chainsaw_json,
    parse_hayabusa_json,
)
from .execution_artifacts import (
    AmcacheEntry,
    AmcacheParser,
    ShimcacheEntry,
    ShimcacheParser,
)
from .mft_parser import (
    MACBTimestamps,
    MFTEntry,
    MFTParser,
    TimestompAlert,
    filetime_to_datetime,
    filetime_to_iso,
)
from .network_srum import (
    SRUM_NETWORK_DATA_TABLE_GUID,
    SRUMNetworkEntry,
    SrumParser,
)
from .network_config import (
    ArpEntry,
    DhcpLeaseEntry,
    HostsFileEntry,
    NetworkConfigParser,
    WifiProfileEntry,
    parse_hosts_file,
)
from .prefetch_parser import (
    PrefetchEntry,
    PrefetchParser,
)
from .recycle_vss_parsers import (
    RecycleBinEntry,
    RecycleBinParser,
    VSSParser,
    VSSSnapshot,
)
from .registry_persistence import (
    PERSISTENCE_KEY_CATALOG,
    RegistryPersistenceEntry,
    RegistryPersistenceParser,
)
from .unix_log_parsers import (
    MacOSUnifiedLogParser,
    ShellHistoryParser,
    SyslogAuthParser,
    UnixLogEntry,
)
from .usb_attribution import (
    MountedDeviceEntry,
    USBAttributionParser,
    USBDeviceEntry,
    parse_usbstor_key,
)
from .usnjrnl_parser import (
    USNRecord,
    UsnJrnlParser,
    decode_usn_reasons,
)
from .user_activity_parsers import (
    JumpListEntry,
    JumpListParser,
    LNKEntry,
    LNKParser,
    ShellbagEntry,
    ShellbagParser,
)

__all__ = [
    "BaseParser",
    "NormalizedEvent",
    "MFTParser",
    "MFTEntry",
    "MACBTimestamps",
    "TimestompAlert",
    "filetime_to_datetime",
    "filetime_to_iso",
    "UsnJrnlParser",
    "USNRecord",
    "decode_usn_reasons",
    "PrefetchParser",
    "PrefetchEntry",
    "ShimcacheParser",
    "ShimcacheEntry",
    "AmcacheParser",
    "AmcacheEntry",
    "LNKParser",
    "LNKEntry",
    "ShellbagParser",
    "ShellbagEntry",
    "JumpListParser",
    "JumpListEntry",
    "RecycleBinParser",
    "RecycleBinEntry",
    "VSSParser",
    "VSSSnapshot",
    "EvtxSidecarRunner",
    "SigmaAlert",
    "parse_hayabusa_json",
    "parse_chainsaw_json",
]
