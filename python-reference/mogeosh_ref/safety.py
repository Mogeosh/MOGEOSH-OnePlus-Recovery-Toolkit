"""Conservative policy checks for recovery plans; no device access or auth bypass."""
from __future__ import annotations
from dataclasses import dataclass
import re

PROTECTED_UNIQUE_NV = frozenset({"persist", "modemst1", "modemst2", "fsg", "fsc", "nvram", "nvdata", "oplusreserve1", "oplusreserve2", "devinfo", "frp"})
READ_ONLY_CLASSES = frozenset({"bootloader", "radio", "identity", "unique_nv", "security"})

def classify_partition(name: str) -> str:
    n = name.casefold()
    if n in PROTECTED_UNIQUE_NV: return "unique_nv"
    if n in {"xbl", "xbl_config", "abl", "tz", "hyp", "devcfg", "keymaster", "uefisecapp"}: return "bootloader"
    if n.startswith("modem") or n in {"bluetooth", "dsp", "aop", "qupfw"}: return "radio"
    if n in {"vbmeta", "vbmeta_system", "vbmeta_vendor", "keystore", "sec"}: return "security"
    if n in {"userdata", "metadata", "cache"}: return "data"
    if n.startswith(("system", "vendor", "product", "odm", "system_ext")): return "os"
    return "unknown"

@dataclass(frozen=True)
class WritePlan:
    target_profile: str
    model: str
    lun: int
    start: int
    sectors: int
    source_sha256: str
    partition: str
    backup_verified: bool = False
    request_write: bool = True

@dataclass(frozen=True)
class PlanDecision:
    allowed: bool
    reasons: tuple[str, ...]
    partition_class: str

def check_plan(plan: WritePlan, *, known_profiles: dict[str, str] | None = None,
               read_only: bool = True) -> PlanDecision:
    reasons = []
    pclass = classify_partition(plan.partition)
    if read_only: reasons.append("read-only default is active")
    if not plan.request_write: reasons.append("plan does not request a write")
    if not known_profiles or plan.target_profile not in known_profiles:
        reasons.append("unknown target profile/configuration")
    elif known_profiles[plan.target_profile].casefold() != plan.model.casefold():
        reasons.append("model does not match target profile")
    if plan.lun < 0 or plan.start < 0 or plan.sectors <= 0:
        reasons.append("invalid LUN/start/sectors geometry")
    if not re.fullmatch(r"[0-9a-fA-F]{64}", plan.source_sha256):
        reasons.append("source SHA-256 is missing or malformed")
    if not plan.backup_verified: reasons.append("verified backup is required before writing")
    if pclass in READ_ONLY_CLASSES: reasons.append(f"partition class {pclass} is protected from writes")
    if pclass == "unknown": reasons.append("unknown partition classification is not writable")
    return PlanDecision(not reasons, tuple(reasons), pclass)
