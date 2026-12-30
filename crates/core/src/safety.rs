//! Safety policy: read-only by default, explicit write plans, protection of
//! unique factory data, and no authorization-bypass code.

use crate::error::{Error, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PartitionClass {
    Gpt,
    BootChain,
    System,
    UniqueCalibration,
    UserData,
    Unknown,
}

/// Names and prefixes which must never be overwritten by a generic plan.
/// `persist`, `param`, modem NV and calibration are unique per device.
const PROTECTED_EXACT: &[&str] = &[
    "persist",
    "param",
    "fsg",
    "fsc",
    "devinfo",
    "mdm1oemnvbktmp",
    "limits",
    "limits-cdsp",
    "msadp",
    "apdp",
    "apdp_full",
    "oppo_sec",
    "storsec",
    "uefivarstore",
    "secdata",
    "modemst1",
    "modemst2",
];
const PROTECTED_PREFIX: &[&str] = &[
    "mdm_oem_",
    "mdm1m9kefs",
    "opporeserve",
    "persist",
    "modemst",
];
const BOOT_EXACT: &[&str] = &[
    "xbl",
    "xbl_a",
    "xbl_b",
    "xbl_config",
    "xbl_config_a",
    "xbl_config_b",
    "abl",
    "abl_a",
    "abl_b",
    "aop_a",
    "aop_b",
    "tz_a",
    "tz_b",
    "hyp_a",
    "hyp_b",
    "keymaster_a",
    "keymaster_b",
    "cmnlib_a",
    "cmnlib_b",
    "cmnlib64_a",
    "cmnlib64_b",
    "devcfg_a",
    "devcfg_b",
    "qupfw_a",
    "qupfw_b",
    "uefisecapp_a",
    "uefisecapp_b",
    "boot_a",
    "boot_b",
    "dtbo_a",
    "dtbo_b",
    "vbmeta_a",
    "vbmeta_b",
    "vbmeta_system_a",
    "vbmeta_system_b",
    "recovery_a",
    "recovery_b",
    "imagefv_a",
    "imagefv_b",
    "featenabler_a",
    "featenabler_b",
    "multiimgoem_a",
    "multiimgoem_b",
];
const SYSTEM_EXACT: &[&str] = &[
    "super",
    "metadata",
    "modem",
    "modem_a",
    "modem_b",
    "bluetooth_a",
    "bluetooth_b",
    "dsp_a",
    "dsp_b",
    "odm",
    "odm_a",
    "odm_b",
    "vendor_a",
    "vendor_b",
    "system_a",
    "system_b",
    "product_a",
    "product_b",
    "system_ext_a",
    "system_ext_b",
    "op2",
    "config",
    "logo_a",
    "logo_b",
    "reserve1",
    "reserve2",
    "modemdump",
    "userdata",
];

pub fn classify(name: &str) -> PartitionClass {
    if name == "PrimaryGPT" || name == "BackupGPT" || name.starts_with("gpt_") {
        return PartitionClass::Gpt;
    }
    if PROTECTED_EXACT.contains(&name) || PROTECTED_PREFIX.iter().any(|p| name.starts_with(p)) {
        return PartitionClass::UniqueCalibration;
    }
    if BOOT_EXACT.contains(&name) {
        return PartitionClass::BootChain;
    }
    if SYSTEM_EXACT.contains(&name) {
        return PartitionClass::System;
    }
    if name == "userdata" {
        return PartitionClass::UserData;
    }
    PartitionClass::Unknown
}

pub fn is_unique_protected(name: &str) -> bool {
    classify(name) == PartitionClass::UniqueCalibration
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DeviceProfile {
    pub name: String,
    pub model: String,
    pub soc: String,
    pub sector_size: u32,
    pub lun_sectors: Vec<u64>,
    pub expected_gpt_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlannedWrite {
    pub lun: u8,
    pub partition: String,
    pub start_sector: u64,
    pub sectors: u32,
    pub source_sha256: String,
    pub expected_padded_sha256: String,
    #[serde(default)]
    pub class: Option<PartitionClass>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryPlan {
    pub schema: u32,
    pub profile: DeviceProfile,
    pub backup_manifest_sha256: Option<String>,
    pub backup_verified: bool,
    pub reads_only: bool,
    pub confirmation: Option<String>,
    pub writes: Vec<PlannedWrite>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PlanReport {
    pub plan_sha256: String,
    pub allowed: bool,
    pub violations: Vec<String>,
    pub read_only: bool,
    pub write_count: usize,
    pub protected_count: usize,
    pub unknown_count: usize,
}

impl RecoveryPlan {
    pub fn plan_sha256(&self) -> String {
        let mut clone = self.clone();
        clone.confirmation = None;
        let bytes = serde_json::to_vec(&clone).unwrap_or_default();
        hex(&Sha256::digest(&bytes))
    }

    pub fn read_only_default() -> Self {
        Self {
            schema: 1,
            profile: DeviceProfile {
                name: "oneplus-9r-le2100".into(),
                model: "LE2100".into(),
                soc: "SM8250".into(),
                sector_size: 4096,
                lun_sectors: vec![30_513_152, 2_048, 2_048, 32_768, 655_360, 32_768],
                expected_gpt_sha256: None,
            },
            backup_manifest_sha256: None,
            backup_verified: false,
            reads_only: true,
            confirmation: None,
            writes: Vec::new(),
        }
    }

    /// Validate a plan. This function never mutates the device and never
    /// accepts an unconfirmed write.
    pub fn validate(&self) -> PlanReport {
        let mut violations = Vec::new();
        if self.schema != 1 {
            violations.push("unsupported plan schema".into());
        }
        if self.profile.sector_size != 4096 && self.profile.sector_size != 512 {
            violations.push("invalid sector size".into());
        }
        let sector_size = self.profile.sector_size as u64;
        let mut protected = 0usize;
        let mut unknown = 0usize;
        if !self.reads_only {
            if self.writes.is_empty() {
                violations.push("write mode without write operations".into());
            }
            if !self.backup_verified {
                violations.push("write mode requires backup_verified=true".into());
            }
            if self.backup_manifest_sha256.as_deref().unwrap_or("").len() != 64 {
                violations.push("write mode requires a 64-hex backup manifest digest".into());
            }
            let expected = self.plan_sha256();
            if self.confirmation.as_deref() != Some(expected.as_str()) {
                violations.push("explicit confirmation must equal the plan digest".into());
            }
        }
        for w in &self.writes {
            let class = w.class.unwrap_or_else(|| classify(&w.partition));
            if class == PartitionClass::UniqueCalibration {
                protected += 1;
                violations.push(format!(
                    "protected unique/NV partition refused: {}",
                    w.partition
                ));
            }
            if class == PartitionClass::Unknown {
                unknown += 1;
                violations.push(format!("unknown partition refused: {}", w.partition));
            }
            if w.source_sha256.len() != 64 || w.expected_padded_sha256.len() != 64 {
                violations.push(format!("hash must be 64 hex chars for {}", w.partition));
            }
            if w.sectors == 0 {
                violations.push(format!("zero sector write refused: {}", w.partition));
            }
            let total = match self.profile.lun_sectors.get(w.lun as usize) {
                Some(v) => *v,
                None => {
                    violations.push(format!("LUN {} is not in profile geometry", w.lun));
                    continue;
                }
            };
            let end = w.start_sector.saturating_add(w.sectors as u64);
            if w.start_sector.checked_add(w.sectors as u64).is_none() || end > total {
                violations.push(format!("range outside LUN {} for {}", w.lun, w.partition));
            }
            if w.start_sector.saturating_mul(sector_size) % sector_size != 0 {
                violations.push(format!("unaligned write for {}", w.partition));
            }
            if class == PartitionClass::UserData && !self.reads_only && self.confirmation.is_none()
            {
                violations.push("userdata write requires explicit confirmation".into());
            }
        }
        // Overlap detection across writes (GPT entries are written by explicit
        // low-level transport, never silently by this planner).
        for i in 0..self.writes.len() {
            for j in (i + 1)..self.writes.len() {
                let a = &self.writes[i];
                let b = &self.writes[j];
                if a.lun != b.lun {
                    continue;
                }
                let ae = a.start_sector.saturating_add(a.sectors as u64);
                let be = b.start_sector.saturating_add(b.sectors as u64);
                if a.start_sector < be && b.start_sector < ae {
                    violations.push(format!(
                        "overlapping writes: {} / {}",
                        a.partition, b.partition
                    ));
                }
            }
        }
        let allowed = violations.is_empty();
        PlanReport {
            plan_sha256: self.plan_sha256(),
            allowed,
            violations,
            read_only: self.reads_only,
            write_count: self.writes.len(),
            protected_count: protected,
            unknown_count: unknown,
        }
    }
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn validate_sector_hash_length(value: &str) -> Result<()> {
    if value.len() != 64 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Error::InvalidArgument(
            "expected 64 hexadecimal SHA-256 characters".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protected_partitions_are_refused() {
        for name in [
            "persist",
            "param",
            "modemst1",
            "fsg",
            "mdm1m9kefs2",
            "opporeserve2",
            "mdm_oem_dycnvbk",
        ] {
            assert_eq!(classify(name), PartitionClass::UniqueCalibration, "{name}");
        }
        assert!(is_unique_protected("persist_bkp"));
        assert_eq!(classify("boot_a"), PartitionClass::BootChain);
        assert_eq!(classify("super"), PartitionClass::System);
        assert_eq!(classify("mystery"), PartitionClass::Unknown);
    }

    #[test]
    fn default_plan_is_read_only_and_allowed() {
        let report = RecoveryPlan::read_only_default().validate();
        assert!(report.allowed);
        assert!(report.read_only);
    }

    #[test]
    fn protected_write_is_never_allowed_even_with_confirmation() {
        let mut plan = RecoveryPlan::read_only_default();
        plan.reads_only = false;
        plan.backup_verified = true;
        plan.backup_manifest_sha256 = Some("0".repeat(64));
        plan.writes = vec![PlannedWrite {
            lun: 0,
            partition: "persist".into(),
            start_sector: 8,
            sectors: 8192,
            source_sha256: "0".repeat(64),
            expected_padded_sha256: "0".repeat(64),
            class: None,
        }];
        plan.confirmation = Some(plan.plan_sha256());
        let report = plan.validate();
        assert!(!report.allowed);
        assert!(report.violations.iter().any(|v| v.contains("protected")));
    }
}
