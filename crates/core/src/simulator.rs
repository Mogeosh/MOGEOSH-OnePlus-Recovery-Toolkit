//! Deterministic in-memory device simulator for tests and the CLI demo.
//! It never opens a serial port and cannot write to a real phone.

use crate::error::{Error, Result};
use crate::safety::{classify, DeviceProfile, PlannedWrite, RecoveryPlan};
use crate::ufs::oneplus_9r_le2100_a_only;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;

#[derive(Debug, Default)]
pub struct VirtualDevice {
    pub profile: DeviceProfile,
    partitions: HashMap<(u8, String), Vec<u8>>,
    pub writes: usize,
    pub fail_after_writes: Option<usize>,
}

impl VirtualDevice {
    pub fn new(profile: DeviceProfile) -> Self {
        Self {
            profile,
            partitions: HashMap::new(),
            writes: 0,
            fail_after_writes: None,
        }
    }

    pub fn from_default_profile() -> Self {
        let g = oneplus_9r_le2100_a_only();
        Self::new(DeviceProfile {
            name: "simulated-oneplus-9r".into(),
            model: "LE2100".into(),
            soc: "SM8250".into(),
            sector_size: g.sector_size,
            lun_sectors: g.lun_sectors,
            expected_gpt_sha256: None,
        })
    }

    pub fn program(&mut self, plan: &RecoveryPlan, index: usize, payload: &[u8]) -> Result<()> {
        let report = plan.validate();
        if !report.allowed {
            return Err(Error::Safety(report.violations.join("; ")));
        }
        let w = plan
            .writes
            .get(index)
            .ok_or_else(|| Error::invalid("write index out of range"))?;
        let expected_len = w.sectors as usize * plan.profile.sector_size as usize;
        if payload.len() != expected_len {
            return Err(Error::invalid(
                "payload length does not match planned sector count",
            ));
        }
        if hex(&Sha256::digest(payload)) != w.expected_padded_sha256 {
            return Err(Error::Integrity("payload hash does not match plan".into()));
        }
        if self.profile.model != plan.profile.model {
            return Err(Error::Safety("device profile model mismatch".into()));
        }
        if let Some(limit) = self.fail_after_writes {
            if self.writes >= limit {
                return Err(Error::Io(std::io::Error::other("simulated write failure")));
            }
        }
        self.partitions
            .insert((w.lun, w.partition.clone()), payload.to_vec());
        self.writes += 1;
        Ok(())
    }

    pub fn read_partition(&self, lun: u8, name: &str) -> Option<&[u8]> {
        self.partitions
            .get(&(lun, name.to_string()))
            .map(|v| v.as_slice())
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SimulationReport {
    pub scenario: String,
    pub plan_sha256: String,
    pub planned_writes: usize,
    pub completed_writes: usize,
    pub protected_refused: bool,
    pub read_only_default_ok: bool,
    pub fault_detected: bool,
}

pub fn demo_payload(label: &str) -> Vec<u8> {
    let mut out = vec![0u8; 4096];
    let bytes = label.as_bytes();
    out[..bytes.len().min(4096)].copy_from_slice(&bytes[..bytes.len().min(4096)]);
    out
}

pub fn demo_plan() -> RecoveryPlan {
    let mut plan = RecoveryPlan::read_only_default();
    plan.profile.name = "simulated-oneplus-9r".into();
    plan.profile.expected_gpt_sha256 = Some("0".repeat(64));
    plan.backup_verified = true;
    plan.backup_manifest_sha256 = Some("0".repeat(64));
    plan.reads_only = false;
    let payload = demo_payload("boot_a");
    plan.writes = vec![PlannedWrite {
        lun: 4,
        partition: "boot_a".into(),
        start_sector: 162_310,
        sectors: 1,
        source_sha256: hex(&Sha256::digest(&payload)),
        expected_padded_sha256: hex(&Sha256::digest(&payload)),
        class: None,
    }];
    // Compute the digest over the plan without a confirmation, then pin it.
    let digest = plan.plan_sha256();
    plan.confirmation = Some(digest);
    plan
}

pub fn run_demo(scenario: &str) -> Result<SimulationReport> {
    let read_only = RecoveryPlan::read_only_default().validate();
    let plan = demo_plan();
    let protected_refused = {
        let mut p = plan.clone();
        p.writes[0].partition = "persist".into();
        p.writes[0].class = Some(classify("persist"));
        !p.validate().allowed
    };
    let payload = demo_payload("boot_a");
    let mut device = VirtualDevice::from_default_profile();
    if scenario == "fault" {
        device.fail_after_writes = Some(0);
    }
    let plan_hash = plan.plan_sha256();
    let mut completed = 0usize;
    let mut fault_detected = false;
    for i in 0..plan.writes.len() {
        match device.program(&plan, i, &payload) {
            Ok(()) => completed += 1,
            Err(Error::Io(_)) if scenario == "fault" => {
                fault_detected = true;
                break;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(SimulationReport {
        scenario: scenario.to_string(),
        plan_sha256: plan_hash,
        planned_writes: plan.writes.len(),
        completed_writes: completed,
        protected_refused,
        read_only_default_ok: read_only.allowed && read_only.read_only,
        fault_detected,
    })
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn demo_plan_is_valid_after_confirmation() {
        let report = demo_plan().validate();
        assert!(report.allowed, "{:?}", report.violations);
    }

    #[test]
    fn happy_scenario_completes_and_refuses_protected() {
        let r = run_demo("happy").unwrap();
        assert_eq!(r.completed_writes, 1);
        assert!(r.protected_refused);
        assert!(r.read_only_default_ok);
        assert!(!r.fault_detected);
    }

    #[test]
    fn fault_scenario_reports_fault() {
        let r = run_demo("fault").unwrap();
        assert_eq!(r.completed_writes, 0);
        assert!(r.fault_detected);
    }
}
