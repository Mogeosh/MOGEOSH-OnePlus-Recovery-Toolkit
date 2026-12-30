//! UFS geometry helpers and the first tested device profile.

use crate::error::{Error, Result};
use serde::{Deserialize, Serialize};

pub const SECTOR_SIZE: u32 = 4096;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UfsGeometry {
    pub sector_size: u32,
    pub lun_sectors: Vec<u64>,
}

impl UfsGeometry {
    pub fn new(sector_size: u32, lun_sectors: Vec<u64>) -> Result<Self> {
        if sector_size != 512 && sector_size != 4096 {
            return Err(Error::invalid(
                "UFS logical sector size must be 512 or 4096",
            ));
        }
        if lun_sectors.len() > 8 || lun_sectors.contains(&0) {
            return Err(Error::invalid("invalid UFS LUN geometry"));
        }
        Ok(Self {
            sector_size,
            lun_sectors,
        })
    }

    pub fn sectors(&self, lun: u8) -> Result<u64> {
        self.lun_sectors
            .get(lun as usize)
            .copied()
            .ok_or_else(|| Error::invalid(format!("LUN {lun} is outside the loaded geometry")))
    }

    pub fn check_range(&self, lun: u8, start: u64, sectors: u32) -> Result<()> {
        let total = self.sectors(lun)?;
        let end = start
            .checked_add(sectors as u64)
            .ok_or_else(|| Error::invalid("LUN range overflows"))?;
        if end > total {
            return Err(Error::invalid(format!(
                "LUN {lun} range {start}..{end} exceeds {total} sectors"
            )));
        }
        Ok(())
    }
}

/// Verified A-only layout observed on the owner's OnePlus 9R LE2100 8/128 CN
/// firmware before conversion. The profile is intentionally explicit: an
/// unknown geometry is never guessed from a partition name.
pub fn oneplus_9r_le2100_a_only() -> UfsGeometry {
    UfsGeometry {
        sector_size: SECTOR_SIZE,
        lun_sectors: vec![30_513_152, 2_048, 2_048, 32_768, 655_360, 32_768],
    }
}

/// A/B layout produced by the officially signed LE2101 H.31 14.0.0.2401
/// package after its GPT patches were applied to the same physical LUNs.
pub fn oneplus_9r_le2101_h31_ab() -> UfsGeometry {
    UfsGeometry {
        sector_size: SECTOR_SIZE,
        lun_sectors: vec![30_513_152, 2_048, 2_048, 32_768, 655_360, 32_768],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_geometry_bounds() {
        let g = oneplus_9r_le2100_a_only();
        assert_eq!(g.sectors(4).unwrap(), 655_360);
        assert!(g.check_range(4, 655_000, 360).is_ok());
        assert!(g.check_range(4, 655_000, 361).is_err());
        assert!(g.check_range(6, 0, 1).is_err());
    }
}
