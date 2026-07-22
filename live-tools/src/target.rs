//! Thin wrapper over probe-rs for the live-interaction primitives the Python
//! scripts drove over GDB-RSP. This attaches to the probe *natively* (no
//! `probe-rs gdb` server, no pyrsp) — which is exactly what sidesteps the
//! GDB-stub flakiness on this Armv6-M target.
//!
//! NOTE: native attach is exclusive. Stop any `probe-rs gdb` server on :1337
//! before running, or attach() fails with the probe already in use.

use anyhow::{Context, Result};
use probe_rs::probe::list::Lister;
use probe_rs::probe::{DebugProbeSelector, WireProtocol};
use probe_rs::{MemoryInterface, Permissions, Session};
use std::time::Duration;

pub struct Target {
    session: Session,
}

impl Target {
    /// `probe` is an optional `vid:pid[:serial]` selector (same string form the
    /// probe-rs CLI accepts). `None` opens the first probe found.
    pub fn attach(probe: Option<&str>, chip: &str, protocol: &str, speed_khz: u32) -> Result<Self> {
        let lister = Lister::new();

        // With an explicit selector, open directly — do NOT resolve against
        // list_all(). Enumeration identifies CMSIS-DAP probes by their
        // descriptor strings, and this probe ("Another Interface Explorer",
        // 20b7:9db1) doesn't carry the "CMSIS-DAP" marker, so it never shows
        // up in the list even though open-by-selector works fine.
        let mut p = match probe {
            Some(sel) => {
                let selector: DebugProbeSelector =
                    sel.parse().with_context(|| format!("bad probe selector `{sel}`"))?;
                lister
                    .open(selector)
                    .with_context(|| format!("opening probe `{sel}`"))?
            }
            None => {
                let available = lister.list_all();
                anyhow::ensure!(
                    !available.is_empty(),
                    "no debug probes enumerated — pass --probe vid:pid[:serial] \
                     (probes without a CMSIS-DAP descriptor string don't enumerate, \
                     but open fine by explicit selector)"
                );
                lister
                    .open(available[0].clone())
                    .context("opening first probe")?
            }
        };

        let proto = match protocol.to_ascii_lowercase().as_str() {
            "swd" => WireProtocol::Swd,
            "jtag" => WireProtocol::Jtag,
            other => anyhow::bail!("unknown protocol `{other}` (use swd or jtag)"),
        };
        p.select_protocol(proto).context("selecting wire protocol")?;
        p.set_speed(speed_khz).context("setting probe speed")?;

        let session = p
            .attach(chip, Permissions::default())
            .with_context(|| format!("attaching to {chip}"))?;
        Ok(Target { session })
    }

    // --- non-invasive memory reads (do NOT halt the core) ---
    // probe-rs reads memory via the AHB-AP while the core runs, mirroring how
    // `probe-rs read` behaved reliably during debugging (unlike GDB halt/detach).

    pub fn read_u8(&mut self, addr: u64) -> Result<u8> {
        Ok(self.session.core(0)?.read_word_8(addr)?)
    }

    pub fn read_u16(&mut self, addr: u64) -> Result<u16> {
        Ok(self.session.core(0)?.read_word_16(addr)?)
    }

    pub fn read_u32(&mut self, addr: u64) -> Result<u32> {
        Ok(self.session.core(0)?.read_word_32(addr)?)
    }

    /// Non-invasive u32 write via the AHB-AP (core keeps running).
    pub fn write_u32(&mut self, addr: u64, val: u32) -> Result<()> {
        Ok(self.session.core(0)?.write_word_32(addr, val)?)
    }

    /// Block read of `count` u16s (the 128-entry ADC ring buffer).
    pub fn read_u16_block(&mut self, addr: u64, count: usize) -> Result<Vec<u16>> {
        let mut buf = vec![0u16; count];
        self.session.core(0)?.read_16(addr, &mut buf)?;
        Ok(buf)
    }

    /// Halt, snapshot via `f`, then set PC=entry|1 / SP=top and resume.
    /// This is the "restart from entry for a clean re-init" trick from
    /// `read_adc_buffer.py`, done with native run-control instead of g/G/c
    /// RSP packets.
    pub fn snapshot_then_restart<T>(
        &mut self,
        entry: u64,
        sp: u64,
        snapshot: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<T> {
        {
            let mut core = self.session.core(0)?;
            core.halt(Duration::from_millis(200)).context("halting core")?;
        }

        let snap = snapshot(self)?;

        let mut core = self.session.core(0)?;
        let regs = core.registers();
        let pc = regs.pc().context("core has no PC register")?.id();
        let msp = regs.msp().context("core has no MSP register")?.id();
        // Thumb bit must be set or the core faults on resume.
        core.write_core_reg(pc, entry | 1).context("writing PC")?;
        core.write_core_reg(msp, sp).context("writing SP")?;
        core.run().context("resuming core")?;
        Ok(snap)
    }

    /// Report whether the core is currently halted/in a fault, for diagnostics.
    pub fn is_halted(&mut self) -> Result<bool> {
        Ok(self.session.core(0)?.core_halted()?)
    }
}
