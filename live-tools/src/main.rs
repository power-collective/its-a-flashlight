//! adc-live — native probe-rs live-interaction tools for the ADC monitor
//! shellcode, replacing query_state.py / read_adc_buffer.py (GDB/pyrsp based).
//!
//! Subcommands:
//!   query        non-invasive read of state vars (no halt)
//!   read-buffer  snapshot ring buffer + state, optionally restart-from-entry
//!
//! Stop any `probe-rs gdb` server on :1337 first — native attach is exclusive.

mod elf;
mod target;

use anyhow::Result;
use clap::{Parser, Subcommand};
use elf::Symbols;
use std::path::PathBuf;
use target::Target;

const ADC_BUFFER_SIZE: usize = 128;
const DEFAULT_CHANNELS: &[u32] = &[2, 8, 9, 12];
const SP_TOP: u64 = 0x2000_2000;

#[derive(Parser)]
#[command(about = "Live interaction with the ADC monitor shellcode via probe-rs (no GDB)")]
struct Cli {
    /// Probe selector `vid:pid[:serial]` (default: first probe found)
    #[arg(long, global = true)]
    probe: Option<String>,
    /// Target chip name
    #[arg(long, global = true, default_value = "PY32F030x8")]
    chip: String,
    /// Wire protocol
    #[arg(long, global = true, default_value = "swd")]
    protocol: String,
    /// SWD/JTAG clock in kHz
    #[arg(long, global = true, default_value_t = 1000)]
    speed: u32,
    /// ELF file for symbol addresses
    #[arg(short, long, global = true, default_value = "shellcode.elf")]
    elf: PathBuf,

    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Non-destructive read of state variables (does not halt the core)
    Query,
    /// Read the ADC ring buffer + state; optionally restart-from-entry
    ReadBuffer {
        /// Comma-separated channel scan order (default: 2,8,9,12)
        #[arg(short, long)]
        channels: Option<String>,
        /// Recent samples per channel to show
        #[arg(short, long, default_value_t = 8)]
        num_samples: usize,
        /// Also dump the raw ring buffer
        #[arg(long)]
        raw: bool,
        /// Halt, snapshot, then restart shellcode from its entry point
        /// (clean re-init; avoids mid-conversion desync)
        #[arg(long)]
        restart: bool,
    },
    /// Non-invasive u32 reads of arbitrary addresses (registers, RAM)
    Peek {
        /// Addresses to read, hex (0x...) or decimal, optionally NAME=0x... to label
        #[arg(required = true)]
        addrs: Vec<String>,
    },
    /// Non-invasive u32 write to an arbitrary address (registers, RAM)
    Poke {
        /// Target address, hex (0x...) or decimal
        addr: String,
        /// Value to write, hex (0x...) or decimal
        value: String,
    },
}

fn parse_num(s: &str) -> Result<u64> {
    match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(hex) => Ok(u64::from_str_radix(hex, 16)?),
        None => Ok(s.parse()?),
    }
}

fn range_name(s: u8) -> &'static str {
    match s {
        0 => "NONE",
        1 => "LOW",
        2 => "MID",
        3 => "HIGH",
        _ => "?",
    }
}

fn channel_name(ch: u32) -> String {
    match ch {
        0..=7 => format!("PA{ch}"),
        8 => "PB0".into(),
        9 => "PB1".into(),
        11 => "TEMPSNS".into(),
        12 => "VREFINT".into(),
        _ => format!("CH{ch}"),
    }
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let syms = Symbols::from_elf(&cli.elf)?;
    let mut tgt = Target::attach(cli.probe.as_deref(), &cli.chip, &cli.protocol, cli.speed)?;

    match &cli.cmd {
        Cmd::Query => query(&mut tgt, &syms),
        Cmd::ReadBuffer {
            channels,
            num_samples,
            raw,
            restart,
        } => {
            let chans = parse_channels(channels.as_deref());
            read_buffer(&mut tgt, &syms, &chans, *num_samples, *raw, *restart)
        }
        Cmd::Peek { addrs } => peek(&mut tgt, addrs),
        Cmd::Poke { addr, value } => {
            let addr = parse_num(addr)?;
            let value = parse_num(value)? as u32;
            tgt.write_u32(addr, value)?;
            println!("0x{addr:08X} <- 0x{value:08X}");
            Ok(())
        }
    }
}

fn peek(tgt: &mut Target, addrs: &[String]) -> Result<()> {
    for spec in addrs {
        let (label, addr_str) = match spec.split_once('=') {
            Some((l, a)) => (l, a),
            None => ("", spec.as_str()),
        };
        let addr = parse_num(addr_str)?;
        let val = tgt.read_u32(addr)?;
        if label.is_empty() {
            println!("0x{addr:08X}: 0x{val:08X} ({val})");
        } else {
            println!("{label:12} 0x{addr:08X}: 0x{val:08X} ({val})");
        }
    }
    Ok(())
}

fn parse_channels(spec: Option<&str>) -> Vec<u32> {
    match spec {
        Some(s) => s
            .split(',')
            .filter_map(|x| x.trim().parse().ok())
            .collect(),
        None => DEFAULT_CHANNELS.to_vec(),
    }
}

fn query(tgt: &mut Target, syms: &Symbols) -> Result<()> {
    let isr = tgt.read_u32(syms.get("adc_isr_count")?)?;
    let last = tgt.read_u16(syms.get("adc_last_value")?)?;
    let range = tgt.read_u8(syms.get("adc_range_state")?)?;
    let sleep_req = tgt.read_u8(syms.get("sleep_requested")?)?;
    let sleep_st = tgt.read_u8(syms.get("sleep_state")?)?;

    println!("adc_isr_count:    {isr}  ({:.1}s uptime)", isr as f64 / 10.0);
    println!("adc_last_value:   {last} (0x{last:03X})");
    println!("adc_range_state:  {range} ({})", range_name(range));
    println!("sleep_requested:  {sleep_req}");
    println!("sleep_state:      {sleep_st}");
    // Present only in builds with runtime ADC-wedge recovery
    if let Ok(addr) = syms.get("adc_wedge_count") {
        println!("adc_wedge_count:  {}", tgt.read_u32(addr)?);
    }
    // Present only in builds that split attempts from successful recoveries
    if let Ok(addr) = syms.get("adc_recovery_count") {
        println!("adc_recoveries:   {}", tgt.read_u32(addr)?);
    }
    // Liveness hint: in normal operation the core runs (not halted/faulted).
    println!(
        "core:             {}",
        if tgt.is_halted()? { "HALTED/fault" } else { "running" }
    );
    Ok(())
}

fn read_buffer(
    tgt: &mut Target,
    syms: &Symbols,
    channels: &[u32],
    num_samples: usize,
    raw: bool,
    restart: bool,
) -> Result<()> {
    syms.require(&[
        "adc_buffer",
        "adc_buffer_index",
        "adc_last_value",
        "adc_isr_count",
        "adc_range_state",
    ])?;

    let buf_addr = syms.get("adc_buffer")?;
    let idx_addr = syms.get("adc_buffer_index")?;
    let last_addr = syms.get("adc_last_value")?;
    let isr_addr = syms.get("adc_isr_count")?;
    let range_addr = syms.get("adc_range_state")?;

    // Read the whole snapshot in one closure so the restart path can wrap it
    // between halt and resume.
    let read_snap = |t: &mut Target| -> Result<(u16, u16, u32, u8, Vec<u16>)> {
        Ok((
            t.read_u16(idx_addr)?,
            t.read_u16(last_addr)?,
            t.read_u32(isr_addr)?,
            t.read_u8(range_addr)?,
            t.read_u16_block(buf_addr, ADC_BUFFER_SIZE)?,
        ))
    };

    let (index, last, isr, range, buffer) = if restart {
        let entry = syms.get("shellcode_entry")?;
        tgt.snapshot_then_restart(entry, SP_TOP, read_snap)?
    } else {
        read_snap(tgt)?
    };

    println!();
    println!("=== ADC State ===");
    println!("  buffer_index:   {index}");
    println!("  last_value:     {last} (0x{last:03X})");
    println!("  isr_count:      {isr}");
    println!("  range_state:    {range} ({})", range_name(range));
    println!();

    let per_channel = sort_into_channels(&buffer, index as usize, channels);
    let n_show = num_samples.min(per_channel.first().map_or(0, |(_, v)| v.len()));

    println!("=== Per-Channel (last {n_show} samples) ===");
    for (ch, vals) in &per_channel {
        let name = channel_name(*ch);
        let tail = &vals[vals.len().saturating_sub(n_show)..];
        if tail.is_empty() {
            println!("  CH{ch:2} ({name:7}): (no data)");
        } else {
            let s: Vec<String> = tail.iter().map(|v| format!("{v:4}")).collect();
            let avg = tail.iter().map(|&v| v as f64).sum::<f64>() / tail.len() as f64;
            println!("  CH{ch:2} ({name:7}): [{}]  avg={avg:.0}", s.join(", "));
        }
    }

    // Derive VCC from VREFINT (nominally 1.2V): VCC = 1.2 * 4095 / vrefint_raw
    if let Some((_, vref)) = per_channel.iter().find(|(ch, _)| *ch == 12) {
        let tail = &vref[vref.len().saturating_sub(n_show)..];
        if !tail.is_empty() {
            let avg = tail.iter().map(|&v| v as f64).sum::<f64>() / tail.len() as f64;
            if avg > 0.0 {
                let vcc = 1.2 * 4095.0 / avg;
                println!("\n  Derived VCC:    {vcc:.3}V  (from VREFINT avg={avg:.0})");
            }
        }
    }

    if raw {
        println!("\n=== Raw Ring Buffer ({ADC_BUFFER_SIZE} samples) ===");
        for row in (0..ADC_BUFFER_SIZE).step_by(16) {
            let cells: Vec<String> = buffer[row..row + 16]
                .iter()
                .map(|v| format!("{v:04X}"))
                .collect();
            let marker = if (row..row + 16).contains(&(index as usize)) {
                " <-- idx"
            } else {
                ""
            };
            println!("  [{row:3}] {}{marker}", cells.join(" "));
        }
    }
    println!();
    Ok(())
}

/// Port of `sort_into_channels`: the DMA writes ch[0..N-1] repeatedly into a
/// circular buffer; `buffer_index` is where the next write would go. Returns
/// per-channel sample vectors, oldest first, preserving the channel order.
fn sort_into_channels(
    buffer: &[u16],
    buffer_index: usize,
    channels: &[u32],
) -> Vec<(u32, Vec<u16>)> {
    let n_ch = channels.len();
    let n_samples = buffer.len();
    if n_ch == 0 {
        return Vec::new();
    }
    let n_groups = n_samples / n_ch;
    // buffer[j] always holds channels[j % n_ch]: DMA slot 0 gets the first
    // channel of the scan and the buffer length is a whole number of groups,
    // so the mapping survives wraps and restarts. Align the split to the
    // group boundary at/after the write position — starting at the raw
    // buffer_index rotates every channel column by (buffer_index % n_ch).
    let start = (buffer_index + n_ch - 1) / n_ch * n_ch % n_samples;

    let mut out: Vec<(u32, Vec<u16>)> =
        channels.iter().map(|&c| (c, Vec::with_capacity(n_groups))).collect();
    for group in 0..n_groups {
        for (i, slot) in out.iter_mut().enumerate() {
            let idx = (start + group * n_ch + i) % n_samples;
            slot.1.push(buffer[idx]);
        }
    }
    out
}
