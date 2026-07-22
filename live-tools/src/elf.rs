//! Minimal ELF symbol lookup using the `object` crate.
//!
//! Replaces the `arm-none-eabi-nm` subprocess used by the Python scripts:
//! we only need a name -> address map for a handful of BSS symbols.

use anyhow::{Context, Result};
use object::{Object, ObjectSymbol};
use std::collections::HashMap;
use std::path::Path;

/// Symbol-name -> virtual address, for every defined symbol with a name.
pub struct Symbols(HashMap<String, u64>);

impl Symbols {
    pub fn from_elf(path: &Path) -> Result<Self> {
        let data =
            std::fs::read(path).with_context(|| format!("reading ELF {}", path.display()))?;
        let obj = object::File::parse(&*data)
            .with_context(|| format!("parsing ELF {}", path.display()))?;

        let mut map = HashMap::new();
        // Walk both the symbol table and dynamic symbols; for these static
        // shellcode ELFs everything we need is in `.symtab`.
        for sym in obj.symbols() {
            if let Ok(name) = sym.name() {
                if !name.is_empty() {
                    map.insert(name.to_string(), sym.address());
                }
            }
        }
        Ok(Symbols(map))
    }

    pub fn get(&self, name: &str) -> Result<u64> {
        self.0
            .get(name)
            .copied()
            .with_context(|| format!("symbol `{name}` not found in ELF"))
    }

    /// Error early if any required symbol is missing (mirrors the Python
    /// `required = [...]` check), listing all that are absent.
    pub fn require(&self, names: &[&str]) -> Result<()> {
        let missing: Vec<&str> = names
            .iter()
            .copied()
            .filter(|n| !self.0.contains_key(*n))
            .collect();
        anyhow::ensure!(missing.is_empty(), "missing symbols in ELF: {missing:?}");
        Ok(())
    }
}
