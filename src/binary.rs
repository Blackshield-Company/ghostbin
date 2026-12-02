use goblin::Object;
use serde::Serialize;
use std::collections::HashMap;

use crate::decompiler::Decompiler;
use crate::disasm::{Architecture, Disassembler, DisasmInstruction};
use crate::graph::layout_graph;
use petgraph::graph::DiGraph;

#[derive(Debug, Clone, Serialize)]
pub struct Section {
    pub name: String,
    pub address: u64,
    pub size: u64,
    pub offset: u64,
    pub flags: u64,
    pub section_type: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Symbol {
    pub name: String,
    pub address: u64,
    pub size: u64,
    pub symbol_type: String,
    pub bind: String,
    pub section_index: u16,
}

#[derive(Debug, Clone, Serialize)]
pub struct Relocation {
    pub offset: u64,
    pub symbol: String,
    pub reloc_type: u32,
    pub addend: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Function {
    pub address: u64,
    pub name: String,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Instruction {
    pub address: u64,
    pub bytes: Vec<u8>,
    pub mnemonic: String,
    pub operands: String,
}

#[derive(Debug, Clone)]
pub enum BinaryFormat {
    Elf,
    MachO,
    Pe,
    Raw,
}

impl BinaryFormat {
    pub fn as_str(&self) -> &'static str {
        match self {
            BinaryFormat::Elf => "ELF",
            BinaryFormat::MachO => "Mach-O",
            BinaryFormat::Pe => "PE",
            BinaryFormat::Raw => "raw",
        }
    }
}

/// Summary metadata returned by GET /api/binary/:id
#[derive(Debug, Clone, Serialize)]
pub struct BinaryInfo {
    pub id: String,
    pub name: String,
    pub format: String,
    pub architecture: String,
    pub entry_point: u64,
    pub num_sections: usize,
    pub num_symbols: usize,
    pub num_functions: usize,
}

pub struct Binary {
    pub id: String,
    pub name: String,
    pub data: Vec<u8>,
    pub format: BinaryFormat,
    pub architecture: Architecture,
    pub entry_point: u64,
    pub sections: Vec<Section>,
    pub symbols: Vec<Symbol>,
    pub relocations: Vec<Relocation>,
    pub functions: Vec<Function>,
}

pub struct BinaryAnalyzer {
    binaries: HashMap<String, Binary>,
}

impl Default for BinaryAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl BinaryAnalyzer {
    pub fn new() -> Self {
        BinaryAnalyzer {
            binaries: HashMap::new(),
        }
    }

    pub async fn load(&mut self, path: &str) -> anyhow::Result<String> {
        let data = tokio::fs::read(path).await?;
        let id = format!("bin_{}", self.binaries.len());

        let mut binary = Binary {
            id: id.clone(),
            name: path.to_string(),
            data,
            format: BinaryFormat::Raw,
            architecture: Architecture::Unknown,
            entry_point: 0,
            sections: Vec::new(),
            symbols: Vec::new(),
            relocations: Vec::new(),
            functions: Vec::new(),
        };

        match Object::parse(&binary.data)? {
            Object::Elf(elf) => {
                binary.format = BinaryFormat::Elf;
                binary.architecture = Architecture::from_elf_machine(elf.header.e_machine);
                binary.entry_point = elf.entry;

                // Parse sections
                for sh in &elf.section_headers {
                    let name = elf.shdr_strtab.get_at(sh.sh_name).unwrap_or("").to_string();
                    binary.sections.push(Section {
                        name,
                        address: sh.sh_addr,
                        size: sh.sh_size,
                        offset: sh.sh_offset,
                        flags: sh.sh_flags,
                        section_type: format!("0x{:x}", sh.sh_type),
                    });
                }

                // Parse symbols (both static and dynamic)
                for sym in elf.syms.iter() {
                    if sym.st_name == 0 {
                        continue;
                    }
                    if let Some(name) = elf.strtab.get_at(sym.st_name) {
                        let sym_type = match sym.st_type() {
                            0 => "NOTYPE",
                            1 => "OBJECT",
                            2 => "FUNC",
                            3 => "SECTION",
                            4 => "FILE",
                            5 => "COMMON",
                            6 => "TLS",
                            _ => "UNKNOWN",
                        };
                        let bind = match sym.st_bind() {
                            0 => "LOCAL",
                            1 => "GLOBAL",
                            2 => "WEAK",
                            _ => "UNKNOWN",
                        };
                        binary.symbols.push(Symbol {
                            name: name.to_string(),
                            address: sym.st_value,
                            size: sym.st_size,
                            symbol_type: sym_type.to_string(),
                            bind: bind.to_string(),
                            section_index: sym.st_shndx as u16,
                        });

                        // Collect functions from symbol table
                        if sym.st_type() == 2 && sym.st_value != 0 {
                            // STT_FUNC
                            binary.functions.push(Function {
                                address: sym.st_value,
                                name: name.to_string(),
                                size: sym.st_size,
                            });
                        }
                    }
                }

                // Parse dynamic symbols
                for sym in elf.dynsyms.iter() {
                    if sym.st_name == 0 {
                        continue;
                    }
                    if let Some(name) = elf.dynstrtab.get_at(sym.st_name) {
                        // Avoid duplicates
                        if !binary.symbols.iter().any(|s| s.name == name && s.address == sym.st_value) {
                            let sym_type = match sym.st_type() {
                                0 => "NOTYPE",
                                1 => "OBJECT",
                                2 => "FUNC",
                                _ => "UNKNOWN",
                            };
                            let bind = match sym.st_bind() {
                                0 => "LOCAL",
                                1 => "GLOBAL",
                                2 => "WEAK",
                                _ => "UNKNOWN",
                            };
                            binary.symbols.push(Symbol {
                                name: name.to_string(),
                                address: sym.st_value,
                                size: sym.st_size,
                                symbol_type: sym_type.to_string(),
                                bind: bind.to_string(),
                                section_index: sym.st_shndx as u16,
                            });

                            if sym.st_type() == 2 && sym.st_value != 0
                                && !binary.functions.iter().any(|f| f.address == sym.st_value) {
                                    binary.functions.push(Function {
                                        address: sym.st_value,
                                        name: name.to_string(),
                                        size: sym.st_size,
                                    });
                                }
                        }
                    }
                }

                // Parse relocations
                // Dynamic relocations with addend
                for reloc in elf.dynrelas.iter() {
                    let sym_name = if let Some(sym) = elf.dynsyms.get(reloc.r_sym) {
                        elf.dynstrtab.get_at(sym.st_name).unwrap_or("").to_string()
                    } else {
                        String::new()
                    };
                    binary.relocations.push(Relocation {
                        offset: reloc.r_offset,
                        symbol: sym_name,
                        reloc_type: reloc.r_type,
                        addend: reloc.r_addend.unwrap_or(0),
                    });
                }

                // Dynamic relocations without addend
                for reloc in elf.dynrels.iter() {
                    let sym_name = if let Some(sym) = elf.dynsyms.get(reloc.r_sym) {
                        elf.dynstrtab.get_at(sym.st_name).unwrap_or("").to_string()
                    } else {
                        String::new()
                    };
                    binary.relocations.push(Relocation {
                        offset: reloc.r_offset,
                        symbol: sym_name,
                        reloc_type: reloc.r_type,
                        addend: 0,
                    });
                }

                // PLT relocations
                for reloc in elf.pltrelocs.iter() {
                    let sym_name = if let Some(sym) = elf.dynsyms.get(reloc.r_sym) {
                        elf.dynstrtab.get_at(sym.st_name).unwrap_or("").to_string()
                    } else {
                        String::new()
                    };
                    binary.relocations.push(Relocation {
                        offset: reloc.r_offset,
                        symbol: sym_name,
                        reloc_type: reloc.r_type,
                        addend: reloc.r_addend.unwrap_or(0),
                    });
                }

                // Section relocations (for relocatable objects)
                for (_shdr_idx, reloc_section) in &elf.shdr_relocs {
                    for reloc in reloc_section.iter() {
                        let sym_name = if let Some(sym) = elf.syms.get(reloc.r_sym) {
                            elf.strtab.get_at(sym.st_name).unwrap_or("").to_string()
                        } else {
                            String::new()
                        };
                        binary.relocations.push(Relocation {
                            offset: reloc.r_offset,
                            symbol: sym_name,
                            reloc_type: reloc.r_type,
                            addend: reloc.r_addend.unwrap_or(0),
                        });
                    }
                }

                // If no functions found from symbols, try function boundary detection
                if binary.functions.is_empty() {
                    binary.functions = Self::detect_function_boundaries(&binary.data, &elf, binary.architecture);
                }
            }
            Object::Mach(goblin::mach::Mach::Binary(macho)) => {
                binary.format = BinaryFormat::MachO;
                binary.architecture = Architecture::from_macho_cputype(macho.header.cputype);
                binary.entry_point = macho.entry;

                for segment in &macho.segments {
                    if let Ok(sections) = segment.sections() {
                        for (sect, _data) in sections {
                            let name = sect
                                .name()
                                .map(|n| n.to_string())
                                .unwrap_or_default();
                            binary.sections.push(Section {
                                name,
                                address: sect.addr,
                                size: sect.size,
                                offset: sect.offset as u64,
                                flags: sect.flags as u64,
                                section_type: format!("0x{:x}", sect.flags),
                            });
                        }
                    }
                }

                if let Some(symbols) = &macho.symbols {
                    for (name, nlist) in symbols.iter().flatten() {
                        if name.is_empty() {
                            continue;
                        }
                        let is_func = (nlist.n_type & goblin::mach::symbols::N_TYPE)
                            == goblin::mach::symbols::N_SECT;
                        binary.symbols.push(Symbol {
                            name: name.to_string(),
                            address: nlist.n_value,
                            size: 0,
                            symbol_type: if is_func { "SECT" } else { "OTHER" }.to_string(),
                            bind: if nlist.is_global() { "GLOBAL" } else { "LOCAL" }.to_string(),
                            section_index: nlist.n_sect as u16,
                        });
                        if is_func && nlist.n_value != 0 {
                            binary.functions.push(Function {
                                address: nlist.n_value,
                                name: name.to_string(),
                                size: 0,
                            });
                        }
                    }
                }

                if binary.functions.is_empty() && binary.entry_point != 0 {
                    binary.functions.push(Function {
                        address: binary.entry_point,
                        name: "entry".to_string(),
                        size: 0,
                    });
                }
            }
            Object::Mach(goblin::mach::Mach::Fat(_)) => {
                // Multi-arch (fat) Mach-O: not supported in v1.0.0.
                anyhow::bail!(
                    "fat (multi-arch) Mach-O binaries are not supported; \
                     extract a single-arch slice first (e.g. with `lipo -thin`)"
                );
            }
            Object::PE(pe) => {
                use goblin::pe::header as pe_header;

                binary.format = BinaryFormat::Pe;
                binary.architecture = Architecture::from_pe_machine(pe.header.coff_header.machine);
                let image_base = pe.image_base as u64;
                binary.entry_point = image_base.wrapping_add(pe.entry as u64);

                for sect in &pe.sections {
                    let name = sect
                        .name()
                        .map(|n| n.to_string())
                        .unwrap_or_default();
                    binary.sections.push(Section {
                        name,
                        address: image_base.wrapping_add(sect.virtual_address as u64),
                        size: sect.size_of_raw_data as u64,
                        offset: sect.pointer_to_raw_data as u64,
                        flags: sect.characteristics as u64,
                        section_type: format!("0x{:x}", sect.characteristics),
                    });
                }

                // Imports (PE has no symbol table in practice; imports/exports are the map)
                for import in &pe.imports {
                    binary.symbols.push(Symbol {
                        name: import.name.to_string(),
                        address: 0,
                        size: 0,
                        symbol_type: "IMPORT".to_string(),
                        bind: import.dll.to_string(),
                        section_index: 0,
                    });
                }

                // Exports double as the function list for PE binaries
                for export in &pe.exports {
                    if let Some(name) = export.name {
                        let addr = image_base.wrapping_add(export.rva as u64);
                        binary.symbols.push(Symbol {
                            name: name.to_string(),
                            address: addr,
                            size: export.size as u64,
                            symbol_type: "EXPORT".to_string(),
                            bind: "GLOBAL".to_string(),
                            section_index: 0,
                        });
                        if addr != 0 {
                            binary.functions.push(Function {
                                address: addr,
                                name: name.to_string(),
                                size: export.size as u64,
                            });
                        }
                    }
                }

                if binary.functions.is_empty() && binary.entry_point != 0 {
                    binary.functions.push(Function {
                        address: binary.entry_point,
                        name: "entry".to_string(),
                        size: 0,
                    });
                }

                // Silence unused-import warning if constants change across goblin versions
                let _ = pe_header::COFF_MACHINE_X86_64;
            }
            _ => {
                anyhow::bail!("unsupported binary format (expected ELF, PE, or Mach-O)");
            }
        }

        // Sort functions by address
        binary.functions.sort_by_key(|f| f.address);

        self.binaries.insert(id.clone(), binary);
        Ok(id)
    }

    fn detect_function_boundaries(
        data: &[u8],
        elf: &goblin::elf::Elf,
        arch: Architecture,
    ) -> Vec<Function> {
        let mut functions = Vec::new();

        // Find .text section
        let text_section = elf.section_headers.iter().find(|sh| {
            elf.shdr_strtab
                .get_at(sh.sh_name)
                .map(|name| name == ".text")
                .unwrap_or(false)
        });

        if let Some(text) = text_section {
            // Header fields come from the (possibly malformed) file:
            // check the range before slicing.
            let range = usize::try_from(text.sh_offset).ok().and_then(|start| {
                let end = start.checked_add(usize::try_from(text.sh_size).ok()?)?;
                (end <= data.len()).then_some(start..end)
            });
            if let Some(range) = range {
                let text_data = &data[range];
                let base_addr = text.sh_addr;

                match arch {
                    Architecture::X86_64 | Architecture::X86 => {
                        // Look for function prologues:
                        // push rbp / push ebp (0x55)
                        // push rbp; mov rbp, rsp (0x55 0x48 0x89 0xe5)
                        for i in 0..text_data.len() {
                            if text_data[i] == 0x55 {
                                // Check for common prologue
                                let has_mov_rbp_rsp = i + 3 < text_data.len()
                                    && text_data[i + 1] == 0x48
                                    && text_data[i + 2] == 0x89
                                    && text_data[i + 3] == 0xe5;

                                if has_mov_rbp_rsp || i == 0 || text_data[i - 1] == 0xc3 || text_data[i - 1] == 0xc2 {
                                    // Function start: either has prologue or follows a ret instruction
                                    let addr = base_addr + i as u64;
                                    // Estimate size by looking for next function or ret
                                    let mut size = 0u64;
                                    for j in (i + 1)..text_data.len() {
                                        if text_data[j] == 0x55 && j + 3 < text_data.len()
                                            && text_data[j + 1] == 0x48
                                            && text_data[j + 2] == 0x89
                                            && text_data[j + 3] == 0xe5
                                        {
                                            size = (j - i) as u64;
                                            break;
                                        }
                                    }
                                    if size == 0 {
                                        size = (text_data.len() - i) as u64;
                                    }

                                    functions.push(Function {
                                        address: addr,
                                        name: format!("sub_{:x}", addr),
                                        size,
                                    });
                                }
                            }
                        }
                    }
                    Architecture::Arm64 => {
                        // ARM64 function prologues:
                        // stp x29, x30, [sp, #-N]! (common)
                        // sub sp, sp, #N
                        for i in (0..text_data.len()).step_by(4) {
                            if i + 3 < text_data.len() {
                                let insn = u32::from_le_bytes([
                                    text_data[i],
                                    text_data[i + 1],
                                    text_data[i + 2],
                                    text_data[i + 3],
                                ]);
                                // stp x29, x30, [sp, ...]
                                let is_stp = (insn & 0x7f800000) == 0x29800000;
                                // sub sp, sp, #imm
                                let is_sub_sp = (insn & 0x7f800000) == 0x51000000 && ((insn >> 5) & 0x1f) == 31;

                                if is_stp || is_sub_sp {
                                    let addr = base_addr + i as u64;
                                    let mut size = 0u64;
                                    for j in ((i + 4)..text_data.len()).step_by(4) {
                                        if j + 3 < text_data.len() {
                                            let next_insn = u32::from_le_bytes([
                                                text_data[j],
                                                text_data[j + 1],
                                                text_data[j + 2],
                                                text_data[j + 3],
                                            ]);
                                            if (next_insn & 0x7f800000) == 0x29800000 {
                                                size = (j - i) as u64;
                                                break;
                                            }
                                        }
                                    }
                                    if size == 0 {
                                        size = (text_data.len() - i) as u64;
                                    }

                                    functions.push(Function {
                                        address: addr,
                                        name: format!("sub_{:x}", addr),
                                        size,
                                    });
                                }
                            }
                        }
                    }
                    Architecture::Unknown => {
                        // Fallback: entry point as single function
                        functions.push(Function {
                            address: elf.entry,
                            name: "entry".to_string(),
                            size: text.sh_size,
                        });
                    }
                }
            }
        }

        // If still no functions found, use entry point
        if functions.is_empty() {
            functions.push(Function {
                address: elf.entry,
                name: "entry".to_string(),
                size: 0,
            });
        }

        functions
    }

    pub fn get_functions(&self, id: &str) -> anyhow::Result<Vec<Function>> {
        let binary = self
            .binaries
            .get(id)
            .ok_or_else(|| anyhow::anyhow!("Binary not found"))?;
        Ok(binary.functions.clone())
    }

    pub fn get_sections(&self, id: &str) -> anyhow::Result<Vec<Section>> {
        let binary = self
            .binaries
            .get(id)
            .ok_or_else(|| anyhow::anyhow!("Binary not found"))?;
        Ok(binary.sections.clone())
    }

    pub fn get_symbols(&self, id: &str) -> anyhow::Result<Vec<Symbol>> {
        let binary = self
            .binaries
            .get(id)
            .ok_or_else(|| anyhow::anyhow!("Binary not found"))?;
        Ok(binary.symbols.clone())
    }

    pub fn get_relocations(&self, id: &str) -> anyhow::Result<Vec<Relocation>> {
        let binary = self
            .binaries
            .get(id)
            .ok_or_else(|| anyhow::anyhow!("Binary not found"))?;
        Ok(binary.relocations.clone())
    }

    pub fn get_info(&self, id: &str) -> anyhow::Result<BinaryInfo> {
        let binary = self
            .binaries
            .get(id)
            .ok_or_else(|| anyhow::anyhow!("Binary not found"))?;
        Ok(BinaryInfo {
            id: binary.id.clone(),
            name: binary.name.clone(),
            format: binary.format.as_str().to_string(),
            architecture: binary.architecture.as_str().to_string(),
            entry_point: binary.entry_point,
            num_sections: binary.sections.len(),
            num_symbols: binary.symbols.len(),
            num_functions: binary.functions.len(),
        })
    }

    pub fn disassemble_function(
        &self,
        id: &str,
        addr: &str,
    ) -> anyhow::Result<Vec<Instruction>> {
        let binary = self
            .binaries
            .get(id)
            .ok_or_else(|| anyhow::anyhow!("Binary not found"))?;

        let address = u64::from_str_radix(addr.trim_start_matches("0x"), 16)?;

        // Find the function to get its size
        let function = binary
            .functions
            .iter()
            .find(|f| f.address == address)
            .ok_or_else(|| anyhow::anyhow!("Function not found at address {}", addr))?;

        // Find the section containing this address
        let section = binary.sections.iter().find(|s| {
            s.address <= address && address < s.address.saturating_add(s.size)
        });

        let code = if let Some(sec) = section {
            let offset = (address - sec.address) as usize;
            let size = if function.size > 0 {
                function.size as usize
            } else {
                (sec.size as usize).saturating_sub(offset)
            };
            let start = (sec.offset as usize).saturating_add(offset);
            if start >= binary.data.len() {
                anyhow::bail!("function bytes are outside the file bounds");
            }
            let end = start.saturating_add(size).min(binary.data.len());
            &binary.data[start..end]
        } else {
            // Fallback: try to find in program headers for loaded segments
            match Object::parse(&binary.data)? {
                Object::Elf(elf) => {
                    for ph in &elf.program_headers {
                        if ph.p_type == goblin::elf::program_header::PT_LOAD {
                            let seg_start = ph.p_vaddr;
                            let seg_end = ph.p_vaddr.saturating_add(ph.p_filesz);
                            if seg_start <= address && address < seg_end {
                                // p_offset / p_filesz come from the file and may
                                // point past its end: clamp to the real data.
                                let file_offset = (address - seg_start)
                                    .checked_add(ph.p_offset)
                                    .and_then(|o| usize::try_from(o).ok())
                                    .filter(|&o| o < binary.data.len())
                                    .ok_or_else(|| {
                                        anyhow::anyhow!("function bytes are outside the file bounds")
                                    })?;
                                let max_size = usize::try_from(seg_end - address).unwrap_or(usize::MAX);
                                let size = if function.size > 0 {
                                    std::cmp::min(function.size as usize, max_size)
                                } else {
                                    max_size
                                };
                                let end = file_offset.saturating_add(size).min(binary.data.len());
                                return Self::disassemble_bytes(&binary.data[file_offset..end],
                                        address,
                                        binary.architecture,
                                    );
                            }
                        }
                    }
                    anyhow::bail!("Address {} not found in any loaded segment", addr)
                }
                _ => anyhow::bail!("Cannot find code for address {}", addr),
            }
        };

        Self::disassemble_bytes(code, address, binary.architecture)
    }

    fn disassemble_bytes(
        code: &[u8],
        address: u64,
        arch: Architecture,
    ) -> anyhow::Result<Vec<Instruction>> {
        let disassembler = Disassembler::new(arch)?;
        let disasm = disassembler.disassemble(code, address)?;

        Ok(disasm
            .into_iter()
            .map(|i| Instruction {
                address: i.address,
                bytes: i.bytes,
                mnemonic: i.mnemonic,
                operands: i.operands,
            })
            .collect())
    }

    pub fn decompile_function(&self, id: &str, addr: &str) -> anyhow::Result<String> {
        let disassembly = self.disassemble_function(id, addr)?;

        if disassembly.is_empty() {
            return Ok(format!("// No instructions found at {}", addr));
        }

        let decompiler = Decompiler::new();
        let disasm_instructions: Vec<DisasmInstruction> = disassembly
            .into_iter()
            .map(|i| DisasmInstruction {
                address: i.address,
                bytes: i.bytes,
                mnemonic: i.mnemonic,
                operands: i.operands,
            })
            .collect();

        let cfg = decompiler.build_cfg(&disasm_instructions);
        Ok(decompiler.decompile(&cfg))
    }

    pub fn get_cfg(&self, id: &str) -> anyhow::Result<serde_json::Value> {
        let binary = self
            .binaries
            .get(id)
            .ok_or_else(|| anyhow::anyhow!("Binary not found"))?;

        if binary.functions.is_empty() {
            return Ok(serde_json::json!({
                "nodes": [],
                "edges": []
            }));
        }

        // Build CFG for the first function
        let first_func = &binary.functions[0];
        let disassembly = self.disassemble_function(id, &format!("0x{:x}", first_func.address))?;

        if disassembly.is_empty() {
            return Ok(serde_json::json!({
                "nodes": [],
                "edges": []
            }));
        }

        let decompiler = Decompiler::new();
        let disasm_instructions: Vec<DisasmInstruction> = disassembly
            .into_iter()
            .map(|i| DisasmInstruction {
                address: i.address,
                bytes: i.bytes,
                mnemonic: i.mnemonic,
                operands: i.operands,
            })
            .collect();

        let cfg = decompiler.build_cfg(&disasm_instructions);

        // Convert petgraph to our graph format
        let mut graph: DiGraph<String, String> = DiGraph::new();
        let mut node_map = HashMap::new();

        for node_idx in cfg.graph.node_indices() {
            let node_id = format!("block_{}", node_idx.index());
            let label = format!("0x{:x}", cfg.graph[node_idx].address);
            let idx = graph.add_node(label);
            node_map.insert(node_id, idx);
        }

        for edge in cfg.graph.edge_indices() {
            let (from, to) = cfg.graph.edge_endpoints(edge).unwrap();
            let edge_type = match cfg.graph[edge] {
                crate::decompiler::EdgeType::Fallthrough => "fallthrough",
                crate::decompiler::EdgeType::Branch => "branch",
                crate::decompiler::EdgeType::Call => "call",
                crate::decompiler::EdgeType::Return => "return",
            };
            graph.add_edge(from, to, edge_type.to_string());
        }

        let graph_data = layout_graph(&graph);
        Ok(serde_json::to_value(graph_data)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_load_elf_binary() {
        let mut analyzer = BinaryAnalyzer::new();

        // Use /bin/ls as a test binary (should exist on most Linux systems)
        let result = analyzer.load("/bin/ls").await;
        assert!(result.is_ok(), "Failed to load binary: {:?}", result.err());

        let id = result.unwrap();

        // Test get_functions
        let functions = analyzer.get_functions(&id).unwrap();
        assert!(!functions.is_empty(), "Should find at least one function");

        // Test get_sections
        let sections = analyzer.get_sections(&id).unwrap();
        assert!(!sections.is_empty(), "Should find sections");
        assert!(sections.iter().any(|s| s.name == ".text"), "Should have .text section");

        // Test get_symbols
        let symbols = analyzer.get_symbols(&id).unwrap();
        assert!(!symbols.is_empty(), "Should find symbols");

        // Test disassembly of first function
        let first_func = &functions[0];
        let addr = format!("0x{:x}", first_func.address);
        let instructions = analyzer.disassemble_function(&id, &addr).unwrap();
        assert!(!instructions.is_empty(), "Should disassemble instructions");

        // Verify real capstone output (not placeholder)
        assert!(
            instructions.iter().any(|i| !i.mnemonic.is_empty() && i.mnemonic != "???"),
            "Should have real mnemonics"
        );

        // Test decompilation
        let pseudo = analyzer.decompile_function(&id, &addr).unwrap();
        assert!(!pseudo.is_empty(), "Should generate pseudo-code");
        assert!(pseudo.contains("Decompiled"), "Should contain decompilation header");

        // Test CFG
        let cfg = analyzer.get_cfg(&id).unwrap();
        assert!(cfg.get("nodes").is_some(), "CFG should have nodes");
        assert!(cfg.get("edges").is_some(), "CFG should have edges");
    }

    #[tokio::test]
    async fn test_architecture_detection() {
        let mut analyzer = BinaryAnalyzer::new();
        let id = analyzer.load("/bin/ls").await.unwrap();

        // Get the binary and check architecture
        let binary = analyzer.binaries.get(&id).unwrap();
        assert!(
            binary.architecture == Architecture::X86_64 || binary.architecture == Architecture::X86,
            "Should detect x86 architecture for /bin/ls"
        );
    }
}
