//! Pure-Rust BPF instruction code generator targeting Linux 7.4 BPF verifier
//! rules (`fentry`, `fexit`, `raw_tp`, frozen `.rodata` `__str` kfunc params,
//! writable `.data` counters and tracked process TGIDs, `bpf_snprintf`, and
//! `bpf_falsim_*` kfuncs).

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Result, bail};
use falsim_trace::ebpf::{
    EbpfAttach, EbpfBinOp, EbpfCmpOp, EbpfCond, EbpfExpr, EbpfHook, EbpfProgram, EbpfStmt,
    is_uprobe_glob,
};

// BPF instruction encoding constants (`include/uapi/linux/bpf_common.h`, `bpf.h`).
const BPF_LD: u8 = 0x00;
const BPF_LDX: u8 = 0x01;
const BPF_ST: u8 = 0x02;
const BPF_STX: u8 = 0x03;
const BPF_JMP: u8 = 0x05;
const BPF_ALU64: u8 = 0x07;

const BPF_DW: u8 = 0x18;
const BPF_IMM: u8 = 0x00;
const BPF_MEM: u8 = 0x60;
const BPF_ATOMIC: u8 = 0xc0;

const BPF_K: u8 = 0x00;
const BPF_X: u8 = 0x08;

const BPF_ADD: u8 = 0x00;
const BPF_SUB: u8 = 0x10;
const BPF_MUL: u8 = 0x20;
const BPF_OR: u8 = 0x40;
const BPF_AND: u8 = 0x50;
const BPF_LSH: u8 = 0x60;
const BPF_RSH: u8 = 0x70;
const BPF_MOV: u8 = 0xb0;

const BPF_JA: u8 = 0x00;
const BPF_JEQ: u8 = 0x10;
const BPF_JNE: u8 = 0x50;
const BPF_JSGT: u8 = 0x60;
const BPF_JSGE: u8 = 0x70;
const BPF_CALL: u8 = 0x80;
const BPF_EXIT: u8 = 0x90;
const BPF_JSLT: u8 = 0xc0;
const BPF_JSLE: u8 = 0xd0;

// Linux BPF helper IDs.
const BPF_FUNC_GET_CURRENT_PID_TGID: i32 = 14;
const BPF_FUNC_GET_CURRENT_COMM: i32 = 16;
const BPF_FUNC_SNPRINTF: i32 = 165;

// Stack frame layout (all 8-byte aligned, total 336 bytes <= 512-byte BPF stack limit).
const STACK_COMM_OFF: i16 = -16; // 16 bytes: [fp - 16 .. fp]
const STACK_FAIL_MSG_OFF: i16 = -176; // 160 bytes: [fp - 176 .. fp - 16]
const FAIL_MSG_BUF_LEN: i32 = 160;
const STACK_SNPRINTF_ARGS_OFF: i16 = -272; // 96 bytes (12 * u64): [fp - 272 .. fp - 176]
const MAX_SNPRINTF_ARGS: usize = 12;
const STACK_SPILL_BASE_OFF: i16 = -280; // grows downward by 8 per depth (up to 8 slots -> -336)
const MAX_EXPR_DEPTH: usize = 8;

const MAX_COMM_LEN: usize = 15;
const MAX_PROBE_NAME_LEN: usize = 256;
const MAX_STATE_SLOTS: u32 = 32;
const MAX_ARG_INDEX: u8 = 5;

/// Raw 8-byte BPF instruction (`struct bpf_insn`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BpfInsn {
    pub code: u8,
    pub dst: u8,
    pub src: u8,
    pub off: i16,
    pub imm: i32,
}

impl BpfInsn {
    pub fn to_le_bytes(self) -> [u8; 8] {
        let mut out = [0u8; 8];
        out[0] = self.code;
        out[1] = (self.dst & 0x0f) | ((self.src & 0x0f) << 4);
        out[2..4].copy_from_slice(&self.off.to_le_bytes());
        out[4..8].copy_from_slice(&self.imm.to_le_bytes());
        out
    }
}

/// Relocation targeting one instruction inside a compiled BPF section.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CompiledReloc {
    /// `R_BPF_64_64` referencing `.rodata` at `map_off` (instruction already encodes `map_off` in `imm`).
    Rodata { insn_idx: usize },
    /// `R_BPF_64_64` referencing `.data` at `map_off` (instruction already encodes `map_off` in `imm`).
    Data { insn_idx: usize },
    /// `R_BPF_64_32` kfunc call referencing `symbol`.
    Kfunc { insn_idx: usize, symbol: String },
    /// Falsim-private `R_FALSIM_FEXIT_RETVAL` (240) patching `insn.off` from BTF `nargs`.
    FexitRetval { insn_idx: usize },
    /// Falsim-private `R_FALSIM_UPROBE_SYM` (241) patching `LD_IMM64` to the
    /// resolved matched symbol name string in a frozen per-glob `.rodata` map.
    UprobeSym { insn_idx: usize },
}

/// One compiled BPF program section (e.g., `fentry/ksys_sync`).
#[derive(Clone, Debug)]
pub struct CompiledSection {
    pub section_name: String,
    pub func_name: String,
    pub insns: Vec<BpfInsn>,
    pub relocs: Vec<CompiledReloc>,
}

/// Complete compiled object ready for ELF64 serialization.
#[derive(Clone, Debug)]
pub struct CompiledObject {
    pub rodata: Vec<u8>,
    pub data_size: usize,
    pub sections: Vec<CompiledSection>,
}

#[derive(Default)]
struct Layout {
    /// Tracked process names in deterministic order -> `.data` byte offset.
    proc_offsets: BTreeMap<String, i16>,
    /// Ordered list of tracked procs for `raw_tp/sched_process_exec`.
    tracked_procs: Vec<(String, i16)>,
    /// Named counters in deterministic sorted order -> `.data` byte offset.
    counter_offsets: BTreeMap<String, i16>,
    /// Total writable `.data` map size in bytes.
    data_size: usize,
    /// Frozen `.rodata` string pool (NUL-terminated, deduplicated).
    rodata: Vec<u8>,
    rodata_strings: BTreeMap<String, u32>,
}

impl Layout {
    fn intern_str(&mut self, s: &str) -> u32 {
        if let Some(&off) = self.rodata_strings.get(s) {
            return off;
        }
        let off = self.rodata.len() as u32;
        self.rodata.extend_from_slice(s.as_bytes());
        self.rodata.push(0);
        self.rodata_strings.insert(s.to_string(), off);
        off
    }
}

pub fn compile_program(program: &EbpfProgram) -> Result<CompiledObject> {
    if program.hooks.is_empty() {
        bail!("eBPF program must declare at least one hook");
    }

    let mut tracked_set: BTreeSet<String> = BTreeSet::new();
    let mut counter_set: BTreeSet<String> = BTreeSet::new();

    for p in &program.track_procs {
        validate_comm_name(p, "track_procs")?;
        tracked_set.insert(p.clone());
    }

    for hook in &program.hooks {
        let is_fexit = matches!(hook.attach, EbpfAttach::Fexit { .. });
        let is_uprobe = matches!(
            hook.attach,
            EbpfAttach::Uprobe { .. } | EbpfAttach::Uretprobe { .. }
        );
        let is_glob_uprobe = match &hook.attach {
            EbpfAttach::Uprobe { symbol, .. } | EbpfAttach::Uretprobe { symbol, .. } => {
                is_uprobe_glob(symbol)
            }
            _ => false,
        };
        let allow_ctx_args = !is_uprobe;
        validate_attach(&hook.attach)?;
        let default_probe = hook.attach.default_probe_name();
        if let Some(cond) = &hook.filter {
            validate_cond(
                cond,
                is_fexit,
                allow_ctx_args,
                &mut tracked_set,
                &mut counter_set,
            )?;
        }
        validate_stmts(
            &hook.ops,
            default_probe,
            is_glob_uprobe,
            is_fexit,
            allow_ctx_args,
            &mut tracked_set,
            &mut counter_set,
        )?;
    }

    let mut layout = Layout::default();
    let mut next_data_off: usize = 0;

    for proc_name in tracked_set {
        let off = i16::try_from(next_data_off)
            .map_err(|_| anyhow::anyhow!("eBPF .data map exceeded 32 KiB limit"))?;
        layout.proc_offsets.insert(proc_name.clone(), off);
        layout.tracked_procs.push((proc_name, off));
        next_data_off += 8;
    }
    for counter in counter_set {
        let off = i16::try_from(next_data_off)
            .map_err(|_| anyhow::anyhow!("eBPF .data map exceeded 32 KiB limit"))?;
        layout.counter_offsets.insert(counter, off);
        next_data_off += 8;
    }
    layout.data_size = next_data_off;

    let mut sections = Vec::new();

    if !layout.tracked_procs.is_empty() {
        sections.push(emit_proc_tracker(&layout)?);
    }

    for (idx, hook) in program.hooks.iter().enumerate() {
        sections.push(emit_hook(hook, idx, &mut layout)?);
    }

    Ok(CompiledObject {
        rodata: layout.rodata,
        data_size: layout.data_size,
        sections,
    })
}

fn validate_comm_name(name: &str, ctx: &str) -> Result<()> {
    if name.is_empty() || name.len() > MAX_COMM_LEN || name.contains('\0') {
        bail!(
            "{ctx}: process comm {name:?} must be 1..={MAX_COMM_LEN} bytes with no NUL characters"
        );
    }
    Ok(())
}

fn validate_attach(attach: &EbpfAttach) -> Result<()> {
    match attach {
        EbpfAttach::Fentry { func } => validate_kernel_target("fentry", func),
        EbpfAttach::Fexit { func } => validate_kernel_target("fexit", func),
        EbpfAttach::RawTp { name } => validate_kernel_target("raw_tp", name),
        EbpfAttach::Uprobe { path, symbol } => validate_uprobe_target("uprobe", path, symbol),
        EbpfAttach::Uretprobe { path, symbol } => {
            validate_uprobe_target("uretprobe", path, symbol)
        }
    }
}

fn validate_kernel_target(kind: &str, target: &str) -> Result<()> {
    if target.is_empty()
        || target.contains('\0')
        || target.bytes().any(|b| b.is_ascii_whitespace() || b == b'/')
    {
        bail!("invalid {kind} attach target {target:?}");
    }
    Ok(())
}

fn validate_uprobe_target(kind: &str, path: &str, symbol: &str) -> Result<()> {
    if !path.is_empty()
        && (!path.starts_with('/')
            || path.len() < 2
            || path.contains(':')
            || path.bytes().any(|b| b < 0x20 || b == 0x7f))
    {
        bail!(
            "invalid {kind} binary path {path:?} (must be empty for the node's own executable or an absolute path without ':' or control characters)"
        );
    }
    if symbol.is_empty() || symbol.bytes().any(|b| b < 0x20 || b == 0x7f) {
        bail!("invalid {kind} symbol {symbol:?} (must be non-empty without control characters)");
    }
    Ok(())
}

fn validate_counter_name(name: &str) -> Result<()> {
    if name.is_empty() || name.contains('\0') {
        bail!("counter name must be non-empty without NUL characters");
    }
    Ok(())
}

fn validate_expr(
    expr: &EbpfExpr,
    is_fexit: bool,
    allow_ctx_args: bool,
    depth: usize,
    counters: &mut BTreeSet<String>,
) -> Result<()> {
    if depth >= MAX_EXPR_DEPTH {
        bail!("eBPF expression nesting depth exceeded limit ({MAX_EXPR_DEPTH})");
    }
    match expr {
        EbpfExpr::Int { .. } | EbpfExpr::Pid | EbpfExpr::Tid => Ok(()),
        EbpfExpr::Retval => {
            if !is_fexit {
                bail!("retval() is only valid inside fexit hooks");
            }
            Ok(())
        }
        EbpfExpr::Arg { index } => {
            if !allow_ctx_args {
                bail!("arg({index}) is not supported on uprobe/uretprobe hooks");
            }
            if *index > MAX_ARG_INDEX {
                bail!("arg({index}) out of range (supported: 0..={MAX_ARG_INDEX})");
            }
            Ok(())
        }
        EbpfExpr::Counter { name } => {
            validate_counter_name(name)?;
            counters.insert(name.clone());
            Ok(())
        }
        EbpfExpr::Bin { lhs, rhs, .. } => {
            validate_expr(lhs, is_fexit, allow_ctx_args, depth + 1, counters)?;
            validate_expr(rhs, is_fexit, allow_ctx_args, depth + 1, counters)
        }
    }
}

fn validate_cond(
    cond: &EbpfCond,
    is_fexit: bool,
    allow_ctx_args: bool,
    tracked: &mut BTreeSet<String>,
    counters: &mut BTreeSet<String>,
) -> Result<()> {
    match cond {
        EbpfCond::True | EbpfCond::False => Ok(()),
        EbpfCond::ProcEq { name } | EbpfCond::ProcNe { name } => {
            validate_comm_name(name, "proc filter")?;
            tracked.insert(name.clone());
            Ok(())
        }
        EbpfCond::CommEq { name } | EbpfCond::CommNe { name } => {
            validate_comm_name(name, "comm filter")
        }
        EbpfCond::Cmp { lhs, rhs, .. } => {
            validate_expr(lhs, is_fexit, allow_ctx_args, 0, counters)?;
            validate_expr(rhs, is_fexit, allow_ctx_args, 0, counters)
        }
        EbpfCond::And { conds } | EbpfCond::Or { conds } => {
            for c in conds {
                validate_cond(c, is_fexit, allow_ctx_args, tracked, counters)?;
            }
            Ok(())
        }
        EbpfCond::Not { cond } => validate_cond(cond, is_fexit, allow_ctx_args, tracked, counters),
    }
}

fn validate_stmts(
    stmts: &[EbpfStmt],
    default_probe: &str,
    is_glob_uprobe: bool,
    is_fexit: bool,
    allow_ctx_args: bool,
    tracked: &mut BTreeSet<String>,
    counters: &mut BTreeSet<String>,
) -> Result<()> {
    for stmt in stmts {
        match stmt {
            EbpfStmt::Probe { name } => {
                if is_glob_uprobe && (name.is_empty() || name == default_probe) {
                    // Each matched symbol receives its own resolved name at load
                    // time in `falsim-init`, which validates the 256-byte limit
                    // per resolved symbol.
                    continue;
                }
                let effective = if name.is_empty() { default_probe } else { name };
                validate_probe_name(effective)?;
            }
            EbpfStmt::ProbeMax { name, value } => {
                validate_probe_name(name)?;
                validate_expr(value, is_fexit, allow_ctx_args, 0, counters)?;
            }
            EbpfStmt::StateSet { slot, value } => {
                if *slot >= MAX_STATE_SLOTS {
                    bail!("state_set slot {slot} out of range (must be 0..{MAX_STATE_SLOTS})");
                }
                validate_expr(value, is_fexit, allow_ctx_args, 0, counters)?;
            }
            EbpfStmt::StateClear { slot } => {
                if *slot >= MAX_STATE_SLOTS {
                    bail!("state_clear slot {slot} out of range (must be 0..{MAX_STATE_SLOTS})");
                }
            }
            EbpfStmt::Fail { id, msg, args } => {
                if id.is_empty() || id.contains('\0') {
                    bail!("fail invariant id must be non-empty without NUL characters");
                }
                if msg.contains('\0') {
                    bail!("fail message must not contain NUL characters");
                }
                if !args.is_empty() {
                    if args.len() > MAX_SNPRINTF_ARGS {
                        bail!(
                            "fail format arguments ({}) exceed bpf_snprintf limit ({MAX_SNPRINTF_ARGS})",
                            args.len()
                        );
                    }
                    validate_snprintf_format(msg, args.len())?;
                    for arg in args {
                        validate_expr(arg, is_fexit, allow_ctx_args, 0, counters)?;
                    }
                }
            }
            EbpfStmt::Point | EbpfStmt::Return => {}
            EbpfStmt::Inc { counter, .. }
            | EbpfStmt::Dec { counter, .. }
            | EbpfStmt::DecSaturating { counter } => {
                validate_counter_name(counter)?;
                counters.insert(counter.clone());
            }
            EbpfStmt::Set { counter, value } => {
                validate_counter_name(counter)?;
                counters.insert(counter.clone());
                validate_expr(value, is_fexit, allow_ctx_args, 0, counters)?;
            }
            EbpfStmt::When {
                cond,
                then_ops,
                else_ops,
            } => {
                validate_cond(cond, is_fexit, allow_ctx_args, tracked, counters)?;
                validate_stmts(
                    then_ops,
                    default_probe,
                    is_glob_uprobe,
                    is_fexit,
                    allow_ctx_args,
                    tracked,
                    counters,
                )?;
                validate_stmts(
                    else_ops,
                    default_probe,
                    is_glob_uprobe,
                    is_fexit,
                    allow_ctx_args,
                    tracked,
                    counters,
                )?;
            }
        }
    }
    Ok(())
}

fn validate_probe_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > MAX_PROBE_NAME_LEN || name.contains('\0') {
        bail!(
            "probe name {name:?} must be 1..={MAX_PROBE_NAME_LEN} bytes with no NUL characters"
        );
    }
    Ok(())
}

/// Validates that `fmt` only uses scalar integer format specifiers supported
/// by Linux's `bpf_snprintf` and matches `arg_count` exactly.
fn validate_snprintf_format(fmt: &str, arg_count: usize) -> Result<()> {
    let bytes = fmt.as_bytes();
    let mut i = 0usize;
    let mut count = 0usize;
    while i < bytes.len() {
        if bytes[i] != b'%' {
            i += 1;
            continue;
        }
        i += 1;
        if i >= bytes.len() {
            bail!("dangling '%' in bpf_snprintf fail format string {fmt:?}");
        }
        if bytes[i] == b'%' {
            i += 1;
            continue;
        }
        // Optional flags (`-`, `+`, ` `, `#`, `0`) and width digits.
        while i < bytes.len() && matches!(bytes[i], b'-' | b'+' | b' ' | b'#' | b'0') {
            i += 1;
        }
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        // Optional length modifier (`l` or `ll`).
        if i < bytes.len() && bytes[i] == b'l' {
            i += 1;
            if i < bytes.len() && bytes[i] == b'l' {
                i += 1;
            }
        }
        if i >= bytes.len()
            || !matches!(bytes[i], b'd' | b'i' | b'u' | b'x' | b'X' | b'o' | b'c')
        {
            bail!(
                "unsupported bpf_snprintf format specifier in {fmt:?} (allowed: %d, %i, %u, %x, %X, %ld, %lu, %lld, %llu, %llx, %%)"
            );
        }
        count += 1;
        i += 1;
    }
    if count != arg_count {
        bail!(
            "fail format string {fmt:?} expects {count} argument(s), but {arg_count} provided"
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Assembler with label backpatching.
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct Label(usize);

struct Asm {
    insns: Vec<BpfInsn>,
    relocs: Vec<CompiledReloc>,
    labels: Vec<Option<usize>>,
    fixups: Vec<(usize, Label)>,
}

impl Asm {
    fn new() -> Self {
        Self {
            insns: Vec::new(),
            relocs: Vec::new(),
            labels: Vec::new(),
            fixups: Vec::new(),
        }
    }

    fn new_label(&mut self) -> Label {
        let id = self.labels.len();
        self.labels.push(None);
        Label(id)
    }

    fn bind(&mut self, label: Label) {
        self.labels[label.0] = Some(self.insns.len());
    }

    fn push(&mut self, insn: BpfInsn) -> usize {
        let idx = self.insns.len();
        self.insns.push(insn);
        idx
    }

    fn mov64_reg(&mut self, dst: u8, src: u8) {
        if dst != src {
            self.push(BpfInsn {
                code: BPF_ALU64 | BPF_MOV | BPF_X,
                dst,
                src,
                off: 0,
                imm: 0,
            });
        }
    }

    fn mov64_imm(&mut self, dst: u8, imm: i32) {
        self.push(BpfInsn {
            code: BPF_ALU64 | BPF_MOV | BPF_K,
            dst,
            src: 0,
            off: 0,
            imm,
        });
    }

    fn ld_imm64(&mut self, dst: u8, val: u64) -> usize {
        let idx = self.push(BpfInsn {
            code: BPF_LD | BPF_DW | BPF_IMM,
            dst,
            src: 0,
            off: 0,
            imm: (val as u32) as i32,
        });
        self.push(BpfInsn {
            code: 0,
            dst: 0,
            src: 0,
            off: 0,
            imm: ((val >> 32) as u32) as i32,
        });
        idx
    }

    fn load_i64(&mut self, dst: u8, val: i64) {
        if let Ok(imm32) = i32::try_from(val) {
            self.mov64_imm(dst, imm32);
        } else {
            self.ld_imm64(dst, val as u64);
        }
    }

    fn load_data_ptr(&mut self, dst: u8, off: u32) {
        let idx = self.ld_imm64(dst, off as u64);
        self.relocs.push(CompiledReloc::Data { insn_idx: idx });
    }

    fn load_rodata_ptr(&mut self, dst: u8, off: u32) {
        let idx = self.ld_imm64(dst, off as u64);
        self.relocs.push(CompiledReloc::Rodata { insn_idx: idx });
    }

    fn load_uprobe_sym_ptr(&mut self, dst: u8) {
        let idx = self.ld_imm64(dst, 0);
        self.relocs.push(CompiledReloc::UprobeSym { insn_idx: idx });
    }

    fn alu64_imm(&mut self, op: u8, dst: u8, imm: i32) {
        self.push(BpfInsn {
            code: BPF_ALU64 | op | BPF_K,
            dst,
            src: 0,
            off: 0,
            imm,
        });
    }

    fn alu64_reg(&mut self, op: u8, dst: u8, src: u8) {
        self.push(BpfInsn {
            code: BPF_ALU64 | op | BPF_X,
            dst,
            src,
            off: 0,
            imm: 0,
        });
    }

    fn ldx_dw(&mut self, dst: u8, base: u8, off: i16) -> usize {
        self.push(BpfInsn {
            code: BPF_LDX | BPF_DW | BPF_MEM,
            dst,
            src: base,
            off,
            imm: 0,
        })
    }

    fn stx_dw(&mut self, base: u8, off: i16, src: u8) {
        self.push(BpfInsn {
            code: BPF_STX | BPF_DW | BPF_MEM,
            dst: base,
            src,
            off,
            imm: 0,
        });
    }

    fn st_dw_imm(&mut self, base: u8, off: i16, imm: i32) {
        self.push(BpfInsn {
            code: BPF_ST | BPF_DW | BPF_MEM,
            dst: base,
            src: 0,
            off,
            imm,
        });
    }

    fn atomic_add_dw(&mut self, base: u8, off: i16, src: u8) {
        self.push(BpfInsn {
            code: BPF_STX | BPF_DW | BPF_ATOMIC,
            dst: base,
            src,
            off,
            imm: BPF_ADD as i32,
        });
    }

    fn call_helper(&mut self, helper_id: i32) {
        self.push(BpfInsn {
            code: BPF_JMP | BPF_CALL,
            dst: 0,
            src: 0,
            off: 0,
            imm: helper_id,
        });
    }

    fn call_kfunc(&mut self, symbol: &str) {
        let idx = self.push(BpfInsn {
            code: BPF_JMP | BPF_CALL,
            dst: 0,
            src: 2, // BPF_PSEUDO_KFUNC_CALL
            off: 0,
            imm: 0,
        });
        self.relocs.push(CompiledReloc::Kfunc {
            insn_idx: idx,
            symbol: symbol.to_string(),
        });
    }

    fn jmp(&mut self, target: Label) {
        let idx = self.push(BpfInsn {
            code: BPF_JMP | BPF_JA,
            dst: 0,
            src: 0,
            off: 0,
            imm: 0,
        });
        self.fixups.push((idx, target));
    }

    fn jmp_imm(&mut self, op: u8, dst: u8, imm: i32, target: Label) {
        let idx = self.push(BpfInsn {
            code: BPF_JMP | op | BPF_K,
            dst,
            src: 0,
            off: 0,
            imm,
        });
        self.fixups.push((idx, target));
    }

    fn jmp_reg(&mut self, op: u8, dst: u8, src: u8, target: Label) {
        let idx = self.push(BpfInsn {
            code: BPF_JMP | op | BPF_X,
            dst,
            src,
            off: 0,
            imm: 0,
        });
        self.fixups.push((idx, target));
    }

    fn exit(&mut self) {
        self.push(BpfInsn {
            code: BPF_JMP | BPF_EXIT,
            dst: 0,
            src: 0,
            off: 0,
            imm: 0,
        });
    }

    fn finish(mut self) -> Result<(Vec<BpfInsn>, Vec<CompiledReloc>)> {
        for (idx, label) in self.fixups {
            let target = self.labels[label.0]
                .ok_or_else(|| anyhow::anyhow!("internal eBPF codegen error: unbound label"))?;
            let delta = (target as isize) - ((idx as isize) + 1);
            let off = i16::try_from(delta)
                .map_err(|_| anyhow::anyhow!("eBPF jump target offset {delta} exceeds i16 range"))?;
            self.insns[idx].off = off;
        }
        Ok((self.insns, self.relocs))
    }
}

fn comm_words(name: &str) -> (u64, u64) {
    let mut buf = [0u8; 16];
    let bytes = name.as_bytes();
    buf[..bytes.len()].copy_from_slice(bytes);
    let lo = u64::from_le_bytes(buf[0..8].try_into().expect("8 bytes"));
    let hi = u64::from_le_bytes(buf[8..16].try_into().expect("8 bytes"));
    (lo, hi)
}

/// Emits the automatic `raw_tp/sched_process_exec` hook that records the TGID
/// of every tracked process in `.data` across restarts and clears it if that
/// TGID later `execve`s into a different executable.
fn emit_proc_tracker(layout: &Layout) -> Result<CompiledSection> {
    let mut a = Asm::new();
    let exit_lbl = a.new_label();

    // r7 = &.data[0]
    a.load_data_ptr(7, 0);

    // r6 = current tgid (pid_tgid >> 32)
    a.call_helper(BPF_FUNC_GET_CURRENT_PID_TGID);
    a.alu64_imm(BPF_RSH, 0, 32);
    a.mov64_reg(6, 0);

    // Zero comm[16] on stack, then call bpf_get_current_comm(fp - 16, 16).
    a.st_dw_imm(10, STACK_COMM_OFF, 0);
    a.st_dw_imm(10, STACK_COMM_OFF + 8, 0);
    a.mov64_reg(1, 10);
    a.alu64_imm(BPF_ADD, 1, STACK_COMM_OFF as i32);
    a.mov64_imm(2, 16);
    a.call_helper(BPF_FUNC_GET_CURRENT_COMM);
    a.jmp_imm(BPF_JNE, 0, 0, exit_lbl);

    // r8 = comm[0..8], r9 = comm[8..16]
    a.ldx_dw(8, 10, STACK_COMM_OFF);
    a.ldx_dw(9, 10, STACK_COMM_OFF + 8);

    for (proc_name, slot_off) in &layout.tracked_procs {
        let (lo, hi) = comm_words(proc_name);
        let mismatch_lbl = a.new_label();
        let next_lbl = a.new_label();

        a.ld_imm64(1, lo);
        a.jmp_reg(BPF_JNE, 8, 1, mismatch_lbl);
        a.ld_imm64(1, hi);
        a.jmp_reg(BPF_JNE, 9, 1, mismatch_lbl);

        // Matched: record tgid in .data slot.
        a.stx_dw(7, *slot_off, 6);
        a.jmp(next_lbl);

        // Did not match: if this tgid previously owned this slot, clear it.
        a.bind(mismatch_lbl);
        a.ldx_dw(1, 7, *slot_off);
        a.jmp_reg(BPF_JNE, 1, 6, next_lbl);
        a.st_dw_imm(7, *slot_off, 0);

        a.bind(next_lbl);
    }

    a.bind(exit_lbl);
    a.mov64_imm(0, 0);
    a.exit();

    let (insns, relocs) = a.finish()?;
    Ok(CompiledSection {
        section_name: "raw_tp/sched_process_exec".to_string(),
        func_name: "falsim_track_proc_exec".to_string(),
        insns,
        relocs,
    })
}

fn emit_hook(hook: &EbpfHook, index: usize, layout: &mut Layout) -> Result<CompiledSection> {
    let section_name = match &hook.attach {
        EbpfAttach::Fentry { func } => format!("fentry/{func}"),
        EbpfAttach::Fexit { func } => format!("fexit/{func}"),
        EbpfAttach::RawTp { name } => format!("raw_tp/{name}"),
        EbpfAttach::Uprobe { path, symbol } => format!("uprobe/{path}:{symbol}"),
        EbpfAttach::Uretprobe { path, symbol } => format!("uretprobe/{path}:{symbol}"),
    };
    let func_name = format!("falsim_hook_{index}");

    let mut a = Asm::new();
    let exit_lbl = a.new_label();

    // Save ctx in callee-saved r6.
    a.mov64_reg(6, 1);

    // Load writable .data map base into callee-saved r7 when used.
    if layout.data_size > 0 {
        a.load_data_ptr(7, 0);
    }

    if let Some(filter) = &hook.filter {
        emit_jump_if_false(&mut a, filter, exit_lbl, layout);
    }

    let default_probe = hook.attach.default_probe_name();
    let is_glob_uprobe = match &hook.attach {
        EbpfAttach::Uprobe { symbol, .. } | EbpfAttach::Uretprobe { symbol, .. } => {
            is_uprobe_glob(symbol)
        }
        _ => false,
    };
    emit_stmts(
        &mut a,
        &hook.ops,
        default_probe,
        is_glob_uprobe,
        exit_lbl,
        layout,
    );

    a.bind(exit_lbl);
    a.mov64_imm(0, 0);
    a.exit();

    let (insns, relocs) = a.finish()?;
    Ok(CompiledSection {
        section_name,
        func_name,
        insns,
        relocs,
    })
}

/// Evaluates `expr` into `r0`, preserving `r6` (ctx), `r7` (.data), and any
/// spill slots below `depth`.
fn emit_expr(a: &mut Asm, expr: &EbpfExpr, depth: usize, layout: &Layout) {
    match expr {
        EbpfExpr::Int { value } => a.load_i64(0, *value),
        EbpfExpr::Retval => {
            let idx = a.ldx_dw(0, 6, 0);
            a.relocs.push(CompiledReloc::FexitRetval { insn_idx: idx });
        }
        EbpfExpr::Arg { index } => {
            a.ldx_dw(0, 6, (*index as i16) * 8);
        }
        EbpfExpr::Counter { name } => {
            let off = layout.counter_offsets[name];
            a.ldx_dw(0, 7, off);
        }
        EbpfExpr::Pid => {
            a.call_helper(BPF_FUNC_GET_CURRENT_PID_TGID);
            a.alu64_imm(BPF_RSH, 0, 32);
        }
        EbpfExpr::Tid => {
            a.call_helper(BPF_FUNC_GET_CURRENT_PID_TGID);
            a.alu64_imm(BPF_LSH, 0, 32);
            a.alu64_imm(BPF_RSH, 0, 32);
        }
        EbpfExpr::Bin { op, lhs, rhs } => {
            let spill_off = STACK_SPILL_BASE_OFF - (depth as i16) * 8;
            emit_expr(a, lhs, depth + 1, layout);
            a.stx_dw(10, spill_off, 0);
            emit_expr(a, rhs, depth + 1, layout);
            a.mov64_reg(1, 0);
            a.ldx_dw(0, 10, spill_off);
            let bpf_op = match op {
                EbpfBinOp::Add => BPF_ADD,
                EbpfBinOp::Sub => BPF_SUB,
                EbpfBinOp::Mul => BPF_MUL,
                EbpfBinOp::BitAnd => BPF_AND,
                EbpfBinOp::BitOr => BPF_OR,
                EbpfBinOp::Shl => BPF_LSH,
                EbpfBinOp::Shr => BPF_RSH,
            };
            a.alu64_reg(bpf_op, 0, 1);
        }
    }
}

fn cmp_true_op(op: EbpfCmpOp) -> u8 {
    match op {
        EbpfCmpOp::Eq => BPF_JEQ,
        EbpfCmpOp::Ne => BPF_JNE,
        EbpfCmpOp::Lt => BPF_JSLT,
        EbpfCmpOp::Le => BPF_JSLE,
        EbpfCmpOp::Gt => BPF_JSGT,
        EbpfCmpOp::Ge => BPF_JSGE,
    }
}

fn cmp_false_op(op: EbpfCmpOp) -> u8 {
    match op {
        EbpfCmpOp::Eq => BPF_JNE,
        EbpfCmpOp::Ne => BPF_JEQ,
        EbpfCmpOp::Lt => BPF_JSGE,
        EbpfCmpOp::Le => BPF_JSGT,
        EbpfCmpOp::Gt => BPF_JSLE,
        EbpfCmpOp::Ge => BPF_JSLT,
    }
}

/// Emits a check that current thread `comm == name`, jumping to `on_false` if not equal.
fn emit_comm_eq_jump_if_false(a: &mut Asm, name: &str, on_false: Label) {
    let (lo, hi) = comm_words(name);
    a.st_dw_imm(10, STACK_COMM_OFF, 0);
    a.st_dw_imm(10, STACK_COMM_OFF + 8, 0);
    a.mov64_reg(1, 10);
    a.alu64_imm(BPF_ADD, 1, STACK_COMM_OFF as i32);
    a.mov64_imm(2, 16);
    a.call_helper(BPF_FUNC_GET_CURRENT_COMM);
    a.jmp_imm(BPF_JNE, 0, 0, on_false);
    a.ldx_dw(1, 10, STACK_COMM_OFF);
    a.ld_imm64(2, lo);
    a.jmp_reg(BPF_JNE, 1, 2, on_false);
    a.ldx_dw(1, 10, STACK_COMM_OFF + 8);
    a.ld_imm64(2, hi);
    a.jmp_reg(BPF_JNE, 1, 2, on_false);
}

fn emit_jump_if_false(a: &mut Asm, cond: &EbpfCond, on_false: Label, layout: &Layout) {
    match cond {
        EbpfCond::True => {}
        EbpfCond::False => a.jmp(on_false),
        EbpfCond::CommEq { name } => emit_comm_eq_jump_if_false(a, name, on_false),
        EbpfCond::CommNe { name } => {
            let cont = a.new_label();
            emit_comm_eq_jump_if_false(a, name, cont);
            a.jmp(on_false);
            a.bind(cont);
        }
        EbpfCond::ProcEq { name } => {
            let slot_off = layout.proc_offsets[name];
            let matched = a.new_label();
            let check_comm = a.new_label();

            // Fast path: current tgid matches tracked tgid from sched_process_exec.
            a.ldx_dw(1, 7, slot_off);
            a.jmp_imm(BPF_JEQ, 1, 0, check_comm);
            a.call_helper(BPF_FUNC_GET_CURRENT_PID_TGID);
            a.alu64_imm(BPF_RSH, 0, 32);
            a.ldx_dw(1, 7, slot_off);
            a.jmp_reg(BPF_JEQ, 0, 1, matched);

            // Fallback: check current comm directly.
            a.bind(check_comm);
            emit_comm_eq_jump_if_false(a, name, on_false);
            a.bind(matched);
        }
        EbpfCond::ProcNe { name } => {
            emit_jump_if_true(a, &EbpfCond::ProcEq { name: name.clone() }, on_false, layout);
        }
        EbpfCond::Cmp { op, lhs, rhs } => {
            let spill_off = STACK_SPILL_BASE_OFF;
            emit_expr(a, lhs, 1, layout);
            a.stx_dw(10, spill_off, 0);
            emit_expr(a, rhs, 1, layout);
            a.mov64_reg(1, 0);
            a.ldx_dw(0, 10, spill_off);
            a.jmp_reg(cmp_false_op(*op), 0, 1, on_false);
        }
        EbpfCond::And { conds } => {
            for c in conds {
                emit_jump_if_false(a, c, on_false, layout);
            }
        }
        EbpfCond::Or { conds } => {
            if conds.is_empty() {
                a.jmp(on_false);
                return;
            }
            let matched = a.new_label();
            for (i, c) in conds.iter().enumerate() {
                if i + 1 == conds.len() {
                    emit_jump_if_false(a, c, on_false, layout);
                } else {
                    emit_jump_if_true(a, c, matched, layout);
                }
            }
            a.bind(matched);
        }
        EbpfCond::Not { cond } => {
            emit_jump_if_true(a, cond, on_false, layout);
        }
    }
}

fn emit_jump_if_true(a: &mut Asm, cond: &EbpfCond, on_true: Label, layout: &Layout) {
    match cond {
        EbpfCond::True => a.jmp(on_true),
        EbpfCond::False => {}
        EbpfCond::Cmp { op, lhs, rhs } => {
            let spill_off = STACK_SPILL_BASE_OFF;
            emit_expr(a, lhs, 1, layout);
            a.stx_dw(10, spill_off, 0);
            emit_expr(a, rhs, 1, layout);
            a.mov64_reg(1, 0);
            a.ldx_dw(0, 10, spill_off);
            a.jmp_reg(cmp_true_op(*op), 0, 1, on_true);
        }
        EbpfCond::Or { conds } => {
            for c in conds {
                emit_jump_if_true(a, c, on_true, layout);
            }
        }
        EbpfCond::Not { cond } => {
            emit_jump_if_false(a, cond, on_true, layout);
        }
        _ => {
            let fallthrough = a.new_label();
            emit_jump_if_false(a, cond, fallthrough, layout);
            a.jmp(on_true);
            a.bind(fallthrough);
        }
    }
}

fn emit_stmts(
    a: &mut Asm,
    stmts: &[EbpfStmt],
    default_probe: &str,
    is_glob_uprobe: bool,
    exit_lbl: Label,
    layout: &mut Layout,
) {
    for stmt in stmts {
        match stmt {
            EbpfStmt::Probe { name } => {
                if is_glob_uprobe && (name.is_empty() || name == default_probe) {
                    a.load_uprobe_sym_ptr(1);
                    a.call_kfunc("bpf_falsim_probe");
                } else {
                    let effective = if name.is_empty() { default_probe } else { name };
                    let off = layout.intern_str(effective);
                    a.load_rodata_ptr(1, off);
                    a.call_kfunc("bpf_falsim_probe");
                }
            }
            EbpfStmt::ProbeMax { name, value } => {
                emit_expr(a, value, 0, layout);
                a.mov64_reg(2, 0);
                let off = layout.intern_str(name);
                a.load_rodata_ptr(1, off);
                a.call_kfunc("bpf_falsim_probe_max");
            }
            EbpfStmt::StateSet { slot, value } => {
                emit_expr(a, value, 0, layout);
                a.mov64_reg(2, 0);
                a.mov64_imm(1, *slot as i32);
                a.call_kfunc("bpf_falsim_state_set");
            }
            EbpfStmt::StateClear { slot } => {
                a.mov64_imm(1, *slot as i32);
                a.call_kfunc("bpf_falsim_state_clear");
            }
            EbpfStmt::Fail { id, msg, args } => {
                let id_off = layout.intern_str(id);
                if args.is_empty() {
                    let msg_off = layout.intern_str(msg);
                    a.load_rodata_ptr(1, id_off);
                    a.load_rodata_ptr(2, msg_off);
                    a.call_kfunc("bpf_falsim_fail");
                } else {
                    for (i, arg) in args.iter().enumerate() {
                        emit_expr(a, arg, 0, layout);
                        a.stx_dw(10, STACK_SNPRINTF_ARGS_OFF + (i as i16) * 8, 0);
                    }
                    let fmt_off = layout.intern_str(msg);
                    // bpf_snprintf(fp - 176, 160, fmt, fp - 272, args.len() * 8)
                    a.mov64_reg(1, 10);
                    a.alu64_imm(BPF_ADD, 1, STACK_FAIL_MSG_OFF as i32);
                    a.mov64_imm(2, FAIL_MSG_BUF_LEN);
                    a.load_rodata_ptr(3, fmt_off);
                    a.mov64_reg(4, 10);
                    a.alu64_imm(BPF_ADD, 4, STACK_SNPRINTF_ARGS_OFF as i32);
                    a.mov64_imm(5, (args.len() * 8) as i32);
                    a.call_helper(BPF_FUNC_SNPRINTF);

                    // bpf_falsim_fail_buf(id, fp - 176, 160)
                    a.load_rodata_ptr(1, id_off);
                    a.mov64_reg(2, 10);
                    a.alu64_imm(BPF_ADD, 2, STACK_FAIL_MSG_OFF as i32);
                    a.mov64_imm(3, FAIL_MSG_BUF_LEN);
                    a.call_kfunc("bpf_falsim_fail_buf");
                }
            }
            EbpfStmt::Point => {
                a.call_kfunc("bpf_falsim_point");
            }
            EbpfStmt::Inc { counter, delta } => {
                let off = layout.counter_offsets[counter];
                a.load_i64(1, *delta);
                a.atomic_add_dw(7, off, 1);
            }
            EbpfStmt::Dec { counter, delta } => {
                let off = layout.counter_offsets[counter];
                a.load_i64(1, delta.wrapping_neg());
                a.atomic_add_dw(7, off, 1);
            }
            EbpfStmt::DecSaturating { counter } => {
                let off = layout.counter_offsets[counter];
                let skip = a.new_label();
                a.ldx_dw(0, 7, off);
                a.jmp_imm(BPF_JSLE, 0, 0, skip);
                a.alu64_imm(BPF_SUB, 0, 1);
                a.stx_dw(7, off, 0);
                a.bind(skip);
            }
            EbpfStmt::Set { counter, value } => {
                let off = layout.counter_offsets[counter];
                emit_expr(a, value, 0, layout);
                a.stx_dw(7, off, 0);
            }
            EbpfStmt::When {
                cond,
                then_ops,
                else_ops,
            } => {
                if else_ops.is_empty() {
                    let after = a.new_label();
                    emit_jump_if_false(a, cond, after, layout);
                    emit_stmts(a, then_ops, default_probe, is_glob_uprobe, exit_lbl, layout);
                    a.bind(after);
                } else {
                    let else_lbl = a.new_label();
                    let after = a.new_label();
                    emit_jump_if_false(a, cond, else_lbl, layout);
                    emit_stmts(a, then_ops, default_probe, is_glob_uprobe, exit_lbl, layout);
                    a.jmp(after);
                    a.bind(else_lbl);
                    emit_stmts(a, else_ops, default_probe, is_glob_uprobe, exit_lbl, layout);
                    a.bind(after);
                }
            }
            EbpfStmt::Return => {
                a.jmp(exit_lbl);
            }
        }
    }
}
