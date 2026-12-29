//! Exhaustive AArch64 GPR operand classifier for transparent virtualization of
//! reserved hardware registers (`x18` = branch budget, `x15` = per-thread TLS).

/// Access mode for a 5-bit register field in an AArch64 instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum GprMode {
    None = 0,
    Read = 1,
    Write = 2,
    ReadWrite = 3,
    /// Even register + next register read-only (`CASP` `Rt`/`Rt+1`).
    ReadPair = 4,
    /// Even register + next register read-write (`CASP` `Rs`/`Rs+1`).
    ReadWritePair = 5,
}

impl GprMode {
    #[inline]
    pub const fn is_read(self) -> bool {
        matches!(self, Self::Read | Self::ReadWrite | Self::ReadPair | Self::ReadWritePair)
    }

    #[inline]
    pub const fn is_write(self) -> bool {
        matches!(self, Self::Write | Self::ReadWrite | Self::ReadWritePair)
    }

    #[inline]
    pub const fn is_pair(self) -> bool {
        matches!(self, Self::ReadPair | Self::ReadWritePair)
    }
}

/// Decoded GPR operand roles for the four fixed AArch64 5-bit register fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GprInfo {
    /// `bits[4:0]` (`Rd` / `Rt`)
    pub rd: GprMode,
    /// `bits[9:5]` (`Rn`)
    pub rn: GprMode,
    /// `bits[14:10]` (`Ra` / `Rt2`)
    pub ra: GprMode,
    /// `bits[20:16]` (`Rm` / `Rs`)
    pub rm: GprMode,
    /// True if `Rd == 31` denotes `SP` rather than `XZR`.
    pub rd_is_sp: bool,
    /// True if `Rn == 31` denotes `SP` rather than `XZR`.
    pub rn_is_sp: bool,
}

impl GprInfo {
    const EMPTY: Self = Self {
        rd: GprMode::None,
        rn: GprMode::None,
        ra: GprMode::None,
        rm: GprMode::None,
        rd_is_sp: false,
        rn_is_sp: false,
    };
}

/// Summary of how an instruction touches the reserved hardware registers `x18`/`x15`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReservedUsage {
    pub reads_18: bool,
    pub writes_18: bool,
    pub reads_15: bool,
    pub writes_15: bool,
    /// Bitmask of all GPR numbers (`0..30`) referenced by this instruction.
    pub used_mask: u32,
}

impl ReservedUsage {
    #[inline]
    pub const fn touches_any(self) -> bool {
        self.reads_18 || self.writes_18 || self.reads_15 || self.writes_15
    }
}

/// Classify which GPR fields an AArch64 instruction reads and/or writes.
pub const fn classify_gpr(insn: u32) -> GprInfo {
    let mut g = GprInfo::EMPTY;
    let op0 = (insn >> 25) & 0xF;

    // 1. Data Processing -- Immediate: op0 = 100x.
    if (op0 & 0xE) == 0x8 {
        let op1 = (insn >> 23) & 0x7;
        match op1 {
            0 | 1 => {
                // ADR / ADRP
                g.rd = GprMode::Write;
            }
            2 | 3 => {
                // ADD / ADDS / SUB / SUBS (imm) and ADDG / SUBG
                let s = ((insn >> 29) & 1) != 0;
                g.rd = GprMode::Write;
                g.rn = GprMode::Read;
                g.rn_is_sp = true;
                g.rd_is_sp = !s;
            }
            4 => {
                // Logical (imm): AND / ORR / EOR / ANDS
                let opc = (insn >> 29) & 3;
                g.rd = GprMode::Write;
                g.rn = GprMode::Read;
                g.rd_is_sp = opc != 3;
            }
            5 => {
                // Move wide (imm): MOVN / MOVZ / MOVK (MOVK preserves other bits -> RW!)
                let opc = (insn >> 29) & 3;
                g.rd = if opc == 3 { GprMode::ReadWrite } else { GprMode::Write };
            }
            6 => {
                // Bitfield: SBFM / BFM / UBFM (BFM reads & writes Rd!)
                let opc = (insn >> 29) & 3;
                g.rd = if opc == 1 { GprMode::ReadWrite } else { GprMode::Write };
                g.rn = GprMode::Read;
            }
            _ => {
                // Extract: EXTR
                g.rd = GprMode::Write;
                g.rn = GprMode::Read;
                g.rm = GprMode::Read;
            }
        }
        return g;
    }

    // 2. Branches, Exception Generation, System: op0 = 101x.
    if (op0 & 0xE) == 0xA {
        if (insn & 0xFFF0_0000) == 0xD510_0000 {
            // MSR (register)
            g.rd = GprMode::Read;
        } else if (insn & 0xFFF0_0000) == 0xD530_0000 {
            // MRS
            g.rd = GprMode::Write;
        } else if (insn & 0xFFF8_0000) == 0xD508_0000 {
            // SYS (DC CVAU, DC ZVA, IC IVAU, etc.)
            g.rd = GprMode::Read;
        } else if (insn & 0xFFF8_0000) == 0xD528_0000 {
            // SYSL
            g.rd = GprMode::Write;
        } else if (insn & 0x7E00_0000) == 0x3400_0000 || (insn & 0x7E00_0000) == 0x3600_0000 {
            // CBZ / CBNZ / TBZ / TBNZ
            g.rd = GprMode::Read;
        } else if (insn & 0xFE00_0000) == 0xD600_0000 {
            // Unconditional branch (register): BR / BLR / RET / PAC variants
            let opc = (insn >> 21) & 0xF;
            if opc <= 2 || opc == 8 || opc == 9 {
                g.rn = GprMode::Read;
                if opc == 8 || opc == 9 {
                    g.rd = GprMode::Read;
                    g.rd_is_sp = true;
                }
            }
        }
        return g;
    }

    // 3. Loads and Stores: op0 = x1x0.
    if (op0 & 0x5) == 0x4 {
        let op_hi = (insn >> 28) & 0xF;
        let v = ((insn >> 26) & 1) != 0;

        // 3a. Advanced SIMD load/store structures (LD1..LD4 / ST1..ST4).
        if (insn & 0xBF00_0000) == 0x0C00_0000 || (insn & 0xBF00_0000) == 0x0D00_0000 {
            let post_idx = ((insn >> 23) & 1) != 0;
            g.rn = if post_idx { GprMode::ReadWrite } else { GprMode::Read };
            g.rn_is_sp = true;
            if post_idx && ((insn >> 16) & 31) != 31 {
                g.rm = GprMode::Read;
            }
            return g;
        }

        // 3b. Load/store exclusive, CAS, CASP, LDAR, STLR, LDAPR.
        if (insn & 0x3F00_0000) == 0x0800_0000 {
            g.rn = GprMode::Read;
            g.rn_is_sp = true;
            if (insn & 0xBFA0_7C00) == 0x0820_7C00 {
                // CASP / CASPA / CASPL / CASPAL (L = bit 22, o0 = bit 15)
                g.rm = GprMode::ReadWritePair;
                g.rd = GprMode::ReadPair;
                return g;
            }
            if (insn & 0x3FA0_7C00) == 0x08A0_7C00 {
                // CAS
                g.rm = GprMode::ReadWrite;
                g.rd = GprMode::Read;
                return g;
            }
            let o2 = ((insn >> 23) & 1) != 0;
            let l = ((insn >> 22) & 1) != 0;
            let o1 = ((insn >> 21) & 1) != 0;
            if l {
                g.rd = GprMode::Write;
                if o1 {
                    g.ra = GprMode::Write; // LDXP / LDAXP
                }
            } else {
                g.rd = GprMode::Read;
                if !o2 {
                    g.rm = GprMode::Write; // STXR / STLXR / STXP / STLXP status
                }
                if o1 {
                    g.ra = GprMode::Read; // STXP / STLXP
                }
            }
            return g;
        }

        // 3c. Load register (literal).
        if (insn & 0x3B00_0000) == 0x1800_0000 {
            let opc = (insn >> 30) & 3;
            if !v && opc != 3 {
                g.rd = GprMode::Write;
            }
            return g;
        }

        // 3d. Load/store register pair (LDP / STP / LDNP / STNP / LDPSW).
        if (insn & 0x3A00_0000) == 0x2800_0000 {
            let mode = (insn >> 23) & 3;
            let l = ((insn >> 22) & 1) != 0;
            g.rn = if mode == 1 || mode == 3 { GprMode::ReadWrite } else { GprMode::Read };
            g.rn_is_sp = true;
            if !v {
                let m = if l { GprMode::Write } else { GprMode::Read };
                g.rd = m;
                g.ra = m;
            }
            return g;
        }

        // 3e. Load/store single register, LSE atomics, PAC LDRAA/LDRAB.
        if (op_hi & 0x3) == 0x3 && ((insn >> 25) & 1) == 0 {
            let bit24 = ((insn >> 24) & 1) != 0;
            let opc = (insn >> 22) & 3;
            let size = (insn >> 30) & 3;
            g.rn = GprMode::Read;
            g.rn_is_sp = true;

            if bit24 {
                if !v && !(size == 3 && opc == 2) {
                    g.rd = if opc == 0 { GprMode::Read } else { GprMode::Write };
                }
                return g;
            }

            let bit21 = ((insn >> 21) & 1) != 0;
            let op2_low = (insn >> 10) & 3;
            if !bit21 {
                if op2_low == 1 || op2_low == 3 {
                    g.rn = GprMode::ReadWrite;
                }
                if !v && !(size == 3 && opc == 2 && op2_low == 0) {
                    g.rd = if opc == 0 { GprMode::Read } else { GprMode::Write };
                }
                return g;
            }

            if op2_low == 2 {
                // Register offset [Xn, Rm, extend]
                g.rm = GprMode::Read;
                if !v && !(size == 3 && opc == 2) {
                    g.rd = if opc == 0 { GprMode::Read } else { GprMode::Write };
                }
            } else if !v && op2_low == 0 {
                // LSE atomics (LDADD, LDCLR, LDEOR, LDSET, SWP, etc.)
                g.rm = GprMode::Read;
                g.rd = GprMode::Write;
            } else if !v && (op2_low == 1 || op2_low == 3) {
                // PAC load (LDRAA / LDRAB)
                let w = ((insn >> 11) & 1) != 0;
                g.rn = if w { GprMode::ReadWrite } else { GprMode::Read };
                g.rd = GprMode::Write;
            }
            return g;
        }

        // 3f. LDAPR (unscaled, ARMv8.4).
        if (insn & 0x3FE0_0C00) == 0x1940_0000 {
            g.rn = GprMode::Read;
            g.rn_is_sp = true;
            g.rd = GprMode::Write;
            return g;
        }
        return g;
    }

    // 4. Data Processing -- Register: op0 = x101.
    if (op0 & 0x7) == 0x5 {
        if (insn & 0x1F00_0000) == 0x0A00_0000 || (insn & 0x1F20_0000) == 0x0B00_0000 {
            g.rd = GprMode::Write;
            g.rn = GprMode::Read;
            g.rm = GprMode::Read;
        } else if (insn & 0x1F20_0000) == 0x0B20_0000 {
            let s = ((insn >> 29) & 1) != 0;
            g.rd = GprMode::Write;
            g.rn = GprMode::Read;
            g.rm = GprMode::Read;
            g.rn_is_sp = true;
            g.rd_is_sp = !s;
        } else if (insn & 0x1FE0_FC00) == 0x1A00_0000
            || (insn & 0x1FE0_0800) == 0x1A80_0000
            || (insn & 0x5FE0_0000) == 0x1AC0_0000
        {
            g.rd = GprMode::Write;
            g.rn = GprMode::Read;
            g.rm = GprMode::Read;
        } else if (insn & 0x1FE0_0C10) == 0x1A40_0000 {
            // CCMP / CCMN (register)
            g.rn = GprMode::Read;
            g.rm = GprMode::Read;
        } else if (insn & 0x1FE0_0C10) == 0x1A40_0800 {
            // CCMP / CCMN (immediate)
            g.rn = GprMode::Read;
        } else if (insn & 0x5FE0_0000) == 0x5AC0_0000 {
            // Data-processing 1-source (RBIT/REV/CLZ/CLS/PAC/AUT/XPAC)
            let opcode2 = (insn >> 16) & 0x1F;
            if opcode2 == 1 {
                let op = (insn >> 10) & 0x3F;
                g.rd = GprMode::ReadWrite;
                if op < 0x8 {
                    g.rn = GprMode::Read;
                    g.rn_is_sp = true;
                }
            } else {
                g.rd = GprMode::Write;
                g.rn = GprMode::Read;
            }
        } else if (insn & 0x1F00_0000) == 0x1B00_0000 {
            // Data-processing 3-source (MADD/MSUB/SMADDL/UMADDL/etc.)
            g.rd = GprMode::Write;
            g.rn = GprMode::Read;
            g.rm = GprMode::Read;
            g.ra = GprMode::Read;
        } else if (insn & 0xFFE0_7C10) == 0xBA00_0000 || (insn & 0xFFE0_FC10) == 0x3A00_0800 {
            // RMIF / SETF8 / SETF16
            g.rn = GprMode::Read;
        }
        return g;
    }

    // 5. Scalar FP and Advanced SIMD: op0 = x111.
    if (op0 & 0x7) == 0x7 {
        if (insn & 0x5F20_FC00) == 0x1E20_0000 {
            let opcode = (insn >> 16) & 0x7;
            let rmode = (insn >> 19) & 0x3;
            if opcode == 2 || opcode == 3 || (opcode == 7 && (rmode == 0 || rmode == 1)) {
                g.rn = GprMode::Read;
            } else {
                g.rd = GprMode::Write;
            }
            return g;
        }
        if (insn & 0x5F20_0000) == 0x1E00_0000 {
            let opcode = (insn >> 16) & 0x7;
            if opcode == 2 || opcode == 3 {
                g.rn = GprMode::Read;
            } else if opcode == 0 || opcode == 1 {
                g.rd = GprMode::Write;
            }
            return g;
        }
        if (insn & 0xBF20_FC00) == 0x0E00_0C00 || (insn & 0xFFE0_FC00) == 0x4E00_1C00 {
            // DUP (general) / INS (general)
            g.rn = GprMode::Read;
            return g;
        }
        if (insn & 0xBF20_FC00) == 0x0E00_2C00 || (insn & 0xBF20_FC00) == 0x0E00_3C00 {
            // SMOV / UMOV
            g.rd = GprMode::Write;
            return g;
        }
    }

    g
}

const fn record_reg(reg: u32, mode: GprMode, u: &mut ReservedUsage) {
    if matches!(mode, GprMode::None) || reg >= 31 {
        return;
    }
    let is_r = mode.is_read();
    let is_w = mode.is_write();
    u.used_mask |= 1u32 << reg;
    if reg == 18 {
        u.reads_18 |= is_r;
        u.writes_18 |= is_w;
    } else if reg == 15 {
        u.reads_15 |= is_r;
        u.writes_15 |= is_w;
    }
    if mode.is_pair() && reg + 1 < 31 {
        let reg2 = reg + 1;
        u.used_mask |= 1u32 << reg2;
        if reg2 == 18 {
            u.reads_18 |= is_r;
            u.writes_18 |= is_w;
        } else if reg2 == 15 {
            u.reads_15 |= is_r;
            u.writes_15 |= is_w;
        }
    }
}

/// Fast pre-filter: returns `false` if none of the four fixed 5-bit register fields
/// (`Rd`, `Rn`, `Ra`, `Rm`) equals `15` or `18` and the instruction is not a `CASP`
/// pair instruction that could touch `(14, 15)`.
#[inline]
pub const fn may_touch_15_or_18(insn: u32) -> bool {
    let r0 = insn & 31;
    let r1 = (insn >> 5) & 31;
    let r2 = (insn >> 10) & 31;
    let r3 = (insn >> 16) & 31;
    r0 == 15
        || r0 == 18
        || r1 == 15
        || r1 == 18
        || r2 == 15
        || r2 == 18
        || r3 == 15
        || r3 == 18
        || (insn & 0xBFA0_7C00) == 0x0820_7C00
}

/// Inspect whether `insn` reads/writes reserved registers `x18`/`x15`.
pub const fn reserved_usage(insn: u32, info: &GprInfo) -> ReservedUsage {
    let mut u = ReservedUsage {
        reads_18: false,
        writes_18: false,
        reads_15: false,
        writes_15: false,
        used_mask: 0,
    };
    record_reg(insn & 31, info.rd, &mut u);
    record_reg((insn >> 5) & 31, info.rn, &mut u);
    record_reg((insn >> 10) & 31, info.ra, &mut u);
    record_reg((insn >> 16) & 31, info.rm, &mut u);
    u
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_all_major_aarch64_groups() {
        let cases: &[(&str, u32, bool, bool, bool, bool)] = &[
            // ADD x18, x15, #1
            ("add_imm_x18_x15", 0x9100_05F2, false, true, true, false),
            // MOVK x15, #0x1234, lsl #16
            ("movk_x15", 0xF2A2_468F, false, false, true, true),
            // MOVZ x15, #0x1234
            ("movz_x15", 0xD282_468F, false, false, false, true),
            // BFM x18, x0, #0, #7
            ("bfm_x18", 0xB340_1C12, true, true, false, false),
            // UBFM x18, x0, #0, #7
            ("ubfm_x18", 0xD340_1C12, false, true, false, false),
            // STP x18, x15, [sp, #-16]!
            ("stp_x18_x15_sp", 0xA9BF_3FF2, true, false, true, false),
            // LDP x18, x15, [sp], #16
            ("ldp_x18_x15_sp", 0xA8C1_3FF2, false, true, false, true),
            // LDP x18, x15, [x15]
            ("ldp_x18_x15_from_x15", 0xA940_3DF2, false, true, true, true),
            // LDR x0, [x15], #8
            ("ldr_post_x15", 0xF840_85E0, false, false, true, true),
            // STR x18, [x15, #16]
            ("str_x18_at_x15", 0xF900_09F2, true, false, true, false),
            // LDR q18, [x0] (SIMD reg 18 is not GPR 18)
            ("ldr_q18_not_gpr", 0x3DC0_0012, false, false, false, false),
            // LDR q15, [x15]
            ("ldr_q15_at_x15", 0x3DC0_01EF, false, false, true, false),
            // MADD x0, x1, x2, x18 (Ra = 18)
            ("madd_ra_x18", 0x9B02_4820, true, false, false, false),
            // CSEL x15, x18, x0, eq
            ("csel_x15_x18", 0x9A80_024F, true, false, false, true),
            // FMOV d0, x18
            ("fmov_d0_x18", 0x9E67_0240, true, false, false, false),
            // FMOV x15, d0
            ("fmov_x15_d0", 0x9E66_000F, false, false, false, true),
            // UMOV x18, v0.d[0]
            ("umov_x18_v0", 0x4E08_3C12, false, true, false, false),
            // INS v0.d[0], x15
            ("ins_v0_x15", 0x4E08_1DE0, false, false, true, false),
            // FADD d18, d15, d0 (pure FP)
            ("fadd_fp_only", 0x1E60_29F2, false, false, false, false),
            // CASP x18, x19, x0, x1, [x2]
            ("casp_18_19", 0x4832_7C40, true, true, false, false),
            // CASP x14, x15, x0, x1, [x2]
            ("casp_14_15", 0x482E_7C40, false, false, true, true),
            // LDADD x18, x15, [x0]
            ("ldadd_x18_x15", 0xF832_000F, true, false, false, true),
        ];

        for &(name, insn, r18, w18, r15, w15) in cases {
            let info = classify_gpr(insn);
            let u = reserved_usage(insn, &info);
            if u.touches_any() {
                assert!(may_touch_15_or_18(insn), "fast pre-filter missed {name} (0x{insn:08x})");
            }
            assert_eq!(
                (u.reads_18, u.writes_18, u.reads_15, u.writes_15),
                (r18, w18, r15, w15),
                "mismatch for {name} (0x{insn:08x}): info={info:?}"
            );
        }
        // CASP / CASPA / CASPL / CASPAL x14, x15, x18, x19, [x0]
        for (l_bit, o0_bit) in [(0u32, 0u32), (1, 0), (0, 1), (1, 1)] {
            let casp = 0x4820_7C00 | (l_bit << 22) | (14 << 16) | (o0_bit << 15) | 18;
            assert!(may_touch_15_or_18(casp));
            let info = classify_gpr(casp);
            assert_eq!(info.rm, GprMode::ReadWritePair);
            assert_eq!(info.rd, GprMode::ReadPair);
            let u = reserved_usage(casp, &info);
            assert!(u.reads_15 && u.writes_15 && u.reads_18 && !u.writes_18);
        }
    }
}
