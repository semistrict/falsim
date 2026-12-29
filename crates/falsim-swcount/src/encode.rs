//! AArch64 instruction encoders and branch-patching helpers.

/// 4-way set-associative indirect branch cache:
/// 4096 cache-line-aligned buckets x 4 entries x 16 bytes = 256 KiB.
pub const SWC_IND_BITS: u32 = 12;
pub const SWC_IND_BUCKETS: usize = 1 << SWC_IND_BITS;
pub const SWC_IND_WAYS: usize = 4;
pub const SWC_IND_STRIDE_LSL: u32 = 4;
pub const SWC_IND_SIZE: usize = SWC_IND_BUCKETS * SWC_IND_WAYS;
pub const SWC_IND_MASK: u64 = (SWC_IND_BUCKETS as u64) - 1;

/// Per-thread shadow Return Address Stack: 256 entries x 16 bytes = 4096 bytes.
pub const SWC_RAS_BYTES: usize = 4096;
pub const SWC_RAS_BITS: u32 = 12;

#[inline]
pub const fn sext(val: u64, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((val << shift) as i64) >> shift
}

#[inline]
pub const fn nop() -> u32 {
    0xD503_201F
}

#[inline]
pub const fn b(byte_off: i64) -> u32 {
    let imm26 = byte_off >> 2;
    0x1400_0000 | ((imm26 as u32) & 0x03FF_FFFF)
}

#[inline]
pub const fn bl(byte_off: i64) -> u32 {
    let imm26 = byte_off >> 2;
    0x9400_0000 | ((imm26 as u32) & 0x03FF_FFFF)
}

#[inline]
pub const fn br(rn: u32) -> u32 {
    0xD61F_0000 | ((rn & 31) << 5)
}

#[inline]
pub const fn ret_reg(rn: u32) -> u32 {
    0xD65F_0000 | ((rn & 31) << 5)
}

#[inline]
pub const fn add_imm(rd: u32, rn: u32, imm12: u32) -> u32 {
    0x9100_0000 | ((imm12 & 0xFFF) << 10) | ((rn & 31) << 5) | (rd & 31)
}

/// `ADD Xd, Xn, #(imm12 << 12)` (e.g. `add x17, x28, #4096`).
#[inline]
pub const fn add_imm_lsl12(rd: u32, rn: u32, imm12: u32) -> u32 {
    0x9140_0000 | ((imm12 & 0xFFF) << 10) | ((rn & 31) << 5) | (rd & 31)
}

#[inline]
pub const fn sub_imm(rd: u32, rn: u32, imm12: u32) -> u32 {
    0xD100_0000 | ((imm12 & 0xFFF) << 10) | ((rn & 31) << 5) | (rd & 31)
}

/// `BFXIL Xd, Xn, #0, #width` (copies low `width` bits of `Xn` into `Xd`).
#[inline]
pub const fn bfxil_low(rd: u32, rn: u32, width: u32) -> u32 {
    // 64-bit BFM: sf=1, opc=01, 100110, N=1, immr=0, imms=width-1
    0xB340_0000 | (((width - 1) & 63) << 10) | ((rn & 31) << 5) | (rd & 31)
}

/// `UBFX Xd, Xn, #lsb, #width` (unsigned bitfield extract).
#[inline]
pub const fn ubfx(rd: u32, rn: u32, lsb: u32, width: u32) -> u32 {
    0xD340_0000 | ((lsb & 63) << 16) | (((lsb + width - 1) & 63) << 10) | ((rn & 31) << 5) | (rd & 31)
}

/// `LDRB Wt, [Xn, Xm]` (register-offset zero-extending byte load).
#[inline]
pub const fn ldrb_reg(rt: u32, rn: u32, rm: u32) -> u32 {
    0x3860_6800 | ((rm & 31) << 16) | ((rn & 31) << 5) | (rt & 31)
}

/// `CBNZ Wt, #byte_off` (32-bit compare-and-branch-if-nonzero).
#[inline]
pub const fn cbnz_w(rt: u32, byte_off: i64) -> u32 {
    let imm19 = byte_off >> 2;
    0x3500_0000 | (((imm19 as u32) & 0x7_FFFF) << 5) | (rt & 31)
}

/// `IC IVAU, Xt`.
#[inline]
pub const fn ic_ivau(rt: u32) -> u32 {
    0xD50B_7520 | (rt & 31)
}

/// `TBNZ Rt, #bit, #byte_off` (test bit and branch if nonzero).
#[inline]
pub const fn tbnz(rt: u32, bit: u32, byte_off: i64) -> u32 {
    let imm14 = byte_off >> 2;
    let b5 = (bit >> 5) & 1;
    let b40 = bit & 0x1F;
    0x3700_0000 | (b5 << 31) | (b40 << 19) | (((imm14 as u32) & 0x3FFF) << 5) | (rt & 31)
}

#[inline]
pub const fn cbz(rt: u32, byte_off: i64) -> u32 {
    let imm19 = byte_off >> 2;
    0xB400_0000 | (((imm19 as u32) & 0x7_FFFF) << 5) | (rt & 31)
}

#[inline]
pub const fn cbnz(rt: u32, byte_off: i64) -> u32 {
    let imm19 = byte_off >> 2;
    0xB500_0000 | (((imm19 as u32) & 0x7_FFFF) << 5) | (rt & 31)
}

#[inline]
pub const fn ldr_uoff(rt: u32, rn: u32, byte_off: usize) -> u32 {
    0xF940_0000 | ((((byte_off >> 3) as u32) & 0xFFF) << 10) | ((rn & 31) << 5) | (rt & 31)
}

#[inline]
pub const fn str_uoff(rt: u32, rn: u32, byte_off: usize) -> u32 {
    0xF900_0000 | ((((byte_off >> 3) as u32) & 0xFFF) << 10) | ((rn & 31) << 5) | (rt & 31)
}

#[inline]
pub const fn stp_off(rt1: u32, rt2: u32, rn: u32, byte_off: i32) -> u32 {
    let imm7 = byte_off >> 3;
    0xA900_0000 | (((imm7 as u32) & 0x7F) << 15) | ((rt2 & 31) << 10) | ((rn & 31) << 5) | (rt1 & 31)
}

#[inline]
pub const fn ldp_off(rt1: u32, rt2: u32, rn: u32, byte_off: i32) -> u32 {
    let imm7 = byte_off >> 3;
    0xA940_0000 | (((imm7 as u32) & 0x7F) << 15) | ((rt2 & 31) << 10) | ((rn & 31) << 5) | (rt1 & 31)
}

#[inline]
pub const fn mov_reg(rd: u32, rm: u32) -> u32 {
    0xAA00_03E0 | ((rm & 31) << 16) | (rd & 31)
}

#[inline]
pub const fn eor_lsr(rd: u32, rn: u32, rm: u32, shift: u32) -> u32 {
    0xCA40_0000 | ((rm & 31) << 16) | ((shift & 63) << 10) | ((rn & 31) << 5) | (rd & 31)
}

/// `AND Xd, Xn, #(SWC_IND_MASK << 2)`: `SWC_IND_BITS` contiguous 1s starting at bit 2.
#[inline]
pub const fn and_ind_mask_shl2(rd: u32, rn: u32) -> u32 {
    0x9240_0000 | (62 << 16) | ((SWC_IND_BITS - 1) << 10) | ((rn & 31) << 5) | (rd & 31)
}

/// `AND Xd, Xn, #0xFFFF_FFFF_CFFF_FFFF` (clears `CTR_EL0.DIC[29]` and `IDC[28]`).
#[inline]
pub const fn and_clear_dic_idc(rd: u32, rn: u32) -> u32 {
    0x9262_F400 | ((rn & 31) << 5) | (rd & 31)
}

#[inline]
pub const fn add_lsl(rd: u32, rn: u32, rm: u32, shift: u32) -> u32 {
    0x8B00_0000 | ((rm & 31) << 16) | ((shift & 63) << 10) | ((rn & 31) << 5) | (rd & 31)
}

#[inline]
pub const fn adr(rd: u32, byte_off: i64) -> u32 {
    let imm = byte_off as u32;
    0x1000_0000 | ((imm & 3) << 29) | (((imm >> 2) & 0x7_FFFF) << 5) | (rd & 31)
}

#[inline]
pub const fn ldr_lit64(rt: u32, byte_off: i64) -> u32 {
    let imm19 = byte_off >> 2;
    0x5800_0000 | (((imm19 as u32) & 0x7_FFFF) << 5) | (rt & 31)
}

#[inline]
pub const fn movz(rd: u32, imm16: u16, hw: u32) -> u32 {
    0xD280_0000 | ((hw & 3) << 21) | ((imm16 as u32) << 5) | (rd & 31)
}

#[inline]
pub const fn movk(rd: u32, imm16: u16, hw: u32) -> u32 {
    0xF280_0000 | ((hw & 3) << 21) | ((imm16 as u32) << 5) | (rd & 31)
}

/// Patch the PC-relative immediate of `B`, `B.cond`, `CBZ`/`CBNZ`, or `TBZ`/`TBNZ`.
pub const fn patch_branch_insn(insn: u32, delta: i64) -> Option<u32> {
    if (delta & 3) != 0 {
        return None;
    }
    let words = delta >> 2;
    if (insn & 0xFC00_0000) == 0x1400_0000 {
        if words < -(1 << 25) || words >= (1 << 25) {
            return None;
        }
        return Some(0x1400_0000 | ((words as u32) & 0x03FF_FFFF));
    }
    if (insn & 0xFF00_0000) == 0x5400_0000 || (insn & 0x7E00_0000) == 0x3400_0000 {
        if words < -(1 << 18) || words >= (1 << 18) {
            return None;
        }
        return Some((insn & 0xFF00_001F) | (((words as u32) & 0x7_FFFF) << 5));
    }
    if (insn & 0x7E00_0000) == 0x3600_0000 {
        if words < -(1 << 13) || words >= (1 << 13) {
            return None;
        }
        return Some((insn & 0xFFF8_001F) | (((words as u32) & 0x3FFF) << 5));
    }
    None
}

/// Extract the signed byte offset encoded in a `B`, `B.cond`, `CBZ`/`CBNZ`, or `TBZ`/`TBNZ`.
pub const fn branch_insn_offset(insn: u32) -> i64 {
    if (insn & 0xFC00_0000) == 0x1400_0000 {
        return sext((insn & 0x03FF_FFFF) as u64, 26) << 2;
    }
    if (insn & 0xFF00_0000) == 0x5400_0000 || (insn & 0x7E00_0000) == 0x3400_0000 {
        return sext(((insn >> 5) & 0x7_FFFF) as u64, 19) << 2;
    }
    if (insn & 0x7E00_0000) == 0x3600_0000 {
        return sext(((insn >> 5) & 0x3FFF) as u64, 14) << 2;
    }
    0
}

/// Hash an original guest PC into the per-thread indirect table.
#[inline]
pub const fn ind_hash_pc(pc: u64) -> usize {
    (((pc ^ (pc >> 16)) >> 2) & SWC_IND_MASK) as usize
}

/// Hash an original guest PC into the open-addressed block map.
#[inline]
pub const fn block_hash_pc(pc: u64) -> usize {
    ((pc >> 2) ^ (pc >> 16)) as usize
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_branch_and_bitmask_instructions() {
        assert_eq!(patch_branch_insn(b(0), 16), Some(0x1400_0004));
        assert_eq!(branch_insn_offset(0x1400_0004), 16);
        assert_eq!(patch_branch_insn(0x5400_0001, -8), Some(0x54FF_FFC1));
        assert_eq!(branch_insn_offset(0x54FF_FFC1), -8);
        assert_eq!(bfxil_low(16, 17, 12), 0xB340_2E30);
        assert_eq!(
            and_ind_mask_shl2(15, 15),
            0x9240_0000 | (62 << 16) | ((SWC_IND_BITS - 1) << 10) | (15 << 5) | 15
        );
        assert_eq!(and_clear_dic_idc(0, 0), 0x9262_F400);
        assert_eq!(add_imm_lsl12(17, 28, 1), 0x9140_0791);
        assert_eq!(ret_reg(17), 0xD65F_0220);
        assert_eq!(ubfx(15, 15, 12, 14), 0xD34C_65EF);
        assert_eq!(ldrb_reg(15, 17, 15), 0x386F_6A2F);
        assert_eq!(cbnz_w(15, 16), 0x3500_008F);
        assert_eq!(tbnz(18, 63, 16), 0xB7F8_0092);
        assert_eq!(ic_ivau(16), 0xD50B_7530);
    }

    #[cfg(target_arch = "aarch64")]
    #[test]
    fn executes_emitted_bitmasks_on_aarch64() {
        let mut x0: u64 = u64::MAX;
        // SAFETY: `and x0, x0, #0xffffffffcfffffff` is a pure register ALU op.
        unsafe {
            core::arch::asm!(".inst 0x9262F400", inout("x0") x0);
        }
        assert_eq!(x0, 0xFFFF_FFFF_CFFF_FFFF);

        let mut x15: u64 = 0xFFFF_FFFF_FFFF_FFFF;
        // SAFETY: `and x15, x15, #0x3ffc` is a pure register ALU op.
        unsafe {
            core::arch::asm!(".inst 0x927E2DEF", inout("x15") x15);
        }
        assert_eq!(x15, 0x3FFC);

        let mut x15_ubfx: u64 = 0xDEAD_BEEF_1234_5678;
        // SAFETY: `ubfx x15, x15, #12, #14` is a pure register ALU op.
        unsafe {
            core::arch::asm!(".inst 0xD34C65EF", inout("x15") x15_ubfx);
        }
        assert_eq!(x15_ubfx, (0xDEAD_BEEF_1234_5678u64 >> 12) & 0x3FFF);

        let arr = [0u8, 0, 0, 42, 0];
        let mut out_b: u64 = 3;
        // SAFETY: `ldrb w15, [x17, x15]` reads `arr[3]`.
        unsafe {
            core::arch::asm!(
                ".inst 0x386F6A2F",
                in("x17") arr.as_ptr(),
                inout("x15") out_b,
            );
        }
        assert_eq!(out_b, 42);

        let mut x16: u64 = 0x0000_FFFF_1234_5FF0;
        let x17: u64 = x16 + 16; // wraps page low 12 bits from 0xFF0 -> 0x000
        // SAFETY: `bfxil x16, x17, #0, #12` is a pure register ALU op.
        unsafe {
            core::arch::asm!(".inst 0xB3402E30", inout("x16") x16, in("x17") x17);
        }
        assert_eq!(x16, 0x0000_FFFF_1234_5000);
    }
}
