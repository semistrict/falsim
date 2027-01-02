/**
 * Probes, semantic state tags, and BUGGIFY inside a Falsim VM via
 * `/dev/falsim-cov` (or `/falsim/cov` inside nested VMs).
 *
 * Binary layout matches `crates/falsim-vmm/src/coverage.rs` (version 3)
 * and `sdk/rust/src/cov.rs` byte-for-byte.
 *
 * Zero third-party runtime dependencies:
 * - On Bun (when `Bun.mmap` is available) or with an explicit in-memory buffer,
 *   reads and writes hit shared memory directly with zero syscalls.
 * - On stock Node.js, accesses the virtiofs/ext4 DAX device file at exact byte
 *   offsets via `fs.readSync` / `fs.writeSync`, which Linux DAX maps straight
 *   onto the coverage region RAM.
 * - Outside Falsim (no coverage device), probes are no-ops and `buggify`
 *   returns `false`.
 */

import fs from "node:fs";
import { point } from "./marks.js";
import type { SymbolDef } from "./symbols.js";

export const COV_DEVICES = ["/dev/falsim-cov", "/falsim/cov"] as const;

export const CONTROL_LEN = 0x30000;
/** Little-endian `"FCOV"`. */
export const MAGIC = 0x564f4346;
export const VERSION = 4;

export const HDR_MAGIC = 0;
export const HDR_VERSION = 4;
export const HDR_BUGGIFY_ENABLED = 8;
export const HDR_BUGGIFY_ACTIVATE_PPM = 12;
export const HDR_BUGGIFY_FIRE_PPM = 16;
export const HDR_BUGGIFY_SEED = 24;
export const HDR_NAMES_USED = 32;
export const HDR_SITES_FULL = 36;
export const HDR_NAMES_FULL = 40;
export const HDR_NOW_NS = 72;
export const HDR_EVENTS_USED = 80;
export const HDR_NODE_INCARNATION = 116;
export const HDR_STATIC_SYMBOLS = 120;
export const STATE_SLOTS = 32;
export const HDR_STATE_ACTIVE = 128;
export const HDR_STATE_SLOTS = 160;
export const MAX_POINT_PROBES = 16;
export const HDR_POINT_PROBES_COUNT = 416;
export const HDR_POINT_PROBES = 424;
export const HDR_POINT_SYM_BITMAP = 552;

export const SYM_SITES_OFFSET = 0x1000;
export const SYM_SITES = 1024;
export const SITES_OFFSET = 0x9000;
export const SITE_SIZE = 32;
export const SITES = 1024;
export const NAMES_OFFSET = 0x11000;
export const NAMES_LEN = 0x7000;
export const EVENTS_OFFSET = 0x18000;
export const EVENT_SIZE = 24;
export const EVENTS = 4096;

export const SITE_HASH = 0;
export const SITE_NAME_OFF = 8;
export const SITE_NAME_LEN = 12;
export const SITE_KIND = 14;
export const SITE_STATE = 15;
export const SITE_CALLS = 16;
export const SITE_HITS = 24;

export const EV_HASH = 0;
export const EV_TIME = 8;
export const EV_BUCKET = 16;
export const EV_FLAGS = 17;
export const EV_FLAG_SYMBOL_ID = 1;

export const KIND_PROBE = 1;
export const KIND_BUGGIFY = 2;
export const KIND_MAX = 4;

export const MAX_HASH_SALT = 0x4d41585f50524f42n;
export const SYMBOL_DRAW_SALT = 0x53594d424f4c4944n;

export const STATE_UNDRAWN = 0;
export const STATE_INACTIVE = 1;
export const STATE_ACTIVE = 2;

export const NO_NAME = 0xffffffff;

const MASK_64 = (1n << 64n) - 1n;
const FNV_OFFSET = 0xcbf29ce484222325n;
const FNV_PRIME = 0x100000001b3n;
const SM_GAMMA = 0x9e3779b97f4a7c15n;
const SM_MUL1 = 0xbf58476d1ce4e5b9n;
const SM_MUL2 = 0x94d049bb133111ebn;
const PPM = 1_000_000n;

/**
 * 64-bit FNV-1a hash of `name`'s UTF-8 bytes, with `0n` mapped to `1n`.
 * Matches `crates/falsim-vmm/src/coverage.rs::name_hash`.
 */
export function nameHash(name: string): bigint {
  let h = FNV_OFFSET;
  const raw = Buffer.from(name, "utf8");
  for (let i = 0; i < raw.length; i += 1) {
    h ^= BigInt(raw[i]);
    h = (h * FNV_PRIME) & MASK_64;
  }
  return h === 0n ? 1n : h;
}

/**
 * Domain-separated hash for a `KIND_MAX` continuous progress probe.
 */
export function maxHash(name: string): bigint {
  const h = (nameHash(name) ^ MAX_HASH_SALT) & MASK_64;
  return h === 0n ? 1n : h;
}

/** Deterministic BUGGIFY draw key for a direct-indexed `SymbolDef`. */
export function symbolDrawKey(id: number): bigint {
  return ((BigInt(id >>> 0) + 1n) ^ SYMBOL_DRAW_SALT) & MASK_64;
}

/**
 * AFL hit-count bucket bit: `1`, `2`, `3`, `4-7`, `8-15`, `16-31`, `32-127`,
 * `128+`; returns `0` for `count <= 0`.
 */
export function bucket(count: number | bigint): number {
  const c = typeof count === "bigint" ? count : BigInt(Math.trunc(count));
  if (c <= 0n) return 0;
  if (c <= 3n) return 1 << Number(c - 1n);
  if (c <= 7n) return 1 << 3;
  if (c <= 15n) return 1 << 4;
  if (c <= 31n) return 1 << 5;
  if (c <= 127n) return 1 << 6;
  return 1 << 7;
}

/**
 * Deterministic SplitMix64 draw matching C and Rust SDKs.
 */
export function buggifyDraw(seed: bigint, hash: bigint, call: bigint): bigint {
  let z = (seed ^ hash ^ ((call * SM_GAMMA) & MASK_64)) & MASK_64;
  z = (z + SM_GAMMA) & MASK_64;
  z = ((z ^ (z >> 30n)) * SM_MUL1) & MASK_64;
  z = ((z ^ (z >> 27n)) * SM_MUL2) & MASK_64;
  return (z ^ (z >> 31n)) & MASK_64;
}

/** Low-level byte-addressable backing store for the 160 KiB coverage header/tables. */
export interface RegionBacking {
  readU8(offset: number): number;
  writeU8(offset: number, value: number): void;
  readU16(offset: number): number;
  writeU16(offset: number, value: number): void;
  readU32(offset: number): number;
  writeU32(offset: number, value: number): void;
  readU64(offset: number): bigint;
  writeU64(offset: number, value: bigint): void;
  writeBytes(offset: number, data: Uint8Array): void;
  close(): void;
}

/** Direct shared-memory / in-RAM backing (used with mmap or unit tests). */
export class MemoryRegionBacking implements RegionBacking {
  public readonly bytes: Uint8Array;
  private readonly view: DataView;

  constructor(bytes: Uint8Array) {
    this.bytes = bytes;
    this.view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  }

  readU8(offset: number): number {
    return this.bytes[offset];
  }

  writeU8(offset: number, value: number): void {
    this.bytes[offset] = value & 0xff;
  }

  readU16(offset: number): number {
    return this.view.getUint16(offset, true);
  }

  writeU16(offset: number, value: number): void {
    this.view.setUint16(offset, value & 0xffff, true);
  }

  readU32(offset: number): number {
    return this.view.getUint32(offset, true);
  }

  writeU32(offset: number, value: number): void {
    this.view.setUint32(offset, value >>> 0, true);
  }

  readU64(offset: number): bigint {
    return this.view.getBigUint64(offset, true);
  }

  writeU64(offset: number, value: bigint): void {
    this.view.setBigUint64(offset, value & MASK_64, true);
  }

  writeBytes(offset: number, data: Uint8Array): void {
    this.bytes.set(data, offset);
  }

  close(): void {
    // Nothing to close for an in-memory buffer.
  }
}

/**
 * Pure Node.js stdlib file-descriptor backing using positional `pread`/`pwrite`
 * directly against the DAX-mapped `/dev/falsim-cov` (or `/falsim/cov`) file.
 */
export class FdRegionBacking implements RegionBacking {
  private readonly fd: number;
  private readonly scratch = Buffer.alloc(8);

  constructor(fd: number) {
    this.fd = fd;
  }

  readU8(offset: number): number {
    fs.readSync(this.fd, this.scratch, 0, 1, offset);
    return this.scratch[0];
  }

  writeU8(offset: number, value: number): void {
    this.scratch[0] = value & 0xff;
    fs.writeSync(this.fd, this.scratch, 0, 1, offset);
  }

  readU16(offset: number): number {
    fs.readSync(this.fd, this.scratch, 0, 2, offset);
    return this.scratch.readUInt16LE(0);
  }

  writeU16(offset: number, value: number): void {
    this.scratch.writeUInt16LE(value & 0xffff, 0);
    fs.writeSync(this.fd, this.scratch, 0, 2, offset);
  }

  readU32(offset: number): number {
    fs.readSync(this.fd, this.scratch, 0, 4, offset);
    return this.scratch.readUInt32LE(0);
  }

  writeU32(offset: number, value: number): void {
    this.scratch.writeUInt32LE(value >>> 0, 0);
    fs.writeSync(this.fd, this.scratch, 0, 4, offset);
  }

  readU64(offset: number): bigint {
    fs.readSync(this.fd, this.scratch, 0, 8, offset);
    return this.scratch.readBigUInt64LE(0);
  }

  writeU64(offset: number, value: bigint): void {
    this.scratch.writeBigUInt64LE(value & MASK_64, 0);
    fs.writeSync(this.fd, this.scratch, 0, 8, offset);
  }

  writeBytes(offset: number, data: Uint8Array): void {
    if (data.length === 0) return;
    fs.writeSync(this.fd, data, 0, data.length, offset);
  }

  close(): void {
    try {
      fs.closeSync(this.fd);
    } catch {
      // Ignore close errors.
    }
  }
}

interface SiteEntry {
  hash: bigint;
  offset: number;
}

/**
 * Stateful view over a Falsim coverage region (`MAGIC = FCOV`, `VERSION = 3`).
 */
export class CoverageRegion {
  public readonly backing: RegionBacking;
  private readonly sites = new Map<string, SiteEntry>();

  constructor(backing: RegionBacking) {
    this.backing = backing;
  }

  static fromBuffer(bytes: Uint8Array): CoverageRegion {
    return new CoverageRegion(new MemoryRegionBacking(bytes));
  }

  private getOrClaimSite(name: string, kind: number): SiteEntry {
    const isMax = kind === KIND_MAX;
    const cacheKey = `${isMax ? "M" : "S"}:${name}`;
    const cached = this.sites.get(cacheKey);
    if (cached) {
      if (cached.offset >= 0) {
        const curKind = this.backing.readU8(cached.offset + SITE_KIND);
        if ((curKind & kind) === 0) {
          this.backing.writeU8(cached.offset + SITE_KIND, curKind | kind);
        }
      }
      return cached;
    }

    const h = isMax ? maxHash(name) : nameHash(name);
    const start = Number(h % BigInt(SITES));
    const found = this.claim(h, start, name, kind);
    if (found < 0) {
      this.backing.writeU32(HDR_SITES_FULL, this.backing.readU32(HDR_SITES_FULL) + 1);
    }
    const entry: SiteEntry = { hash: h, offset: found };
    this.sites.set(cacheKey, entry);
    return entry;
  }

  private claim(h: bigint, start: number, name: string, kind: number): number {
    for (let i = 0; i < SITES; i += 1) {
      const e = SITES_OFFSET + ((start + i) % SITES) * SITE_SIZE;
      let have = this.backing.readU64(e + SITE_HASH);
      if (have === 0n) {
        this.backing.writeU64(e + SITE_HASH, h);
        this.storeName(e, name);
        have = h;
      }
      if (have === h) {
        const curKind = this.backing.readU8(e + SITE_KIND);
        this.backing.writeU8(e + SITE_KIND, curKind | kind);
        return e;
      }
    }
    return -1;
  }

  private storeName(entryOffset: number, name: string): void {
    const rawFull = Buffer.from(name, "utf8");
    const raw = rawFull.length > 0xffff ? rawFull.subarray(0, 0xffff) : rawFull;
    const at = this.backing.readU32(HDR_NAMES_USED);
    this.backing.writeU32(HDR_NAMES_USED, at + raw.length);
    let off: number;
    if (at <= NAMES_LEN && raw.length <= NAMES_LEN - at) {
      this.backing.writeBytes(NAMES_OFFSET + at, raw);
      off = at;
    } else {
      this.backing.writeU32(HDR_NAMES_FULL, this.backing.readU32(HDR_NAMES_FULL) + 1);
      off = NO_NAME;
    }
    this.backing.writeU16(entryOffset + SITE_NAME_LEN, raw.length);
    this.backing.writeU32(entryOffset + SITE_NAME_OFF, off);
  }

  private logEvent(hash: bigint, bucketBit: number, flags = 0): void {
    const i = this.backing.readU32(HDR_EVENTS_USED);
    this.backing.writeU32(HDR_EVENTS_USED, i + 1);
    if (i >= EVENTS) {
      return;
    }
    const e = EVENTS_OFFSET + i * EVENT_SIZE;
    this.backing.writeU64(e + EV_TIME, this.backing.readU64(HDR_NOW_NS));
    this.backing.writeU8(e + EV_BUCKET, bucketBit);
    this.backing.writeU8(e + EV_FLAGS, flags);
    // Write key last so the monitor sees a completed slot.
    this.backing.writeU64(e + EV_HASH, hash);
  }

  hasStaticSymbol(id: number): boolean {
    return Number.isInteger(id) && id >= 0 && id < this.backing.readU32(HDR_STATIC_SYMBOLS);
  }

  private isSymbolPointProbe(id: number): boolean {
    if (!Number.isInteger(id) || id < 0 || id >= SYM_SITES) {
      return false;
    }
    const word = this.backing.readU64(HDR_POINT_SYM_BITMAP + (id >> 6) * 8);
    return (word & (1n << BigInt(id & 63))) !== 0n;
  }

  private symEntry(sym: SymbolDef, kind: number): number {
    const id = sym.id;
    if (!Number.isInteger(id) || id < 0 || id >= SYM_SITES) {
      this.backing.writeU32(HDR_SITES_FULL, this.backing.readU32(HDR_SITES_FULL) + 1);
      return -1;
    }
    const offset = SYM_SITES_OFFSET + id * SITE_SIZE;
    if (!this.hasStaticSymbol(id) && sym.name.length > 0 && this.backing.readU64(offset) === 0n) {
      this.backing.writeU64(offset, 1n);
      this.storeName(offset, sym.name);
    }
    const curKind = this.backing.readU8(offset + SITE_KIND);
    if ((curKind & kind) === 0) {
      this.backing.writeU8(offset + SITE_KIND, curKind | kind);
    }
    return offset;
  }

  probeId(sym: SymbolDef): void {
    if (this.isSymbolPointProbe(sym.id)) {
      point();
    }
    const offset = this.symEntry(sym, KIND_PROBE);
    if (offset < 0) {
      return;
    }
    const was = this.backing.readU64(offset + SITE_HITS);
    const next = (was + 1n) & MASK_64;
    this.backing.writeU64(offset + SITE_HITS, next);
    const b = bucket(next);
    if (b !== bucket(was)) {
      this.logEvent(BigInt(sym.id) + 1n, b, EV_FLAG_SYMBOL_ID);
    }
  }

  probeMaxId(sym: SymbolDef, value: number | bigint): void {
    const raw = typeof value === "bigint" ? value : BigInt(Math.trunc(value));
    const val = raw < 0n ? 0n : raw > MASK_64 ? MASK_64 : raw;
    const offset = this.symEntry(sym, KIND_MAX);
    if (offset < 0) {
      return;
    }
    const now = this.backing.readU64(HDR_NOW_NS);
    const cur = this.backing.readU64(offset + SITE_HITS);
    if (val > cur) {
      this.backing.writeU64(offset + SITE_HITS, val);
      const ts = this.backing.readU64(offset + SITE_CALLS);
      if (now > ts) {
        this.backing.writeU64(offset + SITE_CALLS, now);
      }
      this.backing.writeU8(offset + SITE_STATE, 1);
    } else if (cur === 0n && this.backing.readU8(offset + SITE_STATE) === 0) {
      if (this.backing.readU64(offset + SITE_CALLS) === 0n) {
        this.backing.writeU64(offset + SITE_CALLS, now);
      }
      this.backing.writeU8(offset + SITE_STATE, 1);
    }
  }

  probeMinId(sym: SymbolDef, value: number | bigint): void {
    const raw = typeof value === "bigint" ? value : BigInt(Math.trunc(value));
    const val = raw < 0n ? 0n : raw > MASK_64 ? MASK_64 : raw;
    this.probeMaxId(sym, MASK_64 - val);
  }

  buggifyId(sym: SymbolDef, p?: number): boolean {
    if (this.backing.readU32(HDR_BUGGIFY_ENABLED) === 0) {
      return false;
    }
    const offset = this.symEntry(sym, KIND_BUGGIFY);
    if (offset < 0) {
      return false;
    }
    const key = symbolDrawKey(sym.id);
    const seed = this.backing.readU64(HDR_BUGGIFY_SEED);
    let state = this.backing.readU8(offset + SITE_STATE);
    if (state === STATE_UNDRAWN) {
      const activate = BigInt(this.backing.readU32(HDR_BUGGIFY_ACTIVATE_PPM));
      state = buggifyDraw(seed, key, 0n) % PPM < activate ? STATE_ACTIVE : STATE_INACTIVE;
      this.backing.writeU8(offset + SITE_STATE, state);
    }
    if (state !== STATE_ACTIVE) {
      return false;
    }
    const call = (this.backing.readU64(offset + SITE_CALLS) + 1n) & MASK_64;
    this.backing.writeU64(offset + SITE_CALLS, call);
    let ppm: bigint;
    if (p === undefined || p < 0) {
      ppm = BigInt(this.backing.readU32(HDR_BUGGIFY_FIRE_PPM));
    } else {
      const clamped = Math.min(1.0, p);
      ppm = BigInt(Math.floor(clamped * 1_000_000 + 0.5));
    }
    return buggifyDraw(seed, key, call) % PPM < ppm;
  }

  private isPointProbe(hash: bigint): boolean {
    const count = this.backing.readU32(HDR_POINT_PROBES_COUNT);
    if (count === 0) {
      return false;
    }
    const limit = Math.min(count, MAX_POINT_PROBES);
    for (let i = 0; i < limit; i++) {
      if (this.backing.readU64(HDR_POINT_PROBES + i * 8) === hash) {
        return true;
      }
    }
    return false;
  }

  probe(name: string): void {
    if (this.isPointProbe(nameHash(name))) {
      point();
    }
    const { hash, offset } = this.getOrClaimSite(name, KIND_PROBE);
    if (offset < 0) {
      return;
    }
    const was = this.backing.readU64(offset + SITE_HITS);
    const next = (was + 1n) & MASK_64;
    this.backing.writeU64(offset + SITE_HITS, next);
    const b = bucket(next);
    if (b !== bucket(was)) {
      this.logEvent(hash, b);
    }
  }

  probeMax(name: string, value: number | bigint): void {
    const raw = typeof value === "bigint" ? value : BigInt(Math.trunc(value));
    const val = raw < 0n ? 0n : raw > MASK_64 ? MASK_64 : raw;
    const { offset } = this.getOrClaimSite(name, KIND_MAX);
    if (offset < 0) {
      return;
    }
    const now = this.backing.readU64(HDR_NOW_NS);
    const cur = this.backing.readU64(offset + SITE_HITS);
    if (val > cur) {
      this.backing.writeU64(offset + SITE_HITS, val);
      const ts = this.backing.readU64(offset + SITE_CALLS);
      if (now > ts) {
        this.backing.writeU64(offset + SITE_CALLS, now);
      }
      this.backing.writeU8(offset + SITE_STATE, 1);
    } else if (cur === 0n && this.backing.readU8(offset + SITE_STATE) === 0) {
      if (this.backing.readU64(offset + SITE_CALLS) === 0n) {
        this.backing.writeU64(offset + SITE_CALLS, now);
      }
      this.backing.writeU8(offset + SITE_STATE, 1);
    }
  }

  probeMin(name: string, value: number | bigint): void {
    const raw = typeof value === "bigint" ? value : BigInt(Math.trunc(value));
    const val = raw < 0n ? 0n : raw > MASK_64 ? MASK_64 : raw;
    this.probeMax(name, MASK_64 - val);
  }

  stateTag(slot: number, value: number | bigint): void {
    if (!Number.isInteger(slot) || slot < 0 || slot >= STATE_SLOTS) {
      return;
    }
    const val = (typeof value === "bigint" ? value : BigInt(Math.trunc(value))) & MASK_64;
    // Write 64-bit payload before setting the active byte (no transient-zero window).
    this.backing.writeU64(HDR_STATE_SLOTS + slot * 8, val);
    this.backing.writeU8(HDR_STATE_ACTIVE + slot, 1);
  }

  stateClear(slot: number): void {
    if (!Number.isInteger(slot) || slot < 0 || slot >= STATE_SLOTS) {
      return;
    }
    this.backing.writeU8(HDR_STATE_ACTIVE + slot, 0);
  }

  nodeIncarnation(): number {
    return this.backing.readU32(HDR_NODE_INCARNATION);
  }

  buggify(name: string, p?: number): boolean {
    if (this.backing.readU32(HDR_BUGGIFY_ENABLED) === 0) {
      return false;
    }
    const { hash, offset } = this.getOrClaimSite(name, KIND_BUGGIFY);
    if (offset < 0) {
      return false;
    }
    const seed = this.backing.readU64(HDR_BUGGIFY_SEED);
    let state = this.backing.readU8(offset + SITE_STATE);
    if (state === STATE_UNDRAWN) {
      const activate = BigInt(this.backing.readU32(HDR_BUGGIFY_ACTIVATE_PPM));
      state = buggifyDraw(seed, hash, 0n) % PPM < activate ? STATE_ACTIVE : STATE_INACTIVE;
      this.backing.writeU8(offset + SITE_STATE, state);
    }
    if (state !== STATE_ACTIVE) {
      return false;
    }
    const call = (this.backing.readU64(offset + SITE_CALLS) + 1n) & MASK_64;
    this.backing.writeU64(offset + SITE_CALLS, call);
    let ppm: bigint;
    if (p === undefined || p < 0) {
      ppm = BigInt(this.backing.readU32(HDR_BUGGIFY_FIRE_PPM));
    } else {
      const clamped = Math.min(1.0, p);
      ppm = BigInt(Math.floor(clamped * 1_000_000 + 0.5));
    }
    return buggifyDraw(seed, hash, call) % PPM < ppm;
  }

  close(): void {
    this.backing.close();
  }
}

let globalRegion: CoverageRegion | null = null;
let globalTried = false;
let covDeviceOverride: readonly string[] | null = null;

interface BunMmapGlobal {
  Bun?: {
    mmap?: (
      path: string,
      options?: { shared?: boolean; writable?: boolean; size?: number; offset?: number },
    ) => Uint8Array;
  };
}

function tryOpenBacking(devPath: string): RegionBacking | null {
  // Prefer zero-syscall shared mmap when running under Bun.
  const bunMmap = (globalThis as unknown as BunMmapGlobal).Bun?.mmap;
  if (typeof bunMmap === "function") {
    try {
      const mapped = bunMmap(devPath, { shared: true, writable: true, size: CONTROL_LEN });
      if (mapped && mapped.byteLength >= CONTROL_LEN) {
        const backing = new MemoryRegionBacking(mapped.subarray(0, CONTROL_LEN));
        if (backing.readU32(HDR_MAGIC) === MAGIC && backing.readU32(HDR_VERSION) === VERSION) {
          return backing;
        }
      }
    } catch {
      // Fall through to fd backing.
    }
  }

  const cloexec = (fs.constants as Record<string, number>).O_CLOEXEC ?? 0;
  let fd: number;
  try {
    fd = fs.openSync(devPath, fs.constants.O_RDWR | cloexec);
  } catch {
    return null;
  }
  const backing = new FdRegionBacking(fd);
  try {
    if (backing.readU32(HDR_MAGIC) === MAGIC && backing.readU32(HDR_VERSION) === VERSION) {
      return backing;
    }
  } catch {
    // Ignore malformed or unreadable files.
  }
  backing.close();
  return null;
}

function getRegion(): CoverageRegion | null {
  if (globalTried) {
    return globalRegion;
  }
  globalTried = true;
  const candidates = covDeviceOverride ?? COV_DEVICES;
  for (const devPath of candidates) {
    const backing = tryOpenBacking(devPath);
    if (backing !== null) {
      globalRegion = new CoverageRegion(backing);
      break;
    }
  }
  return globalRegion;
}

/** Returns whether `id` was registered up-front by the host in `HDR_STATIC_SYMBOLS`. */
export function hasStaticSymbol(id: number): boolean {
  return getRegion()?.hasStaticSymbol(id) ?? false;
}

/** Direct O(1) probe hit on a canonical up-front `SymbolDef`. */
export function probeId(sym: SymbolDef): void {
  getRegion()?.probeId(sym);
}

/** Direct O(1) continuous progress max-probe on a canonical `SymbolDef`. */
export function probeMaxId(sym: SymbolDef, value: number | bigint): void {
  getRegion()?.probeMaxId(sym, value);
}

/** Direct O(1) continuous progress min-probe on a canonical `SymbolDef`. */
export function probeMinId(sym: SymbolDef, value: number | bigint): void {
  getRegion()?.probeMinId(sym, value);
}

/** Direct O(1) BUGGIFY decision on a canonical `SymbolDef`. */
export function buggifyId(sym: SymbolDef, p?: number): boolean {
  const region = getRegion();
  if (!region) {
    return false;
  }
  return region.buggifyId(sym, p);
}

/** Counts a hit of the coverage probe `name` (`CODE_PROBE`). */
export function probe(name: string): void {
  getRegion()?.probe(name);
}

/** Records the maximum u64 progress value observed at probe `name`. */
export function probeMax(name: string, value: number | bigint): void {
  getRegion()?.probeMax(name, value);
}

/** Records the minimum u64 progress value observed at probe `name`. */
export function probeMin(name: string, value: number | bigint): void {
  getRegion()?.probeMin(name, value);
}

/** Tags semantic state `slot` (`0..31`) with a 64-bit value in the coverage header. */
export function stateTag(slot: number, value: number | bigint): void {
  getRegion()?.stateTag(slot, value);
}

/** Clears semantic state `slot` (`0..31`) in the coverage header. */
export function stateClear(slot: number): void {
  getRegion()?.stateClear(slot);
}

/**
 * Returns this node's permanent replacement incarnation counter from
 * `/dev/falsim-cov` (`0` outside Falsim, on initial boot, or after ordinary
 * crash-restarts; incremented by 1 on each `replaceNode`).
 */
export function nodeIncarnation(): number {
  const region = getRegion();
  if (!region) {
    return 0;
  }
  return region.nodeIncarnation();
}

/**
 * Returns whether the BUGGIFY fault-injection site `name` fires on this call.
 * Always `false` outside Falsim or when the host disabled BUGGIFY.
 */
export function buggify(name: string, p?: number): boolean {
  const region = getRegion();
  if (!region) {
    return false;
  }
  return region.buggify(name, p);
}

/** Returns whether `/dev/falsim-cov` (or a test backing) is active in this process. */
export function isCoverageActive(): boolean {
  return getRegion() !== null;
}

/**
 * Internal helper for tests: attach a custom `CoverageRegion` (or `null` to
 * reset and re-probe device paths).
 */
export function _setCoverageRegionForTest(
  region: CoverageRegion | null,
  devicePaths: readonly string[] | null = null,
): void {
  if (globalRegion && globalRegion !== region) {
    globalRegion.close();
  }
  globalRegion = region;
  globalTried = region !== null;
  covDeviceOverride = devicePaths;
}
