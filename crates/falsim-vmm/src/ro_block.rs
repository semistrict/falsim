//! Read-only block-device backings for guest root filesystems (`--root`).
//!
//! Supports:
//! - Plain regular files and Linux block devices (via positional `pread` and
//!   `BLKGETSIZE64` on Linux), and
//! - Read-only NBD over Unix domain sockets (`nbd+unix:///abs/path/to/sock`,
//!   with optional `?export=<name>`), using fixed newstyle negotiation
//!   (`NBD_OPT_GO` with `NBD_OPT_EXPORT_NAME` fallback) and `NBD_CMD_READ`.
//!
//! Reads execute synchronously on `virtio-blk` MMIO kicks; host read latency
//! never advances guest virtual time, preserving bit-for-bit determinism.

use std::fs::File;
use std::io::{Read, Write};
use std::os::unix::fs::FileExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, bail};

use crate::disk::SECTOR_SIZE;

/// URI prefix identifying a read-only NBD server listening on a Unix socket.
pub const NBD_UNIX_SCHEME: &str = "nbd+unix://";

/// URI prefix identifying an immutable CladeFS snapshot rootfs resolved by
/// Hotbed's L0 Falsim executor into a read-only NBD Unix socket.
pub const CLADEFS_SNAP_SCHEME: &str = "cladefs-snap://";

/// Superblock filesystem kind detected from the first 2 KiB of a root image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RootFsKind {
    Erofs,
    Ext4,
}

/// EROFS superblock magic (`0xE0F5E1E2` little-endian) at byte offset 1024.
const EROFS_SUPER_OFFSET: usize = 1024;
const EROFS_SUPER_MAGIC: [u8; 4] = [0xE2, 0xE1, 0xF5, 0xE0];

/// ext2/ext3/ext4 superblock magic (`0xEF53` little-endian) at offset 1024 + 56.
const EXT4_SUPER_MAGIC_OFFSET: usize = 1024 + 56;
const EXT4_SUPER_MAGIC: [u8; 2] = [0x53, 0xEF];

/// NBD protocol constants (fixed newstyle negotiation, simple replies).
const NBD_MAGIC: u64 = 0x4e42_444d_4147_4943; // "NBDMAGIC"
const NBD_OPT_MAGIC: u64 = 0x4948_4156_454f_5054; // "IHAVEOPT"
const NBD_REP_MAGIC: u64 = 0x0003_e889_0455_65a9;
const NBD_REQUEST_MAGIC: u32 = 0x2560_9513;
const NBD_SIMPLE_REPLY_MAGIC: u32 = 0x6744_6698;

const NBD_FLAG_FIXED_NEWSTYLE: u16 = 1 << 0;
const NBD_FLAG_NO_ZEROES: u16 = 1 << 1;
const NBD_FLAG_C_FIXED_NEWSTYLE: u32 = 1 << 0;
const NBD_FLAG_C_NO_ZEROES: u32 = 1 << 1;

const NBD_OPT_EXPORT_NAME: u32 = 1;
const NBD_OPT_GO: u32 = 7;

const NBD_REP_ACK: u32 = 1;
const NBD_REP_INFO: u32 = 3;
const NBD_REP_ERR_UNSUP: u32 = (1 << 31) | 1;
const NBD_INFO_EXPORT: u16 = 0;

const NBD_CMD_READ: u16 = 0;
const NBD_CMD_DISC: u16 = 2;

/// Maximum bytes requested in a single `NBD_CMD_READ` frame (4 MiB).
const MAX_NBD_READ_CHUNK: usize = 4 << 20;

/// Maximum option reply payload accepted during NBD handshake (64 KiB).
const MAX_NBD_REP_DATA: usize = 64 << 10;

/// Read-only random-access block backing attached to a guest's root `virtio-blk`.
pub trait ReadOnlyBlock: Send + Sync + std::fmt::Debug {
    /// Total readable size in bytes (sector-aligned).
    fn len(&self) -> u64;

    /// Returns true if the backing has zero bytes.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Reads `buf.len()` bytes starting at `offset` without mutating the backing.
    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<()>;
}

/// Returns `true` if `path` is an `nbd+unix://` URI.
pub fn is_nbd_unix_uri(path: &Path) -> bool {
    path.to_str()
        .is_some_and(|s| s.starts_with(NBD_UNIX_SCHEME))
}

/// Returns `true` if `path` is a `cladefs-snap://` URI.
pub fn is_cladefs_snap_uri(path: &Path) -> bool {
    path.to_str()
        .is_some_and(|s| s.starts_with(CLADEFS_SNAP_SCHEME))
}

/// Returns `true` if `path` is a rootfs URI (`nbd+unix://` or `cladefs-snap://`)
/// that must never have a local working directory prepended to it.
pub fn is_root_uri(path: &Path) -> bool {
    is_nbd_unix_uri(path) || is_cladefs_snap_uri(path)
}

/// Parses an `nbd+unix:///abs/path/to/sock[?export=<name>]` URI.
///
/// Returns `Ok(None)` when `raw` does not start with `nbd+unix://`, and an
/// error when it has the scheme prefix but is malformed (relative path, empty
/// path, unknown query parameter, or NUL byte).
pub fn parse_nbd_unix_uri(raw: &str) -> Result<Option<(PathBuf, String)>> {
    let Some(rest) = raw.strip_prefix(NBD_UNIX_SCHEME) else {
        return Ok(None);
    };
    if rest.contains('\0') {
        bail!("invalid NBD URI {raw:?}: contains NUL byte");
    }
    let (sock_part, query_part) = match rest.split_once('?') {
        Some((s, q)) => (s, Some(q)),
        None => (rest, None),
    };
    if !sock_part.starts_with('/') || sock_part == "/" {
        bail!(
            "invalid NBD URI {raw:?}: expected absolute Unix socket path (nbd+unix:///abs/path)"
        );
    }
    let mut export_name = String::new();
    if let Some(query) = query_part
        && !query.is_empty()
    {
        for pair in query.split('&') {
            let (k, v) = pair
                .split_once('=')
                .with_context(|| format!("invalid query parameter {pair:?} in NBD URI {raw:?}"))?;
            if k != "export" {
                bail!("unsupported query parameter {k:?} in NBD URI {raw:?}");
            }
            export_name = percent_decode(v)
                .with_context(|| format!("invalid export query value {v:?} in NBD URI {raw:?}"))?;
        }
    }
    Ok(Some((PathBuf::from(sock_part), export_name)))
}

fn percent_decode(s: &str) -> Result<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                bail!("truncated percent-escape");
            }
            let hi = hex_nibble(bytes[i + 1])?;
            let lo = hex_nibble(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).context("percent-decoded value is not valid UTF-8")
}

fn hex_nibble(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => bail!("invalid hex digit {:?}", b as char),
    }
}

/// Detects whether the first 2 KiB of `header` contains an EROFS or ext4
/// superblock magic.
pub fn detect_fs_magic_bytes(header: &[u8]) -> Option<RootFsKind> {
    if header.len() >= EROFS_SUPER_OFFSET + EROFS_SUPER_MAGIC.len()
        && header[EROFS_SUPER_OFFSET..EROFS_SUPER_OFFSET + EROFS_SUPER_MAGIC.len()]
            == EROFS_SUPER_MAGIC
    {
        return Some(RootFsKind::Erofs);
    }
    if header.len() >= EXT4_SUPER_MAGIC_OFFSET + EXT4_SUPER_MAGIC.len()
        && header[EXT4_SUPER_MAGIC_OFFSET..EXT4_SUPER_MAGIC_OFFSET + EXT4_SUPER_MAGIC.len()]
            == EXT4_SUPER_MAGIC
    {
        return Some(RootFsKind::Ext4);
    }
    None
}

/// Inspects only the first 2 KiB of a local file to detect EROFS vs ext4
/// without scanning the full image.
pub fn detect_file_fs_magic(path: &Path) -> Result<Option<RootFsKind>> {
    let file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut header = [0u8; 2048];
    let mut total = 0usize;
    while total < header.len() {
        let n = file
            .read_at(&mut header[total..], total as u64)
            .with_context(|| format!("reading superblock of {}", path.display()))?;
        if n == 0 {
            break;
        }
        total += n;
    }
    Ok(detect_fs_magic_bytes(&header[..total]))
}

/// Returns `true` when `path` refers to a Unix block device node (`S_IFBLK`).
pub fn is_block_device(path: &Path) -> bool {
    use std::os::unix::fs::FileTypeExt;
    std::fs::metadata(path).is_ok_and(|m| m.file_type().is_block_device())
}

/// Opens a regular file, block device, or `nbd+unix://` URI as a read-only
/// [`ReadOnlyBlock`].
pub fn open_read_only_block(path: &Path) -> Result<Arc<dyn ReadOnlyBlock>> {
    if let Some(raw) = path.to_str()
        && let Some((sock, export)) = parse_nbd_unix_uri(raw)?
    {
        return Ok(Arc::new(NbdUnixBlock::connect(&sock, &export)?));
    }
    Ok(Arc::new(FileReadOnlyBlock::open(path)?))
}

/// Regular file or block device backed by positional read-only `pread`.
#[derive(Debug)]
pub struct FileReadOnlyBlock {
    path: PathBuf,
    file: File,
    len: u64,
}

impl FileReadOnlyBlock {
    pub fn open(path: &Path) -> Result<Self> {
        let file =
            File::open(path).with_context(|| format!("opening read-only root {}", path.display()))?;
        let len = file_or_block_len(&file, path)?;
        if len == 0 {
            bail!("read-only root image {} is empty", path.display());
        }
        if !len.is_multiple_of(SECTOR_SIZE as u64) {
            bail!(
                "read-only root image {} size ({len} bytes) is not a multiple of {SECTOR_SIZE}",
                path.display()
            );
        }
        Ok(Self {
            path: path.to_path_buf(),
            file,
            len,
        })
    }
}

impl ReadOnlyBlock for FileReadOnlyBlock {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        let end = offset
            .checked_add(buf.len() as u64)
            .ok_or_else(|| anyhow::anyhow!("read offset overflow on {}", self.path.display()))?;
        if end > self.len {
            bail!(
                "out-of-bounds read [{}..{}) on {} (len {})",
                offset,
                end,
                self.path.display(),
                self.len
            );
        }
        self.file
            .read_exact_at(buf, offset)
            .with_context(|| format!("reading {} at offset {offset}", self.path.display()))
    }
}

fn file_or_block_len(file: &File, path: &Path) -> Result<u64> {
    use std::os::unix::fs::FileTypeExt;
    let meta = file
        .metadata()
        .with_context(|| format!("stat {}", path.display()))?;
    if !meta.file_type().is_block_device() {
        return Ok(meta.len());
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        // BLKGETSIZE64 = _IOR(0x12, 114, size_t)
        const BLKGETSIZE64: libc::c_ulong = 0x8008_1272;
        let mut size: u64 = 0;
        // SAFETY: `file` is an open block device descriptor and `size` is a valid u64 out pointer.
        let rc = unsafe { libc::ioctl(file.as_raw_fd(), BLKGETSIZE64 as _, &mut size) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("BLKGETSIZE64 failed on {}", path.display()));
        }
        Ok(size)
    }
    #[cfg(not(target_os = "linux"))]
    {
        bail!(
            "block device root {} is only supported on Linux",
            path.display()
        );
    }
}

struct NbdConn {
    stream: UnixStream,
    next_handle: u64,
}

impl Drop for NbdConn {
    fn drop(&mut self) {
        // Best-effort NBD_CMD_DISC so the peer closes cleanly.
        let mut req = [0u8; 28];
        req[0..4].copy_from_slice(&NBD_REQUEST_MAGIC.to_be_bytes());
        req[6..8].copy_from_slice(&NBD_CMD_DISC.to_be_bytes());
        req[8..16].copy_from_slice(&self.next_handle.to_be_bytes());
        let _ = self.stream.write_all(&req);
    }
}

/// Read-only fixed-newstyle NBD client over a Unix domain socket.
pub struct NbdUnixBlock {
    socket_path: PathBuf,
    export_name: String,
    len: u64,
    conn: Mutex<NbdConn>,
}

impl std::fmt::Debug for NbdUnixBlock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NbdUnixBlock")
            .field("socket_path", &self.socket_path)
            .field("export_name", &self.export_name)
            .field("len", &self.len)
            .finish()
    }
}

impl NbdUnixBlock {
    /// Connects to an NBD server at `socket_path`, negotiates `export_name`
    /// using fixed newstyle (`NBD_OPT_GO` with `NBD_OPT_EXPORT_NAME` fallback),
    /// and returns a ready read-only block backing.
    pub fn connect(socket_path: &Path, export_name: &str) -> Result<Self> {
        let mut stream = UnixStream::connect(socket_path).with_context(|| {
            format!(
                "connecting to read-only NBD socket {}",
                socket_path.display()
            )
        })?;
        let len = nbd_handshake(&mut stream, export_name).with_context(|| {
            format!(
                "NBD handshake failed on {} (export {:?})",
                socket_path.display(),
                export_name
            )
        })?;
        if len == 0 {
            bail!(
                "NBD export {:?} on {} has zero size",
                export_name,
                socket_path.display()
            );
        }
        if !len.is_multiple_of(SECTOR_SIZE as u64) {
            bail!(
                "NBD export {:?} on {} size ({len} bytes) is not a multiple of {SECTOR_SIZE}",
                export_name,
                socket_path.display()
            );
        }
        Ok(Self {
            socket_path: socket_path.to_path_buf(),
            export_name: export_name.to_string(),
            len,
            conn: Mutex::new(NbdConn {
                stream,
                next_handle: 1,
            }),
        })
    }
}

impl ReadOnlyBlock for NbdUnixBlock {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        let end = offset.checked_add(buf.len() as u64).ok_or_else(|| {
            anyhow::anyhow!("NBD read offset overflow on {}", self.socket_path.display())
        })?;
        if end > self.len {
            bail!(
                "out-of-bounds NBD read [{}..{}) on {} (len {})",
                offset,
                end,
                self.socket_path.display(),
                self.len
            );
        }

        let mut conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("NBD connection mutex poisoned"))?;
        let mut done = 0usize;
        while done < buf.len() {
            let chunk_len = (buf.len() - done).min(MAX_NBD_READ_CHUNK);
            let chunk_off = offset + done as u64;
            let handle = conn.next_handle;
            conn.next_handle = conn.next_handle.wrapping_add(1);

            let mut req = [0u8; 28];
            req[0..4].copy_from_slice(&NBD_REQUEST_MAGIC.to_be_bytes());
            // flags = 0
            req[6..8].copy_from_slice(&NBD_CMD_READ.to_be_bytes());
            req[8..16].copy_from_slice(&handle.to_be_bytes());
            req[16..24].copy_from_slice(&chunk_off.to_be_bytes());
            req[24..28].copy_from_slice(&(chunk_len as u32).to_be_bytes());
            conn.stream.write_all(&req).with_context(|| {
                format!(
                    "writing NBD_CMD_READ to {} at offset {chunk_off} len {chunk_len}",
                    self.socket_path.display()
                )
            })?;

            let mut rep = [0u8; 16];
            conn.stream.read_exact(&mut rep).with_context(|| {
                format!(
                    "reading NBD reply header from {} at offset {chunk_off}",
                    self.socket_path.display()
                )
            })?;
            let rep_magic = u32::from_be_bytes([rep[0], rep[1], rep[2], rep[3]]);
            if rep_magic != NBD_SIMPLE_REPLY_MAGIC {
                bail!(
                    "invalid NBD reply magic {rep_magic:#x} from {}",
                    self.socket_path.display()
                );
            }
            let error = u32::from_be_bytes([rep[4], rep[5], rep[6], rep[7]]);
            let rep_handle = u64::from_be_bytes([
                rep[8], rep[9], rep[10], rep[11], rep[12], rep[13], rep[14], rep[15],
            ]);
            if rep_handle != handle {
                bail!(
                    "NBD reply handle mismatch from {} (expected {handle}, got {rep_handle})",
                    self.socket_path.display()
                );
            }
            if error != 0 {
                bail!(
                    "NBD_CMD_READ failed on {} at offset {chunk_off} len {chunk_len}: server errno {error}",
                    self.socket_path.display()
                );
            }
            conn.stream
                .read_exact(&mut buf[done..done + chunk_len])
                .with_context(|| {
                    format!(
                        "reading NBD payload ({chunk_len} bytes) from {} at offset {chunk_off}",
                        self.socket_path.display()
                    )
                })?;
            done += chunk_len;
        }
        Ok(())
    }
}

fn nbd_handshake(stream: &mut UnixStream, export_name: &str) -> Result<u64> {
    let mut init = [0u8; 18];
    stream
        .read_exact(&mut init)
        .context("reading server initial handshake")?;
    let magic = u64::from_be_bytes(init[0..8].try_into().expect("8 bytes"));
    let opt_magic = u64::from_be_bytes(init[8..16].try_into().expect("8 bytes"));
    let server_flags = u16::from_be_bytes([init[16], init[17]]);
    if magic != NBD_MAGIC || opt_magic != NBD_OPT_MAGIC {
        bail!("unexpected NBD server magic ({magic:#x}, {opt_magic:#x})");
    }
    if (server_flags & NBD_FLAG_FIXED_NEWSTYLE) == 0 {
        bail!("NBD server does not advertise NBD_FLAG_FIXED_NEWSTYLE (flags={server_flags:#x})");
    }

    let mut client_flags = NBD_FLAG_C_FIXED_NEWSTYLE;
    if (server_flags & NBD_FLAG_NO_ZEROES) != 0 {
        client_flags |= NBD_FLAG_C_NO_ZEROES;
    }
    stream
        .write_all(&client_flags.to_be_bytes())
        .context("sending NBD client flags")?;

    // Try NBD_OPT_GO first; fall back to NBD_OPT_EXPORT_NAME if the server
    // replies NBD_REP_ERR_UNSUP.
    let name_bytes = export_name.as_bytes();
    let name_len = u32::try_from(name_bytes.len()).context("NBD export name too long")?;
    let opt_len = name_len
        .checked_add(6)
        .context("NBD_OPT_GO payload length overflow")?;
    let mut go_req = Vec::with_capacity(16 + opt_len as usize);
    go_req.extend_from_slice(&NBD_OPT_MAGIC.to_be_bytes());
    go_req.extend_from_slice(&NBD_OPT_GO.to_be_bytes());
    go_req.extend_from_slice(&opt_len.to_be_bytes());
    go_req.extend_from_slice(&name_len.to_be_bytes());
    go_req.extend_from_slice(name_bytes);
    go_req.extend_from_slice(&0u16.to_be_bytes()); // 0 info requests
    stream
        .write_all(&go_req)
        .context("sending NBD_OPT_GO request")?;

    let mut export_size: Option<u64> = None;
    loop {
        let mut hdr = [0u8; 20];
        stream
            .read_exact(&mut hdr)
            .context("reading NBD_OPT_GO reply header")?;
        let rep_magic = u64::from_be_bytes(hdr[0..8].try_into().expect("8 bytes"));
        let rep_opt = u32::from_be_bytes(hdr[8..12].try_into().expect("4 bytes"));
        let rep_type = u32::from_be_bytes(hdr[12..16].try_into().expect("4 bytes"));
        let rep_len = u32::from_be_bytes(hdr[16..20].try_into().expect("4 bytes")) as usize;
        if rep_magic != NBD_REP_MAGIC || rep_opt != NBD_OPT_GO {
            bail!("unexpected NBD option reply header (magic={rep_magic:#x}, opt={rep_opt})");
        }
        if rep_len > MAX_NBD_REP_DATA {
            bail!("NBD option reply payload too large ({rep_len} bytes)");
        }
        let mut data = vec![0u8; rep_len];
        if rep_len > 0 {
            stream
                .read_exact(&mut data)
                .context("reading NBD option reply payload")?;
        }
        match rep_type {
            NBD_REP_INFO => {
                if data.len() >= 2 {
                    let info_type = u16::from_be_bytes([data[0], data[1]]);
                    if info_type == NBD_INFO_EXPORT {
                        if data.len() != 12 {
                            bail!(
                                "invalid NBD_INFO_EXPORT length {} (expected 12)",
                                data.len()
                            );
                        }
                        let sz = u64::from_be_bytes(data[2..10].try_into().expect("8 bytes"));
                        let _tflags = u16::from_be_bytes([data[10], data[11]]);
                        export_size = Some(sz);
                    }
                }
            }
            NBD_REP_ACK => {
                return export_size
                    .context("NBD_OPT_GO succeeded without sending NBD_INFO_EXPORT");
            }
            NBD_REP_ERR_UNSUP => {
                // Fall back to NBD_OPT_EXPORT_NAME.
                let mut exp_req = Vec::with_capacity(16 + name_bytes.len());
                exp_req.extend_from_slice(&NBD_OPT_MAGIC.to_be_bytes());
                exp_req.extend_from_slice(&NBD_OPT_EXPORT_NAME.to_be_bytes());
                exp_req.extend_from_slice(&name_len.to_be_bytes());
                exp_req.extend_from_slice(name_bytes);
                stream
                    .write_all(&exp_req)
                    .context("sending NBD_OPT_EXPORT_NAME fallback")?;
                let mut tail = [0u8; 10];
                stream
                    .read_exact(&mut tail)
                    .context("reading NBD_OPT_EXPORT_NAME response")?;
                let sz = u64::from_be_bytes(tail[0..8].try_into().expect("8 bytes"));
                if (server_flags & NBD_FLAG_NO_ZEROES) == 0 {
                    let mut pad = [0u8; 124];
                    stream
                        .read_exact(&mut pad)
                        .context("reading NBD_OPT_EXPORT_NAME zero padding")?;
                }
                return Ok(sz);
            }
            other if (other & (1 << 31)) != 0 => {
                let msg = String::from_utf8_lossy(&data);
                bail!("NBD_OPT_GO rejected with error {other:#x}: {msg}");
            }
            other => {
                bail!("unexpected NBD_OPT_GO reply type {other:#x}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;
    use std::thread;

    #[derive(Clone, Copy)]
    enum ServerBehavior {
        NormalGo,
        ExportNameFallback,
        FailReadWithErrno(u32),
        WrongHandle,
        BadReplyMagic,
    }

    fn spawn_mock_nbd_server(
        sock_path: PathBuf,
        data: Vec<u8>,
        want_export: String,
        behavior: ServerBehavior,
    ) -> thread::JoinHandle<()> {
        let listener = UnixListener::bind(&sock_path).expect("bind mock nbd socket");
        thread::spawn(move || {
            let Ok((mut s, _)) = listener.accept() else {
                return;
            };
            // Send fixed newstyle server handshake with NO_ZEROES.
            let mut init = [0u8; 18];
            init[0..8].copy_from_slice(&NBD_MAGIC.to_be_bytes());
            init[8..16].copy_from_slice(&NBD_OPT_MAGIC.to_be_bytes());
            let sflags = match behavior {
                ServerBehavior::ExportNameFallback => NBD_FLAG_FIXED_NEWSTYLE,
                _ => NBD_FLAG_FIXED_NEWSTYLE | NBD_FLAG_NO_ZEROES,
            };
            init[16..18].copy_from_slice(&sflags.to_be_bytes());
            s.write_all(&init).unwrap();

            let mut cflags = [0u8; 4];
            s.read_exact(&mut cflags).unwrap();

            loop {
                let mut ohdr = [0u8; 16];
                if s.read_exact(&mut ohdr).is_err() {
                    return;
                }
                let opt = u32::from_be_bytes(ohdr[8..12].try_into().unwrap());
                let olen = u32::from_be_bytes(ohdr[12..16].try_into().unwrap()) as usize;
                let mut obody = vec![0u8; olen];
                if olen > 0 {
                    s.read_exact(&mut obody).unwrap();
                }
                if opt == NBD_OPT_GO {
                    let nlen = u32::from_be_bytes(obody[0..4].try_into().unwrap()) as usize;
                    let name = std::str::from_utf8(&obody[4..4 + nlen]).unwrap();
                    if matches!(behavior, ServerBehavior::ExportNameFallback) {
                        let mut rep = [0u8; 20];
                        rep[0..8].copy_from_slice(&NBD_REP_MAGIC.to_be_bytes());
                        rep[8..12].copy_from_slice(&NBD_OPT_GO.to_be_bytes());
                        rep[12..16].copy_from_slice(&NBD_REP_ERR_UNSUP.to_be_bytes());
                        s.write_all(&rep).unwrap();
                        continue;
                    }
                    assert_eq!(name, want_export);
                    // NBD_REP_INFO (NBD_INFO_EXPORT)
                    let mut info = [0u8; 32];
                    info[0..8].copy_from_slice(&NBD_REP_MAGIC.to_be_bytes());
                    info[8..12].copy_from_slice(&NBD_OPT_GO.to_be_bytes());
                    info[12..16].copy_from_slice(&NBD_REP_INFO.to_be_bytes());
                    info[16..20].copy_from_slice(&12u32.to_be_bytes());
                    info[20..22].copy_from_slice(&NBD_INFO_EXPORT.to_be_bytes());
                    info[22..30].copy_from_slice(&(data.len() as u64).to_be_bytes());
                    info[30..32].copy_from_slice(&0x0003u16.to_be_bytes()); // HAS_FLAGS | READ_ONLY
                    s.write_all(&info).unwrap();

                    let mut ack = [0u8; 20];
                    ack[0..8].copy_from_slice(&NBD_REP_MAGIC.to_be_bytes());
                    ack[8..12].copy_from_slice(&NBD_OPT_GO.to_be_bytes());
                    ack[12..16].copy_from_slice(&NBD_REP_ACK.to_be_bytes());
                    s.write_all(&ack).unwrap();
                    break;
                } else if opt == NBD_OPT_EXPORT_NAME {
                    let name = std::str::from_utf8(&obody).unwrap();
                    assert_eq!(name, want_export);
                    let mut tail = [0u8; 10];
                    tail[0..8].copy_from_slice(&(data.len() as u64).to_be_bytes());
                    tail[8..10].copy_from_slice(&0x0003u16.to_be_bytes());
                    s.write_all(&tail).unwrap();
                    if (sflags & NBD_FLAG_NO_ZEROES) == 0 {
                        s.write_all(&[0u8; 124]).unwrap();
                    }
                    break;
                }
            }

            // Transmission loop.
            loop {
                let mut req = [0u8; 28];
                if s.read_exact(&mut req).is_err() {
                    return;
                }
                let rmagic = u32::from_be_bytes(req[0..4].try_into().unwrap());
                assert_eq!(rmagic, NBD_REQUEST_MAGIC);
                let rtype = u16::from_be_bytes(req[6..8].try_into().unwrap());
                let handle = u64::from_be_bytes(req[8..16].try_into().unwrap());
                let off = u64::from_be_bytes(req[16..24].try_into().unwrap()) as usize;
                let len = u32::from_be_bytes(req[24..28].try_into().unwrap()) as usize;
                if rtype == NBD_CMD_DISC {
                    return;
                }
                assert_eq!(rtype, NBD_CMD_READ);
                let mut rep = [0u8; 16];
                let rep_magic = if matches!(behavior, ServerBehavior::BadReplyMagic) {
                    0xdead_beef
                } else {
                    NBD_SIMPLE_REPLY_MAGIC
                };
                let rep_err = match behavior {
                    ServerBehavior::FailReadWithErrno(e) => e,
                    _ => 0,
                };
                let rep_handle = if matches!(behavior, ServerBehavior::WrongHandle) {
                    handle ^ 1
                } else {
                    handle
                };
                rep[0..4].copy_from_slice(&rep_magic.to_be_bytes());
                rep[4..8].copy_from_slice(&rep_err.to_be_bytes());
                rep[8..16].copy_from_slice(&rep_handle.to_be_bytes());
                let _ = s.write_all(&rep);
                if rep_err == 0 && rep_magic == NBD_SIMPLE_REPLY_MAGIC && rep_handle == handle {
                    let _ = s.write_all(&data[off..off + len]);
                }
            }
        })
    }

    #[test]
    fn parse_nbd_unix_uri_valid_and_invalid() {
        assert_eq!(parse_nbd_unix_uri("/tmp/root.ext4").unwrap(), None);
        assert_eq!(
            parse_nbd_unix_uri("nbd+unix:///run/hotbed/rootfs.nbd").unwrap(),
            Some((PathBuf::from("/run/hotbed/rootfs.nbd"), String::new()))
        );
        assert_eq!(
            parse_nbd_unix_uri("nbd+unix:///run/hotbed/rootfs.nbd?export=snap%201").unwrap(),
            Some((PathBuf::from("/run/hotbed/rootfs.nbd"), "snap 1".into()))
        );
        assert!(parse_nbd_unix_uri("nbd+unix://relative/sock").is_err());
        assert!(parse_nbd_unix_uri("nbd+unix:///").is_err());
        assert!(parse_nbd_unix_uri("nbd+unix:///tmp/s?foo=bar").is_err());
    }

    #[test]
    fn detect_fs_magic_erofs_and_ext4() {
        let mut erofs = vec![0u8; 2048];
        erofs[1024..1028].copy_from_slice(&EROFS_SUPER_MAGIC);
        assert_eq!(detect_fs_magic_bytes(&erofs), Some(RootFsKind::Erofs));

        let mut ext4 = vec![0u8; 2048];
        ext4[1024 + 56..1024 + 58].copy_from_slice(&EXT4_SUPER_MAGIC);
        assert_eq!(detect_fs_magic_bytes(&ext4), Some(RootFsKind::Ext4));

        assert_eq!(detect_fs_magic_bytes(&[0u8; 2048]), None);
    }

    fn test_tempdir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "falsim-ro-block-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn nbd_unix_block_opt_go_and_export_name_fallback() {
        let tmp = test_tempdir("opt-go");
        let data: Vec<u8> = (0..(16 * 4096)).map(|i| (i * 31 % 251) as u8).collect();

        // 1. NBD_OPT_GO with named export.
        let sock1 = tmp.join("go.sock");
        let h1 = spawn_mock_nbd_server(
            sock1.clone(),
            data.clone(),
            "rootfs".into(),
            ServerBehavior::NormalGo,
        );
        let uri1 = PathBuf::from(format!("nbd+unix://{}?export=rootfs", sock1.display()));
        let blk1 = open_read_only_block(&uri1).unwrap();
        assert_eq!(blk1.len(), data.len() as u64);
        let mut out = vec![0u8; 4096];
        blk1.read_exact_at(4096 * 3, &mut out).unwrap();
        assert_eq!(out, &data[4096 * 3..4096 * 4]);
        // Out-of-bounds read fails closed.
        assert!(blk1.read_exact_at(data.len() as u64 - 512, &mut out).is_err());
        drop(blk1);
        h1.join().unwrap();

        // 2. Fallback to NBD_OPT_EXPORT_NAME (with 124 zero-pad bytes).
        let sock2 = tmp.join("exp.sock");
        let h2 = spawn_mock_nbd_server(
            sock2.clone(),
            data.clone(),
            String::new(),
            ServerBehavior::ExportNameFallback,
        );
        let uri2 = PathBuf::from(format!("nbd+unix://{}", sock2.display()));
        let blk2 = open_read_only_block(&uri2).unwrap();
        assert_eq!(blk2.len(), data.len() as u64);
        blk2.read_exact_at(0, &mut out).unwrap();
        assert_eq!(out, &data[..4096]);
        drop(blk2);
        h2.join().unwrap();
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn nbd_unix_block_rejects_server_errors_and_protocol_mismatches() {
        let tmp = test_tempdir("errors");
        let data = vec![0xabu8; 4096];
        for (idx, behavior) in [
            ServerBehavior::FailReadWithErrno(5),
            ServerBehavior::WrongHandle,
            ServerBehavior::BadReplyMagic,
        ]
        .into_iter()
        .enumerate()
        {
            let sock = tmp.join(format!("err-{idx}.sock"));
            let h = spawn_mock_nbd_server(sock.clone(), data.clone(), String::new(), behavior);
            let blk = NbdUnixBlock::connect(&sock, "").unwrap();
            let mut out = vec![0u8; 512];
            assert!(
                blk.read_exact_at(0, &mut out).is_err(),
                "behavior {idx} must fail closed"
            );
            drop(blk);
            h.join().unwrap();
        }
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
