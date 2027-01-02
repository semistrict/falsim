//! Where Falsim keeps runs, images and keyframes, and where it finds the
//! guest it boots.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use falsim_store::LockFile;

/// The guest kernel and initramfs. The Nix package sets these to store
/// paths, the release tarball's launcher to the files beside it, and in a
/// checkout `nix develop` does.
pub const ENV_KERNEL: &str = "FALSIM_KERNEL";
pub const ENV_INITRD: &str = "FALSIM_INITRD";

/// The kernel package's `debug` output, its DWARF by build ID, for
/// `falsim gdb`; optional.
pub const ENV_KERNEL_DEBUG: &str = "FALSIM_KERNEL_DEBUG";

/// How images are built, for the directory they are cached in: 2 since
/// image builds ignore SOURCE_DATE_EPOCH, which before then made an image
/// built in a Nix development shell differ from one built outside; 3 since
/// image builds compress the file data.
const IMAGES: &str = "3";

/// Overrides the data directory, which is otherwise under XDG_DATA_HOME.
pub const ENV_HOME: &str = "FALSIM_HOME";

/// The file in the home that a process adding images or runs holds a
/// shared lock on, and `falsim gc` an exclusive one. The kernel drops a
/// lock when its process dies, however it dies.
const LOCK: &str = "lock";

/// The file in the home that a process registering a run, writing its
/// directory and manifest, holds a shared lock on, and one removing runs
/// an exclusive one from listing them to deleting them. A fork registered
/// between the two would name a parent the removal deletes.
const RUNS_LOCK: &str = "runs.lock";

/// A process's hold on the home while it packs images, executes runs or
/// mounts an image in a shell: `falsim gc` refuses while any is held, since
/// an image just packed is named by no run until the run's manifest is
/// written. Let go when dropped.
#[derive(Debug)]
pub struct InUse {
    _lock: LockFile,
}

/// A process's hold on the runs while it registers one: its directory,
/// its executing lock and its manifest. Let go when dropped.
#[derive(Debug)]
pub struct Registering {
    _lock: LockFile,
}

/// The runs held by one process alone while it lists and removes them,
/// so no run is registered between the listing and the deletion. Let go
/// when dropped.
#[derive(Debug)]
pub struct Removing {
    _lock: LockFile,
}

/// The home held by one process alone, as `falsim gc` holds it while it
/// removes what no run uses. Let go when dropped.
#[derive(Debug)]
pub struct Alone {
    _lock: LockFile,
}

#[derive(Clone, Debug)]
pub struct Home {
    pub(crate) forks: crate::cluster_session::warm::Slot,
    root: PathBuf,
    oci: PathBuf,
    project: PathBuf,
    entry_dir: Option<PathBuf>,
    isolated: bool,
}

/// The variable naming the data directory the default home is under.
const ENV_XDG_DATA: &str = "XDG_DATA_HOME";

/// The user's home directory, under which the data directory is when
/// XDG_DATA_HOME names none.
const ENV_USER_HOME: &str = "HOME";

/// The data directory under the user's home, as the XDG spec defaults it.
const USER_DATA_DIR: &str = ".local/share";

/// The default home's directory under the data directory.
const DEFAULT_HOME_DIR: &str = "falsim";

fn ebpf_cache_from(
    oci: &Path,
    isolated: bool,
    var: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> PathBuf {
    let set = |name: &str| var(name).filter(|v| !v.is_empty());
    let raw = if let Some(dir) = set("FALSIM_EBPF_CACHE_DIR") {
        PathBuf::from(dir)
    } else if let Some(cache) = set(falsim_trace::release::ENV_CACHE_DIR) {
        PathBuf::from(cache).join("ebpf")
    } else if !isolated
        && set(ENV_HOME).is_none()
        && let Ok(cache) = falsim_trace::release::cache_dir_from(&var)
    {
        cache.join("ebpf")
    } else {
        oci.join("ebpf")
    };
    std::path::absolute(&raw).unwrap_or(raw)
}

/// Where the home is: FALSIM_HOME, else falsim under XDG_DATA_HOME, else
/// under ~/.local/share, each variable read through `var`. A variable set
/// to nothing counts as unset, as the XDG spec has it: an empty path would
/// otherwise name the working directory, and a script whose variable was
/// never set would make a home wherever it runs.
fn root_from(var: impl Fn(&str) -> Option<std::ffi::OsString>) -> Result<PathBuf> {
    let set = |name: &str| var(name).filter(|value| !value.is_empty());
    if let Some(dir) = set(ENV_HOME) {
        return Ok(PathBuf::from(dir));
    }
    let data = set(ENV_XDG_DATA)
        .map(PathBuf::from)
        .or_else(|| set(ENV_USER_HOME).map(|h| Path::new(&h).join(USER_DATA_DIR)))
        .context("neither XDG_DATA_HOME nor HOME is set")?;
    Ok(data.join(DEFAULT_HOME_DIR))
}

impl Home {
    /// Locate the current project without creating a store. Listing runs in a
    /// project that has never recorded anything must work on read-only media.
    pub fn open() -> Result<Home> {
        let project = std::env::current_dir()?;
        let oci = root_from(|name| std::env::var_os(name))?;
        Self::new(project.join(".falsim/.staging"), project, oci, false)
    }

    /// Construct an isolated project and image cache under a caller-owned root.
    pub fn at(root: PathBuf) -> Result<Home> {
        fs::create_dir_all(&root)?;
        let home = Self::new(root.clone(), root.clone(), root.join("oci"), true)?;
        fs::create_dir_all(home.runs())?;
        fs::create_dir_all(home.clusters())?;
        fs::create_dir_all(home.images())?;
        Ok(home)
    }

    fn new(root: PathBuf, project: PathBuf, oci: PathBuf, isolated: bool) -> Result<Self> {
        Ok(Home {
            forks: Default::default(),
            root,
            project: project.canonicalize()?,
            oci,
            entry_dir: None,
            isolated,
        })
    }

    /// The input path defines the store. Its contents only affect cache keys.
    pub fn with_entry_point(&self, entry: &Path) -> Result<Self> {
        let full = self.project.join(entry);
        let path = match full.canonicalize() {
            Ok(path) => path,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => full,
            Err(e) => return Err(e.into()),
        };
        let relative = path.strip_prefix(&self.project).unwrap_or(&path);
        let digest = blake3::hash(relative.as_os_str().as_encoded_bytes()).to_hex();
        let mut slug: String = path
            .file_name()
            .context("entry point requires a filename")?
            .to_string_lossy()
            .chars()
            .take(80)
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        while slug.contains("..") {
            slug = slug.replace("..", "_");
        }
        let mut scoped = self.clone();
        scoped.entry_dir = Some(self.clusters().join(format!("{slug}-{}", &digest[..16])));
        Ok(scoped)
    }

    /// Keep forks with the selected recording even when several entry points
    /// in the project use the same cluster name.
    pub fn for_recording(&self, dir: &Path) -> Result<Self> {
        let mut home = self.clone();
        if dir.parent() == Some(self.clusters().as_path())
            && crate::session_db::SessionDb::open_readonly(&crate::session_db::cluster_db_path(
                dir,
            ))?
            .session_kind()?
                == "fork_tree"
        {
            home.entry_dir = Some(dir.to_owned());
        }
        Ok(home)
    }

    pub fn entry_dir(&self) -> Option<&Path> {
        self.entry_dir.as_deref()
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn runs(&self) -> PathBuf {
        self.root.join("runs")
    }

    /// Project recordings grouped by the entry point that started them.
    pub fn clusters(&self) -> PathBuf {
        self.project.join(".falsim")
    }

    /// Where images are cached, by what went into them. The directory is
    /// named for how images are built, IMAGES, so an image an earlier way
    /// of building made is not taken for one this way makes; the runs that
    /// booted it still name it where it was.
    pub fn images(&self) -> PathBuf {
        self.image_cache().join(IMAGES)
    }

    /// Prepare the cache when a root filesystem needs packing.
    pub fn images_for_write(&self) -> Result<PathBuf> {
        let dir = self.images();
        fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
        Ok(dir)
    }

    /// The directory that holds the image cache of each way of building
    /// images, and the images of the first way at its top.
    pub fn image_cache(&self) -> PathBuf {
        self.root.join("images")
    }

    /// Global OCI metadata and whole image blobs.
    pub fn oci_cache(&self) -> PathBuf {
        self.oci.clone()
    }

    /// Global content-hashed Rust-to-eBPF compilation cache.
    ///
    /// Resolution order:
    /// 1. `FALSIM_EBPF_CACHE_DIR` when set
    /// 2. `<FALSIM_CACHE_DIR>/ebpf` when `FALSIM_CACHE_DIR` is set
    /// 3. `${XDG_CACHE_HOME:-$HOME/.cache}/falsim/ebpf` for default non-isolated
    ///    homes when `FALSIM_HOME` is unset
    /// 4. `<oci_cache>/ebpf` (isolated `Home::at` or explicit `FALSIM_HOME`)
    ///
    /// Resolved against the current directory so child builds remain valid
    /// after changing working directory.
    pub fn ebpf_cache(&self) -> PathBuf {
        ebpf_cache_from(&self.oci, self.isolated, |k| std::env::var_os(k))
    }

    /// The kernel, initramfs and image of each imported replayable run,
    /// by run id.
    pub fn inputs(&self) -> PathBuf {
        self.root.join("inputs")
    }

    /// The page store every run's keyframes share.
    pub fn store(&self) -> PathBuf {
        self.root.join("store")
    }

    /// Real-disk spill directory for unlinked CoW virtual disk backing files
    /// (honors `FALSIM_DISK_DIR` when set, otherwise `<home>/tmp/disks` to keep
    /// multi-GiB virtual disks off RAM-backed Linux `/tmp` `tmpfs`).
    pub fn disks(&self) -> PathBuf {
        if let Some(dir) = std::env::var_os("FALSIM_DISK_DIR").filter(|v| !v.is_empty()) {
            return PathBuf::from(dir);
        }
        self.root.join("tmp").join("disks")
    }

    /// Registry of live exported `save_snapshot` files whose RAM and disk pages
    /// live in `home.store()`, scanned by `falsim gc` so exported snapshots stay
    /// protected until the user deletes them.
    pub fn snapshot_roots(&self) -> PathBuf {
        self.root.join("snapshot-roots")
    }

    /// Content-addressed copies of mounted regular files frozen when a failing
    /// run exports a `repro.json`, so `replay-repro` reproduces even after the
    /// original binary is rebuilt or deleted.
    pub fn repro_inputs(&self) -> PathBuf {
        self.root.join("repro-inputs")
    }

    /// The source files read out of each run's VM, by run id (see
    /// [`crate::source_cache`]).
    pub fn source_cache(&self) -> PathBuf {
        self.root.join("cache").join("sources")
    }

    /// The source files each program or library names, by build ID (see
    /// [`crate::source_lists`]).
    pub fn source_lists(&self) -> PathBuf {
        self.root.join("cache").join("source-lists")
    }

    /// The caches of the debuginfod servers `falsim gdb` starts, one
    /// directory for each session running at once.
    pub fn debuginfod_cache(&self) -> PathBuf {
        self.root.join("cache").join("debuginfod")
    }

    fn lock_file(&self, name: &str) -> Result<LockFile> {
        fs::create_dir_all(&self.root)
            .with_context(|| format!("creating {}", self.root.display()))?;
        let path = self.root.join(name);
        falsim_store::open_lock(&path).with_context(|| format!("creating {}", path.display()))
    }

    /// Holds the home in use until the result is dropped, waiting first
    /// for a `falsim gc` that has it alone.
    pub fn in_use(&self) -> Result<InUse> {
        let lock = self.lock_file(LOCK)?;
        match lock.try_lock_shared() {
            Ok(()) => {}
            Err(fs::TryLockError::WouldBlock) => {
                eprintln!("falsim: waiting for falsim gc to finish");
                lock.lock_shared()
                    .with_context(|| format!("locking {}", self.root.display()))?;
            }
            Err(fs::TryLockError::Error(e)) => {
                return Err(e).with_context(|| format!("locking {}", self.root.display()));
            }
        }
        Ok(InUse { _lock: lock })
    }

    /// Holds the runs while this process registers one, waiting first
    /// for a removal that has them alone.
    pub fn registering(&self) -> Result<Registering> {
        let lock = self.lock_file(RUNS_LOCK)?;
        lock.lock_shared()
            .with_context(|| format!("locking the runs in {}", self.root.display()))?;
        Ok(Registering { _lock: lock })
    }

    /// The runs to this process alone, from listing them to deleting
    /// some, waiting first for any registration under way.
    pub fn removing(&self) -> Result<Removing> {
        let lock = self.lock_file(RUNS_LOCK)?;
        lock.lock()
            .with_context(|| format!("locking the runs in {}", self.root.display()))?;
        Ok(Removing { _lock: lock })
    }

    /// The home to this process alone, or None while another process holds
    /// it in use or alone.
    pub fn alone(&self) -> Result<Option<Alone>> {
        let lock = self.lock_file(LOCK)?;
        match lock.try_lock() {
            Ok(()) => Ok(Some(Alone { _lock: lock })),
            Err(fs::TryLockError::WouldBlock) => Ok(None),
            Err(fs::TryLockError::Error(e)) => {
                Err(e).with_context(|| format!("locking {}", self.root.display()))
            }
        }
    }
}

/// The disk space the files under `dir` take.
pub fn bytes_under(dir: &Path) -> u64 {
    use std::os::unix::fs::MetadataExt;
    /// st_blocks counts 512-byte blocks whatever the file system's own.
    const BLOCK: u64 = 512;
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let mut total = 0;
    for entry in entries.flatten() {
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if meta.is_dir() {
            total += bytes_under(&entry.path());
            continue;
        }
        total += meta.blocks() * BLOCK;
    }
    total
}

/// The guest pieces named by the environment.
#[derive(Clone, Debug)]
pub struct Guest {
    pub kernel: PathBuf,
    pub initrd: PathBuf,
    pub kernel_debug: Option<PathBuf>,
}

impl Guest {
    pub fn from_env() -> Result<Guest> {
        let kernel_filename = if cfg!(target_arch = "aarch64") {
            "Image"
        } else {
            "vmlinux"
        };
        let bundled_dir = std::env::current_exe().ok().and_then(|exe| {
            let exe = fs::canonicalize(&exe).unwrap_or(exe);
            let bin_dir = exe.parent()?;
            let candidates = [
                bin_dir.join("../share/falsim"),
                bin_dir.join("share/falsim"),
                bin_dir.join("guest"),
            ];
            candidates
                .into_iter()
                .find(|dir| dir.join(kernel_filename).is_file() && dir.join("initrd").is_file())
        });
        let resolve = |name: &str, filename: &str| {
            std::env::var_os(name)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .or_else(|| bundled_dir.as_ref().map(|d| d.join(filename)))
                .with_context(|| {
                    format!(
                        "{name} is not set and no bundled guest {filename} was found next to the \
                         falsim binary; set {ENV_KERNEL} and {ENV_INITRD}, run it \
                         through Nix, or download the guest bundle from \
                         https://github.com/semistrict/falsim/releases"
                    )
                })
        };
        Ok(Guest {
            kernel: resolve(ENV_KERNEL, kernel_filename)?,
            initrd: resolve(ENV_INITRD, "initrd")?,
            kernel_debug: std::env::var_os(ENV_KERNEL_DEBUG)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from),
        })
    }
}

#[cfg(test)]
mod tests {
    // Where the home is, from the environment as a lookup the test gives,
    // so no test sets the process's own variables.
    use super::*;
    use std::ffi::OsString;

    /// A lookup that answers the variables in `set` and no others.
    fn vars(set: &[(&str, &str)]) -> impl Fn(&str) -> Option<OsString> {
        let set: Vec<(String, OsString)> = set
            .iter()
            .map(|(k, v)| (k.to_string(), OsString::from(v)))
            .collect();
        move |name| set.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone())
    }

    #[test]
    fn entry_paths_are_stable_and_local_to_the_project() {
        let root = std::env::temp_dir().join(format!("falsim-entry-{}", std::process::id()));
        let project = root.join("project");
        let oci = root.join("images");
        fs::create_dir_all(&project).unwrap();
        let home = Home::new(
            project.join(".falsim/.staging"),
            project.clone(),
            oci.clone(),
            false,
        )
        .unwrap();
        let entry = project.join("suite.ts");
        fs::write(&entry, "first").unwrap();
        let a = home.with_entry_point(&entry).unwrap();
        fs::write(&entry, "second").unwrap();
        let b = home.with_entry_point(Path::new("./suite.ts")).unwrap();
        let c = home.with_entry_point(Path::new("tests/suite.ts")).unwrap();
        assert_eq!(a.entry_dir(), b.entry_dir());
        assert_ne!(a.entry_dir(), c.entry_dir());
        assert_eq!(
            a.entry_dir().unwrap().parent(),
            Some(project.canonicalize().unwrap().join(".falsim").as_path())
        );
        assert!(!oci.exists());
        assert!(!home.clusters().exists());
        let _in_use = a.in_use().unwrap();
        assert!(a.root().join(LOCK).exists());
        assert!(!a.image_cache().exists());
        assert!(a.images_for_write().unwrap().is_dir());
        assert!(!a.entry_dir().unwrap().exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn an_empty_variable_counts_as_unset() {
        // FALSIM_HOME and XDG_DATA_HOME set to nothing, as a script with an
        // unset variable writes them: the home is the default under HOME,
        // not the working directory an empty path would name.
        let lookup = vars(&[("FALSIM_HOME", ""), ("XDG_DATA_HOME", ""), ("HOME", "/h")]);
        assert_eq!(
            root_from(lookup).unwrap(),
            PathBuf::from("/h/.local/share/falsim")
        );
    }

    #[test]
    fn falsim_home_then_xdg_data_home_then_home() {
        // Each variable that names a directory wins over the ones after it.
        let all = vars(&[
            ("FALSIM_HOME", "/r"),
            ("XDG_DATA_HOME", "/x"),
            ("HOME", "/h"),
        ]);
        assert_eq!(root_from(all).unwrap(), PathBuf::from("/r"));
        let data = vars(&[("XDG_DATA_HOME", "/x"), ("HOME", "/h")]);
        assert_eq!(root_from(data).unwrap(), PathBuf::from("/x/falsim"));
        assert!(root_from(vars(&[("HOME", "")])).is_err());
    }

    #[test]
    fn ebpf_cache_defaults_under_falsim_cache_dir_and_preserves_overrides() {
        let oci = PathBuf::from("/oci");
        assert_eq!(
            ebpf_cache_from(
                &oci,
                false,
                vars(&[
                    ("FALSIM_EBPF_CACHE_DIR", "/explicit-ebpf"),
                    ("FALSIM_CACHE_DIR", "/cache"),
                ])
            ),
            PathBuf::from("/explicit-ebpf")
        );
        assert_eq!(
            ebpf_cache_from(&oci, false, vars(&[("FALSIM_CACHE_DIR", "/cache")])),
            PathBuf::from("/cache/ebpf")
        );
        assert_eq!(
            ebpf_cache_from(&oci, true, vars(&[("FALSIM_CACHE_DIR", "/cache")])),
            PathBuf::from("/cache/ebpf")
        );
        assert_eq!(
            ebpf_cache_from(&oci, false, vars(&[("HOME", "/h")])),
            PathBuf::from("/h/.cache/falsim/ebpf")
        );
        assert_eq!(
            ebpf_cache_from(
                &oci,
                false,
                vars(&[("XDG_CACHE_HOME", "/xdg-cache"), ("HOME", "/h")])
            ),
            PathBuf::from("/xdg-cache/falsim/ebpf")
        );
        assert_eq!(
            ebpf_cache_from(&oci, false, vars(&[("FALSIM_HOME", "/home"), ("HOME", "/h")])),
            PathBuf::from("/oci/ebpf")
        );
        assert_eq!(
            ebpf_cache_from(&oci, true, vars(&[("HOME", "/h")])),
            PathBuf::from("/oci/ebpf")
        );
    }
}
