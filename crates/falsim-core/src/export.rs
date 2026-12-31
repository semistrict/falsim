//! Runs as single files.
//!
//! A `.fls` file is a tar archive compressed with zstd. It always holds the
//! run's `manifest.json` and `trace.bin`, which is everything the scrubber
//! needs to show the run, `summary.txt`, the run in plain text as `falsim
//! summary` prints it, for a person or a program without the scrubber, and
//! the desktop app's bookmarks of the run when it has any. An export
//! written with answers carries what a replay found at the run's failing
//! step, its broken assertions and its bookmarks (see
//! [`falsim_trace::answers`]). A replayable export adds what another
//! machine needs to run it again: the cluster keyframes, their pages, the input image,
//! and the guest kernel and initramfs the run booted.
//!
//! ```text
//! manifest.json
//! summary.txt
//! trace.bin
//! bookmarks.json               when the run has bookmarks
//! answers.json                 with answers only: the index
//! answers/<n>                  with answers only: a file's bytes
//! cluster/                     cluster manifest, network and sibling traces
//! keyframes/<index>.ckf        replayable only
//! pages/<hex hash>             replayable only: 4 KiB page contents
//! inputs/<node>/inputs/kernel                replayable only
//! inputs/<node>/inputs/initrd                replayable only
//! inputs/<node>/inputs/image.erofs           replayable only, when the run has an image
//! ```

mod cluster;

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use falsim_store::{Store, hex};

use crate::home::Home;
use crate::run::{BOOKMARKS, MANIFEST, Manifest, Run, SpecExt, TRACE};
use crate::session_db::{SessionDb, cluster_chunks_dir, cluster_db_path};
use falsim_trace::answers::{ANSWERS, Packed};
pub use falsim_trace::export::Contents;
use falsim_trace::export::{
    COMPRESSION_LEVEL, Flow, IMAGE, INITRD, INPUTS_DIR, KERNEL, MAX_BOOKMARKS, Member, PAGES_DIR,
    layer_name,
};
use falsim_trace::summary::{self, Recording, SUMMARY};

const PAGE_SIZE: usize = 4096;

/// Writes `run` to `out` as a `.fls` file. The export is written under a
/// temporary name beside `out` and renamed into place once it is whole,
/// so an export that fails leaves a file already at `out` as it was.
pub fn export(home: &Home, run: &Run, contents: Contents, out: &Path) -> Result<()> {
    export_answering(home, run, contents, None, out)
}

/// Writes `run` to `out` as [`export`] does, with `answers`, what a replay
/// of the run found, packed in after the bookmarks.
pub fn export_with_answers(
    home: &Home,
    run: &Run,
    contents: Contents,
    answers: &Packed,
    out: &Path,
) -> Result<()> {
    export_answering(home, run, contents, Some(answers), out)
}

/// Writes `run` to `out`, with `answers` when there are some.
fn export_answering(
    home: &Home,
    run: &Run,
    contents: Contents,
    answers: Option<&Packed>,
    out: &Path,
) -> Result<()> {
    let create =
        |path: &Path| File::create(path).with_context(|| format!("creating {}", out.display()));

    // A destination that is not a regular file, such as a pipe, has no
    // earlier export to lose and cannot be renamed over, so the export is
    // written straight into it.
    if fs::metadata(out).is_ok_and(|meta| !meta.is_file()) {
        return write_export(home, run, (contents, answers), create(out)?);
    }

    // Any other destination is written beside itself and renamed into
    // place. A destination that is a symbolic link stays one: the file
    // the link names is the one replaced.
    let dest = fs::canonicalize(out).unwrap_or_else(|_| out.to_path_buf());
    let tmp = crate::image::temp_beside(&dest);
    let written = create(&tmp)
        .and_then(|file| write_export(home, run, (contents, answers), file))
        .and_then(|()| crate::image::place(&tmp, &dest));
    if written.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    written
}

/// Writes `run` into `file` as a `.fls` file, with `answers` when there
/// are some.
fn write_export(
    home: &Home,
    run: &Run,
    (contents, answers): (Contents, Option<&Packed>),
    file: File,
) -> Result<()> {
    let encoder = zstd::Encoder::new(file, COMPRESSION_LEVEL)?;
    let mut tar = tar::Builder::new(encoder);
    tar.mode(tar::HeaderMode::Deterministic);
    // Kernels and image layers can have holes on the exporting host.
    // The importer accepts regular files only. Let zstd compress the zeros.
    tar.sparse(false);

    // Keyframes a run shares with another travel in a replayable export as
    // its own, so the manifest names no other run's.
    let mut manifest = run.manifest.clone();
    manifest.shared_keyframes = None;
    append_bytes(&mut tar, MANIFEST, &serde_json::to_vec_pretty(&manifest)?)?;

    // The run in plain text, the bytes `falsim summary` prints, early in
    // the archive for a reader that stops after it.
    let said = summary::summary(Recording::of(&run.manifest, run.trace()?), None);
    append_bytes(&mut tar, SUMMARY, said.as_bytes())?;
    let (cluster, selected) = run
        .cluster()?
        .context("export requires a cluster recording")?;
    let name = cluster
        .dir
        .file_name()
        .and_then(|s| s.to_str())
        .context("invalid entry point")?;
    let _read = crate::cluster_session::lock_cluster_read(home, name)?;
    cluster::write(&mut tar, &cluster, selected, name)?;
    let mut db = SessionDb::open_readonly(&cluster_db_path(&cluster.dir))?;
    let chunks = cluster_chunks_dir(&cluster.dir);
    let pages = chunks
        .is_dir()
        .then(|| Store::inspect(&chunks))
        .transpose()?;
    let key = format!("{}/{selected}/{BOOKMARKS}", cluster.manifest.id);
    if let Some(bookmarks) = db.get_blob(&key, pages.as_ref())? {
        if bookmarks.len() as u64 > MAX_BOOKMARKS {
            bail!("bookmarks exceed {MAX_BOOKMARKS} bytes");
        }
        append_bytes(&mut tar, BOOKMARKS, &bookmarks)?;
    }

    // The answers, before anything only a replay needs, where a reader
    // that stops at the first of those still finds them.
    if let Some(packed) = answers {
        append_bytes(&mut tar, ANSWERS, &serde_json::to_vec(&packed.answers)?)?;
        for (name, bytes) in &packed.members {
            append_bytes(&mut tar, name, bytes)?;
        }
    }

    if contents == Contents::Replayable {
        cluster::write_replay(&mut tar, &cluster)?;
    }

    tar.into_inner()?.finish()?.sync_all()?;
    Ok(())
}

/// Adds a file with these contents, its metadata fixed so the same run
/// exports to the same bytes.
fn append_bytes<W: Write>(tar: &mut tar::Builder<W>, name: &str, bytes: &[u8]) -> Result<()> {
    let mut header = tar::Header::new_gnu();
    header.set_size(bytes.len() as u64);
    header.set_mode(0o644);
    header.set_mtime(0);
    header.set_cksum();
    tar.append_data(&mut header, name, bytes)?;
    Ok(())
}

/// What `falsim import` and the app take a URL by: http and https.
const URL_SCHEMES: &[&str] = &["https://", "http://"];

/// Whether `source` names a URL to download rather than a file.
pub fn is_url(source: &str) -> bool {
    URL_SCHEMES.iter().any(|scheme| source.starts_with(scheme))
}

/// Reads a `.fls` file into the home and returns the run. A replayable
/// export's inputs land in the home too, and its manifest is rewritten to
/// point at them. A finished copy of the run already in the home keeps
/// its manifest and its inputs, and takes only the keyframes and
/// bookmarks it lacks.
pub fn import(home: &Home, file: &Path) -> Result<Run> {
    let reader = File::open(file).with_context(|| format!("opening {}", file.display()))?;
    import_from(home, reader, &file.display().to_string())
}

/// Downloads a `.fls` file from `url` into the home, unpacking it as it
/// arrives, and returns the run.
pub fn import_url(home: &Home, url: &str) -> Result<Run> {
    let response = ureq::get(url)
        .call()
        .with_context(|| format!("downloading {url}"))?;
    let reader = response.into_body().into_reader();
    import_from(home, reader, url)
}

/// What an import's staging directory in the home's root is named, before
/// the id of the importing process.
const STAGING_PREFIX: &str = "importing-";

/// The id of the process whose import staged into `dir`, when `dir` is
/// named as a staging directory is. None for any other name.
pub(crate) fn staging_writer(dir: &Path) -> Option<u32> {
    let name = dir.file_name()?.to_str()?;
    name.strip_prefix(STAGING_PREFIX)?.parse().ok()
}

/// Reads an export from `reader` into the home; `source` names it in
/// errors. An import that is killed leaves its staging directory, which
/// `falsim gc` removes.
fn import_from(home: &Home, reader: impl Read, source: &str) -> Result<Run> {
    let staging = home
        .root()
        .join(format!("{STAGING_PREFIX}{}", std::process::id()));
    let _ = fs::remove_dir_all(&staging);
    let contents = staging.join("contents");
    fs::create_dir_all(&contents)?;
    let result = unpack_and_place(home, reader, source, &contents);
    let _ = fs::remove_dir_all(&staging);
    result
}

fn unpack_and_place(home: &Home, reader: impl Read, source: &str, staging: &Path) -> Result<Run> {
    let decoder = zstd::Decoder::new(reader)?;
    let mut store: Option<Store> = None;
    // Publish bounded batches into a private page store. No archive
    // member can alias its database or its packs.
    let mut pages = Vec::new();
    let flush = |pages: &mut Vec<(String, Vec<u8>)>, store: &mut Store| -> Result<()> {
        let data = pages
            .iter()
            .map(|(_, bytes)| bytes.as_slice())
            .collect::<Vec<_>>();
        let hashes = store.put_all(&data)?;
        for ((name, _), hash) in pages.drain(..).zip(hashes) {
            if hex(&hash) != name {
                bail!("page {name} in {source} does not match its contents");
            }
        }
        Ok(())
    };

    // Pages go straight into the store; everything else is staged. The
    // walk refuses a path that is not plain names and any member that is
    // not a file or a directory.
    falsim_trace::export::walk(decoder, |path, member, size, reader| {
        // Bookmarks are notes, never larger than MAX_BOOKMARKS.
        if member == Member::Bookmarks && size > MAX_BOOKMARKS {
            bail!("{source} holds bookmarks over {MAX_BOOKMARKS} bytes");
        }

        // A page is PAGE_SIZE bytes, so nothing longer is read into memory.
        if member == Member::Page {
            if size != PAGE_SIZE as u64 {
                bail!(
                    "page {} in {source} is not {PAGE_SIZE} bytes",
                    path.display()
                );
            }
            let mut page = vec![0u8; PAGE_SIZE];
            reader.read_exact(&mut page)?;
            let store = match &mut store {
                Some(s) => s,
                None => store.insert(Store::open(&cluster_chunks_dir(
                    staging.parent().context("missing import workdir")?,
                ))?),
            };
            let named = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default();
            pages.push((named.to_owned(), page));
            if pages.len() == 2048 {
                flush(&mut pages, store)?;
            }
            return Ok(Flow::Continue);
        }
        let target = staging.join(path);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut out = File::create(&target)?;
        std::io::copy(reader, &mut out)?;
        Ok(Flow::Continue)
    })
    .with_context(|| format!("reading {source}"))?;
    if let Some(store) = &mut store {
        flush(&mut pages, store)?;
        store.sync()?;
    }
    if !staging.join(cluster::HEADER).is_file() {
        bail!("the export has no cluster recording");
    }
    cluster::place(home, staging, source, store.as_ref())
}

/// Checks that the kernel, initramfs, image and layers staged in
/// `staging` are the inputs of the run `manifest` names: with them the
/// manifest's spec hashes to the manifest's run id, and the image and
/// each layer have the hash the spec names. An export whose inputs were
/// changed after it was written, or that lacks one, is refused, so no
/// replay here boots other inputs under the run's id. `source` names the
/// export in errors.
fn verify_inputs(manifest: &Manifest, staging: &Path, source: &str) -> Result<()> {
    let id = &manifest.id;

    // A run's id hashes its kernel and initramfs by their contents, and
    // every other field of its spec as the manifest has it.
    let mut spec = manifest.spec.clone();
    spec.kernel = staging.join(KERNEL);
    spec.initrd = staging.join(INITRD);
    for input in [&spec.kernel, &spec.initrd] {
        if !input.is_file() {
            bail!("{source} carries inputs for run {id} without its kernel or its initrd");
        }
    }
    if spec.id() != *id {
        bail!(
            "the kernel and initrd {source} carries do not make run {id}, which its \
             manifest names; the export was changed after it was written"
        );
    }

    // The image and the layers count by the hashes the spec names.
    let image = staging.join(IMAGE);
    match (&manifest.spec.image_hash, image.is_file()) {
        (None, false) => {}
        (Some(_), false) => bail!("{source} carries inputs for run {id} without its image"),
        (None, true) => bail!("{source} carries an image, and run {id} booted none"),
        (Some(hash), true) => {
            if crate::image::hash_file(&image)? != *hash {
                bail!("the image {source} carries is not the one run {id} booted");
            }
        }
    }
    for (i, layer) in manifest.spec.layers.iter().enumerate() {
        let staged = staging.join(layer_name(i));
        if !staged.is_file() {
            bail!("{source} carries inputs for run {id} without its layer {i}");
        }
        if crate::image::hash_file(&staged)? != layer.hash {
            bail!("the layer {i} {source} carries is not the one run {id} booted");
        }
    }
    if staging
        .join(layer_name(manifest.spec.layers.len()))
        .exists()
    {
        bail!("{source} carries more layers than run {id} booted");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    // Imports of exports built in memory into a home in a temporary
    // directory: what an import refuses, and what it keeps of a copy of
    // the run already there. No VM runs.
    use super::*;
    use crate::run::tests::manifest;
    use crate::run::{BOOKMARKS, RunOutcome};

    /// The id the tests' runs go by.
    const ID: &str = "0123456789abcdef";

    /// One entry of a test export.
    enum Entry<'a> {
        File(&'a str, &'a [u8]),
        Symlink(&'a str, &'a Path),
    }

    /// An export holding `entries`, compressed as `export` compresses.
    fn archive(entries: &[Entry]) -> Vec<u8> {
        let mut tar = tar::Builder::new(Vec::new());
        for entry in entries {
            match entry {
                Entry::File(name, bytes) => append_bytes(&mut tar, name, bytes).unwrap(),
                Entry::Symlink(name, target) => {
                    let mut header = tar::Header::new_gnu();
                    header.set_entry_type(tar::EntryType::Symlink);
                    header.set_size(0);
                    tar.append_link(&mut header, name, target).unwrap();
                }
            }
        }
        zstd::encode_all(&tar.into_inner().unwrap()[..], COMPRESSION_LEVEL).unwrap()
    }

    /// A manifest for run `id` that says it finished, with a trace hash
    /// that matches no trace.
    fn finished(id: &str) -> Vec<u8> {
        let mut m = manifest(id, "test", 0);
        m.outcome = Some(RunOutcome {
            stop: falsim_trace::stop::Stop::PoweredOff,
            step: 1,
            virtual_ns: 0,
            status: Some(0),
            wall_ms: 0,
        });
        m.trace_hash = Some("0".repeat(64));
        serde_json::to_vec_pretty(&m).unwrap()
    }

    /// A home in a fresh temporary directory.
    fn home(name: &str) -> Home {
        let dir = std::env::temp_dir().join(format!("falsim-import-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        Home::at(dir).unwrap()
    }

    fn import_bytes(home: &Home, bytes: &[u8]) -> Result<Run> {
        import_from(home, bytes, "the test export")
    }

    fn blake3_hex(bytes: &[u8]) -> String {
        blake3::hash(bytes).to_hex().to_string()
    }

    fn replayable_run(home: &Home, name: &str) -> Run {
        let mut m = crate::cluster_session::test_cluster_manifest(&["main", "peer"]);
        m.name = name.into();
        let home = home.with_entry_point(Path::new(name)).unwrap();
        let dir = home.entry_dir().unwrap();
        let mut db = SessionDb::create(&cluster_db_path(dir), "fork_tree").unwrap();
        for node in &mut m.nodes {
            node.spec.kernel = home.root().join("kernel");
            node.spec.initrd = home.root().join("initrd");
            fs::write(&node.spec.kernel, b"kernel").unwrap();
            fs::write(&node.spec.initrd, b"initrd").unwrap();
        }
        let traces = vec![vec![], vec![]];
        m.trace_hash = Some(crate::session_db::compute_trace_hash_in_memory(
            &[],
            &traces,
        ));
        db.write_run_recording(&m, None, &[], &[], &traces, false)
            .unwrap();
        crate::cluster::ClusterRun {
            dir: dir.to_owned(),
            manifest: m,
        }
        .node_run("peer")
        .unwrap()
    }

    #[test]
    fn archives_restore_selected_recording_inputs_and_siblings() {
        let (from, to) = (home("from"), home("to"));
        let run = replayable_run(&from, "example");
        // A sparse input must still travel as a regular tar member.
        let kernel = from.root().join("kernel");
        File::options()
            .write(true)
            .open(&kernel)
            .unwrap()
            .set_len(65536)
            .unwrap();
        let expected_kernel = fs::read(&kernel).unwrap();
        let file = from.root().join("example.fls");
        let mut db = SessionDb::open_readwrite(&cluster_db_path(&run.dir)).unwrap();
        let mut store = Store::open(&cluster_chunks_dir(&run.dir)).unwrap();
        db.put_blob(&format!("{ID}/1/{BOOKMARKS}"), b"notes", &mut store)
            .unwrap();
        export(&from, &run, Contents::View, &file).unwrap();
        let view = import(&to, &file).unwrap();
        assert_eq!(view.dir.file_name(), run.dir.file_name());
        assert_eq!(import(&from, &file).unwrap().dir, run.dir);
        assert_eq!(crate::cluster::ClusterRun::list(&from).unwrap().len(), 1);
        assert_eq!(view.manifest, run.manifest);
        assert_eq!(view.cluster().unwrap().unwrap().1, 1);
        assert_eq!(member(&file, BOOKMARKS).unwrap(), b"notes");
        let summary = summary::summary(Recording::of(&run.manifest, run.trace().unwrap()), None);
        assert_eq!(member(&file, SUMMARY).unwrap(), summary.as_bytes());

        export(&from, &run, Contents::Replayable, &file).unwrap();
        let renamed = from.root().join("renamed.fls");
        fs::rename(&file, &renamed).unwrap();
        let imported = import(&to, &renamed).unwrap();
        assert_eq!(imported.dir, view.dir);
        assert_eq!(
            crate::cluster::ClusterRun::find(&to, ID).unwrap().dir,
            view.dir
        );
        let (recording, selected) = imported.cluster().unwrap().unwrap();
        assert_eq!(selected, 1);
        for node in &recording.manifest.nodes {
            assert!(
                node.spec
                    .kernel
                    .starts_with(cluster_chunks_dir(&recording.dir))
            );
            assert_eq!(fs::read(&node.spec.kernel).unwrap(), expected_kernel);
            assert_eq!(fs::read(&node.spec.initrd).unwrap(), b"initrd");
        }
        export(&from, &run, Contents::View, &file).unwrap();
        assert_eq!(import(&to, &file).unwrap().manifest, imported.manifest);
        fs::remove_dir_all(from.root()).unwrap();
        fs::remove_dir_all(to.root()).unwrap();
    }

    #[test]
    fn legacy_imports_keep_one_copy_and_invalid_store_names_never_publish() {
        let (from, to) = (home("legacy-from"), home("legacy-to"));
        let run = replayable_run(&from, "example");
        let file = from.root().join("example.fls");
        export(&from, &run, Contents::View, &file).unwrap();
        let mut header = serde_json::to_value(run.cluster().unwrap().unwrap().0.manifest).unwrap();
        let trace = member(&file, TRACE).unwrap();
        let bytes = |header: &serde_json::Value| {
            archive(&[
                Entry::File(cluster::HEADER, &serde_json::to_vec(header).unwrap()),
                Entry::File("cluster/selected", b"1"),
                Entry::File("cluster/network.json", b"[]"),
                Entry::File("cluster/0.trace", &trace),
                Entry::File(TRACE, &trace),
            ])
        };
        for name in [".staging", "..", "../outside", "/tmp", ""] {
            header["entry_store"] = name.into();
            assert!(
                import_bytes(&to, &bytes(&header))
                    .unwrap_err()
                    .to_string()
                    .contains("invalid recording store")
            );
        }
        assert!(crate::cluster::ClusterRun::list(&to).unwrap().is_empty());
        header.as_object_mut().unwrap().remove("entry_store");
        let old = bytes(&header);
        assert_eq!(import_bytes(&from, &old).unwrap().dir, run.dir);
        let first = import_from(&to, &old[..], "first.fls").unwrap();
        let second = import_from(&to, &old[..], "renamed.fls").unwrap();
        assert_eq!(first.dir, second.dir);
        assert_eq!(import(&to, &file).unwrap().dir, first.dir);
        assert_eq!(
            crate::cluster::ClusterRun::find(&to, ID).unwrap().dir,
            first.dir
        );
        fs::remove_dir_all(from.root()).unwrap();
        fs::remove_dir_all(to.root()).unwrap();
    }

    #[test]
    fn a_failed_export_leaves_the_previous_archive_intact() {
        let home = home("atomic");
        let run = replayable_run(&home, "atomic");
        let file = home.root().join("saved.fls");
        fs::write(&file, b"old").unwrap();
        fs::remove_file(&run.manifest.spec.kernel).unwrap();
        assert!(export(&home, &run, Contents::Replayable, &file).is_err());
        assert_eq!(fs::read(file).unwrap(), b"old");
        fs::remove_dir_all(home.root()).unwrap();
    }

    #[test]
    fn damaged_pages_and_unrecognized_archives_do_not_publish_recordings() {
        let home = home("damaged");
        let page = vec![1; PAGE_SIZE];
        let name = format!("{PAGES_DIR}/{}", blake3_hex(&[0; PAGE_SIZE]));
        let bytes = archive(&[Entry::File(&name, &page)]);
        let error = import_bytes(&home, &bytes).unwrap_err();
        assert!(format!("{error:#}").contains("does not match its contents"));
        let old = archive(&[Entry::File(MANIFEST, &finished(ID))]);
        assert!(
            import_bytes(&home, &old)
                .unwrap_err()
                .to_string()
                .contains("no cluster recording")
        );
        assert!(Run::list(&home).unwrap().is_empty());
        fs::remove_dir_all(home.root()).unwrap();
    }

    #[test]
    fn an_import_refuses_links() {
        // A symbolic link in an export could point anywhere, and an entry
        // under it would be written there: the import is refused and the
        // directory it points at stays empty.
        let home = home("link");
        let outside = home.root().join("outside");
        fs::create_dir_all(&outside).unwrap();
        let manifest = finished(ID);
        let bytes = archive(&[
            Entry::File(MANIFEST, &manifest),
            Entry::File(TRACE, b"trace"),
            Entry::Symlink("keyframes", &outside),
            Entry::File("keyframes/0000000000000001.kf", b"keyframe"),
        ]);
        assert!(import_bytes(&home, &bytes).is_err());
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
        fs::remove_dir_all(home.root()).unwrap();
    }

    #[test]
    fn an_import_refuses_a_page_of_another_size() {
        // A page is 4 KiB; an entry under pages/ of any other size is
        // refused, so a huge one is never read into memory.
        let home = home("page-size");
        let manifest = finished(ID);
        let page = vec![1u8; PAGE_SIZE + 1];
        let name = format!("{PAGES_DIR}/{}", blake3_hex(&page));
        let bytes = archive(&[
            Entry::File(MANIFEST, &manifest),
            Entry::File(TRACE, b"trace"),
            Entry::File(&name, &page),
        ]);
        assert!(import_bytes(&home, &bytes).is_err());
        fs::remove_dir_all(home.root()).unwrap();
    }

    fn member(file: &Path, name: &str) -> Option<Vec<u8>> {
        let decoder = zstd::Decoder::new(File::open(file).unwrap()).unwrap();
        let mut found = None;
        falsim_trace::export::walk(decoder, |path, _, _, reader| -> Result<Flow, String> {
            if path == Path::new(name) {
                let mut bytes = Vec::new();
                reader.read_to_end(&mut bytes).unwrap();
                found = Some(bytes);
            }
            Ok(Flow::Continue)
        })
        .unwrap();
        found
    }

    #[test]
    fn answers_go_in_only_when_given_and_before_the_replay_members() {
        // A run exported to replay without answers has no answers member;
        // with them, its index and its file come after the bookmarks and
        // before the first keyframe, page or input, and read back as they
        // were packed.
        use falsim_trace::answers::{Carried, Gathered, LIMITS, Why, pack};
        let home = home("answers");
        let run = replayable_run(&home, "answered");
        let packed = pack(
            vec![Gathered {
                step: 1,
                why: vec![Why::Failure],
                threads: Vec::new(),
                files: vec![("/build/out".into(), Ok(b"written".to_vec()))],
            }],
            LIMITS,
        );
        let plain = home.root().join("plain.fls");
        export(&home, &run, Contents::Replayable, &plain).unwrap();
        assert_eq!(member(&plain, ANSWERS), None);

        let answered = home.root().join("answered.fls");
        export_with_answers(&home, &run, Contents::Replayable, &packed, &answered).unwrap();
        let decoder = zstd::Decoder::new(File::open(&answered).unwrap()).unwrap();
        let mut order = Vec::new();
        falsim_trace::export::walk(decoder, |path, member, _, _| -> Result<Flow, String> {
            order.push((path.display().to_string(), member));
            Ok(Flow::Continue)
        })
        .unwrap();
        let at = |name: &str| order.iter().position(|(n, _)| n == name).unwrap();
        let first_replay = order.iter().position(|(_, m)| m.replay_only()).unwrap();
        assert!(at(ANSWERS) < first_replay && at("answers/0") < first_replay);

        let index = member(&answered, ANSWERS).unwrap();
        let contents = [(
            "answers/0".to_string(),
            member(&answered, "answers/0").unwrap(),
        )];
        let read = Carried::read(&index, contents.into_iter().collect()).unwrap();
        assert_eq!(read.answers, packed.answers);
        fs::remove_dir_all(home.root()).unwrap();
    }

    #[test]
    fn an_import_refuses_bookmarks_past_their_limit() {
        // Bookmarks are a person's notes; a file over MAX_BOOKMARKS bytes
        // is refused before it is unpacked, and no run is placed.
        let home = home("bookmarks-limit");
        let manifest = finished(ID);
        let huge = vec![b' '; MAX_BOOKMARKS as usize + 1];
        let bytes = archive(&[
            Entry::File(MANIFEST, &manifest),
            Entry::File(TRACE, b"trace"),
            Entry::File(BOOKMARKS, &huge),
        ]);
        assert!(import_bytes(&home, &bytes).is_err());
        assert_eq!(fs::read_dir(home.runs()).unwrap().count(), 0);
        fs::remove_dir_all(home.root()).unwrap();
    }
}
