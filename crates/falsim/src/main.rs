//! The `falsim` command.

mod answers;
mod cmd;
mod color;
mod debuginfod_client;
#[cfg(target_os = "macos")]
mod desktop;
mod diff_files;
mod doctor;
mod downloads;
mod exit;
mod failure;
mod gdb;
mod json;
mod junit;
mod list;
mod locate;
mod open_files;
mod progress;
mod property;
mod reproduce;
mod show;
mod terminal;

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::Result;
use clap::{CommandFactory, FromArgMatches, Parser, Subcommand};
use falsim_core::Home;

/// The help of every argument that names a run.
const RUN_HELP: &str = "The run: its id or the start of one, its name, @ for the newest";
const RUN_LONG_HELP: &str = "The run: its id or the start of one, its name for the newest run \
     with that name, @ for the newest run and @2, @3 and on for the ones before it, or its \
     directory. For operations on one node, use RUN:NODE.";

/// The help of every argument that names a step of a run.
const STEP_HELP: &str = "A step of the run, as `falsim events` numbers them";
const STEP_LONG_HELP: &str = "A step of the run: how many times the VM had stopped for the \
     host by then, as `falsim events` and `falsim log --steps` number them, from 0 to the \
     step the run ended at.";

#[derive(Parser)]
#[command(
    version = falsim_core::VERSION,
    about = "Run Linux workloads in deterministic VMs, then scrub, rewind and fork them",
    long_about = "Run Linux workloads in deterministic VMs, then scrub, rewind and fork them.\n\n\
        A command that could not do what was asked, as for a run that does not exist, exits 2. \
        The commands that compare or check exit 1 for what they found: diff, replay and blame \
        when the runs differ, check and summary when a run fails, doctor when this machine \
        cannot record. \
        Single jobs report the job's exit status. A failed spec run exits 1."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
    /// How commands that bring a run back to a step, such as cat, diff
    /// --outputs, where and gdb, say how far the replay to it got.
    ///
    /// On standard error: a status line when it is a terminal (auto), a
    /// line of JSON each time, for a program to read (json), or nothing
    /// (off).
    #[arg(
        long = falsim_trace::replaying::PROGRESS_OPTION,
        global = true,
        value_enum,
        default_value_t,
        env = falsim_trace::replaying::PROGRESS_ENV,
        value_name = "HOW"
    )]
    progress: progress::Format,
    /// Whether to color what falsim prints: verdicts green when the same
    /// and red when they differ, the left run amber and the right blue.
    ///
    /// Auto colors a terminal, unless NO_COLOR is set or TERM is dumb, and
    /// a pipe too when CLICOLOR_FORCE is set. Standard output and standard
    /// error are decided each on its own.
    #[arg(
        long,
        global = true,
        value_enum,
        default_value_t,
        env = color::ENV,
        value_name = "WHEN"
    )]
    color: color::Choice,
    /// How a command that fails says why, on standard error.
    ///
    /// Words after `falsim:` for a person (text), or one line of JSON that
    /// names the kind of failure along with the words, for a program to
    /// read without matching them (json).
    #[arg(
        long = falsim_trace::failure::ERRORS_OPTION,
        global = true,
        value_enum,
        default_value_t,
        env = falsim_trace::failure::ERRORS_ENV,
        value_name = "HOW"
    )]
    errors: failure::Format,
}

#[derive(Subcommand)]
enum PmuAction {
    /// Show the CPU, the workaround's state, and a self-test of the counter.
    Status,
    /// Apply rr's workaround for AMD Zen's branch counter on every CPU, until
    /// reboot.
    ///
    /// Run it as root: sudo falsim pmu enable.
    Enable,
    /// Run the self-test of the counter and keep its verdict for every user
    /// of the host, until reboot.
    ///
    /// Run it as root, after `falsim pmu enable`: sudo falsim pmu selftest.
    Selftest,
}

/// What `falsim generate` writes, for packagers.
#[derive(Subcommand)]
enum Generate {
    /// A shell's completions, on standard output.
    Completions {
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },
    /// A man page for falsim and one for each of its commands, in DIR.
    Man { dir: PathBuf },
}

#[derive(Subcommand)]
enum Command {
    /// Run a JSON or Compose spec, or a single job with --image, --dockerfile, --root or --store-path.
    Run(cmd::record::RunArgs),
    /// Start the interactive gRPC cluster controller (Unix socket or TCP).
    Serve(cmd::cluster::ClusterServeArgs),
    /// Explore a cluster spec from a warm root over worker processes, guided by the nodes' coverage (or a flat seed sweep).
    Explore(Box<cmd::cluster::ClusterExploreArgs>),
    /// Merge sharded `falsim explore` reports (and optional coverage digests / reproducers) into one authoritative report.
    #[command(name = "merge-reports")]
    MergeReports(cmd::cluster::ClusterMergeReportsArgs),
    /// Convert a `docker-compose.yml` / `compose.yaml` file into a Falsim JSON cluster spec.
    #[command(name = "from-compose")]
    FromCompose(cmd::cluster::ClusterFromComposeArgs),
    /// Pre-pull and cache OCI/Docker images referenced by a cluster spec or Compose file into `$FALSIM_HOME/blobs/sha256/`.
    Pull(cmd::cluster::ClusterPullArgs),
    /// List uprobe-attachable ELF64 function symbols in a local binary, shared library, or OCI image.
    Symbols(cmd::symbols::SymbolsArgs),
    /// Replay an exported standalone reproducer JSON artifact (from `explore --repro-out` or `--minimize-out`).
    #[command(name = "replay-repro")]
    ReplayRepro(cmd::cluster::ClusterReplayReproArgs),
    /// Delta-debug an exported reproducer JSON artifact post-hoc across a warm worker pool.
    Minimize(cmd::cluster::ClusterMinimizeArgs),
    /// Show the deterministic network packet & fault timeline of a cluster run.
    Net(cmd::cluster::ClusterNetArgs),
    /// Reconstruct a full Ethernet `.pcap` capture (for Wireshark/tshark) by replaying a cluster run.
    Pcap(cmd::cluster::ClusterPcapArgs),
    /// Render a deterministic desktop screencast (`.mp4`, `.webm`, `.gif`, `.png`, `.bmp`, or `.raw`) from a node's `/dev/fb0` by replaying a cluster run.
    Video(cmd::cluster::ClusterVideoArgs),
    /// Build a low-res, deduplicated WebP scrub frame strip for instant desktop scrubbing.
    Frames(cmd::cluster::ClusterFramesArgs),
    /// Open a read-only in-memory fork of a recorded cluster at a virtual timestamp and forward host TCP ports to guest services (CDP/Playwright, SSH, PostgreSQL, HTTP, etc.).
    Inspect(cmd::cluster::ClusterInspectArgs),
    /// Internal per-node HVF worker process (spawned automatically on macOS).
    #[command(name = "_worker", hide = true)]
    Worker,
    /// Internal warm-cluster stdio worker process used by `ExplorePool`.
    #[command(name = "_explore-worker", hide = true)]
    ExploreWorker,
    /// Run a guest-driven deterministic test suite from a Compose file or cluster spec.
    Test(cmd::cluster::ClusterTestArgs),
    /// Build a Nix derivation in the deterministic VM.
    Nix(cmd::record::NixArgs),
    /// Run one build for Nix in the deterministic VM, and copy its outputs
    /// into the store.
    ///
    /// Takes the description of a build that Nix's external-builders
    /// setting hands a program: the builder, its arguments and
    /// environment, the store paths it may read and the outputs to make.
    /// The builder runs as `falsim nix` runs one, on the machine the
    /// derivation's `falsimFlags` attribute names, with --epoch, --cpu and
    /// --clock all given there, and the CPU vendor in --vendor or system.
    /// The pinned `falsimRuntime` package must match the running package;
    /// the build uses that package's kernel and initrd. The builder's
    /// output is the build log. With FALSIM_HOME set, the run stays in the project. Otherwise it uses the
    /// build's own temporary directory, which goes when Nix removes it. `inFalsim` in
    /// the flake's lib wraps a derivation's builder in this command.
    Build(cmd::build::BuildArgs),
    /// Pack store paths into a store layer, which a build mounts with
    /// `falsim nix --layer` or the `falsimLayers` attribute.
    ///
    /// The layer is an image as a run's own image is, packed the same way,
    /// so one set of paths makes the same file on each machine. Runs that
    /// mount it leave its paths out of their own images.
    Layer(cmd::build::LayerArgs),
    /// Check a job under different schedules or run a host test script.
    ///
    /// With no job source, `check -- PROGRAM [ARGS]...` runs PROGRAM on the host
    /// for each trial, with FALSIM_SEED and FALSIM_SCHEDULE set for the SDK.
    ///
    /// Runs a Nix derivation, container (`--image` / `--dockerfile`), or
    /// command with `--root` under several schedules, narrows the steps the
    /// first one that ends differently perturbs, and shows where it parts from
    /// the run that did not.
    Check(cmd::record::CheckArgs),
    /// Branch a command at STEP, or a whole run at --at-ms MS.
    Fork(cmd::record::ForkArgs),
    /// Prune by age, count, name, verdict or validity. With RUN --identical,
    /// remove forks of a run, and forks of those, that ran exactly as an
    /// older one did.
    ///
    /// The run itself stays, and so does any run another run here was forked
    /// from or reads keyframes from.
    Prune(cmd::remove::PruneArgs),
    /// Remove runs, with every run forked from them and from those.
    ///
    /// Refused while a selected store is in use. The images and pages
    /// they used stay until `falsim gc`. Use `--dry-run` to see the full
    /// set of recordings that would be removed.
    Remove(cmd::remove::RemoveArgs),
    /// Remove the images, pages and source files no run uses any more.
    ///
    /// These are the cached images no run names and the pages in the page
    /// store no keyframe names, which `remove` and `prune` leave behind, the
    /// source files cached for runs that are gone, and the debug info and
    /// sources `falsim gdb` sessions downloaded, which the next session
    /// fetches again as it needs. Refused, removing nothing, while another
    /// falsim process is packing an image, executing a run, has a shell
    /// open or has the page store open.
    Gc(cmd::remove::GcArgs),
    /// Print a file as it was at a step of a run.
    ///
    /// Falsim forks the run at the step and reads the file inside the VM, so
    /// this takes about as long as seeking there. Exits 3 when the file did
    /// not exist then, and 4 when the path named a directory, which
    /// `falsim files` lists and --archive tar writes whole.
    Cat(cmd::inspect::CatArgs),
    /// List a directory as it was at a step of a run.
    ///
    /// Prints every file, link and directory under it, however deep, by
    /// path: its kind and permissions as `ls -l` writes them, its size, and
    /// where a link points. Falsim forks the run at the step and reads the
    /// directory inside the VM, so this takes about as long as seeking
    /// there. A directory with more than 10,000 entries is cut to the ones
    /// nearest it, and a directory of /proc or /sys under it is listed and
    /// not read. Exits 3 when the directory did not exist then, and 4 when
    /// the path named something other than a directory.
    Files(cmd::inspect::FilesArgs),
    /// A shell inside the VM at a step of a run.
    ///
    /// It has the job's environment and starts in a process's root and
    /// working directory, while everything else in the VM stays stopped
    /// where it was. Nothing done in it changes the run: it happens in a
    /// throwaway fork.
    Shell(cmd::inspect::ShellArgs),
    /// Resume one process in a disposable fork and run a diagnostic command.
    /// The result describes the fork after the selected process resumes.
    Diagnose(cmd::inspect::DiagnoseArgs),
    /// gdb on a fork of a run at a step.
    ///
    /// It debugs one x86-64 CPU and every thread of the process, the VM's
    /// memory as its page tables map it, with breakpoints and single steps.
    /// Starts the host's gdb with the symbols of the VM's kernel and of the
    /// process running at the step, or of --pid's, and a debuginfod server
    /// for their DWARF and sources; with --listen, only serves the GDB remote
    /// protocol for a gdb started some other way. gdb starts in the thread
    /// `falsim where` looks at, in the registers it entered the kernel with,
    /// rather than in the CPU's, which at a step are in the kernel.
    Gdb(cmd::inspect::GdbArgs),
    /// Where in the program's own code a thread was at a step.
    ///
    /// Prints its innermost frame outside the kernel, the C library, Rust's
    /// standard library and dependencies, with its source, arguments and
    /// locals, and the frames that called it. By default the thread of the step's own event, the pid and tid `falsim
    /// events` prints, and at a step with no event or the kernel's own, such
    /// as a console line, the thread on the CPU. Takes gdb with Python on
    /// PATH, and a run recorded with a kernel that lists its tasks.
    Where(cmd::inspect::WhereArgs),
    /// Which thread held the CPU at each step of a window of a run.
    ///
    /// Prints a line per slice of steps one task held: a thread of a
    /// process, a kernel thread, or the idle task. The guest kernel records
    /// every context switch as a step of its own, so the slices come from
    /// the trace, with nothing replayed, and a whole run is as quick as a
    /// window. A slice starts at its switch, the step before the task's
    /// first event. Takes a run recorded by a kernel that records switches.
    Threads(cmd::inspect::ThreadsArgs),
    /// Where a run's time went, and what would make it finish sooner.
    ///
    /// Finds the job's longest chain of work: what it would still take
    /// with as many CPUs as it has threads, since every process and thread
    /// on the chain waited for the one before it. For each process on the
    /// chain, each program run more than once on it, and each sleep on a
    /// timer, prints how long it took and how long the job would still
    /// take, at least, if it took no time. Work off the chain can get
    /// faster without the job finishing sooner. Read from the trace, with
    /// nothing replayed. Takes a run recorded with counter time by a
    /// kernel that records wakes.
    Time(cmd::time::TimeArgs),
    /// Whether this machine can record runs and look inside them.
    ///
    /// Checks KVM, the guest, which clock runs get, gdb and its Python, the
    /// debuginfod server, nix and mkfs.erofs, the disk the home takes, and
    /// runs whose manifests do not read, saying what to do about each
    /// problem. Exits 1 when runs cannot be recorded here.
    Doctor,
    /// Whether this host's performance counters can drive virtual time.
    Pmu(cmd::setup::PmuArgs),
    /// Write a run to a single .fls file.
    Export(cmd::transfer::ExportArgs),
    /// Read a .fls file into the local runs.
    Import(cmd::transfer::ImportArgs),
    /// List command and spec runs together, newest first.
    ///
    /// Use `falsim prune --invalid --dry-run` to check for unreadable stores.
    Ls(cmd::view::LsArgs),
    /// Show the run, node outcomes and network summary, with commands when available.
    ///
    /// A run's id is the hash of its inputs, so the same command on a
    /// machine with the same CPU vendor and guest makes the same run. The
    /// commands name the epoch, which by default is the start of the day a
    /// run is made, so the same command a day later makes another run.
    Show(cmd::view::ShowArgs),
    /// Whether a run passed and why not, in plain text: how it ended, the
    /// step it failed on, its last lines of output, and with --compare
    /// where it parts from another run.
    ///
    /// The same text every export of the run carries as summary.txt.
    /// Exits 1 when the run failed.
    Summary(cmd::view::SummaryArgs),
    /// Print output from one or all nodes, optionally up to a step.
    #[command(visible_alias = "logs")]
    Log(cmd::view::LogArgs),
    /// Show the processes alive at a step.
    Ps(cmd::view::PsArgs),
    /// Print a run's events.
    Events(cmd::view::EventsArgs),
    /// Replay the run and compare node traces, network events and machine state.
    Replay(cmd::view::ReplayArgs),
    /// Trace a recording without changing the workload. Verify every keyframe.
    ///
    /// By default export process events, network events and transmitted Ethernet
    /// frames for every node. A JSON plan can select events, network, packets,
    /// hardware tracepoints and runtime snapshots. For Go, Java and Node.js
    /// stacks and watches, supply snapshots with runtime, program, pid, steps
    /// and optional node and watch. Each hardware target names a node, a matching host
    /// program and points with at (function or file:line), print (expressions),
    /// when, assert and stack (frame count). See docs/tracing.md.
    #[command(after_help = "Example plan for a binary with debug symbols:\n{\"targets\":[{\"node\":\"ledger\",\"program\":\"server/ledger\",\"points\":[{\"at\":\"credit\",\"print\":[\"id\",\"slots[slot]\"],\"stack\":3}]}]}")]
    Trace {
        /// Recording ID or prefix.
        run: String,
        /// JSON plan. Program paths are relative to this file.
        #[arg(long)]
        plan: Option<PathBuf>,
        /// Write verified JSON Lines here, or use - for stdout.
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Gather what a bug report about a run needs, and print a link that
    /// opens a GitHub issue filled in with it.
    ///
    /// Writes a directory holding report.md, which names this build, the
    /// host's CPU, kernel and KVM, and what `falsim doctor` and `falsim
    /// replay` find, with the paths under your home directory left out;
    /// and the run's trace-only .fls, small enough to attach, which holds
    /// its command, environment and output. falsim uploads nothing: attach
    /// what you choose to share. --replayable also writes the export
    /// another machine can replay, for when a maintainer asks for it.
    Bugreport(cmd::bugreport::BugreportArgs),
    /// Shell completions and man pages, which the packages install.
    #[command(hide = true)]
    Generate(cmd::setup::GenerateArgs),
    /// Compare two runs and show where they first differ.
    ///
    /// Exits 0 when the runs are identical, 1 when they differ and 2 when
    /// it could not compare them, as for a run that does not exist. With
    /// --file or --outputs, compares the files the runs left behind
    /// instead of their events.
    Diff(cmd::view::DiffArgs),
    /// Why a file differs between two runs, or who wrote a value in
    /// memory: the program, line and step that made it.
    ///
    /// `falsim blame LEFT RIGHT PATH` names which program wrote the first
    /// byte of PATH that differs between the runs and at which step, what
    /// that program read, and the likely cause. It reads files at steps by
    /// forking the runs, as `falsim cat` does. Runs recorded before read
    /// and write records existed have to be replayed many times, which
    /// takes longer.
    ///
    /// `falsim blame RUN --at STEP EXPR...` names who last wrote each
    /// value at STEP, from which line and thread, and where the process's
    /// other threads were then. EXPR is evaluated in the thread's frame in
    /// the program's own code, as `falsim where` picks it. A value can be
    /// blamed when it is in memory and 32 bytes or less, the most the
    /// CPU's debug registers watch: a field through a pointer, a global, a
    /// local with a stack slot. --reads lists every read and write since
    /// the process began.
    Blame(cmd::blame::BlameArgs),
}

/// Whether standard error is a terminal, where a status line can be drawn
/// over itself; in a pipe or a log it would only add lines.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Terminal {
    Yes,
    No,
}

impl Terminal {
    fn stderr() -> Terminal {
        use std::io::IsTerminal;
        if std::io::stderr().is_terminal() {
            Terminal::Yes
        } else {
            Terminal::No
        }
    }
}

/// Draws `text` as the status line on standard error, over the last one,
/// when it is a terminal.
fn status(text: &str) {
    if Terminal::stderr() == Terminal::Yes {
        eprint!("{}{text}", falsim_core::run::CLEAR_LINE);
    }
}

/// Takes the status line away, before anything else is printed.
fn clear_status() {
    if Terminal::stderr() == Terminal::Yes {
        eprint!("{}", falsim_core::run::CLEAR_LINE);
    }
}

/// Whether a command holds the home in use while it runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HomeHold {
    /// It packs images, executes runs, boots a run's image or opens the
    /// page store, so `falsim gc` must not remove an image between its
    /// packing and the manifest of the run that boots it, nor pages under
    /// a machine that reads them.
    InUse,
    /// It reads only manifests and traces, or, as gc does, takes the home
    /// its own way.
    Unheld,
}

impl Command {
    /// Whether the command says how far its replays got: the commands
    /// that bring a run back to a step to look inside it do. Every command
    /// says, so a new one cannot forget to.
    fn replays(&self) -> progress::Says {
        match self {
            Command::Cat(_)
            | Command::Files(_)
            | Command::Shell(_)
            | Command::Diagnose(_)
            | Command::Gdb(_)
            | Command::Where(_)
            | Command::Threads(_)
            | Command::Blame(_) => progress::Says::Replays,
            Command::Diff(args) if args.reads_files() => progress::Says::Replays,
            Command::Export(args) if args.with_answers => progress::Says::Replays,
            // `check` draws a status line of its own, and the others
            // execute runs or replay to compare traces.
            Command::Run(_)
            | Command::Serve(_)
            | Command::Pull(_)
            | Command::Symbols(_)
            | Command::Explore(_)
            | Command::ReplayRepro(_)
            | Command::Minimize(_)
            | Command::Pcap(_)
            | Command::Video(_)
            | Command::Frames(_)
            | Command::Inspect(_)
            | Command::MergeReports(_)
            | Command::FromCompose(_)
            | Command::Net(_)
            | Command::Worker
            | Command::ExploreWorker
            | Command::Test(_)
            | Command::Nix(_)
            | Command::Build(_)
            | Command::Layer(_)
            | Command::Check(_)
            | Command::Fork(_)
            | Command::Trace { .. }
            | Command::Replay(_)
            | Command::Bugreport(_)
            | Command::Export(_)
            | Command::Import(_)
            | Command::Prune(_)
            | Command::Remove(_)
            | Command::Gc(_)
            | Command::Pmu(_)
            | Command::Doctor
            | Command::Ls(_)
            | Command::Show(_)
            | Command::Summary(_)
            | Command::Time(_)
            | Command::Log(_)
            | Command::Ps(_)
            | Command::Events(_)
            | Command::Diff(_)
            | Command::Generate(_) => progress::Says::Nothing,
        }
    }

    /// Every command says, so a new one cannot forget to.
    fn home_hold(&self) -> HomeHold {
        match self {
            Command::Run(_)
            | Command::Test(_)
            | Command::Nix(_)
            | Command::Check(_)
            | Command::Fork(_)
            | Command::Cat(_)
            | Command::Files(_)
            | Command::Shell(_)
            | Command::Diagnose(_)
            | Command::Gdb(_)
            | Command::Where(_)
            | Command::Threads(_)
            | Command::Blame(_)
            | Command::Trace { .. }
            | Command::Replay(_)
            | Command::Bugreport(_)
            | Command::Export(_)
            | Command::Serve(_)
            | Command::Pull(_)
            | Command::Explore(_)
            | Command::ReplayRepro(_)
            | Command::Minimize(_)
            | Command::Pcap(_)
            | Command::Video(_)
            | Command::Frames(_)
            | Command::Inspect(_)
            | Command::Import(_) => HomeHold::InUse,
            // Reading files boots each run's VM, as `cat` does.
            Command::Diff(args) if args.reads_files() => HomeHold::InUse,
            Command::Symbols(args) if args.needs_home() => HomeHold::InUse,
            // `build` holds the home it picks for itself.
            Command::Build(_)
            | Command::MergeReports(_)
            | Command::FromCompose(_)
            | Command::Symbols(_)
            | Command::Net(_)
            | Command::Worker
            | Command::ExploreWorker
            | Command::Layer(_)
            | Command::Prune(_)
            | Command::Remove(_)
            | Command::Gc(_)
            | Command::Pmu(_)
            | Command::Doctor
            | Command::Ls(_)
            | Command::Show(_)
            | Command::Summary(_)
            | Command::Time(_)
            | Command::Log(_)
            | Command::Ps(_)
            | Command::Events(_)
            | Command::Diff(_)
            | Command::Generate(_) => HomeHold::Unheld,
        }
    }
}

/// How long a command has to end on its own after SIGTERM, which the
/// desktop app's Cancel sends, stops its machines; and how it exits once
/// that is over, as a process SIGTERM ended reads to a shell.
const TERM_GRACE: std::time::Duration = std::time::Duration::from_secs(2);
const TERM_EXIT: i32 = 128 + libc::SIGTERM;

// Older Hotbed workers still insert "cluster" in these two command lines.
// Only normalize the worker prefixes so guest arguments remain untouched.
fn worker_args(mut args: Vec<std::ffi::OsString>) -> Vec<std::ffi::OsString> {
    match args.as_slice() {
        [_, progress, json, cluster, explore, ..]
            if progress == "--progress"
                && json == "json"
                && cluster == "cluster"
                && explore == "explore" =>
        {
            args.remove(3);
        }
        [_, cluster, replay, ..] if cluster == "cluster" && replay == "replay-repro" => {
            args.remove(1);
        }
        _ => {}
    }
    args
}

fn main() -> ExitCode {
    #[cfg(target_os = "macos")]
    match desktop::dispatch() {
        Ok(Some(status)) => return status,
        Ok(None) => {}
        Err(error) => {
            eprintln!("falsim: desktop: {error:#}");
            return ExitCode::from(exit::ERROR);
        }
    }
    // SIGTERM, as the desktop app's Cancel sends it, stops a machine
    // between two instructions, where a guest computing without exits
    // would otherwise run on, and the command ends as interrupted.
    if let Err(e) = falsim_vmm::interrupt::stop_on_signal(libc::SIGTERM, TERM_GRACE, TERM_EXIT) {
        eprintln!("falsim: installing the SIGTERM handler: {e}");
    }

    // A check running many VMs at once opens more files than the usual
    // soft limit of 1024 allows.
    open_files::raise_limit();
    // Clap draws help and errors while it parses, in the color asked for.
    let asked = color::asked(std::env::args_os());
    let matches = Cli::command()
        .color(asked.clap())
        .get_matches_from(worker_args(std::env::args_os().collect()));
    let cli = Cli::from_arg_matches(&matches).unwrap_or_else(|e| e.exit());
    // A client may disconnect while gRPC writes its final HTTP/2 GOAWAY.
    // Keep Rust's ignored SIGPIPE for the server so this only closes that
    // connection. Other commands exit quietly on a closed pipe (ls | head).
    if !matches!(&cli.command, Command::Serve(_)) {
        // SAFETY: restoring the default signal disposition for CLI pipelines.
        unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
    }
    color::init(cli.color);
    let errors = cli.errors;
    let result = run(cli);
    if let Err(e) = &result {
        failure::report(errors, e);
    }
    exit::status(&result)
}

fn run(cli: Cli) -> Result<ExitCode> {
    // Setting the AMD workaround needs no runs, and the NixOS module's boot
    // service runs it with no HOME to find them under.
    // Likewise the self-test that the module's boot service keeps for the
    // host.
    if let Command::Pmu(cmd::setup::PmuArgs { action }) = &cli.command {
        match action {
            PmuAction::Enable => return cmd::setup::pmu_enable(),
            PmuAction::Selftest => return cmd::setup::pmu_selftest(),
            PmuAction::Status => {}
        }
    }

    // Completions and man pages need no runs, and a package's build has no
    // home to find them under.
    let Cli {
        command, progress, ..
    } = cli;
    let command = match command {
        Command::Generate(args) => return cmd::setup::generate(args),
        // A build for Nix runs as a build user or in a sandbox, with no
        // home of its own, and keeps its run where its description says.
        Command::Build(args) => return cmd::build::build(args),
        // A layer is packed in a Nix build too, and takes no home.
        Command::Layer(args) => return cmd::build::layer(&args),
        // Inspecting a local ELF binary needs no home.
        Command::Symbols(args) if !args.needs_home() => return cmd::symbols::run(None, args),
        command => command,
    };
    let home = Home::open()?;

    // Commands that bring a run back to a step say how far the replay got.
    if command.replays() == progress::Says::Replays {
        progress::listen(progress);
    }

    // Commands that pack images, boot a run or read pages hold the home in
    // use until they exit (see `HomeHold`).
    let _in_use = match command.home_hold() {
        HomeHold::InUse => Some(home.in_use()?),
        HomeHold::Unheld => None,
    };
    match command {
        Command::Run(args) => cmd::record::run_command(&home, args),
        Command::Serve(a) => cmd::cluster::cmd_serve(&home, a),
        Command::Explore(a) => cmd::cluster::cmd_explore(&home, *a, progress),
        Command::MergeReports(a) => cmd::cluster::cmd_merge_reports(a),
        Command::FromCompose(a) => cmd::cluster::cmd_from_compose(a),
        Command::Pull(a) => cmd::cluster::cmd_pull(&home, a),
        Command::Symbols(a) => cmd::symbols::run(Some(&home), a),
        Command::ReplayRepro(a) => cmd::cluster::cmd_replay_repro(&home, a),
        Command::Minimize(a) => cmd::cluster::cmd_minimize(&home, a),
        Command::Net(a) => cmd::cluster::cmd_net(&home, a),
        Command::Pcap(a) => cmd::cluster::cmd_pcap(&home, a),
        Command::Video(a) => cmd::cluster::cmd_video(&home, a),
        Command::Frames(a) => cmd::cluster::cmd_frames(&home, a),
        Command::Inspect(a) => cmd::cluster::cmd_inspect(&home, a),
        Command::Worker => {
            falsim_vmm::cluster::run_process_worker_stdio()?;
            Ok(ExitCode::SUCCESS)
        }
        Command::ExploreWorker => {
            falsim_core::explore::run_explore_worker_stdio()?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Test(args) => cmd::cluster::cmd_test(&home, args),
        Command::Nix(args) => cmd::record::nix(&home, args),
        Command::Build(args) => cmd::build::build(args),
        Command::Layer(args) => cmd::build::layer(&args),
        Command::Check(args) => cmd::record::check(&home, args),
        Command::Fork(args) => cmd::record::fork(&home, args),
        Command::Prune(args) => cmd::remove::prune(&home, args),
        Command::Remove(args) => cmd::remove::remove(&home, args),
        Command::Gc(args) => cmd::remove::gc(&home, args),
        Command::Cat(args) => cmd::inspect::cat(&home, args),
        Command::Files(args) => cmd::inspect::files(&home, args),
        Command::Shell(args) => cmd::inspect::shell(&home, args),
        Command::Diagnose(args) => cmd::inspect::diagnose(&home, args),
        Command::Gdb(args) => cmd::inspect::gdb(&home, args),
        Command::Where(args) => cmd::inspect::r#where(&home, args),
        Command::Threads(args) => cmd::inspect::threads(&home, args),
        Command::Doctor => cmd::setup::doctor(&home),
        Command::Pmu(args) => cmd::setup::pmu(&home, args),
        Command::Export(args) => cmd::transfer::export(&home, args),
        Command::Import(args) => cmd::transfer::import(&home, args),
        Command::Ls(args) => cmd::view::ls(&home, args),
        Command::Show(args) => cmd::view::show(&home, args),
        Command::Summary(args) => cmd::view::summary(&home, args),
        Command::Time(args) => cmd::time::time(&home, args),
        Command::Log(args) => cmd::view::log(&home, args),
        Command::Ps(args) => cmd::view::ps(&home, args),
        Command::Events(args) => cmd::view::events(&home, args),
        Command::Trace { run, plan, output } => {
            let recording = falsim_core::cluster::ClusterRun::find(&home, &run)?;
            if output.as_os_str() == "-" {
                let report = falsim_core::tracing::write_trace(
                    &home, &recording, plan.as_deref(), &mut std::io::stdout().lock(),
                )?;
                eprintln!("{report}");
            } else {
                let report = falsim_core::tracing::trace(&home, &recording, plan.as_deref(), &output)?;
                println!("{report}");
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Replay(args) => cmd::view::replay(&home, args),
        Command::Bugreport(args) => cmd::bugreport::bugreport(&home, args),
        Command::Generate(args) => cmd::setup::generate(args),
        Command::Diff(args) => cmd::view::diff(&home, args),
        Command::Blame(args) => cmd::blame::blame(&home, args, progress),
    }
}

#[cfg(test)]
mod tests {
    // Command lines parsed the way the shell would hand them over, without
    // running anything.
    use super::*;

    #[test]
    fn preempt_selects_the_only_mid_step_timer_policy() {
        // Parse both spellings so a retired flag cannot silently select
        // a different schedule for an old command.
        let parses = |flag| {
            Cli::try_parse_from(["falsim", "run", flag, "--root", "/", "--", "/bin/job"]).is_ok()
        };
        assert!(parses("--preempt"));
        assert!(!parses("--experimental-preempt"));
    }

    #[test]
    fn a_step_follows_the_run_in_every_command() {
        // Each command that looks at one step takes it as the argument
        // after the run, optional where the run's end is a default; the
        // range of `events` and the start of `replay` stay options.
        let parses = |line: &str| Cli::try_parse_from(line.split_whitespace()).is_ok();
        for line in [
            "falsim fork abc 5",
            "falsim cat abc 5 /etc/hosts",
            "falsim cat abc 5 /nix/store/x-out --archive tar",
            "falsim shell abc 5",
            "falsim gdb abc 5",
            "falsim where abc 5",
            "falsim log abc 5",
            "falsim log abc",
            "falsim ps abc 5",
            "falsim ps abc",
            "falsim events abc --from 1 --to 5",
            "falsim replay abc --from 5",
            "falsim summary abc",
            "falsim summary abc --compare def",
        ] {
            assert!(parses(line), "{line}");
        }
        assert!(!parses("falsim cat abc 5 /nix/store/x-out --archive zip"));
        assert!(!parses("falsim cat abc 5 /nix/store/x-out --archive nar"));
        assert!(!parses("falsim ps abc --at 5"));
        assert!(!parses("falsim log abc --at 5"));
    }

    #[test]
    fn check_tries_directory_orders_only_for_a_job_it_records() {
        // check --dirents parsed beside a job to record and beside a run
        // recorded already: a recorded run's inputs stand, its directory
        // order among them, so the pair is refused.
        let parses = |line: &str| Cli::try_parse_from(line.split_whitespace()).is_ok();
        assert!(parses("falsim build /tmp/nix-build-x.drv-0/build.json"));
        assert!(parses(
            "falsim build --external-builder /tmp/nix-build-x.drv-0/build.json"
        ));
        assert!(!parses("falsim build"));
        assert!(!parses("falsim build build.json --epoch 5"));
        assert!(parses("falsim check nixpkgs#hello --dirents 3"));
        assert!(parses("falsim check --dirents 3 --root r -- true"));
        assert!(!parses("falsim check --run abc --dirents 3"));
    }

    #[test]
    fn layers_go_with_a_derivation_store_paths_or_a_prepared_root() {
        let parses = |line: &str| Cli::try_parse_from(line.split_whitespace()).is_ok();
        assert!(parses("falsim check nixpkgs#hello --layer a.erofs"));
        assert!(parses(
            "falsim check nixpkgs#hello --layer a.erofs --layer b.erofs"
        ));
        assert!(parses(
            "falsim check --store-path p --layer a.erofs -- true"
        ));
        assert!(parses("falsim run --store-path p --layer a.erofs -- true"));
        assert!(parses(
            "falsim run --store-path p --layer a.erofs --layer b.erofs -- true"
        ));
        assert!(parses("falsim run --layer a.erofs --root r -- true"));
        assert!(parses("falsim check --layer a.erofs --root r -- true"));
        assert!(!parses("falsim run --layer a.erofs --image app -- true"));
        assert!(!parses("falsim check --layer a.erofs --dockerfile f -- true"));
        assert!(!parses("falsim check --run abc --layer a.erofs"));
    }

    #[test]
    fn a_command_takes_store_paths_in_place_of_a_root() {
        // run and check parsed with store paths, with a root, and with
        // both: store paths make the root themselves, so a root beside
        // them is refused.
        let parses = |line: &str| Cli::try_parse_from(line.split_whitespace()).is_ok();
        assert!(parses(
            "falsim run --store-path /nix/store/a-hello -- hello"
        ));
        assert!(parses(
            "falsim run --store-path /nix/store/a-hello --store-path ./result -- hello"
        ));
        assert!(parses(
            "falsim check --store-path /nix/store/a-hello -- hello"
        ));
        assert!(!parses(
            "falsim run --root r --store-path /nix/store/a-hello -- hello"
        ));
        assert!(!parses(
            "falsim check --run abc --store-path /nix/store/a-hello"
        ));
    }

    #[test]
    fn commands_that_replay_to_a_step_say_how_far_they_got() {
        // --progress goes before or after the command, as FALSIM_PROGRESS
        // would set it, and is auto without either. The commands that
        // bring a run back to a step to look inside it say how far the
        // replay got; the ones that execute runs, check among them, which
        // draws its own status line, say nothing of their replays.
        let cli = |line: &str| Cli::try_parse_from(line.split_whitespace()).unwrap();
        assert_eq!(cli("falsim cat abc 5 /x").progress, progress::Format::Auto);
        assert_eq!(
            cli("falsim --progress json cat abc 5 /x").progress,
            progress::Format::Json
        );
        assert_eq!(
            cli("falsim cat abc 5 /x --progress off").progress,
            progress::Format::Off
        );
        for line in [
            "falsim cat abc 5 /etc/hosts",
            "falsim shell abc 5",
            "falsim gdb abc 5",
            "falsim where abc 5",
            "falsim threads abc --from 1 --to 5",
            "falsim diff abc def --outputs",
            "falsim diff abc def --file /x",
            "falsim blame abc def /x",
            "falsim export abc --with-answers",
        ] {
            assert_eq!(
                cli(line).command.replays(),
                progress::Says::Replays,
                "{line}"
            );
        }
        for line in [
            "falsim run --root r -- true",
            "falsim check nixpkgs#hello",
            "falsim fork abc 5 --schedule 2",
            "falsim diff abc def",
            "falsim replay abc",
            "falsim export abc",
            "falsim ls",
        ] {
            assert_eq!(
                cli(line).command.replays(),
                progress::Says::Nothing,
                "{line}"
            );
        }
    }

    #[test]
    fn commands_that_boot_a_run_or_read_pages_hold_the_home() {
        // Every command that packs an image, boots a run's image or opens
        // the page store holds the home in use, so `falsim gc` waits for
        // it; the ones that read only manifests and traces, and gc itself,
        // do not.
        let hold = |line: &str| {
            let cli = Cli::try_parse_from(line.split_whitespace()).unwrap();
            cli.command.home_hold()
        };
        for line in [
            "falsim run --root r -- true",
            "falsim run --image mylib",
            "falsim run --dockerfile Containerfile",
            "falsim nix nixpkgs#hello",
            "falsim check nixpkgs#hello",
            "falsim check --image mylib",
            "falsim check --dockerfile Containerfile",
            "falsim fork abc 5 --schedule 2",
            "falsim cat abc 5 /etc/hosts",
            "falsim shell abc 5",
            "falsim gdb abc 5",
            "falsim where abc 5",
            "falsim replay abc",
            "falsim export abc",
            "falsim import a.fls",
        ] {
            assert_eq!(hold(line), HomeHold::InUse, "{line}");
        }
        for line in [
            "falsim ls",
            "falsim summary abc --compare def",
            "falsim log abc",
            "falsim ps abc",
            "falsim events abc",
            "falsim diff abc def",
            "falsim prune abc --identical",
            "falsim remove abc",
            "falsim gc",
            "falsim pmu status",
            "falsim doctor",
        ] {
            assert_eq!(hold(line), HomeHold::Unheld, "{line}");
        }
    }

    #[test]
    fn cli_definition_and_docker_flags_are_valid() {
        Cli::command().debug_assert();
        assert!(Cli::try_parse_from(["falsim", "run", "--image", "mylib"]).is_ok());
        assert!(
            Cli::try_parse_from([
                "falsim",
                "run",
                "--dockerfile",
                "Containerfile",
                "--target",
                "test",
                "--build-arg",
                "FOO=1",
                "--",
                "make",
                "check",
            ])
            .is_ok()
        );
        assert!(Cli::try_parse_from(["falsim", "check", "--run", "abc", "--image", "mylib"]).is_err());
        assert!(
            Cli::try_parse_from([
                "falsim",
                "check",
                "--run",
                "abc",
                "--dockerfile",
                "Containerfile",
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "falsim",
                "run",
                "--image",
                "mylib",
                "--dockerfile",
                "Containerfile",
            ])
            .is_err()
        );
    }

    #[test]
    fn hotbed_worker_prefixes_parse_without_rewriting_guest_arguments() {
        let args = |line: &str| worker_args(line.split_whitespace().map(Into::into).collect());
        for line in [
            "falsim --progress json cluster explore spec.json --report-out report.json --warm-ms 0 --mode guided --branches 2 --record-failure --repro-out repro.json",
            "falsim cluster replay-repro repro.json --json",
        ] {
            Cli::try_parse_from(args(line)).unwrap();
        }
        assert_eq!(args("falsim run -- cluster replay-repro").len(), 5);
    }

    #[test]
    fn operations_are_top_level_and_inputs_do_not_mask_each_other() {
        use clap::{CommandFactory, Parser};
        let cli = Cli::command();
        assert!(cli.find_subcommand("cluster").is_none());
        for name in [
            "serve",
            "trace",
            "explore",
            "merge-reports",
            "from-compose",
            "pull",
            "replay-repro",
            "minimize",
            "net",
            "pcap",
            "video",
            "frames",
            "inspect",
            "_worker",
            "_explore-worker",
        ] {
            assert!(cli.find_subcommand(name).is_some(), "{name}");
        }
        let parses = |line: &str| Cli::try_parse_from(line.split_whitespace()).is_ok();
        for line in [
            "falsim trace @ --plan plan.json -o trace.jsonl",
            "falsim run compose.yaml --name api --epoch 17 --clock exits --mem 256 --seed 9 --nemesis",
            "falsim run --root root -- echo ok",
            "falsim test compose.yaml --seed 0 --schedule 0 --verify-replay every",
            "falsim check --nemesis -- python3 test.py --test",
            "falsim fork @ --at-ms 10 --schedule 1 --no-keyframes",
            "falsim logs @2 --node db --tail 1 --since 2 --step 4 --json",
            "falsim prune --keep 2 --name pair --dry-run",
            "falsim prune @ --identical --dry-run",
        ] {
            assert!(parses(line), "{line}");
        }
        for line in [
            "falsim cluster ls",
            "falsim run pair.json --root root -- true",
            "falsim run pair.json --env K=V",
            "falsim run pair.json --preempt",
            "falsim test pair.json --preempt",
            "falsim run --image alpine --fork-workers 2",
            "falsim run --root root --buggify -- true",
            "falsim run --nemesis",
            "falsim fork @",
            "falsim fork @ 2 --at-ms 1",
            "falsim fork @ --at-ms 1 --timeout 5",
            "falsim prune @ --identical --keep 2",
        ] {
            assert!(!parses(line), "{line}");
        }
    }
}
