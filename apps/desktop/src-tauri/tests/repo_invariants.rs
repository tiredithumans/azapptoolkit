//! Cross-tree invariants that AGENTS.md could previously only state as prose.
//!
//! Sibling of `dependency_policy.rs` and written the same way: `include_str!` +
//! a small hand-rolled scan, so these run inside `just test` on every platform
//! rather than needing a shell script that `verify` could not portably call
//! (recipe lines run under PowerShell on Windows).
//!
//! One binary, one module per concern. It was a single 940-line file, which made
//! the rules hard to find and — more to the point — hid how coarse some of them
//! were: the fan-out rule matched per *file*, so `commands/bulk.rs` satisfied it
//! with a string that lived in an unrelated function while three of its
//! dispatches went ungated. A table belongs next to the rule that reads it.
//!
//! Cargo only compiles top-level `tests/*.rs` as test binaries, so the
//! `repo_invariants/` directory is picked up through these declarations alone.
//!
//! - [`sources`] — the command layer as data: the source walk and the
//!   per-command / per-function extractors every rule reads
//! - [`blocking`] — blocking work stays off the tokio workers and the main
//!   thread: the `settings.json` writer runs on the blocking pool
//! - [`fanout`] — dead-session gating in the long-running fan-outs
//! - [`cache`] — invalidate-on-`Ok`, pinned indexes, watch-before-fetch, the
//!   sign-out sweep
//! - [`cancel`] — one `CancelToken` claim per long-running command
//! - [`commands`] — whole-layer scans (the Callout and Badge primitives,
//!   keyboard-navigable tables, retired TSX pointers, consent detection,
//!   resource-gated scope fixes)
//! - [`ipc`] — the IPC contract: handler registry ↔ commands ↔ bindings, arg
//!   keys, return types, and the single door to the IPC bridge
//! - [`logging`] — tracing macros set their target with `target:`, not a field
//! - [`release`] — version identity, CHANGELOG format, mirrored lint block, the
//!   update gate, the Linux glibc floor, the NSIS install mode, and the scopes
//!   the docs tell an admin to approve
//! - [`trust`] — every path that mints an authentication trust validates it,
//!   every signing-certificate mint bounds its lifetime, and every id a client
//!   splices into a request path is shape-checked
//! - [`webview`] — the webview's grants: CSP `connect-src` holds no remote
//!   origin, and the capability file grants only `core:default`

#[path = "repo_invariants/blocking.rs"]
mod blocking;
#[path = "repo_invariants/cache.rs"]
mod cache;
#[path = "repo_invariants/cancel.rs"]
mod cancel;
#[path = "repo_invariants/commands.rs"]
mod commands;
#[path = "repo_invariants/fanout.rs"]
mod fanout;
#[path = "repo_invariants/ipc.rs"]
mod ipc;
#[path = "repo_invariants/logging.rs"]
mod logging;
#[path = "repo_invariants/release.rs"]
mod release;
#[path = "repo_invariants/sources.rs"]
mod sources;
#[path = "repo_invariants/trust.rs"]
mod trust;
#[path = "repo_invariants/webview.rs"]
mod webview;
