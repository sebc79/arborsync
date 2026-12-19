Each slice lands as a commit on `main.
# Fix causes, not symptoms

1.  **Fix the invariant, not the case.** Before adding a guard, retry or special case, name the invariant that was violated and fix it where the state is written. In the hardening rounds, most added code was a per-symptom guard around the missing master seq and tombstones. *Check*: the commit message names the invariant, and the fix sits in one place.
2.  **One mechanism per job.** Never add a second path that does what an existing path does, such as a second reconcile engine, a second CAS check or a second fingerprint type. Extend the existing one or replace it. Seen: the DirList walk next to the feed, `basis` next to `basis_meta`, and `LocalFingerprint` next to `StatFingerprint`. *Check*: grep for an existing type or function before creating one.
3.  **Replacing means deleting.** When a new mechanism lands, the old one, its messages, handlers, config and tests are removed in the same change. Seen: FileAnnounce fan-out tests and the DirList walk outlived the change feed. *Check*: the diff has deletions in the replaced module.

# Don’t build what isn’t used

4.  **No unwired code.** Every new function, field or message must have a production caller in the same change, not just a test. Seen: `gc_tombstones` is called only from tests, and `authoritative` is set only in tests. *Check*: before finishing, list each new public item and its non-test caller.
5.  **Every store has a lifecycle.** Anything written to disk or to a table ships with its delete path and a startup cleanup, in the same change. Seen: the `.arborsync-tmp` chunk and blob store, and the never-compacted CHANGE_LOG. *Check*: there is a test that creates, removes, and asserts that the store is empty or bounded.
6.  **No compatibility code without a deployment.** There are no deployed databases or peers, so don’t add migrations, version fallbacks, legacy message variants or feature flags. Bump the schema or protocol version and rebuild instead.
7.  **No speculative options.** Add no config knobs, traits or generic layers with only one implementation, and no “future” parameters. QUIC and TCP are the only allowed second implementation.

# Keep the state small and derivable

8.  **Derive, don’t store twice.** If a value can be computed from state that already exists (a basis from basis_meta, a version from seq), compute it. Duplicated state is what made the whole-FileNode CAS and its ABA risk possible.
9.  **Versions, not value comparisons.** Decide concurrency by seq. Never use “looks equal” checks on content or metadata as a version check.
10.  **Make operations idempotent rather than guarded.** Re-applying a change must be harmless, so don’t add dedup tables, “already applied” flags or retry counters.

# Tests and size

11.  **Tests assert the spec, not current behaviour.** Before keeping a failing test, check it against `doc/spec.md`. If the test encodes old behaviour, fix or delete the test, and never change correct code to satisfy it. Seen: the fuzz oracle that required the old stat-cache bug. Don’t skip, ignore or loosen a test to get green.
12.  **One reproducing test per bug, then the fix.** Add a probe-style test that fails first. Don’t add a family of near-duplicate tests per symptom.
13.  **Each step must not grow the code base.** Report `core/src` + `src` production lines (inline tests excluded) before and after each step. A step that grows must say why in its commit message, and the growth must be paid back by the end of that plan item.
14.  **Delete before you add.** Within a plan item, do the deletions first (old path, dead fields, stale tests), get the suite green, then add the new code.
15.  **Keep fsync and hashing at the boundaries.** Hash each byte once and fsync once per install, at the rename. Add no per-chunk or per-helper durability or verification calls.

**Definition of done for each step**: the full suite is green as both root and non-root, every new item has a production caller, every new store has a cleanup path and a test for it, the line count is equal or lower (or the growth is justified), and the replaced code is gone.
