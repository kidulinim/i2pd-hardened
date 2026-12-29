# Maintaining i2pd-hardened

This file covers what this repository changes in upstream i2pd and why, and how to update it.
It is written so that someone new, a person or an AI reviewer, can do an update without asking.
Everything you need is in the repository: `.hardened/upstream-base`, the commit messages,
[HARDENED.md](HARDENED.md), this file and the `ci-evidence` branch. Do not rely on anything
remembered from elsewhere. The Android app
([kidulinim/i2pd-hardened-android](https://github.com/kidulinim/i2pd-hardened-android)) follows
this repository's releases and has its own MAINTAINING.md.

## The model

- Branch `hardened` holds an upstream release tag (named in `.hardened/upstream-base`) with our
  commits on top. The history is linear, with no merges.
  `git log --oneline <base>..hardened` lists everything we changed;
  `git diff <base> hardened` is the whole delta.
- On a new upstream release, our commits are moved onto it (procedure B) and `hardened` is
  replaced. Every released state keeps its release tag, so no built version is lost.
- The reason for each change is in its commit message: the bug, the fix, the test and where it
  came from. HARDENED.md has the summary tables. Our own fixes come from the i2pd fork of INIM
  ([kidulinim/inim](https://github.com/kidulinim/inim), `i2pd-fork/patches/`), and each commit
  message names its INIM patch.
- Fixes that upstream has in its development branch but not in a release are cherry-picked with
  `-x`: the author is kept and the message ends with `(cherry picked from commit <sha>)`.

## Our commits and when each one can go

Find them with `git log --format='%h %s' <base>..hardened`.

| Commit subject | Kind | Keep until | How to check the new upstream release |
|---|---|---|---|
| every commit with `(cherry picked from commit <sha>)` in its message | backport from upstream's development branch | an upstream release contains it | the command below; `in <new tag>` → drop |
| ECIES-X25519: a New Session is taken once and only if it is recent | own fix, `tests/test-new-session-replay` | upstream refuses a New Session whose ephemeral key it has seen or whose DateTime is more than 5 minutes behind or 2 minutes ahead | read `ECIESX25519AEADRatchetSession::HandleNewIncomingSession` |
| ECIES-X25519: both sides agree on a session | own fix, `tests/test-ratchet-sync` | upstream still receives over a session whose reply was not answered for longer than `ECIESX25519_RESTART_TIMEOUT`, and removes only the session that ended | read `CheckExpired`, `GarlicDestination::CleanupExpiredTags`, `RemoveECIESx25519Session` |
| Ratchet: every New Session Reply has a key of its own | own fix, `tests/test-ratchet-reply-keys` | upstream makes an ephemeral key for every New Session Reply | read `NewSessionReplyMessage` and whether `NextNewSessionReplyMessage` still reuses `m_NSREncodedKey` |
| Ratchet: the key of a tagset's first message is kept | own fix, `tests/test-ratchet-order` | upstream keeps the key with index 0 when a later message comes first | read `RatchetTagSet::GetSymmKey` |
| Ratchet: a session is received over for as long as the peer uses it | own fix, `tests/test-ratchet-talk` | with "both sides agree on a session"; its second half when a session replaced in `AddECIESx25519Session` is still received over | read `AddECIESx25519Session` |
| A destination behind an Encrypted LeaseSet2 is never asked for by its identity hash | own fix, `tests/test-leaseset-request` | upstream keeps the blinded key of a remote LeaseSet2 and asks by it | read `LeaseSetDestination::FindLeaseSet`, `RequestDestination` |
| Destination: a LeaseSet request with no floodfill left fails, the router goes on | own fix, `tests/test-leaseset-request` LR1 | upstream checks the second floodfill in `RequestLeaseSet` | read it |
| Tunnels: a destination's first tunnels are built through exploratory ones | own fix, `tests/test-tunnel-build-path` | `Tunnels::GetNextInboundTunnel` and `GetNextOutboundTunnel` prefer exploratory tunnels | read both |
| Tunnels: a destination's next LeaseSet is there before floodfills drop the one before | own fix, `tests/test-tunnel-build-path` | a pool renews its newest inbound tunnel before it is 549 s old | read `TunnelPool::ManageTunnels`, `Tunnels::ManageInboundTunnels` |
| Destination: a LeaseSet is published as soon as it can be | own fix, `tests/test-leaseset-publish` | the three waits named in the commit are gone | read `LeaseSetDestination::Publish`, `SchedulePublishRetry` |
| Queue, Tunnels: nothing that has arrived waits for the next message | own fix, `tests/test-queue-wait` | `Queue::Wait (sec, usec)` looks into the queue first, and `Tunnels::Run` flushes the last tunnel in every case | read both |
| RouterContext: a RouterInfo given to a peer is of now, also after hours of sleep | own fix, `tests/test-router-info-age` | upstream looks at its age when it is given to a peer | read `CopyRouterInfoBuffer` |
| NTCP2: the server's thread ends before its sessions | own fix, no test | `NTCP2Server::Stop` joins the thread before it terminates sessions | read it |
| I2CP: every session has an id of its own | own fix, `tests/test-i2cp-session-id` | upstream gives a free id and removes a session by itself, not by its id | read `I2CPServer::InsertSession`, `RemoveSession` |
| I2CP, BOB: the server's thread stops before its sessions are closed | own fix, `tests/test-i2cp-stop`, `tests/test-bob-stop` | both `Stop` functions join the thread first | read both |
| Read a remote LeaseSet's static key only for X25519-based key types | own fix, `tests/test-ratchet-static-key` | upstream checks the encryption type before it reads a remote LeaseSet's static key | the call sites the commit changes in `Datagram.cpp`, `Streaming.cpp`, `Destination.cpp` |
| LeaseSet2::VerifySignature: do not touch the byte before the buffer | own fix, `tests/test-leaseset-verify` | upstream's `LeaseSet2::VerifySignature` no longer writes `buf[-1]` | read the function |
| Encrypted LeaseSet2: no reads of uninitialised memory | own fix, no test | `innerInput` in `LeaseSet2::ReadFromBufferEncrypted` and `m_StoreHash` are initialised upstream | read both |
| I2CP: queue a LeaseSet update that comes while the client creates one | own fix, tested on the INIM stand (mode `lsq1`) | upstream's I2CP no longer drops a LeaseSet update that arrives during `PostCreateNewLeaseSet` | read `I2CPDestination` in `I2CP.cpp` |
| Log: no lost wakeup, no racing flush, no lost last lines on stop | own fix, `tests/test-log-stop` | upstream waits with a predicate under the mutex in `util::Queue`, joins before the flush in `Log::Stop`, drains after the loop in `Log::Run` | read `Queue.h`, `Log.cpp` |
| Transit settings: atomics for the values other threads change | own fix, no test | the fields named in the commit (`RouterContext.h`, `Tunnel.h`) are atomics upstream | read the headers |
| Tunnels do not keep a transport session after its server is gone | own fix, no unit test | upstream's `TunnelTransportSender::m_PendingTransport` no longer owns the session after `Transports::Stop` | read `TunnelBase.h`, `Transports::SendMessages` |
| debian: …, CI: …, `<version>-hardened<n>: …`, HARDENED.md …, MAINTAINING.md … | packaging, CI, docs | always | — |

Which backports an upstream release has:

```sh
git log --reverse --format='%h%x09%s%x09%b' <base>..hardened | grep -oE '^[0-9a-f]{7,}	[^	]*|picked from commit [0-9a-f]{40}' |
  while read -r line; do case "$line" in
    picked*) git merge-base --is-ancestor "${line##* }" <new tag> && echo "in <new tag>: $c" || echo "KEEP: $c" ;;
    *) c=$line ;; esac; done
```

When upstream fixes a bug that one of our commits fixes, drop our fix and keep our test if it
still applies. A test that calls a function only our fix adds must be rewritten against
upstream's code, or dropped with the reason written in the commit message.

## Rules

1. Push only the branch `hardened`, `update/*` branches and our tags (`<upstream version>-hardened<n>`
   and `archive/*`). Never push upstream's tags or branches: their workflows are enabled and would
   run here. Never use `git push --mirror`, `--all` or `--tags`.
2. `hardened` is force-pushed only when it is replaced by a tested rebase onto a new upstream
   release (procedure B). Use `--force-with-lease`, and tag the current head first. Any other
   change goes on top of it.
3. Only CI writes the `ci-evidence` branch.
4. The criteria (the tests, `.hardened/evidence-markers`) are set before a run. After a red run
   they change only by the owner's decision, with the reason in the commit message, and never
   just to turn the run green.
5. A backport is taken only if it fixes a bug that the base has and a user can meet. Take it with
   `git cherry-pick -x <sha>`, look for later upstream commits that correct it, and add it to the
   second table of HARDENED.md. Features, refactoring and tuning wait for upstream's release.

   Every own fix needs:
   - a commit message: what was wrong, the fix, how it is tested, where it came from;
   - a test that fails on the code before the fix, where a test is possible: add it to
     `tests/Makefile` (TESTS), to the list of required tests in the `Unit tests` step of
     `.github/workflows/hardened.yml`, and its `all checks passed` line to
     `.hardened/evidence-markers` for both architectures;
   - a row in the HARDENED.md table and in the table above.

   Describe the bug and the fix; do not write step-by-step exploitation.
6. The Android app's core submodule points only to commits of this repository that carry a release
   tag.
7. A pushed release tag is never moved or deleted. A broken release is fixed by a new release with
   the next `<n>`.

## Setup

```sh
git clone https://github.com/kidulinim/i2pd-hardened.git
cd i2pd-hardened
git remote add upstream https://github.com/PurpleI2P/i2pd.git
git fetch upstream --tags      # upstream tags locally are fine, see rule 1 about pushing
```

Build and run the tests as CI does (Debian 13 or Ubuntu 24.04):

```sh
sudo apt-get install build-essential debhelper devscripts libboost-program-options-dev \
  libboost-json-dev libboost-url-dev libminiupnpc-dev libssl-dev zlib1g-dev
make -j"$(nproc)" libi2pd.a
make -C tests -j"$(nproc)" $(sed -n '/^TESTS = /,/^$/p' tests/Makefile | tr -d '\\' | tr ' \t' '\n\n' | grep '^test-')
(cd tests && for t in $(sed -n '/^TESTS = /,/^$/p' Makefile | tr -d '\\' | tr ' \t' '\n\n' | grep '^test-'); do ./"$t" || exit 1; done)
make clean
dpkg-buildpackage -b -us -uc   # the package, in ..
```

The mutation check, to show that a test still catches its bug: restore the old code of the fix and
keep the test. The test must fail. Then undo:

```sh
git show <fix commit> -- libi2pd libi2pd_client | git apply -R   # the fix's code only, tests stay
make -j"$(nproc)" libi2pd.a && make -C tests <test name> && tests/<test name>   # must fail (crash or assert)
git checkout -- libi2pd libi2pd_client && make clean
```

If `git apply -R` does not apply after a rebase, restore the old lines of the fix by hand.

For `test-ratchet-static-key` this way proves nothing: the revert also removes
`i2p::data::GetRatchetStaticKey`, which the test calls, so the test does not compile. Instead, make
that function copy the key for every encryption type, as the old call sites did. The test must then
fail.

## Procedure A: a new fix on the same upstream base

1. `git checkout -b update/<short name> origin/hardened`
2. Commit the fix, its test and the doc rows (rule 5). Add an entry on top of `debian/changelog`
   with version `<base>-1+hardened<n+1>` (same format as the entry below it; date: `date -R`)
   that lists the fixes.
3. Build and test locally, run the mutation check, then
   `git push origin update/<short name>`. CI runs on `update/*` branches too. Check the record in
   `ci-evidence`: `overall: success`.
4. Fast-forward `hardened`: `git push origin update/<short name>:hardened`. No force is needed,
   because the commits are on top.
5. Release: procedure C with `<base>-hardened<n+1>`.
6. The Android app: its MAINTAINING.md, "the core".

## Procedure B: a new upstream release

The weekly `upstream release check` workflow opens an issue when PurpleI2P releases a version
newer than `.hardened/upstream-base`. Below, OLD is the current base tag and NEW is the new tag.

1. `git fetch origin && git fetch upstream --tags`
2. Make sure the current head is tagged: `git tag --points-at origin/hardened`. If it prints
   nothing, tag and push an archive tag:
   `git tag archive/<OLD>-$(date -u +%Y%m%d) origin/hardened && git push origin archive/<OLD>-$(date -u +%Y%m%d)`
3. Decide what to keep, using the table above:
   - read the release notes and the diff `git log --oneline OLD..NEW`;
   - for each own fix, read the named code in NEW.
4. Move the kept commits onto NEW, oldest first, without an interactive rebase:
   ```sh
   git log --reverse --format='%H %s' OLD..origin/hardened   # all our commits, in order
   git checkout -b update/NEW NEW
   git cherry-pick <kept commit 1> <kept commit 2> ...       # resolve conflicts, then git cherry-pick --continue
   ```
   Resolve each conflict to the intent described in the commit message. Expected conflicts:
   - `debian/changelog`: keep upstream's new entries, put ours on top as `NEW-1+hardened1`, listing
     the fixes that are still ours;
   - `README.md`: keep upstream's text with our note on top.
5. Update:
   - `.hardened/upstream-base`: `NEW <commit of NEW>`;
   - HARDENED.md: the base, the table and the upstream status column;
   - this file's table: remove the rows of dropped commits;
   - the backport hint in `.github/workflows/upstream-check.yml`.

   Commit as "Rebase onto i2pd NEW: …", naming what was dropped and why.
6. Build and test locally, run the mutation check for every kept fix with a test, then
   `git push origin update/NEW` and check `ci-evidence`: `overall: success` on both architectures.
7. Replace `hardened`:
   `git push --force-with-lease=hardened:<old head sha> origin update/NEW:hardened`
8. Release: procedure C with `NEW-hardened1`.
9. The Android app: its MAINTAINING.md, "the core" (and "a new upstream app release", if
   PurpleI2P released the app too).

## Procedure C: a release

The tag `<upstream version>-hardened<n>` must match the top `debian/changelog` version
`<upstream version>-1+hardened<n>`; CI checks this.

```sh
git tag -a <version>-hardened<n> -m "i2pd-hardened <version>-hardened<n>" <commit on hardened>
git push origin <version>-hardened<n>
```

CI builds both packages, creates the GitHub release with them and `SHA256SUMS`, and records the
run in `ci-evidence`.

## Reading CI

Every run (except pull requests) leaves a record on the `ci-evidence` branch. The last job,
`CI evidence`, runs `.hardened/ci-evidence.sh`.

```sh
git fetch https://github.com/kidulinim/i2pd-hardened.git ci-evidence
git show FETCH_HEAD:STATUS.md | head -20                       # the latest runs
git show FETCH_HEAD:runs/<sha>/<run id>-<attempt>/result.txt   # jobs, steps, markers, overall
git show 'FETCH_HEAD:runs/<sha>/<run id>-<attempt>/trixie_amd64.log'
```

`overall` takes one of three values:
- `success`: every job that ran succeeded and every marker is there;
- `failure`: a job failed or was cancelled;
- `invalid`: the jobs succeeded but a marker is missing.

The `CI evidence` job is red for anything except `success`, so a green run is a valid record.
