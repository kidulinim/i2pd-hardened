# i2pd-hardened

i2pd from [PurpleI2P/i2pd](https://github.com/PurpleI2P/i2pd) with security and
robustness fixes, packaged for Debian 13 (trixie) on amd64 and arm64. The fixes
come from the [INIM](https://github.com/kidulinim/inim) project's i2pd fork,
where each was found and tested.

Not affiliated with or endorsed by the PurpleI2P project. The program keeps its
name, command line, configuration format and file locations, so it is a drop-in
replacement for the `i2pd` package.

The Android app with this core is
[kidulinim/i2pd-hardened-android](https://github.com/kidulinim/i2pd-hardened-android).

## Base and branch

- Upstream base: **3.0.0.1** (`56958857`), recorded in
  [.hardened/upstream-base](.hardened/upstream-base).
- Branch `hardened`: the upstream history up to the base, then the commits
  below. Upstream's own workflows are kept as `*.yml-disabled`; this
  repository's CI is [hardened.yml](.github/workflows/hardened.yml).
- Every CI run is recorded on the `ci-evidence` branch: the full log of each
  job, its steps and the checked markers
  ([.hardened/evidence-markers](.hardened/evidence-markers)), with an index in
  `STATUS.md`. A run is green only when that record is valid.
- A weekly job ([upstream-check.yml](.github/workflows/upstream-check.yml))
  opens an issue when PurpleI2P releases a newer version; the commits are then
  rebased onto it.

## Fixes

| Fix | Kind | Upstream status | Test |
|---|---|---|---|
| Overflows and crashes in I2CP, SOCKS and SAM (backport of upstream `de22c170`) | security | in master, not in a release (expected in 3.0.1) | upstream's |
| DatabaseStore message sized to the LeaseSet (backport of upstream `117364a0`) | security | in master, not in a release (expected in 3.0.1) | upstream's |
| A remote LeaseSet's static key is read only for X25519-based key types: a LeaseSet with another encryption type made datagram, streaming and DatabaseStore paths crash the router | security (remote crash) | not fixed | `tests/test-ratchet-static-key` (upstream 3.0.0.1: segmentation fault) |
| `LeaseSet2::VerifySignature` wrote and read the byte before the LeaseSet buffer | security (heap) | not fixed | `tests/test-leaseset-verify` (upstream 3.0.0.1: segmentation fault) |
| Encrypted LeaseSet2: uninitialised memory went into the inner-layer key when no client cookie matched; an unset store hash on the I2CP path | hardening | not fixed | — |
| I2CP: a LeaseSet update that came while the client was creating a LeaseSet was dropped; the LeaseSet kept fewer leases than the pool had, up to 10 minutes | robustness | not fixed | INIM stand mode `lsq1` |
| Logger: `Log::Stop ()` could hang forever (lost wakeup), flushed the stream while the logging thread wrote to it, and lost the last lines | robustness | not fixed | `tests/test-log-stop` (upstream 3.0.0.1: segmentation fault) |
| Transit settings changed at run time (graceful shutdown, web console, I2PControl) are atomics | robustness | not fixed | — |

The package is built without the torrents client (`TORRENTS=no`), as
upstream's own package builds.

## Install on Debian 13 (trixie)

Download `i2pd_<version>_amd64.deb` or `i2pd_<version>_arm64.deb` and
`SHA256SUMS` from the [releases](../../releases), then:

```sh
sha256sum -c --ignore-missing SHA256SUMS
sudo apt install ./i2pd_<version>_<arch>.deb
sudo apt-mark hold i2pd        # Debian's own i2pd must not replace it
```

### Coming from Debian's `i2pd` package

Your configuration stays where it is. Back it up anyway:

```sh
sudo cp -a /etc/i2pd /etc/i2pd.backup
sudo cp -a /var/lib/i2pd /var/lib/i2pd.backup   # router identity and tunnel keys (*.dat)
sudo apt remove i2pd                            # remove, NOT purge: purge deletes /etc/i2pd and /var/lib/i2pd
sudo apt install ./i2pd_<version>_<arch>.deb
sudo apt-mark hold i2pd
```

- `/etc/i2pd/i2pd.conf` and `/etc/i2pd/tunnels.conf` are kept. If you changed
  them, dpkg asks which version to keep: answer **N** (the default) to keep
  yours.
- The keys of your server tunnels (`keys = ….dat`, in `/var/lib/i2pd`) are kept
  too; they define the tunnels' `.b32.i2p` addresses.
- The service reads extra tunnel files from `/etc/i2pd/tunnels.conf.d/` (as
  Debian's own service does).

CI checks this path on both architectures: Debian's package with edited
configuration, `apt remove`, this package, the edits still there.

## Updates

How the fixes are kept across upstream releases, and how to add one: [MAINTAINING.md](MAINTAINING.md).

Each release is a tag `<upstream version>-hardened<n>` with the package version
`<upstream version>-1+hardened<n>`. With `apt-mark hold i2pd` in place, upgrade
with `sudo apt-mark unhold i2pd && sudo apt install ./i2pd_<new version>_<arch>.deb && sudo apt-mark hold i2pd`.

## License

BSD-3-Clause, as upstream ([LICENSE](LICENSE)); the PurpleI2P copyright notices
are kept.
