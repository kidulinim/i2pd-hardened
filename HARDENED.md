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

## Our own fixes

| Fix | Kind | Upstream status | Test |
|---|---|---|---|
| A New Session (ECIES-X25519) was accepted again whenever someone on its way sent it again: its message was delivered twice and, after 120 s, the session in use was replaced by one the sender does not have. Now it is taken once and only if it is recent, as the specification requires | security (remote) | not fixed | `tests/test-new-session-replay` |
| ECIES-X25519 sessions: a session whose reply the peer had not answered in 15 s was forgotten, while the peer could use it for 120 s, and all it sent was lost; now nothing more is sent over it, but it is received over for 3 minutes, and used again if the peer uses it. The end of one session removed another one of the same peer | robustness | not fixed | `tests/test-ratchet-sync` |
| ECIES-X25519: until the side that opened a session was heard, every reply after the first was encrypted with the first one's key and nonce. Whoever sees two of them past the tunnel encryption (the last router of an outbound tunnel, the first of an inbound one) had the XOR of their contents: headers, addresses, data of streams and datagrams. With ML-KEM keys the later replies could not be read by anybody. Now every reply has a key of its own, as the specification requires | security (remote) | not fixed | `tests/test-ratchet-reply-keys` |
| A client's LeaseSet lookups gave a destination with an Encrypted LeaseSet (`b33` address) away: shortly before and after the end of its LeaseSet it was asked for by its constant identity hash, which the blinded hash of the day hides from floodfills | security (privacy) | not fixed | `tests/test-leaseset-request` LR2-LR5 |
| The first tunnels of a destination were built through any tunnel of the router, so also through another destination's: a hop of the new tunnel could learn that both live on one router. Exploratory tunnels are used now | security (privacy) | not fixed | `tests/test-tunnel-build-path` TP1-TP3 |
| A LeaseSet request when only one usable floodfill was known and the destination had just lost its tunnels: null pointer | robustness (crash) | not fixed | `tests/test-leaseset-request` LR1 (upstream 3.0.0.1: segmentation fault) |
| ECIES-X25519 sessions: the first message of every set of keys was lost if a later one overtook it; what a peer sent over a session that had just been replaced was lost, and over a second session of the pair after 3 minutes | robustness (lost messages) | not fixed | `tests/test-ratchet-order`, `tests/test-ratchet-talk` |
| A message that came while a router's thread was busy, or was followed by one that belongs to no tunnel, waited for the next message, on a quiet router for seconds | robustness | not fixed | `tests/test-queue-wait` |
| The LeaseSet of a destination was gone from the floodfills for 20 to 50 seconds of every ten minutes, and after a start it was published later than it could be (on a test network after 13 to 37 seconds, now after 3) | robustness | not fixed | `tests/test-tunnel-build-path` TP4-TP6, `tests/test-leaseset-publish` |
| After a device had slept the router introduced itself with a RouterInfo of before the sleep, which others refuse: no new sessions for up to 40 minutes | robustness | not fixed | `tests/test-router-info-age` |
| I2CP: two sessions could get the same id; the new one was refused and its end removed the other one | robustness | not fixed | `tests/test-i2cp-session-id` |
| I2CP, BOB and NTCP2 ended their sessions while their own thread was still using them: a crash when the router stops together with its clients | robustness (crash) | not fixed | `tests/test-i2cp-stop`, `tests/test-bob-stop` (both crash on upstream 3.0.0.1) |
| A remote LeaseSet's static key is read only for X25519-based key types: a LeaseSet with another encryption type made datagram, streaming and DatabaseStore paths crash the router | security (remote crash) | not fixed | `tests/test-ratchet-static-key` (upstream 3.0.0.1: segmentation fault) |
| `LeaseSet2::VerifySignature` wrote and read the byte before the LeaseSet buffer | security (heap) | not fixed | `tests/test-leaseset-verify` (upstream 3.0.0.1: segmentation fault) |
| Encrypted LeaseSet2: uninitialised memory went into the inner-layer key when no client cookie matched; an unset store hash on the I2CP path | hardening | not fixed | — |
| I2CP: a LeaseSet update that came while the client was creating a LeaseSet was dropped; the LeaseSet kept fewer leases than the pool had, up to 10 minutes | robustness | not fixed | INIM stand mode `lsq1` |
| Logger: `Log::Stop ()` could hang forever (lost wakeup), flushed the stream while the logging thread wrote to it, and lost the last lines | robustness | not fixed | `tests/test-log-stop` (upstream 3.0.0.1: segmentation fault) |
| Transit settings changed at run time (graceful shutdown, web console, I2PControl) are atomics | robustness | not fixed | — |
| When the router stopped, a tunnel could still hold an SSU2 or NTCP2 session whose server was gone: use after free at exit, or later if the router was started again in the same process (Android) | robustness (crash) | not fixed | local network with AddressSanitizer |

"Not fixed" was last checked on upstream's branch `openssl` at `b8abc5a5`
(2026-12-28).

## Fixes taken from upstream before their release

Upstream fixed these in its development branch `openssl` after 3.0.0.1; no
release has them yet. They are taken with their authors, up to `b8abc5a5`
(2026-12-28), unchanged except where 3.0.0.1 needs a small adjustment (named in
the commit message), and go when a release that contains them becomes the base.

| Fixes | Kind | Upstream commits |
|---|---|---|
| Reads past the end of what a peer sent (RouterInfo store, streaming options, tunnel test, LeaseSet expiration), a write past the end of a message with a large LeaseSet | security (remote) | `0c8c0e85` `aec25b35` `dfe1ddd7` `117364a0` |
| A remote LeaseSet replaces the one in use only after its signature is verified; an old-type LeaseSet is not taken from a ratchet session; the key of a stored LeaseSet must match it | security (remote) | `a4891998` `b8936035` `92063e18` `01521a8a` |
| Garlic messages: a nested one is refused (unlimited recursion); delivery to a tunnel forwards only delivery confirmations, not any message; ack requests are limited | security (remote) | `5ab332dd` `d3c13331` `28fe5777` |
| ECIES-X25519: a peer could make the router keep any number of key sets by asking for new keys with every message | security (remote) | `640f92a7` `7ef6f67f` |
| A router that is no floodfill told whoever asked which other routers it knows | security (privacy) | `a45a0000` |
| SSU2: address blocks of unauthenticated peers and unspecified addresses are ignored; no messages before the handshake ends; incomplete messages are limited; no peer tests to reserved addresses | security (remote) | `6a8fb1cf` `6575efa0` `78960496` `0fa7b22b` `253b060a` `f20c084e` `8f51358f` `5d082222` `55fde4b6` |
| Cryptography: an all-zero GOST signature was valid for any message; an all-zero X25519 secret is refused; uninitialised data after a failed ElGamal decryption and in truncated `.b32.i2p` addresses | security | `ff9a00a5` `e83c2b92` `6420b663` `7c1b52b4` |
| HTTP: script injection into the proxy's and the web console's pages by a link or an address helper; an HTTP server tunnel passed on what followed an upgrade request before the server agreed; exceptions on bad console parameters | security | `2f19a129` `15c289be` `bf6c704d` `0b20dd63` |
| Local clients: length checks in I2CP, overflows and crashes in I2CP, SOCKS and SAM, SOCKS5 without methods, `.b32.i2p` only at the end of a name | security (local) | `de22c170` `4f468505` `7e4c9c99` `d0700fe2` `147c6938` `814bff01` |
| Torrents client (in the Android app; the Debian package is built without it): a torrent without a name was accepted, and removing it with its files deleted the whole torrents folder | security | `6a2aacde` |
| Data races and use after free: RouterInfo addresses and profiles, datagram and proxy handlers, session tags, transports' shutdown, a destination stopped twice, a stream that ends while it handles a packet, an I2CP client that does not finish its LeaseSet, old proxies after a reload | robustness (crash) | `9b119202` `f9bfcaac` `c536494c` `22c76b7e` `63f74ad6` `e81ffe8b` `274e1518` `9a449ba7` `b3ce4906` `6a6739ef` `a8f38618` `8c84fee3` `740c15b6` |
| A stream is not dropped when its first packet is lost; repeated replies in post-quantum sessions; a LeaseSet that could not be signed is not published | robustness | `5ba569ed` `979a2074` `2aed0b7e` `77ffa86e` `f0a9258b` `14051a72` |

`git log --grep 'cherry picked from commit' <base>..hardened` lists them.
Upstream's other changes since 3.0.0.1 (new features, most of them in the
torrents client, transport tuning, refactoring) come with its next release.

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
