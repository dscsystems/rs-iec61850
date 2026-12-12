# rs-iec61850

A pure-Rust implementation of the IEC 61850 protocol family:

- **MMS client and server** (IEC 61850-8-1 over TPKT/COTP/Session/Presentation/ACSE),
  Edition 2.1: logs, service tracking, GOOSE/SV/log control blocks, file
  services, authentication
- **GOOSE** publisher and subscriber (raw Ethernet, Linux AF_PACKET)
- **Sampled Values** (IEC 61850-9-2 / 9-2LE, Amendment 1) publisher and subscriber
- **R-GOOSE and R-SV** over UDP (IEC 61850-90-5), signed or encrypted
- **IEC 62351-3** TLS profile for MMS, **IEC 62351-4** certificate-based ACSE
  authentication (A-profile), native E2E integrity protection (feature `e2e`),
  and **IEC 62351-9** GDOI key distribution
- **SCL** (ICD/CID/SCD, Edition 1 to 2.1) parsing and runtime model instantiation

No C bindings, no `unsafe` outside the AF_PACKET socket calls, async on tokio.
Source-available under a non-commercial licence; see [LICENSE](LICENSE).

## Quick start

Run the test server and drive it with the bundled client:

```sh
cargo run --bin ied-server -- --scl testdata/simpleIO_direct_control.cid --addr :10102
cargo run --bin ied-client -- --addr 127.0.0.1:10102 test
```

`ied-client test` exercises every feature the server exposes and prints a
PASS/FAIL/SKIP report. Against the bundled server it reports 26 passing checks,
and skips the three features that server does not enable (writable
configuration, setting groups and logs).

Read a value programmatically:

```rust
use iec61850::{client::Client, model::Fc};

let client = Client::dial("192.168.10.5:102").await?;
let value = client
    .read("simpleIOGenericIO/GGIO1.AnIn1.mag.f", Fc::Mx)
    .await?;
```

Serve a model:

```rust
use iec61850::{scl, server::{Server, Options}};

let model = scl::load_model("substation.cid", &scl::BuildOptions::new())?;
let server = Server::new(model, Options::new());

// The process side pushes values atomically; reports fire from the same batch.
server.update(|tx| {
    tx.set_float32("IED1LD0/GGIO1.AnIn1.mag.f", 230.4);
    tx.set_timestamp_now("IED1LD0/GGIO1.AnIn1.t", Fc::Mx);
});

server.listen_and_serve("0.0.0.0:102").await?;
```

## Modules

| Module | Purpose |
|---|---|
| `client` | High-level ACSI client: browse, read/write, datasets, reporting, control, files, logs |
| `server` | High-level ACSI server driven by an SCL or programmatic model |
| `goose`, `sv` | GOOSE and Sampled Values publish/subscribe over `ethernet` |
| `scl` | SCL parsing and model instantiation |
| `model` | The IEC 61850 object model, functional constraints, `Quality`/`Timestamp`, the 7-3 common data classes |
| `mms` | Low-level MMS (ISO 9506) values, codecs, and the client and server connections |
| `rsession` | R-GOOSE/R-SV session protocol (IEC 61850-90-5) over UDP, an `ethernet::Interface` |
| `iec62351` | The IEC 62351-3 TLS profile for MMS (feature `tls`) |
| `gdoi` | IEC 62351-9 group key distribution: key server and members (feature `gdoi`) |
| `ethernet` | Raw layer-2 access, AF_PACKET and an in-memory `pipe()` |
| `x509` | The few certificate fields the security layers read themselves |
| `asn1` | The minimal BER runtime every codec is built on |

## Documentation

- [SKILL.md](SKILL.md) — a task-oriented guide for building applications on the
  crate, written for AI coding agents: recipes, the traps that cause real bugs,
  and how to test against a live server
- [docs/e2e.md](docs/e2e.md) — native E2E credentials, policy, API and tools
- [docs/go-parity.md](docs/go-parity.md) — comparison with Go, verified changes and remaining gaps
- [docs/api.md](docs/api.md) — an example for every part of the public API
- [docs/developer-guide.md](docs/developer-guide.md) — architecture, and the
  protocol details that bite when adding a service
- [examples/](examples) — `read`, `browse`, `report_monitor`, `control`,
  `server`, `goose_subscribe`
- [interop/](interop) — the bidirectional interoperability harness

## Tools

| Binary | What it does |
|---|---|
| `ied-server` | Serves an SCL model with simulated live data, controls and optional file services |
| `ied-client` | Scan, browse, read, write, control, subscribe, list and fetch files, and the `test` conformance sweep |
| `goose-sniff` | Prints every GOOSE message on an interface, with sequence anomalies |
| `iedx` | Terminal UI: the whole client in one screen, behind the `tui` feature |

```sh
cargo run --features tui --bin iedx -- 127.0.0.1:10102
```

`iedx` opens on a tab per service — Browse, Reports, Datasets, Controls,
SetGroups, Files, Logs — switched with `tab` or `1`-`7`. The tree reads and
writes values (`r`, `w`), operates controls behind a confirmation (`o`),
enables reporting with a general interrogation (`e`), downloads files (`d`)
and queries logs. With no address on the command line it opens a connect
form. `?` lists the keys; the mouse works for tabs, rows and the wheel.

## Interoperability

Three harnesses run this crate against independent implementations, both ways.

**libiec61850** (`interop/libiec.sh`, 18 tests): this crate's client against
libiec61850's basic I/O, control, logging and file servers; libiec61850's
`client_example1`, log client, `mms_utility` and a driver of its client
(authentication, Status, SetFile, fileRename, DeleteFile, abort, sampled-value
control blocks) against this crate's server; R-GOOSE and R-SV both ways in each
key mode libiec61850 implements; MMS over TLS both ways; its 9-2LE sampled-value
control block and stream; and its service tracking server compared with this
one attribute by attribute. All pass.

**go-iec61850, MMS** (`interop/run.sh`): the clients and servers against each
other, with the reference against itself as a control run. A failure the
reference also has against its own server is reported as `KNOWN`:

```
PASS   rust client -> rust server   26 passed, 0 failed, 3 skipped
PASS   rust client -> go server     26 passed, 0 failed, 3 skipped
KNOWN  go client   -> rust server   (File directory)
KNOWN  go client   -> go server     (File directory)
```

The `File directory` failure is the reference client reading the first
directory listing entry without checking whether it is a directory; it fails
identically against its own server.

**go-iec61850, security** (`interop/go-security.sh`, 10 tests): R-GOOSE and
R-SV in every key mode both ways, GDOI registrations with pre-shared keys and
certificates in both directions, MMS over TLS both ways, and A-profile ACSE
authentication in both directions.

```sh
GO_IEC61850=/path/to/go-iec61850 interop/run.sh
GO_IEC61850=/path/to/go-iec61850 interop/go-security.sh
GO_IEC61850=/path/to/go-iec61850 interop/libiec.sh   # builds libiec61850 with its harness
```

A peer that is not present is skipped, so the harnesses stay useful without a
Go or C toolchain.

## Status

Implemented: MMS client/server, browse, read/write, datasets (configured and
dynamic), reporting (URCB and buffered BRCB with EntryID resync, general
interrogation, integrity and data-change), control (all four models:
direct/SBO, normal/enhanced), setting groups, file services (directory and
streamed read, SetFile, rename, delete), logs (log control blocks, journals,
queries, status and clearing), service tracking (LTRK), GOOSE, GSSE and
sampled-value control blocks, ACSE authentication, MMS Status, Cancel and
abort, GOOSE and SV publish/subscribe over Ethernet or UDP (R-GOOSE/R-SV),
SCL parsing, the IEC 62351-3 TLS profile (feature `tls`) and GDOI key
distribution (feature `gdoi`).

The API may change before 1.0.

GOOSE and SV raw-socket transport is Linux-only (AF_PACKET, needs
`CAP_NET_RAW`); everything else builds on Linux and Windows. Use
`ethernet::pipe()` to exercise the process-bus protocols without a NIC.

Not yet implemented: report segmentation, and GOOSE/SV capture backends for
non-Linux platforms. The bundled tools accept `--tls-cert`, `--tls-key`, `--tls-ca`, optional
`--tls-crl`, `--tls-server-name` and `--tls13` (build with `--features tls`).
The client checks the dialled server name by default. `iedx` retains its TLS
configuration across reconnects. Native IEC 62351-4 E2E integrity protection is available with `--features e2e`
and the `--e2e-*` credential options; see [the guide](docs/e2e.md). OpenSSL TLS
engines remain a separate gap; see [the comparison](docs/go-parity.md).

## Testing

```sh
cargo test                          # unit, codec and in-process end-to-end tests
cargo test --all-features           # and TLS, GDOI and the terminal UI
cargo clippy --all-targets --all-features
interop/run.sh                      # against independent implementations
interop/go-security.sh
bash interop/cli-security.sh
bash interop/e2e.sh
interop/libiec.sh
```

The suite covers the codecs by round trip, the protocol layers against
captured bytes from real devices, and the client against the server in-process
over a duplex stream. The `simpleIO_direct_control.cid` model in `testdata` is
loaded and served in the tests, so the model, the name list and every type
specification are checked against a real configuration file.

## Licence

Copyright © 2026 Ricardo Olsen / DSC Systems.

Source-available and free for non-commercial use. Commercial use requires a
separate licence; see [LICENSE](LICENSE) for the terms and
<https://www.linkedin.com/in/ricardo-olsen/> to obtain one.

This is an independent implementation of the publicly documented protocol. It
contains no code copied or mechanically translated from any other IEC 61850
implementation, and no normative text from the IEC standards.
