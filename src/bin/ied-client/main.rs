//! A command-line ACSI client: browse, read, write, control, and a `test`
//! subcommand that exercises every feature a server exposes and prints a
//! PASS/FAIL/SKIP report.
//!
//! ```sh
//! ied-client --addr 127.0.0.1:10102 browse
//! ied-client --addr 127.0.0.1:10102 read simpleIOGenericIO/GGIO1.AnIn1.mag.f MX
//! ied-client --addr 127.0.0.1:10102 test
//! ```

mod sweep;
#[path = "../common/tls.rs"]
mod tls;

use std::time::Duration;

use iec61850::client::{AcsiClass, Client, ControlOptions, Options};
use iec61850::mms::Value;
use iec61850::model::{Fc, OrCat};

fn usage() -> ! {
    eprintln!(
        "usage: ied-client [--addr HOST:PORT] [--password PW] [--timeout SECS] COMMAND

  --e2e-cert PEM --e2e-key PEM --e2e-ca PEM
  --e2e-peer OID/QUAL  expected server AE (clients)
  --e2e-edition 2018|2020  native E2E wire edition
TLS: --tls-cert PEM --tls-key PEM --tls-ca PEM [--tls-crl PEM]
     [--tls-server-name NAME | --tls-no-server-name] [--tls13]
ACSE: --mms-cert PEM --mms-key PEM --mms-ca PEM [--mms-crl PEM]
      [--mms-legacy-mechanism] [--mms-without-tls]

commands:
  scan                          identify and list logical devices and nodes
  identify                      report the server's vendor, model and revision
  browse                        list logical devices, nodes and control blocks
  model                         retrieve and print the whole data model
  read REF [FC]                 read one value (FC defaults to MX)
  write REF FC VALUE [TYPE]     write one value
  dataset REF                   read a dataset and its members
  control REF VALUE [TYPE]      operate a controllable object (TYPE defaults to bool)
  files [DIR]                   list the server's files
  files get PATH                write one file to standard output
  report RCBREF                 subscribe to a report control block
  test                          exercise every feature and report PASS/FAIL/SKIP

TYPE is bool, int32, uint32, float32 or string. --timeout (default 20) limits
a command other than test and report.
"
    );
    std::process::exit(2)
}

/// Parses a value from the command line, guessing the type from its spelling.
///
/// A device rejects a write whose type does not match the attribute, so the
/// guess has to follow what the text looks like rather than a default.
fn parse_value(s: &str) -> Value {
    if let Ok(b) = s.parse::<bool>() {
        return Value::boolean(b);
    }
    if let Ok(i) = s.parse::<i32>() {
        return Value::int32(i);
    }
    if let Ok(f) = s.parse::<f32>() {
        return Value::float32(f);
    }
    Value::visible_string(s)
}

/// Parses a value of a named type; `on` and `off` are booleans too.
fn typed_value(kind: &str, s: &str) -> Result<Value, Box<dyn std::error::Error>> {
    Ok(match kind {
        "bool" => Value::boolean(match s {
            "on" | "true" | "1" => true,
            "off" | "false" | "0" => false,
            _ => return Err(format!("{s:?} is not a boolean").into()),
        }),
        "int32" => Value::int32(s.parse()?),
        "uint32" => Value::uint32(s.parse()?),
        "float32" => Value::float32(s.parse()?),
        "string" => Value::visible_string(s),
        _ => return Err(format!("unknown type {kind:?}").into()),
    })
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut addr = "127.0.0.1:10102".to_string();
    let mut password: Option<String> = None;
    let mut tls = tls::TlsArgs::default();
    let mut timeout = Duration::from_secs(20);
    let mut rest: Vec<String> = Vec::new();

    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        if tls.parse(&a, &mut it)? { continue; }
        match a.as_str() {
            "--addr" => addr = it.next().unwrap_or_else(|| usage()),
            "--password" => password = Some(it.next().unwrap_or_else(|| usage())),
            "--timeout" => {
                let secs = it.next().and_then(|s| s.parse().ok());
                timeout = Duration::from_secs(secs.unwrap_or_else(|| usage()));
            }
            "--help" | "-h" => usage(),
            _ => {
                rest.push(a);
                rest.extend(it);
                break;
            }
        }
    }
    if rest.is_empty() {
        usage();
    }

    let mut opts = Options::new().with_timeout(Duration::from_secs(10));
    if let Some(pw) = password {
        opts = opts.with_password(pw);
    }
    let opts = tls.client(opts)?;
    let client = Client::dial_with(&addr, opts).await?;

    // The sweep bounds its own steps and a report waits for ctrl-c.
    let mut code = if matches!(rest[0].as_str(), "test" | "report") {
        run(&client, &rest).await
    } else {
        tokio::time::timeout(timeout, run(&client, &rest))
            .await
            .unwrap_or_else(|_| {
                eprintln!("error: timed out after {timeout:?}");
                1
            })
    };
    if let Err(error) = client.close().await {
        eprintln!("close: {error}");
        code = 1;
    }
    std::process::exit(code);
}

async fn run(client: &Client, args: &[String]) -> i32 {
    let result = match args[0].as_str() {
        "scan" => scan(client).await,
        "files" => files(client, &args[1..]).await,
        "identify" => identify(client).await,
        "browse" => browse(client).await,
        "model" => model(client).await,
        "read" => read(client, &args[1..]).await,
        "write" => write(client, &args[1..]).await,
        "dataset" => dataset(client, &args[1..]).await,
        "control" => control(client, &args[1..]).await,
        "report" => report(client, &args[1..]).await,
        "test" => return sweep::run(client).await,
        other => {
            eprintln!("unknown command {other}");
            usage()
        }
    };
    match result {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    }
}

type Res = Result<(), Box<dyn std::error::Error>>;

async fn identify(client: &Client) -> Res {
    let (vendor, model, revision) = client.mms().identify().await?;
    println!("vendor:   {vendor}");
    println!("model:    {model}");
    println!("revision: {revision}");
    Ok(())
}

async fn scan(client: &Client) -> Res {
    if let Err(error) = identify(client).await {
        println!("identify: (not supported) {error}");
    }
    let devices = client.logical_devices().await?;
    println!("\nlogical devices ({}):", devices.len());
    for ld in devices {
        let nodes = client.logical_nodes(&ld).await?;
        println!(
            "  {ld}  ({} logical nodes: {})",
            nodes.len(),
            nodes.join(" ")
        );
    }
    Ok(())
}

async fn files(client: &Client, args: &[String]) -> Res {
    if let [command, path] = args {
        if command == "get" {
            let data = client.read_file(path).await?;
            std::io::Write::write_all(&mut std::io::stdout(), &data)?;
            return Ok(());
        }
    }
    let directory = args.first().map_or("", String::as_str);
    for entry in client.file_directory(directory).await? {
        let modified = entry.last_modified.map_or_else(String::new, |time| {
            let since = time
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default();
            let secs = since.as_secs();
            let (days, rest) = (secs / 86_400, secs % 86_400);
            let (year, month, day) = civil_from_days(days);
            format!(
                "{year:04}-{month:02}-{day:02} {:02}:{:02}",
                rest / 3600,
                rest % 3600 / 60
            )
        });
        println!("{:>10}  {modified:16}  {}", entry.size, entry.name);
    }
    Ok(())
}

/// The calendar date of a day counted from 1970-01-01 (Howard Hinnant's
/// algorithm).
fn civil_from_days(days: u64) -> (u64, u64, u64) {
    let z = days + 719_468;
    let era = z / 146_097;
    let day_of_era = z % 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted + 2) / 5 + 1;
    let month = if shifted < 10 { shifted + 3 } else { shifted - 9 };
    let year = year_of_era + era * 400 + u64::from(month <= 2);
    (year, month, day)
}

async fn browse(client: &Client) -> Res {
    for ld in client.logical_devices().await? {
        println!("LD {ld}");
        for ln in client.logical_nodes(&ld).await? {
            let reference = format!("{ld}/{ln}");
            println!("  LN {ln}");
            for class in [
                AcsiClass::DataObject,
                AcsiClass::DataSet,
                AcsiClass::Urcb,
                AcsiClass::Brcb,
                AcsiClass::Lcb,
                AcsiClass::Sgcb,
                AcsiClass::GoCb,
                AcsiClass::Msvcb,
            ] {
                let found = client
                    .logical_node_directory(reference.clone(), class)
                    .await
                    .unwrap_or_default();
                if !found.is_empty() {
                    println!("    {class:<9} {}", found.join(", "));
                }
            }
        }
    }
    Ok(())
}

async fn model(client: &Client) -> Res {
    print!("{}", client.retrieve_model().await?);
    Ok(())
}

async fn read(client: &Client, args: &[String]) -> Res {
    let reference = args.first().ok_or("read needs a reference")?;
    let fc: Fc = args.get(1).map_or(Ok(Fc::Mx), |s| s.parse())?;
    println!("{}", client.read(reference.clone(), fc).await?);
    Ok(())
}

async fn write(client: &Client, args: &[String]) -> Res {
    if args.len() < 3 {
        return Err("write needs REF FC VALUE".into());
    }
    let fc: Fc = args[1].parse()?;
    let value = match args.get(3) {
        Some(kind) => typed_value(kind, &args[2])?,
        None => parse_value(&args[2]),
    };
    client.write(args[0].clone(), fc, value).await?;
    println!("ok");
    Ok(())
}

async fn dataset(client: &Client, args: &[String]) -> Res {
    let reference = args.first().ok_or("dataset needs a reference")?;
    let ds = client.read_data_set(reference.clone()).await?;
    for m in &ds.members {
        println!(
            "{} [{}] = {}",
            m.reference,
            m.fc,
            m.value.as_ref().map_or("<none>".into(), |v| v.to_string())
        );
    }
    Ok(())
}

async fn control(client: &Client, args: &[String]) -> Res {
    if args.len() < 2 {
        return Err("control needs REF VALUE [TYPE]".into());
    }
    let value = typed_value(args.get(2).map_or("bool", String::as_str), &args[1])?;
    let co = client.control_for(args[0].clone()).await?;
    println!("{}: {}", args[0], co.model());
    co.operate(
        value.clone(),
        &ControlOptions::new().with_originator(OrCat::StationControl, "ied-client"),
    )
    .await?;
    println!("operate {value} accepted (ctlNum {})", co.ctl_num());
    Ok(())
}

async fn report(client: &Client, args: &[String]) -> Res {
    let reference = args.first().ok_or("report needs an RCB reference")?;
    let rcb = client.get_rcb(reference.clone()).await?;
    println!("rptID={:?} dataset={:?}", rcb.rpt_id, rcb.data_set);

    let sub = client
        .enable_reporting(&rcb, |r| {
            println!("report seq={} entries={}", r.seq_num, r.entries.len());
            for e in &r.entries {
                println!("  {} ({}) = {}", e.reference, e.reason, e.value);
            }
        })
        .await?;
    client.trigger_gi(&rcb).await.ok();
    println!("subscribed; press ctrl-c to stop");
    tokio::signal::ctrl_c().await?;
    sub.disable().await?;
    Ok(())
}
