//! CLI helper binary for live upstream schema fetching & verification (`make schemas-live`).

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

use polyscript_schemas::{
    SchemaSourcesConfig, fetch_live_schema_pack, write_schema_snapshot,
};

fn run() -> Result<(), String> {
    let mut args = env::args().skip(1);
    let subcmd = args.next().unwrap_or_else(|| "fetch".to_owned());

    match subcmd.as_str() {
        "fetch" => {
            let sources_path = args
                .next()
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("schemas/sources.toml"));
            let out_dir = args
                .next()
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("schemas/snapshots"));

            let cfg = SchemaSourcesConfig::load(&sources_path).map_err(|e| e.to_string())?;
            let pack = fetch_live_schema_pack(&cfg).map_err(|e| e.to_string())?;
            write_schema_snapshot(&pack, &out_dir).map_err(|e| e.to_string())?;

            println!(
                "Fetched live SchemaPack ({}) -> {}/schema-pack.v1.json\n  digest: {}\n  aws services: {} (rcp: {})\n  azure builtins: {} (aliases: {})\n  gcp managed: {} (custom resources: {})",
                pack.schema_version,
                out_dir.display(),
                pack.digest_sha256,
                pack.aws.services.len(),
                pack.aws.rcp_supported_services.len(),
                pack.azure.builtins.len(),
                pack.azure.aliases.len(),
                pack.gcp.managed_constraints.len(),
                pack.gcp.custom_resources.len(),
            );
            Ok(())
        }
        other => Err(format!(
            "unknown subcommand `{other}`; expected `fetch [sources.toml] [out_dir]`"
        )),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
