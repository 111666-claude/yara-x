use std::path::PathBuf;

use clap::{Arg, ArgAction, ArgMatches, Command, arg, value_parser};
use yansi::Color::Cyan;
use yansi::Paint;

use crate::commands::{
    compilation_args, compile_rules, path_with_namespace_parser,
};
use crate::config::Config;
use crate::help;
use crate::package::{digest_source, write_package};

pub fn pack() -> Command {
    super::command("pack")
        .about("Compile rules into a verifiable rule package")
        .long_about(help::PACK_LONG_HELP)
        .arg(
            Arg::new("[NAMESPACE:]RULES_PATH")
                .required(true)
                .help("Path to a YARA source file or directory (optionally prefixed with a namespace)")
                .value_parser(path_with_namespace_parser)
                .action(ArgAction::Append)
        )
        .args(itertools::merge(compilation_args(), [
            arg!(-o --"output" <OUTPUT_PATH>)
                .help("Output file for the rule package")
                .long_help(help::PACK_OUTPUT_LONG_HELP)
                .default_value("output.yarx")
                .value_parser(value_parser!(PathBuf))]))
}

pub fn exec_pack(args: &ArgMatches, config: &Config) -> anyhow::Result<()> {
    let rules_path = args
        .get_many::<(Option<String>, PathBuf)>("[NAMESPACE:]RULES_PATH")
        .unwrap();

    let output_path = args.get_one::<PathBuf>("output").unwrap();

    let output = compile_rules(rules_path, args, config)?;
    let rules = output.rules;
    let ignored_rules = output.ignored_rules;
    let source_files = output.source_files;

    // Hash every source file that contributed to the compilation, including
    // files pulled in via `include` statements. The hashes are stored in the
    // package manifest so that dependency changes can be detected later with
    // `yr scan --verify-deps`.
    let sources = source_files
        .iter()
        .map(|path| digest_source(path))
        .collect::<anyhow::Result<Vec<_>>>()?;

    let manifest = write_package(output_path, &rules, sources)?;

    // With `--ignore-invalid-rules` the valid rules are still written, but
    // exit with an error listing the ignored rules and reasons.
    if !ignored_rules.is_empty() {
        eprintln!(
            "{} {}",
            "note:".paint(Cyan).bold(),
            Paint::bold(&"the following rules were ignored:")
        );

        for (rule_name, reason) in &ignored_rules {
            eprintln!("  - {}: {}", rule_name.paint(Cyan).bold(), reason);
        }
    }

    eprintln!(
        "{} {} rule(s) from {} file(s) packed into `{}`",
        "done:".paint(Cyan).bold(),
        manifest.num_rules,
        manifest.sources.len(),
        output_path.display()
    );

    Ok(())
}
