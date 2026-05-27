mod elf;
mod source_hints;
mod decompiler;
mod makefile;

use clap::Parser;
use crate::decompiler::decompile;

#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Args {
    #[arg(help = "Path to the ELF binary to decompile")]
    binary_path: String,
}

fn main() {
    let args = Args::parse();
    let result = decompile(&args.binary_path);
    print!("{}", result);
}
