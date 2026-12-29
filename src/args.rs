// Copyright (C) 2026 Luana C. M. de F. Barbosa
//
// This file is part of spec_gen.
//
// spec_gen is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, version 3 only.
//
// spec_gen is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.
// See the GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License along
// with spec_gen. If not, see <https://www.gnu.org/licenses/>.

use clap::Parser;
use std::{
    ffi::CString,
    path::PathBuf,
};

#[derive(Parser)]
#[command(name = "spec_gen")]
#[command(about = "Generate specifications for C/C++ programs")]
pub struct Cli {
    /// Path to command to be executed and traced
    #[arg(short, long)]
    pub cmd: Option<PathBuf>,

    /// Comma-separated list of arguments to be passed to the tracee
    #[arg(long, value_delimiter = ',')]
    pub args: Vec<CString>,

    /// File to write the trace to.
    #[arg(long)]
    pub trace_outfile: Option<String>,

    /// Path of a directory to load traces from
    #[arg(long)]
    pub read_traces_from: Option<String>,
}
