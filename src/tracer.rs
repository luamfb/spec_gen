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

use std::{
    cell::Cell,
    collections::{HashMap, HashSet},
    default::Default,
    fmt::Display,
    fs::{self, File},
    hash::{Hash, Hasher},
    io::{self, Write},
    ffi::{
        CStr,
    },
    path::Path,
    process,
};

use anyhow::{
    bail,
    Context,
};

use log::{
    info,
    debug,
    error,
    warn,
};

use nix::{
    libc::{self, c_long, c_void},
    unistd::{self, ForkResult, Pid},
    sys::{
        personality::{self, Persona},
        ptrace::{self, regset},
        signal::{self, Signal},
        wait::{self, WaitStatus},
    },
};

use nom::{
    branch::alt,
    character::complete::{
        none_of,
        char,
        line_ending,
        space0,
    },
    combinator::{
        eof,
        map,
        opt,
        recognize,
    },
    sequence::{
        delimited,
        pair,
        preceded,
        separated_pair,
        terminated,
    },
    multi::{
        fold_many0,
        fold_many1,
        many0,
        many1,
    },
    number::complete::recognize_float,
    IResult,
    Finish,
    Parser,
};

use crate::{
    proc_maps,
    debug_info::{DebugInfo, VarLocation},
};

// TODO other architectures
const X86_BREAK_INSTR : c_long = 0xcc; // int 3
const X86_BREAK_INSTR_SIZE : u64 = 1; // size in bytes

pub fn fork_exec<S: AsRef<CStr>>(cmd: &CStr, argv: &[S], trace_outfile: Option<String>) {
    let orig_persona = personality::get()
        .expect("failed to get original persona");

    match unsafe {unistd::fork()} {
        Err(_) => panic!("fork() failed!"),
        Ok(ForkResult::Child) => {
            child(cmd, argv, orig_persona);
        },
        Ok(ForkResult::Parent {child : child_pid}) => {
            parent(child_pid, cmd, trace_outfile);
        },
    }
}

fn child<S: AsRef<CStr>>(cmd: &CStr, argv: &[S], orig_persona: Persona) {
    if let Err(_) = ptrace::traceme() {
        async_safe_die(b"traceme() failed!\n");
    }

    let new_persona = Persona::union(orig_persona,
        Persona::ADDR_NO_RANDOMIZE);

    // note: must be set before exec'ing
    if let Err(_) = personality::set(new_persona) {
        async_safe_die(b"personality() failed!\n");
    }

    let Err(_) = unistd::execv(cmd, argv);

    // if we're still here, an error occurred
    async_safe_die(b"execv() failed!\n");
}

fn parent(child_pid: Pid, child_path: &CStr, trace_outfile: Option<String>) {
    info!("child PID: {}", child_pid);

    // child should have been sent a signal when calling execve()
    parent_unwrap_error(
        wait::waitpid(child_pid, None),
        "waitpid() failed!",
        child_pid);

    let child_path_str = parent_unwrap_error(
        child_path.to_str(),
        "child path has invalid UTF-8",
        child_pid);
    let bin_data = parent_unwrap_error(
        fs::read(child_path_str),
        &format!("failed to read file {}", child_path_str),
        child_pid);
    let mut tracer = parent_unwrap_error(
        Tracer::new(&bin_data, child_pid, child_path),
        "failed to create tracer",
        child_pid);

    parent_unwrap_error(
        tracer.set_fn_breakpoints(),
        "failed to set breakpoints",
        child_pid);

    let mut trace = Vec::new();
    loop {
        let (child_running, opt_fn_call_data) = parent_unwrap_error(
            tracer.resume_child_proc(),
            "failed to resume child process",
            child_pid);
        if let Some(fn_call_data) = opt_fn_call_data {
            trace.push(fn_call_data);
        }
        if !child_running {
            // child already exited, no need to use parent_unwrap_error here
            let mut outfile: Box<dyn Write> = match trace_outfile {
                None => Box::new(io::stdout()),
                Some(filename) => {
                    let f = File::create(&filename).expect(
                        &format!("failed to open file '{}' for writing trace",
                            filename));

                    Box::new(f)
                },
            };
            Tracer::dump_trace(&trace, outfile.as_mut())
                .context("failed to dump child process trace")
                .unwrap();
            break;
        }
    }
}

// kills the child process on error.
fn parent_unwrap_error<V, E: Display>(
    res: Result<V, E>,
    msg: &str,
    child_pid: Pid) -> V {

    match res {
        Ok(val) => val,
        Err(e) => {
            error!("{}: {}", msg, e);
            signal::kill(child_pid, Signal::SIGKILL)
                .expect("failed to kill traced process");
            process::exit(0)
        },
    }
}

/// data associated with a function in the child process
#[derive(Default, PartialEq, Eq)]
struct FnData {
    /// function's name
    pub name: String,
    /// original instruction prior to setting breakpoint at the beginning of
    /// this function. None if the breakpoint haven't been set yet.
    pub original_instr: Cell<Option<c_long>>,
    /// the function's parameters and their location
    pub params: Vec<(String, VarLocation)>,
}

impl Hash for FnData {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.name.hash(state);
    }
}

/// the value of a single argument in a function call
#[derive(Debug, PartialEq)]
pub enum FnCallArg {
    Integer(libc::c_ulonglong),
    Float(f32),
}

impl FnCallArg {
    fn parse(input: &str) -> Self {
        let mut is_float = false;
        for c in input.chars() {
            if c == '.' {
                is_float = true;
            }
        }
        if is_float {
            FnCallArg::Float(input.parse().expect(
                    "internal error: failed to convert string to float function argument"))
        } else {
            FnCallArg::Integer(input.parse::<i64>().expect(
                    "internal error: failed to convert string to integer function argument")
                as libc::c_ulonglong)
        }
    }
}

/// data associated with a specific instance of a function call
#[derive(Debug, PartialEq)]
pub struct FnCallData {
    /// function's name
    pub name: String,
    /// name and value of each argument
    pub args: Vec<(String, FnCallArg)>
}

/// The trace of a single execution.
type Trace = Vec<FnCallData>;

/// Currently supported architectures.
#[derive(Debug)]
enum Architecture {
    X86_64,
    I386,
}

pub struct Tracer {
    /// architecture of the binary being analyzed.
    arch: Architecture,

    /// beginning of child process's .text section
    text_section_addr: u64,

    /// the function data for each function, indexed by their addresses
    /// on the child process.
    fn_data_per_addr: HashMap<u64, FnData>,

    /// function data for functions whose address is unknown
    /// (normally library calls)
    fn_data_unknown_addr: HashSet<FnData>,

    /// Child process's PID
    child_pid: Pid,

    /// debug information associated with child process binary
    debug_info: DebugInfo,
}

impl Tracer {
    pub fn new(data: &[u8], child_pid: Pid, child_path: &CStr)
            -> anyhow::Result<Self> {
        let proc_maps_path = format!("/proc/{}/maps", child_pid);
        let text_section_addr = proc_maps::get_text_section_start_addr(
            &proc_maps_path, child_path.to_bytes())?;

        let debug_info = DebugInfo::new(&data)
            .context("failed to parse debug information from binary")?;

        let arch = match debug_info.get_architecture() {
            object::Architecture::X86_64 => Architecture::X86_64,
            object::Architecture::I386 => Architecture::I386,
            unk_arch => bail!("unsupported CPU architecture {:?}", unk_arch),
        };
        debug!("Program's CPU architecture: {:?}", arch);

        let fn_debug_data = debug_info
            .get_all_func_name_and_addr()?;

        let mut fn_data_per_addr = HashMap::new();
        let mut fn_data_unknown_addr = HashSet::new();
        for entry_data in fn_debug_data.into_iter() {
            let fn_data = FnData {
                name: entry_data.name,
                params: entry_data.params.into_iter().collect(),
                ..Default::default() };
            match entry_data.addr {
                None => { fn_data_unknown_addr.insert(fn_data); },
                Some(low_pc_addr) => {
                    let addr = compute_fn_addr(text_section_addr, low_pc_addr);
                    debug!("associated function '{}' with address '{:#x}'",
                        fn_data.name, addr);
                    fn_data_per_addr.insert(addr, fn_data);
                },
            };
        }

        Ok(Tracer {
            arch,
            text_section_addr,
            fn_data_per_addr,
            fn_data_unknown_addr,
            child_pid,
            debug_info,
        })
    }
    
    /// Dump trace to a file.
    pub fn dump_trace<W: io::Write + ?Sized>(trace: &Trace, writer: &mut W) -> anyhow::Result<()> {
        for fn_call in trace.iter() {
            write!(writer, "{}(", fn_call.name)?;
            for (i, (arg_name, arg_val)) in fn_call.args.iter().enumerate() {
                write!(writer, "{} = ", arg_name)?;
                match arg_val {
                    FnCallArg::Integer(n) => write!(writer, "{}", n)?,
                    // For floats, ensure dot is always printed
                    FnCallArg::Float(n) => write!(writer,"{:.4}", n)?,
                }
                if i + 1 < fn_call.args.len() {
                    write!(writer,", ")?;
                }
            }
            writeln!(writer, ")")?;
        }
        Ok(())
    }

    /// Load traces from all files in a directory.
    pub fn load_traces_from_dir(path: &Path) -> anyhow::Result<Vec<Trace>> {
        let file_iter = fs::read_dir(path)
            .context(format!("failed to open directory '{}' for loading traces", path.display()))?;
        let mut traces = Vec::new();
        for entry in file_iter {
            let entry_path = entry
                .context(format!("failed to get entry for directory '{}' for loading traces",
                        path.display()))?
                .path();
            if entry_path.is_dir() {
                continue; // don't enter subdirectories
            }
            let mut file = File::open(&entry_path)
                .context(format!("failed to open file '{}' for loading trace",
                        entry_path.display()))?;
            let cur_trace = Self::load_trace(&mut file)
                .context(format!("failed to load trace from file '{}'",
                        entry_path.display()))?;
            traces.push(cur_trace)
        }
        Ok(traces)
    }

    /// Load trace from a file.
    pub fn load_trace<R: io::Read + ?Sized>(reader: &mut R) -> anyhow::Result<Trace> {
        let mut contents = String::new();
        reader.read_to_string(&mut contents)
            .context("error attempting to read trace from file: invalid UTF-8 character found")?;
        let iresult : IResult<&str, Trace> = many1(terminated(
                map(
                    pair(
                        fold_many1(none_of("("), String::new, |mut s, c| { s.push(c); s }),
                        delimited(
                            char('('),
                            many0(
                                preceded(
                                    opt((char(','), space0)),
                                    separated_pair(
                                        fold_many1(none_of(" \t="), String::new, |mut s, c| { s.push(c); s }),
                                        (space0, char('='), space0),
                                        map(recognize_float, FnCallArg::parse),
                                    )
                                )
                            ),
                            char(')'),
                        )
                    ),
                    |(name, args)| FnCallData { name, args }
                ),
                alt((line_ending, eof))
        )).parse(&contents);

        match iresult.finish() {
            Ok((_input, trace)) => Ok(trace),
            Err(e) => bail!("failed to parse trace from file: {:?}", e),
        }
    }

    /// Set a breakpoint at the beginning of each function that has a known address.
    pub fn set_fn_breakpoints(&mut self) -> anyhow::Result<()> {
        for (fn_addr, fn_data) in self.fn_data_per_addr.iter() {
            let addr = (*fn_addr) as *mut c_void;
            info!("Setting breakpoint at function '{}', address '{:?}'",
                fn_data.name, addr);
            let original_instr = ptrace::read(self.child_pid, addr)
                .context(format!("failed to read instruction from address {:?}",
                        addr))?;
            debug!("original instruction at {:?} is {:#x}",
                addr, original_instr);

            self.set_breakpoint_at(addr, original_instr)?;
            fn_data.original_instr.set(Some(original_instr));
        }
        Ok(())
    }

    /// Set a breakpoint at a given address.
    /// `original_instr` are the original instructions at this address.
    fn set_breakpoint_at(&self, addr: *mut c_void, original_instr: c_long)
            -> anyhow::Result<()> {
        // TODO verify which architecture we're running at and choose
        // the instruction accordingly
        let break_instr = X86_BREAK_INSTR;
        let break_instr_size = X86_BREAK_INSTR_SIZE;

        // since the architecture is little endian, we want to zero out the
        // N least significant bytes, where N is the size of the breakpoint
        // instruction in bytes.
        //
        let mask = -((break_instr_size as i64) << 8);
        let instr_with_bp = (original_instr & mask) | break_instr;

        debug!("Setting breakpoint: writing value {:#x} at {:?}",
            instr_with_bp, addr);

        ptrace::write(self.child_pid, addr, instr_with_bp)
            .context(format!("failed to write breakpoint instruction at {:?}",
                    addr))?;
        Ok(())
    }

    /// Resume child process, and if a breakpoint is hit, single-step it.
    /// Returns true if child process is still running, false if it terminated.
    /// Also returns the data from a function call if we're the child is at a
    /// breakpoint in the beginning of a function.
    pub fn resume_child_proc(&self) -> anyhow::Result<(bool, Option<FnCallData>)> {
        debug!("continuing child process");
        ptrace::cont(self.child_pid, None)
            .context("PTRACE_CONT operation failed")?;
        let wstatus = wait::waitpid(self.child_pid, None)
            .context("waitpid() failed")?;
        match wstatus {
            WaitStatus::Exited(_, exit_code) => {
                info!("child process exited with code {}", exit_code);
                Ok((false, None))
            },
            WaitStatus::Signaled(_, sig, _) => {
                info!("child process killed by signal {}", sig);
                Ok((false, None))
            },
            WaitStatus::Stopped(_, Signal::SIGTRAP)
            | WaitStatus::PtraceEvent(_, Signal::SIGTRAP, _) => {
                info!("child process stopped with SIGTRAP");
                let fn_call_data = self.single_step_breakpoint()?;
                Ok((true, Some(fn_call_data)))
            },
            WaitStatus::Stopped(_, sig)
            | WaitStatus::PtraceEvent(_, sig, _) => {
                match sig {
                    Signal::SIGSEGV
                    | Signal::SIGTERM
                    | Signal::SIGINT
                    | Signal::SIGQUIT
                    | Signal::SIGABRT
                    | Signal::SIGILL => {
                        error!("child stopped by fatal signal {}", sig);
                        // pass the signal onto the child process so it may
                        // produce a core dump if required
                        if let Err(e) = signal::kill(self.child_pid, sig) {
                            warn!("failed to send signal {} to child: '{:?}'",
                                sig, e);
                        }
                        Ok((false, None))
                    },
                    _ => {
                        info!("child stopped by non-fatal signal {}", sig);
                        Ok((true, None))
                    },
                }
            },
            WaitStatus::Continued(_) => {
                warn!("waitpid() should not have reported 'Continued' status");
                Ok((true, None))
            },
            WaitStatus::StillAlive => {
                warn!("waitpid() should not have reported 'StillAlive' status");
                Ok((true, None))
            },
            _ => Ok((true, None)),
        }
    }

    /// Restores the original instruction at the breakpoint's address,
    /// executes it, then reinserts the breakpoint.
    /// Returns the data collected from the function call.
    fn single_step_breakpoint(&self) -> anyhow::Result<FnCallData> {
        let regs = ptrace::getregs(self.child_pid)
            .context("PTRACE_GETREGS operation failed")?;

        // note: in x86, RIP points to the address of the next instruction
        // to be executed, so we need to subtract its size as well
        let addr_u64 = regs.rip - X86_BREAK_INSTR_SIZE;
        let addr = addr_u64 as *mut c_void;

        debug!("single-stepping breakpoint at address {:#x}", addr_u64);

        let fn_data = match self.fn_data_per_addr.get(&addr_u64) {
            None => bail!("no function associated with address {:x}", addr_u64),
            Some(data) => data,
        };

        let fn_call_data = self.collect_fn_call(&fn_data)?;

        let original_instr = match fn_data.original_instr.get() {
            None => bail!("no original instruction saved for function {}",
                fn_data.name),
            Some(instr) => instr,
        };

        ptrace::write(self.child_pid, addr, original_instr)
            .context(format!("failed to restore original instruction at function {}, address {:?}",
                    fn_data.name, addr_u64))?;

        ptrace::step(self.child_pid, None)
            .context(format!(
                    "failed to single-step original instruction at function {}, address {:?}",
                    fn_data.name, addr_u64))?;
        // PTRACE_SINGLESTEP should stop to the child with a SIGTRAP:
        // wait for the signal to arrive
        let wstatus = wait::waitpid(self.child_pid, None)
            .context("failed to wait for child process")?;
        match wstatus {
            WaitStatus::Stopped(_, sig) => {
                info!("child stopped by signal {} after PTRACE_SINGLESTEP",
                    sig);
            },
            WaitStatus::PtraceEvent(_, Signal::SIGSTOP, _) => {
                info!("child stopped with SIGSTOP by ptrace event after PTRACE_SINGLESTEP");
            },
            _ => {
                error!("child not stopped after PTRACE_SINGLESTEP");
            },
        };

        self.set_breakpoint_at(addr, original_instr)?;
        Ok(fn_call_data)
    }

    fn collect_fn_call(&self, fn_data: &FnData) -> anyhow::Result<FnCallData> {
        let general_regs = ptrace::getregs(self.child_pid)
            .context("PTRACE_GETREGS operation failed")?;

        let float_regs = ptrace::getregset::<regset::NT_PRFPREG>(
            self.child_pid)
            .context("PTRACE_GETREGSET operation failed")?;

        // number of the next available general purpose register
        let mut general_reg_index = 0;
        // same, for floating-point registers
        let mut float_reg_index = 0;

        let mut fn_call_data = FnCallData {
            name: fn_data.name.clone(),
            args: Vec::new(),
        };
        for (param_name, param_loc) in fn_data.params.iter() {
            match self.arch {
                Architecture::X86_64 => {
                    let is_floating = match param_loc {
                        VarLocation::Register => false,
                        VarLocation::SseRegister => true,
                    };
                    if is_floating {
                        if let Some(fval) = float_regs.xmm_space.get(float_reg_index) {
                            let arg = FnCallArg::Float(f32::from_bits(*fval));
                            fn_call_data.args.push((param_name.clone(), arg));
                            float_reg_index += 1;
                        }
                    } else {
                        if let Some(ival) = unix_x86_64_call_conv_nth_reg(&general_regs, general_reg_index) {
                            let arg = FnCallArg::Integer(ival);
                            fn_call_data.args.push((param_name.clone(), arg));
                            general_reg_index += 1;
                        }
                    }
                },
                Architecture::I386 => {
                    // TODO get arguments from stack
                    //print!(", ");
                },
            };
        }
        //println!(")");
        Ok(fn_call_data)
    }
}

/// Compute a function's address in a running process given the beginning of its
/// .text address and the DW_AT_low_pc attribute obtained from the debug
/// information.
/// This is effectively an OR of the two addresses, but one that only changes
/// the bits of text_section_addr when they belong to a leading zero hex digit:
///
/// ```
/// assert_eq!(compute_fn_addr(0x200, 0xff3), 0x2f3); // same as 0x200 | 0x0f3
/// ```
///
fn compute_fn_addr(text_section_addr: u64, low_pc_addr: u64) -> u64 {
    let mut mask = u64::MAX << 4;
    let mut new_mask = mask;
    while (new_mask & text_section_addr) == text_section_addr {
        mask = new_mask;
        new_mask = new_mask << 4;
    }
    // here, `mask` should be 0xff..f00..00, where the number of trailing zeros
    // is exactly the same as in text_section_addr.

    let capped_low_pc_addr = (!mask) & low_pc_addr;
    text_section_addr | capped_low_pc_addr
}

fn unix_x86_64_call_conv_nth_reg(regs: &libc::user_regs_struct, n: usize)
        -> Option<libc::c_ulonglong> {
    match n {
        0 => Some(regs.rdi),
        1 => Some(regs.rsi),
        2 => Some(regs.rdx),
        3 => Some(regs.rcx),
        4 => Some(regs.r8),
        5 => Some(regs.r9),
        _ => None,
    }
}

// should only use async-safe functions: see signal-safety(7) for a list of them
fn async_safe_die(msg: &[u8]) {
    unistd::write(io::stderr(), msg).ok();
    unsafe { libc::_exit(1); }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_trace_single_entry_single_arg() {
        let trace_str = "foo(n = 1)\n";
        let mut trace_iter = trace_str.as_bytes();
        let trace = Tracer::load_trace(&mut trace_iter).unwrap();
        let expected_trace = vec![
            FnCallData {
                name: "foo".to_string(),
                args: vec![("n".to_string(), FnCallArg::Integer(1))],
            }
        ];
        assert_eq!(trace, expected_trace);
    }

    #[test]
    fn load_trace_single_entry_multi_args() {
        let trace_str = "my_fn(arg1 = 6, arg2 = 3, arg3 = 1.5)\n";
        let mut trace_iter = trace_str.as_bytes();
        let trace = Tracer::load_trace(&mut trace_iter).unwrap();
        let expected_trace = vec![
            FnCallData {
                name: "my_fn".to_string(),
                args: vec![
                    ("arg1".to_string(), FnCallArg::Integer(6)),
                    ("arg2".to_string(), FnCallArg::Integer(3)),
                    ("arg3".to_string(), FnCallArg::Float(1.5)),
                ],
            }
        ];
        assert_eq!(trace, expected_trace);
    }

    #[test]
    fn load_trace_multiple_entries() {
        let trace_str = "printFloat(num = 7.0, fd = 1)
sqrt(n = 49.0)
";
        let mut trace_iter = trace_str.as_bytes();
        let trace = Tracer::load_trace(&mut trace_iter).unwrap();
        let expected_trace = vec![
            FnCallData {
                name: "printFloat".to_string(),
                args: vec![
                    ("num".to_string(), FnCallArg::Float(7.0)),
                    ("fd".to_string(), FnCallArg::Integer(1)),
                ],
            },
            FnCallData {
                name: "sqrt".to_string(),
                args: vec![
                    ("n".to_string(), FnCallArg::Float(49.0)),
                ],
            },
        ];

    }

    #[test]
    fn dump_trace_single_entry_single_arg() {
        let trace = vec![
            FnCallData {
                name: "foo".to_string(),
                args: vec![("n".to_string(), FnCallArg::Integer(1))],
            }
        ];
        let mut mem: Vec<u8> = Vec::new();
        Tracer::dump_trace(&trace, &mut mem).unwrap();

        let trace_str = String::from_utf8(mem).unwrap();
        let expected_trace_str = "foo(n = 1)\n";
        assert_eq!(trace_str, expected_trace_str);
    }

    #[test]
    fn dump_trace_multiple_entries() {
        let trace = vec![
            FnCallData {
                name: "printInt".to_string(),
                args: vec![
                    ("num".to_string(), FnCallArg::Integer(6)),
                    ("fd".to_string(), FnCallArg::Integer(1)),
                ],
            },
            FnCallData {
                name: "fact".to_string(),
                args: vec![
                    ("n".to_string(), FnCallArg::Integer(3)),
                ],
            },
            FnCallData {
                name: "fact".to_string(),
                args: vec![
                    ("n".to_string(), FnCallArg::Integer(2)),
                ],
            },
            FnCallData {
                name: "fact".to_string(),
                args: vec![
                    ("n".to_string(), FnCallArg::Integer(1)),
                ],
            },
            FnCallData {
                name: "fact".to_string(),
                args: vec![
                    ("n".to_string(), FnCallArg::Integer(0)),
                ],
            },
        ];
        let mut mem: Vec<u8> = Vec::new();
        Tracer::dump_trace(&trace, &mut mem).unwrap();

        let trace_str = String::from_utf8(mem).unwrap();
        let expected_trace_str = "printInt(num = 6, fd = 1)
fact(n = 3)
fact(n = 2)
fact(n = 1)
fact(n = 0)
";
        assert_eq!(trace_str, expected_trace_str);

    }
}
