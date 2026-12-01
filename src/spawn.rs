use crate::env::CleanEnv;
use crate::job::{JobConfig, JobObject, JobStats, KernelEvent};
use crate::net_iso::AppContainerGuard;
use crate::token::{build_command_line, wide_null, RestrictedToken};
use crate::workspace::ScratchWorkspace;
use std::io::Read;
use std::mem::size_of;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr::null_mut;
use std::thread;
use std::time::{Duration, Instant};
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    CloseHandle, SetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT,
};
use windows::Win32::Security::SECURITY_ATTRIBUTES;
use windows::Win32::System::Pipes::CreatePipe;
use windows::Win32::System::Threading::{
    CreateProcessAsUserW, DeleteProcThreadAttributeList, GetExitCodeProcess,
    InitializeProcThreadAttributeList, ResumeThread, TerminateProcess,
    UpdateProcThreadAttribute, CREATE_NO_WINDOW, CREATE_SUSPENDED,
    CREATE_UNICODE_ENVIRONMENT, EXTENDED_STARTUPINFO_PRESENT,
    LPPROC_THREAD_ATTRIBUTE_LIST, PROCESS_INFORMATION,
    PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
    STARTF_USESTDHANDLES, STARTUPINFOEXW,
};

pub struct SandboxSpec {
    pub program: String,
    pub args: Vec<String>,
    pub allow_env: Vec<String>,
    pub net_isolate: bool,
    pub stage_files: Vec<String>,
    pub job: JobConfig,
    pub timeout_ms: u64,
    pub max_output_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Exited(u32),
    Timeout,
    MemoryLimitExceeded,
    ProcessLimitOrCrash(u32),
}

#[derive(Debug)]
pub struct RunReport {
    pub verdict: Verdict,
    pub elapsed_ms: u128,
    pub stats: JobStats,
    pub stdout: String,
    pub stderr: String,
}

fn make_pipe(child_reads: bool) -> windows::core::Result<(OwnedHandle, OwnedHandle)> {
    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: null_mut(),
        bInheritHandle: true.into(),
    };
    let mut read_h = HANDLE::default();
    let mut write_h = HANDLE::default();

    unsafe {
        CreatePipe(&mut read_h, &mut write_h, Some(&sa), 0)?;
        let parent_end = if child_reads { write_h } else { read_h };
        SetHandleInformation(parent_end, HANDLE_FLAG_INHERIT.0, Default::default())?;
        Ok((
            OwnedHandle::from_raw_handle(read_h.0),
            OwnedHandle::from_raw_handle(write_h.0),
        ))
    }
}

fn drain_bounded(mut file: std::fs::File, limit: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match file.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if out.len() < limit {
                    let take = (limit - out.len()).min(n);
                    out.extend_from_slice(&buf[..take]);
                }
            }
        }
    }
    out
}

pub fn execute(spec: &SandboxSpec) -> windows::core::Result<RunReport> {
    let workspace = ScratchWorkspace::create()
        .map_err(|e| windows::core::Error::new(windows::Win32::Foundation::E_FAIL, e.to_string()))?;

    for src in &spec.stage_files {
        let src_path = Path::new(src);
        if let Some(name) = src_path.file_name() {
            let _ = std::fs::copy(src_path, workspace.path().join(name));
        }
    }

    let app_container = if spec.net_isolate {
        let guard = AppContainerGuard::acquire()?;
        guard.grant_workspace_access(workspace.path())?;
        Some(guard)
    } else {
        None
    };

    let scratch_str = workspace.path().to_string_lossy().into_owned();
    let mut env = CleanEnv::minimal(&scratch_str);
    if spec.net_isolate {
        env.bind_appcontainer_paths(&scratch_str);
    }
    for key in &spec.allow_env {
        env.allow_host_var(key);
    }

    let mut env_block = env.to_utf16_block();

    let job = JobObject::new(&spec.job)?;
    let token = RestrictedToken::low_integrity()?;

    let (stdin_r, stdin_w) = make_pipe(true)?;
    let (stdout_r, stdout_w) = make_pipe(false)?;
    let (stderr_r, stderr_w) = make_pipe(false)?;
    drop(stdin_w);

    let mut whitelist = [
        HANDLE(stdin_r.as_raw_handle()),
        HANDLE(stdout_w.as_raw_handle()),
        HANDLE(stderr_w.as_raw_handle()),
    ];

    let attr_count = if app_container.is_some() { 2 } else { 1 };
    let mut attr_size: usize = 0;
    unsafe {
        let _ = InitializeProcThreadAttributeList(
            LPPROC_THREAD_ATTRIBUTE_LIST::default(),
            attr_count,
            0,
            &mut attr_size,
        );
    }

    let mut attr_buf = vec![0u8; attr_size];
    let attr_list = LPPROC_THREAD_ATTRIBUTE_LIST(attr_buf.as_mut_ptr() as *mut _);
    let mut sec_caps = app_container.as_ref().map(|g| g.capabilities());

    unsafe {
        InitializeProcThreadAttributeList(attr_list, attr_count, 0, &mut attr_size)?;
        UpdateProcThreadAttribute(
            attr_list,
            0,
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
            Some(whitelist.as_mut_ptr() as *const _),
            size_of::<[HANDLE; 3]>(),
            None,
            None,
        )?;

        if let Some(ref mut caps) = sec_caps {
            UpdateProcThreadAttribute(
                attr_list,
                0,
                PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize,
                Some(caps as *mut _ as *const _),
                size_of::<windows::Win32::Security::SECURITY_CAPABILITIES>(),
                None,
                None,
            )?;
        }
    }

    let mut si = STARTUPINFOEXW::default();
    si.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si.StartupInfo.hStdInput = whitelist[0];
    si.StartupInfo.hStdOutput = whitelist[1];
    si.StartupInfo.hStdError = whitelist[2];
    si.lpAttributeList = attr_list;

    let mut cmdline = build_command_line(&spec.program, &spec.args);
    let workdir_w = wide_null(&scratch_str);
    let mut pi = PROCESS_INFORMATION::default();
    let flags = EXTENDED_STARTUPINFO_PRESENT
        | CREATE_SUSPENDED
        | CREATE_NO_WINDOW
        | CREATE_UNICODE_ENVIRONMENT;

    let spawn_res = unsafe {
        CreateProcessAsUserW(
            token.raw(),
            PCWSTR::null(),
            PWSTR(cmdline.as_mut_ptr()),
            None,
            None,
            true,
            flags,
            Some(env_block.as_mut_ptr() as *const _),
            PCWSTR(workdir_w.as_ptr()),
            &si.StartupInfo,
            &mut pi,
        )
    };

    unsafe {
        DeleteProcThreadAttributeList(attr_list);
    }

    drop(stdin_r);
    drop(stdout_w);
    drop(stderr_w);

    spawn_res?;

    let max_out = spec.max_output_bytes;
    let out_reader = thread::spawn(move || drain_bounded(std::fs::File::from(stdout_r), max_out));
    let err_reader = thread::spawn(move || drain_bounded(std::fs::File::from(stderr_r), max_out));

    if let Err(err) = job.assign(pi.hProcess) {
        unsafe {
            let _ = TerminateProcess(pi.hProcess, 1);
            let _ = CloseHandle(pi.hThread);
            let _ = CloseHandle(pi.hProcess);
        }
        return Err(err);
    }

    let started = Instant::now();
    unsafe {
        ResumeThread(pi.hThread);
        let _ = CloseHandle(pi.hThread);
    }

    let deadline = started + Duration::from_millis(spec.timeout_ms);
    let verdict = loop {
        let now = Instant::now();
        if now >= deadline {
            unsafe {
                let _ = TerminateProcess(pi.hProcess, 124);
            }
            break Verdict::Timeout;
        }

        let rem_ms = deadline.duration_since(now).as_millis().min(250) as u32;
        match job.poll_event(rem_ms) {
            KernelEvent::AllProcessesExited => {
                let mut code: u32 = 0;
                unsafe {
                    let _ = GetExitCodeProcess(pi.hProcess, &mut code);
                }
                break Verdict::Exited(code);
            }
            KernelEvent::MemoryLimitHit(_) => {
                unsafe {
                    let _ = TerminateProcess(pi.hProcess, 137);
                }
                break Verdict::MemoryLimitExceeded;
            }
            KernelEvent::AbnormalExit(_) => {
                let mut code: u32 = 1;
                unsafe {
                    let _ = GetExitCodeProcess(pi.hProcess, &mut code);
                }
                break Verdict::ProcessLimitOrCrash(code);
            }
            KernelEvent::ProcessSpawned(_) | KernelEvent::Timeout | KernelEvent::TimeLimitHit => {}
        }
    };

    let stats = job.stats().unwrap_or_default();
    unsafe {
        let _ = CloseHandle(pi.hProcess);
    }

    let stdout_bytes = out_reader.join().unwrap_or_default();
    let stderr_bytes = err_reader.join().unwrap_or_default();

    Ok(RunReport {
        verdict,
        elapsed_ms: started.elapsed().as_millis(),
        stats,
        stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
        stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
    })
}