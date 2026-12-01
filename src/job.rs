use std::mem::size_of;
use std::ptr::null_mut;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows::Win32::System::IO::{CreateIoCompletionPort, GetQueuedCompletionStatus};
use windows::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectAssociateCompletionPortInformation,
    JobObjectBasicAndIoAccountingInformation, JobObjectBasicUIRestrictions,
    JobObjectCpuRateControlInformation, JobObjectExtendedLimitInformation,
    QueryInformationJobObject, SetInformationJobObject,
    JOBOBJECT_ASSOCIATE_COMPLETION_PORT, JOBOBJECT_BASIC_AND_IO_ACCOUNTING_INFORMATION,
    JOBOBJECT_BASIC_UI_RESTRICTIONS, JOBOBJECT_CPU_RATE_CONTROL_INFORMATION,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_CPU_RATE_CONTROL_ENABLE,
    JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_LIMIT_PROCESS_MEMORY,
    JOB_OBJECT_UILIMIT_DESKTOP, JOB_OBJECT_UILIMIT_DISPLAYSETTINGS,
    JOB_OBJECT_UILIMIT_EXITWINDOWS, JOB_OBJECT_UILIMIT_GLOBALATOMS,
    JOB_OBJECT_UILIMIT_HANDLES, JOB_OBJECT_UILIMIT_READCLIPBOARD,
    JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS, JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
};
use windows::Win32::System::SystemServices::{
    JOB_OBJECT_MSG_ABNORMAL_EXIT_PROCESS, JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO,
    JOB_OBJECT_MSG_END_OF_JOB_TIME, JOB_OBJECT_MSG_NEW_PROCESS,
    JOB_OBJECT_MSG_PROCESS_MEMORY_LIMIT,
};

const COMPLETION_KEY: usize = 0xAE61_5B05;

pub struct JobConfig {
    pub max_memory_bytes: usize,
    pub max_processes: u32,
    pub cpu_rate_hundredths: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KernelEvent {
    ProcessSpawned(u32),
    MemoryLimitHit(u32),
    TimeLimitHit,
    AbnormalExit(u32),
    AllProcessesExited,
    Timeout,
}

#[derive(Debug, Default, Clone)]
pub struct JobStats {
    pub peak_memory_bytes: usize,
    pub total_user_time_100ns: i64,
    pub total_kernel_time_100ns: i64,
    pub total_processes: u32,
}

pub struct JobObject {
    job: HANDLE,
    iocp: HANDLE,
}

impl JobObject {
    pub fn new(cfg: &JobConfig) -> windows::core::Result<Self> {
        let job = unsafe { CreateJobObjectW(None, PCWSTR::null())? };

        let iocp = match unsafe { CreateIoCompletionPort(INVALID_HANDLE_VALUE, None, 0, 1) } {
            Ok(h) => h,
            Err(e) => {
                unsafe {
                    let _ = CloseHandle(job);
                }
                return Err(e);
            }
        };

        let instance = Self { job, iocp };
        instance.apply_limits(cfg)?;
        instance.apply_ui_restrictions()?;
        instance.bind_iocp()?;
        Ok(instance)
    }

    fn apply_limits(&self, cfg: &JobConfig) -> windows::core::Result<()> {
        let mut ext = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        ext.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            | JOB_OBJECT_LIMIT_PROCESS_MEMORY
            | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        ext.BasicLimitInformation.ActiveProcessLimit = cfg.max_processes;
        ext.ProcessMemoryLimit = cfg.max_memory_bytes;

        unsafe {
            SetInformationJobObject(
                self.job,
                JobObjectExtendedLimitInformation,
                &ext as *const _ as *const _,
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )?;
        }

        if let Some(rate) = cfg.cpu_rate_hundredths {
            let mut cpu = JOBOBJECT_CPU_RATE_CONTROL_INFORMATION::default();
            cpu.ControlFlags =
                JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP;
            cpu.Anonymous.CpuRate = rate.clamp(100, 10_000);

            unsafe {
                SetInformationJobObject(
                    self.job,
                    JobObjectCpuRateControlInformation,
                    &cpu as *const _ as *const _,
                    size_of::<JOBOBJECT_CPU_RATE_CONTROL_INFORMATION>() as u32,
                )?;
            }
        }

        Ok(())
    }

    fn apply_ui_restrictions(&self) -> windows::core::Result<()> {
        let ui = JOBOBJECT_BASIC_UI_RESTRICTIONS {
            UIRestrictionsClass: JOB_OBJECT_UILIMIT_HANDLES
                | JOB_OBJECT_UILIMIT_READCLIPBOARD
                | JOB_OBJECT_UILIMIT_WRITECLIPBOARD
                | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
                | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
                | JOB_OBJECT_UILIMIT_GLOBALATOMS
                | JOB_OBJECT_UILIMIT_DESKTOP
                | JOB_OBJECT_UILIMIT_EXITWINDOWS,
        };

        unsafe {
            SetInformationJobObject(
                self.job,
                JobObjectBasicUIRestrictions,
                &ui as *const _ as *const _,
                size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
            )
        }
    }

    fn bind_iocp(&self) -> windows::core::Result<()> {
        let port = JOBOBJECT_ASSOCIATE_COMPLETION_PORT {
            CompletionKey: COMPLETION_KEY as *mut _,
            CompletionPort: self.iocp,
        };

        unsafe {
            SetInformationJobObject(
                self.job,
                JobObjectAssociateCompletionPortInformation,
                &port as *const _ as *const _,
                size_of::<JOBOBJECT_ASSOCIATE_COMPLETION_PORT>() as u32,
            )
        }
    }

    pub fn assign(&self, process: HANDLE) -> windows::core::Result<()> {
        unsafe { AssignProcessToJobObject(self.job, process) }
    }

    pub fn poll_event(&self, timeout_ms: u32) -> KernelEvent {
        let mut msg_id: u32 = 0;
        let mut key: usize = 0;
        let mut overlapped = null_mut();

        let ok = unsafe {
            GetQueuedCompletionStatus(
                self.iocp,
                &mut msg_id,
                &mut key,
                &mut overlapped,
                timeout_ms,
            )
        };

        if ok.is_err() {
            return KernelEvent::Timeout;
        }

        let pid = overlapped as usize as u32;
        match msg_id {
            JOB_OBJECT_MSG_NEW_PROCESS => KernelEvent::ProcessSpawned(pid),
            JOB_OBJECT_MSG_PROCESS_MEMORY_LIMIT => KernelEvent::MemoryLimitHit(pid),
            JOB_OBJECT_MSG_END_OF_JOB_TIME => KernelEvent::TimeLimitHit,
            JOB_OBJECT_MSG_ABNORMAL_EXIT_PROCESS => KernelEvent::AbnormalExit(pid),
            JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO => KernelEvent::AllProcessesExited,
            _ => KernelEvent::Timeout,
        }
    }

    pub fn stats(&self) -> windows::core::Result<JobStats> {
        let mut ext = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        let mut acct = JOBOBJECT_BASIC_AND_IO_ACCOUNTING_INFORMATION::default();

        unsafe {
            QueryInformationJobObject(
                self.job,
                JobObjectExtendedLimitInformation,
                &mut ext as *mut _ as *mut _,
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                None,
            )?;
            QueryInformationJobObject(
                self.job,
                JobObjectBasicAndIoAccountingInformation,
                &mut acct as *mut _ as *mut _,
                size_of::<JOBOBJECT_BASIC_AND_IO_ACCOUNTING_INFORMATION>() as u32,
                None,
            )?;
        }

        Ok(JobStats {
            peak_memory_bytes: ext.PeakProcessMemoryUsed,
            total_user_time_100ns: acct.BasicInfo.TotalUserTime,
            total_kernel_time_100ns: acct.BasicInfo.TotalKernelTime,
            total_processes: acct.BasicInfo.TotalProcesses,
        })
    }
}

impl Drop for JobObject {
    fn drop(&mut self) {
        unsafe {
            if !self.job.is_invalid() {
                let _ = CloseHandle(self.job);
            }
            if !self.iocp.is_invalid() {
                let _ = CloseHandle(self.iocp);
            }
        }
    }
}