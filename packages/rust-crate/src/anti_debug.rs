/// Detect if a debugger is attached to the current process.
pub fn is_debugger_attached() -> bool {
    #[cfg(target_os = "macos")]
    {
        macos_check()
    }
    #[cfg(target_os = "linux")]
    {
        linux_check()
    }
    #[cfg(target_os = "windows")]
    {
        windows_check()
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        false
    }
}

#[cfg(target_os = "macos")]
fn macos_check() -> bool {
    use std::mem;

    const CTL_KERN: libc::c_int = 1;
    const KERN_PROC: libc::c_int = 14;
    const KERN_PROC_PID: libc::c_int = 1;
    const P_TRACED: i32 = 0x00000800;

    #[repr(C)]
    struct KinfoProc {
        _data: [u8; 648], // opaque, we only need p_flag at offset 32
    }

    unsafe {
        let mut info: KinfoProc = mem::zeroed();
        let mut size = mem::size_of::<KinfoProc>();
        let pid = libc::getpid();
        let mut mib: [libc::c_int; 4] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, pid];

        let ret = libc::sysctl(
            mib.as_mut_ptr(),
            4,
            &mut info as *mut _ as *mut libc::c_void,
            &mut size,
            std::ptr::null_mut(),
            0,
        );
        if ret != 0 { return false; }

        // p_flag is at offset 32 in extern_proc which is at the start of kinfo_proc
        let p_flag = *(&info._data[32] as *const u8 as *const i32);
        (p_flag & P_TRACED) != 0
    }
}

#[cfg(target_os = "linux")]
fn linux_check() -> bool {
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("TracerPid:") {
                let pid: i32 = rest.trim().parse().unwrap_or(0);
                return pid != 0;
            }
        }
    }
    false
}

#[cfg(target_os = "windows")]
fn windows_check() -> bool {
    extern "system" {
        fn IsDebuggerPresent() -> i32;
    }
    unsafe { IsDebuggerPresent() != 0 }
}
