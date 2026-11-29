use std::ffi::CString;
use std::fs;
use std::io;
use std::ptr;

fn mount_fs(source: &str, target: &str, fstype: &str, flags: libc::c_ulong) -> io::Result<()> {
    let _ = fs::create_dir_all(target);
    let c_src = CString::new(source).unwrap();
    let c_tgt = CString::new(target).unwrap();
    let c_fst = CString::new(fstype).unwrap();

    let rc = unsafe {
        libc::mount(
            c_src.as_ptr(),
            c_tgt.as_ptr(),
            c_fst.as_ptr(),
            flags,
            ptr::null(),
        )
    };
    if rc != 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EBUSY) {
            return Ok(());
        }
        return Err(err);
    }
    Ok(())
}

pub fn mount_core_filesystems() -> io::Result<()> {
    mount_fs("proc", "/proc", "proc", libc::MS_NOSUID | libc::MS_NOEXEC | libc::MS_NODEV)?;
    mount_fs("sysfs", "/sys", "sysfs", libc::MS_NOSUID | libc::MS_NOEXEC | libc::MS_NODEV)?;
    mount_fs("devtmpfs", "/dev", "devtmpfs", libc::MS_NOSUID)?;
    mount_fs("tmpfs", "/run", "tmpfs", libc::MS_NOSUID | libc::MS_NODEV)?;
    mount_fs("tmpfs", "/tmp", "tmpfs", libc::MS_NOSUID | libc::MS_NODEV)?;
    mount_fs("bpf", "/sys/fs/bpf", "bpf", libc::MS_NOSUID | libc::MS_NOEXEC | libc::MS_NODEV)?;
    Ok(())
}

pub fn bump_memlock_rlimit() {
    let rlim = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    unsafe {
        libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlim);
    }
}

pub fn set_hostname(name: &str) {
    unsafe {
        libc::sethostname(name.as_ptr() as *const libc::c_char, name.len());
    }
}

pub fn tune_network_sysctls() {
    let settings = [
        ("/proc/sys/net/ipv4/ip_forward", "1\n"),
        ("/proc/sys/net/ipv4/conf/all/rp_filter", "0\n"),
        ("/proc/sys/net/ipv4/conf/default/rp_filter", "0\n"),
        ("/proc/sys/net/core/bpf_jit_enable", "1\n"),
        ("/proc/sys/net/core/bpf_jit_harden", "1\n"),
    ];
    for (path, val) in settings {
        let _ = fs::write(path, val);
    }
}

pub fn uptime_ms() -> u64 {
    let Ok(raw) = fs::read_to_string("/proc/uptime") else {
        return 0;
    };
    let Some(first) = raw.split_whitespace().next() else {
        return 0;
    };
    first
        .parse::<f64>()
        .map(|s| (s * 1000.0) as u64)
        .unwrap_or(0)
}

pub fn mem_used_kb() -> u64 {
    let Ok(raw) = fs::read_to_string("/proc/meminfo") else {
        return 0;
    };
    let mut total: u64 = 0;
    let mut avail: u64 = 0;
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total = rest.split_whitespace().next().and_then(|v| v.parse().ok()).unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            avail = rest.split_whitespace().next().and_then(|v| v.parse().ok()).unwrap_or(0);
        }
    }
    total.saturating_sub(avail)
}

pub fn poweroff() -> ! {
    println!("[velox-init] syncing and powering off cleanly...");
    unsafe {
        libc::sync();
        libc::reboot(libc::LINUX_REBOOT_CMD_POWER_OFF);
    }
    loop {
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
}
