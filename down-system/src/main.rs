use down_runtime::sysinfo::{
    MemInfo, format_memory_kb, format_os_identity, format_os_release, format_uptime,
    parse_uptime_seconds, read_cpu_summary, read_hostname, read_kernel_version, read_machine_model,
    read_meminfo, read_os_release,
};

fn main() {
    let hostname = read_hostname();
    let kernel = read_kernel_version();
    let arch = std::env::consts::ARCH;
    let cpu_model = read_cpu_summary();
    let machine_model = read_machine_model();

    let meminfo = read_meminfo().unwrap_or(MemInfo::default());
    let uptime_raw = std::fs::read_to_string("/proc/uptime").ok();
    let uptime_secs = uptime_raw.as_deref().and_then(parse_uptime_seconds);
    let os_release = read_os_release();

    println!("==========================================");
    println!("  DOWN OS — Native System Information");
    println!("  Utility : down-info v{}", env!("CARGO_PKG_VERSION"));
    println!("==========================================");
    println!(
        "OS Identity      : {}",
        format_os_identity(os_release.as_ref())
    );
    println!("Hostname         : {hostname}");
    println!("Kernel           : {kernel}");
    println!("Architecture     : {arch}");
    println!("CPU Model        : {cpu_model}");
    if let Some(board) = machine_model {
        println!("Machine Model    : {board}");
    }
    println!("Total Memory     : {}", format_memory_kb(meminfo.total_kb));
    println!(
        "Available Memory : {}",
        format_memory_kb(meminfo.available_kb)
    );
    println!("Uptime           : {}", format_uptime(uptime_secs));
    println!(
        "OS Release       : {}",
        format_os_release(os_release.as_ref())
    );
    println!("==========================================");
}

#[cfg(test)]
mod tests {
    use down_runtime::sysinfo::{
        OsReleaseInfo, UNAVAILABLE, format_os_identity, format_os_release, parse_cpuinfo,
        parse_meminfo, parse_os_release, parse_uptime_seconds,
    };

    #[test]
    fn formats_down_os_release_via_down_runtime() {
        let parsed = parse_os_release(
            "NAME=\"DOWN OS\"\nID=down\nPRETTY_NAME=\"DOWN OS\"\nVERSION_ID=\"0.1.0\"\nVERSION=\"0.1.0\"\nID_LIKE=buildroot\n",
        );
        assert_eq!(
            parsed,
            OsReleaseInfo {
                name: Some("DOWN OS".to_string()),
                version: Some("0.1.0".to_string()),
                pretty_name: Some("DOWN OS".to_string()),
                id: Some("down".to_string()),
                id_like: Some("buildroot".to_string()),
                version_id: Some("0.1.0".to_string()),
            }
        );
        assert_eq!(format_os_identity(Some(&parsed)), "DOWN OS");
        assert_eq!(
            format_os_release(Some(&parsed)),
            "DOWN OS (id=down, version=0.1.0, id_like=buildroot)"
        );
    }

    #[test]
    fn preserves_fallback_formatting_with_missing_inputs() {
        assert_eq!(format_os_identity(None), UNAVAILABLE);
        assert_eq!(format_os_release(None), UNAVAILABLE);
        assert_eq!(parse_cpuinfo("", None), (None, 0));
        assert_eq!(parse_meminfo("").total_kb, None);
        assert_eq!(parse_uptime_seconds("invalid"), None);
    }
}
