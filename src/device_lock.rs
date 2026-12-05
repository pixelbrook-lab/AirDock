//! Cross-process device exclusion shared by renewals, AltServer and installation.
pub fn acquire() -> Result<std::fs::File, String> {
    let file = std::fs::OpenOptions::new()
        .create(true).truncate(false).read(true).write(true)
        .open(".device-operation.lock").map_err(|e| e.to_string())?;
    file.try_lock().map_err(|_| "Another device operation is already running".to_string())?;
    Ok(file)
}
