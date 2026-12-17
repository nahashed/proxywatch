use std::{env, os::unix::ffi::OsStrExt, path::Path};

pub fn foreground_command(directory: Option<&Path>) -> String {
    fn quote(path: &Path) -> String {
        if let Some(text) = path.to_str()
            && !text.chars().any(char::is_control)
        {
            return format!("'{}'", text.replace('\'', "'\\''"));
        }
        // Bash byte escapes also preserve non-UTF-8 directory names.
        format!("$'{}'", path.as_os_str().as_bytes().escape_ascii())
    }
    let program = env::current_exe().map_or_else(|_| "proxywatch".into(), |path| quote(&path));
    match directory {
        Some(directory) => format!("{program} --directory {} run", quote(directory)),
        None => format!("{program} run"),
    }
}
