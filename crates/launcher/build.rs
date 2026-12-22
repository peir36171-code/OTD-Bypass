use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-env-changed=OTD_PAYLOAD");

    let Some(out_dir) = env::var_os("OUT_DIR") else {
        return;
    };
    let out_dir = PathBuf::from(out_dir);
    let target = out_dir.join("payload.zip");

    let payload = env::var_os("OTD_PAYLOAD").map(PathBuf::from);
    let copied = payload
        .as_ref()
        .and_then(|path| {
            if path.is_file() {
                println!("cargo:rerun-if-changed={}", path.display());
                fs::copy(path, &target).ok().map(|_| ())
            } else {
                None
            }
        })
        .is_some();

    if !copied {
        let _ = fs::write(&target, b"");
    }

    if cfg!(target_os = "windows") {
        println!("cargo:rerun-if-changed=icons/app.rc");
        println!("cargo:rerun-if-changed=icons/icon.ico");
        if let Err(error) =
            embed_resource::compile("icons/app.rc", embed_resource::NONE).manifest_optional()
        {
            println!("cargo:warning=icon resource: {error:?}");
        }
    }
}
