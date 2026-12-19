//! Build a labeled FAT32 disk image from a host directory (used for Ubuntu
//! cloud-init/autoinstall `CIDATA` seeds and Windows 11 `autounattend.xml` disks).
//!
//! Usage: mk-fat-img --label <LABEL> --size-mb <N> --src <dir> --out <img_path>

use std::{
    env, fs,
    io::{Cursor, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};

fn copy_dir_into_fat<T: fatfs::ReadWriteSeek>(
    src_dir: &Path,
    fat_dir: &fatfs::Dir<'_, T>,
) {
    for entry in fs::read_dir(src_dir).expect("read_dir failed") {
        let entry = entry.expect("dir entry failed");
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if path.is_dir() {
            let sub = fat_dir.create_dir(&name).expect("create_dir failed");
            copy_dir_into_fat(&path, &sub);
        } else if path.is_file() {
            let bytes = fs::read(&path).expect("read file failed");
            let mut f = fat_dir.create_file(&name).expect("create_file failed");
            f.write_all(&bytes).expect("write_all failed");
            f.flush().expect("flush failed");
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let mut label = String::from("SEED");
    let mut size_mb: u64 = 36;
    let mut src_dir: Option<PathBuf> = None;
    let mut out_path: Option<PathBuf> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--label" if i + 1 < args.len() => {
                label = args[i + 1].clone();
                i += 2;
            }
            "--size-mb" if i + 1 < args.len() => {
                size_mb = args[i + 1].parse().expect("invalid --size-mb");
                i += 2;
            }
            "--src" if i + 1 < args.len() => {
                src_dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--out" if i + 1 < args.len() => {
                out_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            other => {
                eprintln!("Unknown arg: {other}");
                return ExitCode::from(2);
            }
        }
    }

    let (Some(src), Some(out)) = (src_dir, out_path) else {
        eprintln!("Usage: mk-fat-img --label <LABEL> --size-mb <N> --src <dir> --out <img_path>");
        return ExitCode::from(2);
    };

    let mut label_bytes = [b' '; 11];
    for (idx, b) in label.bytes().take(11).enumerate() {
        label_bytes[idx] = b.to_ascii_uppercase();
    }

    let mut buf = vec![0u8; (size_mb * 1024 * 1024) as usize];
    {
        let mut cursor = Cursor::new(&mut buf[..]);
        let opts = fatfs::FormatVolumeOptions::new()
            .fat_type(fatfs::FatType::Fat32)
            .volume_label(label_bytes);
        fatfs::format_volume(&mut cursor, opts).expect("format_volume failed");
        cursor.seek(SeekFrom::Start(0)).unwrap();

        let fs = fatfs::FileSystem::new(cursor, fatfs::FsOptions::new())
            .expect("open FAT32 failed");
        let root = fs.root_dir();
        copy_dir_into_fat(&src, &root);
    }

    if let Some(parent) = out.parent() {
        fs::create_dir_all(parent).ok();
    }
    fs::write(&out, &buf).expect("write image failed");
    println!("Created FAT32 image {} (label={}, {} MiB)", out.display(), label, size_mb);
    ExitCode::SUCCESS
}
