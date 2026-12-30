use std::{fs, path::PathBuf, process::Command};

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn sparse_cli_publishes_once_and_refuses_to_replace() {
    let root = std::env::temp_dir().join(format!("mogeosh-cli-sparse-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let root = Scratch(root);
    let mut image = Vec::new();
    image.extend_from_slice(&0xed26_ff3au32.to_le_bytes());
    for value in [1u16, 0, 28, 12] {
        image.extend_from_slice(&value.to_le_bytes());
    }
    for value in [4u32, 1, 1, 0] {
        image.extend_from_slice(&value.to_le_bytes());
    }
    for value in [0xcac1u16, 0] {
        image.extend_from_slice(&value.to_le_bytes());
    }
    for value in [1u32, 16] {
        image.extend_from_slice(&value.to_le_bytes());
    }
    image.extend_from_slice(b"data");
    fs::write(root.0.join("source.img"), image).unwrap();
    let run = || {
        Command::new(env!("CARGO_BIN_EXE_mogeosh"))
            .current_dir(&root.0)
            .args([
                "sparse-merge",
                "--out",
                "output.raw",
                "source.img",
                "--json",
            ])
            .output()
            .unwrap()
    };
    let good = run();
    assert!(good.status.success(), "{:?}", good.stderr);
    let json: serde_json::Value = serde_json::from_slice(&good.stdout).unwrap();
    assert_eq!(json["bytes"], 4);
    let out = root.0.join("output.raw");
    assert_eq!(fs::read(&out).unwrap(), b"data");
    fs::write(&out, b"prior result").unwrap();
    assert_eq!(run().status.code(), Some(2));
    assert_eq!(fs::read(&out).unwrap(), b"prior result");
    assert_eq!(fs::read_dir(&root.0).unwrap().count(), 2);
}
