use std::{
    io::{Read, Write},
    path::Path,
    process::{Command, Stdio},
};

pub struct Marker(Vec<u8>);

const COMPLETE: &str = "isolated secret checks completed";

impl Marker {
    pub fn isolated() -> Option<Self> {
        const CHILD: &str = "NITI_TEST_LEAK_CHILD";
        if std::env::var_os(CHILD).is_some() {
            let mut bytes = Vec::new();
            std::io::stdin().read_to_end(&mut bytes).unwrap();
            assert!(!bytes.is_empty());
            return Some(Self(bytes));
        }

        let marker = Self(niti_core::OperationId::new().to_string().into_bytes());
        let root = tempfile::tempdir().unwrap();
        let name = std::thread::current().name().unwrap().to_owned();
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &name, "--nocapture"])
            .current_dir(root.path())
            .env_clear()
            .env(CHILD, "1")
            .env("HOME", root.path())
            .env("TMPDIR", root.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(marker.bytes()).unwrap();
        let output = child.wait_with_output().unwrap();
        marker.check("stdout", &output.stdout);
        marker.check("stderr", &output.stderr);
        marker.tree(root.path());
        assert!(output.status.success(), "isolated secret check failed");
        assert!(output.stdout.windows(COMPLETE.len()).any(|s| s == COMPLETE.as_bytes()));
        None
    }

    pub fn complete(&self) {
        println!("{COMPLETE}");
    }

    pub fn bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn check(&self, sink: &str, data: &[u8]) {
        assert!(
            !data.windows(self.0.len()).any(|chunk| chunk == self.bytes()),
            "synthetic marker in {sink}"
        );
    }

    pub fn process(&self) {
        self.check("argv", &std::fs::read("/proc/self/cmdline").unwrap());
        self.check("initial environment", &std::fs::read("/proc/self/environ").unwrap());
        for (key, value) in std::env::vars_os() {
            self.check("environment name", key.as_encoded_bytes());
            self.check("environment value", value.as_encoded_bytes());
        }
    }

    pub fn tree(&self, root: &Path) {
        for entry in std::fs::read_dir(root).unwrap() {
            let entry = entry.unwrap();
            self.check("artifact name", entry.file_name().as_encoded_bytes());
            let kind = entry.file_type().unwrap();
            if kind.is_dir() {
                self.tree(&entry.path());
            } else if kind.is_file() {
                self.check("artifact", &std::fs::read(entry.path()).unwrap());
            } else if kind.is_symlink() {
                self.check("link", std::fs::read_link(entry.path()).unwrap().as_os_str().as_encoded_bytes());
            }
        }
    }
}
