use std::process::{Command, Output};

use crate::errors::Error;

pub const VICI_SOCKETS: [&str; 2] = ["/run/charon.vici", "/var/run/charon.vici"];

pub fn installed() -> bool {
    which("swanctl").is_some()
}

pub fn which(binary: &str) -> Option<String> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|dir| dir.join(binary))
        .find(|candidate| candidate.is_file())
        .map(|candidate| candidate.display().to_string())
}

/// `--version` still prints the version when the daemon is down, so the VICI
/// failure on stderr must not hide it.
pub fn version() -> Option<String> {
    let output = Command::new("swanctl").arg("--version").output().ok()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    [stdout.as_ref(), stderr.as_ref()]
        .iter()
        .flat_map(|text| text.lines())
        .map(str::trim)
        .find(|line| line.starts_with("strongSwan"))
        .map(str::to_string)
}

pub fn daemon_running() -> bool {
    VICI_SOCKETS.iter().any(|socket| std::path::Path::new(socket).exists())
}

pub fn run(args: &[&str]) -> Result<String, Error> {
    if !installed() {
        return Err(Error::NotInstalled);
    }
    let output: Output = Command::new("swanctl")
        .args(args)
        .output()
        .map_err(|_| Error::Failed)?;

    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    let combined = format!("{stdout}{stderr}");

    if combined.contains("charon.vici") && combined.contains("failed") {
        return Err(Error::ServiceUnavailable);
    }
    if combined.contains("not found") || combined.contains("No such file") {
        return Err(Error::ServiceUnavailable);
    }
    if !output.status.success() {
        return Err(Error::Failed);
    }
    Ok(stdout)
}

/// VICI replies of `--raw` are nested message maps; flatten into sections.
pub fn sections(raw: &str) -> Vec<(String, Vec<(String, String)>)> {
    let mut result = Vec::new();
    let mut current_name: Option<String> = None;
    let mut current_fields: Vec<(String, String)> = Vec::new();

    for line in raw.lines() {
        let trimmed = line.trim_end();
        if trimmed.is_empty() {
            continue;
        }
        let indented = line.starts_with(' ') || line.starts_with('\t');
        match trimmed.split_once('=') {
            Some((key, value)) => {
                let key = key.trim();
                let value = value.trim();
                if indented {
                    current_fields.push((key.to_string(), value.to_string()));
                } else {
                    if let Some(name) = current_name.take() {
                        result.push((name, std::mem::take(&mut current_fields)));
                    }
                    current_name = Some(match value.is_empty() {
                        true => key.to_string(),
                        false => format!("{key}={value}"),
                    });
                }
            }
            None => {
                current_fields.push((trimmed.trim().to_string(), String::new()));
            }
        }
    }
    if let Some(name) = current_name {
        result.push((name, current_fields));
    }
    result
}

/// `swanctl.conf` files are nested braced settings, unlike the flat VICI dump
/// `sections()` reads.
#[derive(Debug, Default, Clone)]
pub struct Block {
    fields: Vec<(String, String)>,
    blocks: Vec<(String, Block)>,
    comments: Vec<String>,
}

impl Block {
    pub fn parse(text: &str) -> Block {
        let lines: Vec<&str> = text.lines().collect();
        let mut cursor = 0;
        parse_block(&lines, &mut cursor)
    }

    pub fn field(&self, key: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(name, value)| name == key && !value.is_empty())
            .map(|(_, value)| value.as_str())
    }

    /// Distinguishes a key set to nothing from one the file omits, which decides
    /// whether a saved value reads back as entered or as a default.
    pub fn raw(&self, key: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value.as_str())
    }

    pub fn block(&self, name: &str) -> Option<&Block> {
        self.blocks
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, block)| block)
    }

    /// Comments carry the settings strongSwan has no key for, so they are kept
    /// as text and interpreted by the caller.
    pub fn comments(&self) -> &[String] {
        &self.comments
    }
}

fn parse_block<'a>(lines: &[&'a str], cursor: &mut usize) -> Block {
    let mut block = Block::default();
    while *cursor < lines.len() {
        let raw = lines[*cursor];
        let line = strip_comment(raw);
        let line = line.trim();
        *cursor += 1;
        if line.is_empty() {
            if let Some(comment) = raw.trim().strip_prefix('#') {
                block.comments.push(comment.trim().to_string());
            }
            continue;
        }
        if line == "}" {
            break;
        }
        if let Some(head) = line.strip_suffix('{') {
            let name = unquote(head.trim()).to_string();
            let nested = parse_block(lines, cursor);
            block.blocks.push((name, nested));
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            let key = key.trim();
            if !key.is_empty() {
                block
                    .fields
                    .push((key.to_string(), unquote(value.trim()).to_string()));
            }
        }
    }
    block
}

fn strip_comment(line: &str) -> &str {
    let mut quote: Option<char> = None;
    for (index, ch) in line.char_indices() {
        match quote {
            Some(open) if ch == open => quote = None,
            Some(_) => {}
            None if ch == '"' || ch == '\'' => quote = Some(ch),
            None if ch == '#' => return &line[..index],
            None => {}
        }
    }
    line
}

fn unquote(value: &str) -> &str {
    for quote in ['"', '\''] {
        if let Some(inner) = value
            .strip_prefix(quote)
            .and_then(|rest| rest.strip_suffix(quote))
        {
            return inner;
        }
    }
    value
}

pub fn field<'a>(fields: &'a [(String, String)], key: &str) -> Option<&'a str> {
    fields
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value.as_str())
        .filter(|value| !value.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nested_blocks_are_addressed_by_name() {
        let text = "connections {\n  a {\n    x = 1\n    inner {\n      y = 2\n    }\n  }\n}\n";
        let root = Block::parse(text);
        let a = root.block("connections").and_then(|b| b.block("a")).expect("a");
        assert_eq!(a.field("x"), Some("1"));
        assert_eq!(a.block("inner").and_then(|b| b.field("y")), Some("2"));
        assert!(root.block("missing").is_none());
    }

    #[test]
    fn comments_do_not_swallow_values_or_braces() {
        let text = "# header\nconnections {\n  # note = kept\n  a {\n    id = user@example.com\n    # trailing\n  }\n}\n";
        let root = Block::parse(text);
        let connections = root.block("connections").expect("connections");
        assert_eq!(connections.comments(), ["note = kept"]);
        assert_eq!(
            connections.block("a").and_then(|b| b.field("id")),
            Some("user@example.com")
        );
    }

    #[test]
    fn quoted_values_keep_their_hashes() {
        let root = Block::parse("connections {\n  a {\n    id = \"user#1\"\n  }\n}\n");
        let a = root.block("connections").and_then(|b| b.block("a")).expect("a");
        assert_eq!(a.field("id"), Some("user#1"));
    }

    #[test]
    fn unterminated_blocks_still_reach_the_outer_sections() {
        let text = "connections {\n  a {\n    x = 1\n";
        let root = Block::parse(text);
        let a = root.block("connections").and_then(|b| b.block("a")).expect("a");
        assert_eq!(a.field("x"), Some("1"));
        assert!(Block::parse("}").block("nothing").is_none());
    }
}

