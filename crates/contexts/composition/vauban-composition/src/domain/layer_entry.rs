/// What one entry of a layer does to the filesystem the layers beneath it built.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LayerEntry {
    /// A whiteout: the path and everything beneath it disappear.
    Hides(String),
    /// An opaque directory: what lower layers put in it disappears.
    Empties(String),
    /// A directory: it changes nothing beneath it.
    Keeps,
    /// Anything else replaces whatever lower layers had at its path.
    Writes(String),
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the entry {0} escapes the root")]
pub struct EscapesRoot(pub String);

const OPAQUE_MARKER: &str = ".wh..wh..opq";
const WHITEOUT_PREFIX: &str = ".wh.";

impl LayerEntry {
    pub fn read(raw_path: &str, is_directory: bool) -> Result<Self, EscapesRoot> {
        let path = normalise(raw_path).ok_or_else(|| EscapesRoot(raw_path.to_owned()))?;
        let (directory, name) = path.rsplit_once('/').unwrap_or(("", path.as_str()));
        if name == OPAQUE_MARKER {
            return Ok(Self::Empties(directory.to_owned()));
        }
        if let Some(hidden) = name.strip_prefix(WHITEOUT_PREFIX) {
            return Ok(Self::Hides(join(directory, hidden)));
        }
        if is_directory {
            return Ok(Self::Keeps);
        }
        Ok(Self::Writes(path))
    }
}

/// Resolves `.` and `..` lexically; `None` when the path would climb above the root.
fn normalise(path: &str) -> Option<String> {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            part => parts.push(part),
        }
    }
    Some(parts.join("/"))
}

fn join(directory: &str, name: &str) -> String {
    if directory.is_empty() {
        return name.to_owned();
    }
    format!("{directory}/{name}")
}
