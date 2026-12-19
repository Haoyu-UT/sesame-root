//! Minimal HOCON reader for schema-4 profile documents.
//!
//! The profiles are a restricted HOCON subset: comments (`#`, `//`, `/* */`),
//! objects with `key = value` or `key { ... }`, quoted strings, integers,
//! booleans, null and arrays. `include "<file>"` lines are expanded before
//! parsing (the same textual expansion as the app's `ProfileDocumentParser`),
//! resolving against an explicit include directory, then the profile's own
//! directory.

use std::path::{Path, PathBuf};

use crate::document::Node;
use crate::error::{ExtractError, Result};

/// Read and parse a profile file, expanding `include` lines relative to
/// [include_dir] and then the file's own directory.
pub fn parse_profile_file(path: &Path, include_dir: Option<&Path>) -> Result<Node> {
    let text = std::fs::read_to_string(path)
        .map_err(|err| ExtractError::new(format!("{}: {err}", path.display())))?;
    let base = path.parent();
    parse_profile_text(&text, base, include_dir)
}

/// Parse profile text, expanding `include` lines.
pub fn parse_profile_text(
    text: &str,
    base_dir: Option<&Path>,
    include_dir: Option<&Path>,
) -> Result<Node> {
    let expanded = expand_includes(text, base_dir, include_dir, &mut Vec::new())?;
    Parser::new(&expanded).parse_root()
}

fn expand_includes(
    text: &str,
    base_dir: Option<&Path>,
    include_dir: Option<&Path>,
    visiting: &mut Vec<String>,
) -> Result<String> {
    if !text.contains("include ") {
        return Ok(text.to_string());
    }
    let mut expanded = String::with_capacity(text.len());
    for line in text.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with("include ") {
            expanded.push_str(line);
            expanded.push('\n');
            continue;
        }
        let target = trimmed["include ".len()..].trim().trim_matches('"');
        let key = target.rsplit('/').next().unwrap_or(target).to_string();
        if visiting.iter().any(|entry| entry == &key) {
            continue;
        }
        let included = load_include(target, base_dir, include_dir)?;
        visiting.push(key);
        let nested = expand_includes(&included, base_dir, include_dir, visiting)?;
        visiting.pop();
        expanded.push_str(&nested);
        expanded.push('\n');
    }
    Ok(expanded)
}

fn load_include(
    target: &str,
    base_dir: Option<&Path>,
    include_dir: Option<&Path>,
) -> Result<String> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(dir) = include_dir {
        candidates.push(dir.join(target));
    }
    if let Some(dir) = base_dir {
        candidates.push(dir.join(target));
    }
    candidates.push(PathBuf::from(target));
    for candidate in &candidates {
        if let Ok(text) = std::fs::read_to_string(candidate) {
            return Ok(text);
        }
    }
    Err(ExtractError::new(format!(
        "cannot resolve include \"{target}\" (searched {})",
        candidates
            .iter()
            .map(|path| path.display().to_string())
            .collect::<Vec<_>>()
            .join(", ")
    )))
}

struct Parser<'a> {
    src: &'a str,
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(src: &'a str) -> Self {
        Self { src, pos: 0 }
    }

    fn line(&self) -> usize {
        self.src[..self.pos.min(self.src.len())].matches('\n').count() + 1
    }

    fn error(&self, message: impl AsRef<str>) -> ExtractError {
        ExtractError::new(format!("HOCON line {}: {}", self.line(), message.as_ref()))
    }

    fn rest(&self) -> &'a str {
        &self.src[self.pos..]
    }

    fn peek(&self) -> Option<char> {
        self.rest().chars().next()
    }

    fn bump(&mut self) -> Option<char> {
        let ch = self.peek()?;
        self.pos += ch.len_utf8();
        Some(ch)
    }

    fn starts_with(&self, text: &str) -> bool {
        self.rest().starts_with(text)
    }

    fn skip_ws_comments(&mut self) {
        loop {
            while let Some(ch) = self.peek() {
                if ch.is_whitespace() {
                    self.bump();
                } else {
                    break;
                }
            }
            if self.peek() == Some('#') || self.starts_with("//") {
                while let Some(ch) = self.bump() {
                    if ch == '\n' {
                        break;
                    }
                }
                continue;
            }
            if self.starts_with("/*") {
                self.pos += 2;
                if let Some(end) = self.rest().find("*/") {
                    self.pos += end + 2;
                } else {
                    self.pos = self.src.len();
                }
                continue;
            }
            break;
        }
    }

    fn parse_root(&mut self) -> Result<Node> {
        self.skip_ws_comments();
        if self.peek().is_none() {
            return Err(self.error("empty profile document"));
        }
        let value = if self.peek() == Some('[') {
            self.parse_array()?
        } else {
            self.parse_object(false)?
        };
        self.skip_ws_comments();
        if self.peek().is_some() {
            return Err(self.error("unexpected trailing content"));
        }
        Ok(value)
    }

    fn parse_object(&mut self, braced: bool) -> Result<Node> {
        if braced {
            if self.bump() != Some('{') {
                return Err(self.error("expected '{'"));
            }
        }
        let mut entries: Vec<(String, Node)> = Vec::new();
        loop {
            self.skip_ws_comments();
            match self.peek() {
                None => {
                    if braced {
                        return Err(self.error("unterminated object"));
                    }
                    break;
                }
                Some('}') => {
                    if !braced {
                        return Err(self.error("unexpected '}'"));
                    }
                    self.bump();
                    break;
                }
                _ => {}
            }
            let key = if self.peek() == Some('"') {
                self.parse_string()?
            } else {
                self.parse_key()?
            };
            if key.is_empty() {
                return Err(self.error("empty object key"));
            }
            self.skip_ws_comments();
            let value = match self.peek() {
                Some('{') => self.parse_object(true)?,
                Some('=') | Some(':') => {
                    self.bump();
                    self.skip_ws_comments();
                    self.parse_value()?
                }
                Some('+') if self.starts_with("+=") => {
                    return Err(self.error("'+=' is not supported"));
                }
                other => {
                    return Err(self.error(format!(
                        "expected '=' or '{{' after key '{key}', found {:?}",
                        other
                    )))
                }
            };
            merge_entry(&mut entries, key, value);
            self.skip_ws_comments();
            if self.peek() == Some(',') {
                self.bump();
            }
        }
        Ok(Node::Obj(entries))
    }

    fn parse_key(&mut self) -> Result<String> {
        let start = self.pos;
        while let Some(ch) = self.peek() {
            if ch.is_whitespace()
                || matches!(ch, '=' | ':' | '{' | '}' | ',' | '[' | ']' | '#' | ';')
                || self.starts_with("//")
            {
                break;
            }
            self.bump();
        }
        if self.pos == start {
            return Err(self.error("expected a key"));
        }
        Ok(self.src[start..self.pos].to_string())
    }

    fn parse_value(&mut self) -> Result<Node> {
        self.skip_ws_comments();
        match self.peek() {
            Some('{') => self.parse_object(true),
            Some('[') => self.parse_array(),
            Some('"') => {
                let text = self.parse_string()?;
                Ok(Node::Str(text))
            }
            Some(_) => self.parse_bare(),
            None => Err(self.error("expected a value")),
        }
    }

    fn parse_bare(&mut self) -> Result<Node> {
        let start = self.pos;
        while let Some(ch) = self.peek() {
            if ch.is_whitespace() || matches!(ch, ',' | '}' | ']' | '#') || self.starts_with("//") {
                break;
            }
            self.bump();
        }
        if self.pos == start {
            return Err(self.error("expected a value"));
        }
        let token = &self.src[start..self.pos];
        match token {
            "true" => Ok(Node::Bool(true)),
            "false" => Ok(Node::Bool(false)),
            "null" => Ok(Node::Null),
            _ => {
                if let Ok(value) = token.parse::<i64>() {
                    Ok(Node::Int(value))
                } else if token.contains('.') && token.parse::<f64>().is_ok() {
                    Err(self.error(format!("non-integer number '{token}' is not supported")))
                } else {
                    Ok(Node::Str(token.to_string()))
                }
            }
        }
    }

    fn parse_array(&mut self) -> Result<Node> {
        if self.bump() != Some('[') {
            return Err(self.error("expected '['"));
        }
        let mut items = Vec::new();
        loop {
            self.skip_ws_comments();
            match self.peek() {
                None => return Err(self.error("unterminated array")),
                Some(']') => {
                    self.bump();
                    break;
                }
                _ => {}
            }
            items.push(self.parse_value()?);
            self.skip_ws_comments();
            if self.peek() == Some(',') {
                self.bump();
            }
        }
        Ok(Node::Array(items))
    }

    fn parse_string(&mut self) -> Result<String> {
        if self.bump() != Some('"') {
            return Err(self.error("expected '\"'"));
        }
        let mut out = String::new();
        loop {
            let Some(ch) = self.bump() else {
                return Err(self.error("unterminated string"));
            };
            match ch {
                '"' => return Ok(out),
                '\n' => return Err(self.error("newline inside string")),
                '\\' => {
                    let Some(esc) = self.bump() else {
                        return Err(self.error("unterminated escape"));
                    };
                    match esc {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        '/' => out.push('/'),
                        'b' => out.push('\u{0008}'),
                        'f' => out.push('\u{000C}'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        'u' => {
                            let code = self.parse_hex4()?;
                            let scalar = if (0xD800..=0xDBFF).contains(&code) {
                                if self.bump() != Some('\\') || self.bump() != Some('u') {
                                    return Err(self.error("unpaired surrogate escape"));
                                }
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(self.error("invalid low surrogate escape"));
                                }
                                0x10000
                                    + (((code as u32 - 0xD800) << 10)
                                        | (low as u32 - 0xDC00))
                            } else {
                                code as u32
                            };
                            let Some(character) = char::from_u32(scalar) else {
                                return Err(self.error("invalid unicode escape"));
                            };
                            out.push(character);
                        }
                        other => return Err(self.error(format!("invalid escape '\\{other}'"))),
                    }
                }
                other => out.push(other),
            }
        }
    }

    fn parse_hex4(&mut self) -> Result<u16> {
        let mut value: u16 = 0;
        for _ in 0..4 {
            let Some(ch) = self.bump() else {
                return Err(self.error("short unicode escape"));
            };
            let Some(digit) = ch.to_digit(16) else {
                return Err(self.error("invalid unicode escape digit"));
            };
            value = (value << 4) | digit as u16;
        }
        Ok(value)
    }
}

/// HOCON duplicate keys merge object-to-object and otherwise take the later
/// value (the same rule as `document::merge`).
fn merge_entry(entries: &mut Vec<(String, Node)>, key: String, value: Node) {
    if let Some((_, existing)) = entries.iter_mut().find(|(name, _)| name == &key) {
        crate::document::merge(existing, &value);
    } else {
        entries.push((key, value));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_objects_strings_numbers_and_comments() {
        let node = parse_profile_text(
            "# header\nkey = \"a\\n\\\"b\\\"\" # trailing\nnumber = -2\nflag = true\nnone = null\nblock { inner = 4096 }\nempty {}\nlist = [ \"a\", \"b\" ]\n",
            None,
            None,
        )
        .unwrap();
        let Node::Obj(entries) = node else { panic!("not object") };
        let get = |name: &str| entries.iter().find(|(k, _)| k == name).map(|(_, v)| v);
        assert_eq!(get("key"), Some(&Node::Str("a\n\"b\"".into())));
        assert_eq!(get("number"), Some(&Node::Int(-2)));
        assert_eq!(get("flag"), Some(&Node::Bool(true)));
        assert_eq!(get("none"), Some(&Node::Null));
        assert!(matches!(get("block"), Some(Node::Obj(inner)) if inner.len() == 1));
        assert!(matches!(get("empty"), Some(Node::Obj(inner)) if inner.is_empty()));
        assert_eq!(
            get("list"),
            Some(&Node::Array(vec![
                Node::Str("a".into()),
                Node::Str("b".into())
            ]))
        );
    }

    #[test]
    fn expands_includes_from_the_include_directory() {
        let dir = std::env::temp_dir().join(format!("hocon-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("part.conf"), "ghostlock {\n  x = 1\n}\n").unwrap();
        let node = parse_profile_text("include \"part.conf\"\nrelease = \"r\"\n", None, Some(&dir))
            .unwrap();
        let Node::Obj(entries) = node else { panic!("not object") };
        assert!(entries.iter().any(|(k, _)| k == "ghostlock"));
        assert!(entries.iter().any(|(k, _)| k == "release"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn merge_duplicate_object_keys() {
        let node = parse_profile_text("a { x = 1 }\na { y = 2 }\n", None, None).unwrap();
        let Node::Obj(entries) = node else { panic!("not object") };
        let Node::Obj(a) = &entries.iter().find(|(k, _)| k == "a").unwrap().1 else {
            panic!("a not object")
        };
        assert_eq!(a.len(), 2);
    }
}
