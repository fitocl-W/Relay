//! `~/.ssh/config` 的解析与安全编辑。
//!
//! 只管理 HostName / User / Port。拆分多别名块时复制选项，保留 BOM 和换行风格。

use std::collections::HashMap;
use std::path::{Path, PathBuf};

const MANAGED: [&str; 3] = ["hostname", "user", "port"];

fn canonical(key: &str) -> &'static str {
    match key {
        "hostname" => "HostName",
        "user" => "User",
        _ => "Port",
    }
}

/// 一行配置拆成 (缩进, 关键字, 分隔符, 值)；等价于正则
/// `^(\s*)([A-Za-z][A-Za-z0-9]*)(\s*=\s*|\s+)(.*?)\s*$`
fn parse_line(line: &str) -> Option<(&str, &str, &str, &str)> {
    let indent_len = line.len() - line.trim_start().len();
    let (indent, rest) = line.split_at(indent_len);
    let mut chars = rest.char_indices();
    match chars.next() {
        Some((_, c)) if c.is_ascii_alphabetic() => {}
        _ => return None,
    }
    let key_len = rest.char_indices().find(|(_, c)| !c.is_ascii_alphanumeric()).map_or(rest.len(), |(i, _)| i);
    let (key, after) = rest.split_at(key_len);
    // 分隔符：空白* = 空白*，或至少一个空白
    let ws1 = after.len() - after.trim_start().len();
    let sep_len = if after[ws1..].starts_with('=') {
        let tail = &after[ws1 + 1..];
        ws1 + 1 + (tail.len() - tail.trim_start().len())
    } else if ws1 > 0 {
        ws1
    } else {
        return None;
    };
    let (sep, value) = after.split_at(sep_len);
    Some((indent, key, sep, value.trim_end()))
}

fn unquote(value: &str) -> &str {
    if value.len() >= 2 && value.starts_with('"') && value.ends_with('"') { &value[1..value.len() - 1] } else { value }
}

// 只在引号外、词首识别注释，保留它前面的空白以便编辑后写回。
fn value_and_comment(value: &str) -> (&str, &str) {
    let (mut quoted, mut escaped, mut boundary) = (false, false, true);
    for (i, c) in value.char_indices() {
        if !escaped {
            if !quoted && boundary && c == '#' {
                let head = value[..i].trim_end();
                return (head, &value[head.len()..]);
            }
            if c == '"' {
                quoted = !quoted;
            }
        }
        boundary = c.is_whitespace() && !escaped;
        escaped = !escaped && c == '\\';
    }
    (value, "")
}

fn split_patterns(value: &str) -> Vec<String> {
    value_and_comment(value).0.split_whitespace().map(|p| unquote(p).to_string()).collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Global,
    Host,
    Match,
}

/// 配置文件中的一个片段：开头的全局区，或一个 Host / Match 块。
#[derive(Debug, Clone)]
pub struct Block {
    pub kind: Kind,
    pub lines: Vec<String>,
    pub patterns: Vec<String>,
    // 只在文件开头的全局块上使用。
    bom: bool,
    newline: &'static str,
    final_newline: bool,
}

impl Block {
    fn new(kind: Kind, lines: Vec<String>, patterns: Vec<String>) -> Self {
        Self { kind, lines, patterns, bom: false, newline: "\n", final_newline: true }
    }

    /// (行号, 小写关键字, 值)
    fn options(&self) -> Vec<(usize, String, String)> {
        self.lines
            .iter()
            .enumerate()
            .filter_map(|(i, line)| {
                let stripped = line.trim();
                if stripped.is_empty() || stripped.starts_with('#') {
                    return None;
                }
                parse_line(line)
                    .map(|(_, k, _, v)| (i, k.to_ascii_lowercase(), unquote(value_and_comment(v).0).to_string()))
            })
            .collect()
    }
}

pub fn parse(text: &str) -> Vec<Block> {
    let mut global = Block::new(Kind::Global, vec![], vec![]);
    global.bom = text.starts_with('\u{feff}');
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    global.newline = if text.contains("\r\n") { "\r\n" } else { "\n" };
    global.final_newline = text.is_empty() || text.ends_with('\n');
    let mut blocks = vec![global];
    for line in text.lines() {
        let parsed = if line.trim_start().starts_with('#') { None } else { parse_line(line) };
        let key = parsed.map(|(_, k, _, _)| k.to_ascii_lowercase()).unwrap_or_else(|| {
            // 裸 Host 也必须开启新块，否则后面的参数会污染全局或上一台服务器。
            if line.trim().eq_ignore_ascii_case("Host") { "host".into() } else { String::new() }
        });
        match key.as_str() {
            "host" => {
                let value = parsed.map(|(_, _, _, v)| v).unwrap_or_default();
                blocks.push(Block::new(Kind::Host, vec![line.to_string()], split_patterns(value)));
            }
            "match" => blocks.push(Block::new(Kind::Match, vec![line.to_string()], vec![])),
            _ => blocks.last_mut().expect("至少有全局区").lines.push(line.to_string()),
        }
    }
    blocks
}

pub fn render(blocks: &[Block]) -> String {
    let Some(global) = blocks.first() else { return String::new() };
    let lines: Vec<&str> = blocks.iter().flat_map(|b| b.lines.iter().map(String::as_str)).collect();
    let mut out = if global.bom { "\u{feff}".to_string() } else { String::new() };
    out.push_str(&lines.join(global.newline));
    if !lines.is_empty() && global.final_newline {
        out.push_str(global.newline);
    }
    out
}

/// 只支持 ssh 常用的 `*` 和 `?` 通配符（大小写敏感，调用方先转小写）
fn glob(pattern: &[char], text: &[char]) -> bool {
    let (mut i, mut j, mut star) = (0, 0, None);
    while j < text.len() {
        if pattern.get(i) == Some(&'*') {
            i += 1;
            star = Some((i, j));
        } else if pattern.get(i).is_some_and(|c| *c == '?' || *c == text[j]) {
            i += 1;
            j += 1;
        } else if let Some((pos, last)) = star {
            i = pos;
            j = last + 1;
            star = Some((i, j));
        } else {
            return false;
        }
    }
    pattern[i..].iter().all(|c| *c == '*')
}

fn host_matches(patterns: &[String], alias: &str) -> bool {
    let alias: Vec<char> = alias.to_lowercase().chars().collect();
    let mut matched = false;
    for pattern in patterns {
        let (negate, pattern) = match pattern.strip_prefix('!') {
            Some(p) => (true, p),
            None => (false, pattern.as_str()),
        };
        let pattern: Vec<char> = pattern.to_lowercase().chars().collect();
        if glob(&pattern, &alias) {
            if negate {
                return false;
            }
            matched = true;
        }
    }
    matched
}

fn is_concrete(alias: &str) -> bool {
    !alias.is_empty() && !alias.contains(['*', '?', '!'])
}

/// 所有具体的 Host 别名（去掉通配符模式，按出现顺序，大小写不敏感去重）
pub fn list_hosts(blocks: &[Block]) -> Vec<String> {
    let mut seen: Vec<String> = vec![];
    for block in blocks.iter().filter(|b| b.kind == Kind::Host) {
        for pattern in &block.patterns {
            if is_concrete(pattern) && !seen.iter().any(|s| s.eq_ignore_ascii_case(pattern)) {
                seen.push(pattern.clone());
            }
        }
    }
    seen
}

/// 按 ssh 的规则（先出现的值优先）得出某个别名的 hostname / user / port。
pub fn resolve(blocks: &[Block], alias: &str) -> HashMap<String, String> {
    let mut values = HashMap::new();
    for block in blocks {
        if block.kind == Kind::Match || (block.kind == Kind::Host && !host_matches(&block.patterns, alias)) {
            continue;
        }
        for (_, key, value) in block.options() {
            if MANAGED.contains(&key.as_str()) {
                values.entry(key).or_insert(value);
            }
        }
    }
    values
}

/// IdentityFile 可重复出现，按匹配顺序收集。只读取本地配置，不执行 Match、命令或 shell。
/// 其他 Host 选项仍由原始行保存，编辑 Relay 的关联不会改动这些行。
pub fn identity_files(blocks: &[Block], alias: &str, ssh_dir: &Path) -> Vec<PathBuf> {
    identity_selection(blocks, alias, ssh_dir).unwrap_or_default()
}

/// None 表示未指定、可采用默认值。Some([]) 表示已声明但没有可用路径，
/// 包括 IdentityFile none，不应隐式改用个人默认密钥。
pub fn identity_selection(blocks: &[Block], alias: &str, ssh_dir: &Path) -> Option<Vec<PathBuf>> {
    let options = resolve(blocks, alias);
    let home = ssh_dir.parent().unwrap_or(ssh_dir);
    let expand = |s: &str| -> Option<PathBuf> {
        if s.is_empty() || s.eq_ignore_ascii_case("none") {
            return None;
        }
        let mut chars = s.chars().peekable();
        let mut path = String::new();
        while let Some(ch) = chars.next() {
            match ch {
                '%' => match chars.next()? {
                    '%' => path.push('%'),
                    'n' => path.push_str(alias),
                    'h' => path.push_str(options.get("hostname").map_or(alias, String::as_str)),
                    'r' => path.push_str(options.get("user").map_or("root", String::as_str)),
                    'p' => path.push_str(options.get("port").map_or("22", String::as_str)),
                    'd' => path.push_str(home.to_str()?),
                    _ => return None,
                },
                '\\' if chars.peek() == Some(&' ') => path.push(chars.next()?),
                _ => path.push(ch),
            }
        }
        if let Some(suffix) = path.strip_prefix("~/.ssh/").or_else(|| path.strip_prefix("~\\.ssh\\")) {
            return Some(ssh_dir.join(suffix));
        }
        if let Some(suffix) = path.strip_prefix("~/").or_else(|| path.strip_prefix("~\\")) {
            return Some(home.join(suffix));
        }
        Some(ssh_dir.join(path))
    };
    let mut declared = false;
    let mut paths = Vec::new();
    for block in blocks {
        if block.kind == Kind::Match || (block.kind == Kind::Host && !host_matches(&block.patterns, alias)) {
            continue;
        }
        for (_, key, value) in block.options() {
            if key != "identityfile" {
                continue;
            }
            declared = true;
            if let Some(path) = expand(&value)
                && !paths.contains(&path)
            {
                paths.push(path);
            }
        }
    }
    declared.then_some(paths)
}

fn defines(block: &Block, alias: &str) -> bool {
    block.kind == Kind::Host && block.patterns.iter().any(|p| p.eq_ignore_ascii_case(alias))
}

/// 多个独立定义可能各有不同用途。不要静默更名一部分或一次删掉全部。
pub fn definition_count(blocks: &[Block], alias: &str) -> usize {
    blocks.iter().filter(|b| defines(b, alias)).count()
}

/// Host 行改写时保留原来的缩进和分隔符
fn host_line(old: &str, patterns: &str) -> String {
    let (indent, sep, comment) = parse_line(old).map_or(("", " ", ""), |(i, _, s, v)| (i, s, value_and_comment(v).1));
    format!("{indent}Host{sep}{patterns}{comment}")
}

/// 从多别名 Host 行中摘掉 alias；只含 alias 的块整块删除。
fn detach_alias(blocks: &mut Vec<Block>, alias: &str) {
    for i in (1..blocks.len()).rev() {
        let block = &mut blocks[i];
        if !defines(block, alias) {
            continue;
        }
        let remaining: Vec<String> =
            block.patterns.iter().filter(|p| !p.eq_ignore_ascii_case(alias)).cloned().collect();
        if remaining.is_empty() {
            // 紧邻下一个 Host 的说明可能属于下一台服务器。
            let mut removed = blocks.remove(i);
            let after = removed
                .lines
                .iter()
                .rposition(|s| !s.trim().is_empty() && !s.trim_start().starts_with('#'))
                .unwrap_or(0)
                + 1;
            blocks[i - 1].lines.extend(removed.lines.drain(after..));
        } else {
            block.lines[0] = host_line(&block.lines[0], &remaining.join(" "));
            block.patterns = remaining;
        }
    }
}

/// 新增或修改一个 Host；old_alias 不为空表示重命名。
pub fn upsert(blocks: &mut Vec<Block>, alias: &str, hostname: &str, user: &str, port: u16, old_alias: Option<&str>) {
    let old = old_alias.unwrap_or(alias);
    let (mut block, index) = match blocks.iter().position(|b| defines(b, old)) {
        Some(i) if blocks[i].patterns.len() == 1 => (blocks.remove(i), i),
        Some(i) => {
            let copy = blocks[i].clone();
            detach_alias(blocks, old);
            (copy, (i + 1).min(blocks.len()))
        }
        None => (Block::new(Kind::Host, vec![format!("Host {alias}")], vec![]), blocks.len()),
    };

    // 保留缩进、其他选项与注释。
    block.lines[0] = host_line(&block.lines[0], alias);
    block.patterns = vec![alias.to_string()];
    let port = port.to_string();
    let wanted = |key: &str| match key {
        "hostname" => hostname,
        "user" => user,
        _ => port.as_str(),
    };
    let mut option_indent = "    ".to_string();
    let mut done: Vec<String> = vec![];
    for (i, key, _) in block.options() {
        let Some((indent, k, sep, v)) = parse_line(&block.lines[i]) else { continue };
        if !indent.is_empty() {
            option_indent = indent.to_string();
        }
        if MANAGED.contains(&key.as_str()) && !done.contains(&key) {
            block.lines[i] = format!("{indent}{k}{sep}{}{}", wanted(&key), value_and_comment(v).1);
            done.push(key);
        }
    }
    let mut insert_at = 1;
    for key in MANAGED {
        if !done.iter().any(|d| d == key) {
            block.lines.insert(insert_at, format!("{option_indent}{} {}", canonical(key), wanted(key)));
            insert_at += 1;
        }
    }
    // SSH 对每个选项取首值。将目标放在会覆盖其设置的通配块前，其他块顺序不变。
    let before = blocks[..index].iter().position(|b| {
        b.kind == Kind::Host
            && host_matches(&b.patterns, alias)
            && b.options().iter().any(|(_, key, value)| MANAGED.contains(&key.as_str()) && value != wanted(key))
    });
    blocks.insert(before.unwrap_or(index), block);
}

pub fn remove(blocks: &mut Vec<Block>, alias: &str) {
    detach_alias(blocks, alias);
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "# 全局注释\nHost *\n    ServerAliveInterval 30\n\nHost gpu  gpu2\n    HostName 10.0.0.2\n    User alice\n    # 保留这条注释\n    IdentityFile ~/.ssh/id_ed25519\n\nMatch host foo\n    User bob\n\nHost web\n    HostName=web.example.com\n    Port 2222\n";

    #[test]
    fn parse_line_variants() {
        assert_eq!(parse_line("    HostName=web"), Some(("    ", "HostName", "=", "web")));
        assert_eq!(parse_line("Port  =  22  "), Some(("", "Port", "  =  ", "22")));
        assert_eq!(parse_line("Host a b"), Some(("", "Host", " ", "a b")));
        assert_eq!(parse_line("Host"), None);
        assert_eq!(parse_line("   "), None);
    }

    #[test]
    fn list_and_resolve() {
        let blocks = parse(SAMPLE);
        assert_eq!(list_hosts(&blocks), vec!["gpu", "gpu2", "web"]);
        let gpu = resolve(&blocks, "gpu2");
        assert_eq!(gpu["hostname"], "10.0.0.2");
        assert_eq!(gpu["user"], "alice");
        assert!(!gpu.contains_key("port"));
        let web = resolve(&blocks, "web");
        assert_eq!(web["hostname"], "web.example.com");
        assert_eq!(web["port"], "2222");
        assert!(!web.contains_key("user"), "Match 块不参与解析");
    }

    #[test]
    fn wildcard_host_matching_keeps_unicode_and_negation() {
        let pattern = vec!["*测?*".to_string(), "!测试-旧".to_string()];
        assert!(host_matches(&pattern, "测试-新"));
        assert!(!host_matches(&pattern, "测试-旧"));
        assert!(!host_matches(&["*x".repeat(48) + "-backup"], &"x".repeat(100)));
    }

    #[test]
    fn identity_files_honor_patterns_quotes_and_multiple_entries() {
        let text = concat!(
            "IdentityFile none\n",
            "Host gpu* !gpu2\n IdentityFile \"~/.ssh/gpu #1\" # quoted\n",
            "Host gpu1 gpu2\n User bob\n HostName remote\n Port 2222\n",
            " IdentityFile=~/.ssh/%n-%r-%h-%p\n IdentityFile id\\ key\n",
            "Match user other\n IdentityFile ignored\n",
            "Host *\n IdentityFile ~/.ssh/last\n"
        );
        let blocks = parse(text);
        let dir = Path::new("tmp").join("sandbox");
        assert_eq!(
            identity_files(&blocks, "gpu1", &dir),
            [dir.join("gpu #1"), dir.join("gpu1-bob-remote-2222"), dir.join("id key"), dir.join("last")]
        );
        assert_eq!(
            identity_files(&blocks, "gpu2", &dir),
            [dir.join("gpu2-bob-remote-2222"), dir.join("id key"), dir.join("last")]
        );
        assert_eq!(render(&blocks), text);
    }

    #[test]
    fn render_roundtrip() {
        assert_eq!(render(&parse(SAMPLE)), SAMPLE);
    }

    #[test]
    fn upsert_in_place_keeps_other_lines() {
        let mut blocks = parse(SAMPLE);
        upsert(&mut blocks, "web", "web2.example.com", "carol", 22, Some("web"));
        let text = render(&blocks);
        assert!(text.contains("Host web\n    User carol\n    HostName=web2.example.com\n    Port 22\n"), "{text}");
        assert!(text.contains("Port 22"));
        assert!(text.contains("# 保留这条注释"));
        assert!(text.contains("Match host foo"));
    }

    #[test]
    fn upsert_detaches_from_multi_alias() {
        let mut blocks = parse(SAMPLE);
        upsert(&mut blocks, "gpu2", "10.0.0.9", "dave", 2200, None);
        let text = render(&blocks);
        assert!(text.contains("Host gpu\n    HostName 10.0.0.2"), "多别名行只摘掉 gpu2，其余内容保留: {text}");
        let blocks = parse(&text);
        assert_eq!(resolve(&blocks, "gpu")["hostname"], "10.0.0.2");
        let edited = resolve(&blocks, "gpu2");
        assert_eq!(edited["hostname"], "10.0.0.9");
        assert_eq!(edited["user"], "dave");
        assert_eq!(edited["port"], "2200");
        for name in ["gpu", "gpu2"] {
            let host = blocks.iter().find(|b| defines(b, name)).unwrap();
            assert!(host.lines.iter().any(|l| l.trim() == "IdentityFile ~/.ssh/id_ed25519"));
        }
    }

    #[test]
    fn rename_and_remove() {
        let mut blocks = parse(SAMPLE);
        upsert(&mut blocks, "site", "web.example.com", "root", 2222, Some("web"));
        assert_eq!(list_hosts(&blocks), vec!["gpu", "gpu2", "site"]);
        remove(&mut blocks, "site");
        remove(&mut blocks, "gpu");
        assert_eq!(list_hosts(&blocks), vec!["gpu2"]);
        assert!(render(&blocks).contains("Host gpu2\n    HostName 10.0.0.2"));
    }

    #[test]
    fn upsert_into_empty_file() {
        let mut blocks = parse("");
        upsert(&mut blocks, "a", "1.2.3.4", "root", 22, None);
        assert_eq!(render(&blocks), "Host a\n    HostName 1.2.3.4\n    User root\n    Port 22\n");
    }

    #[test]
    fn bom_crlf_and_inline_comments() {
        for bom in ["", "\u{feff}"] {
            for nl in ["\n", "\r\n"] {
                let text = format!("{bom}Host a # first\n HostName a.net\n User aa\n Port 2222 # internal\nHost b\n HostName b.net\n User bb\n Port 2200\n").replace('\n', nl);
                let mut blocks = parse(&text);
                assert_eq!(render(&blocks), text);
                assert_eq!(list_hosts(&blocks), ["a", "b"]);
                assert_eq!(resolve(&blocks, "b")["hostname"], "b.net");
                assert_eq!(resolve(&blocks, "b")["user"], "bb");
                assert_eq!(resolve(&blocks, "b")["port"], "2200");
                assert_eq!(resolve(&blocks, "a")["port"], "2222");
                upsert(&mut blocks, "renamed", "a.net", "aa", 2022, Some("a"));
                assert_eq!(render(&blocks), text.replace("Host a ", "Host renamed ").replace("2222", "2022"));
            }
        }
    }

    #[test]
    fn explicit_values_beat_wildcard_and_preserve_shared_options() {
        let mut b = parse("Host *\n User carol\n Port 22\nHost a b\n ProxyJump jump\n IdentityFile file\n");
        upsert(&mut b, "c", "c.net", "bob", 2201, Some("a"));
        let parsed = parse(&render(&b));
        assert_eq!(resolve(&parsed, "c")["user"], "bob");
        assert_eq!(resolve(&parsed, "c")["port"], "2201");
        assert_eq!(resolve(&parsed, "b")["user"], "carol");
        assert_eq!(definition_count(&parsed, "a"), 0);
        for name in ["b", "c"] {
            let block = parsed.iter().find(|b| defines(b, name)).unwrap();
            assert!(block.lines.iter().any(|l| l.trim() == "IdentityFile file"));
            assert!(block.lines.iter().any(|l| l.trim() == "ProxyJump jump"));
        }
    }

    #[test]
    fn keep_next_host_comment_when_deleting() {
        let mut b = parse("Host old\n User o\n\n# About next\nHost next\n User n");
        remove(&mut b, "old");
        assert!(render(&b).ends_with("# About next\nHost next\n User n"));
    }
}
