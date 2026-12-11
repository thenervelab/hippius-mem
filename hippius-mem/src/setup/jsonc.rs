//! Zero-dependency JSONC (JSON with Comments and trailing commas) parser and
//! comment-preserving surgical top-level map editor.
//!
//! Zed's default `settings.json` ships with `//` comments and trailing commas,
//! and VS Code's user-profile `User/mcp.json` also permits JSONC. Standard
//! `serde_json` rejects both on read and strips comments on write. This module
//! provides:
//! - [`load_jsonc`] / [`parse_jsonc`] — strips `//` line comments, `/* ... */`
//!   block comments, and trailing `,` before `}` or `]` (while respecting
//!   `"..."` string literals and `\"` / `\\` escapes) before handing the result
//!   to `serde_json`.
//! - [`upsert_nested_server`] / [`remove_nested_server`] — surgically inserts,
//!   replaces, or removes `<top_key>.<server_name>` inside an existing JSONC
//!   document so every comment, trailing comma, and key order outside the
//!   edited entry survives byte-for-byte.

use std::path::Path;

use anyhow::{Context, bail};
use serde_json::{Value, json};

/// Read and parse a JSONC config file, treating absent, empty, or comment-only
/// files as `{}`.
///
/// # Errors
///
/// Returns an error if the file exists and cannot be read or is not valid JSONC.
pub(super) fn load_jsonc(path: &Path) -> anyhow::Result<Value> {
    match std::fs::read_to_string(path) {
        Ok(raw) => {
            parse_jsonc(&raw).with_context(|| format!("{} is not valid JSON", path.display()))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(json!({})),
        Err(err) => Err(err).with_context(|| format!("reading {} failed", path.display())),
    }
}

/// Parse a JSONC string into a [`serde_json::Value`], treating empty or
/// comment-only input as `{}`.
///
/// # Errors
///
/// Returns the underlying [`serde_json::Error`] if stripping comments and
/// trailing commas still leaves invalid JSON.
pub(super) fn parse_jsonc(raw: &str) -> Result<Value, serde_json::Error> {
    let no_comments = strip_comments(raw);
    if no_comments.trim().is_empty() {
        return Ok(json!({}));
    }
    let clean = strip_trailing_commas(&no_comments);
    serde_json::from_str(&clean)
}

/// Strip `//` line comments and `/* ... */` block comments outside JSON string
/// literals, replacing comment bytes with spaces while keeping `\r` and `\n` so
/// line numbers in error diagnostics remain accurate.
fn strip_comments(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut i = 0;
    let mut in_string = false;
    while let Some(ch) = raw[i..].chars().next() {
        let rest = &raw[i..];
        if in_string {
            out.push(ch);
            i += ch.len_utf8();
            if ch == '\\' {
                if let Some(escaped) = raw[i..].chars().next() {
                    out.push(escaped);
                    i += escaped.len_utf8();
                }
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }
        if ch == '"' {
            in_string = true;
            out.push(ch);
            i += 1;
        } else if rest.starts_with("//") {
            i += 2;
            out.push_str("  ");
            while let Some(c) = raw[i..].chars().next() {
                if c == '\n' {
                    break;
                }
                out.push(if c == '\r' { '\r' } else { ' ' });
                i += c.len_utf8();
            }
        } else if let Some(after_open) = rest.strip_prefix("/*") {
            let Some(end_rel) = after_open.find("*/") else {
                // Unterminated block comment: leave raw tail so serde_json reports syntax error.
                out.push_str(rest);
                break;
            };
            out.push_str("  ");
            for c in after_open[..end_rel].chars() {
                out.push(if matches!(c, '\n' | '\r') { c } else { ' ' });
            }
            out.push_str("  ");
            i += 2 + end_rel + 2;
        } else {
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

/// Strip trailing `,` tokens whose next non-whitespace character in a
/// comment-free JSON text is `}` or `]`.
fn strip_trailing_commas(no_comments: &str) -> String {
    let mut out = String::with_capacity(no_comments.len());
    let mut i = 0;
    let mut in_string = false;
    while let Some(ch) = no_comments[i..].chars().next() {
        if in_string {
            out.push(ch);
            i += ch.len_utf8();
            if ch == '\\' {
                if let Some(escaped) = no_comments[i..].chars().next() {
                    out.push(escaped);
                    i += escaped.len_utf8();
                }
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }
        if ch == '"' {
            in_string = true;
            out.push(ch);
            i += 1;
        } else if ch == ',' {
            let next_non_ws = no_comments[i + 1..]
                .bytes()
                .find(|b| !matches!(b, b' ' | b'\t' | b'\n' | b'\r'));
            out.push(if matches!(next_non_ws, Some(b'}' | b']')) {
                ' '
            } else {
                ','
            });
            i += 1;
        } else {
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    Colon,
    Comma,
    Str,
    Atom,
}

#[derive(Debug, Clone, Copy)]
struct Tok {
    kind: Kind,
    start: usize,
    end: usize,
}

/// Tokenize valid JSONC into structural/value spans, skipping whitespace and
/// comments while preserving exact byte offsets into `raw`.
fn lex(raw: &str) -> Vec<Tok> {
    let mut toks = Vec::new();
    let mut i = 0;
    while let Some(ch) = raw[i..].chars().next() {
        let rest = &raw[i..];
        if matches!(ch, ' ' | '\t' | '\n' | '\r') {
            i += 1;
        } else if rest.starts_with("//") {
            i += rest.find('\n').map_or(rest.len(), |nl| nl + 1);
        } else if let Some(after_open) = rest.strip_prefix("/*") {
            i += after_open.find("*/").map_or(rest.len(), |end| 2 + end + 2);
        } else if let Some(kind) = match ch {
            '{' => Some(Kind::LBrace),
            '}' => Some(Kind::RBrace),
            '[' => Some(Kind::LBracket),
            ']' => Some(Kind::RBracket),
            ':' => Some(Kind::Colon),
            ',' => Some(Kind::Comma),
            _ => None,
        } {
            toks.push(Tok {
                kind,
                start: i,
                end: i + 1,
            });
            i += 1;
        } else if ch == '"' {
            let end = scan_string_end(raw, i);
            toks.push(Tok {
                kind: Kind::Str,
                start: i,
                end,
            });
            i = end;
        } else {
            let end = scan_atom_end(raw, i);
            toks.push(Tok {
                kind: Kind::Atom,
                start: i,
                end,
            });
            i = end;
        }
    }
    toks
}

fn scan_string_end(raw: &str, quote_start: usize) -> usize {
    let mut j = quote_start + 1;
    while let Some(ch) = raw[j..].chars().next() {
        j += ch.len_utf8();
        if ch == '\\' {
            if let Some(escaped) = raw[j..].chars().next() {
                j += escaped.len_utf8();
            }
        } else if ch == '"' {
            break;
        }
    }
    j
}

fn scan_atom_end(raw: &str, atom_start: usize) -> usize {
    let mut j = atom_start;
    while let Some(ch) = raw[j..].chars().next() {
        let rest = &raw[j..];
        if matches!(
            ch,
            ' ' | '\t' | '\n' | '\r' | '{' | '}' | '[' | ']' | ':' | ',' | '"'
        ) || rest.starts_with("//")
            || rest.starts_with("/*")
        {
            break;
        }
        j += ch.len_utf8();
    }
    j
}

#[derive(Debug, Clone)]
struct MemberSpan {
    key: String,
    key_start: usize,
    val_start: usize,
    val_end: usize,
    comma: Option<(usize, usize)>,
}

/// Parse the direct members of a JSONC object (`toks` starts with `{` and ends
/// with `}`). Returns `(open_brace_pos, close_brace_pos, members)`.
fn parse_object_members(raw: &str, toks: &[Tok]) -> Option<(usize, usize, Vec<MemberSpan>)> {
    let first = toks.first()?;
    let last = toks.last()?;
    if first.kind != Kind::LBrace || last.kind != Kind::RBrace || toks.len() < 2 {
        return None;
    }
    let mut members = Vec::new();
    let end_limit = toks.len() - 1;
    let mut idx = 1;
    while idx < end_limit {
        let key_tok = toks.get(idx)?;
        if key_tok.kind != Kind::Str {
            return None;
        }
        let key: String = serde_json::from_str(&raw[key_tok.start..key_tok.end]).ok()?;
        let colon = toks.get(idx + 1)?;
        if colon.kind != Kind::Colon {
            return None;
        }
        let val_first = idx + 2;
        let val_last = value_end_index(toks, val_first, end_limit)?;
        let val_start = toks[val_first].start;
        let val_end = toks[val_last].end;
        let next_idx = val_last + 1;
        let (comma, after) = if next_idx < end_limit && toks[next_idx].kind == Kind::Comma {
            (
                Some((toks[next_idx].start, toks[next_idx].end)),
                next_idx + 1,
            )
        } else {
            (None, next_idx)
        };
        members.push(MemberSpan {
            key,
            key_start: key_tok.start,
            val_start,
            val_end,
            comma,
        });
        idx = after;
    }
    Some((first.start, last.start, members))
}

fn value_end_index(toks: &[Tok], start: usize, limit: usize) -> Option<usize> {
    if start >= limit {
        return None;
    }
    let mut depth = 0usize;
    for (idx, tok) in toks.iter().enumerate().take(limit).skip(start) {
        match tok.kind {
            Kind::LBrace | Kind::LBracket => depth += 1,
            Kind::RBrace | Kind::RBracket => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(idx);
                }
            }
            Kind::Str | Kind::Atom if depth == 0 => return Some(idx),
            _ => {}
        }
    }
    None
}

/// Upsert `<top_key>.<server_name> = entry` in a JSONC document, preserving all
/// comments, trailing commas, and formatting outside the edited entry.
///
/// # Errors
///
/// Returns an error if `raw` is not valid JSONC, its root is not a JSON object,
/// or an existing `top_key` value is not a JSON object.
pub(super) fn upsert_nested_server(
    raw: &str,
    path: &Path,
    root_label: &str,
    top_key: &str,
    server_name: &str,
    entry: &Value,
) -> anyhow::Result<String> {
    let parsed =
        parse_jsonc(raw).with_context(|| format!("{} is not valid JSON", path.display()))?;
    let root = parsed
        .as_object()
        .with_context(|| format!("{root_label} root is not a JSON object"))?;
    if let Some(existing_top) = root.get(top_key)
        && !existing_top.is_object()
    {
        bail!("`{top_key}` is not a JSON object");
    }

    let toks = lex(raw);
    if toks.is_empty() {
        let fresh = serde_json::to_string_pretty(&json!({ top_key: { server_name: entry } }))
            .context("serializing MCP config failed")?;
        if raw.trim().is_empty() {
            return Ok(format!("{fresh}\n"));
        }
        let mut prefix = raw.to_owned();
        if !prefix.ends_with('\n') {
            prefix.push('\n');
        }
        return Ok(format!("{prefix}{fresh}\n"));
    }

    let (_, _, members) =
        parse_object_members(raw, &toks).context("failed to locate JSONC root object")?;
    // A key given twice is read by the parser as its LAST value (serde_json,
    // and the clients' own JSON readers), so that is the one edited.
    let mut updated = if let Some(top_member) = members.iter().rfind(|m| m.key == top_key) {
        let outer_indent = line_indent(raw, top_member.key_start).unwrap_or_else(|| "  ".into());
        let inner = upsert_in_object(
            &raw[top_member.val_start..top_member.val_end],
            server_name,
            entry,
            &outer_indent,
        )?;
        format!(
            "{}{inner}{}",
            &raw[..top_member.val_start],
            &raw[top_member.val_end..]
        )
    } else {
        let top_val = json!({ server_name: entry });
        upsert_in_object(raw, top_key, &top_val, "")?
    };
    if !updated.ends_with('\n') {
        updated.push('\n');
    }
    Ok(updated)
}

/// Remove `<top_key>.<server_name>` from `raw`, returning `Some(updated_text)`
/// only when `raw` is valid JSONC and actually held `server_name` under
/// `top_key`. Returns `None` on malformed JSONC or when the entry is absent.
pub(super) fn remove_nested_server(raw: &str, top_key: &str, server_name: &str) -> Option<String> {
    parse_jsonc(raw).ok()?;
    let toks = lex(raw);
    let (_, _, members) = parse_object_members(raw, &toks)?;
    // Every `top_key` object (a duplicated key the parser ignores included)
    // loses every copy of the entry, so no dead entry, or its token, is left
    // behind. Edited from the end so earlier spans stay valid.
    let mut updated = raw.to_owned();
    let mut removed = false;
    for member in members.iter().rev().filter(|m| m.key == top_key) {
        let mut inner = updated[member.val_start..member.val_end].to_owned();
        while let Some(again) = remove_from_object(&inner, server_name) {
            inner = again;
            removed = true;
        }
        updated = format!(
            "{}{inner}{}",
            &updated[..member.val_start],
            &updated[member.val_end..]
        );
    }
    if !removed {
        return None;
    }
    if raw.ends_with('\n') && !updated.ends_with('\n') {
        updated.push('\n');
    }
    Some(updated)
}

fn upsert_in_object(
    obj_src: &str,
    key: &str,
    val: &Value,
    outer_indent: &str,
) -> anyhow::Result<String> {
    let toks = lex(obj_src);
    let (open_brace, close_brace, members) =
        parse_object_members(obj_src, &toks).context("target JSONC value is not an object")?;
    let child_indent = members
        .first()
        .and_then(|m| line_indent(obj_src, m.key_start))
        .unwrap_or_else(|| format!("{outer_indent}  "));
    let formatted_val = format_value_indented(val, &child_indent)?;
    let key_json = serde_json::to_string(key).context("serializing JSON key failed")?;

    if let Some(existing) = members.iter().rfind(|m| m.key == key) {
        return Ok(format!(
            "{}{formatted_val}{}",
            &obj_src[..existing.val_start],
            &obj_src[existing.val_end..]
        ));
    }

    if let Some(last) = members.last() {
        let mut head = if last.comma.is_some() {
            obj_src[..close_brace].to_owned()
        } else {
            format!(
                "{},{}",
                &obj_src[..last.val_end],
                &obj_src[last.val_end..close_brace]
            )
        };
        let delta = head.len() - close_brace;
        let adj_close = close_brace + delta;
        if let Some(line_start) = line_indent_start(&head, adj_close) {
            head.truncate(line_start);
            return Ok(format!(
                "{head}{child_indent}{key_json}: {formatted_val}\n{outer_indent}{}",
                &obj_src[close_brace..]
            ));
        }
        return Ok(format!(
            "{head}\n{child_indent}{key_json}: {formatted_val}\n{outer_indent}{}",
            &obj_src[close_brace..]
        ));
    }

    let interior = &obj_src[open_brace + 1..close_brace];
    if !has_comment(interior) {
        return Ok(format!(
            "{}{{\n{child_indent}{key_json}: {formatted_val}\n{outer_indent}}}{}",
            &obj_src[..open_brace],
            &obj_src[close_brace + 1..]
        ));
    }
    if let Some(line_start) = line_indent_start(obj_src, close_brace) {
        return Ok(format!(
            "{}{child_indent}{key_json}: {formatted_val}\n{outer_indent}{}",
            &obj_src[..line_start],
            &obj_src[close_brace..]
        ));
    }
    Ok(format!(
        "{}\n{child_indent}{key_json}: {formatted_val}\n{outer_indent}{}",
        &obj_src[..close_brace],
        &obj_src[close_brace..]
    ))
}

fn remove_from_object(obj_src: &str, key: &str) -> Option<String> {
    let toks = lex(obj_src);
    let (open_brace, close_brace, members) = parse_object_members(obj_src, &toks)?;
    let idx = members.iter().position(|m| m.key == key)?;
    let target = &members[idx];

    if members.len() == 1 {
        let interior = &obj_src[open_brace + 1..close_brace];
        let before = &obj_src[open_brace + 1..target.key_start];
        let after_end = target.comma.map_or(target.val_end, |(_, end)| end);
        let after = &obj_src[after_end..close_brace];
        if !has_comment(before) && !has_comment(after) && !has_comment(interior) {
            return Some(format!(
                "{}{{}}{}",
                &obj_src[..open_brace],
                &obj_src[close_brace + 1..]
            ));
        }
        let (del_start, del_end) = member_line_or_token_span(obj_src, target.key_start, after_end);
        return Some(format!("{}{}", &obj_src[..del_start], &obj_src[del_end..]));
    }

    if idx + 1 < members.len() || target.comma.is_some() {
        let end = target.comma.map_or(target.val_end, |(_, c_end)| c_end);
        let (del_start, del_end) = member_line_or_token_span(obj_src, target.key_start, end);
        return Some(format!("{}{}", &obj_src[..del_start], &obj_src[del_end..]));
    }

    // `target` is the last member (idx > 0) and has NO trailing comma, so the
    // preceding member's comma must also be dropped so strict JSON stays valid.
    let prev_comma = members[idx - 1].comma?;
    let between = &obj_src[prev_comma.1..target.key_start];
    if !has_comment(between) {
        return Some(format!(
            "{}{}",
            &obj_src[..prev_comma.0],
            &obj_src[target.val_end..]
        ));
    }
    let (del_start, del_end) = member_line_or_token_span(obj_src, target.key_start, target.val_end);
    Some(format!(
        "{}{}{}",
        &obj_src[..prev_comma.0],
        &obj_src[prev_comma.1..del_start],
        &obj_src[del_end..]
    ))
}

fn member_line_or_token_span(src: &str, start: usize, end: usize) -> (usize, usize) {
    if let Some(line_start) = line_indent_start(src, start) {
        let tail = &src[end..];
        let horiz = tail
            .bytes()
            .take_while(|b| matches!(b, b' ' | b'\t'))
            .count();
        if tail[horiz..].starts_with("\r\n") {
            return (line_start, end + horiz + 2);
        }
        if tail[horiz..].starts_with('\n') {
            return (line_start, end + horiz + 1);
        }
    }
    let trailing_ws = src[end..]
        .bytes()
        .take_while(|b| matches!(b, b' ' | b'\t'))
        .count();
    (start, end + trailing_ws)
}

/// If `pos` is preceded on its line only by spaces/tabs after a `\n`, return
/// the byte offset right after that `\n`.
fn line_indent_start(src: &str, pos: usize) -> Option<usize> {
    let prefix = &src[..pos];
    let nl = prefix.rfind('\n')?;
    let indent = &prefix[nl + 1..];
    indent
        .bytes()
        .all(|b| matches!(b, b' ' | b'\t'))
        .then_some(nl + 1)
}

/// Return the leading horizontal whitespace of `pos`'s line when `pos` is the
/// first non-whitespace token on that line.
fn line_indent(src: &str, pos: usize) -> Option<String> {
    let start = line_indent_start(src, pos)?;
    Some(src[start..pos].to_owned())
}

fn has_comment(segment: &str) -> bool {
    segment.contains("//") || segment.contains("/*")
}

fn format_value_indented(val: &Value, indent: &str) -> anyhow::Result<String> {
    let pretty = serde_json::to_string_pretty(val).context("serializing JSON value failed")?;
    let mut lines = pretty.lines();
    let Some(first) = lines.next() else {
        return Ok(String::new());
    };
    let mut out = first.to_owned();
    for line in lines {
        out.push('\n');
        out.push_str(indent);
        out.push_str(line);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::expect_used,
        reason = "tests assert success of Result-returning JSONC steps"
    )]

    use std::path::Path;

    use serde_json::json;

    use super::{parse_jsonc, remove_nested_server, upsert_nested_server};

    /// SET-09. A key given twice is read as its last value, so an edit of the
    /// first one would not take effect and a removal of one copy would leave
    /// the other in force.
    #[test]
    fn duplicate_keys_are_edited_where_the_parser_reads_them() {
        let entry = json!({ "url": "http://new" });
        let raw = "{\n  \"mcpServers\": {},\n  \"mcpServers\": { \"other\": {} }\n}\n";
        let out = upsert_nested_server(
            raw,
            Path::new("c.json"),
            "root",
            "mcpServers",
            "hippius-mem",
            &entry,
        )
        .expect("upsert");
        let parsed = parse_jsonc(&out).expect("valid");
        assert_eq!(parsed["mcpServers"]["hippius-mem"], entry, "{out}");
        assert!(parsed["mcpServers"]["other"].is_object(), "{out}");

        let raw = "{ \"mcpServers\": { \"hippius-mem\": { \"url\": \"a\" }, \"hippius-mem\": { \"url\": \"b\" }, \"x\": 1 } }\n";
        let out = upsert_nested_server(
            raw,
            Path::new("c.json"),
            "root",
            "mcpServers",
            "hippius-mem",
            &entry,
        )
        .expect("upsert");
        assert_eq!(
            parse_jsonc(&out).expect("valid")["mcpServers"]["hippius-mem"],
            entry,
            "{out}"
        );

        let removed = remove_nested_server(raw, "mcpServers", "hippius-mem").expect("removed");
        let parsed = parse_jsonc(&removed).expect("valid");
        assert!(
            parsed["mcpServers"].get("hippius-mem").is_none(),
            "{removed}"
        );
        assert_eq!(parsed["mcpServers"]["x"], 1);

        // Review 9d: a duplicated top-level `mcpServers` object the parser
        // ignores loses our entry (and its token) too.
        let two = "{\n  \"mcpServers\": {\"hippius-mem\": {\"headers\": {\"Authorization\": \"Bearer OLD\"}}},\n  \"mcpServers\": {\"hippius-mem\": {\"url\": \"u\"}, \"x\": 1}\n}\n";
        let removed = remove_nested_server(two, "mcpServers", "hippius-mem").expect("removed");
        assert!(
            !removed.contains("hippius-mem") && !removed.contains("Bearer"),
            "{removed}"
        );
        assert_eq!(parse_jsonc(&removed).expect("valid")["mcpServers"]["x"], 1);
        assert!(remove_nested_server(&removed, "mcpServers", "hippius-mem").is_none());
    }

    #[test]
    fn parses_zed_default_settings_with_comments_and_trailing_commas() {
        let zed_default = "// Zed settings\n{\n  // Theme\n  \"theme\": \"One Dark\",\n}\n";
        let val = parse_jsonc(zed_default).expect("valid JSONC");
        assert_eq!(val["theme"], "One Dark");
    }

    #[test]
    fn respects_comment_tokens_escapes_and_commas_inside_string_literals() {
        let tricky = r#"{
            /* block comment with "quotes" and , */
            "url": "https://example.com//not-a-comment/*still-string*/",
            "escaped": "quote: \" backslash: \\ // not comment, ",
            "arr": [1, 2,], // trailing array comma
        }"#;
        let val = parse_jsonc(tricky).expect("valid JSONC");
        assert_eq!(
            val["url"],
            "https://example.com//not-a-comment/*still-string*/"
        );
        assert_eq!(val["escaped"], "quote: \" backslash: \\ // not comment, ");
        assert_eq!(val["arr"], json!([1, 2]));
    }

    #[test]
    fn rejects_unterminated_block_comment_and_invalid_syntax() {
        assert!(parse_jsonc("{ /* unclosed ").is_err());
        assert!(parse_jsonc("{ not json }").is_err());
    }

    #[test]
    fn preserves_zed_comments_and_formatting_across_install_and_uninstall() {
        let zed_default =
            "// Zed settings\n{\n  // Theme — dark 🌙\n  \"theme\": \"One Dark\",\n}\n";
        let entry = json!({
            "command": "/opt/hippius-mem",
            "args": [],
            "env": { "HIPPIUS_MEM_CONFIG": "/cfg/hippius-mem.toml" },
        });
        let installed = upsert_nested_server(
            zed_default,
            Path::new("settings.json"),
            "Zed settings",
            "context_servers",
            "hippius-mem",
            &entry,
        )
        .expect("upsert");

        assert!(
            installed.starts_with(
                "// Zed settings\n{\n  // Theme — dark 🌙\n  \"theme\": \"One Dark\",\n"
            ),
            "comments and user settings must survive verbatim: {installed}"
        );
        let rerun = upsert_nested_server(
            &installed,
            Path::new("settings.json"),
            "Zed settings",
            "context_servers",
            "hippius-mem",
            &entry,
        )
        .expect("idempotent re-run");
        assert_eq!(installed, rerun, "re-run must be byte-identical");

        let parsed = parse_jsonc(&installed).expect("valid JSONC");
        assert_eq!(parsed["theme"], "One Dark");
        assert_eq!(
            parsed["context_servers"]["hippius-mem"]["command"],
            "/opt/hippius-mem"
        );

        let removed = remove_nested_server(&installed, "context_servers", "hippius-mem")
            .expect("entry present");
        assert!(removed.contains("// Zed settings"));
        assert!(removed.contains("// Theme — dark 🌙"));
        let after = parse_jsonc(&removed).expect("valid JSONC after remove");
        assert_eq!(after["theme"], "One Dark");
        assert!(after["context_servers"].get("hippius-mem").is_none());
        assert!(
            remove_nested_server(&removed, "context_servers", "hippius-mem").is_none(),
            "second remove is a no-op"
        );
    }

    #[test]
    fn inserts_comma_before_inline_comment_when_last_member_had_no_comma() {
        let src = "{\n  \"theme\": \"One Dark\" // inline note\n}\n";
        let entry = json!({ "command": "hm" });
        let out = upsert_nested_server(
            src,
            Path::new("settings.json"),
            "Zed settings",
            "context_servers",
            "hippius-mem",
            &entry,
        )
        .expect("upsert");
        assert!(
            out.contains("\"theme\": \"One Dark\", // inline note"),
            "comma must precede inline comment: {out}"
        );
        let parsed = parse_jsonc(&out).expect("valid JSONC");
        assert_eq!(parsed["theme"], "One Dark");
        assert_eq!(parsed["context_servers"]["hippius-mem"]["command"], "hm");
    }

    #[test]
    fn preserves_comments_on_sibling_servers_during_upsert_and_remove() {
        let src = "{\n  \"servers\": {\n    // GitHub MCP\n    \"github\": { \"type\": \"stdio\", \"command\": \"gh\" }\n  }\n}\n";
        let entry = json!({ "type": "stdio", "command": "/opt/hippius-mem" });
        let installed = upsert_nested_server(
            src,
            Path::new("mcp.json"),
            "VS Code MCP config",
            "servers",
            "hippius-mem",
            &entry,
        )
        .expect("upsert");
        assert!(installed.contains("// GitHub MCP"));
        let removed = remove_nested_server(&installed, "servers", "hippius-mem").expect("remove");
        assert!(removed.contains("// GitHub MCP"));
        let strict: serde_json::Value =
            serde_json::from_str(&super::strip_comments(&removed)).expect("strict JSON commas");
        assert_eq!(strict["servers"]["github"]["command"], "gh");
        assert!(strict["servers"].get("hippius-mem").is_none());
    }
}
