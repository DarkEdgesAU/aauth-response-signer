//! The part of RFC 8941 structured fields the chain headers use (dictionaries whose members are an item or an inner list, with
//! parameters). Mirrors `parseDictionary` in the reference implementation.
#[derive(Debug, Clone, PartialEq)]
pub enum Bare {
    Str(String),
    Token(String),
    Int(i64),
    /// Base64 text between colons.
    Bytes(String),
    Bool(bool),
}

pub type Params = Vec<(String, Bare)>;

#[derive(Debug, Clone)]
pub struct Item {
    pub value: Bare,
    pub params: Params,
}

#[derive(Debug, Clone)]
pub struct Member {
    pub label: String,
    /// The member's text after `label=`, parameters included, exactly as received.
    pub raw: String,
    pub items: Vec<Item>,
    pub params: Params,
}

pub fn param<'a>(params: &'a Params, name: &str) -> Option<&'a Bare> { params.iter().find(|(k, _)| k == name).map(|(_, v)| v) }

struct Parser<'a> {
    text: &'a str,
    at: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> { self.text.as_bytes().get(self.at).copied() }
    fn skip(&mut self) { while matches!(self.peek(), Some(b' ' | b'\t')) { self.at += 1; } }
    fn take_while(&mut self, first: impl Fn(u8) -> bool, rest: impl Fn(u8) -> bool) -> Option<&'a str> {
        let start = self.at;
        match self.peek() { Some(c) if first(c) => self.at += 1, _ => return None }
        while matches!(self.peek(), Some(c) if rest(c)) { self.at += 1; }
        Some(&self.text[start..self.at])
    }
    fn bare(&mut self) -> Result<Bare, String> {
        match self.peek() {
            Some(b'"') => {
                self.at += 1;
                let mut out = String::new();
                loop {
                    let rest = &self.text[self.at..];
                    let mut chars = rest.chars();
                    match chars.next() {
                        None => return Err("unterminated string".into()),
                        Some('"') => { self.at += 1; return Ok(Bare::Str(out)); }
                        Some('\\') => { self.at += 1; match self.text[self.at..].chars().next() { Some(c) => { out.push(c); self.at += c.len_utf8(); } None => return Err("unterminated string".into()) } }
                        Some(c) => { out.push(c); self.at += c.len_utf8(); }
                    }
                }
            }
            Some(b':') => {
                let end = self.text[self.at + 1..].find(':').ok_or("unterminated byte sequence")?;
                let value = self.text[self.at + 1..self.at + 1 + end].to_string();
                self.at += end + 2;
                Ok(Bare::Bytes(value))
            }
            Some(c) if c == b'-' || c.is_ascii_digit() => {
                let start = self.at;
                self.at += 1;
                while matches!(self.peek(), Some(d) if d.is_ascii_digit()) { self.at += 1; }
                self.text[start..self.at].parse().map(Bare::Int).map_err(|_| "a number".to_string())
            }
            Some(_) => self
                .take_while(|c| c.is_ascii_alphabetic() || c == b'*', |c| c.is_ascii_alphanumeric() || b":/!#$%&'*+-.^_`|~".contains(&c))
                .map(|t| Bare::Token(t.to_string()))
                .ok_or_else(|| format!("unexpected character at {}", self.at)),
            None => Err("unexpected end".into()),
        }
    }
    fn key(&mut self) -> Option<&'a str> {
        self.take_while(|c| c.is_ascii_lowercase() || c == b'*', |c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"_-.*".contains(&c))
    }
    fn params(&mut self) -> Result<Params, String> {
        let mut out = Vec::new();
        while self.peek() == Some(b';') {
            self.at += 1;
            let key = self.key().ok_or("parameter name")?.to_string();
            if self.peek() == Some(b'=') { self.at += 1; out.push((key, self.bare()?)); } else { out.push((key, Bare::Bool(true))); }
        }
        Ok(out)
    }
    fn item(&mut self) -> Result<Item, String> {
        let value = self.bare()?;
        Ok(Item { value, params: self.params()? })
    }
}

pub fn parse_dictionary(text: &str) -> Result<Vec<Member>, String> {
    let mut p = Parser { text, at: 0 };
    let mut members: Vec<Member> = Vec::new();
    p.skip();
    while p.at < text.len() {
        let label = p.key().ok_or_else(|| format!("member name at {}", p.at))?.to_string();
        if p.peek() != Some(b'=') { return Err("a member without a value".into()); }
        p.at += 1;
        let start = p.at;
        let (items, params) = if p.peek() == Some(b'(') {
            p.at += 1;
            let mut items = Vec::new();
            p.skip();
            while p.peek() != Some(b')') {
                if p.at >= text.len() { return Err("unterminated inner list".into()); }
                items.push(p.item()?);
                p.skip();
            }
            p.at += 1;
            (items, p.params()?)
        } else {
            (vec![p.item()?], Vec::new())
        };
        if members.iter().any(|m| m.label == label) { return Err(format!("label {label} appears twice")); }
        members.push(Member { label, raw: text[start..p.at].to_string(), items, params });
        p.skip();
        if p.at < text.len() {
            if p.peek() != Some(b',') { return Err(format!("expected a comma at {}", p.at)); }
            p.at += 1;
            p.skip();
        }
    }
    Ok(members)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_inner_lists_parameters_and_keeps_raw_text() {
        let members = parse_dictionary(r#"a=("@status" "signature";key="x";req);created=5;keyid="k", b=:AAAA:, c="d";mod=redact"#).unwrap();
        assert_eq!(members.len(), 3);
        assert_eq!(members[0].items.len(), 2);
        assert_eq!(param(&members[0].params, "created"), Some(&Bare::Int(5)));
        assert_eq!(param(&members[0].items[1].params, "key"), Some(&Bare::Str("x".into())));
        assert_eq!(members[1].items[0].value, Bare::Bytes("AAAA".into()));
        assert_eq!(members[2].raw, r#""d";mod=redact"#);
        assert_eq!(param(&members[2].items[0].params, "mod"), Some(&Bare::Token("redact".into())));
    }

    #[test]
    fn refuses_what_it_cannot_read() {
        for bad in ["a", "a=(\"x\"", "a=1, a=2", "a=\"x", "a=:AA", "a=1 b=2"] {
            assert!(parse_dictionary(bad).is_err(), "{bad}");
        }
    }
}
