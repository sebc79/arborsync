use std::collections::HashSet;

use crate::path::{CanonicalPath, normalize_nfc, strip_central};

pub const DEFAULT_IGNORES: &[&str] = &[".DS_Store", "._*", "*.swp", "*.swx", "*~", ".~lock.*"];

#[derive(Debug, Clone, PartialEq, Eq)]
struct Rule {
    anchored: bool,
    dir_only: bool,
    has_globstar: bool,
    segs: Vec<String>,
}

impl Rule {
    fn parse(raw: &str) -> Option<Self> {
        if raw.trim().is_empty() { return None; }
        let dir_only = raw.ends_with('/');
        let s = if dir_only { raw.trim_end_matches('/') } else { raw };
        let anchored = s.starts_with('/');
        let s = if anchored { s.trim_start_matches('/') } else { s };
        let segs: Vec<String> = s.split('/').filter(|p| !p.is_empty()).map(|p| normalize_nfc(p).into_owned()).collect();
        if segs.is_empty() { return None; }
        let has_globstar = segs.iter().any(|p| p == "**");
        Some(Self { anchored, dir_only, has_globstar, segs })
    }

    fn matches(&self, parts: &[&str], is_dir: bool) -> bool {
        let max_end = if self.dir_only && !is_dir { parts.len().saturating_sub(1) } else { parts.len() };
        if max_end == 0 { return false; }
        let starts = if self.anchored { 0..1 } else { 0..max_end };
        for start in starts {
            if !self.has_globstar {
                let end = start + self.segs.len();
                if end <= max_end && self.segs.iter().zip(&parts[start..end]).all(|(p, s)| glob_seg(p, s)) {
                    return true;
                }
            } else if ((start + 1)..=max_end).any(|end| match_segs(&self.segs, &parts[start..end])) {
                return true;
            }
        }
        false
    }
}

fn glob_seg(mut pat: &str, mut text: &str) -> bool {
    let mut star: Option<(&str, &str)> = None;
    loop {
        match (pat.chars().next(), text.chars().next()) {
            (Some('*'), _) => { pat = &pat[1..]; star = Some((pat, text)); }
            (Some('?'), Some(c)) => { pat = &pat[1..]; text = &text[c.len_utf8()..]; }
            (Some(p), Some(t)) if p == t => { pat = &pat[p.len_utf8()..]; text = &text[t.len_utf8()..]; }
            (None, None) => return true,
            _ => match star {
                Some((sp, st)) => {
                    let Some(c) = st.chars().next() else { return false };
                    let next_st = &st[c.len_utf8()..];
                    (star, pat, text) = (Some((sp, next_st)), sp, next_st);
                }
                None => return false,
            },
        }
    }
}

fn match_segs(pat: &[String], segs: &[&str]) -> bool {
    let (mut pi, mut si, mut star) = (0, 0, None);
    while si < segs.len() || pi < pat.len() {
        if pat.get(pi).is_some_and(|p| p == "**") {
            pi += 1;
            star = Some((pi, si));
        } else if let (Some(p), Some(s)) = (pat.get(pi), segs.get(si)) {
            if glob_seg(p, s) { (pi, si) = (pi + 1, si + 1); continue; }
            match star { Some((sp, ss)) if ss < segs.len() => { (pi, si) = (sp, ss + 1); star = Some((sp, si)); } _ => return false }
        } else {
            match star { Some((sp, ss)) if ss < segs.len() => { (pi, si) = (sp, ss + 1); star = Some((sp, si)); } _ => return false }
        }
    }
    true
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IgnoreRules {
    rules: Vec<Rule>,
}

impl IgnoreRules {
    pub fn compile(patterns: &[String]) -> Self {
        Self { rules: patterns.iter().filter_map(|p| Rule::parse(p)).collect() }
    }

    pub fn defaults() -> Self {
        Self { rules: DEFAULT_IGNORES.iter().filter_map(|p| Rule::parse(p)).collect() }
    }

    pub fn is_empty(&self) -> bool { self.rules.is_empty() }

    pub fn is_ignored(&self, rel_path: &CanonicalPath, is_dir: bool) -> bool {
        if self.rules.is_empty() || rel_path.as_str() == "/" { return false; }
        let parts: Vec<&str> = rel_path.as_str()[1..].split('/').collect();
        self.rules.iter().any(|r| r.matches(&parts, is_dir))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CombinedIgnores {
    central: IgnoreRules,
    local: IgnoreRules,
    checkout_prefix: CanonicalPath,
}

impl CombinedIgnores {
    pub fn for_central(central: IgnoreRules) -> Self {
        Self::new(central, IgnoreRules::default(), CanonicalPath::root())
    }

    pub fn new(central: IgnoreRules, local: IgnoreRules, checkout_prefix: CanonicalPath) -> Self {
        Self { central, local, checkout_prefix }
    }

    pub fn set_central(&mut self, central: IgnoreRules) { self.central = central; }
    pub fn set_local(&mut self, local: IgnoreRules) { self.local = local; }

    pub fn is_ignored(&self, path: &CanonicalPath, is_dir: bool) -> bool {
        self.central.is_ignored(path, is_dir)
            || (!self.local.is_empty()
                && strip_central(&self.checkout_prefix, path).is_ok_and(|rel| self.local.is_ignored(&rel, is_dir)))
    }

    pub fn ignored_roots(
        &self,
        skip_root: &CanonicalPath,
        items: impl IntoIterator<Item = (CanonicalPath, bool)>,
    ) -> Vec<(CanonicalPath, bool)> {
        let (mut dirs, mut seen, mut out) = (HashSet::new(), HashSet::new(), Vec::new());
        for (p, is_dir) in items {
            if &p == skip_root || !self.is_ignored(&p, is_dir) || !seen.insert(p.clone()) { continue; }
            if p.ancestors().any(|a| dirs.contains(&a)) { continue; }
            if is_dir { dirs.insert(p.clone()); }
            out.push((p, is_dir));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(raw: &str) -> CanonicalPath {
        CanonicalPath::parse(raw).unwrap()
    }

    fn rules(pats: &[&str]) -> IgnoreRules {
        let v: Vec<String> = pats.iter().map(|s| (*s).into()).collect();
        IgnoreRules::compile(&v)
    }

    #[test]
    fn default_ignores_match_os_and_editor_junk() {
        let r = IgnoreRules::defaults();
        for path in [
            "/.DS_Store",
            "/a/b/.DS_Store",
            "/._foo",
            "/dir/._bar.txt",
            "/notes.swp",
            "/a/.notes.swx",
            "/backup~",
            "/docs/.~lock.doc.odt#",
        ] {
            assert!(r.is_ignored(&p(path), false), "should ignore {path}");
        }
        for path in ["/", "/src/main.rs", "/DS_Store", "/foo.swap", "/_foo", "/lock.txt"] {
            assert!(!r.is_ignored(&p(path), false), "should NOT ignore {path}");
        }
    }

    #[test]
    fn glob_wildcards_star_question_and_globstar() {
        let r = rules(&["*.log", "foo?.txt", "a/**/b", "**/cache", "sub/dir", "!literal"]);
        assert!(r.is_ignored(&p("/app.log"), false));
        assert!(r.is_ignored(&p("/x/y/app.log"), false));
        assert!(r.is_ignored(&p("/foo1.txt"), false));
        assert!(r.is_ignored(&p("/fooé.txt"), false));
        assert!(!r.is_ignored(&p("/foo.txt"), false));
        assert!(!r.is_ignored(&p("/foo12.txt"), false));

        // ** matches 0+ whole path segments
        assert!(r.is_ignored(&p("/a/b"), false));
        assert!(r.is_ignored(&p("/a/x/y/b"), false));
        assert!(r.is_ignored(&p("/z/a/x/b/leaf.txt"), false));
        assert!(!r.is_ignored(&p("/a/x/c"), false));
        assert!(r.is_ignored(&p("/cache"), false));
        assert!(r.is_ignored(&p("/x/y/cache/item"), false));

        // Multi-segment unanchored subpath
        assert!(r.is_ignored(&p("/sub/dir"), false));
        assert!(r.is_ignored(&p("/x/sub/dir/file"), false));
        assert!(!r.is_ignored(&p("/sub/other/dir"), false));

        // Negation is not supported: '!' is literal
        assert!(r.is_ignored(&p("/!literal"), false));
        assert!(!r.is_ignored(&p("/literal"), false));
    }

    #[test]
    fn dir_only_and_anchored_rules() {
        let r = rules(&["node_modules/", "/build/", "/Cargo.lock", "", "  ", "/"]);
        // node_modules/ matches dirs & descendants, NOT a regular file named node_modules
        assert!(r.is_ignored(&p("/node_modules"), true));
        assert!(!r.is_ignored(&p("/node_modules"), false));
        assert!(r.is_ignored(&p("/app/node_modules"), true));
        assert!(!r.is_ignored(&p("/app/node_modules"), false));
        assert!(r.is_ignored(&p("/app/node_modules/pkg/index.js"), false));

        // /build/ is anchored at root AND dir_only
        assert!(r.is_ignored(&p("/build"), true));
        assert!(!r.is_ignored(&p("/build"), false));
        assert!(r.is_ignored(&p("/build/out.o"), false));
        assert!(!r.is_ignored(&p("/src/build"), true));
        assert!(!r.is_ignored(&p("/src/build/out.o"), false));

        // /Cargo.lock is anchored at root
        assert!(r.is_ignored(&p("/Cargo.lock"), false));
        assert!(!r.is_ignored(&p("/sub/Cargo.lock"), false));
        assert!(!r.is_ignored(&p("/"), true));
    }

    #[test]
    fn combined_ignores_anchors_master_at_central_and_local_at_checkout() {
        let combined = CombinedIgnores::new(
            rules(&["/src/dist/", "*.tmp"]),
            rules(&["/local-only/", "scratch/"]),
            p("/src"),
        );
        // Master anchored at central_root
        assert!(combined.is_ignored(&p("/src/dist"), true));
        assert!(combined.is_ignored(&p("/src/dist/app.js"), false));
        assert!(!combined.is_ignored(&p("/src/nested/dist"), true));
        assert!(combined.is_ignored(&p("/src/a.tmp"), false));

        // Local anchored at checkout root /src
        assert!(combined.is_ignored(&p("/src/local-only"), true));
        assert!(combined.is_ignored(&p("/src/local-only/data.bin"), false));
        assert!(!combined.is_ignored(&p("/src/nested/local-only"), true));
        assert!(combined.is_ignored(&p("/src/nested/scratch"), true));
        assert!(combined.is_ignored(&p("/src/nested/scratch/f"), false));
        assert!(!combined.is_ignored(&p("/src/keep.rs"), false));
    }
}
