// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! The character rules for text a person reads about a recipe job, in one
//! place. The daemon applies them to what a runner sends (a catalog, a
//! display, a run report) and the runner applies the same functions to its
//! own configuration and results first, so the daemon never has to refuse a
//! whole upload or a finished run over a character.
//!
//! The approve page keeps a copy of the two rules in its own script
//! (`assets/approve.html`, `recipeUnseen` and `PLAIN_ASCII`); a test holds
//! the copy to these functions.

/// True for a character a reader may not see, may take for a space, or
/// that changes how its neighbors are laid out: every control character,
/// every white-space character but the plain space (which takes in the
/// space separators and the line and paragraph separators), the Unicode
/// format characters (category Cf, listed by range), the combining
/// grapheme joiner, and the letters that render blank.
pub fn unseen(c: char) -> bool {
    c.is_control()
        || (c.is_whitespace() && c != ' ')
        || matches!(c,
            '\u{ad}' | '\u{34f}' | '\u{600}'..='\u{605}' | '\u{61c}' | '\u{6dd}' | '\u{70f}'
            | '\u{890}'..='\u{891}' | '\u{8e2}' | '\u{115f}'..='\u{1160}' | '\u{17b4}'..='\u{17b5}'
            | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}'
            | '\u{feff}' | '\u{ffa0}' | '\u{fff9}'..='\u{fffb}' | '\u{110bd}' | '\u{110cd}'
            | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}'
            | '\u{e0000}'..='\u{e0fff}')
}

/// True for one line of text a person can read safely: nothing [`unseen`],
/// and at most `max` characters. Empty is allowed. The rule for a recipe's
/// description, a catalog's texts and a run report's field values. The
/// Terraform display keeps its own rules.
pub fn readable(text: &str, max: usize) -> bool {
    text.chars().count() <= max && !text.chars().any(unseen)
}

/// True for text of printable ASCII only (U+0020 to U+007E), at most `max`
/// bytes. The rule for what the approver reads and nothing can clean up or
/// tie to a digest character by character: a recipe's arguments and its
/// secret names. An allowed set, not a list of what to refuse, so no
/// look-alike or invisible character can be missing from it.
pub fn plain_ascii(text: &str, max: usize) -> bool {
    text.len() <= max && text.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

/// `text` with every [`unseen`] character replaced by `?`, so that text
/// from another program can go on a terminal line or into an agent's
/// context without moving the cursor, hiding or reordering what is beside
/// it, or starting a new line.
pub fn printable(text: &str) -> String {
    text.chars()
        .map(|c| if unseen(c) { '?' } else { c })
        .collect()
}

/// The most Terraform error texts a failed plan carries. Shared by the
/// runner, which cuts to it, and the daemon, which refuses more.
pub const MAX_FAILURE_ERRORS: usize = 8;
/// The most characters in one such text, the closing `...` of a cut one
/// included.
pub const MAX_FAILURE_ERROR_CHARS: usize = 400;

/// Cleans one Terraform error text for an agent: every run of white space
/// (newlines and tabs too) becomes one space, every character outside
/// printable ASCII becomes `?`, the ends are trimmed, and a text over
/// [`MAX_FAILURE_ERROR_CHARS`] is cut to end in `...` within that limit.
/// What it returns always satisfies `plain_ascii(text, MAX_FAILURE_ERROR_CHARS)`
/// (and may be empty).
pub fn clean_error(text: &str) -> String {
    let spaced = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut out: String = spaced
        .chars()
        .map(|c| if (' '..='~').contains(&c) { c } else { '?' })
        .collect();
    if out.len() > MAX_FAILURE_ERROR_CHARS {
        out.truncate(MAX_FAILURE_ERROR_CHARS - 3);
        out = out.trim_end().to_string();
        out.push_str("...");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_error_flattens_replaces_and_cuts() {
        assert_eq!(clean_error("  a\n\tb \r\n c  "), "a b c");
        assert_eq!(
            clean_error("a\u{a0}b"),
            "a b",
            "no-break space is white space"
        );
        assert_eq!(clean_error("x\u{202e}y\u{e9}z\0"), "x?y?z?");
        assert_eq!(clean_error(" \n "), "");
        let long = "a".repeat(2000);
        let cut = clean_error(&long);
        assert_eq!(cut.len(), MAX_FAILURE_ERROR_CHARS);
        assert!(cut.ends_with("..."));
        assert_eq!(clean_error(&"a".repeat(400)).len(), 400);
        assert!(!clean_error(&"a".repeat(400)).ends_with("..."));
        assert!(plain_ascii(&cut, MAX_FAILURE_ERROR_CHARS));
    }

    #[test]
    fn readable_refuses_what_a_reader_cannot_see() {
        assert!(readable("Delete one DNS record", 200));
        assert!(
            readable("Enregistrement supprim\u{e9}", 200),
            "letters pass"
        );
        assert!(readable("", 0));
        assert!(!readable("ab", 1), "too long");
        for c in [
            '\n',
            '\t',
            '\0',
            '\u{7f}',
            '\u{85}',
            '\u{a0}',
            '\u{ad}',
            '\u{200b}',
            '\u{202e}',
            '\u{2028}',
            '\u{2060}',
            '\u{3000}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{e0001}',
        ] {
            assert!(unseen(c), "{:x}", c as u32);
            assert!(!readable(&format!("a{c}b"), 200), "{:x}", c as u32);
        }
        assert!(!unseen(' '));
    }

    #[test]
    fn plain_ascii_is_an_allowed_set() {
        assert!(plain_ascii("--name web-01 ~", 64));
        assert!(plain_ascii("", 0));
        assert!(!plain_ascii("abc", 2), "too long, in bytes");
        for bad in [
            "a\tb",
            "a\nb",
            "caf\u{e9}",
            "a\u{a0}b",
            "a\u{7f}b",
            "\u{202e}",
        ] {
            assert!(!plain_ascii(bad, 64), "{bad:?}");
        }
    }
}
