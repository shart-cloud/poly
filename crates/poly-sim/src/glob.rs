//! Iterative `*` / `?` wildcard matcher shared by the AWS and Azure evaluators.

/// Which wildcard metacharacters a pattern language supports.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Wildcards {
    /// `*` (any run) and `?` (any single character), as in IAM `StringLike` / `Action`.
    StarAndQuestion,
    /// `*` only, as in Azure Policy `like`.
    StarOnly,
}

/// Match `text` against `pattern` in linear-ish time with single-star backtracking.
pub(crate) fn wildcard_match(
    pattern: &str,
    text: &str,
    wildcards: Wildcards,
    ignore_case: bool,
) -> bool {
    let p: Vec<char> = fold(pattern, ignore_case);
    let t: Vec<char> = fold(text, ignore_case);
    let question_is_wild = wildcards == Wildcards::StarAndQuestion;

    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == t[ti] || (question_is_wild && p[pi] == '?')) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some((pi, ti));
            pi += 1;
        } else if let Some((star_pi, star_ti)) = star {
            pi = star_pi + 1;
            ti = star_ti + 1;
            star = Some((star_pi, star_ti + 1));
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn fold(s: &str, ignore_case: bool) -> Vec<char> {
    if ignore_case {
        s.chars().flat_map(char::to_lowercase).collect()
    } else {
        s.chars().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const IAM: Wildcards = Wildcards::StarAndQuestion;

    #[test]
    fn matches_iam_wildcards() {
        assert!(wildcard_match("s3:*", "s3:GetObject", IAM, false));
        assert!(wildcard_match("ec2:Run*", "ec2:RunInstances", IAM, false));
        assert!(wildcard_match(
            "ec2:?unInstances",
            "ec2:RunInstances",
            IAM,
            false
        ));
        assert!(wildcard_match("*", "", IAM, false));
        assert!(wildcard_match("a*b*c", "aXXbYYc", IAM, false));
        assert!(!wildcard_match("a*b*c", "aXXbYY", IAM, false));
        assert!(!wildcard_match("s3:*", "S3:GetObject", IAM, false));
        assert!(wildcard_match("s3:*", "S3:GetObject", IAM, true));
    }

    #[test]
    fn star_only_treats_question_literally() {
        assert!(!wildcard_match("a?c", "abc", Wildcards::StarOnly, false));
        assert!(wildcard_match("a?c", "a?c", Wildcards::StarOnly, false));
        assert!(wildcard_match(
            "Microsoft.*",
            "microsoft.storage",
            Wildcards::StarOnly,
            true
        ));
    }
}
