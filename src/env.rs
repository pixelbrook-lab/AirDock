//! 环境变量读取：优先 `AIRDOCK_<NAME>`，依次向下兼容 `ALTKEEPER_<NAME>` 与 `ALTREFRESH_<NAME>`。
//! 空字符串视作未设置。

/// 读取 `AIRDOCK_<name>`，若缺失或为空则依次回退 `ALTKEEPER_<name>` 与 `ALTREFRESH_<name>`。
pub fn var(name: &str) -> Option<String> {
    pick_many([
        std::env::var(format!("AIRDOCK_{name}")).ok(),
        std::env::var(format!("ALTKEEPER_{name}")).ok(),
        std::env::var(format!("ALTREFRESH_{name}")).ok(),
    ])
}

/// 只要任一兼容前缀下存在该环境变量（即便值为空）即返回 true。
pub fn is_set(name: &str) -> bool {
    std::env::var_os(format!("AIRDOCK_{name}")).is_some()
        || std::env::var_os(format!("ALTKEEPER_{name}")).is_some()
        || std::env::var_os(format!("ALTREFRESH_{name}")).is_some()
}

fn pick_many<const N: usize>(candidates: [Option<String>; N]) -> Option<String> {
    candidates.into_iter().flatten().find(|v| !v.is_empty())
}

#[cfg(test)]
mod tests {
    use super::pick_many;

    fn s(v: &str) -> Option<String> {
        Some(v.to_string())
    }

    #[test]
    fn airdock_prefix_wins() {
        assert_eq!(pick_many([s("new"), s("mid"), s("old")]), s("new"));
    }

    #[test]
    fn legacy_prefixes_fallback_in_order() {
        assert_eq!(pick_many([None, s("mid"), s("old")]), s("mid"));
        assert_eq!(pick_many([None, None, s("old")]), s("old"));
    }

    #[test]
    fn empty_value_counts_as_unset() {
        assert_eq!(pick_many([s(""), s("mid"), s("old")]), s("mid"));
        assert_eq!(pick_many([s(""), s(""), s("old")]), s("old"));
        assert_eq!(pick_many([s(""), s(""), s("")]), None);
        assert_eq!(pick_many([None, None, None]), None);
    }
}
