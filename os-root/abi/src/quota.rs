//! 依開機偵測實體記憶體（`usable_ram_mib`）自動伸縮之動態 OOM 防護配額。
//! 所有上限僅作防 OOM 護欄，底層資料結構一律採用 `alloc` 動態配置（零靜態佔位）。

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DynamicQuotaBudget {
    pub usable_ram_mib: u32,
    pub terminal_scrollback_lines: usize,
    pub terminal_line_max_bytes: usize,
    pub terminal_input_max_bytes: usize,
    pub terminal_history_entries: usize,
    pub clipboard_max_bytes: usize,
    pub file_preview_max_bytes: usize,
    pub help_doc_max_bytes: usize,
}

impl DynamicQuotaBudget {
    /// 依據實體可用記憶體計算安全上限：
    /// - <= 64 MiB（嵌入式 / 低配舊機）：緊湊但充裕
    /// - 65..=512 MiB（標準桌面 / QEMU 預設）：中大型動態視窗
    /// - > 512 MiB（現代桌面 / 伺服器）：高容量多工緩衝
    pub const fn for_ram_mib(usable_ram_mib: u32) -> Self {
        if usable_ram_mib <= 64 {
            Self {
                usable_ram_mib,
                terminal_scrollback_lines: 512,
                terminal_line_max_bytes: 8 * 1024,
                terminal_input_max_bytes: 32 * 1024,
                terminal_history_entries: 64,
                clipboard_max_bytes: 32 * 1024,
                file_preview_max_bytes: 32 * 1024,
                help_doc_max_bytes: 32 * 1024,
            }
        } else if usable_ram_mib <= 512 {
            Self {
                usable_ram_mib,
                terminal_scrollback_lines: 2048,
                terminal_line_max_bytes: 16 * 1024,
                terminal_input_max_bytes: 64 * 1024,
                terminal_history_entries: 256,
                clipboard_max_bytes: 256 * 1024,
                file_preview_max_bytes: 256 * 1024,
                help_doc_max_bytes: 128 * 1024,
            }
        } else {
            Self {
                usable_ram_mib,
                terminal_scrollback_lines: 8192,
                terminal_line_max_bytes: 64 * 1024,
                terminal_input_max_bytes: 256 * 1024,
                terminal_history_entries: 1024,
                clipboard_max_bytes: 2 * 1024 * 1024,
                file_preview_max_bytes: 1024 * 1024,
                help_doc_max_bytes: 512 * 1024,
            }
        }
    }
}

impl Default for DynamicQuotaBudget {
    fn default() -> Self {
        Self::for_ram_mib(512)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_step27a1_dynamic_quota_budget_scales_with_ram() {
        let low = DynamicQuotaBudget::for_ram_mib(32);
        let mid = DynamicQuotaBudget::for_ram_mib(256);
        let high = DynamicQuotaBudget::for_ram_mib(4096);

        assert!(low.terminal_scrollback_lines < mid.terminal_scrollback_lines);
        assert!(mid.terminal_scrollback_lines < high.terminal_scrollback_lines);
        assert!(low.clipboard_max_bytes < mid.clipboard_max_bytes);
        assert!(mid.clipboard_max_bytes < high.clipboard_max_bytes);
        assert!(low.terminal_input_max_bytes >= 32 * 1024);
        assert!(high.file_preview_max_bytes >= 1024 * 1024);
    }
}
