// services/desktop-shell/src/jelly_bank.rs
#![forbid(unsafe_code)]

use alloc::vec::Vec;
use services_compositor::{jelly_outer_bounds, DirtyRegionSet, JellyParams, JellySlot, Rect};

pub const JELLY_SLOT_COUNT: usize = 30;

/// 全系統支援滑鼠懸浮放大與邊緣磁吸果凍拉扯之互動按鈕槽位識別碼
#[repr(usize)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum JellyBtnId {
    StartButton = 0,
    MenuBarIme = 1,
    TaskbarApp0 = 2,
    TaskbarApp1 = 3,
    TaskbarApp2 = 4,
    TaskbarApp3 = 5,
    DesktopIcon0 = 6,
    DesktopIcon1 = 7,
    DesktopIcon2 = 8,
    DesktopIcon3 = 9,
    WinMinimize = 10,
    WinMaximize = 11,
    WinClose = 12,
    SettingsLang = 13,
    SettingsDialect = 14,
    SettingsIme = 15,
    SettingsVfxAnim = 16,
    SettingsVfxGlass = 17,
    SettingsVfxJelly = 18,
    SettingsVfxShadow = 19,
    StartTabApps = 20,
    StartTabWidgets = 21,
    StartAppItem0 = 22,
    StartAppItem1 = 23,
    StartAppItem2 = 24,
    StartAppItem3 = 25,
    TaskbarApp4 = 26,
    TaskbarApp5 = 27,
    TaskbarApp6 = 28,
    TaskbarApp7 = 29,
}

impl JellyBtnId {
    #[inline]
    pub const fn index(self) -> usize {
        self as usize
    }

    pub const fn taskbar_pill(idx: usize) -> Option<Self> {
        match idx {
            0 => Some(Self::TaskbarApp0),
            1 => Some(Self::TaskbarApp1),
            2 => Some(Self::TaskbarApp2),
            3 => Some(Self::TaskbarApp3),
            4 => Some(Self::TaskbarApp4),
            5 => Some(Self::TaskbarApp5),
            6 => Some(Self::TaskbarApp6),
            7 => Some(Self::TaskbarApp7),
            _ => None,
        }
    }

    pub const fn desktop_icon(idx: usize) -> Option<Self> {
        match idx {
            0 => Some(Self::DesktopIcon0),
            1 => Some(Self::DesktopIcon1),
            2 => Some(Self::DesktopIcon2),
            3 => Some(Self::DesktopIcon3),
            _ => None,
        }
    }

    pub const fn start_app_item(idx: usize) -> Option<Self> {
        match idx {
            0 => Some(Self::StartAppItem0),
            1 => Some(Self::StartAppItem1),
            2 => Some(Self::StartAppItem2),
            3 => Some(Self::StartAppItem3),
            _ => None,
        }
    }

    pub const fn settings_vfx_toggle(idx: usize) -> Option<Self> {
        match idx {
            0 => Some(Self::SettingsVfxAnim),
            1 => Some(Self::SettingsVfxGlass),
            2 => Some(Self::SettingsVfxJelly),
            3 => Some(Self::SettingsVfxShadow),
            _ => None,
        }
    }
}

/// 當前畫面所有可見互動按鈕之即時命中幾何表（隱藏或不在當前分頁之按鈕保持 `Rect::EMPTY`）
#[derive(Copy, Clone, Debug)]
pub struct JellyTargetSet {
    pub rects: [Rect; JELLY_SLOT_COUNT],
}

impl Default for JellyTargetSet {
    fn default() -> Self {
        Self::empty()
    }
}

impl JellyTargetSet {
    pub const fn empty() -> Self {
        Self {
            rects: [Rect::EMPTY; JELLY_SLOT_COUNT],
        }
    }

    #[inline]
    pub fn set(&mut self, id: JellyBtnId, rect: Rect) {
        self.rects[id.index()] = rect;
    }
}

/// 動態擴展按鈕果凍槽位識別鍵（解除 DesktopIcon0..3／StartAppItem0..3 硬上限）
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DynJellyKey {
    DesktopIcon(usize),
    DesktopVfsEntry(usize),
    StartRegistryApp(usize),
    StartManualApp(usize),
    MenuBarLogo,
}

/// 集中管理固定與動態互動按鈕欠阻尼果凍彈簧與局部髒矩形無殘影更新
pub struct JellyBank {
    slots: [JellySlot; JELLY_SLOT_COUNT],
    last_rects: [Rect; JELLY_SLOT_COUNT],
    dyn_slots: Vec<(DynJellyKey, JellySlot, Rect)>,
}

impl Default for JellyBank {
    fn default() -> Self {
        Self::new()
    }
}

impl JellyBank {
    pub const fn new() -> Self {
        Self {
            slots: [JellySlot::new(); JELLY_SLOT_COUNT],
            last_rects: [Rect::EMPTY; JELLY_SLOT_COUNT],
            dyn_slots: Vec::new(),
        }
    }

    #[inline]
    pub fn params(&self, id: JellyBtnId) -> JellyParams {
        self.slots[id.index()].params()
    }

    #[inline]
    pub fn dyn_params(&self, key: DynJellyKey) -> JellyParams {
        self.dyn_slots
            .iter()
            .find(|(k, _, _)| *k == key)
            .map(|(_, s, _)| s.params())
            .unwrap_or(JellyParams::IDENTITY)
    }

    pub fn has_active(&self) -> bool {
        self.slots.iter().any(|s| s.is_active_or_settling())
            || self.dyn_slots.iter().any(|(_, s, _)| s.is_active_or_settling())
    }

    pub fn clear_dyn_slots(&mut self, dirty: &mut DirtyRegionSet) {
        for (_, s, last_r) in self.dyn_slots.drain(..) {
            let jp = s.params();
            if !jp.is_identity() && !last_r.is_empty() {
                dirty.mark_dirty(jelly_outer_bounds(last_r, jp));
            }
        }
    }

    pub fn reset_all(&mut self, dirty: &mut DirtyRegionSet) {
        for i in 0..JELLY_SLOT_COUNT {
            let jp = self.slots[i].params();
            if !jp.is_identity() && !self.last_rects[i].is_empty() {
                dirty.mark_dirty(jelly_outer_bounds(self.last_rects[i], jp));
            }
            self.slots[i].reset();
            self.last_rects[i] = Rect::EMPTY;
        }
        self.clear_dyn_slots(dirty);
    }

    /// 於滑鼠移動或畫面結構切換時更新各按鈕果凍拉扯目標，僅對受影響按鈕標記局部髒矩形
    pub fn sync_pointer(
        &mut self,
        targets: &JellyTargetSet,
        mx: i32,
        my: i32,
        enabled: bool,
        dirty: &mut DirtyRegionSet,
    ) {
        if !enabled {
            self.reset_all(dirty);
            return;
        }

        for i in 0..JELLY_SLOT_COUNT {
            let rect = targets.rects[i];
            let prev_jp = self.slots[i].params();

            if rect.is_empty() {
                if !prev_jp.is_identity() || self.slots[i].is_active_or_settling() {
                    if !self.last_rects[i].is_empty() {
                        dirty.mark_dirty(jelly_outer_bounds(self.last_rects[i], prev_jp));
                    }
                    self.slots[i].reset();
                }
                self.last_rects[i] = Rect::EMPTY;
                continue;
            }

            self.last_rects[i] = rect;
            let changed = self.slots[i].update_pointer(rect, mx, my, true);
            let next_jp = self.slots[i].params();
            if changed && (!prev_jp.is_identity() || !next_jp.is_identity()) {
                dirty.mark_dirty(
                    jelly_outer_bounds(rect, prev_jp).union(jelly_outer_bounds(rect, next_jp)),
                );
            }
        }
    }

    /// 推進所有處於懸浮或回彈中之果凍彈簧，並將前後幀包絡聯集寫入 `dirty`
    pub fn step_ms(
        &mut self,
        targets: &JellyTargetSet,
        dt_ms: u32,
        dirty: &mut DirtyRegionSet,
    ) -> bool {
        let mut any_active = false;
        for i in 0..JELLY_SLOT_COUNT {
            if !self.slots[i].is_active_or_settling() {
                continue;
            }
            let rect = targets.rects[i];
            let prev_jp = self.slots[i].params();

            if rect.is_empty() {
                if !self.last_rects[i].is_empty() && !prev_jp.is_identity() {
                    dirty.mark_dirty(jelly_outer_bounds(self.last_rects[i], prev_jp));
                }
                self.slots[i].reset();
                self.last_rects[i] = Rect::EMPTY;
                continue;
            }

            self.last_rects[i] = rect;
            let moved = self.slots[i].step_ms(dt_ms);
            let next_jp = self.slots[i].params();
            if moved || prev_jp != next_jp {
                dirty.mark_dirty(
                    jelly_outer_bounds(rect, prev_jp).union(jelly_outer_bounds(rect, next_jp)),
                );
            }
            if self.slots[i].is_active_or_settling() {
                any_active = true;
            }
        }
        any_active
    }

    /// 同步動態元件果凍目標（收斂即自動釋放槽位，零固定上限、零洩漏）
    pub fn sync_dyn_pointer(
        &mut self,
        items: &[(DynJellyKey, Rect)],
        mx: i32,
        my: i32,
        enabled: bool,
        dirty: &mut DirtyRegionSet,
    ) {
        if !enabled {
            self.clear_dyn_slots(dirty);
            return;
        }
        self.dyn_slots.retain_mut(|(k, slot, last_r)| {
            if items.iter().any(|(ik, _)| ik == k) {
                true
            } else {
                let prev_jp = slot.params();
                if !prev_jp.is_identity() && !last_r.is_empty() {
                    dirty.mark_dirty(jelly_outer_bounds(*last_r, prev_jp));
                }
                false
            }
        });
        for &(key, rect) in items {
            if rect.is_empty() {
                if let Some(pos) = self.dyn_slots.iter().position(|(k, _, _)| *k == key) {
                    let (_, slot, last_r) = &self.dyn_slots[pos];
                    let prev_jp = slot.params();
                    if !prev_jp.is_identity() && !last_r.is_empty() {
                        dirty.mark_dirty(jelly_outer_bounds(*last_r, prev_jp));
                    }
                    self.dyn_slots.swap_remove(pos);
                }
                continue;
            }
            if let Some((_, slot, last_r)) = self.dyn_slots.iter_mut().find(|(k, _, _)| *k == key) {
                let prev_jp = slot.params();
                *last_r = rect;
                let changed = slot.update_pointer(rect, mx, my, true);
                let next_jp = slot.params();
                if changed && (!prev_jp.is_identity() || !next_jp.is_identity()) {
                    dirty.mark_dirty(
                        jelly_outer_bounds(rect, prev_jp).union(jelly_outer_bounds(rect, next_jp)),
                    );
                }
            } else {
                let mut slot = JellySlot::new();
                let changed = slot.update_pointer(rect, mx, my, true);
                let next_jp = slot.params();
                if changed && !next_jp.is_identity() {
                    dirty.mark_dirty(jelly_outer_bounds(rect, next_jp));
                }
                if slot.is_active_or_settling() {
                    self.dyn_slots.push((key, slot, rect));
                }
            }
        }
    }

    /// 推進動態果凍彈簧並自動回收已靜止之槽位
    pub fn step_dyn_ms(
        &mut self,
        items: &[(DynJellyKey, Rect)],
        dt_ms: u32,
        dirty: &mut DirtyRegionSet,
    ) -> bool {
        let mut any_active = false;
        self.dyn_slots.retain_mut(|(k, slot, last_r)| {
            if !slot.is_active_or_settling() {
                let prev_jp = slot.params();
                if !prev_jp.is_identity() && !last_r.is_empty() {
                    dirty.mark_dirty(jelly_outer_bounds(*last_r, prev_jp));
                }
                return false;
            }
            let Some(&(_, rect)) = items.iter().find(|(ik, _)| ik == k) else {
                let prev_jp = slot.params();
                if !prev_jp.is_identity() && !last_r.is_empty() {
                    dirty.mark_dirty(jelly_outer_bounds(*last_r, prev_jp));
                }
                return false;
            };
            if rect.is_empty() {
                let prev_jp = slot.params();
                if !prev_jp.is_identity() && !last_r.is_empty() {
                    dirty.mark_dirty(jelly_outer_bounds(*last_r, prev_jp));
                }
                return false;
            }
            let prev_jp = slot.params();
            *last_r = rect;
            let moved = slot.step_ms(dt_ms);
            let next_jp = slot.params();
            if moved || prev_jp != next_jp {
                dirty.mark_dirty(
                    jelly_outer_bounds(rect, prev_jp).union(jelly_outer_bounds(rect, next_jp)),
                );
            }
            if slot.is_active_or_settling() {
                any_active = true;
                true
            } else {
                false
            }
        });
        any_active
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_step13b5c1_jelly_bank_hover_edge_pull_and_local_dirty_cleanup() {
        let mut bank = JellyBank::new();
        let mut dirty = DirtyRegionSet::new(1024, 768);
        let mut targets = JellyTargetSet::empty();
        let start_rect = Rect::new(8, 729, 36, 34);
        targets.set(JellyBtnId::StartButton, start_rect);

        // 1. 滑鼠僅移近按鈕外側 (x=47, y=746)：不觸發提前拉扯或放大，避免與鄰近按鈕重疊
        bank.sync_pointer(&targets, 47, 746, true, &mut dirty);
        assert!(!bank.has_active());
        assert!(bank.params(JellyBtnId::StartButton).is_identity());

        // 2. 滑鼠進入按鈕內部 (x=26, y=746)：僅微幅放大，無拉長位移
        bank.sync_pointer(&targets, 26, 746, true, &mut dirty);
        assert!(bank.has_active());
        for _ in 0..8 {
            bank.step_ms(&targets, 16, &mut dirty);
        }
        let jp_in = bank.params(JellyBtnId::StartButton);
        assert!(jp_in.scale_permille > 1015);
        assert_eq!(jp_in.pull_x, 0);
        assert_eq!(jp_in.pull_y, 0);
        assert_eq!(dirty.rects().len(), 1);
        assert!(dirty.rects()[0].w < 120 && dirty.rects()[0].h < 120);

        // 3. 滑鼠由按鈕右邊緣移出 (x=50, y=746)：觸發向右果凍彈性拉扯
        dirty.clear();
        bank.sync_pointer(&targets, 50, 746, true, &mut dirty);
        for _ in 0..3 {
            bank.step_ms(&targets, 16, &mut dirty);
        }
        assert!(bank.params(JellyBtnId::StartButton).pull_x > 0);

        // 4. 滑鼠遠離按鈕 (x=500, y=300)：果凍彈簧自動回彈並收斂歸零
        dirty.clear();
        bank.sync_pointer(&targets, 500, 300, true, &mut dirty);
        for _ in 0..30 {
            bank.step_ms(&targets, 20, &mut dirty);
        }
        assert!(bank.params(JellyBtnId::StartButton).is_identity());
        assert!(!bank.has_active());
    }
}
