// services/desktop-shell/src/theme.rs
use alloc::string::String;
use abi::branding::{LiberatePalette, RgbColor};

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ThemeMode {
    Dark = 0,
    Light = 1,
}

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AccentPreset {
    Violet = 0,
    Ocean = 1,
    Emerald = 2,
    Amber = 3,
    Rose = 4,
    Slate = 5,
}

impl AccentPreset {
    pub const ALL: [Self; 6] = [
        Self::Violet,
        Self::Ocean,
        Self::Emerald,
        Self::Amber,
        Self::Rose,
        Self::Slate,
    ];

    pub const fn primary_color(self) -> RgbColor {
        match self {
            Self::Violet => LiberatePalette::ACCENT_VIOLET,
            Self::Ocean => RgbColor::rgb(0x25, 0x63, 0xEB),
            Self::Emerald => LiberatePalette::STATUS_FOREST,
            Self::Amber => RgbColor::rgb(0xD9, 0x77, 0x06),
            Self::Rose => RgbColor::rgb(0xE1, 0x1D, 0x48),
            Self::Slate => RgbColor::rgb(0x47, 0x55, 0x69),
        }
    }

    pub const fn secondary_color(self) -> RgbColor {
        match self {
            Self::Violet => LiberatePalette::SECONDARY,
            Self::Ocean => RgbColor::rgb(0x38, 0xBD, 0xF8),
            Self::Emerald => RgbColor::rgb(0x34, 0xD3, 0x99),
            Self::Amber => RgbColor::rgb(0xFB, 0xBF, 0x24),
            Self::Rose => RgbColor::rgb(0xFB, 0x71, 0x85),
            Self::Slate => RgbColor::rgb(0x94, 0xA3, 0xB8),
        }
    }
}

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum WallpaperFit {
    Fill = 0,
    Fit = 1,
    Stretch = 2,
    Center = 3,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersonalizationTheme {
    pub mode: ThemeMode,
    pub accent: AccentPreset,
    pub desktop_wallpaper_path: String,
    pub lock_wallpaper_path: String,
    pub wallpaper_fit: WallpaperFit,
}

impl Default for PersonalizationTheme {
    fn default() -> Self {
        Self {
            mode: ThemeMode::Dark,
            accent: AccentPreset::Violet,
            desktop_wallpaper_path: String::from("/sys/wallpapers/aurora_dark.png"),
            lock_wallpaper_path: String::from("/sys/wallpapers/lock_horizon.png"),
            wallpaper_fit: WallpaperFit::Fill,
        }
    }
}

impl PersonalizationTheme {
    pub fn canvas_backdrop_color(&self) -> RgbColor {
        match self.mode {
            ThemeMode::Dark => LiberatePalette::DEEP_CANVAS,
            ThemeMode::Light => RgbColor::rgb(0xE8, 0xEC, 0xF4),
        }
    }

    pub fn surface_color(&self) -> RgbColor {
        match self.mode {
            ThemeMode::Dark => LiberatePalette::PRIMARY,
            ThemeMode::Light => RgbColor::rgb(0xF8, 0xFA, 0xFC),
        }
    }

    pub fn set_desktop_wallpaper(&mut self, path: &str) {
        self.desktop_wallpaper_path.clear();
        self.desktop_wallpaper_path.push_str(path);
    }

    pub fn set_lock_wallpaper(&mut self, path: &str) {
        self.lock_wallpaper_path.clear();
        self.lock_wallpaper_path.push_str(path);
    }
}
