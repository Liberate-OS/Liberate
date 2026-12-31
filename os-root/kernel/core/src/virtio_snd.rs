// kernel/core/src/virtio_snd.rs
// 100% 零 unsafe：繼承自 kernel/core 頂層 #![forbid(unsafe_code)]
// 實作 VirtIO 1.2 Sound (Device ID 25) 跨架構 PCI/MMIO 真實音訊驅動、
// IOMMU 受控多頁 DMA 佇列、48kHz/44.1kHz S16_LE 定點 PCM 混音與和弦測試音合成器。

extern crate alloc;

use alloc::format;
use alloc::vec::Vec;
use crate::cspace::{CSpace, CapHandle};
use crate::iommu::IOMMU_GATE;
use crate::virtio_bus::{
    authorize_virtio_dma_page, authorize_virtio_dma_range_in_domain, KernelVirtioTransport,
};
use crate::vmm::{FrameAllocator, PAGE_4K};
use kernel_hal::sync::SpinLock;
use kernel_hal::{ArchHal, PhysAddr};
use services_desktop_shell::settings_hub::{AudioDeviceKind, AudioOutputDeviceInfo};
use services_virtio_core::{
    finish_driver_ok, negotiate_device, SplitVirtqueue16, VirtioTransport, PAYLOAD_OFFSET,
    QUEUE_SIZE_16, VIRTIO_DEV_SND, VRING_DESC_F_NEXT, VRING_DESC_F_WRITE,
};

pub const SND_CTRL_QUEUE: u16 = 0;
pub const SND_EVENT_QUEUE: u16 = 1;
pub const SND_TX_QUEUE: u16 = 2;
pub const SND_RX_QUEUE: u16 = 3;

pub const VIRTIO_SND_D_OUTPUT: u8 = 0;
pub const VIRTIO_SND_D_INPUT: u8 = 1;

pub const VIRTIO_SND_R_PCM_INFO: u32 = 0x0100;
pub const VIRTIO_SND_R_PCM_SET_PARAMS: u32 = 0x0101;
pub const VIRTIO_SND_R_PCM_PREPARE: u32 = 0x0102;
pub const VIRTIO_SND_R_PCM_RELEASE: u32 = 0x0103;
pub const VIRTIO_SND_R_PCM_START: u32 = 0x0104;
pub const VIRTIO_SND_R_PCM_STOP: u32 = 0x0105;

pub const VIRTIO_SND_S_OK: u32 = 0x8000;

pub const VIRTIO_SND_PCM_FMT_S16: u8 = 5;
pub const VIRTIO_SND_PCM_RATE_22050: u8 = 4;
pub const VIRTIO_SND_PCM_RATE_32000: u8 = 5;
pub const VIRTIO_SND_PCM_RATE_44100: u8 = 6;
pub const VIRTIO_SND_PCM_RATE_48000: u8 = 7;

pub const SND_PCM_SLOTS: usize = 4;
pub const SND_PERIOD_BYTES: usize = 4096;
pub const SND_BUFFER_BYTES: u32 = (SND_PCM_SLOTS * SND_PERIOD_BYTES) as u32;
pub const SND_CTRL_POLL_LIMIT: u32 = 500_000;
pub const MAX_SND_OUTPUT_STREAMS: usize = 4;
pub const MAX_HDA_CONTROLLERS: usize = 2;

const SINE_LUT_64: [i16; 64] = [
         0,   3212,   6393,   9512,  12539,  15446,  18204,  20787,
     23170,  25329,  27245,  28898,  30273,  31356,  32137,  32609,
     32767,  32609,  32137,  31356,  30273,  28898,  27245,  25329,
     23170,  20787,  18204,  15446,  12539,   9512,   6393,   3212,
         0,  -3212,  -6393,  -9512, -12539, -15446, -18204, -20787,
    -23170, -25329, -27245, -28898, -30273, -31356, -32137, -32609,
    -32767, -32609, -32137, -31356, -30273, -28898, -27245, -25329,
    -23170, -20787, -18204, -15446, -12539,  -9512,  -6393,  -3212,
];

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SndOutputStreamInfo {
    pub stream_id: u32,
    pub sample_rate_hz: u32,
    pub rate_code: u8,
    pub channels: u8,
    pub formats_mask: u64,
    pub rates_mask: u64,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct HdaPciControllerInfo {
    pub vendor_id: u16,
    pub device_id: u16,
    pub bus: u8,
    pub dev: u8,
    pub func: u8,
}

#[derive(Copy, Clone, Debug)]
struct ChimeSynthState {
    tone_frames: u32,
    total_frames: u32,
    frames_played: u32,
    sample_rate_hz: u32,
    phase_a: u32,
    phase_b: u32,
    vol_pct: u8,
    mono: bool,
}

impl ChimeSynthState {
    const fn idle() -> Self {
        Self {
            tone_frames: 0,
            total_frames: 0,
            frames_played: 0,
            sample_rate_hz: 48_000,
            phase_a: 0,
            phase_b: 0,
            vol_pct: 0,
            mono: false,
        }
    }

    fn arm(&mut self, sample_rate_hz: u32, vol_pct: u8, mono: bool) {
        let sr = sample_rate_hz.max(8_000);
        // 420ms 清晰雙和弦提示音（C5+G5 -> E5+C6）+ 480ms 尾段靜音排空，防止 CoreAudio/ALSA 過早被 PCM_STOP 截斷
        let tone = (sr * 420) / 1000;
        let drain_silence = (sr * 480) / 1000;
        self.sample_rate_hz = sr;
        self.tone_frames = tone;
        self.total_frames = tone.saturating_add(drain_silence);
        self.frames_played = 0;
        self.phase_a = 0;
        self.phase_b = 0;
        self.vol_pct = vol_pct.min(100);
        self.mono = mono;
    }

    #[inline]
    fn has_remaining(&self) -> bool {
        self.frames_played < self.total_frames
    }

    #[inline]
    fn lut_sine(phase_q16: u32) -> i32 {
        let idx = ((phase_q16 >> 16) & 63) as usize;
        let frac = (phase_q16 & 0xFFFF) as i32;
        let s0 = SINE_LUT_64[idx] as i32;
        let s1 = SINE_LUT_64[(idx + 1) & 63] as i32;
        s0 + (((s1 - s0) * frac) >> 16)
    }

    #[inline]
    fn phase_step(freq_hz: u32, sr_hz: u32) -> u32 {
        (((freq_hz as u64) * (64u64 << 16)) / (sr_hz.max(1) as u64)) as u32
    }

    fn fill_period_s16(&mut self, dst: &mut [u8; SND_PERIOD_BYTES], channels: u8) {
        dst.fill(0);
        let ch = channels.clamp(1, 2) as usize;
        let frame_bytes = ch * 2;
        let frames_in_period = SND_PERIOD_BYTES / frame_bytes;
        let gain_q12 = ((self.vol_pct as i32) * 3686) / 100; // 最高約 -1dBFS 清晰響亮且不破音

        let split_frame = (self.tone_frames * 2) / 5;
        let attack_frames = (self.sample_rate_hz / 100).max(1); // 10ms 淡入
        let release_frames = (self.sample_rate_hz / 10).max(1); // 100ms 柔和淡出

        let step_c5 = Self::phase_step(523, self.sample_rate_hz);
        let step_g5 = Self::phase_step(784, self.sample_rate_hz);
        let step_e5 = Self::phase_step(659, self.sample_rate_hz);
        let step_c6 = Self::phase_step(1047, self.sample_rate_hz);

        for i in 0..frames_in_period {
            if self.frames_played >= self.total_frames {
                break;
            }
            let pos = self.frames_played;
            if pos >= self.tone_frames {
                // 尾段靜音排空（dst 已填零）
                self.frames_played += 1;
                continue;
            }
            let env_q12: i32 = if pos < attack_frames {
                ((pos as i32) * 4096) / (attack_frames as i32)
            } else if pos + release_frames > self.tone_frames {
                let rem = self.tone_frames.saturating_sub(pos);
                ((rem as i32) * 4096) / (release_frames as i32)
            } else {
                4096
            };

            let (step_a, step_b) = if pos < split_frame {
                (step_c5, step_g5)
            } else {
                (step_e5, step_c6)
            };
            self.phase_a = self.phase_a.wrapping_add(step_a) & ((64u32 << 16) - 1);
            self.phase_b = self.phase_b.wrapping_add(step_b) & ((64u32 << 16) - 1);

            let base = Self::lut_sine(self.phase_a);
            let harm = Self::lut_sine(self.phase_b);
            let raw_l = (base * 3 + harm) / 4;
            let raw_r = if self.mono {
                raw_l
            } else {
                (base * 5 + harm * 2) / 7
            };

            let eff_q12 = (gain_q12 * env_q12) >> 12;
            let out_l = ((raw_l * eff_q12) >> 12).clamp(i16::MIN as i32, i16::MAX as i32) as i16;
            let out_r = if self.mono {
                out_l
            } else {
                ((raw_r * eff_q12) >> 12).clamp(i16::MIN as i32, i16::MAX as i32) as i16
            };

            let off = i * frame_bytes;
            dst[off..off + 2].copy_from_slice(&out_l.to_le_bytes());
            if ch == 2 {
                dst[off + 2..off + 4].copy_from_slice(&out_r.to_le_bytes());
            }
            self.frames_played += 1;
        }
    }
}

#[inline]
fn read_cfg_u32<T: VirtioTransport>(t: &T, off: usize) -> u32 {
    u32::from_le_bytes([
        t.read_config_u8(off),
        t.read_config_u8(off + 1),
        t.read_config_u8(off + 2),
        t.read_config_u8(off + 3),
    ])
}

#[inline]
fn pick_supported_rate(rates_mask: u64) -> (u8, u32) {
    if (rates_mask & (1u64 << VIRTIO_SND_PCM_RATE_48000)) != 0 {
        (VIRTIO_SND_PCM_RATE_48000, 48_000)
    } else if (rates_mask & (1u64 << VIRTIO_SND_PCM_RATE_44100)) != 0 {
        (VIRTIO_SND_PCM_RATE_44100, 44_100)
    } else if (rates_mask & (1u64 << VIRTIO_SND_PCM_RATE_32000)) != 0 {
        (VIRTIO_SND_PCM_RATE_32000, 32_000)
    } else if (rates_mask & (1u64 << VIRTIO_SND_PCM_RATE_22050)) != 0 {
        (VIRTIO_SND_PCM_RATE_22050, 22_050)
    } else {
        (VIRTIO_SND_PCM_RATE_48000, 48_000)
    }
}

pub struct BoundVirtioSnd<T: VirtioTransport = KernelVirtioTransport> {
    transport: T,
    ctrlq: SplitVirtqueue16,
    txq: SplitVirtqueue16,
    ctrl_ring_phys: PhysAddr,
    event_ring_phys: PhysAddr,
    tx_ring_phys: PhysAddr,
    rx_ring_phys: PhysAddr,
    pcm_buf_phys: [PhysAddr; SND_PCM_SLOTS],
    iommu_domain_id: u16,
    iommu_domain_cap: CapHandle,
    pub total_streams: u32,
    pub output_streams: [Option<SndOutputStreamInfo>; MAX_SND_OUTPUT_STREAMS],
    pub output_stream_count: usize,
    active_stream_idx: usize,
    prepared: bool,
    streaming: bool,
    in_flight_mask: u8,
    synth: ChimeSynthState,
    pub tx_periods_submitted: u64,
    pub tx_periods_completed: u64,
}

impl<T: VirtioTransport> BoundVirtioSnd<T> {
    pub fn release<A: FrameAllocator>(mut self, cspace: &mut CSpace, alloc: &mut A) {
        self.transport.write_status(0);
        let _ = IOMMU_GATE
            .lock()
            .revoke_domain(cspace, self.iommu_domain_cap, self.iommu_domain_id);
        alloc.free_frame_4k(self.ctrl_ring_phys);
        alloc.free_frame_4k(self.event_ring_phys);
        alloc.free_frame_4k(self.tx_ring_phys);
        alloc.free_frame_4k(self.rx_ring_phys);
        for pa in self.pcm_buf_phys {
            alloc.free_frame_4k(pa);
        }
    }

    fn send_ctrl_cmd<H: ArchHal>(
        &mut self,
        req: &[u8],
        resp: &mut [u8],
    ) -> Result<u32, &'static str> {
        let req_off = PAYLOAD_OFFSET;
        let resp_off = PAYLOAD_OFFSET + ((req.len() + 15) & !15);
        if resp_off + resp.len() > 4096 || resp.len() < 4 {
            return Err("ctrl payload overflow");
        }

        let ctrl_pa = self.ctrl_ring_phys;
        let ctrlq = &mut self.ctrlq;
        H::with_phys_frame_mut(ctrl_pa, 12, |slice| {
            let Ok(page) = <&mut [u8; 4096]>::try_from(slice) else {
                return Err("bad ctrl page");
            };
            page[req_off..req_off + req.len()].copy_from_slice(req);
            page[resp_off..resp_off + resp.len()].fill(0);
            SplitVirtqueue16::write_desc(
                page,
                0,
                ctrl_pa + (req_off as u64),
                req.len() as u32,
                VRING_DESC_F_NEXT,
                1,
            )
            .map_err(|_| "desc0")?;
            SplitVirtqueue16::write_desc(
                page,
                1,
                ctrl_pa + (resp_off as u64),
                resp.len() as u32,
                VRING_DESC_F_WRITE,
                0,
            )
            .map_err(|_| "desc1")?;
            ctrlq.push_avail(page, 0).map_err(|_| "push_avail")?;
            Ok(())
        })
        .map_err(|_| "ctrl map failed")??;

        self.transport.notify_queue(SND_CTRL_QUEUE);

        for _ in 0..SND_CTRL_POLL_LIMIT {
            let done = H::with_phys_frame_mut(ctrl_pa, 12, |slice| {
                let Ok(page) = <&mut [u8; 4096]>::try_from(slice) else {
                    return None;
                };
                if let Some((_id, _wlen)) = self.ctrlq.pop_used(page) {
                    resp.copy_from_slice(&page[resp_off..resp_off + resp.len()]);
                    Some(u32::from_le_bytes([resp[0], resp[1], resp[2], resp[3]]))
                } else {
                    None
                }
            })
            .ok()
            .flatten();
            if let Some(code) = done {
                let _ = self.transport.ack_interrupt();
                return Ok(code);
            }
            core::hint::spin_loop();
        }
        Err("virtio-snd controlq timeout")
    }

    fn probe_output_streams<H: ArchHal>(&mut self) -> Result<usize, &'static str> {
        let qcount = self.total_streams.clamp(1, MAX_SND_OUTPUT_STREAMS as u32);
        let mut req = [0u8; 16];
        req[0..4].copy_from_slice(&VIRTIO_SND_R_PCM_INFO.to_le_bytes());
        req[4..8].copy_from_slice(&0u32.to_le_bytes());
        req[8..12].copy_from_slice(&qcount.to_le_bytes());
        req[12..16].copy_from_slice(&32u32.to_le_bytes());

        let resp_len = 4 + (qcount as usize) * 32;
        let mut resp_buf = [0u8; 4 + MAX_SND_OUTPUT_STREAMS * 32];
        let code = self.send_ctrl_cmd::<H>(&req, &mut resp_buf[..resp_len])?;
        if code != VIRTIO_SND_S_OK {
            return Err("PCM_INFO rejected");
        }

        self.output_streams = [None; MAX_SND_OUTPUT_STREAMS];
        self.output_stream_count = 0;

        for sid in 0..(qcount as usize) {
            let base = 4 + sid * 32;
            let formats = u64::from_le_bytes([
                resp_buf[base + 8],
                resp_buf[base + 9],
                resp_buf[base + 10],
                resp_buf[base + 11],
                resp_buf[base + 12],
                resp_buf[base + 13],
                resp_buf[base + 14],
                resp_buf[base + 15],
            ]);
            let rates = u64::from_le_bytes([
                resp_buf[base + 16],
                resp_buf[base + 17],
                resp_buf[base + 18],
                resp_buf[base + 19],
                resp_buf[base + 20],
                resp_buf[base + 21],
                resp_buf[base + 22],
                resp_buf[base + 23],
            ]);
            let direction = resp_buf[base + 24];
            let ch_min = resp_buf[base + 25].max(1);
            let ch_max = resp_buf[base + 26].max(ch_min);
            if direction == VIRTIO_SND_D_OUTPUT && self.output_stream_count < MAX_SND_OUTPUT_STREAMS {
                let (rate_code, sample_rate_hz) = pick_supported_rate(rates);
                let channels = if ch_min <= 2 && ch_max >= 2 { 2 } else { ch_min.min(2) };
                self.output_streams[self.output_stream_count] = Some(SndOutputStreamInfo {
                    stream_id: sid as u32,
                    sample_rate_hz,
                    rate_code,
                    channels,
                    formats_mask: formats,
                    rates_mask: rates,
                });
                self.output_stream_count += 1;
            }
        }
        Ok(self.output_stream_count)
    }

    fn prepare_active_stream<H: ArchHal>(&mut self) -> Result<(), &'static str> {
        let Some(st) = self.output_streams[self.active_stream_idx] else {
            return Err("no output stream");
        };
        let mut set_req = [0u8; 24];
        set_req[0..4].copy_from_slice(&VIRTIO_SND_R_PCM_SET_PARAMS.to_le_bytes());
        set_req[4..8].copy_from_slice(&st.stream_id.to_le_bytes());
        set_req[8..12].copy_from_slice(&SND_BUFFER_BYTES.to_le_bytes());
        set_req[12..16].copy_from_slice(&(SND_PERIOD_BYTES as u32).to_le_bytes());
        set_req[16..20].copy_from_slice(&0u32.to_le_bytes());
        set_req[20] = st.channels;
        set_req[21] = VIRTIO_SND_PCM_FMT_S16;
        set_req[22] = st.rate_code;
        set_req[23] = 0;

        let mut resp = [0u8; 4];
        let code = self.send_ctrl_cmd::<H>(&set_req, &mut resp)?;
        if code != VIRTIO_SND_S_OK {
            return Err("PCM_SET_PARAMS failed");
        }

        let mut prep_req = [0u8; 8];
        prep_req[0..4].copy_from_slice(&VIRTIO_SND_R_PCM_PREPARE.to_le_bytes());
        prep_req[4..8].copy_from_slice(&st.stream_id.to_le_bytes());
        let code2 = self.send_ctrl_cmd::<H>(&prep_req, &mut resp)?;
        if code2 != VIRTIO_SND_S_OK {
            return Err("PCM_PREPARE failed");
        }
        self.prepared = true;
        Ok(())
    }

    fn send_stream_op<H: ArchHal>(&mut self, op_code: u32, stream_id: u32) -> Result<(), &'static str> {
        let mut req = [0u8; 8];
        req[0..4].copy_from_slice(&op_code.to_le_bytes());
        req[4..8].copy_from_slice(&stream_id.to_le_bytes());
        let mut resp = [0u8; 4];
        let code = self.send_ctrl_cmd::<H>(&req, &mut resp)?;
        if code != VIRTIO_SND_S_OK {
            return Err("PCM stream op failed");
        }
        Ok(())
    }

    pub fn trigger_test_tone<H: ArchHal>(
        &mut self,
        vol_pct: u8,
        mono: bool,
    ) -> Result<(), &'static str> {
        if self.output_stream_count == 0 {
            return Err("no output streams");
        }
        if !self.prepared {
            self.prepare_active_stream::<H>()?;
        }
        let Some(st) = self.output_streams[self.active_stream_idx] else {
            return Err("missing active output stream");
        };
        self.synth.arm(st.sample_rate_hz, vol_pct, mono);
        if !self.streaming {
            // 先預填首批 PCM 緩衝至 TX 佇列，避免 QEMU CoreAudio 啟動瞬間發生 underrun 靜音
            self.poll_tx::<H>();
            if self.send_stream_op::<H>(VIRTIO_SND_R_PCM_START, st.stream_id).is_err() {
                let _ = self.send_stream_op::<H>(VIRTIO_SND_R_PCM_RELEASE, st.stream_id);
                self.prepared = false;
                self.prepare_active_stream::<H>()?;
                self.send_stream_op::<H>(VIRTIO_SND_R_PCM_START, st.stream_id)?;
            }
            self.streaming = true;
            self.transport.notify_queue(SND_TX_QUEUE);
        } else {
            self.poll_tx::<H>();
        }
        Ok(())
    }

    pub fn poll_tx<H: ArchHal>(&mut self) {
        let Some(st) = self.output_streams[self.active_stream_idx] else {
            return;
        };
        let tx_pa = self.tx_ring_phys;

        // 1. 回收所有已完成播放的 TX 描述符槽位（零巢狀 frame 鎖）
        let _ = H::with_phys_frame_mut(tx_pa, 12, |slice| {
            let Ok(page) = <&mut [u8; 4096]>::try_from(slice) else {
                return;
            };
            while let Some((desc_head, _wlen)) = self.txq.pop_used(page) {
                let slot = (desc_head / 3) as usize;
                if slot < SND_PCM_SLOTS {
                    self.in_flight_mask &= !(1u8 << slot);
                    self.tx_periods_completed = self.tx_periods_completed.saturating_add(1);
                }
            }
        });

        // 2. 若仍有合成音訊幀，填滿空閒槽位並提交至 txq
        let mut pushed = 0usize;
        for slot in 0..SND_PCM_SLOTS {
            if !self.synth.has_remaining() {
                break;
            }
            if (self.in_flight_mask & (1u8 << slot)) != 0 {
                continue;
            }
            let pcm_pa = self.pcm_buf_phys[slot];
            let filled = H::with_phys_frame_mut(pcm_pa, 12, |slice| {
                if let Ok(buf) = <&mut [u8; SND_PERIOD_BYTES]>::try_from(slice) {
                    self.synth.fill_period_s16(buf, st.channels);
                    true
                } else {
                    false
                }
            })
            .unwrap_or(false);
            if !filled {
                break;
            }

            let d0 = (slot as u16) * 3;
            let d1 = d0 + 1;
            let d2 = d0 + 2;
            let hdr_off = PAYLOAD_OFFSET + slot * 16;
            let stat_off = hdr_off + 8;

            let enqueued = H::with_phys_frame_mut(tx_pa, 12, |slice| {
                let Ok(page) = <&mut [u8; 4096]>::try_from(slice) else {
                    return false;
                };
                page[hdr_off..hdr_off + 4].copy_from_slice(&st.stream_id.to_le_bytes());
                page[stat_off..stat_off + 8].fill(0);
                if SplitVirtqueue16::write_desc(
                    page,
                    d0,
                    tx_pa + (hdr_off as u64),
                    4,
                    VRING_DESC_F_NEXT,
                    d1,
                )
                .is_err()
                {
                    return false;
                }
                if SplitVirtqueue16::write_desc(
                    page,
                    d1,
                    pcm_pa,
                    SND_PERIOD_BYTES as u32,
                    VRING_DESC_F_NEXT,
                    d2,
                )
                .is_err()
                {
                    return false;
                }
                if SplitVirtqueue16::write_desc(
                    page,
                    d2,
                    tx_pa + (stat_off as u64),
                    8,
                    VRING_DESC_F_WRITE,
                    0,
                )
                .is_err()
                {
                    return false;
                }
                self.txq.push_avail(page, d0).is_ok()
            })
            .unwrap_or(false);

            if enqueued {
                self.in_flight_mask |= 1u8 << slot;
                self.tx_periods_submitted = self.tx_periods_submitted.saturating_add(1);
                pushed += 1;
            }
        }

        if pushed > 0 {
            self.transport.notify_queue(SND_TX_QUEUE);
        } else if self.streaming && !self.synth.has_remaining() && self.in_flight_mask == 0 {
            let _ = self.send_stream_op::<H>(VIRTIO_SND_R_PCM_STOP, st.stream_id);
            self.streaming = false;
        }
    }
}

pub fn bind_virtio_snd_device<H: ArchHal, A: FrameAllocator, T: VirtioTransport>(
    cspace: &mut CSpace,
    mut transport: T,
    hw_device_tag: u32,
    alloc: &mut A,
) -> Result<BoundVirtioSnd<T>, &'static str> {
    if transport.device_id() != VIRTIO_DEV_SND {
        return Err("transport is not VIRTIO_DEV_SND");
    }

    let (dom_id, dom_cap, ctrl_ring_phys) =
        authorize_virtio_dma_page::<H, A>(cspace, hw_device_tag, alloc)
            .map_err(|_| "authorize ctrl_ring failed")?;

    let mut aux_pages = [0 as PhysAddr; 3 + SND_PCM_SLOTS];
    let cleanup = |cs: &mut CSpace, al: &mut A, aux: &[PhysAddr; 3 + SND_PCM_SLOTS]| {
        let _ = IOMMU_GATE.lock().revoke_domain(cs, dom_cap, dom_id);
        al.free_frame_4k(ctrl_ring_phys);
        for &pa in aux {
            if pa != 0 {
                al.free_frame_4k(pa);
            }
        }
    };

    for slot in &mut aux_pages {
        let Some(pa) = alloc.alloc_frame_4k() else {
            cleanup(cspace, alloc, &aux_pages);
            return Err("out of frames for virtio-snd");
        };
        *slot = pa;
        if H::with_phys_frame_mut(pa, 12, |b| b.fill(0)).is_err()
            || authorize_virtio_dma_range_in_domain(cspace, dom_id, dom_cap, pa, PAGE_4K).is_err()
        {
            cleanup(cspace, alloc, &aux_pages);
            return Err("authorize virtio-snd DMA page failed");
        }
    }

    let event_ring_phys = aux_pages[0];
    let tx_ring_phys = aux_pages[1];
    let rx_ring_phys = aux_pages[2];
    let pcm_buf_phys = [aux_pages[3], aux_pages[4], aux_pages[5], aux_pages[6]];

    if negotiate_device(&mut transport, VIRTIO_DEV_SND, 0).is_err() {
        transport.write_status(0);
        cleanup(cspace, alloc, &aux_pages);
        return Err("virtio-snd negotiate failed");
    }

    let total_streams = read_cfg_u32(&transport, 4);

    if transport.queue_max_size(SND_CTRL_QUEUE) < QUEUE_SIZE_16
        || transport.queue_max_size(SND_TX_QUEUE) < QUEUE_SIZE_16
    {
        transport.write_status(0);
        cleanup(cspace, alloc, &aux_pages);
        return Err("virtio-snd queue too small");
    }

    if transport
        .setup_queue(SND_CTRL_QUEUE, QUEUE_SIZE_16, ctrl_ring_phys)
        .is_err()
        || transport
            .setup_queue(SND_TX_QUEUE, QUEUE_SIZE_16, tx_ring_phys)
            .is_err()
    {
        transport.write_status(0);
        cleanup(cspace, alloc, &aux_pages);
        return Err("virtio-snd setup_queue failed");
    }

    if transport.queue_max_size(SND_EVENT_QUEUE) >= QUEUE_SIZE_16 {
        let _ = transport.setup_queue(SND_EVENT_QUEUE, QUEUE_SIZE_16, event_ring_phys);
    }
    if transport.queue_max_size(SND_RX_QUEUE) >= QUEUE_SIZE_16 {
        let _ = transport.setup_queue(SND_RX_QUEUE, QUEUE_SIZE_16, rx_ring_phys);
    }

    let mut ctrlq = SplitVirtqueue16::new();
    let mut txq = SplitVirtqueue16::new();
    let _ = H::with_phys_frame_mut(ctrl_ring_phys, 12, |s| {
        if let Ok(p) = <&mut [u8; 4096]>::try_from(s) {
            ctrlq.init_in_page(p);
        }
    });
    let _ = H::with_phys_frame_mut(tx_ring_phys, 12, |s| {
        if let Ok(p) = <&mut [u8; 4096]>::try_from(s) {
            txq.init_in_page(p);
        }
    });

    finish_driver_ok(&mut transport);

    let mut bound = BoundVirtioSnd {
        transport,
        ctrlq,
        txq,
        ctrl_ring_phys,
        event_ring_phys,
        tx_ring_phys,
        rx_ring_phys,
        pcm_buf_phys,
        iommu_domain_id: dom_id,
        iommu_domain_cap: dom_cap,
        total_streams,
        output_streams: [None; MAX_SND_OUTPUT_STREAMS],
        output_stream_count: 0,
        active_stream_idx: 0,
        prepared: false,
        streaming: false,
        in_flight_mask: 0,
        synth: ChimeSynthState::idle(),
        tx_periods_submitted: 0,
        tx_periods_completed: 0,
    };

    let n_out = bound.probe_output_streams::<H>().unwrap_or(0);
    if n_out > 0 {
        let _ = bound.prepare_active_stream::<H>();
    }
    Ok(bound)
}

static LIVE_VIRTIO_SND: SpinLock<Option<BoundVirtioSnd<KernelVirtioTransport>>> =
    SpinLock::new(None);
static DETECTED_HDA_CONTROLLERS: SpinLock<([Option<HdaPciControllerInfo>; MAX_HDA_CONTROLLERS], usize)> =
    SpinLock::new(([None, None], 0));

pub fn reset_live_virtio_snd() {
    *LIVE_VIRTIO_SND.lock() = None;
}

pub fn reset_detected_hda_controllers() {
    let mut g = DETECTED_HDA_CONTROLLERS.lock();
    g.0 = [None, None];
    g.1 = 0;
}

pub fn record_detected_hda_controller(vendor_id: u16, device_id: u16, bus: u8, dev: u8, func: u8) {
    let mut g = DETECTED_HDA_CONTROLLERS.lock();
    if g.1 < MAX_HDA_CONTROLLERS {
        let idx = g.1;
        g.0[idx] = Some(HdaPciControllerInfo {
            vendor_id,
            device_id,
            bus,
            dev,
            func,
        });
        g.1 = idx + 1;
    }
}

pub fn has_live_virtio_snd() -> bool {
    LIVE_VIRTIO_SND.lock().is_some()
}

pub fn bind_live_virtio_snd<H: ArchHal, A: FrameAllocator>(
    cspace: &mut CSpace,
    transport: KernelVirtioTransport,
    hw_device_tag: u32,
    alloc: &mut A,
) -> Result<usize, &'static str> {
    match bind_virtio_snd_device::<H, A, KernelVirtioTransport>(cspace, transport, hw_device_tag, alloc) {
        Ok(bound) => {
            let n = bound.output_stream_count;
            *LIVE_VIRTIO_SND.lock() = Some(bound);
            H::debug_write_str("[SND] VirtIO-Sound bound successfully (output streams=");
            let d = (b'0' + (n.min(9) as u8)) as char;
            let mut b = [0u8; 4];
            H::debug_write_str(d.encode_utf8(&mut b));
            H::debug_write_str(")
");
            Ok(n)
        }
        Err(e) => {
            H::debug_write_str("[SND] VirtIO-Sound bind failed: ");
            H::debug_write_str(e);
            H::debug_write_str("
");
            Err(e)
        }
    }
}

pub fn poll_live_virtio_snd<H: ArchHal>() {
    if let Some(ref mut snd) = *LIVE_VIRTIO_SND.lock() {
        snd.poll_tx::<H>();
    }
}

pub fn play_live_test_tone<H: ArchHal>(vol_pct: u8, mono: bool) -> Result<(), &'static str> {
    let a2dp_sent = crate::bt_hci::notify_live_bt_a2dp_audio_burst::<H>();
    let mut guard = LIVE_VIRTIO_SND.lock();
    if let Some(ref mut snd) = *guard {
        snd.trigger_test_tone::<H>(vol_pct, mono)
    } else if a2dp_sent {
        Ok(())
    } else {
        Err("no live virtio-snd or bt-a2dp")
    }
}

/// 彙整所有經核心真實探測之音訊輸出裝置清單，供「系統設定 → 聲音」顯示
pub fn collect_live_audio_output_devices() -> Vec<AudioOutputDeviceInfo> {
    let mut out = Vec::new();
    {
        let guard = LIVE_VIRTIO_SND.lock();
        if let Some(ref snd) = *guard {
            for i in 0..snd.output_stream_count {
                if let Some(st) = snd.output_streams[i] {
                    let ch_lbl = if st.channels >= 2 { "Stereo" } else { "Mono" };
                    let khz = st.sample_rate_hz / 1000;
                    let name = format!("VirtIO Sound PCM{} ({}kHz {})", st.stream_id, khz, ch_lbl);
                    out.push(AudioOutputDeviceInfo {
                        name,
                        kind: AudioDeviceKind::VirtioSoundPci,
                        connected: true,
                    });
                }
            }
        }
    }
    {
        let hda = DETECTED_HDA_CONTROLLERS.lock();
        for i in 0..hda.1 {
            if let Some(info) = hda.0[i] {
                let name = if info.vendor_id == 0x8086 {
                    format!("Intel HD Audio ({:04X}:{:04X})", info.vendor_id, info.device_id)
                } else {
                    format!("HD Audio Controller ({:04X}:{:04X})", info.vendor_id, info.device_id)
                };
                out.push(AudioOutputDeviceInfo {
                    name,
                    kind: AudioDeviceKind::IntelHda,
                    connected: true,
                });
            }
        }
    }
    for bt_dev in crate::bt_hci::collect_connected_bt_a2dp_audio_devices() {
        out.push(bt_dev);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syscall::BOOT_TEST_MUTEX;
    use kernel_hal::MockHal;
    use services_virtio_core::{AVAIL_OFFSET, DESC_OFFSET, USED_OFFSET, VIRTIO_F_VERSION_1};

    struct MockFrameAlloc {
        next_pa: PhysAddr,
    }

    impl MockFrameAlloc {
        fn new(base: PhysAddr) -> Self {
            Self { next_pa: base }
        }
    }

    impl FrameAllocator for MockFrameAlloc {
        fn alloc_frame_4k(&mut self) -> Option<PhysAddr> {
            let pa = self.next_pa;
            self.next_pa += PAGE_4K;
            Some(pa)
        }
        fn free_frame_4k(&mut self, _pa: PhysAddr) {}
    }

    struct MockSndTransport {
        status: u8,
        ctrl_pa: PhysAddr,
        tx_pa: PhysAddr,
        ctrl_used_idx: u16,
        tx_used_idx: u16,
        started: bool,
        stop_count: usize,
        tx_packets_seen: usize,
        last_pcm_nonzero: bool,
        last_pcm_mono_identical: bool,
    }

    impl MockSndTransport {
        fn new() -> Self {
            Self {
                status: 0,
                ctrl_pa: 0,
                tx_pa: 0,
                ctrl_used_idx: 0,
                tx_used_idx: 0,
                started: false,
                stop_count: 0,
                tx_packets_seen: 0,
                last_pcm_nonzero: false,
                last_pcm_mono_identical: false,
            }
        }
    }

    impl VirtioTransport for MockSndTransport {
        fn device_id(&self) -> u32 { VIRTIO_DEV_SND }
        fn version(&self) -> u8 { 2 }
        fn read_status(&self) -> u8 { self.status }
        fn write_status(&mut self, s: u8) { self.status = s; }
        fn read_device_features(&mut self) -> u64 { VIRTIO_F_VERSION_1 }
        fn write_driver_features(&mut self, _f: u64) {}
        fn queue_max_size(&mut self, _q: u16) -> u16 { 32 }
        fn setup_queue(&mut self, q: u16, _size: u16, page_iova: u64) -> Result<(), services_virtio_core::VirtioError> {
            if q == SND_CTRL_QUEUE {
                self.ctrl_pa = page_iova;
            } else if q == SND_TX_QUEUE {
                self.tx_pa = page_iova;
            }
            Ok(())
        }
        fn notify_queue(&mut self, q: u16) {
            if q == SND_CTRL_QUEUE {
                let _ = MockHal::with_phys_frame_mut(self.ctrl_pa, 12, |page| {
                    let avail_idx = u16::from_le_bytes([page[AVAIL_OFFSET + 2], page[AVAIL_OFFSET + 3]]);
                    while self.ctrl_used_idx != avail_idx {
                        let slot = (self.ctrl_used_idx % QUEUE_SIZE_16) as usize;
                        let head = u16::from_le_bytes([
                            page[AVAIL_OFFSET + 4 + slot * 2],
                            page[AVAIL_OFFSET + 5 + slot * 2],
                        ]);
                        let d0 = DESC_OFFSET + (head as usize) * 16;
                        let req_addr = u64::from_le_bytes(page[d0..d0 + 8].try_into().unwrap());
                        let next_id = u16::from_le_bytes([page[d0 + 14], page[d0 + 15]]);
                        let d1 = DESC_OFFSET + (next_id as usize) * 16;
                        let resp_addr = u64::from_le_bytes(page[d1..d1 + 8].try_into().unwrap());
                        let req_off = (req_addr - self.ctrl_pa) as usize;
                        let resp_off = (resp_addr - self.ctrl_pa) as usize;
                        let code = u32::from_le_bytes(page[req_off..req_off + 4].try_into().unwrap());

                        page[resp_off..resp_off + 4].copy_from_slice(&VIRTIO_SND_S_OK.to_le_bytes());
                        if code == VIRTIO_SND_R_PCM_INFO {
                            // Stream 0: OUTPUT 48kHz Stereo S16
                            let s0 = resp_off + 4;
                            page[s0 + 8..s0 + 16].copy_from_slice(&(1u64 << VIRTIO_SND_PCM_FMT_S16).to_le_bytes());
                            page[s0 + 16..s0 + 24].copy_from_slice(&(1u64 << VIRTIO_SND_PCM_RATE_48000).to_le_bytes());
                            page[s0 + 24] = VIRTIO_SND_D_OUTPUT;
                            page[s0 + 25] = 1;
                            page[s0 + 26] = 2;
                            // Stream 1: INPUT
                            let s1 = resp_off + 4 + 32;
                            page[s1 + 24] = VIRTIO_SND_D_INPUT;
                            page[s1 + 25] = 1;
                            page[s1 + 26] = 1;
                        } else if code == VIRTIO_SND_R_PCM_START {
                            self.started = true;
                        } else if code == VIRTIO_SND_R_PCM_STOP {
                            self.started = false;
                            self.stop_count += 1;
                        }

                        let u_slot = (self.ctrl_used_idx % QUEUE_SIZE_16) as usize;
                        let u_off = USED_OFFSET + 4 + u_slot * 8;
                        page[u_off..u_off + 4].copy_from_slice(&(head as u32).to_le_bytes());
                        page[u_off + 4..u_off + 8].copy_from_slice(&68u32.to_le_bytes());
                        self.ctrl_used_idx = self.ctrl_used_idx.wrapping_add(1);
                        page[USED_OFFSET + 2..USED_OFFSET + 4].copy_from_slice(&self.ctrl_used_idx.to_le_bytes());
                    }
                });
            } else if q == SND_TX_QUEUE {
                let mut completed_pcm_pas = [0u64; SND_PCM_SLOTS];
                let mut n_pas = 0usize;
                let _ = MockHal::with_phys_frame_mut(self.tx_pa, 12, |page| {
                    let avail_idx = u16::from_le_bytes([page[AVAIL_OFFSET + 2], page[AVAIL_OFFSET + 3]]);
                    while self.tx_used_idx != avail_idx {
                        let slot = (self.tx_used_idx % QUEUE_SIZE_16) as usize;
                        let head = u16::from_le_bytes([
                            page[AVAIL_OFFSET + 4 + slot * 2],
                            page[AVAIL_OFFSET + 5 + slot * 2],
                        ]);
                        let d0 = DESC_OFFSET + (head as usize) * 16;
                        let d1_id = u16::from_le_bytes([page[d0 + 14], page[d0 + 15]]);
                        let d1 = DESC_OFFSET + (d1_id as usize) * 16;
                        let pcm_pa = u64::from_le_bytes(page[d1..d1 + 8].try_into().unwrap());
                        if n_pas < SND_PCM_SLOTS {
                            completed_pcm_pas[n_pas] = pcm_pa;
                            n_pas += 1;
                        }
                        let d2_id = u16::from_le_bytes([page[d1 + 14], page[d1 + 15]]);
                        let d2 = DESC_OFFSET + (d2_id as usize) * 16;
                        let stat_addr = u64::from_le_bytes(page[d2..d2 + 8].try_into().unwrap());
                        let stat_off = (stat_addr - self.tx_pa) as usize;
                        page[stat_off..stat_off + 4].copy_from_slice(&VIRTIO_SND_S_OK.to_le_bytes());

                        let u_slot = (self.tx_used_idx % QUEUE_SIZE_16) as usize;
                        let u_off = USED_OFFSET + 4 + u_slot * 8;
                        page[u_off..u_off + 4].copy_from_slice(&(head as u32).to_le_bytes());
                        page[u_off + 4..u_off + 8].copy_from_slice(&8u32.to_le_bytes());
                        self.tx_used_idx = self.tx_used_idx.wrapping_add(1);
                        page[USED_OFFSET + 2..USED_OFFSET + 4].copy_from_slice(&self.tx_used_idx.to_le_bytes());
                        self.tx_packets_seen += 1;
                    }
                });
                for &pa in &completed_pcm_pas[..n_pas] {
                    let _ = MockHal::with_phys_frame_mut(pa, 12, |buf| {
                        let mut any_nz = false;
                        let mut all_eq = true;
                        for f in (0..SND_PERIOD_BYTES).step_by(4) {
                            let l = i16::from_le_bytes([buf[f], buf[f + 1]]);
                            let r = i16::from_le_bytes([buf[f + 2], buf[f + 3]]);
                            if l != 0 || r != 0 {
                                any_nz = true;
                            }
                            if l != r {
                                all_eq = false;
                            }
                        }
                        self.last_pcm_nonzero = any_nz;
                        self.last_pcm_mono_identical = all_eq;
                    });
                }
            }
        }
        fn ack_interrupt(&mut self) -> u32 { 1 }
        fn read_config_u8(&self, off: usize) -> u8 {
            let cfg: [u8; 12] = [0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0]; // streams = 2
            cfg.get(off).copied().unwrap_or(0)
        }
        fn write_config_u8(&mut self, _off: usize, _val: u8) {}
    }

    #[test]
    fn verify_x5b_virtio_snd_probe_prepare_play_mono_and_stop() {
        let _lock = BOOT_TEST_MUTEX.lock();
        let mut cspace = CSpace::new(0);
        let mut alloc = MockFrameAlloc::new(0x0020_0000);
        let tr = MockSndTransport::new();

        let mut snd = bind_virtio_snd_device::<MockHal, _, _>(&mut cspace, tr, 0x0001_0019, &mut alloc)
            .expect("bind_virtio_snd_device must succeed");
        assert_eq!(snd.output_stream_count, 1);
        assert_eq!(snd.output_streams[0].unwrap().sample_rate_hz, 48_000);
        assert_eq!(snd.output_streams[0].unwrap().channels, 2);
        assert!(snd.prepared);

        // 播放 75% 單聲道測試音，應寫入非零且左右聲道完全相同之 PCM 樣本並於結束後自動 STOP
        snd.trigger_test_tone::<MockHal>(75, true).expect("play tone");
        assert!(snd.transport.tx_packets_seen > 0);
        assert!(snd.transport.last_pcm_nonzero);
        assert!(snd.transport.last_pcm_mono_identical);

        for _ in 0..128 {
            snd.poll_tx::<MockHal>();
        }
        assert!(!snd.streaming);
        assert_eq!(snd.transport.stop_count, 1);
        assert_eq!(snd.tx_periods_submitted, snd.tx_periods_completed);
        snd.release(&mut cspace, &mut alloc);
    }

    #[test]
    fn verify_x5b_hda_pci_detection_and_honest_empty_list() {
        let _lock = BOOT_TEST_MUTEX.lock();
        reset_live_virtio_snd();
        reset_detected_hda_controllers();
        assert!(collect_live_audio_output_devices().is_empty());

        record_detected_hda_controller(0x8086, 0x293E, 0, 27, 0);
        let devs = collect_live_audio_output_devices();
        assert_eq!(devs.len(), 1);
        assert_eq!(devs[0].kind, AudioDeviceKind::IntelHda);
        assert!(devs[0].name.contains("Intel HD Audio"));
        reset_detected_hda_controllers();
    }
}
