// services/net-stack/src/irda.rs
//! 階段 X3-E 批 E1：原生紅外線 IrDA 協定棧（SIR 1.1 / IrLAP / IrLMP + LM-IAS + TinyTP / OBEX 1.2 檔案交換）
//! 100% 零 `unsafe`、`no_std`、零堆配置。

use crate::ppp::{ppp_fcs16, ppp_fcs16_raw, LoopbackSerialPair, SerialByteIo};

pub const SIR_BOF: u8 = 0xC0;
pub const SIR_EOF: u8 = 0xC1;
pub const SIR_CE: u8 = 0x7D;
pub const SIR_XOR: u8 = 0x20;
pub const SIR_XBOF: u8 = 0xFF;

pub const IRLAP_BROADCAST_ADDR: u8 = 0xFF;
pub const IRLAP_CTRL_XID_CMD: u8 = 0x3F;
pub const IRLAP_CTRL_XID_RSP: u8 = 0xBF;
pub const IRLAP_CTRL_SNRM: u8 = 0x93;
pub const IRLAP_CTRL_UA: u8 = 0x73;
pub const IRLAP_CTRL_DISC: u8 = 0x53;
pub const IRLAP_CTRL_RR: u8 = 0x11;

pub const LSAP_IAS: u8 = 0x00;
pub const LSAP_OBEX_DEFAULT: u8 = 0x04;
pub const IAS_OP_GET_VALUE_BY_CLASS: u8 = 0x84;

pub const OBEX_OP_CONNECT: u8 = 0x80;
pub const OBEX_OP_DISCONNECT: u8 = 0x81;
pub const OBEX_OP_PUT: u8 = 0x02;
pub const OBEX_OP_PUT_FINAL: u8 = 0x82;
pub const OBEX_OP_GET_FINAL: u8 = 0x83;

pub const OBEX_RSP_CONTINUE: u8 = 0x90;
pub const OBEX_RSP_SUCCESS: u8 = 0xA0;
pub const OBEX_RSP_NOT_FOUND: u8 = 0xC4;
pub const OBEX_RSP_FORBIDDEN: u8 = 0xC3;

pub const OBEX_HDR_NAME: u8 = 0x01;
pub const OBEX_HDR_BODY: u8 = 0x48;
pub const OBEX_HDR_END_OF_BODY: u8 = 0x49;
pub const OBEX_HDR_LENGTH: u8 = 0xC3;

pub const IRDA_MAX_SIR_FRAME: usize = 2048;
pub const IRDA_MAX_OBJECT_BYTES: usize = 4096;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum IrdaError {
    BufferTooSmall,
    InvalidFrame,
    BadFcs,
    NoPeerFound,
    ConnectRejected,
    NotConnected,
    IasLookupFailed,
    ObexRejected(u8),
    ObjectTooLarge,
    Timeout,
}

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum IrdaLinkState {
    NdmIdle = 0,
    Discovery = 1,
    IrlapConnected = 2,
    ObexReady = 3,
}

/// IrLAP 探索發現之鄰近紅外線裝置描述
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct IrdaPeerInfo {
    pub device_addr: u32,
    pub hint_bits: u16,
    pub nickname: [u8; 32],
    pub nickname_len: usize,
}

impl IrdaPeerInfo {
    pub const fn empty() -> Self {
        Self {
            device_addr: 0,
            hint_bits: 0,
            nickname: [0u8; 32],
            nickname_len: 0,
        }
    }

    pub fn nickname_str(&self) -> &str {
        core::str::from_utf8(&self.nickname[..self.nickname_len]).unwrap_or("")
    }

    pub const fn supports_obex(&self) -> bool {
        (self.hint_bits & 0x0020) != 0
    }
}

// ============================================================================
// 1. SIR (Serial Infrared) 實體幀編碼與 CRC-16 FCS 驗證
// ============================================================================

pub fn encode_sir_frame(payload: &[u8], xbof_count: usize, out: &mut [u8]) -> Result<usize, IrdaError> {
    if payload.is_empty() || payload.len() + 2 > IRDA_MAX_SIR_FRAME {
        return Err(IrdaError::BufferTooSmall);
    }
    let fcs = ppp_fcs16(payload);
    let mut pos = 0usize;
    let xbofs = xbof_count.min(12);
    if pos + xbofs + 1 >= out.len() {
        return Err(IrdaError::BufferTooSmall);
    }
    for _ in 0..xbofs {
        out[pos] = SIR_XBOF;
        pos += 1;
    }
    out[pos] = SIR_BOF;
    pos += 1;

    let fcs_bytes = [(fcs & 0xFF) as u8, (fcs >> 8) as u8];
    for &b in payload.iter().chain(fcs_bytes.iter()) {
        if b == SIR_BOF || b == SIR_EOF || b == SIR_CE {
            if pos + 2 > out.len() {
                return Err(IrdaError::BufferTooSmall);
            }
            out[pos] = SIR_CE;
            out[pos + 1] = b ^ SIR_XOR;
            pos += 2;
        } else {
            if pos + 1 > out.len() {
                return Err(IrdaError::BufferTooSmall);
            }
            out[pos] = b;
            pos += 1;
        }
    }

    if pos >= out.len() {
        return Err(IrdaError::BufferTooSmall);
    }
    out[pos] = SIR_EOF;
    pos += 1;
    Ok(pos)
}

pub fn decode_sir_frame(raw: &[u8], out_payload: &mut [u8]) -> Result<usize, IrdaError> {
    let mut tmp = [0u8; IRDA_MAX_SIR_FRAME];
    let mut tlen = 0usize;
    let mut started = false;
    let mut esc = false;

    for &b in raw {
        if !started {
            if b == SIR_BOF {
                started = true;
            }
            continue;
        }
        if b == SIR_EOF {
            break;
        }
        if esc {
            if tlen >= tmp.len() {
                return Err(IrdaError::BufferTooSmall);
            }
            tmp[tlen] = b ^ SIR_XOR;
            tlen += 1;
            esc = false;
        } else if b == SIR_CE {
            esc = true;
        } else {
            if tlen >= tmp.len() {
                return Err(IrdaError::BufferTooSmall);
            }
            tmp[tlen] = b;
            tlen += 1;
        }
    }

    if !started || esc || tlen < 4 {
        return Err(IrdaError::InvalidFrame);
    }
    if ppp_fcs16_raw(&tmp[..tlen]) != 0xF0B8 {
        return Err(IrdaError::BadFcs);
    }
    let plen = tlen - 2;
    if plen > out_payload.len() {
        return Err(IrdaError::BufferTooSmall);
    }
    out_payload[..plen].copy_from_slice(&tmp[..plen]);
    Ok(plen)
}

fn encode_utf16_be_name(name: &str, out: &mut [u8]) -> Result<usize, IrdaError> {
    let mut pos = 0usize;
    for u in name.encode_utf16() {
        if pos + 2 > out.len() {
            return Err(IrdaError::BufferTooSmall);
        }
        out[pos..pos + 2].copy_from_slice(&u.to_be_bytes());
        pos += 2;
    }
    if pos + 2 > out.len() {
        return Err(IrdaError::BufferTooSmall);
    }
    out[pos] = 0;
    out[pos + 1] = 0;
    Ok(pos + 2)
}

fn decode_utf16_be_name(raw: &[u8], out: &mut [u8; 64]) -> usize {
    let mut pos = 0usize;
    let pairs = raw.len() / 2;
    let iter = (0..pairs).map(|i| u16::from_be_bytes([raw[i * 2], raw[i * 2 + 1]]));
    for ch_res in core::char::decode_utf16(iter) {
        let ch = ch_res.unwrap_or('\u{FFFD}');
        if ch == '\0' {
            break;
        }
        let mut enc = [0u8; 4];
        let s = ch.encode_utf8(&mut enc).as_bytes();
        if pos + s.len() > out.len() {
            break;
        }
        out[pos..pos + s.len()].copy_from_slice(s);
        pos += s.len();
    }
    pos
}

// ============================================================================
// 2. IrDA OBEX 接收端 / 對等端（IrLAP + LM-IAS + TinyTP + OBEX 1.2 Server）
// ============================================================================

pub struct IrdaObexResponder {
    pub local_addr: u32,
    pub hint_bits: u16,
    pub nickname: [u8; 32],
    pub nickname_len: usize,
    pub obex_lsap: u8,
    pub conn_addr: u8,
    pub connected: bool,
    pub obex_connected: bool,
    pub received_name: [u8; 64],
    pub received_name_len: usize,
    pub received_data: [u8; IRDA_MAX_OBJECT_BYTES],
    pub received_len: usize,
    pub put_complete: bool,
    pub hosted_name: [u8; 64],
    pub hosted_name_len: usize,
    pub hosted_data: [u8; IRDA_MAX_OBJECT_BYTES],
    pub hosted_len: usize,
    rx_buf: [u8; IRDA_MAX_SIR_FRAME],
    rx_len: usize,
    in_frame: bool,
}

impl IrdaObexResponder {
    pub fn new(local_addr: u32, nickname: &str) -> Self {
        let mut s = Self {
            local_addr,
            hint_bits: 0x8220, // PDA/Computer + IrOBEX hint
            nickname: [0; 32],
            nickname_len: 0,
            obex_lsap: LSAP_OBEX_DEFAULT,
            conn_addr: 0,
            connected: false,
            obex_connected: false,
            received_name: [0; 64],
            received_name_len: 0,
            received_data: [0; IRDA_MAX_OBJECT_BYTES],
            received_len: 0,
            put_complete: false,
            hosted_name: [0; 64],
            hosted_name_len: 0,
            hosted_data: [0; IRDA_MAX_OBJECT_BYTES],
            hosted_len: 0,
            rx_buf: [0; IRDA_MAX_SIR_FRAME],
            rx_len: 0,
            in_frame: false,
        };
        let nb = nickname.as_bytes();
        let nl = nb.len().min(32);
        s.nickname[..nl].copy_from_slice(&nb[..nl]);
        s.nickname_len = nl;
        s
    }

    pub fn set_hosted_file(&mut self, name: &str, data: &[u8]) {
        let nb = name.as_bytes();
        let nl = nb.len().min(self.hosted_name.len());
        self.hosted_name[..nl].copy_from_slice(&nb[..nl]);
        self.hosted_name_len = nl;
        let dl = data.len().min(self.hosted_data.len());
        self.hosted_data[..dl].copy_from_slice(&data[..dl]);
        self.hosted_len = dl;
    }

    pub fn received_name_str(&self) -> &str {
        core::str::from_utf8(&self.received_name[..self.received_name_len]).unwrap_or("")
    }

    pub fn received_bytes(&self) -> &[u8] {
        &self.received_data[..self.received_len]
    }

    fn send_lap<S: SerialByteIo>(&mut self, io: &mut S, lap_frame: &[u8]) {
        let mut wire = [0u8; IRDA_MAX_SIR_FRAME];
        if let Ok(n) = encode_sir_frame(lap_frame, 2, &mut wire) {
            let _ = io.write_bytes(&wire[..n]);
        }
    }

    pub fn poll<S: SerialByteIo>(&mut self, io: &mut S) {
        let mut chunk = [0u8; 256];
        loop {
            let n = io.read_bytes(&mut chunk);
            if n == 0 {
                break;
            }
            for &b in &chunk[..n] {
                if b == SIR_BOF {
                    self.in_frame = true;
                    self.rx_len = 0;
                    self.rx_buf[0] = SIR_BOF;
                    self.rx_len = 1;
                } else if self.in_frame {
                    if self.rx_len < self.rx_buf.len() {
                        self.rx_buf[self.rx_len] = b;
                        self.rx_len += 1;
                    }
                    if b == SIR_EOF {
                        let mut lap = [0u8; 1600];
                        if let Ok(llen) = decode_sir_frame(&self.rx_buf[..self.rx_len], &mut lap) {
                            self.handle_lap_frame(io, &lap[..llen]);
                        }
                        self.in_frame = false;
                        self.rx_len = 0;
                    }
                }
            }
        }
    }

    fn handle_lap_frame<S: SerialByteIo>(&mut self, io: &mut S, lap: &[u8]) {
        if lap.len() < 2 {
            return;
        }
        let addr = lap[0];
        let ctrl = lap[1];

        // 1. IrLAP XID Discovery Request -> Reply with DeviceAddr + HintBits + Nickname
        if ctrl == IRLAP_CTRL_XID_CMD && lap.len() >= 11 {
            let src_peer = &lap[3..7];
            let mut rsp = [0u8; 64];
            rsp[0] = IRLAP_BROADCAST_ADDR & !0x01; // Response bit cleared
            rsp[1] = IRLAP_CTRL_XID_RSP;
            rsp[2] = 0x01; // Format ID
            rsp[3..7].copy_from_slice(&self.local_addr.to_le_bytes());
            rsp[7..11].copy_from_slice(src_peer);
            rsp[11] = 0x00; // Discovery flags
            rsp[12] = 0x00; // Slot 0
            rsp[13] = 0x00; // Version
            rsp[14..16].copy_from_slice(&self.hint_bits.to_be_bytes());
            rsp[16] = 0x00; // UTF-8 / ASCII charset
            rsp[17..17 + self.nickname_len].copy_from_slice(&self.nickname[..self.nickname_len]);
            self.send_lap(io, &rsp[..17 + self.nickname_len]);
            return;
        }

        // 2. IrLAP SNRM -> UA Connection Negotiation
        if ctrl == IRLAP_CTRL_SNRM && lap.len() >= 12 {
            let dst_addr = u32::from_le_bytes([lap[6], lap[7], lap[8], lap[9]]);
            if dst_addr != self.local_addr {
                return;
            }
            self.conn_addr = lap[10] & 0xFE;
            self.connected = true;
            self.obex_connected = false;
            let mut ua = [0u8; 12];
            ua[0] = self.conn_addr;
            ua[1] = IRLAP_CTRL_UA;
            ua[2..6].copy_from_slice(&self.local_addr.to_le_bytes());
            ua[6..10].copy_from_slice(&lap[2..6]);
            ua[10] = self.conn_addr;
            ua[11] = 0x01; // 115200 bps ready
            self.send_lap(io, &ua);
            return;
        }

        // 3. IrLAP DISC -> UA Disconnect
        if ctrl == IRLAP_CTRL_DISC && self.connected {
            self.connected = false;
            self.obex_connected = false;
            let ua = [addr & 0xFE, IRLAP_CTRL_UA];
            self.send_lap(io, &ua);
            return;
        }

        // 4. IrLAP I-Frame (bit 0 == 0) carrying IrLMP + TinyTP + OBEX
        if (ctrl & 0x01) == 0 && self.connected && lap.len() >= 5 {
            let dlsap = lap[2] & 0x7F;
            let slsap = lap[3] & 0x7F;
            let lmp_payload = &lap[4..];

            // LM-IAS GetValueByClass("OBEX", "IrDA:TinyTP:LsapSel")
            if dlsap == LSAP_IAS && !lmp_payload.is_empty() && lmp_payload[0] == IAS_OP_GET_VALUE_BY_CLASS {
                let mut rsp = [0u8; 20];
                rsp[0] = self.conn_addr;
                rsp[1] = ctrl & 0xEE; // I-frame ack
                rsp[2] = slsap;
                rsp[3] = LSAP_IAS;
                rsp[4] = IAS_OP_GET_VALUE_BY_CLASS;
                rsp[5] = 0x00; // Return code: Success
                rsp[6..8].copy_from_slice(&1u16.to_be_bytes()); // List length = 1
                rsp[8..10].copy_from_slice(&1u16.to_be_bytes()); // Object ID = 1
                rsp[10] = 0x01; // Type = Integer
                rsp[11..15].copy_from_slice(&(self.obex_lsap as u32).to_be_bytes());
                self.send_lap(io, &rsp[..15]);
                return;
            }

            // TinyTP + OBEX on obex_lsap (1-byte TinyTP credit header at lmp_payload[0])
            if dlsap == self.obex_lsap && lmp_payload.len() >= 4 {
                let obex = &lmp_payload[1..];
                self.handle_obex_pdu(io, slsap, ctrl, obex);
            }
        }
    }

    fn send_obex_reply<S: SerialByteIo>(&mut self, io: &mut S, dst_lsap: u8, ctrl: u8, obex_rsp: &[u8]) {
        let mut frame = [0u8; IRDA_MAX_SIR_FRAME];
        let total = 5 + obex_rsp.len();
        if total > frame.len() {
            return;
        }
        frame[0] = self.conn_addr;
        frame[1] = ctrl & 0xEE;
        frame[2] = dst_lsap;
        frame[3] = self.obex_lsap;
        frame[4] = 0x04; // TinyTP delta credit = 4
        frame[5..total].copy_from_slice(obex_rsp);
        self.send_lap(io, &frame[..total]);
    }

    fn handle_obex_pdu<S: SerialByteIo>(&mut self, io: &mut S, dst_lsap: u8, ctrl: u8, obex: &[u8]) {
        if obex.len() < 3 {
            return;
        }
        let op = obex[0];
        let pkt_len = u16::from_be_bytes([obex[1], obex[2]]) as usize;
        if pkt_len > obex.len() {
            return;
        }
        match op {
            OBEX_OP_CONNECT => {
                self.obex_connected = true;
                self.received_len = 0;
                self.received_name_len = 0;
                self.put_complete = false;
                let rsp = [OBEX_RSP_SUCCESS, 0x00, 0x07, 0x10, 0x00, 0x04, 0x00]; // v1.0, max_pkt=1024
                self.send_obex_reply(io, dst_lsap, ctrl, &rsp);
            }
            OBEX_OP_DISCONNECT => {
                self.obex_connected = false;
                let rsp = [OBEX_RSP_SUCCESS, 0x00, 0x03];
                self.send_obex_reply(io, dst_lsap, ctrl, &rsp);
            }
            OBEX_OP_PUT | OBEX_OP_PUT_FINAL => {
                if !self.obex_connected {
                    let rsp = [OBEX_RSP_FORBIDDEN, 0x00, 0x03];
                    self.send_obex_reply(io, dst_lsap, ctrl, &rsp);
                    return;
                }
                let mut pos = 3usize;
                while pos < pkt_len {
                    let hi = obex[pos];
                    match hi & 0xC0 {
                        0x00 | 0x40 => {
                            if pos + 3 > pkt_len {
                                break;
                            }
                            let hlen = u16::from_be_bytes([obex[pos + 1], obex[pos + 2]]) as usize;
                            if hlen < 3 || pos + hlen > pkt_len {
                                break;
                            }
                            let val = &obex[pos + 3..pos + hlen];
                            if hi == OBEX_HDR_NAME {
                                self.received_name_len = decode_utf16_be_name(val, &mut self.received_name);
                                self.received_len = 0;
                                self.put_complete = false;
                            } else if hi == OBEX_HDR_BODY || hi == OBEX_HDR_END_OF_BODY {
                                let avail = self.received_data.len().saturating_sub(self.received_len);
                                let take = val.len().min(avail);
                                self.received_data[self.received_len..self.received_len + take]
                                    .copy_from_slice(&val[..take]);
                                self.received_len += take;
                                if hi == OBEX_HDR_END_OF_BODY {
                                    self.put_complete = true;
                                }
                            }
                            pos += hlen;
                        }
                        0xC0 => {
                            pos += 5;
                        }
                        _ => {
                            pos += 2;
                        }
                    }
                }
                let code = if op == OBEX_OP_PUT_FINAL {
                    self.put_complete = true;
                    OBEX_RSP_SUCCESS
                } else {
                    OBEX_RSP_CONTINUE
                };
                let rsp = [code, 0x00, 0x03];
                self.send_obex_reply(io, dst_lsap, ctrl, &rsp);
            }
            OBEX_OP_GET_FINAL => {
                if !self.obex_connected {
                    let rsp = [OBEX_RSP_FORBIDDEN, 0x00, 0x03];
                    self.send_obex_reply(io, dst_lsap, ctrl, &rsp);
                    return;
                }
                let mut req_name = [0u8; 64];
                let mut req_name_len = 0usize;
                let mut pos = 3usize;
                while pos + 3 <= pkt_len {
                    let hi = obex[pos];
                    let hlen = u16::from_be_bytes([obex[pos + 1], obex[pos + 2]]) as usize;
                    if hlen < 3 || pos + hlen > pkt_len {
                        break;
                    }
                    if hi == OBEX_HDR_NAME {
                        req_name_len = decode_utf16_be_name(&obex[pos + 3..pos + hlen], &mut req_name);
                    }
                    pos += hlen;
                }
                if req_name_len == self.hosted_name_len
                    && &req_name[..req_name_len] == &self.hosted_name[..self.hosted_name_len]
                {
                    let mut rsp = [0u8; 1400];
                    let body_len = self.hosted_len.min(1200);
                    let total = 3 + 3 + body_len;
                    rsp[0] = OBEX_RSP_SUCCESS;
                    rsp[1..3].copy_from_slice(&(total as u16).to_be_bytes());
                    rsp[3] = OBEX_HDR_END_OF_BODY;
                    rsp[4..6].copy_from_slice(&((3 + body_len) as u16).to_be_bytes());
                    rsp[6..total].copy_from_slice(&self.hosted_data[..body_len]);
                    self.send_obex_reply(io, dst_lsap, ctrl, &rsp[..total]);
                } else {
                    let rsp = [OBEX_RSP_NOT_FOUND, 0x00, 0x03];
                    self.send_obex_reply(io, dst_lsap, ctrl, &rsp);
                }
            }
            _ => {}
        }
    }
}

// ============================================================================
// 3. IrDA OBEX 主動端（Discovery -> SNRM -> IAS -> TinyTP -> OBEX PUT/GET）
// ============================================================================

pub struct IrdaObexClient {
    pub local_addr: u32,
    state: IrdaLinkState,
    conn_addr: u8,
    local_lsap: u8,
    remote_obex_lsap: u8,
    tx_seq: u8,
    peer: IrdaPeerInfo,
    pub total_bytes_sent: u64,
    pub total_bytes_received: u64,
}

impl IrdaObexClient {
    pub const fn new(local_addr: u32) -> Self {
        Self {
            local_addr,
            state: IrdaLinkState::NdmIdle,
            conn_addr: 0x22,
            local_lsap: 0x10,
            remote_obex_lsap: 0,
            tx_seq: 0,
            peer: IrdaPeerInfo::empty(),
            total_bytes_sent: 0,
            total_bytes_received: 0,
        }
    }

    pub const fn state(&self) -> IrdaLinkState {
        self.state
    }

    pub const fn connected_peer(&self) -> IrdaPeerInfo {
        self.peer
    }

    fn exchange_frame(
        &mut self,
        pair: &mut LoopbackSerialPair,
        responder: &mut IrdaObexResponder,
        lap_tx: &[u8],
        lap_rx: &mut [u8],
    ) -> Result<usize, IrdaError> {
        let mut wire = [0u8; IRDA_MAX_SIR_FRAME];
        let wn = encode_sir_frame(lap_tx, 2, &mut wire)?;
        if pair.end_a().write_bytes(&wire[..wn]) < wn {
            return Err(IrdaError::BufferTooSmall);
        }
        responder.poll(&mut pair.end_b());

        let mut rx_raw = [0u8; IRDA_MAX_SIR_FRAME];
        let rn = pair.end_a().read_bytes(&mut rx_raw);
        if rn == 0 {
            return Err(IrdaError::Timeout);
        }
        decode_sir_frame(&rx_raw[..rn], lap_rx)
    }

    pub fn discover_peer(
        &mut self,
        pair: &mut LoopbackSerialPair,
        responder: &mut IrdaObexResponder,
    ) -> Result<IrdaPeerInfo, IrdaError> {
        self.state = IrdaLinkState::Discovery;
        let mut xid = [0u8; 14];
        xid[0] = IRLAP_BROADCAST_ADDR;
        xid[1] = IRLAP_CTRL_XID_CMD;
        xid[2] = 0x01;
        xid[3..7].copy_from_slice(&self.local_addr.to_le_bytes());
        xid[7..11].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        xid[11] = 0x01; // 6 discovery slots
        xid[12] = 0x00;
        xid[13] = 0x00;

        let mut rx = [0u8; 128];
        let n = self.exchange_frame(pair, responder, &xid, &mut rx)?;
        if n < 17 || rx[1] != IRLAP_CTRL_XID_RSP {
            self.state = IrdaLinkState::NdmIdle;
            return Err(IrdaError::NoPeerFound);
        }
        let mut info = IrdaPeerInfo::empty();
        info.device_addr = u32::from_le_bytes([rx[3], rx[4], rx[5], rx[6]]);
        info.hint_bits = u16::from_be_bytes([rx[14], rx[15]]);
        let nl = (n - 17).min(info.nickname.len());
        info.nickname[..nl].copy_from_slice(&rx[17..17 + nl]);
        info.nickname_len = nl;
        self.peer = info;
        self.state = IrdaLinkState::NdmIdle;
        Ok(info)
    }

    pub fn connect_obex(
        &mut self,
        pair: &mut LoopbackSerialPair,
        responder: &mut IrdaObexResponder,
        target_addr: u32,
    ) -> Result<u8, IrdaError> {
        // 1. IrLAP SNRM -> UA
        let mut snrm = [0u8; 12];
        snrm[0] = IRLAP_BROADCAST_ADDR;
        snrm[1] = IRLAP_CTRL_SNRM;
        snrm[2..6].copy_from_slice(&self.local_addr.to_le_bytes());
        snrm[6..10].copy_from_slice(&target_addr.to_le_bytes());
        snrm[10] = self.conn_addr;
        snrm[11] = 0x01;

        let mut rx = [0u8; 128];
        let n = self.exchange_frame(pair, responder, &snrm, &mut rx)?;
        if n < 2 || rx[1] != IRLAP_CTRL_UA {
            return Err(IrdaError::ConnectRejected);
        }
        self.state = IrdaLinkState::IrlapConnected;

        // 2. LM-IAS GetValueByClass("OBEX", "IrDA:TinyTP:LsapSel")
        let class = b"OBEX";
        let attr = b"IrDA:TinyTP:LsapSel";
        let mut ias = [0u8; 64];
        ias[0] = self.conn_addr | 0x01;
        ias[1] = (self.tx_seq & 0x07) << 1;
        self.tx_seq = self.tx_seq.wrapping_add(1);
        ias[2] = LSAP_IAS;
        ias[3] = self.local_lsap;
        ias[4] = IAS_OP_GET_VALUE_BY_CLASS;
        ias[5] = class.len() as u8;
        ias[6..6 + class.len()].copy_from_slice(class);
        let aoff = 6 + class.len();
        ias[aoff] = attr.len() as u8;
        ias[aoff + 1..aoff + 1 + attr.len()].copy_from_slice(attr);
        let ilen = aoff + 1 + attr.len();

        let n2 = self.exchange_frame(pair, responder, &ias[..ilen], &mut rx)?;
        if n2 < 15 || rx[5] != 0x00 {
            return Err(IrdaError::IasLookupFailed);
        }
        let lsap = u32::from_be_bytes([rx[11], rx[12], rx[13], rx[14]]) as u8;
        self.remote_obex_lsap = lsap;

        // 3. OBEX CONNECT over TinyTP
        let obex_conn = [OBEX_OP_CONNECT, 0x00, 0x07, 0x10, 0x00, 0x04, 0x00];
        let n3 = self.send_obex_and_recv(pair, responder, &obex_conn, &mut rx)?;
        if n3 < 3 || rx[0] != OBEX_RSP_SUCCESS {
            return Err(IrdaError::ObexRejected(rx.first().copied().unwrap_or(0)));
        }
        self.state = IrdaLinkState::ObexReady;
        Ok(lsap)
    }

    fn send_obex_and_recv(
        &mut self,
        pair: &mut LoopbackSerialPair,
        responder: &mut IrdaObexResponder,
        obex_pdu: &[u8],
        out_obex_rsp: &mut [u8],
    ) -> Result<usize, IrdaError> {
        let mut lap_tx = [0u8; IRDA_MAX_SIR_FRAME];
        let total = 5 + obex_pdu.len();
        if total > lap_tx.len() {
            return Err(IrdaError::BufferTooSmall);
        }
        lap_tx[0] = self.conn_addr | 0x01;
        lap_tx[1] = (self.tx_seq & 0x07) << 1;
        self.tx_seq = self.tx_seq.wrapping_add(1);
        lap_tx[2] = self.remote_obex_lsap;
        lap_tx[3] = self.local_lsap;
        lap_tx[4] = 0x04; // TinyTP credit
        lap_tx[5..total].copy_from_slice(obex_pdu);

        let mut lap_rx = [0u8; IRDA_MAX_SIR_FRAME];
        let rn = self.exchange_frame(pair, responder, &lap_tx[..total], &mut lap_rx)?;
        if rn < 8 {
            return Err(IrdaError::InvalidFrame);
        }
        let obex_len = rn - 5;
        if obex_len > out_obex_rsp.len() {
            return Err(IrdaError::BufferTooSmall);
        }
        out_obex_rsp[..obex_len].copy_from_slice(&lap_rx[5..rn]);
        Ok(obex_len)
    }

    pub fn obex_put_file(
        &mut self,
        pair: &mut LoopbackSerialPair,
        responder: &mut IrdaObexResponder,
        filename: &str,
        data: &[u8],
    ) -> Result<(), IrdaError> {
        if self.state != IrdaLinkState::ObexReady {
            return Err(IrdaError::NotConnected);
        }
        if data.len() > IRDA_MAX_OBJECT_BYTES {
            return Err(IrdaError::ObjectTooLarge);
        }

        let mut name_u16 = [0u8; 128];
        let nlen = encode_utf16_be_name(filename, &mut name_u16)?;
        const CHUNK_MAX: usize = 480;

        let mut offset = 0usize;
        let mut first = true;
        let mut rsp = [0u8; 64];

        while first || offset < data.len() {
            let take = (data.len() - offset).min(CHUNK_MAX);
            let is_final = offset + take >= data.len();

            let mut pdu = [0u8; 768];
            let mut pos = 3usize;
            if first {
                pdu[pos] = OBEX_HDR_NAME;
                pdu[pos + 1..pos + 3].copy_from_slice(&((3 + nlen) as u16).to_be_bytes());
                pdu[pos + 3..pos + 3 + nlen].copy_from_slice(&name_u16[..nlen]);
                pos += 3 + nlen;

                pdu[pos] = OBEX_HDR_LENGTH;
                pdu[pos + 1..pos + 5].copy_from_slice(&(data.len() as u32).to_be_bytes());
                pos += 5;
                first = false;
            }
            pdu[pos] = if is_final { OBEX_HDR_END_OF_BODY } else { OBEX_HDR_BODY };
            pdu[pos + 1..pos + 3].copy_from_slice(&((3 + take) as u16).to_be_bytes());
            pdu[pos + 3..pos + 3 + take].copy_from_slice(&data[offset..offset + take]);
            pos += 3 + take;

            pdu[0] = if is_final { OBEX_OP_PUT_FINAL } else { OBEX_OP_PUT };
            pdu[1..3].copy_from_slice(&(pos as u16).to_be_bytes());

            let rn = self.send_obex_and_recv(pair, responder, &pdu[..pos], &mut rsp)?;
            if rn < 3 {
                return Err(IrdaError::InvalidFrame);
            }
            let expected = if is_final { OBEX_RSP_SUCCESS } else { OBEX_RSP_CONTINUE };
            if rsp[0] != expected {
                return Err(IrdaError::ObexRejected(rsp[0]));
            }
            offset += take;
            self.total_bytes_sent = self.total_bytes_sent.saturating_add(take as u64);
        }
        Ok(())
    }

    pub fn obex_get_file(
        &mut self,
        pair: &mut LoopbackSerialPair,
        responder: &mut IrdaObexResponder,
        filename: &str,
        out: &mut [u8],
    ) -> Result<usize, IrdaError> {
        if self.state != IrdaLinkState::ObexReady {
            return Err(IrdaError::NotConnected);
        }
        let mut name_u16 = [0u8; 128];
        let nlen = encode_utf16_be_name(filename, &mut name_u16)?;
        let mut pdu = [0u8; 160];
        let total = 3 + 3 + nlen;
        pdu[0] = OBEX_OP_GET_FINAL;
        pdu[1..3].copy_from_slice(&(total as u16).to_be_bytes());
        pdu[3] = OBEX_HDR_NAME;
        pdu[4..6].copy_from_slice(&((3 + nlen) as u16).to_be_bytes());
        pdu[6..total].copy_from_slice(&name_u16[..nlen]);

        let mut rsp = [0u8; 1400];
        let rn = self.send_obex_and_recv(pair, responder, &pdu[..total], &mut rsp)?;
        if rn < 3 {
            return Err(IrdaError::InvalidFrame);
        }
        if rsp[0] != OBEX_RSP_SUCCESS {
            return Err(IrdaError::ObexRejected(rsp[0]));
        }
        let mut pos = 3usize;
        let mut copied = 0usize;
        while pos + 3 <= rn {
            let hi = rsp[pos];
            let hlen = u16::from_be_bytes([rsp[pos + 1], rsp[pos + 2]]) as usize;
            if hlen < 3 || pos + hlen > rn {
                break;
            }
            if hi == OBEX_HDR_BODY || hi == OBEX_HDR_END_OF_BODY {
                let body = &rsp[pos + 3..pos + hlen];
                if copied + body.len() > out.len() {
                    return Err(IrdaError::BufferTooSmall);
                }
                out[copied..copied + body.len()].copy_from_slice(body);
                copied += body.len();
            }
            pos += hlen;
        }
        self.total_bytes_received = self.total_bytes_received.saturating_add(copied as u64);
        Ok(copied)
    }

    pub fn disconnect(
        &mut self,
        pair: &mut LoopbackSerialPair,
        responder: &mut IrdaObexResponder,
    ) -> Result<(), IrdaError> {
        if self.state == IrdaLinkState::ObexReady {
            let mut rsp = [0u8; 32];
            let _ = self.send_obex_and_recv(pair, responder, &[OBEX_OP_DISCONNECT, 0, 3], &mut rsp);
        }
        if self.state != IrdaLinkState::NdmIdle {
            let mut rx = [0u8; 32];
            let _ = self.exchange_frame(pair, responder, &[self.conn_addr | 0x01, IRLAP_CTRL_DISC], &mut rx);
        }
        self.state = IrdaLinkState::NdmIdle;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_x3e1_sir_frame_escape_and_crc() {
        let data = [SIR_BOF, 0x11, SIR_CE, SIR_EOF, 0x55, 0xAA];
        let mut wire = [0u8; 64];
        let n = encode_sir_frame(&data, 4, &mut wire).unwrap();
        let mut out = [0u8; 64];
        let dlen = decode_sir_frame(&wire[..n], &mut out).unwrap();
        assert_eq!(&out[..dlen], &data);

        wire[n - 2] ^= 0x80;
        assert_eq!(decode_sir_frame(&wire[..n], &mut out), Err(IrdaError::BadFcs));
    }

    #[test]
    fn verify_x3e1_irda_discovery_ias_and_obex_put_get_unicode() {
        let mut pair: LoopbackSerialPair = LoopbackSerialPair::new();
        let mut peer = IrdaObexResponder::new(0x1122_3344, "Liberate-Pocket");
        peer.set_hosted_file("名片.vcf", b"BEGIN:VCARD\nFN:Liberate OS\nEND:VCARD\n");

        let mut client = IrdaObexClient::new(0x5566_7788);
        let found = client.discover_peer(&mut pair, &mut peer).expect("XID discovery");
        assert_eq!(found.device_addr, 0x1122_3344);
        assert_eq!(found.nickname_str(), "Liberate-Pocket");
        assert!(found.supports_obex());

        let lsap = client.connect_obex(&mut pair, &mut peer, found.device_addr).expect("OBEX connect");
        assert_eq!(lsap, LSAP_OBEX_DEFAULT);
        assert_eq!(client.state(), IrdaLinkState::ObexReady);

        // 多塊大檔（1,200 bytes）+ 中文 UTF-16BE 檔名 PUT 傳送
        let mut big = [0u8; 1200];
        for i in 0..big.len() {
            big[i] = (i.wrapping_mul(37) & 0xFF) as u8;
        }
        client.obex_put_file(&mut pair, &mut peer, "香港行程備忘.txt", &big).expect("OBEX PUT");
        assert!(peer.put_complete);
        assert_eq!(peer.received_name_str(), "香港行程備忘.txt");
        assert_eq!(peer.received_bytes(), &big[..]);

        // OBEX GET 拉取遠端名片檔案
        let mut got = [0u8; 256];
        let gn = client.obex_get_file(&mut pair, &mut peer, "名片.vcf", &mut got).expect("OBEX GET");
        assert_eq!(&got[..gn], b"BEGIN:VCARD\nFN:Liberate OS\nEND:VCARD\n");

        // 優雅斷線
        client.disconnect(&mut pair, &mut peer).expect("IrDA disconnect");
        assert_eq!(client.state(), IrdaLinkState::NdmIdle);
        assert!(!peer.connected);
    }
}
