use crate::config::*;
use crate::crypto::xor_mask_in_place;
use crate::{ldebug};
use base64::Engine;
use byteorder::{BigEndian, ByteOrder};
use rand::RngCore;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf};
use tokio::time::Instant;
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

// ---------------------------------------------------------------------------
// WS opcodes — proxy/raw_websocket.py
// ---------------------------------------------------------------------------

pub const OP_CONT: u8 = 0x0;
pub const OP_TEXT: u8 = 0x1;
pub const OP_BINARY: u8 = 0x2;
pub const OP_CLOSE: u8 = 0x8;
pub const OP_PING: u8 = 0x9;
pub const OP_PONG: u8 = 0xA;

pub const MAX_MESSAGE_LEN: u64 = 16 * 1024 * 1024;
const MAX_FRAME_PAYLOAD: u64 = 16 * 1024 * 1024;

// ---------------------------------------------------------------------------
// TLS без проверки — только для пробника Fake TLS (как CERT_NONE в
// fake_tls.probe_appdata_len оригинала: рукопожатие там не завершается).
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub(crate) struct NoVerify;

impl ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ECDSA_NISTP521_SHA512,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ED25519,
        ]
    }
}

use once_cell::sync::Lazy;

// TLS для WebSocket — как proxy/utils.py::create_ssl_context в оригинале
// (с 8797796 «Disable SSL switch»): сертификат проверяется по корням Mozilla
// (у оригинала — certifi, тот же набор). Для domain fronting (SNI
// sprinthost.ru к IP Telegram) — цепочка без проверки имени
// (check_hostname=False). Раньше порт проверку не делал вовсе.

static WEBPKI_ROOTS: Lazy<Arc<rustls::RootCertStore>> = Lazy::new(|| {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    Arc::new(roots)
});

/// Проверяет цепочку сертификата, но не имя (check_hostname=False).
#[derive(Debug)]
pub(crate) struct ChainOnlyVerifier(Arc<rustls::client::WebPkiServerVerifier>);

impl ServerCertVerifier for ChainOnlyVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        match self
            .0
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
        {
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::NotValidForName | rustls::CertificateError::NotValidForNameContext { .. },
            )) => Ok(ServerCertVerified::assertion()),
            other => other,
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.0.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.0.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_verify_schemes()
    }
}

/// Конфиг TLS для WebSocket: с проверкой имени или (fronting) только цепочки;
/// кэш сессий на 100 записей (resumption).
pub(crate) fn ws_tls_config(roots: Arc<rustls::RootCertStore>, check_hostname: bool) -> Arc<ClientConfig> {
    let mut cfg = if check_hostname {
        ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth()
    } else {
        let inner = rustls::client::WebPkiServerVerifier::builder(roots)
            .build()
            .expect("webpki verifier with Mozilla roots");
        ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(ChainOnlyVerifier(inner)))
            .with_no_client_auth()
    };
    cfg.resumption = rustls::client::Resumption::in_memory_sessions(100);
    Arc::new(cfg)
}

static TLS_CONFIG: Lazy<Arc<ClientConfig>> = Lazy::new(|| ws_tls_config(WEBPKI_ROOTS.clone(), true));
static TLS_CONFIG_FRONTING: Lazy<Arc<ClientConfig>> = Lazy::new(|| ws_tls_config(WEBPKI_ROOTS.clone(), false));

// ---------------------------------------------------------------------------
// DpiStream — TCP-поток, который режет первый пакет для обхода DPI
// (идея из pvtarget-glitch/tg-ws-proxy-android, сборка после блокировки
// CF-доменов 16.11.2026). TLS: первый рекорд ClientHello делится на два
// рекорда посередине SNI и уходит двумя сегментами; для сервера это штатная
// фрагментация TLS (RFC 8446 §5.1), Cloudflare её принимает. HTTP (порт 80):
// запрос делится внутри значения Host. Простой DPI разбирает только первый
// рекорд/сегмент и не видит имя целиком. Включается только для CF-маршрутов.
// ---------------------------------------------------------------------------

pub static CF_DPI_SPLIT: AtomicBool = AtomicBool::new(true);

enum SplitMode {
    Off,
    TlsSni(Vec<u8>),
    HttpHost,
}

pub struct DpiStream {
    inner: TcpStream,
    split: SplitMode,
    queue: std::collections::VecDeque<(Vec<u8>, usize)>,
}

impl DpiStream {
    fn new(inner: TcpStream, split: SplitMode) -> Self {
        DpiStream {
            inner,
            split,
            queue: std::collections::VecDeque::new(),
        }
    }

    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        while let Some((chunk, off)) = self.queue.front_mut() {
            while *off < chunk.len() {
                match Pin::new(&mut self.inner).poll_write(cx, &chunk[*off..]) {
                    Poll::Ready(Ok(0)) => return Poll::Ready(Err(std::io::ErrorKind::WriteZero.into())),
                    Poll::Ready(Ok(n)) => *off += n,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            self.queue.pop_front();
        }
        Poll::Ready(Ok(()))
    }
}

/// Делит первый TLS handshake-рекорд из `buf` на два рекорда (разрез внутри
/// SNI). None — в начале буфера нет целого handshake-рекорда.
pub fn split_tls_record(buf: &[u8], sni: &[u8]) -> Option<Vec<Vec<u8>>> {
    if buf.len() < 6 || buf[0] != 0x16 || buf[1] != 0x03 {
        return None;
    }
    let len = ((buf[3] as usize) << 8) | buf[4] as usize;
    if len < 2 || buf.len() < 5 + len {
        return None;
    }
    let payload = &buf[5..5 + len];
    let at = if sni.is_empty() {
        None
    } else {
        payload.windows(sni.len()).position(|w| w == sni)
    };
    let cut = match at {
        Some(pos) => pos + 1 + sni.len() / 2,
        None => 1,
    }
    .clamp(1, len - 1);
    let record = |part: &[u8]| {
        let mut v = Vec::with_capacity(5 + part.len());
        v.extend_from_slice(&[buf[0], buf[1], buf[2], (part.len() >> 8) as u8, part.len() as u8]);
        v.extend_from_slice(part);
        v
    };
    let mut out = vec![record(&payload[..cut]), record(&payload[cut..])];
    if buf.len() > 5 + len {
        out.push(buf[5 + len..].to_vec());
    }
    Some(out)
}

/// Делит HTTP-запрос на два куска внутри значения заголовка Host.
pub fn split_http_request(req: &[u8]) -> Option<Vec<Vec<u8>>> {
    let needle = b"\r\nHost: ";
    let pos = req.windows(needle.len()).position(|w| w == needle)?;
    let cut = pos + needle.len() + 2;
    if cut >= req.len() {
        return None;
    }
    Some(vec![req[..cut].to_vec(), req[cut..].to_vec()])
}

impl AsyncRead for DpiStream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        // Хвост первого пакета должен уйти раньше, чем мы начнём ждать ответ.
        if !this.queue.is_empty() {
            if let Poll::Ready(Err(e)) = this.poll_drain(cx) {
                return Poll::Ready(Err(e));
            }
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for DpiStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        match this.poll_drain(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
        let parts = match std::mem::replace(&mut this.split, SplitMode::Off) {
            SplitMode::Off => None,
            SplitMode::TlsSni(sni) => split_tls_record(buf, &sni),
            SplitMode::HttpHost => split_http_request(buf),
        };
        if let Some(parts) = parts {
            for part in parts {
                this.queue.push_back((part, 0));
            }
            if let Poll::Ready(Err(e)) = this.poll_drain(cx) {
                return Poll::Ready(Err(e));
            }
            return Poll::Ready(Ok(buf.len()));
        }
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        match this.poll_drain(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_flush(cx),
            other => other,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        match this.poll_drain(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

// ---------------------------------------------------------------------------
// WsHandshakeError
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct WsHandshakeError {
    pub status_code: i32,
    pub status_line: String,
    pub headers: HashMap<String, String>,
    pub location: String,
}

impl WsHandshakeError {
    pub fn is_redirect(&self) -> bool {
        matches!(self.status_code, 301 | 302 | 303 | 307 | 308)
    }
}

#[derive(Debug)]
pub enum WsError {
    Io(std::io::Error),
    Handshake(WsHandshakeError),
    Timeout,
    Canceled,
    Other(String),
}

impl WsError {
    /// asyncio.TimeoutError / TimeoutError в оригинале.
    pub fn is_timeout(&self) -> bool {
        match self {
            WsError::Timeout => true,
            WsError::Io(e) => e.kind() == std::io::ErrorKind::TimedOut,
            _ => false,
        }
    }

    pub fn compact(&self) -> String {
        match self {
            WsError::Canceled => "canceled".to_string(),
            WsError::Timeout => "timeout".to_string(),
            WsError::Handshake(h) => format!("http {}", h.status_code),
            WsError::Io(e) => {
                if e.kind() == std::io::ErrorKind::TimedOut
                    || e.kind() == std::io::ErrorKind::WouldBlock
                {
                    "timeout".to_string()
                } else {
                    e.to_string()
                }
            }
            WsError::Other(s) => s.clone(),
        }
    }
    pub fn handshake_status(&self) -> Option<i32> {
        if let WsError::Handshake(h) = self {
            Some(h.status_code)
        } else {
            None
        }
    }
    pub fn handshake(&self) -> Option<&WsHandshakeError> {
        if let WsError::Handshake(h) = self {
            Some(h)
        } else {
            None
        }
    }
}

pub fn is_http_status_error(err: &WsError, code: i32) -> bool {
    err.handshake_status() == Some(code)
}

impl From<std::io::Error> for WsError {
    fn from(e: std::io::Error) -> Self {
        WsError::Io(e)
    }
}

// ---------------------------------------------------------------------------
// RawWebSocket — порт proxy/raw_websocket.py
// Поддерживает TLS (443) и plain (80, disable_secure), SNI-fronting,
// фрагментацию (CONT/TEXT/BINARY reassembly), close reasons.
// ---------------------------------------------------------------------------

enum WsReader {
    Tls(BufReader<tokio::io::ReadHalf<TlsStream<DpiStream>>>),
    Plain(BufReader<tokio::io::ReadHalf<DpiStream>>),
}

enum WsWriter {
    Tls(tokio::io::WriteHalf<TlsStream<DpiStream>>),
    Plain(tokio::io::WriteHalf<DpiStream>),
}

pub struct RawWebSocket {
    reader: tokio::sync::Mutex<WsReader>,
    writer: tokio::sync::Mutex<WsWriter>,
    frag: tokio::sync::Mutex<Vec<u8>>,
    pub closed: AtomicBool,
    pub secure: bool,
    // dup() исходного TCP-сокета: только для неблокирующего MSG_PEEK, чтобы
    // увидеть EOF/неожиданные данные на простаивающем соединении из пула
    // (аналог reader.at_eof() / reader.exception() в pool._is_stale).
    probe: Option<socket2::Socket>,
}

impl RawWebSocket {
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Relaxed)
    }

    /// Совместимость: закрыт ли транспорт (аналог writer.transport.is_closing()).
    pub fn transport_closing(&self) -> bool {
        self.is_closed()
    }

    /// true, если простаивающее соединение больше нельзя отдавать клиенту:
    /// пир прислал FIN, ошибку или что-то (close/ping) пока WS лежал в пуле.
    pub fn peer_gone(&self) -> bool {
        let sock = match self.probe.as_ref() {
            Some(s) => s,
            None => return false,
        };
        let mut buf = [std::mem::MaybeUninit::<u8>::uninit(); 1];
        match sock.peek(&mut buf) {
            Ok(_) => true,
            Err(e) => !matches!(
                e.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
            ),
        }
    }

    /// Пул: соединение закрыто или пир уже отвалился.
    pub fn is_stale(&self) -> bool {
        self.is_closed() || self.peer_gone()
    }

    /// RawWebSocket.send_init: relay_init с жёстким таймаутом 10с;
    /// при ошибке соединение помечается закрытым.
    pub async fn send_init(&self, data: &[u8]) -> Result<(), WsError> {
        if self.is_closed() {
            return Err(WsError::Other("WebSocket closed".to_string()));
        }
        let frame = build_frame(OP_BINARY, data, true);
        self.write_frame(&frame, WS_INIT_SEND_TIMEOUT).await
    }

    pub async fn send(&self, data: &[u8]) -> Result<(), WsError> {
        if self.is_closed() {
            return Err(WsError::Other("WebSocket closed".to_string()));
        }
        let frame = build_frame(OP_BINARY, data, true);
        self.write_frame(&frame, WS_WRITE_TIMEOUT).await
    }

    /// Отправка заранее собранных фреймов (см. [`append_frame`]) одной записью.
    pub async fn send_raw_frames(&self, frames: &[u8]) -> Result<(), WsError> {
        if self.is_closed() {
            return Err(WsError::Other("WebSocket closed".to_string()));
        }
        if frames.is_empty() {
            return Ok(());
        }
        self.write_frame(frames, WS_WRITE_TIMEOUT).await
    }

    pub async fn send_batch(&self, parts: &[Vec<u8>]) -> Result<(), WsError> {
        if self.is_closed() {
            return Err(WsError::Other("WebSocket closed".to_string()));
        }
        let mut writer = self.writer.lock().await;
        for part in parts {
            let frame = build_frame(OP_BINARY, part, true);
            let res = tokio::time::timeout(WS_WRITE_TIMEOUT, write_all_match(&mut writer, &frame)).await;
            match res {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    self.closed.store(true, Ordering::Relaxed);
                    return Err(WsError::Io(e));
                }
                Err(_) => {
                    self.closed.store(true, Ordering::Relaxed);
                    return Err(WsError::Timeout);
                }
            }
        }
        Ok(())
    }

    pub async fn send_ping(&self) -> Result<(), WsError> {
        if self.is_closed() {
            return Err(WsError::Other("WebSocket closed".to_string()));
        }
        let frame = build_frame(OP_PING, &[], true);
        self.write_frame(&frame, WS_CONTROL_TIMEOUT).await
    }

    async fn write_frame(&self, frame: &[u8], timeout: Duration) -> Result<(), WsError> {
        let mut writer = self.writer.lock().await;
        let res = if timeout > Duration::ZERO {
            tokio::time::timeout(timeout, write_all_match(&mut writer, frame)).await
        } else {
            Ok(write_all_match(&mut writer, frame).await)
        };
        match res {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => {
                self.closed.store(true, Ordering::Relaxed);
                Err(WsError::Io(e))
            }
            Err(_) => {
                self.closed.store(true, Ordering::Relaxed);
                Err(WsError::Timeout)
            }
        }
    }

    // Recv с реассемблированием фрагментов (как Go/Python Recv).
    pub async fn recv(&self) -> Result<Vec<u8>, WsError> {
        loop {
            if self.is_closed() {
                return Err(WsError::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "EOF",
                )));
            }
            let (opcode, payload, fin) = match self.read_frame().await {
                Ok(v) => v,
                Err(e) => {
                    self.closed.store(true, Ordering::Relaxed);
                    return Err(e);
                }
            };
            match opcode {
                OP_CLOSE => {
                    self.closed.store(true, Ordering::Relaxed);
                    let (code, reason) = parse_close(&payload);
                    ldebug!("WS OP_CLOSE from upstream: code={:?} reason={:?}", code, reason);
                    let mut close_payload = payload;
                    if close_payload.len() > 2 {
                        close_payload.truncate(2);
                    }
                    let reply = build_frame(OP_CLOSE, &close_payload, true);
                    let _ = self.write_frame(&reply, WS_CONTROL_TIMEOUT).await;
                    return Err(WsError::Io(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "EOF",
                    )));
                }
                OP_PING => {
                    let pong = build_frame(OP_PONG, &payload, true);
                    let _ = self.write_frame(&pong, WS_CONTROL_TIMEOUT).await;
                    continue;
                }
                OP_PONG => continue,
                OP_CONT | OP_TEXT | OP_BINARY => {
                    let mut frag = self.frag.lock().await;
                    if fin && frag.is_empty() {
                        return Ok(payload);
                    }
                    if frag.len() + payload.len() > MAX_MESSAGE_LEN as usize {
                        frag.clear();
                        return Err(WsError::Other(format!(
                            "WS message too large: {} bytes",
                            frag.len() + payload.len()
                        )));
                    }
                    frag.extend_from_slice(&payload);
                    if !fin {
                        continue;
                    }
                    let msg = std::mem::take(&mut *frag);
                    return Ok(msg);
                }
                _ => continue,
            }
        }
    }

    pub async fn close(&self) {
        if self.closed.swap(true, Ordering::Relaxed) {
            return;
        }
        // Best-effort close frame + shutdown транспорта.
        let frame = build_frame(OP_CLOSE, &[], true);
        let _ = self.write_frame(&frame, WS_CONTROL_TIMEOUT).await;
        // Как _wait_close в оригинале (2ae590e): молчащий пир с полным буфером
        // не должен держать закрытие (и сокет) бесконечно.
        if let Ok(mut writer) = tokio::time::timeout(WS_CONTROL_TIMEOUT, self.writer.lock()).await {
            let _ = tokio::time::timeout(WS_CONTROL_TIMEOUT, shutdown_match(&mut writer)).await;
        }
    }

    // recv с дедлайном чтения (для bridge).
    // ВАЖНО: таймаут оборачивает только чтение ОДНОГО фрейма целиком под
    // удержанием lock, чтобы НЕ дропать future посреди read_exact (иначе
    // теряются уже прочитанные байты BufReader → рассинхрон потока).
    pub async fn recv_with_timeout(&self, dur: Duration) -> Result<Vec<u8>, WsError> {
        loop {
            if self.is_closed() {
                return Err(WsError::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "EOF",
                )));
            }
            let frame = {
                let mut reader = self.reader.lock().await;
                match tokio::time::timeout(dur, read_frame_match(&mut reader)).await {
                    Ok(Ok(v)) => v,
                    Ok(Err(e)) => {
                        self.closed.store(true, Ordering::Relaxed);
                        return Err(e);
                    }
                    Err(_) => return Err(WsError::Timeout),
                }
            };
            let (opcode, payload, fin) = frame;
            match opcode {
                OP_CLOSE => {
                    self.closed.store(true, Ordering::Relaxed);
                    let mut close_payload = payload;
                    if close_payload.len() > 2 {
                        close_payload.truncate(2);
                    }
                    let reply = build_frame(OP_CLOSE, &close_payload, true);
                    let _ = self.write_frame(&reply, WS_CONTROL_TIMEOUT).await;
                    return Err(WsError::Io(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "EOF",
                    )));
                }
                OP_PING => {
                    let pong = build_frame(OP_PONG, &payload, true);
                    let _ = self.write_frame(&pong, WS_CONTROL_TIMEOUT).await;
                    continue;
                }
                OP_PONG => continue,
                OP_CONT | OP_TEXT | OP_BINARY => {
                    let mut frag = self.frag.lock().await;
                    if fin && frag.is_empty() {
                        return Ok(payload);
                    }
                    if frag.len() + payload.len() > MAX_MESSAGE_LEN as usize {
                        frag.clear();
                        return Err(WsError::Other("WS message too large".to_string()));
                    }
                    frag.extend_from_slice(&payload);
                    if !fin {
                        continue;
                    }
                    let msg = std::mem::take(&mut *frag);
                    return Ok(msg);
                }
                _ => continue,
            }
        }
    }

    async fn read_frame(&self) -> Result<(u8, Vec<u8>, bool), WsError> {
        let mut reader = self.reader.lock().await;
        read_frame_match(&mut reader).await
    }
}

async fn write_all_match(writer: &mut WsWriter, frame: &[u8]) -> std::io::Result<()> {
    match writer {
        WsWriter::Tls(w) => w.write_all(frame).await,
        WsWriter::Plain(w) => w.write_all(frame).await,
    }
}

async fn shutdown_match(writer: &mut WsWriter) -> std::io::Result<()> {
    match writer {
        WsWriter::Tls(w) => w.shutdown().await,
        WsWriter::Plain(w) => w.shutdown().await,
    }
}

async fn read_frame_match(reader: &mut WsReader) -> Result<(u8, Vec<u8>, bool), WsError> {
    match reader {
        WsReader::Tls(r) => read_frame_generic(r).await,
        WsReader::Plain(r) => read_frame_generic(r).await,
    }
}

// Чтение одного фрейма (generic над TLS/plain reader).
async fn read_frame_generic<R>(reader: &mut BufReader<R>) -> Result<(u8, Vec<u8>, bool), WsError>
where
    R: AsyncReadExt + Unpin,
{
    let mut hdr = [0u8; 2];
    reader.read_exact(&mut hdr).await?;

    let fin = (hdr[0] & 0x80) != 0;
    let opcode = hdr[0] & 0x0F;
    let mut length = (hdr[1] & 0x7F) as u64;

    if length == 126 {
        let mut buf = [0u8; 2];
        reader.read_exact(&mut buf).await?;
        length = BigEndian::read_u16(&buf) as u64;
    } else if length == 127 {
        let mut buf = [0u8; 8];
        reader.read_exact(&mut buf).await?;
        length = BigEndian::read_u64(&buf);
    }

    let has_mask = (hdr[1] & 0x80) != 0;
    let mut mask_key = [0u8; 4];
    if has_mask {
        reader.read_exact(&mut mask_key).await?;
    }

    if length > MAX_FRAME_PAYLOAD {
        return Err(WsError::Other(format!("frame too large: {} bytes", length)));
    }
    let mut payload = vec![0u8; length as usize];
    if length > 0 {
        reader.read_exact(&mut payload).await?;
    }
    if has_mask {
        xor_mask_in_place(&mut payload, &mask_key);
    }
    Ok((opcode, payload, fin))
}

fn parse_close(payload: &[u8]) -> (Option<u16>, String) {
    if payload.len() < 2 {
        return (None, String::new());
    }
    let code = BigEndian::read_u16(&payload[..2]);
    let text = String::from_utf8_lossy(&payload[2..]).to_string();
    let name = match code {
        1000 => "normal",
        1001 => "going_away",
        1002 => "protocol_error",
        1003 => "unsupported_data",
        1006 => "abnormal",
        1007 => "bad_data",
        1008 => "policy_violation",
        1009 => "too_big",
        1010 => "missing_extension",
        1011 => "internal_error",
        _ => "",
    };
    if name.is_empty() {
        (Some(code), text)
    } else if text.is_empty() {
        (Some(code), name.to_string())
    } else {
        (Some(code), format!("{} ({})", text, name))
    }
}

// ---------------------------------------------------------------------------
// Frame builder (mask=true всегда для клиента)
// ---------------------------------------------------------------------------

/// Дописывает в `out` готовый WS-фрейм (FIN, клиентская маска). Несколько
/// фреймов в одном буфере уходят одной записью и укладываются в общие
/// TLS-записи, а не по записи на каждый мелкий MTProto-пакет.
pub fn append_frame(out: &mut Vec<u8>, opcode: u8, data: &[u8]) {
    let length = data.len();
    out.push(0x80 | opcode);
    if length < 126 {
        out.push(0x80 | length as u8);
    } else if length < 65536 {
        out.push(0x80 | 126);
        out.extend_from_slice(&(length as u16).to_be_bytes());
    } else {
        out.push(0x80 | 127);
        out.extend_from_slice(&(length as u64).to_be_bytes());
    }
    let mut mask_key = [0u8; 4];
    rand::thread_rng().fill_bytes(&mut mask_key);
    out.extend_from_slice(&mask_key);
    let start = out.len();
    out.extend_from_slice(data);
    xor_mask_in_place(&mut out[start..], &mask_key);
}

pub fn build_frame(opcode: u8, data: &[u8], mask: bool) -> Vec<u8> {
    let length = data.len();
    let fb = 0x80 | opcode;

    let mut header_size = 2;
    if mask {
        header_size += 4;
    }
    if length >= 126 && length < 65536 {
        header_size += 2;
    } else if length >= 65536 {
        header_size += 8;
    }

    let total_size = header_size + length;
    let mut result = vec![0u8; total_size];

    let mut pos = 0;
    result[pos] = fb;
    pos += 1;

    let mut mask_key = [0u8; 4];
    if mask {
        rand::thread_rng().fill_bytes(&mut mask_key);
    }

    if length < 126 {
        let mut lb = length as u8;
        if mask {
            lb |= 0x80;
        }
        result[pos] = lb;
        pos += 1;
    } else if length < 65536 {
        let mut lb = 126u8;
        if mask {
            lb |= 0x80;
        }
        result[pos] = lb;
        pos += 1;
        BigEndian::write_u16(&mut result[pos..], length as u16);
        pos += 2;
    } else {
        let mut lb = 127u8;
        if mask {
            lb |= 0x80;
        }
        result[pos] = lb;
        pos += 1;
        BigEndian::write_u64(&mut result[pos..], length as u64);
        pos += 8;
    }

    if mask {
        result[pos..pos + 4].copy_from_slice(&mask_key);
        pos += 4;
        result[pos..pos + length].copy_from_slice(data);
        xor_mask_in_place(&mut result[pos..pos + length], &mask_key);
    } else {
        result[pos..pos + length].copy_from_slice(data);
    }
    result
}

// ---------------------------------------------------------------------------
// Connection helpers — порт RawWebSocket.connect(host, domain, timeout,
// path, sni, secure) из proxy/raw_websocket.py
// ---------------------------------------------------------------------------

fn set_sock_opts(stream: &TcpStream) {
    if TCP_NODELAY {
        let _ = stream.set_nodelay(true);
    }
    // Аналог Go/Python: keepalive 30s — детект мёртвых соединений на мобиле.
    let sock = socket2::SockRef::from(stream);
    // Мёртвый пир (смена сети, NAT) обнаруживается за ~60 с, а не за ~11 мин
    // с системными интервалами Linux по умолчанию.
    let ka = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(30))
        .with_interval(Duration::from_secs(10))
        .with_retries(3);
    let _ = sock.set_tcp_keepalive(&ka);
    // proxy/raw_websocket.py::set_sock_opts — buffer_size из конфига.
    let buf = BUFFER_SIZE.load(std::sync::atomic::Ordering::Relaxed);
    if buf > 0 {
        let b = buf as usize;
        let _ = sock.set_recv_buffer_size(b);
        let _ = sock.set_send_buffer_size(b);
    }
}


pub fn ws_connect_timeout(timeout: f64) -> Duration {
    if timeout <= 0.0 {
        Duration::from_secs(5)
    } else {
        Duration::from_secs_f64(timeout)
    }
}

fn server_name(domain: &str) -> ServerName<'static> {
    ServerName::try_from(domain.to_string())
        .unwrap_or_else(|_| ServerName::IpAddress("127.0.0.1".parse::<IpAddr>().unwrap().into()))
}

fn handshake_error(status_code: i32, status_line: String, headers: HashMap<String, String>) -> WsError {
    let location = headers.get("location").cloned().unwrap_or_default();
    WsError::Handshake(WsHandshakeError {
        status_code,
        status_line,
        headers,
        location,
    })
}

/// HTTP Upgrade поверх уже установленного транспорта. Заголовки 1-в-1 как в
/// proxy/raw_websocket.py (без User-Agent). Все стадии делят один дедлайн.
async fn ws_upgrade<R, W>(
    read_half: R,
    mut write_half: W,
    domain: &str,
    path: &str,
    deadline: Instant,
) -> Result<(BufReader<R>, W), WsError>
where
    R: AsyncReadExt + Unpin,
    W: AsyncWriteExt + Unpin,
{
    let mut ws_key_bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut ws_key_bytes);
    let ws_key = base64::engine::general_purpose::STANDARD.encode(ws_key_bytes);
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {}\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: binary\r\n\r\n",
        path, domain, ws_key
    );
    match tokio::time::timeout_at(deadline, write_half.write_all(req.as_bytes())).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return Err(WsError::Io(e)),
        Err(_) => return Err(WsError::Timeout),
    }
    let mut bufreader = BufReader::with_capacity(4096, read_half);
    let (status_code, first_line, headers) = read_http_response(&mut bufreader, deadline).await?;
    if status_code == 101 {
        return Ok((bufreader, write_half));
    }
    Err(handshake_error(status_code, first_line, headers))
}

async fn read_http_response<R: AsyncReadExt + Unpin>(
    bufreader: &mut BufReader<R>,
    deadline: Instant,
) -> Result<(i32, String, HashMap<String, String>), WsError> {
    let mut response_lines: Vec<String> = Vec::new();
    let read_result = tokio::time::timeout_at(deadline, async {
        loop {
            let line = read_line(bufreader).await?;
            let line = line.trim_end_matches(['\r', '\n']).to_string();
            if line.is_empty() {
                break;
            }
            response_lines.push(line);
            if response_lines.len() > 100 {
                return Err(WsError::Other("too many HTTP headers".to_string()));
            }
        }
        Ok::<(), WsError>(())
    })
    .await;
    match read_result {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return Err(e),
        Err(_) => return Err(WsError::Timeout),
    }
    if response_lines.is_empty() {
        return Err(handshake_error(0, "empty response".to_string(), HashMap::new()));
    }
    let first_line = response_lines[0].clone();
    let parts: Vec<&str> = first_line.splitn(3, ' ').collect();
    let mut status_code = 0;
    if parts.len() >= 2 {
        status_code = parts[1].parse::<i32>().unwrap_or(0);
    }
    let mut headers = HashMap::new();
    for hl in &response_lines[1..] {
        if let Some(idx) = hl.find(':') {
            headers.insert(hl[..idx].trim().to_lowercase(), hl[idx + 1..].trim().to_string());
        }
    }
    Ok((status_code, first_line, headers))
}

async fn read_line<R: AsyncReadExt + Unpin>(reader: &mut R) -> Result<String, WsError> {
    let mut buf = Vec::with_capacity(128);
    let mut byte = [0u8; 1];
    loop {
        let n = reader.read(&mut byte).await?;
        if n == 0 {
            return Err(WsError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "EOF",
            )));
        }
        buf.push(byte[0]);
        if byte[0] == b'\n' {
            break;
        }
        if buf.len() > 16384 {
            return Err(WsError::Other("header line too long".to_string()));
        }
    }
    Ok(String::from_utf8_lossy(&buf).to_string())
}

/// TCP-подключение с приоритетом IPv4. Резолвер Android часто отдаёт IPv6
/// первым, а до Cloudflare по IPv6 TCP поднимается, но TLS виснет
/// (Flowseal/tg-ws-proxy#1695). IP-литералы подключаются как есть.
pub(crate) async fn connect_tcp_ipv4_first(dial_addr: &str, port: u16) -> std::io::Result<TcpStream> {
    outbound_allowed(dial_addr)?;
    if let Ok(ip) = dial_addr.parse::<IpAddr>() {
        return TcpStream::connect((ip, port)).await;
    }
    let mut addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((dial_addr, port)).await?.collect();
    // Стабильная сортировка: IPv4 вперёд, порядок резолвера внутри семейства сохраняется.
    addrs.sort_by_key(|a| a.is_ipv6());
    let mut last_err = None;
    for addr in addrs {
        match TcpStream::connect(addr).await {
            Ok(s) => return Ok(s),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::NotFound, format!("no addresses for {}", dial_addr))
    }))
}

/// RawWebSocket.connect(host, domain, timeout, path, sni=..., secure=...).
///
/// `dial_addr` — куда реально подключаемся (IP или hostname), `domain` — Host
/// и SNI по умолчанию, `sni` — подмена SNI для domain fronting. TCP connect,
/// TLS и Upgrade укладываются в один общий `timeout`, как в оригинале.
pub async fn ws_connect_once_full(
    dial_addr: &str,
    domain: &str,
    path: &str,
    timeout: Duration,
    sni: Option<&str>,
    secure: bool,
    dpi_split: bool,
) -> Result<RawWebSocket, WsError> {
    let dial_addr = dial_addr.trim();
    if dial_addr.is_empty() {
        return Err(WsError::Other("empty dial address".to_string()));
    }
    let path = if path.is_empty() { WS_PATH } else { path };
    let port: u16 = if secure { 443 } else { 80 };
    let deadline = Instant::now() + timeout;

    let raw_conn = match tokio::time::timeout_at(deadline, connect_tcp_ipv4_first(dial_addr, port)).await {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => {
            ldebug!("WS setup failed: host={} port={} stage=tcp error={}", dial_addr, port, e);
            return Err(WsError::Io(e));
        }
        Err(_) => return Err(WsError::Timeout),
    };
    set_sock_opts(&raw_conn);
    let probe = socket2::SockRef::from(&raw_conn).try_clone().ok();

    if !secure {
        let stream = DpiStream::new(raw_conn, if dpi_split { SplitMode::HttpHost } else { SplitMode::Off });
        let (read_half, write_half) = tokio::io::split(stream);
        let (reader, writer) = ws_upgrade(read_half, write_half, domain, path, deadline).await?;
        return Ok(RawWebSocket {
            reader: tokio::sync::Mutex::new(WsReader::Plain(reader)),
            writer: tokio::sync::Mutex::new(WsWriter::Plain(writer)),
            frag: tokio::sync::Mutex::new(Vec::new()),
            closed: AtomicBool::new(false),
            secure: false,
            probe,
        });
    }

    let cfg = if sni.is_some() {
        TLS_CONFIG_FRONTING.clone()
    } else {
        TLS_CONFIG.clone()
    };
    let connector = TlsConnector::from(cfg);
    let sni_name = sni.unwrap_or(domain);
    let sni_server = server_name(sni_name);
    let stream = DpiStream::new(
        raw_conn,
        if dpi_split { SplitMode::TlsSni(sni_name.as_bytes().to_vec()) } else { SplitMode::Off },
    );
    let tls_conn = match tokio::time::timeout_at(deadline, connector.connect(sni_server, stream)).await {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => {
            if e.kind() != std::io::ErrorKind::ConnectionReset {
                ldebug!("WS setup failed: host={} port={} stage=tls error={}", dial_addr, port, e);
            }
            return Err(WsError::Io(e));
        }
        Err(_) => return Err(WsError::Timeout),
    };

    let (read_half, write_half) = tokio::io::split(tls_conn);
    let (reader, writer) = ws_upgrade(read_half, write_half, domain, path, deadline).await?;
    Ok(RawWebSocket {
        reader: tokio::sync::Mutex::new(WsReader::Tls(reader)),
        writer: tokio::sync::Mutex::new(WsWriter::Tls(writer)),
        frag: tokio::sync::Mutex::new(Vec::new()),
        closed: AtomicBool::new(false),
        secure: true,
        probe,
    })
}

/// Подключение по IP либо по hostname; если hostname не подключился (часто —
/// заблокированный/битый системный DNS на мобильных сетях), повторяем через
/// DoH-резолв. Весь вызов ограничен общим `timeout`.
pub async fn ws_connect_full_opts(
    ip: &str,
    domain: &str,
    path: &str,
    timeout: f64,
    sni: Option<&str>,
    secure_opt: Option<bool>,
    dpi_split: bool,
) -> Result<RawWebSocket, WsError> {
    let path = if path.is_empty() { WS_PATH } else { path };
    let total = ws_connect_timeout(timeout);
    let deadline = Instant::now() + total;
    let secure = secure_opt.unwrap_or(!DISABLE_SECURE.load(Ordering::Relaxed));

    let primary_addr = if ip.trim().is_empty() {
        domain.to_string()
    } else {
        ip.trim().to_string()
    };

    let first = ws_connect_once_full(&primary_addr, domain, path, total, sni, secure, dpi_split).await;
    let err = match first {
        Ok(ws) => return Ok(ws),
        Err(e) => e,
    };
    let is_hostname = primary_addr.parse::<IpAddr>().is_err();
    if !is_hostname || err.is_timeout() || err.handshake().is_some() {
        return Err(err);
    }
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(WsError::Timeout);
    }
    let resolved = match tokio::time::timeout(remaining, crate::cfproxy::resolve_doh(domain)).await {
        Ok(Some(r)) if !r.is_empty() && r != primary_addr => r,
        Ok(_) => return Err(err),
        Err(_) => return Err(WsError::Timeout),
    };
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(WsError::Timeout);
    }
    ldebug!("WS {}: system DNS failed, retry via DoH -> {}", domain, resolved);
    ws_connect_once_full(&resolved, domain, path, remaining, sni, secure, dpi_split).await
}

/// TCP (IPv4 первым; при сломанном системном DNS — DoH, как в
/// ws_connect_full_opts) и TLS с дроблением ClientHello по SNI. Для
/// HTTP/2-транспорта медиа через Cloudflare (src/cf_h2.rs).
pub(crate) async fn tls_connect_cf(
    host: &str,
    cfg: Arc<ClientConfig>,
    dpi_split: bool,
    timeout: Duration,
) -> std::io::Result<TlsStream<DpiStream>> {
    let timed_out = || std::io::Error::new(std::io::ErrorKind::TimedOut, "connect timed out");
    let deadline = Instant::now() + timeout;
    let tcp = match tokio::time::timeout_at(deadline, connect_tcp_ipv4_first(host, 443)).await {
        Ok(Ok(c)) => c,
        Ok(Err(e)) if host.parse::<IpAddr>().is_err() => {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let ip = match tokio::time::timeout(remaining, crate::cfproxy::resolve_doh(host)).await {
                Ok(Some(ip)) if !ip.is_empty() && ip != host => ip,
                _ => return Err(e),
            };
            ldebug!("H2 {}: system DNS failed, retry via DoH -> {}", host, ip);
            tokio::time::timeout_at(deadline, connect_tcp_ipv4_first(&ip, 443))
                .await
                .map_err(|_| timed_out())??
        }
        Ok(Err(e)) => return Err(e),
        Err(_) => return Err(timed_out()),
    };
    set_sock_opts(&tcp);
    let stream = DpiStream::new(
        tcp,
        if dpi_split { SplitMode::TlsSni(host.as_bytes().to_vec()) } else { SplitMode::Off },
    );
    tokio::time::timeout_at(deadline, TlsConnector::from(cfg).connect(server_name(host), stream))
        .await
        .map_err(|_| timed_out())?
}

/// WS поверх уже подключённого plain-TCP (тесты и отладка без 80/443).
pub async fn ws_upgrade_plain(conn: TcpStream, domain: &str, path: &str, timeout: Duration) -> Result<RawWebSocket, WsError> {
    let probe = socket2::SockRef::from(&conn).try_clone().ok();
    let (r, w) = tokio::io::split(DpiStream::new(conn, SplitMode::Off));
    let (reader, writer) = ws_upgrade(r, w, domain, path, Instant::now() + timeout).await?;
    Ok(RawWebSocket {
        reader: tokio::sync::Mutex::new(WsReader::Plain(reader)),
        writer: tokio::sync::Mutex::new(WsWriter::Plain(writer)),
        frag: tokio::sync::Mutex::new(Vec::new()),
        closed: AtomicBool::new(false),
        secure: false,
        probe,
    })
}

#[cfg(test)]
mod tests {

    /// Как create_ssl_context оригинала: цепочка и имя проверяются, для
    /// fronting (check_hostname=False) — только цепочка; чужой сертификат не
    /// проходит ни там, ни там.
    #[tokio::test]
    async fn ws_tls_verifies_chain_and_name_like_upstream() {
        use rustls_pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.distinguished_name.push(rcgen::DnType::CommonName, "test ca");
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let leaf = rcgen::CertificateParams::new(vec!["kws2.web.telegram.org".to_string()])
            .unwrap()
            .signed_by(&leaf_key, &ca_cert, &ca_key)
            .unwrap();
        let rogue_key = rcgen::KeyPair::generate().unwrap();
        let rogue = rcgen::CertificateParams::new(vec!["kws2.web.telegram.org".to_string()])
            .unwrap()
            .self_signed(&rogue_key)
            .unwrap();

        async fn serve(cert: CertificateDer<'static>, key: Vec<u8>) -> std::net::SocketAddr {
            let cfg = rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(vec![cert], PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key)))
                .unwrap();
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                while let Ok((tcp, _)) = listener.accept().await {
                    let acceptor = acceptor.clone();
                    tokio::spawn(async move {
                        if let Ok(mut tls) = acceptor.accept(tcp).await {
                            let _ = tls.write_all(b"ok").await;
                            let _ = tls.shutdown().await;
                        }
                    });
                }
            });
            addr
        }
        async fn handshake(addr: std::net::SocketAddr, cfg: Arc<ClientConfig>, sni: &str) -> bool {
            let tcp = TcpStream::connect(addr).await.unwrap();
            let name = ServerName::try_from(sni.to_string()).unwrap();
            match TlsConnector::from(cfg).connect(name, tcp).await {
                Ok(mut tls) => {
                    let mut buf = [0u8; 2];
                    tls.read_exact(&mut buf).await.is_ok() && &buf == b"ok"
                }
                Err(_) => false,
            }
        }

        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca_cert.der().clone()).unwrap();
        let roots = Arc::new(roots);
        let strict = ws_tls_config(roots.clone(), true);
        let fronting = ws_tls_config(roots, false);
        let good = serve(leaf.der().clone(), leaf_key.serialize_der()).await;
        let bad = serve(rogue.der().clone(), rogue_key.serialize_der()).await;

        assert!(handshake(good, strict.clone(), "kws2.web.telegram.org").await, "valid chain and name");
        assert!(!handshake(good, strict.clone(), "sprinthost.ru").await, "name is checked without fronting");
        assert!(handshake(good, fronting.clone(), "sprinthost.ru").await, "fronting checks the chain only");
        assert!(!handshake(bad, strict, "kws2.web.telegram.org").await, "untrusted certificate");
        assert!(!handshake(bad, fronting, "sprinthost.ru").await, "untrusted certificate with fronting");
        // Боевые конфиги с корнями Mozilla собираются.
        let _ = (TLS_CONFIG.clone(), TLS_CONFIG_FRONTING.clone());
    }
    use super::*;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    async fn plain_ws_server(listener: TcpListener, response: &'static [u8], then_close: bool) {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut buf = vec![0u8; 4096];
        let mut got = Vec::new();
        loop {
            let n = sock.read(&mut buf).await.unwrap();
            got.extend_from_slice(&buf[..n]);
            if got.windows(4).any(|w| w == b"\r\n\r\n") || n == 0 {
                break;
            }
        }
        sock.write_all(response).await.unwrap();
        if then_close {
            drop(sock);
        } else {
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    }

    #[tokio::test]
    async fn upgrade_and_stale_detection() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(plain_ws_server(
            listener,
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n",
            true,
        ));
        // ws_connect_once_full дозванивается на 80 — поэтому вызываем ws_upgrade
        // напрямую поверх уже подключённого сокета.
        let conn = TcpStream::connect(addr).await.unwrap();
        let probe = socket2::SockRef::from(&conn).try_clone().ok();
        let (r, w) = tokio::io::split(DpiStream::new(conn, SplitMode::Off));
        let deadline = Instant::now() + Duration::from_secs(5);
        let (reader, writer) = ws_upgrade(r, w, "example.org", "/apiws", deadline).await.unwrap();
        let ws = RawWebSocket {
            reader: tokio::sync::Mutex::new(WsReader::Plain(reader)),
            writer: tokio::sync::Mutex::new(WsWriter::Plain(writer)),
            frag: tokio::sync::Mutex::new(Vec::new()),
            closed: AtomicBool::new(false),
            secure: false,
            probe,
        };
        server.await.unwrap();
        // Сервер закрыл соединение — пул должен счесть WS протухшим.
        let mut stale = false;
        for _ in 0..50 {
            if ws.is_stale() {
                stale = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(stale, "closed peer must be detected as stale");
    }

    #[tokio::test]
    async fn idle_connection_is_not_stale() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(plain_ws_server(
            listener,
            b"HTTP/1.1 101 Switching Protocols\r\n\r\n",
            false,
        ));
        let conn = TcpStream::connect(addr).await.unwrap();
        let probe = socket2::SockRef::from(&conn).try_clone().ok();
        let (r, w) = tokio::io::split(DpiStream::new(conn, SplitMode::Off));
        let deadline = Instant::now() + Duration::from_secs(5);
        let (reader, writer) = ws_upgrade(r, w, "example.org", "/apiws", deadline).await.unwrap();
        let ws = RawWebSocket {
            reader: tokio::sync::Mutex::new(WsReader::Plain(reader)),
            writer: tokio::sync::Mutex::new(WsWriter::Plain(writer)),
            frag: tokio::sync::Mutex::new(Vec::new()),
            closed: AtomicBool::new(false),
            secure: false,
            probe,
        };
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!ws.is_stale());
        server.abort();
    }

    #[test]
    fn tls_record_split_cuts_inside_sni() {
        let sni = b"kws2.example.com";
        let mut body = vec![0x01, 0x00, 0x00, 0x40, 0x03, 0x03];
        body.extend_from_slice(&[0xAA; 20]);
        body.extend_from_slice(sni);
        body.extend_from_slice(&[0xBB; 10]);
        let mut rec = vec![0x16, 0x03, 0x01, 0x00, body.len() as u8];
        rec.extend_from_slice(&body);
        rec.extend_from_slice(b"tail");
        let parts = split_tls_record(&rec, sni).unwrap();
        assert_eq!(parts.len(), 3);
        // Оба рекорда — handshake, вместе дают исходное тело; SNI разрезан.
        let (a, b) = (&parts[0], &parts[1]);
        assert_eq!((a[0], b[0]), (0x16, 0x16));
        assert_eq!(a.len() - 5 + b.len() - 5, body.len());
        let joined = [&a[5..], &b[5..]].concat();
        assert_eq!(joined, body);
        assert!(!a.windows(sni.len()).any(|w| w == sni) && !b.windows(sni.len()).any(|w| w == sni));
        assert_eq!(parts[2], b"tail");
        assert!(split_tls_record(b"GET / HTTP/1.1", sni).is_none());
        assert!(split_tls_record(&rec[..10], sni).is_none());
    }

    #[test]
    fn http_request_split_cuts_inside_host() {
        let req = b"GET /apiws HTTP/1.1\r\nHost: kws2.example.com\r\nUpgrade: websocket\r\n\r\n";
        let parts = split_http_request(req).unwrap();
        assert_eq!(parts.concat(), req.to_vec());
        assert!(parts[0].ends_with(b"Host: kw"));
        assert!(split_http_request(b"GET / HTTP/1.1\r\n\r\n").is_none());
    }

    #[tokio::test]
    async fn dpi_stream_sends_split_parts_in_order() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut got = Vec::new();
            sock.read_to_end(&mut got).await.unwrap();
            got
        });
        let conn = TcpStream::connect(addr).await.unwrap();
        let mut s = DpiStream::new(conn, SplitMode::HttpHost);
        let req = b"GET / HTTP/1.1\r\nHost: example.org\r\n\r\n";
        s.write_all(req).await.unwrap();
        s.write_all(b"after").await.unwrap();
        s.shutdown().await.unwrap();
        drop(s);
        assert_eq!(server.await.unwrap(), [&req[..], b"after"].concat());
    }

    #[tokio::test]
    async fn hostname_connect_works_and_prefers_ipv4() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accept = tokio::spawn(async move { listener.accept().await.unwrap().1 });
        // "localhost" обычно резолвится и в ::1, и в 127.0.0.1; слушаем
        // только IPv4 — подключение должно пойти туда.
        let s = connect_tcp_ipv4_first("localhost", port).await.unwrap();
        assert!(s.peer_addr().unwrap().is_ipv4());
        accept.await.unwrap();
    }

    #[tokio::test]
    async fn redirect_is_reported_as_handshake_error() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(plain_ws_server(
            listener,
            b"HTTP/1.1 302 Found\r\nLocation: https://example.org/\r\n\r\n",
            true,
        ));
        let conn = TcpStream::connect(addr).await.unwrap();
        let (r, w) = tokio::io::split(DpiStream::new(conn, SplitMode::Off));
        let deadline = Instant::now() + Duration::from_secs(5);
        match ws_upgrade(r, w, "example.org", "/apiws", deadline).await {
            Err(WsError::Handshake(h)) => {
                assert_eq!(h.status_code, 302);
                assert!(h.is_redirect());
                assert_eq!(h.location, "https://example.org/");
            }
            Err(e) => panic!("unexpected error: {:?}", e),
            Ok(_) => panic!("302 must not upgrade"),
        }
        server.await.unwrap();
    }
}
