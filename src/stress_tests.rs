//! Стресс-тест ядра во «враждебной сети»: все внешние подключения сразу
//! отвергаются (LOOPBACK_ONLY), Telegram без пауз переподключается восемью
//! потоками. Меряем CPU под нагрузкой и в простое, время остановки и то,
//! освобождается ли порт сразу после stop.
//!
//! Запуск: `cargo test --release --lib stress -- --ignored --nocapture 2>log`
//! Переменные: STRESS_DC_IPS (по умолчанию «2:127.0.0.1,4:127.0.0.1»),
//! STRESS_CF=0/1, STRESS_POOL, STRESS_SECS, STRESS_BLACKHOLE=1 (держать
//! TCP на 127.0.0.1:443 без ответа, как DPI, который глотает TLS).

use crate::config::*;
use crate::crypto::TrackedStream;
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::net::{TcpListener as StdListener, TcpStream as StdStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const SECRET_HEX: &str = "00112233445566778899aabbccddeeff";

fn cpu_ticks() -> u64 {
    let s = std::fs::read_to_string("/proc/self/stat").unwrap();
    let rest = &s[s.rfind(')').unwrap() + 2..];
    let f: Vec<&str> = rest.split_whitespace().collect();
    f[11].parse::<u64>().unwrap() + f[12].parse::<u64>().unwrap()
}

fn threads() -> usize {
    std::fs::read_dir("/proc/self/task").map(|d| d.count()).unwrap_or(0)
}

fn fds() -> usize {
    std::fs::read_dir("/proc/self/fd").map(|d| d.count()).unwrap_or(0)
}

/// Handshake obfuscated2 от «Telegram» и шифратор клиента после него.
fn client_handshake(secret: &[u8], dc: i16) -> ([u8; 64], TrackedStream) {
    loop {
        let mut nonce = [0u8; 64];
        rand::thread_rng().fill_bytes(&mut nonce);
        if nonce[0] == 0xef {
            continue;
        }
        nonce[56..60].copy_from_slice(&[0xDD; 4]);
        nonce[60..62].copy_from_slice(&dc.to_le_bytes());
        let mut h = Sha256::new();
        h.update(&nonce[8..40]);
        h.update(secret);
        let mut enc = TrackedStream::new(&h.finalize(), &nonce[40..56]);
        let mut encrypted = nonce;
        enc.xor(&mut encrypted);
        let mut hs = nonce;
        hs[56..].copy_from_slice(&encrypted[56..]);
        if crate::proxy::is_http_transport(&hs) {
            continue;
        }
        return (hs, enc);
    }
}

fn env_or(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.to_string())
}

#[test]
#[ignore]
fn stress_hostile_network() {
    LOOPBACK_ONLY.store(true, Ordering::SeqCst);
    let secret = hex::decode(SECRET_HEX).unwrap();
    let port: u16 = 18555;
    let dc_ips = env_or("STRESS_DC_IPS", "2:127.0.0.1,4:127.0.0.1");
    let cf = env_or("STRESS_CF", "1") == "1";
    let pool: i32 = env_or("STRESS_POOL", "6").parse().unwrap();
    let secs: u64 = env_or("STRESS_SECS", "20").parse().unwrap();

    let blackhole_stop = Arc::new(AtomicBool::new(false));
    if env_or("STRESS_BLACKHOLE", "0") == "1" {
        match StdListener::bind("127.0.0.1:443") {
            Ok(l) => {
                let stop = blackhole_stop.clone();
                l.set_nonblocking(true).unwrap();
                std::thread::spawn(move || {
                    let mut held = Vec::new();
                    while !stop.load(Ordering::Relaxed) {
                        match l.accept() {
                            Ok((s, _)) => held.push(s),
                            Err(_) => std::thread::sleep(Duration::from_millis(20)),
                        }
                    }
                });
            }
            Err(e) => println!("blackhole on :443 unavailable: {}", e),
        }
    }

    crate::set_pool_size(pool);
    crate::set_cfproxy_config(cf, "");
    crate::set_cf_h2_media(true);
    crate::set_verbose(false);
    let threads_before = threads();
    assert_eq!(crate::start_proxy("127.0.0.1", port, &dc_ips, SECRET_HEX, false), 0);

    let stop = Arc::new(AtomicBool::new(false));
    let conns = Arc::new(AtomicU64::new(0));
    let held_ms = Arc::new(AtomicU64::new(0));
    let cpu0 = cpu_ticks();
    let t0 = Instant::now();
    let mut workers = Vec::new();
    for w in 0..8usize {
        let (stop, conns, held_ms, secret) = (stop.clone(), conns.clone(), held_ms.clone(), secret.clone());
        workers.push(std::thread::spawn(move || {
            const DCS: [i16; 8] = [2, -2, 4, -4, 1, 3, -2, 5];
            let mut i = w;
            while !stop.load(Ordering::Relaxed) {
                let Ok(mut s) = StdStream::connect(("127.0.0.1", port)) else {
                    std::thread::sleep(Duration::from_millis(20));
                    continue;
                };
                let _ = s.set_read_timeout(Some(Duration::from_millis(500)));
                let (hs, mut enc) = client_handshake(&secret, DCS[i % DCS.len()]);
                i += 1;
                let started = Instant::now();
                if s.write_all(&hs).is_ok() {
                    let mut pkt = vec![0u8; 44];
                    pkt[..4].copy_from_slice(&40u32.to_le_bytes());
                    rand::thread_rng().fill_bytes(&mut pkt[4..]);
                    enc.xor(&mut pkt);
                    let _ = s.write_all(&pkt);
                    let mut buf = [0u8; 4096];
                    // Ждём закрытия прокси (до 20 с), как Telegram.
                    while !stop.load(Ordering::Relaxed) && started.elapsed() < Duration::from_secs(20) {
                        match s.read(&mut buf) {
                            Ok(0) => break,
                            Ok(_) => {}
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock || e.kind() == std::io::ErrorKind::TimedOut => {}
                            Err(_) => break,
                        }
                    }
                }
                held_ms.fetch_add(started.elapsed().as_millis() as u64, Ordering::Relaxed);
                conns.fetch_add(1, Ordering::Relaxed);
            }
        }));
    }
    std::thread::sleep(Duration::from_secs(secs));
    let peak_threads = threads();
    let peak_fds = fds();
    stop.store(true, Ordering::SeqCst);
    for w in workers {
        w.join().unwrap();
    }
    let busy = cpu_ticks() - cpu0;
    let busy_secs = t0.elapsed().as_secs_f64();
    let n = conns.load(Ordering::Relaxed).max(1);

    let cpu1 = cpu_ticks();
    std::thread::sleep(Duration::from_secs(10));
    let idle = cpu_ticks() - cpu1;
    println!("stats: {}", crate::stats_summary());

    let t = Instant::now();
    assert_eq!(crate::stop_proxy(), 0);
    let stop_ms = t.elapsed().as_millis();
    let rebind = StdListener::bind(("127.0.0.1", port)).map(|_| ()).map_err(|e| e.to_string());
    blackhole_stop.store(true, Ordering::SeqCst);
    println!(
        "RESULT dc_ips={} cf={} pool={}: {} client connections in {:.0}s ({:.0}/s, avg held {} ms), \
         CPU busy {:.0}% of one core, idle {:.1}%, threads {}->{}, fds {}, stop {} ms, port rebind: {}",
        dc_ips,
        cf,
        pool,
        n,
        busy_secs,
        n as f64 / busy_secs,
        held_ms.load(Ordering::Relaxed) / n,
        busy as f64 / busy_secs,
        idle as f64 / 10.0,
        threads_before,
        peak_threads,
        peak_fds,
        stop_ms,
        match &rebind {
            Ok(()) => "OK".to_string(),
            Err(e) => format!("FAILED {}", e),
        }
    );
    assert!(rebind.is_ok(), "port must be free right after stop");
}

/// Ядро снимает сокет с прослушивания по shutdown копии дескриптора, пока
/// оригинал ещё открыт: порт снова можно занять (на этом держится stop).
#[test]
fn shutdown_of_listener_dup_frees_the_port() {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let listener = rt.block_on(tokio::net::TcpListener::bind("127.0.0.1:0")).unwrap();
    let port = listener.local_addr().unwrap().port();
    assert!(StdListener::bind(("127.0.0.1", port)).is_err(), "port is busy while listening");
    let dup = socket2::SockRef::from(&listener).try_clone().unwrap();
    dup.shutdown(std::net::Shutdown::Both).unwrap();
    let again = StdListener::bind(("127.0.0.1", port));
    assert!(again.is_ok(), "port must be bindable after shutdown: {:?}", again.err());
    drop(listener);
}

/// start -> клиент висит на handshake -> stop: порт свободен сразу.
#[test]
fn stop_frees_the_port_immediately() {
    LOOPBACK_ONLY.store(true, Ordering::SeqCst);
    let port = StdListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    crate::set_cfproxy_config(false, "");
    assert_eq!(crate::start_proxy("127.0.0.1", port, "", SECRET_HEX, false), 0);
    let _client = StdStream::connect(("127.0.0.1", port)).unwrap();
    std::thread::sleep(Duration::from_millis(100));
    let t = Instant::now();
    assert_eq!(crate::stop_proxy(), 0);
    assert!(t.elapsed() < Duration::from_secs(3));
    assert!(StdListener::bind(("127.0.0.1", port)).is_ok(), "port must be free right after stop");
    assert_eq!(crate::start_proxy("127.0.0.1", port, "", SECRET_HEX, false), 0, "restart on the same port");
    assert_eq!(crate::stop_proxy(), 0);
}

#[test]
fn log_ring_returns_lines_after_seq_with_levels() {
    crate::config::log_info("ring test: info line");
    crate::config::log_warn("ring test: warn\tline\nwith breaks");
    let all = crate::config::logs_since(0, 10_000);
    let ours: Vec<&str> = all.lines().filter(|l| l.contains("ring test:")).collect();
    assert!(ours.len() >= 2, "{}", all);
    let warn = ours.iter().rev().find(|l| l.contains("warn")).unwrap();
    let parts: Vec<&str> = warn.splitn(4, '\t').collect();
    assert_eq!(parts.len(), 4);
    assert_eq!(parts[2], "5", "WARN level");
    assert!(parts[1].parse::<u64>().unwrap() > 1_600_000_000_000, "unix ms timestamp");
    assert_eq!(parts[3], "ring test: warn line with breaks", "single line, no tabs");
    let seq: u64 = parts[0].parse().unwrap();
    let after = crate::config::logs_since(seq, 10_000);
    assert!(!after.contains("ring test: warn"), "lines up to seq are not repeated");
    crate::config::log_external(5, "port 1443 busy");
    assert!(crate::config::logs_since(seq, 10_000).contains("\t5\tservice: port 1443 busy"));
}

/// Вставленный целиком URL воркера/домена превращается в имя хоста.
#[test]
fn worker_and_cf_domains_are_normalized_to_hosts() {
    let list = crate::config::coerce_domain_list_str(
        "https://Calm-Bo.Darkest.Workers.dev/, wss://a.b.dev:443/apiws?x=1 c.co.uk. calm-bo.darkest.workers.dev",
    );
    assert_eq!(list, vec!["calm-bo.darkest.workers.dev", "a.b.dev", "c.co.uk"]);
    crate::set_cf_worker_domains("https://name.user.workers.dev/");
    assert_eq!(*CF_WORKER_DOMAINS.read(), vec!["name.user.workers.dev".to_string()]);
    crate::set_cf_worker_domains("");
}
