//! Run with cargo test -p portmaster-core --test dns_recovery -- --ignored.
//! Requires Linux with permission to create a disposable network namespace.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires Linux network namespaces"]
fn dns_fails_open_and_recovers() {
    use portmaster_core::{
        config::Settings,
        resolver::{build_query, parse_question},
        store::save_json,
        Action, Engine,
    };
    use std::{
        env, fs,
        net::{TcpListener, UdpSocket},
        os::unix::fs::PermissionsExt,
        process::Command,
        sync::{
            atomic::{AtomicBool, Ordering},
            Arc,
        },
        thread,
        time::{Duration, Instant},
    };

    if env::var_os("PM_RECOVERY_CHILD").is_none() {
        let status = Command::new("unshare")
            .arg("--net")
            .arg(env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "dns_fails_open_and_recovers",
                "--nocapture",
            ])
            .env("PM_RECOVERY_CHILD", "1")
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }
    assert_ne!(
        fs::read_link("/proc/self/ns/net").unwrap(),
        fs::read_link("/proc/1/ns/net").unwrap()
    );
    for args in [
        vec!["link", "set", "lo", "up"],
        vec!["addr", "add", "192.0.2.53/32", "dev", "lo"],
    ] {
        assert!(Command::new("ip").args(args).status().unwrap().success());
    }
    let dir = env::temp_dir().join(format!("pm-recovery-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    env::set_var("PM_TEST_DNS", dir.join("adapter"));
    fs::write(dir.join("adapter"), "192.0.2.53").unwrap();
    for (name, script) in [
        ("ip", "#!/bin/sh\necho 'default via 192.0.2.1 dev test0'\n"),
        ("resolvectl", "#!/bin/sh\nset -eu\n[ \"$1 $2\" = 'dns test0' ]\nif [ $# -gt 2 ]; then printf '%s' \"$3\" > \"$PM_TEST_DNS\"; else printf 'Link 2 (test0): '; cat \"$PM_TEST_DNS\"; fi\n"),
    ] {
        fs::write(dir.join(name), script).unwrap();
        fs::set_permissions(dir.join(name), fs::Permissions::from_mode(0o755)).unwrap();
    }
    env::set_var(
        "PATH",
        format!("{}:{}", dir.display(), env::var("PATH").unwrap()),
    );
    let upstream = UdpSocket::bind("192.0.2.53:53").unwrap();
    let online = Arc::new(AtomicBool::new(true));
    let serving = online.clone();
    thread::spawn(move || {
        let mut buf = [0; 1500];
        while let Ok((n, peer)) = upstream.recv_from(&mut buf) {
            let mut response = buf[..n].to_vec();
            response[2] |= 128;
            if serving.load(Ordering::Relaxed) {
                response[7] = 1;
                response.extend_from_slice(&[192, 12, 0, 1, 0, 1, 0, 0, 0, 10, 0, 4, 192, 0, 2, 9]);
            } else {
                response[3] = 2;
            }
            upstream.send_to(&response, peer).unwrap();
        }
    });

    let settings = Settings {
        auto_update: false,
        primary_doh_url: String::new(),
        fallback_doh_url: String::new(),
        ..Settings::default()
    };
    save_json(&dir.join("settings.json"), &settings).unwrap();
    let occupied = TcpListener::bind("127.0.0.1:53").unwrap();
    let engine = Engine::load_from(dir.clone());
    engine
        .add_custom_domain(Action::Block, "blocked.test")
        .unwrap();
    engine.enable_default_dns().unwrap();
    engine.start();
    let wait = |condition: &dyn Fn() -> bool| {
        let until = Instant::now() + Duration::from_secs(25);
        while !condition() {
            assert!(
                Instant::now() < until,
                "recovery timed out: {:?}",
                engine.snapshot().system_dns_error
            );
            thread::sleep(Duration::from_millis(100));
        }
    };
    let adapter = || fs::read_to_string(dir.join("adapter")).unwrap();
    wait(&|| engine.snapshot().dns_tcp_port == 5333);
    assert_eq!(adapter(), "192.0.2.53");
    drop(occupied);
    wait(&|| adapter() == "127.0.0.1");
    let query = |host| {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        socket
            .send_to(&build_query(host, 1, 7).unwrap(), "127.0.0.1:53")
            .unwrap();
        let mut bytes = [0; 1024];
        let n = socket.recv(&mut bytes).unwrap();
        assert_eq!(parse_question(&bytes[..n]).unwrap().name, host);
        bytes[3] & 15
    };
    assert_eq!(query("blocked.test"), 3);
    assert_eq!(query("allowed.test"), 0);
    engine.apply_system_dns_auto().unwrap();
    assert_eq!(
        engine.snapshot().system_dns_state.unwrap().ipv4,
        ["192.0.2.53"]
    );
    online.store(false, Ordering::Relaxed);
    wait(&|| adapter() == "192.0.2.53");
    assert!(engine.snapshot().system_dns_requested);
    online.store(true, Ordering::Relaxed);
    wait(&|| adapter() == "127.0.0.1");
    assert_eq!(query("blocked.test"), 3);
    fs::write(dir.join("adapter"), "192.0.2.53").unwrap();
    wait(&|| adapter() == "127.0.0.1");
    engine.reset_system_dns("test0").unwrap();
    thread::sleep(Duration::from_secs(6));
    assert_eq!(adapter(), "192.0.2.53");
    assert!(
        !Engine::load_from(dir.clone())
            .snapshot()
            .system_dns_requested
    );
    engine.restore_recorded_system_dns().unwrap();
    fs::remove_dir_all(dir).unwrap();
}
