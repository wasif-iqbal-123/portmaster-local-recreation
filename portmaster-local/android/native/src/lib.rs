mod tunnel;

use jni::{
    objects::{JClass, JString},
    sys::{jboolean, jint, jlong, jstring},
    JNIEnv,
};
use portmaster_core::{Engine, FiltersConfig};
use std::{
    fs::File,
    os::fd::FromRawFd,
    path::PathBuf,
    sync::{
        atomic::{AtomicI64, Ordering},
        Arc, OnceLock,
    },
};

static ENGINE: OnceLock<Arc<Engine>> = OnceLock::new();
static GENERATION: AtomicI64 = AtomicI64::new(0);

#[no_mangle]
pub extern "system" fn Java_com_portmaster_local_Mobile_init(
    mut env: JNIEnv,
    _: JClass,
    directory: JString,
) -> jboolean {
    let Ok(dir) = env.get_string(&directory) else {
        return 0;
    };
    let dir = PathBuf::from(String::from(dir));
    let engine = ENGINE.get_or_init(|| {
        // Use a small initial inventory on phones. Desktop and mobile share
        // the parser, allow/block precedence, cache and scheduled updater.
        let path = dir.join("filters.json");
        if !path.exists() {
            let mut config = FiltersConfig::default();
            for source in &mut config.sources {
                source.enabled = matches!(
                    source.id.as_str(),
                    "AA-AD" | "17-MAL" | "17-PSH" | "17-UNBREAK"
                );
            }
            let _ = portmaster_core::store::save_json(&path, &config);
        }
        Engine::load_from(dir)
    });
    engine.start_mobile();
    1
}

#[no_mangle]
pub extern "system" fn Java_com_portmaster_local_Mobile_healthy(
    mut env: JNIEnv,
    _: JClass,
    addresses: JString,
) -> jboolean {
    let Some(engine) = ENGINE.get() else { return 0 };
    let Ok(text) = env.get_string(&addresses) else {
        return 0;
    };
    let ips = String::from(text)
        .split_whitespace()
        .filter_map(|s| s.parse::<std::net::IpAddr>().ok())
        .filter(|ip| !ip.is_loopback() && !ip.is_unspecified())
        .collect();
    engine.set_mobile_servers(ips);
    engine.probe_upstream().is_ok() as jboolean
}

#[no_mangle]
pub extern "system" fn Java_com_portmaster_local_Mobile_epoch(_: JNIEnv, _: JClass) -> jlong {
    GENERATION.fetch_add(1, Ordering::SeqCst) + 1
}

#[no_mangle]
pub extern "system" fn Java_com_portmaster_local_Mobile_serve(
    _: JNIEnv,
    _: JClass,
    fd: jint,
    epoch: jlong,
) {
    let file = unsafe { File::from_raw_fd(fd) };
    if let Some(engine) = ENGINE.get() {
        let _ = tunnel::serve(file, engine.clone(), || {
            GENERATION.load(Ordering::SeqCst) == epoch
        });
    }
}

#[no_mangle]
pub extern "system" fn Java_com_portmaster_local_Mobile_counts(env: JNIEnv, _: JClass) -> jstring {
    let status = ENGINE
        .get()
        .map(|e| {
            let s = e.snapshot();
            format!(
                "{} filter domains / {} blocked queries",
                s.domain_count, s.stats.blocked
            )
        })
        .unwrap_or_default();
    env.new_string(status)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}
