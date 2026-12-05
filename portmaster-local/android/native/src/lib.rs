mod traffic;
mod tunnel;

use jni::{
    objects::{JClass, JObject, JString, JValue},
    sys::{jboolean, jint, jlong, jstring},
    JNIEnv,
};
use portmaster_core::{store::save_json, Action, Engine, FiltersConfig};
use serde_json::json;
use std::{
    fs::{self, File},
    io,
    os::fd::FromRawFd,
    panic::{catch_unwind, AssertUnwindSafe},
    path::Path,
    sync::{
        atomic::{AtomicU8, Ordering::SeqCst},
        Arc, LazyLock, Mutex, OnceLock,
    },
};
use tokio::sync::watch;
use tunnel::{Event, Route};

static ENGINE: OnceLock<Arc<Engine>> = OnceLock::new();
static INIT: Mutex<()> = Mutex::new(());
static ROUTE: LazyLock<watch::Sender<Route>> = LazyLock::new(|| watch::channel(Route::default()).0);
static UPDATE_REQUEST: AtomicU8 = AtomicU8::new(0);

const OLD_DEFAULTS: &[&str] = &["AA-AD", "17-MAL", "17-PSH", "17-UNBREAK"];
const ADULT_LIST: &str = "OISD-NFSW";

fn prepare_filters(dir: &Path) -> Result<(), String> {
    let path = dir.join("filters.json");
    let migrated = dir.join("adult-filter-default.json");
    match fs::read(&path) {
        Ok(bytes) => {
            if migrated.is_file() {
                return Ok(());
            }
            let mut config: FiltersConfig = serde_json::from_slice(&bytes)
                .map_err(|err| format!("Couldn't read your filter settings: {err}"))?;
            let enabled: Vec<_> = config.sources.iter().filter(|s| s.enabled).collect();
            // Android 0.1.1 exposed no list settings. Upgrade its factory setup
            // once, while preserving any separately edited configuration.
            if enabled.len() == OLD_DEFAULTS.len()
                && enabled
                    .iter()
                    .all(|s| OLD_DEFAULTS.contains(&s.id.as_str()))
            {
                if let Some(list) = config.sources.iter_mut().find(|s| s.id == ADULT_LIST) {
                    list.enabled = true;
                } else {
                    let mut list = FiltersConfig::default()
                        .sources
                        .into_iter()
                        .find(|s| s.id == ADULT_LIST)
                        .ok_or("Adult filter missing from catalog")?;
                    list.enabled = true;
                    config.sources.insert(0, list);
                }
                config.sources.sort_by_key(|source| source.id != ADULT_LIST);
                save_json(&path, &config)?;
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            let mut config = FiltersConfig::default();
            for source in &mut config.sources {
                source.enabled =
                    source.id == ADULT_LIST || OLD_DEFAULTS.contains(&source.id.as_str());
            }
            config.sources.sort_by_key(|source| source.id != ADULT_LIST);
            save_json(&path, &config)?;
        }
        Err(err) => return Err(format!("Couldn't read your filter settings: {err}")),
    }
    save_json(&migrated, &true)
}

fn engine() -> Result<&'static Arc<Engine>, String> {
    ENGINE
        .get()
        .ok_or_else(|| "Portmaster has not finished loading".to_string())
}

fn service_updates(engine: &Arc<Engine>) {
    let request = UPDATE_REQUEST.swap(0, SeqCst);
    if request != 0 && engine.update_filters(request == 2).is_err() {
        UPDATE_REQUEST.fetch_max(request, SeqCst);
    }
}

fn java_string(env: &JNIEnv<'_>, value: impl AsRef<str>) -> jstring {
    env.new_string(value.as_ref())
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

fn java_error(env: &JNIEnv<'_>, result: Result<(), String>) -> jstring {
    match result {
        Ok(()) => std::ptr::null_mut(),
        Err(err) => java_string(env, err),
    }
}

fn read_string(env: &mut JNIEnv<'_>, input: &JString<'_>) -> Result<String, String> {
    env.get_string(input)
        .map(String::from)
        .map_err(|err| err.to_string())
}

#[no_mangle]
pub extern "system" fn Java_com_portmaster_local_Mobile_init(
    mut env: JNIEnv,
    _: JClass,
    directory: JString,
) -> jstring {
    let result = (|| {
        let _guard = INIT.lock().unwrap_or_else(|e| e.into_inner());
        if ENGINE.get().is_none() {
            let name = read_string(&mut env, &directory)?;
            let dir = Path::new(&name);
            prepare_filters(dir)?;
            let _ = ENGINE.set(Engine::load_from(dir.to_owned()));
        }
        Ok(())
    })();
    java_error(&env, result)
}

#[no_mangle]
pub extern "system" fn Java_com_portmaster_local_Mobile_healthy(
    mut env: JNIEnv,
    _: JClass,
    addresses: JString,
) -> jboolean {
    let Ok(engine) = engine() else { return 0 };
    let Ok(text) = read_string(&mut env, &addresses) else {
        return 0;
    };
    let ips = text
        .split_whitespace()
        .filter_map(|address| address.parse::<std::net::IpAddr>().ok())
        .filter(|ip| !ip.is_loopback() && !ip.is_unspecified())
        .collect();
    engine.set_mobile_servers(ips);
    if engine.probe_upstream().is_err() {
        return 0;
    }
    service_updates(engine);
    engine.update_filters_if_due();
    1
}

#[no_mangle]
pub extern "system" fn Java_com_portmaster_local_Mobile_openRoute(
    _: JNIEnv,
    _: JClass,
    online: jboolean,
) -> jlong {
    let mut epoch = 0;
    ROUTE.send_modify(|route| {
        epoch = route.generation.wrapping_add(1);
        *route = Route {
            generation: epoch,
            online: online != 0,
        };
    });
    epoch
}

#[no_mangle]
pub extern "system" fn Java_com_portmaster_local_Mobile_setRoute(
    _: JNIEnv,
    _: JClass,
    epoch: jlong,
    online: jboolean,
) {
    ROUTE.send_if_modified(|route| {
        if route.generation != epoch {
            return false;
        }
        route.online = online != 0;
        true
    });
}

#[no_mangle]
pub extern "system" fn Java_com_portmaster_local_Mobile_closeRoute(
    _: JNIEnv,
    _: JClass,
    epoch: jlong,
) {
    ROUTE.send_if_modified(|route| {
        if route.generation != epoch {
            return false;
        }
        *route = Route {
            generation: epoch.wrapping_add(1),
            online: false,
        };
        true
    });
}

#[no_mangle]
pub extern "system" fn Java_com_portmaster_local_Mobile_serve(
    mut env: JNIEnv,
    _: JClass,
    fd: jint,
    epoch: jlong,
    service: JObject,
) -> jboolean {
    // The Java worker detaches this duplicate TUN descriptor and transfers
    // ownership here. The original stays with VpnService.
    let file = unsafe { File::from_raw_fd(fd) };
    let Ok(engine) = engine() else { return 0 };
    let result = catch_unwind(AssertUnwindSafe(|| {
        tunnel::serve(file, engine.clone(), ROUTE.subscribe(), epoch, |event| {
            let callback = match event {
                Event::Ready => "onTunnelReady",
                Event::DnsFailure => "onDnsFailure",
            };
            let _ = env.call_method(&service, callback, "(J)V", &[JValue::Long(epoch)]);
        })
    }))
    .unwrap_or_else(|_| Err(io::Error::other("VPN worker stopped unexpectedly")));
    if let Err(err) = &result {
        engine.log_event("error", format!("Android VPN transport: {err}"));
    }
    result.is_ok() as jboolean
}

#[no_mangle]
pub extern "system" fn Java_com_portmaster_local_Mobile_state(
    env: JNIEnv,
    _: JClass,
    can_download: jboolean,
) -> jstring {
    let Ok(engine) = engine() else {
        return java_string(&env, "{}");
    };
    if can_download != 0 {
        service_updates(engine);
    }
    let snapshot = engine.snapshot();
    let state = json!({
        "sources": snapshot.sources,
        "filter_category_order": snapshot.filter_category_order,
        "custom_blocks": snapshot.rules.custom_block,
        "domains": snapshot.domain_count,
        "blocked": snapshot.stats.blocked,
        "updating": snapshot.update_running,
        "update_current": snapshot.update_current,
    });
    java_string(&env, state.to_string())
}

#[no_mangle]
pub extern "system" fn Java_com_portmaster_local_Mobile_connections(
    env: JNIEnv,
    _: JClass,
) -> jstring {
    let rows = serde_json::to_string(&traffic::snapshot()).unwrap_or_else(|_| "[]".to_string());
    java_string(&env, rows)
}

#[no_mangle]
pub extern "system" fn Java_com_portmaster_local_Mobile_requestUpdate(
    env: JNIEnv,
    _: JClass,
) -> jstring {
    let result = engine().map(|_| {
        UPDATE_REQUEST.store(2, SeqCst);
    });
    java_error(&env, result)
}

#[no_mangle]
pub extern "system" fn Java_com_portmaster_local_Mobile_setFilter(
    mut env: JNIEnv,
    _: JClass,
    id: JString,
    category: jboolean,
    enabled: jboolean,
) -> jstring {
    let result = (|| {
        let engine = engine()?;
        let id = read_string(&mut env, &id)?;
        if category != 0 {
            engine.set_category_enabled(&id, enabled != 0)?;
        } else {
            engine.set_source_enabled(&id, enabled != 0)?;
        }
        if enabled != 0 {
            UPDATE_REQUEST.fetch_max(1, SeqCst);
        }
        Ok(())
    })();
    java_error(&env, result)
}

#[no_mangle]
pub extern "system" fn Java_com_portmaster_local_Mobile_setDomainBlocked(
    mut env: JNIEnv,
    _: JClass,
    domain: JString,
    blocked: jboolean,
) -> jstring {
    let result = (|| {
        let engine = engine()?;
        let domain = read_string(&mut env, &domain)?;
        if blocked != 0 {
            engine.add_custom_domain(Action::Block, &domain)
        } else {
            engine.remove_custom_domain(Action::Block, &domain)
        }
    })();
    java_error(&env, result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use portmaster_core::{resolver::build_query, store::load_json};

    #[test]
    fn upgrades_original_mobile_defaults_and_respects_later_choices() {
        let dir = std::env::temp_dir().join(format!(
            "portmaster-mobile-filter-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("filters.json");
        let mut initial = FiltersConfig::default();
        for source in &mut initial.sources {
            source.enabled = OLD_DEFAULTS.contains(&source.id.as_str());
        }
        save_json(&path, &initial).unwrap();
        prepare_filters(&dir).unwrap();
        let mut upgraded: FiltersConfig = load_json(&path);
        let adult = upgraded
            .sources
            .iter_mut()
            .find(|s| s.id == ADULT_LIST)
            .unwrap();
        assert!(adult.enabled);
        adult.enabled = false;
        save_json(&path, &upgraded).unwrap();
        prepare_filters(&dir).unwrap();
        let after: FiltersConfig = load_json(&path);
        assert!(
            !after
                .sources
                .iter()
                .find(|s| s.id == ADULT_LIST)
                .unwrap()
                .enabled
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn manual_block_precedes_allowlisted_parent_on_mobile() {
        let dir = std::env::temp_dir().join(format!(
            "portmaster-mobile-manual-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let engine = Engine::load_from(dir.clone());
        engine
            .add_custom_domain(Action::Allow, "example.org")
            .unwrap();
        engine
            .add_custom_domain(Action::Block, "sub.example.org")
            .unwrap();
        let query = build_query("www.sub.example.org", 1, 0x9944).unwrap();
        let (reply, blocked) = engine.handle_mobile_query(&query, false);
        assert!(blocked);
        assert_eq!(reply[3] & 15, 3);

        let query = build_query("example.com", 1, 0x9945).unwrap();
        let (reply, blocked) = engine.handle_mobile_query(&query, false);
        assert!(!blocked);
        assert_eq!(reply[3] & 15, 2);
        fs::remove_dir_all(dir).unwrap();
    }
}
