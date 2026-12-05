# Portmaster-Local

A lightweight local recreation of Portmaster: it runs its own DNS resolver and
filter list engine, records connection events, and optionally configures the OS
(Windows Firewall rules, system DNS settings) for blocking.

## Layout

- `core/` — `portmaster-core` library (resolver, filters, rules, monitor, store, platform flags)
- `src-tauri/` — Tauri 2 desktop shell (`portmaster-local` binary)
- `ui/` — static dashboard served by Tauri
- `src-tauri/tauri.conf.json` — application and bundle configuration
- `src-tauri/tauri.windows.conf.json` / `tauri.linux.conf.json` — platform bundle targets

## Platform capabilities

| Capability | Windows | Linux desktop | Android |
|---|---|---|---|
| DNS filtering | Local UDP/TCP resolver | Local UDP/TCP resolver | Local VPN with UDP/TCP DNS |
| Automatic lists | Rust engine and native TLS | Rust engine and native TLS | Rust engine and rustls |
| System-wide DNS | Windows DnsClient | systemd-resolved | Android VPN consent |
| Per-app firewall | Windows Firewall | DNS filtering only | DNS filtering only |

The Windows and Linux dashboard closes to the tray. **Quit Portmaster-Local** restores the recorded DNS settings. **Reset** also cancels future retries. Settings, rules and cached lists from earlier versions use the same per-user data directory.

On Windows, **Install at login** installs the elevated resolver and guard tasks. For the original one-time setup, quit the running app and run the installed executable with `--deploy` from an elevated terminal. This also sets Chromium DNS-over-HTTPS policy. A `--system-wide` login starts the app in the tray. Older scheduled tasks receive updated battery and execution-time settings on an elevated system-wide launch.

The Android app uses a foreground VPN service. It routes IPv4 and IPv6 TCP and UDP flows through the Rust stack and relays them directly to their destinations. UDP and TCP queries on port 53 use the local filter. The dashboard shows connection endpoints, outgoing bytes, incoming replies, list status, and custom domain blocks. Fresh installs and standard upgrades from 0.1.1 enable a small adult filter alongside ads, malware, phishing, and allow lists.

Portmaster and Karma Firewall share Android's single VPN slot. The dashboard is excluded from Recents and dismisses its task when you switch away while protection is running. Reopen it from the app icon or VPN notification. The VPN only advertises an IPv6 default route when the underlying network has one. It retains its local rules offline and checks upstream DNS when connectivity returns. Continued upstream failures release the VPN routes while Portmaster retries. After reboot, protection resumes on first unlock if it was left enabled. A custom Android Private DNS provider pauses the tunnel, and app-specific encrypted DNS can bypass domain filtering. The connection log covers TCP and UDP inside the VPN, including replies. Unsolicited traffic on a physical network interface is outside that log.

## Building on Windows

Verified prerequisites on the development machine:

- Rust 1.99.1 with the `x86_64-pc-windows-msvc` toolchain
- Visual Studio Build Tools with the C++ workload and a Windows SDK
- WebView2 runtime (required by Tauri's WebView2 window)

```powershell
cargo test --workspace
cargo build -p portmaster-local --release
# target\release\portmaster-local.exe
```

The Windows Firewall and system DNS commands require administrator rights.
Binding DNS port 53 also requires administrator rights; without elevation set
`dns_port` to 5333 in Settings and use that port explicitly.

### Windows installers

```powershell
cargo install tauri-cli --version "^2.0.0"
cargo tauri build
# targets from tauri.windows.conf.json: .msi and -setup.exe (NSIS)
```

Tauri's bundler downloads the WiX and NSIS toolchains on first use, so the
first installer build needs network access. MSI generation additionally needs
the Windows VBSCRIPT/Windows Installer scripting engine. The NSIS installer was
verified (`cargo tauri build --bundles nsis`) and is configured for
`perMachine` installs, so it appears in Program Files with an uninstall entry.
Silent per-machine install was verified (`setup.exe /S`, exit 0). Installers for the current version are in `../dist/`. The MSI
build fails here at WiX ICE validation (`LGHT0217`); enabling the VBSCRIPT
optional feature and retrying on a machine with the Windows Installer scripting
engine is required for MSI.

The repository contains only the portable source tree plus the installers; build
outputs (`target/`), offline caches (`.cargo/`, `.tools/`), test artifacts, and
logs are excluded by `../.gitignore`. This is the handoff tree for the Windows,
Linux (CachyOS), and Android builds.

## Building on Linux

Install the Tauri system dependencies, for example on Debian/Ubuntu:

```bash
sudo apt update
sudo apt install libwebkit2gtk-4.1-dev build-essential curl wget file \
  libxdo-dev libssl-dev libayatana-appindicator3-dev librsvg2-dev
```

Then:

```bash
cargo test -p portmaster-core
cargo build -p portmaster-local --release
cargo install tauri-cli --version "^2.0.0"
cargo tauri build   # targets: .deb and AppImage
```

The filter updater and DoH requests use `ureq`/native-tls on Linux, so `curl` is not
required for them. `resolvectl` (from systemd-resolved) is used for the optional
system DNS apply/reset; those calls need root. DNS port 53 needs root or
CAP_NET_BIND_SERVICE, otherwise use `dns_port = 5333`. The tray icon needs the
distro's `libayatana-appindicator` package.

An earlier Linux build and `deb`/AppImage bundles were verified in a Fedora 44
WSL environment before the T7 bootstrap/tray changes. The current tree still
needs a fresh CachyOS build/test with the tray/appindicator dependencies; the
Windows host has no Linux linker or GTK/webkit development libraries.

### CachyOS / Arch Linux

CachyOS is Arch-based and uses `pacman`, not `.deb`. You do not need a CachyOS
one-click package. Two supported routes:

**Run the AppImage**

```bash
sudo pacman -S --needed fuse2
chmod +x Portmaster-Local_0.1.0_amd64.AppImage
./Portmaster-Local_0.1.0_amd64.AppImage
```

If FUSE is unavailable, extract and run it instead:

```bash
./Portmaster-Local_0.1.0_amd64.AppImage --appimage-extract-and-run
```

The AppImage is self-contained, but AppImages built on a newer glibc can fail on
an older rolling release. If that happens, build locally rather than using the
prebuilt AppImage.

**Build natively**

```bash
sudo pacman -S --needed base-devel rust cargo gtk3 webkit2gtk-4.1 openssl librsvg libayatana-appindicator
cargo install tauri-cli --version "^2.0.0"
cargo tauri build --bundles appimage
```

This produces `target/release/bundle/appimage/Portmaster-Local_*.AppImage`.
The `.deb` package is for Debian/Ubuntu; on CachyOS use the AppImage or the
native build. `debtap` can convert the `.deb`, but that is not recommended for a
rolling Arch system.

## Building the Android APK

Use a Linux x86-64 build host with Rust, a JDK, Android platform 35, SDK build-tools 35, NDK r27d or newer, and `zip`. The Android project builds directly with the SDK tools. Its Cargo lockfile is under `android/native/`.

```sh
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
export ANDROID_PLATFORM="$ANDROID_HOME/platforms/android-35"
export ANDROID_BUILD_TOOLS="$ANDROID_HOME/build-tools/35.0.0"
export ANDROID_NDK_HOME="$ANDROID_HOME/ndk/27.3.13750724"
export APK_KEYSTORE=/path/to/private-signing-key.p12
export APK_STORE_PASS_FILE=/path/to/private-password-file
export APK_KEY_ALIAS=portmaster
bash android/build-apk.sh
```

Use a PKCS12 keystore with the same key and store password. The script verifies the APK signature and prints its supported architectures. The default output directory is `android/target/apk`. Android updates require the same signing key as the installed copy. Keep the key and password outside the repository.

## Testing DNS recovery

```sh
cargo test --locked --workspace
cargo test --locked -p portmaster-core --test dns_recovery -- --ignored
```

The second command needs permission to create a Linux network namespace. It uses a simulated adapter configuration and upstream DNS server inside that namespace. It checks port contention, UDP/TCP readiness, blocked and allowed queries, upstream loss, fallback, reapplication, and explicit reset.

## Runtime notes

- `PORTMASTER_LOCAL_DATA_DIR` selects the desktop filter data directory. `PORTMASTER_LOCAL_APP_DIR` overrides Tauri app data.
- System-wide desktop DNS needs port 53 on IPv4 loopback. A custom port can be used with clients configured to query that port directly.
- PikaOS system-wide DNS integration requires the applications on the host to resolve through systemd-resolved. Check `resolvectl status` for the active link before using **Apply on active interface**. The Debian package grants the desktop binary the capability to bind port 53.
- A failed list refresh keeps the cached list. The scheduler retries enabled sources automatically.
