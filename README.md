# Portmaster-Local

A local DNS filter with automatic blocklist updates. Windows and Linux use the Rust and Tauri desktop app. Android runs the Rust filtering engine in a foreground VPN service.

## Download version 0.1.1

| Platform | Installer | Enable filtering |
| --- | --- | --- |
| Windows 10/11 x64 | [Windows setup](dist/Portmaster-Local_0.1.1_x64-setup.exe?raw=1) | Quit the older app from its tray menu, install the update, then open the app as administrator and select **Apply on active interface**. |
| PikaOS / Debian 13 amd64 | [Debian package](dist/Portmaster-Local_0.1.1_amd64.deb?raw=1) | Install with the command below. Open **Portmaster-Local** and select **Apply on active interface**. System-wide integration uses `systemd-resolved` and requires permission to change link DNS. |
| Android 8.0 and newer | [Android APK](dist/Portmaster-Local_0.1.1_android.apk?raw=1) | Install the APK, open **Portmaster-Local**, tap **Enable DNS filtering**, and accept Android's VPN prompt. The APK includes ARM64, ARMv7, and x86-64. |

```sh
sudo apt install ./Portmaster-Local_0.1.1_amd64.deb
```

### DNS recovery

Before changing a desktop adapter, the app checks its UDP and TCP listeners on port 53, tests the adapter’s upstream DNS servers, and saves the settings needed to restore it. If a port is busy, it keeps trying. After a sustained upstream failure it restores the adapter’s DNS and continues checking. An independent guard can restore DNS and relaunch the resolver after a crash. **Reset** cancels automatic reapplication. Quitting the tray app restores DNS until you launch it again.

On Android the app sends DNS traffic through a local VPN and leaves ordinary traffic on the phone’s network. It releases the tunnel when the network disappears or the upstream health checks keep failing, then retries. Use **Stop and restore network DNS** to turn filtering off. Android allows one active VPN at a time. For network fallback, leave Android’s **Block connections without VPN** setting off. Apps that use their own encrypted DNS can bypass DNS filtering.

Filter decisions and lists stay on the device. List downloads contact their publishers, and allowed DNS queries go to an upstream resolver. The first start downloads the enabled lists. Later updates retain the previous copy when a download fails.

See the [build and platform guide](portmaster-local/README.md) for build dependencies and signing instructions.
