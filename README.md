# Portmaster-Local

A local DNS filter with automatic blocklist updates. Windows and Linux use the Rust and Tauri desktop app. Android runs the Rust filtering engine in a foreground VPN service.

## Downloads

| Platform | Installer | Enable filtering |
| --- | --- | --- |
| Windows 10/11 x64 | [Windows setup](dist/Portmaster-Local_0.1.1_x64-setup.exe?raw=1) | Quit the older app from its tray menu, install the update, then open the app as administrator and select **Apply on active interface**. |
| PikaOS / Debian 13 amd64 | [Debian package](dist/Portmaster-Local_0.1.1_amd64.deb?raw=1) | Install with the command below. Open **Portmaster-Local** and select **Apply on active interface**. System-wide integration uses `systemd-resolved` and requires permission to change link DNS. |
| Android 8.0 and newer | [Android 0.1.2 APK](dist/Portmaster-Local_0.1.2_android.apk?raw=1) | Install or update the app, pause Karma Firewall or any other active VPN, then tap **Start protection** and accept Android's VPN prompt. The APK includes ARM64, ARMv7, and x86-64. |

```sh
sudo apt install ./Portmaster-Local_0.1.1_amd64.deb
```

### DNS recovery

Before changing a desktop adapter, the app checks its UDP and TCP listeners on port 53, tests the adapter’s upstream DNS servers, and saves the settings needed to restore it. If a port is busy, it keeps trying. After a sustained upstream failure it restores the adapter’s DNS and continues checking. An independent guard can restore DNS and relaunch the resolver after a crash. **Reset** cancels automatic reapplication. Quitting the tray app restores DNS until you launch it again.

### Android filters and connections

The small adult blocklist is enabled on new installs and upgrades from the standard 0.1.1 settings. **Filters** shows which lists are enabled and how many entries have loaded. Use **Blocked sites** to add a website address and block its domain and subdomains.

**Connections** lists TCP, UDP, and DNS activity routed through the local VPN, with bytes sent and received. Incoming entries are replies to this phone's connections. The app forwards traffic directly over the phone's connection and keeps its recent connection history in memory.

Android gives each profile one VPN slot. Portmaster-Local and Karma Firewall use that same slot. If Android revokes Portmaster's VPN, the dashboard reports the disconnect. A custom Android Private DNS hostname pauses protection. Set Android Private DNS to **Automatic** or **Off** to resume. Apps with their own encrypted DNS can bypass domain rules.

The VPN releases its routes if the network disappears or upstream DNS checks keep failing. It retries when connectivity returns. To start Portmaster after a reboot, enable **Always-on VPN** for Portmaster-Local in Android's VPN settings. Leave **Block connections without VPN** off so the phone can use its network during recovery.

Filter decisions and lists stay on the device. List downloads contact their publishers, and allowed DNS queries go to an upstream resolver. The first start downloads the enabled lists. Later updates retain the previous copy when a download fails.

See the [build and platform guide](portmaster-local/README.md) for build dependencies and signing instructions.
