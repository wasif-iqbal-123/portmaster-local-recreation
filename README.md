# Portmaster-Local

A local DNS filter with automatic blocklist updates. Windows and Linux use the Rust and Tauri desktop app. Android runs the Rust filtering engine in a foreground VPN service.

## Downloads

| Platform | Installer | Enable filtering |
| --- | --- | --- |
| Windows 10/11 x64 | [Windows setup](dist/Portmaster-Local_0.1.4_x64-setup.exe?raw=1) | Quit the older app from its tray menu, install the update, then open the app as administrator and select **Apply on active interface**. |
| PikaOS / Debian 13 amd64 | [Debian package](dist/Portmaster-Local_0.1.4_amd64.deb?raw=1) | Install with the command below. Open **Portmaster-Local** and select **Apply on active interface**. System-wide integration uses `systemd-resolved` and requires permission to change link DNS. |
| Android 8.0 and newer | [Android 0.1.5 APK](dist/Portmaster-Local_0.1.5_android.apk?raw=1) | Install over your existing copy, pause Karma Firewall or any other active VPN, then tap **Start protection** once to enable protection and startup after reboot. Accept Android's VPN prompt if it appears. The APK includes ARM64, ARMv7, and x86-64. |

```sh
sudo apt install ./Portmaster-Local_0.1.4_amd64.deb
```

### Desktop website activity and blocking

Open **Overview → Live domains** on Windows or Linux. Click **Block** beside a domain or paste a website URL into the form. The button shows which site the rule covers. Blocking `www.example.com` saves a rule for `example.com` and all of its subdomains. A shared suffix such as `github.io` is kept outside the rule, so blocking one hosted site leaves other hosted sites alone. Use **Rules & firewall** to target one hostname and its subdomains. Manual blocks take priority over allow lists and per-app DNS rules. Remove a rule with **Unblock** or the × beside the saved domain.

Website activity shows DNS queries that reach Portmaster and stays in memory. Browsers must use the system DNS for their requests to appear and be filtered. An existing connection or cached DNS entry can continue until it expires. **All network connections** includes raw sockets and clickable hostname matches while the DNS answer is valid. Browsers and other apps can share the same IPs.

### DNS recovery

Before changing a desktop adapter, the app checks its UDP and TCP listeners on port 53, tests the adapter’s upstream DNS servers, and saves the settings needed to restore it. If a port is busy, it keeps trying. After a sustained upstream failure it restores the adapter’s DNS and continues checking. An independent guard can restore DNS and relaunch the resolver after a crash. **Reset** cancels automatic reapplication. Quitting the tray app restores DNS until you launch it again.

### Android filters and connections

The small adult blocklist is enabled on new installs and upgrades from the standard 0.1.1 settings. **Filters** uses the same eight categories and order as the Windows and Linux clients, based on Safing's filter catalog. Use the group switch to turn all its lists on or off. Tap a group name to adjust individual lists and check their download status. Use **Blocked sites** to add a website address and block its domain and subdomains.

**Connections** lists TCP, UDP, and DNS activity routed through the local VPN, with bytes sent and received. Incoming entries are replies to this phone's connections. The app forwards traffic directly over the phone's connection and keeps its recent connection history in memory.

Android gives each profile one VPN slot. Portmaster-Local and Karma Firewall use that same slot. If Android revokes Portmaster's VPN, the dashboard reports the disconnect. A custom Android Private DNS hostname pauses protection. Set Android Private DNS to **Automatic** or **Off** to resume. Apps with their own encrypted DNS can bypass domain rules.

Protection stays on when both Wi-Fi and cellular data are off. When connectivity returns, Portmaster checks DNS and reconnects automatically. Sustained upstream failures cause it to release its VPN routes so the phone can use its network while Portmaster retries.

While protection is running, leaving the dashboard dismisses its task. The Vivo launcher has no Portmaster card to swipe, and the VPN keeps filtering. Reopen the dashboard from the app icon or the VPN notification. The VPN advertises IPv6 internet access when the underlying network has an IPv6 default route. On IPv4-only Wi-Fi, Brave and its in-app browser tabs use IPv4.

After a reboot, protection resumes once you first unlock the phone if you left it on. **Stop protection** also turns off startup after reboot. You can optionally have Android supervise the service with **Always-on VPN**. Leave **Block connections without VPN** off to allow connectivity during recovery.

Filter decisions and lists stay on the device. List downloads contact their publishers, and allowed DNS queries go to an upstream resolver. The first start downloads the enabled lists. Later updates retain the previous copy when a download fails.

See the [build and platform guide](portmaster-local/README.md) for build dependencies and signing instructions.
