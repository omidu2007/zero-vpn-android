# ZERO VPN

Connect • Browse • Freedom — Design & Developed By Omidu Dewditha

## Status (stage 1)
Done: VLESS URI parser/validator, Xray JSON config generator, unit tests, paste-and-preview screen, GitHub Actions APK build.
NOT done yet: Kotlin VpnService, Xray/tun2socks native integration, QR scanner, full UI, billing.
The VPN does NOT connect yet. Nothing here has been run on a device.

## Build the APK on GitHub
1. Create a GitHub repo, upload this folder's contents (keep `.github/workflows`).
2. Open the Actions tab, run "Build ZERO VPN APK" (or push to main).
3. Download `zero-vpn-release-apk` from the run's Artifacts.

Release APK is debug-signed until you add your own keystore (Play Store needs a proper signing key).
