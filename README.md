# RHEL Firewalld Zone & Rich Rule Designer

An interactive, web-based visual utility to configure network zones, allowed services, port forwarding, and complex Rich Rules for **Red Hat Enterprise Linux (RHEL)** firewalld. 

The designer compiles visual configurations in real-time into native `firewall-cmd` terminal commands, ready-to-deploy XML zone configuration files, and a downloadable bash installer script.

---

## Features
- **Visual Zone Management**: Configure targets (`default`, `ACCEPT`, `REJECT`, `DROP`) and toggle IP Masquerading (NAT) with ease.
- **RHEL Services Grid**: Toggle standard system services (SSH, HTTP, HTTPS, MySQL, etc.) or declare custom ports.
- **Interactive Rich Rules Builder**: Form-driven wizard to compile complex traffic filtering patterns without syntax worries (IPv4/IPv6 support, source subnets, rate limits, custom logging configurations).
- **Live Output Terminals**: Displays real-time terminal inputs (`firewall-cmd`) and dynamic XML schemas (`/etc/firewalld/zones/zone.xml`).
- **Offline & Air-gapped Support**: Built entirely in vanilla HTML, CSS, and JS with zero external dependencies. Ideal for secure jump hosts.
- **Bash Script Exporter**: Downloads a complete shell script that automates service validation, settings application, and rule reloads.

---

## Getting Started

### Prerequisites
You only need a modern web browser to run this application.

### Running Locally
To launch the tool on your machine:

1. Clone the repository:
   ```bash
   git clone <repository-url>
   cd redhat
   ```
2. Simply double-click the `index.html` file to open it in your browser, or start a local lightweight web server:
   ```bash
   # Using Python 3
   python -m http.server 8000
   ```
3. Navigate to `http://localhost:8000` in your web browser.

---

## Copyright & Trademark Disclaimer

**Trademark Disclaimer:** 
Red Hat, Red Hat Enterprise Linux, and RHEL are trademarks or registered trademarks of Red Hat, Inc. or its subsidiaries in the United States and other countries. 

This software utility is an independent community-developed project. It is **not** affiliated with, sponsored by, endorsed by, or officially associated with Red Hat, Inc.

**License:**
This project is open-source and licensed under the MIT License. See [LICENSE](LICENSE) for details.
