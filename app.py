import streamlit as st
import socket
import requests
import re
from datetime import datetime

# ---------------- PAGE CONFIG ----------------

st.set_page_config(
    page_title="Vulnerability Scanner",
    page_icon="🛡️",
    layout="wide"
)

# ---------------- CUSTOM CSS ----------------

st.markdown("""
<style>

.main {
    background-color: #f5f7fb;
}

.header {
    background: linear-gradient(135deg, #0f172a, #1e3a8a);
    padding: 30px;
    border-radius: 15px;
    color: white;
    margin-bottom: 25px;
}

.header h1 {
    font-size: 38px;
    margin-bottom: 5px;
}

.header p {
    font-size: 17px;
    color: #dbeafe;
}

.card {
    background: white;
    padding: 22px;
    border-radius: 15px;
    border: 1px solid #e2e8f0;
    margin-bottom: 20px;
}

.metric-card {
    background: white;
    padding: 20px;
    border-radius: 15px;
    text-align: center;
    border: 1px solid #e2e8f0;
}

.metric-number {
    font-size: 30px;
    font-weight: bold;
    color: #2563eb;
}

.metric-label {
    color: #64748b;
    font-size: 15px;
}

.success-box {
    background: #ecfdf5;
    border-left: 5px solid #10b981;
    padding: 15px;
    border-radius: 8px;
    margin-bottom: 10px;
}

.warning-box {
    background: #fffbeb;
    border-left: 5px solid #f59e0b;
    padding: 15px;
    border-radius: 8px;
    margin-bottom: 10px;
}

.danger-box {
    background: #fef2f2;
    border-left: 5px solid #ef4444;
    padding: 15px;
    border-radius: 8px;
    margin-bottom: 10px;
}

</style>
""", unsafe_allow_html=True)


# ---------------- HEADER ----------------

st.markdown("""
<div class="header">
    <h1>🛡️ Vulnerability Scanner</h1>
    <p>Mini Cybersecurity Project — Port Scanning & Web Security Assessment</p>
</div>
""", unsafe_allow_html=True)


# ---------------- SIDEBAR ----------------

with st.sidebar:

    st.header("⚙️ Scanner Settings")

    target = st.text_input(
        "Target",
        placeholder="Example: example.com"
    )

    scan_type = st.selectbox(
        "Scan Type",
        [
            "Common Port Scan",
            "Web Security Scan",
            "Full Scan"
        ]
    )

    st.info(
        "Only scan systems that you own "
        "or have permission to test."
    )


# ---------------- COMMON PORTS ----------------

COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    3306: "MySQL",
    3389: "RDP",
    8080: "HTTP Proxy"
}


# ---------------- VERSION CHECK RULES ----------------
#
# These are intentionally conservative.
# If the scanner cannot reliably determine a version,
# it reports "Version Not Detected" instead of guessing.

VERSION_RULES = {
    "OpenSSH": {
        "max_major": 7,
        "message": "Potentially outdated OpenSSH major version detected."
    },
    "Apache": {
        "max_major": 2,
        "message": "Apache major version should be reviewed for support status."
    },
    "nginx": {
        "max_major": 1,
        "message": "nginx version should be reviewed against the latest supported release."
    },
    "MySQL": {
        "max_major": 5,
        "message": "MySQL 5.x may be outdated. Check vendor support status."
    }
}


# ---------------- VERSION HELPERS ----------------

def extract_version(text):

    if not text:
        return None

    patterns = [
        r'(\d+\.\d+\.\d+)',
        r'(\d+\.\d+)',
        r'[^\d](\d+\.\d+)[^\d]'
    ]

    for pattern in patterns:

        match = re.search(pattern, text)

        if match:
            return match.group(1)

    return None


def check_version_status(service, banner):

    if not banner:
        return "Version Not Detected"

    version = extract_version(banner)

    if not version:
        return "Version Not Detected"

    # Identify common software names in the banner

    software_name = None

    for software in VERSION_RULES:

        if software.lower() in banner.lower():

            software_name = software
            break

    if not software_name:
        return "Review Required"

    try:

        major_version = int(version.split(".")[0])

        rule = VERSION_RULES[software_name]

        if major_version <= rule["max_major"]:

            return "⚠️ Potentially Outdated"

        return "✅ Review - Version Detected"

    except (ValueError, IndexError):

        return "Review Required"


# ---------------- SERVICE VERSION DETECTION ----------------

def detect_service_version(host, port, service):

    banner = ""

    try:

        sock = socket.socket(
            socket.AF_INET,
            socket.SOCK_STREAM
        )

        sock.settimeout(2)

        sock.connect((host, port))

        # Some services respond immediately.
        # For others, send a small protocol-safe request.

        if service in ["HTTP", "HTTPS", "HTTP Proxy"]:

            request = (
                f"HEAD / HTTP/1.0\r\n"
                f"Host: {host}\r\n"
                f"Connection: close\r\n\r\n"
            )

            sock.send(request.encode())

        elif service == "FTP":

            pass

        elif service == "SMTP":

            pass

        elif service == "SSH":

            pass

        else:

            # For services that don't normally return a banner,
            # simply attempt to receive available data.
            pass

        try:

            data = sock.recv(2048)

            banner = data.decode(
                errors="ignore"
            ).strip()

        except socket.timeout:

            banner = ""

        sock.close()

    except (socket.timeout, ConnectionRefusedError, OSError):

        banner = ""

    return banner


# ---------------- PORT SCANNER ----------------

def scan_ports(host):

    results = []

    try:

        ip = socket.gethostbyname(host)

    except socket.gaierror:

        return None, []

    for port, service in COMMON_PORTS.items():

        sock = socket.socket(
            socket.AF_INET,
            socket.SOCK_STREAM
        )

        sock.settimeout(0.5)

        result = sock.connect_ex(
            (ip, port)
        )

        if result == 0:

            status = "OPEN"

        else:

            status = "CLOSED"

        sock.close()

        version = "N/A"
        version_status = "N/A"

        if status == "OPEN":

            banner = detect_service_version(
                ip,
                port,
                service
            )

            detected_version = extract_version(
                banner
            )

            if detected_version:

                version = detected_version

            else:

                version = "Version Not Detected"

            version_status = check_version_status(
                service,
                banner
            )

        results.append({

            "Port": port,
            "Service": service,
            "Status": status,
            "Version": version,
            "Version Status": version_status

        })

    return ip, results


# ---------------- WEB SECURITY CHECK ----------------

def web_security_scan(target):

    findings = []
    headers = {}

    if not target.startswith("http://") and \
       not target.startswith("https://"):

        url = "https://" + target

    else:

        url = target

    try:

        response = requests.get(
            url,
            timeout=8,
            allow_redirects=True
        )

        headers = response.headers

        # Server version

        server = headers.get("Server")

        if server:

            version = extract_version(server)

            if version:

                findings.append({

                    "Issue": "Software Version Exposed",

                    "Severity": "Medium",

                    "Details":
                    f"Server header reveals software/version: {server}"

                })

            else:

                findings.append({

                    "Issue": "Server Information Exposed",

                    "Severity": "Low",

                    "Details":
                    f"Server header reveals: {server}"

                })

        # Security headers

        security_headers = {

            "X-Frame-Options":
            "Missing X-Frame-Options header",

            "X-Content-Type-Options":
            "Missing X-Content-Type-Options header",

            "Content-Security-Policy":
            "Missing Content-Security-Policy header"

        }

        for header, message in security_headers.items():

            if header not in headers:

                findings.append({

                    "Issue": header,

                    "Severity": "Medium",

                    "Details": message

                })

        # HTTPS check

        if response.url.startswith("http://"):

            findings.append({

                "Issue": "HTTPS Not Used",

                "Severity": "High",

                "Details":
                "The website is accessible using HTTP."

            })

        return response, findings

    except requests.RequestException as e:

        return None, [{

            "Issue": "Website Scan Failed",

            "Severity": "Info",

            "Details": str(e)

        }]


# ---------------- START SCAN ----------------

st.markdown("### 🎯 Target Configuration")

col1, col2 = st.columns([3, 1])

with col1:

    if target:

        st.write(
            f"Target: **{target}**"
        )

    else:

        st.write(
            "Enter a target in the sidebar."
        )

with col2:

    scan_button = st.button(
        "🔍 Start Scan",
        type="primary",
        use_container_width=True
    )


# ---------------- SCAN ----------------

if scan_button:

    if not target.strip():

        st.error(
            "Please enter a target."
        )

    else:

        st.markdown("---")

        st.markdown(
            "## 📊 Scan Results"
        )

        # Resolve host

        clean_target = (
            target
            .replace("https://", "")
            .replace("http://", "")
            .split("/")[0]
        )

        try:

            ip_address = socket.gethostbyname(
                clean_target
            )

            st.success(
                f"Target resolved successfully: "
                f"{ip_address}"
            )

        except socket.gaierror:

            st.error(
                "Unable to resolve the target."
            )

            st.stop()


        # -------- PORT SCAN --------

        open_ports = []
        closed_ports = []
        port_results = []

        if scan_type in [
            "Common Port Scan",
            "Full Scan"
        ]:

            st.markdown(
                "### 🔌 Open Port & Software Version Scan"
            )

            with st.spinner(
                "Scanning ports and detecting software versions..."
            ):

                ip, port_results = scan_ports(
                    clean_target
                )

            open_ports = [
                x for x in port_results
                if x["Status"] == "OPEN"
            ]

            closed_ports = [
                x for x in port_results
                if x["Status"] == "CLOSED"
            ]

            # Version findings

            version_findings = [

                x for x in open_ports

                if x["Version Status"]
                in [
                    "⚠️ Potentially Outdated",
                    "Review Required"
                ]

            ]

            c1, c2, c3, c4 = st.columns(4)

            with c1:

                st.markdown(
                    f"""
                    <div class="metric-card">
                        <div class="metric-number">
                            {len(port_results)}
                        </div>
                        <div class="metric-label">
                            Ports Checked
                        </div>
                    </div>
                    """,
                    unsafe_allow_html=True
                )

            with c2:

                st.markdown(
                    f"""
                    <div class="metric-card">
                        <div class="metric-number">
                            {len(open_ports)}
                        </div>
                        <div class="metric-label">
                            Open Ports
                        </div>
                    </div>
                    """,
                    unsafe_allow_html=True
                )

            with c3:

                st.markdown(
                    f"""
                    <div class="metric-card">
                        <div class="metric-number">
                            {len(closed_ports)}
                        </div>
                        <div class="metric-label">
                            Closed Ports
                        </div>
                    </div>
                    """,
                    unsafe_allow_html=True
                )

            with c4:

                st.markdown(
                    f"""
                    <div class="metric-card">
                        <div class="metric-number">
                            {len(version_findings)}
                        </div>
                        <div class="metric-label">
                            Version Warnings
                        </div>
                    </div>
                    """,
                    unsafe_allow_html=True
                )

            st.dataframe(
                port_results,
                use_container_width=True,
                hide_index=True
            )

            # Version warning section

            st.markdown(
                "### 🧩 Software Version Assessment"
            )

            if version_findings:

                for item in version_findings:

                    st.markdown(
                        f"""
                        <div class="warning-box">
                        ⚠️ <b>{item["Service"]}</b>
                        on port <b>{item["Port"]}</b><br>
                        Detected Version:
                        <b>{item["Version"]}</b><br>
                        Status:
                        <b>{item["Version Status"]}</b><br>
                        Recommendation:
                        Review the detected software version
                        against the vendor's latest supported release.
                        </div>
                        """,
                        unsafe_allow_html=True
                    )

            else:

                st.markdown(
                    """
                    <div class="success-box">
                    🟢 No potentially outdated software
                    versions were identified from the
                    available service banners.
                    </div>
                    """,
                    unsafe_allow_html=True
                )

            st.info(
                "Note: Some services do not expose their "
                "software version. 'Version Not Detected' "
                "does not mean the software is up to date."
            )


        # -------- WEB SECURITY --------

        findings = []

        if scan_type in [
            "Web Security Scan",
            "Full Scan"
        ]:

            st.markdown(
                "### 🌐 Web Security Assessment"
            )

            with st.spinner(
                "Checking web security configuration..."
            ):

                response, findings = web_security_scan(
                    target
                )

            if response:

                st.success(
                    f"Website reachable — HTTP Status: "
                    f"{response.status_code}"
                )

                st.write(
                    f"Final URL: {response.url}"
                )

                if findings:

                    for finding in findings:

                        severity = finding[
                            "Severity"
                        ]

                        if severity == "High":

                            st.markdown(
                                f"""
                                <div class="danger-box">
                                🔴 <b>{finding["Issue"]}</b><br>
                                Severity: {severity}<br>
                                {finding["Details"]}
                                </div>
                                """,
                                unsafe_allow_html=True
                            )

                        elif severity == "Medium":

                            st.markdown(
                                f"""
                                <div class="warning-box">
                                🟠 <b>{finding["Issue"]}</b><br>
                                Severity: {severity}<br>
                                {finding["Details"]}
                                </div>
                                """,
                                unsafe_allow_html=True
                            )

                        else:

                            st.markdown(
                                f"""
                                <div class="success-box">
                                🟢 <b>{finding["Issue"]}</b><br>
                                Severity: {severity}<br>
                                {finding["Details"]}
                                </div>
                                """,
                                unsafe_allow_html=True
                            )

                else:

                    st.success(
                        "No basic web configuration "
                        "issues detected."
                    )


        # -------- REPORT --------

        st.markdown(
            "### 📄 Vulnerability Report"
        )

        report_time = datetime.now().strftime(
            "%d-%m-%Y %H:%M:%S"
        )

        report = f"""
VULNERABILITY SCANNER REPORT
============================

Target: {target}
IP Address: {ip_address}
Scan Type: {scan_type}
Scan Date: {report_time}

OPEN PORTS & SOFTWARE VERSIONS
------------------------------

"""

        if scan_type in [
            "Common Port Scan",
            "Full Scan"
        ]:

            for port in open_ports:

                report += (

                    f"Port: {port['Port']}\n"

                    f"Service: {port['Service']}\n"

                    f"Status: {port['Status']}\n"

                    f"Version: {port['Version']}\n"

                    f"Version Status: "
                    f"{port['Version Status']}\n\n"

                )

        else:

            report += (
                "Port scan not selected.\n"
            )


        report += """
WEB SECURITY FINDINGS
---------------------
"""

        if findings:

            for finding in findings:

                report += (

                    f"\nIssue: "
                    f"{finding['Issue']}\n"

                    f"Severity: "
                    f"{finding['Severity']}\n"

                    f"Details: "
                    f"{finding['Details']}\n"

                )

        else:

            report += (
                "\nNo findings recorded.\n"
            )


        report += """
DISCLAIMER
----------
This tool is intended for authorized security testing
and educational purposes only.
"""


        st.download_button(

            label="⬇️ Download Vulnerability Report",

            data=report,

            file_name="vulnerability_report.txt",

            mime="text/plain",

            use_container_width=True

        )

        st.success(
            "✅ Scan completed successfully!"
        )


# ---------------- FOOTER ----------------

st.markdown("---")

st.caption(
    "🛡️ Vulnerability Scanner | "
    "Cybersecurity Internship Mini Project"
)