"""
Generate: Pre-Requisites Learning Guide for IDS/IPS Evasion & Detection Engineering Project
Output: D:\projects\ids_evasion_lab\docs\LEARNING_PREREQUISITES.docx
"""

from docx import Document
from docx.shared import Pt, RGBColor, Inches, Cm
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.enum.style import WD_STYLE_TYPE
from docx.oxml.ns import qn
from docx.oxml import OxmlElement
import os

OUTPUT_PATH = r"D:\projects\ids_evasion_lab\docs\LEARNING_PREREQUISITES.docx"

doc = Document()

# ─── Page margins ───────────────────────────────────────────────────────────
for section in doc.sections:
    section.top_margin    = Cm(2.2)
    section.bottom_margin = Cm(2.2)
    section.left_margin   = Cm(2.5)
    section.right_margin  = Cm(2.5)

# ─── Colour palette ─────────────────────────────────────────────────────────
C_DARK_NAVY  = RGBColor(0x0B, 0x1A, 0x2E)   # heading background
C_ACCENT     = RGBColor(0x1A, 0x6B, 0xC9)   # accent blue
C_WHITE      = RGBColor(0xFF, 0xFF, 0xFF)
C_LIGHT_GREY = RGBColor(0xF4, 0xF6, 0xFA)
C_BLACK      = RGBColor(0x1C, 0x1C, 0x1C)
C_MUTED      = RGBColor(0x55, 0x65, 0x80)
C_GREEN      = RGBColor(0x14, 0x73, 0x44)
C_RED        = RGBColor(0xB0, 0x1C, 0x1C)
C_ORANGE     = RGBColor(0xC4, 0x65, 0x0A)

def set_cell_bg(cell, hex_colour):
    tc   = cell._tc
    tcPr = tc.get_or_add_tcPr()
    shd  = OxmlElement("w:shd")
    shd.set(qn("w:val"),   "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"),  hex_colour)
    tcPr.append(shd)

def add_cell_border(cell):
    tc   = cell._tc
    tcPr = tc.get_or_add_tcPr()
    for side in ("top", "left", "bottom", "right"):
        b = OxmlElement(f"w:{side}")
        b.set(qn("w:val"), "single")
        b.set(qn("w:sz"),  "4")
        b.set(qn("w:color"), "1A6BC9")
        tcPr.append(b)

def heading(text, level=1, colour=C_DARK_NAVY, size=16, bold=True, space_before=14, space_after=6):
    p = doc.add_paragraph()
    p.paragraph_format.space_before = Pt(space_before)
    p.paragraph_format.space_after  = Pt(space_after)
    r = p.add_run(text)
    r.bold      = bold
    r.font.size = Pt(size)
    r.font.color.rgb = colour
    return p

def subheading(text, colour=C_ACCENT, size=12, bold=True):
    p = doc.add_paragraph()
    p.paragraph_format.space_before = Pt(8)
    p.paragraph_format.space_after  = Pt(3)
    r = p.add_run(text)
    r.bold      = bold
    r.font.size = Pt(size)
    r.font.color.rgb = colour
    return p

def body(text, size=10.5, indent=False, colour=C_BLACK):
    p = doc.add_paragraph()
    p.paragraph_format.space_before = Pt(1)
    p.paragraph_format.space_after  = Pt(3)
    if indent:
        p.paragraph_format.left_indent = Cm(0.6)
    r = p.add_run(text)
    r.font.size  = Pt(size)
    r.font.color.rgb = colour
    return p

def bullet(text, level=0, size=10.5, bold_prefix=None):
    p = doc.add_paragraph(style="List Bullet")
    p.paragraph_format.space_before = Pt(1)
    p.paragraph_format.space_after  = Pt(2)
    p.paragraph_format.left_indent  = Cm(0.5 + level * 0.5)
    if bold_prefix:
        rb = p.add_run(bold_prefix)
        rb.bold = True
        rb.font.size = Pt(size)
        rb.font.color.rgb = C_ACCENT
    r = p.add_run(text)
    r.font.size = Pt(size)
    r.font.color.rgb = C_BLACK
    return p

def yt_link(label, url, description=""):
    p = doc.add_paragraph()
    p.paragraph_format.left_indent   = Cm(0.6)
    p.paragraph_format.space_before  = Pt(1)
    p.paragraph_format.space_after   = Pt(2)
    r1 = p.add_run("▶  ")
    r1.font.size  = Pt(10)
    r1.font.color.rgb = RGBColor(0xCC, 0x00, 0x00)
    r2 = p.add_run(label)
    r2.bold = True
    r2.font.size = Pt(10.5)
    r2.font.color.rgb = C_ACCENT
    if url:
        r3 = p.add_run(f"  —  {url}")
        r3.font.size  = Pt(9.5)
        r3.font.color.rgb = C_MUTED
    if description:
        r4 = p.add_run(f"\n       {description}")
        r4.font.size  = Pt(9.5)
        r4.italic     = True
        r4.font.color.rgb = C_MUTED
    return p

def divider():
    p = doc.add_paragraph()
    p.paragraph_format.space_before = Pt(4)
    p.paragraph_format.space_after  = Pt(4)
    r = p.add_run("─" * 90)
    r.font.size  = Pt(7)
    r.font.color.rgb = RGBColor(0xCC, 0xD6, 0xE8)
    return p

def phase_banner(number, title, tagline):
    tbl = doc.add_table(rows=1, cols=1)
    tbl.style = "Table Grid"
    cell = tbl.rows[0].cells[0]
    set_cell_bg(cell, "0B1A2E")
    p = cell.paragraphs[0]
    p.paragraph_format.space_before = Pt(5)
    p.paragraph_format.space_after  = Pt(5)
    p.paragraph_format.left_indent  = Cm(0.3)
    r1 = p.add_run(f"  PHASE {number}  ")
    r1.bold = True; r1.font.size = Pt(9)
    r1.font.color.rgb = RGBColor(0x7A, 0xA5, 0xFF)
    r2 = p.add_run(title.upper())
    r2.bold = True; r2.font.size = Pt(13)
    r2.font.color.rgb = C_WHITE
    r3 = p.add_run(f"\n  {tagline}")
    r3.font.size = Pt(9.5)
    r3.italic = True
    r3.font.color.rgb = RGBColor(0xAA, 0xBB, 0xDD)
    doc.add_paragraph()

def tool_row(name, purpose, install_cmd):
    p = doc.add_paragraph()
    p.paragraph_format.left_indent  = Cm(0.5)
    p.paragraph_format.space_after  = Pt(3)
    rn = p.add_run(f"{name}  ")
    rn.bold = True; rn.font.size = Pt(10.5); rn.font.color.rgb = C_ACCENT
    rp = p.add_run(f"— {purpose}\n")
    rp.font.size = Pt(10.5); rp.font.color.rgb = C_BLACK
    ri = p.add_run(f"       Install: {install_cmd}")
    ri.font.name = "Consolas"; ri.font.size = Pt(9); ri.font.color.rgb = C_GREEN

# ════════════════════════════════════════════════════════════════════════════
#  COVER
# ════════════════════════════════════════════════════════════════════════════
tbl = doc.add_table(rows=1, cols=1)
tbl.style = "Table Grid"
c = tbl.rows[0].cells[0]
set_cell_bg(c, "0B1A2E")
p = c.paragraphs[0]
p.alignment = WD_ALIGN_PARAGRAPH.CENTER
p.paragraph_format.space_before = Pt(16)
p.paragraph_format.space_after  = Pt(16)
t1 = p.add_run("IDS / IPS EVASION & DETECTION ENGINEERING\n")
t1.bold = True; t1.font.size = Pt(20); t1.font.color.rgb = C_WHITE
t2 = p.add_run("Pre-Requisites Learning Guide — Everything You Need to Know Before Starting\n")
t2.font.size = Pt(12); t2.italic = True; t2.font.color.rgb = RGBColor(0xAA, 0xC4, 0xFF)
t3 = p.add_run("D:\\projects\\ids_evasion_lab  |  CEH Module 12  |  Detection Engineering Portfolio Project")
t3.font.size = Pt(9.5); t3.font.color.rgb = RGBColor(0x66, 0x7A, 0xA0)
doc.add_paragraph()

# ════════════════════════════════════════════════════════════════════════════
#  QUICK OVERVIEW
# ════════════════════════════════════════════════════════════════════════════
heading("About This Guide", size=14, colour=C_ACCENT)
body("This guide gives you a complete, ordered list of every concept, tool, YouTube tutorial, and hands-on exercise "
     "you must work through BEFORE you start the IDS/IPS Evasion & Detection Engineering project. "
     "Follow the phases in order. Each phase builds on the previous one. "
     "By the end of Phase 5 you will have everything you need to run, explain, and present the project confidently.", size=10.5)
divider()

# ════════════════════════════════════════════════════════════════════════════
#  PHASE 1
# ════════════════════════════════════════════════════════════════════════════
phase_banner(1, "Networking & Protocol Fundamentals",
             "Start here. Every concept in this project lives inside a network packet.")

subheading("1.1  Core Concepts to Understand")
for item in [
    ("OSI & TCP/IP Model", " — Know exactly what happens at Layer 2 (Ethernet), Layer 3 (IP), Layer 4 (TCP/UDP), and Layer 7 (HTTP/DNS)."),
    ("IP Header Fields", " — Total Length, TTL, Protocol, Flags (DF, MF), Fragment Offset, Checksum."),
    ("TCP 3-Way Handshake", " — SYN → SYN-ACK → ACK. What happens when a SYN has no ACK? (Port scan!)"),
    ("TCP Flags", " — SYN, ACK, FIN, RST, PSH, URG. Know what each means individually."),
    ("ICMP Protocol", " — Type 8 (Echo Request / ping), Type 0 (Echo Reply). Payload structure and size."),
    ("MTU & Fragmentation", " — Ethernet MTU = 1500 bytes. When a packet is larger it must be fragmented. Know the MF (More Fragments) and Fragment Offset fields."),
    ("UDP Basics", " — DNS, DHCP. Know it differs from TCP (connectionless)."),
    ("Ports & Services", " — TCP 80 (HTTP), 443 (HTTPS), 22 (SSH), 21 (FTP), 23 (Telnet), 3306 (MySQL)."),
    ("ARP & MAC Addresses", " — How hosts discover each other on a local network."),
    ("NAT & Routing Basics", " — Understand how packets travel from your Kali VM to the Target VM through the sensor."),
]:
    bullet(item[1], bold_prefix=item[0])

subheading("1.2  YouTube Tutorials — Phase 1")
yt_link("CompTIA Network+ Full Course — Professor Messer",
        "youtube.com/c/professormesser",
        "Watch: OSI Model, TCP/IP, Subnetting sections. Free & complete.")
yt_link("TCP/IP and OSI Model Explained — PowerCert Animated Videos",
        "youtu.be/3b_TAYtzuho",
        "Visual animation of how packets actually travel. Best beginner explanation.")
yt_link("TCP 3-Way Handshake Explained",
        "youtu.be/xMtP5ZB3wSk",
        "5-minute deep dive with Wireshark capture shown alongside explanation.")
yt_link("IP Fragmentation Explained — Practical TLS",
        "youtu.be/aD_yi5VjF78",
        "Explains Fragment Offset and MF flag — critical for understanding fragmentation evasion.")

subheading("1.3  Hands-on Exercises")
bullet("Run: ping -l 1500 8.8.8.8 (Windows) and capture it in Wireshark. Observe how the IP packet is split across fragments.", bold_prefix="Exercise 1:  ")
bullet("Open Wireshark. Apply filter: tcp.flags.syn == 1 && tcp.flags.ack == 0. Browse any website. Watch the SYN packets appear.", bold_prefix="Exercise 2:  ")
bullet("Run: nmap -sS 192.168.1.1 on your local router and inspect the SYN packets in Wireshark.", bold_prefix="Exercise 3:  ")
divider()

# ════════════════════════════════════════════════════════════════════════════
#  PHASE 2
# ════════════════════════════════════════════════════════════════════════════
phase_banner(2, "Wireshark & Packet Analysis",
             "The most important practical skill. You MUST be able to read raw network traffic.")

subheading("2.1  Core Concepts to Understand")
for item in [
    ("Installing Wireshark", " — Download from wireshark.org. Enable Npcap/WinPcap during install on Windows."),
    ("Capturing Live Traffic", " — Select the correct network interface (usually Ethernet0 or Wi-Fi)."),
    ("Display Filters", " — ip.addr, tcp.port, http, dns, icmp. Filtering to isolate relevant traffic."),
    ("Following a TCP Stream", " — Right-click any TCP packet → Follow → TCP Stream. See application-layer data."),
    ("Protocol Dissection", " — Expand the layers in the packet detail pane. See IP header, TCP header, and HTTP content separately."),
    ("Identifying SYN Scans", " — Filter: tcp.flags==0x002. Look for many SYN packets without ACK replies."),
    ("Identifying HTTP Requests", " — Filter: http.request. See URL paths, headers, and POST bodies."),
    ("PCAP File Analysis", " — Save captures as .pcap files. Open pre-recorded captures from CTF challenges."),
    ("Statistics & IO Graph", " — Wireshark Statistics menu → IO Graph. Visualise traffic spikes (useful for threshold rule tuning)."),
]:
    bullet(item[1], bold_prefix=item[0])

subheading("2.2  YouTube Tutorials — Phase 2")
yt_link("Wireshark Full Tutorial for Beginners — David Bombal",
        "youtu.be/lb1Dw0elw0Q",
        "David Bombal is the gold standard for Wireshark on YouTube. Full 2-hour course.")
yt_link("Wireshark for Ethical Hackers — TCM Security",
        "youtu.be/aUern7DjGEQ",
        "Focuses on capture, filtering, and reading attack traffic specifically.")
yt_link("How to Read a PCAP File — John Hammond",
        "Search: John Hammond Wireshark PCAP",
        "Great for CTF-style PCAP analysis which transfers directly to IDS investigation.")

subheading("2.3  Hands-on Exercises")
bullet("Install Wireshark. Run a curl http://example.com and capture it. Expand the HTTP layer and read the GET request and response.", bold_prefix="Exercise 1:  ")
bullet("Run nmap -sS localhost and capture it. Apply filter tcp.flags==0x002. Count the SYN packets.", bold_prefix="Exercise 2:  ")
bullet("Run ping -l 500 8.8.8.8 and filter icmp. Observe the ICMP Echo Request packets and their size.", bold_prefix="Exercise 3:  ")
divider()

# ════════════════════════════════════════════════════════════════════════════
#  PHASE 3
# ════════════════════════════════════════════════════════════════════════════
phase_banner(3, "Snort Rule Syntax & IDS Architecture",
             "This is the core detection language of your project. Learn to read AND write Snort rules.")

subheading("3.1  Core Concepts to Understand")
for item in [
    ("Snort Rule Anatomy", " — Every rule = Action + Protocol + Source + Arrow + Destination + ( Options )"),
    ("Rule Actions", " — alert (log & notify), drop (inline block), pass (allow), log (record only)."),
    ("Content Keyword", " — content:\"/etc/passwd\"; — matches raw bytes in the payload."),
    ("nocase Keyword", " — Makes content matching case-insensitive. Example: content:\"cmd.exe\"; nocase;"),
    ("dsize Keyword", " — dsize:>64; — matches if the payload is larger than 64 bytes. Used for ICMP anomaly rule."),
    ("flags Keyword", " — flags:S; — matches TCP packets where only the SYN flag is set. Used for SYN scan detection."),
    ("threshold / detection_filter", " — Counts events over time. detection_filter:track by_src, count 20, seconds 5; fires after 20 SYNs from the same source in 5 seconds."),
    ("classtype Keyword", " — Categorises the alert (attempted-recon, web-application-attack, bad-unknown)."),
    ("Snort 3 vs Snort 2", " — Snort 3 uses a Lua configuration file (snort.lua) instead of snort.conf. It supports multi-threading and uses the concept of Inspectors instead of Preprocessors."),
    ("Suricata Compatibility", " — Suricata uses the same rule syntax as Snort but adds additional keywords like http.uri, http.request_body. Your tuned.rules work on both engines."),
]:
    bullet(item[1], bold_prefix=item[0])

subheading("3.2  Snort 3 Inspectors (Preprocessors) — Critical for This Project")
for item in [
    ("stream_ip",     " — Reassembles fragmented IP packets into a single buffer before rule evaluation. Defeats nmap -f."),
    ("stream_tcp",    " — Reassembles TCP stream segments. Defeats fragroute and out-of-order segment injection."),
    ("http_inspect",  " — Decodes HTTP URI, headers, and body. Normalises percent-encoding (%2F → /), Unicode characters, and chunked transfer encoding. Defeats all application-layer obfuscation."),
]:
    bullet(item[1], bold_prefix=item[0])

subheading("3.3  YouTube Tutorials — Phase 3")
yt_link("Snort 3 Installation & Configuration — Full Tutorial",
        "Search: Snort 3 Tutorial 2024 YouTube",
        "Official Snort 3 setup. Watch the inspector and rule-loading sections carefully.")
yt_link("Writing Custom Snort Rules — HackerSploit",
        "Search: HackerSploit Snort Rules",
        "Covers content, nocase, dsize, flags, threshold. Exactly what this project needs.")
yt_link("Snort IDS Explained — NetworkChuck",
        "Search: NetworkChuck Snort",
        "Great for understanding WHY you need an IDS before learning how to configure one.")
yt_link("Suricata for Beginners — Marcus Hutchins (MalwareTech)",
        "Search: Suricata IDS setup tutorial",
        "Suricata is an alternative to Snort and uses identical rule syntax. Worth knowing both.")

subheading("3.4  Hands-on Exercises")
bullet("Install Snort 3 inside an Ubuntu VM (or use the Docker container in your project). Run: snort --version", bold_prefix="Exercise 1:  ")
bullet("Load naive.rules from your project. Fire a curl request with /etc/passwd. See it alert in the console.", bold_prefix="Exercise 2:  ")
bullet("Load tuned.rules. Fire a URL-encoded request (%2fetc%2fpasswd). Confirm it still fires after http_inspect normalizes it.", bold_prefix="Exercise 3:  ")
divider()

# ════════════════════════════════════════════════════════════════════════════
#  PHASE 4
# ════════════════════════════════════════════════════════════════════════════
phase_banner(4, "Linux & Command Line Basics",
             "Every tool in this project — Snort, Nmap, Scapy, fragroute — runs on Linux.")

subheading("4.1  Core Concepts to Understand")
for item in [
    ("File System Navigation",   " — cd, ls, pwd, mkdir, rm, cp, mv, cat, less, grep."),
    ("File Permissions",         " — chmod, chown. Know what rwx means. Many Snort and Scapy scripts need sudo."),
    ("Running Scripts",          " — python3 script.py, bash script.sh. Setting execute permissions: chmod +x."),
    ("Package Managers",         " — apt install (Ubuntu/Debian/Kali). sudo apt update && sudo apt install -y snort3."),
    ("Networking Commands",      " — ip addr (see your interface), ping, netstat, ss, curl, wget."),
    ("Process Management",       " — ps aux, kill, systemctl start|stop|status."),
    ("Piping & Redirection",     " — command | grep 'keyword', command > output.txt, tail -f logfile."),
    ("SSH",                      " — Connecting between VMs: ssh user@ip. Essential for the Kali → Sensor lab."),
    ("sudo",                     " — Elevated privileges. Snort, Nmap raw socket access, and Scapy all require sudo."),
    ("Screen / tmux",            " — Running long processes in background terminal sessions. Run Snort in one pane, attacks in another."),
]:
    bullet(item[1], bold_prefix=item[0])

subheading("4.2  YouTube Tutorials — Phase 4")
yt_link("Linux Command Line Full Course — Fireship",
        "youtu.be/ZtqBQ68cfJc",
        "100-second crash course. Fast and visual. Watch first for context.")
yt_link("Linux for Ethical Hackers — TCM Security (Free Full Course)",
        "youtu.be/U1w4T03B30I",
        "The best Linux basics course specifically oriented towards ethical hacking and penetration testing.")
yt_link("Linux Networking Commands — NetworkChuck",
        "Search: NetworkChuck Linux networking commands",
        "Covers ip addr, netstat, ping, ss, curl — the exact commands used in this lab.")

subheading("4.3  Hands-on Exercises")
bullet("Install Ubuntu Server 22.04 as a VirtualBox VM. Practice navigating the file system and installing packages with apt.", bold_prefix="Exercise 1:  ")
bullet("SSH from your Windows machine into the Ubuntu VM using: ssh username@vm-ip-address", bold_prefix="Exercise 2:  ")
bullet("Run: sudo python3 D:/projects/ids_evasion_lab/scripts/evasion_cli_demo.py on Windows. Practice reading terminal output.", bold_prefix="Exercise 3:  ")
divider()

# ════════════════════════════════════════════════════════════════════════════
#  PHASE 5
# ════════════════════════════════════════════════════════════════════════════
phase_banner(5, "Docker & Containerisation",
             "Your project uses Docker to run Snort 3 and the target server in 1 command. Learn this.")

subheading("5.1  Core Concepts to Understand")
for item in [
    ("What is a Container?",       " — A lightweight, isolated process with its own filesystem and network. Like a VM but much faster to start."),
    ("Image vs Container",         " — An image is a blueprint (like an ISO). A container is a running instance of an image."),
    ("docker pull",                " — Downloads an image. Example: docker pull linton/snort3:latest"),
    ("docker run",                 " — Starts a container from an image. Example: docker run -it ubuntu bash"),
    ("docker ps",                  " — Lists running containers."),
    ("docker stop / docker rm",    " — Stops and removes a container."),
    ("docker logs",                " — See stdout/stderr output from a running container."),
    ("docker exec",                " — Run a command inside a running container. docker exec -it <id> bash"),
    ("Volumes (-v)",               " — Mount a host directory into the container. Used to inject snort.lua and rules into the Snort 3 container."),
    ("docker compose",             " — Defines and starts multiple containers together from a docker-compose.yml file."),
    ("docker compose up -d",       " — Starts all services in background. The command to launch your whole lab."),
    ("docker compose down",        " — Stops and removes all services."),
    ("Networks in Compose",        " — Containers in the same compose network can talk to each other by service name."),
    ("cap_add: NET_ADMIN",         " — Grants the Snort container raw network capture privileges. Required for packet inspection."),
]:
    bullet(item[1], bold_prefix=item[0])

subheading("5.2  Docker Compose File Structure (For Your Project)")
body("Your project's docker-compose.yml defines two services:", indent=True)
bullet("victim-server  — Runs Apache httpd:alpine as the target web server on port 8080.")
bullet("snort3-sensor  — Runs the Snort 3 container with NET_ADMIN capability, mounting your rules and config.")

subheading("5.3  YouTube Tutorials — Phase 5")
yt_link("Docker Tutorial for Beginners — TechWorld with Nana (Full Course)",
        "youtu.be/3c-iBn73dDE",
        "The definitive Docker beginner course. 3 hours. Watch Chapter 1–6 minimum.")
yt_link("Docker Compose Tutorial — TechWorld with Nana",
        "youtu.be/SXwC9fSwct8",
        "Directly applicable — she explains services, volumes, and networks, all used in your docker-compose.yml.")
yt_link("Docker Networking Explained — NetworkChuck",
        "Search: NetworkChuck Docker networking",
        "Explains bridge networks and container-to-container communication which matters for Snort sensor → target routing.")
yt_link("Docker for Hackers — David Bombal",
        "Search: David Bombal Docker hacking",
        "Practical Docker usage in a cybersecurity context. Run Kali inside Docker.")

subheading("5.4  Hands-on Exercises")
bullet("Install Docker Desktop on Windows. Run: docker run hello-world", bold_prefix="Exercise 1:  ")
bullet("Run: docker run -it ubuntu bash  — You are now inside a container. Type ls, apt update. Type exit to leave.", bold_prefix="Exercise 2:  ")
bullet("Navigate to D:\\projects\\ids_evasion_lab and run: docker compose up -d  — Your entire 2-service lab starts.", bold_prefix="Exercise 3:  ")
bullet("Run: docker compose logs snort3-sensor  — Watch Snort 3 start and load your rules.", bold_prefix="Exercise 4:  ")
divider()

# ════════════════════════════════════════════════════════════════════════════
#  PHASE 6
# ════════════════════════════════════════════════════════════════════════════
phase_banner(6, "Python for Network Security",
             "Your project is 100% Python. Learn enough to read, run, and modify the scripts.")

subheading("6.1  Core Concepts to Understand")
for item in [
    ("Basic Python Syntax",    " — Variables, functions, loops, if/else, classes. Enough to read the engine code."),
    ("Import Statements",      " — import os, sys, re, json, time, base64. Know what each standard library module does."),
    ("Running Python Scripts", " — python script.py or python3 script.py. Know the difference."),
    ("pip / pip3",             " — Package installer. pip install scapy requests installs the two dependencies this project needs."),
    ("Scapy Library",          " — The most powerful Python packet crafting library. Used to send SYN scans, ICMP packets, and fragmented payloads in the lab scripts."),
    ("requests Library",       " — Sends HTTP requests from Python. Used in evasion_test_matrix.py to fire GET/POST attacks at the target."),
    ("Regular Expressions (re)", " — Pattern matching. Used extensively in preprocessors.py to find and clean obfuscated payloads."),
    ("Dataclasses",            " — Python @dataclass decorator used in signature_engine.py to represent Snort rules as Python objects."),
    ("Threading",              " — Snort's threshold tracker uses threading.Lock() for concurrency safety."),
    ("HTTP Server (stdlib)",   " — server.py uses Python's built-in http.server module — no Flask needed. Know how BaseHTTPRequestHandler works."),
]:
    bullet(item[1], bold_prefix=item[0])

subheading("6.2  Scapy — The Key Tool for Network Scripts")
for item in [
    ("from scapy.all import *",         " — Imports everything from Scapy."),
    ("IP() / TCP() / ICMP()",           " — Build packet layers. IP(dst='192.168.1.1') / TCP(flags='S')"),
    ("send(packet)",                    " — Send a packet at Layer 3 (IP level)."),
    ("sendp(packet)",                   " — Send a packet at Layer 2 (Ethernet level)."),
    ("fragment(packet, fragsize=8)",    " — Automatically fragments a packet into tiny IP fragments — used in evasion_fragmentation.py."),
]:
    bullet(item[1], bold_prefix=item[0])

subheading("6.3  YouTube Tutorials — Phase 6")
yt_link("Python for Beginners Full Course — freeCodeCamp",
        "youtu.be/rfscVS0vtbw",
        "Complete Python for absolute beginners. 4.5 hours. Focus on first 2 hours minimum.")
yt_link("Scapy Crash Course — David Bombal",
        "youtu.be/d9DcSHITi2o",
        "Best practical Scapy tutorial on YouTube for network security students.")
yt_link("Python Requests Library Tutorial — Corey Schafer",
        "youtu.be/tb8gHvYlCFs",
        "Quick 30-min guide to the requests library used in evasion_test_matrix.py.")
yt_link("Python Regex Tutorial — Corey Schafer",
        "youtu.be/sa-TUpSx1JA",
        "Regular expressions are used heavily in preprocessors.py for string normalisation.")

subheading("6.4  Hands-on Exercises")
bullet("Install Python 3.10+. Run: python scripts/evasion_cli_demo.py from the project folder.", bold_prefix="Exercise 1:  ")
bullet("Install Scapy: pip install scapy. Run: sudo python3 scripts/attack_syn_scan.py <target_ip>", bold_prefix="Exercise 2:  ")
bullet("Open engine/preprocessors.py and read the http_inspect method. Trace what happens to the input %2fetc%2fpasswd step by step.", bold_prefix="Exercise 3:  ")
divider()

# ════════════════════════════════════════════════════════════════════════════
#  PHASE 7
# ════════════════════════════════════════════════════════════════════════════
phase_banner(7, "CEH Module 12 — IDS Evasion Concepts",
             "The core academic theory behind this project. Know this to explain your work in interviews.")

subheading("7.1  Core Concepts to Understand")
for item in [
    ("Signature-Based Detection",  " — Matches known attack patterns (content rules). Fast but blind to unknown or obfuscated variants."),
    ("Anomaly-Based Detection",    " — Detects deviations from a baseline (e.g., ICMP payload > 64 bytes). Can catch zero-days."),
    ("Stateful Protocol Analysis", " — The IDS maintains state across packets (e.g., reassembling TCP streams) to inspect full application-layer sessions."),
    ("NIDS vs HIDS",               " — Network IDS (Snort) sits on the wire. Host IDS (OSSEC, Wazuh) runs on the endpoint. This project uses NIDS."),
    ("Inline vs Passive Mode",     " — Passive (mirror/tap): IDS only alerts. Inline (IPS): IDS can drop malicious packets in real time."),
    ("IP Fragmentation Evasion",   " — Splits a malicious packet into tiny fragments. Naive IDS evaluates each fragment separately and misses the reconstructed payload."),
    ("TCP Segmentation Evasion",   " — Splits a malicious string (/etc/passwd) across multiple TCP segments so no single segment holds the full signature."),
    ("HTTP URL Encoding Evasion",  " — Replaces / with %2F and letters with %hexhex. Web server decodes it; naive IDS sees only hex."),
    ("Double Encoding Evasion",    " — Encodes the % itself: %2F becomes %252F. Bypasses single-pass decoders."),
    ("Unicode Homoglyph Evasion",  " — Replaces ASCII letters with visually identical Unicode characters (e.g., Cyrillic 'a' instead of ASCII 'a')."),
    ("Inline Comment Evasion",     " — Splits SQL keywords with comments: UNION → UN/**/ION. Database executes it; IDS sees broken text."),
    ("Fragroute Tool",             " — Linux tool that intercepts and fragments outgoing packets. Command: fragroute -f fragroute.conf <target_ip>"),
]:
    bullet(item[1], bold_prefix=item[0])

subheading("7.2  YouTube Tutorials — Phase 7")
yt_link("IDS Evasion Techniques — Full Explanation",
        "Search: IDS IPS Evasion Techniques CEH YouTube",
        "Covers all 10 evasion categories from the CEH exam perspective.")
yt_link("Nmap Evasion Techniques — NetworkChuck",
        "Search: NetworkChuck Nmap evasion firewall bypass",
        "Practical demo of nmap -f (fragmentation), -D (decoy), --mtu flags.")
yt_link("fragroute Tutorial",
        "Search: fragroute Linux tutorial evasion",
        "Demonstrates how to use fragroute to fragment TCP streams against a live Snort sensor.")
yt_link("SQL Injection for Beginners — TechWithTim",
        "Search: TechWithTim SQL Injection basics",
        "Understand SQLi payloads (UNION SELECT, OR 1=1) which are tested in your project rules.")
yt_link("OWASP Top 10 Explained — Web Dev Simplified",
        "Search: OWASP Top 10 explained Web Dev Simplified",
        "Background knowledge on LFI, XSS, Command Injection — the attack types your Snort rules detect.")

subheading("7.3  Hands-on Exercises")
bullet("Run the CLI demo and identify which evasion techniques bypass naive rules: python scripts/evasion_cli_demo.py", bold_prefix="Exercise 1:  ")
bullet("Pick HTTP URL Encoding. Manually encode /etc/passwd byte-by-byte and see how the preprocessor decodes it back.", bold_prefix="Exercise 2:  ")
bullet("Read the CEH Module 12 chapter or watch a CEH walkthrough for the IDS/Firewall/Honeypot topic.", bold_prefix="Exercise 3:  ")
divider()

# ════════════════════════════════════════════════════════════════════════════
#  PHASE 8
# ════════════════════════════════════════════════════════════════════════════
phase_banner(8, "VirtualBox / VMware — Setting Up Your Lab VMs",
             "The real live network lab needs 3 VMs: Kali, Ubuntu Sensor, Target Server.")

subheading("8.1  Core Concepts to Understand")
for item in [
    ("Downloading VirtualBox",   " — Free from virtualbox.org. Alternative: VMware Workstation Player (also free for personal use)."),
    ("Creating a VM",            " — Allocate at least 2GB RAM and 20GB disk per VM. Use Ubuntu Server 22.04 ISO for Sensor and Target."),
    ("Network Modes",            " — NAT (internet access), Bridged (same LAN as host), Internal Network (isolated between VMs only), Host-Only (VM ↔ host only)."),
    ("Internal Network Setup",   " — Put all 3 VMs (Kali, Sensor, Target) on the same Internal Network. This simulates a real isolated lab environment."),
    ("VM Snapshots",             " — Take a snapshot before you start any attack or configuration. Revert if something breaks."),
    ("Installing Kali Linux",    " — Download the official Kali VirtualBox .ova from kali.org. Import directly into VirtualBox (File → Import)."),
    ("Installing Ubuntu Server", " — Download ubuntu-22.04-server-amd64.iso from ubuntu.com. Create a new VM with standard settings."),
    ("Dual NIC on Sensor VM",    " — The Snort sensor VM needs 2 network cards: one facing Kali, one facing the Target. Enable 2 NICs in VirtualBox settings."),
    ("Installing Guest Additions", " — Improves VM performance, shared clipboard, and drag-and-drop. sudo apt install virtualbox-guest-utils inside the VM."),
]:
    bullet(item[1], bold_prefix=item[0])

subheading("8.2  YouTube Tutorials — Phase 8")
yt_link("VirtualBox Installation & Setup for Beginners",
        "Search: VirtualBox 2024 beginners setup tutorial",
        "Full walkthrough including network configuration modes.")
yt_link("Kali Linux VirtualBox Setup — NetworkChuck",
        "Search: NetworkChuck Kali Linux VirtualBox 2024",
        "Best beginner Kali setup guide. Includes post-install configuration.")
yt_link("Setting Up a Home Hacking Lab — David Bombal",
        "youtu.be/mvsirup0Dxo",
        "Specifically covers multi-VM labs with internal network setup — directly relevant to this project.")

subheading("8.3  Hands-on Exercises")
bullet("Install VirtualBox and import a Kali Linux OVA. Boot it up and run: ip addr to confirm networking.", bold_prefix="Exercise 1:  ")
bullet("Create an Ubuntu Server 22.04 VM. Install Snort 3: sudo apt install snort3. Verify: snort --version", bold_prefix="Exercise 2:  ")
bullet("Put both VMs on an Internal Network. Ping from Kali to Ubuntu and from Ubuntu to Kali.", bold_prefix="Exercise 3:  ")
divider()

# ════════════════════════════════════════════════════════════════════════════
#  TOOL REFERENCE
# ════════════════════════════════════════════════════════════════════════════
heading("Complete Tool & Installation Reference", size=14, colour=C_ACCENT)
body("Every tool used in or relevant to this project. Install and verify each one before starting.", size=10.5)

tool_row("Python 3.10+",     "Core language for all project scripts",         "winget install Python.Python.3   OR   python.org")
tool_row("pip",              "Python package installer",                       "Built into Python 3. Upgrade: python -m pip install --upgrade pip")
tool_row("Scapy",            "Raw packet crafting (attack scripts)",           "pip install scapy")
tool_row("requests",         "HTTP client (evasion_test_matrix.py)",           "pip install requests")
tool_row("python-docx",      "Generate .docx documents (this file!)",          "pip install python-docx")
tool_row("Wireshark",        "Live packet capture and PCAP analysis",          "winget install WiresharkFoundation.Wireshark   OR   wireshark.org")
tool_row("Docker Desktop",   "Run Snort 3 and Target in containers",           "docker.com/products/docker-desktop  (Windows installer)")
tool_row("VirtualBox 7",     "Host the Kali, Sensor, Target VMs",             "virtualbox.org  (free download)")
tool_row("Kali Linux OVA",   "Attacker VM with Nmap, fragroute pre-installed", "kali.org/get-kali  → Virtual Machines → VirtualBox")
tool_row("Nmap",             "Port scanner and SYN scan tool (nmap -sS -f)",   "Built into Kali. Windows: nmap.org")
tool_row("fragroute",        "TCP stream and IP fragmentation tool (Linux)",    "sudo apt install fragroute  (on Kali VM)")
tool_row("Git",              "Version control — push your project to GitHub",   "winget install Git.Git   OR   git-scm.com")

divider()

# ════════════════════════════════════════════════════════════════════════════
#  RECOMMENDED LEARNING SEQUENCE (SUMMARY TABLE)
# ════════════════════════════════════════════════════════════════════════════
heading("Learning Sequence Summary Table", size=14, colour=C_ACCENT)
body("Follow this order. Do not skip phases. Each one builds directly on the previous.", size=10.5)

tbl = doc.add_table(rows=1, cols=4)
tbl.style = "Table Grid"
hdrs = ["Phase", "Topic", "Est. Time", "Output / Goal"]
for i, (cell, hdr) in enumerate(zip(tbl.rows[0].cells, hdrs)):
    set_cell_bg(cell, "1A6BC9")
    p = cell.paragraphs[0]
    r = p.add_run(hdr)
    r.bold = True; r.font.size = Pt(10); r.font.color.rgb = C_WHITE

rows = [
    ("1", "Networking & Protocols",          "3–5 days",  "Can explain TCP flags, IP fragmentation, ICMP."),
    ("2", "Wireshark & Packet Analysis",     "2–3 days",  "Can capture, filter, and read any network traffic."),
    ("3", "Snort Rule Syntax",               "3–5 days",  "Can write content, threshold, and dsize rules."),
    ("4", "Linux Command Line",              "3–5 days",  "Comfortable navigating, installing, and running scripts on Ubuntu."),
    ("5", "Docker & Containerisation",       "2–3 days",  "Can run docker compose up -d and inspect logs."),
    ("6", "Python for Network Security",     "3–5 days",  "Can read and modify the project scripts."),
    ("7", "CEH Module 12 — IDS Evasion",    "2–3 days",  "Can explain and demonstrate all 10 evasion techniques."),
    ("8", "VirtualBox VM Lab Setup",         "1–2 days",  "3-VM lab running (Kali, Sensor, Target) on Internal Network."),
]
for phase, topic, time, goal in rows:
    row = tbl.add_row()
    for i, (cell, val) in enumerate(zip(row.cells, [phase, topic, time, goal])):
        set_cell_bg(cell, "F4F6FA" if int(phase) % 2 == 0 else "FFFFFF")
        p = cell.paragraphs[0]
        r = p.add_run(val)
        r.font.size = Pt(10)
        r.font.color.rgb = C_BLACK
        if i == 0:
            r.bold = True; r.font.color.rgb = C_ACCENT

doc.add_paragraph()
divider()

# ════════════════════════════════════════════════════════════════════════════
#  FINAL CHECKLIST
# ════════════════════════════════════════════════════════════════════════════
heading("Pre-Start Checklist — Are You Ready?", size=14, colour=C_ACCENT)
body("Go through each item. If you can confidently say YES to all of them, you are ready to run and present the project.", size=10.5)

for item in [
    "I can explain what the TCP SYN, ACK, FIN, RST flags do.",
    "I can open Wireshark and filter for SYN packets: tcp.flags==0x002",
    "I understand why a large ICMP packet gets fragmented at the MTU (1500 bytes).",
    "I can write a basic Snort rule with content:, dsize:, flags:, and threshold:.",
    "I know what the http_inspect preprocessor does and why it matters for URL encoding.",
    "I can run python scripts/evasion_cli_demo.py and understand the 3-column output.",
    "I can explain what docker compose up -d does and what docker-compose.yml defines.",
    "I can read Python code that uses re (regex), urllib.parse (URL decoding), and dataclasses.",
    "I can explain the difference between a naive rule (raw content match) and a tuned rule (normalized buffer match).",
    "I know the following evasion techniques: URL encoding, double encoding, IP fragmentation, TCP segmentation, Unicode homoglyphs, SQL inline comments.",
    "I know the difference between a bypass (evasion succeeded against naive IDS) and remediation (evasion caught by tuned preprocessor).",
    "I can describe the project in one sentence: We built a 3-stage detection engineering pipeline that quantifies evasion bypass rates against naive Snort rules and demonstrates preprocessor remediation to restore detection.",
]:
    p = doc.add_paragraph()
    p.paragraph_format.left_indent = Cm(0.5)
    p.paragraph_format.space_after = Pt(2)
    r1 = p.add_run("☐  ")
    r1.font.size = Pt(12); r1.font.color.rgb = C_ACCENT
    r2 = p.add_run(item)
    r2.font.size = Pt(10.5); r2.font.color.rgb = C_BLACK

doc.add_paragraph()

# ─── Footer note ────────────────────────────────────────────────────────────
p = doc.add_paragraph()
p.alignment = WD_ALIGN_PARAGRAPH.CENTER
r = p.add_run("All project files: D:\\projects\\ids_evasion_lab  |  Run the lab: python engine/server.py --port 8090")
r.font.size = Pt(9); r.italic = True; r.font.color.rgb = C_MUTED

# ════════════════════════════════════════════════════════════════════════════
os.makedirs(os.path.dirname(OUTPUT_PATH), exist_ok=True)
doc.save(OUTPUT_PATH)
print(f"Saved → {OUTPUT_PATH}")
