import os
from pptx import Presentation
from pptx.util import Inches, Pt
from pptx.dml.color import RGBColor
from pptx.enum.text import PP_ALIGN

NAVY = RGBColor(15, 23, 42)
BLUE = RGBColor(2, 132, 199)
SLATE = RGBColor(51, 65, 85)
LIGHT_BG = RGBColor(248, 250, 252)
WHITE = RGBColor(255, 255, 255)


def add_header(slide, title_text, subtitle_text=""):
    # Top accent bar
    shape = slide.shapes.add_shape(1, Inches(0), Inches(0), Inches(13.333), Inches(0.12))
    shape.fill.solid()
    shape.fill.fore_color.rgb = BLUE
    shape.line.fill.background()

    title_box = slide.shapes.add_textbox(Inches(0.6), Inches(0.3), Inches(12.1), Inches(0.65))
    tf = title_box.text_frame
    tf.word_wrap = True
    p = tf.paragraphs[0]
    p.text = title_text
    p.font.name = "Calibri"
    p.font.size = Pt(28)
    p.font.bold = True
    p.font.color.rgb = NAVY

    if subtitle_text:
        sub_box = slide.shapes.add_textbox(Inches(0.6), Inches(0.95), Inches(12.1), Inches(0.4))
        stf = sub_box.text_frame
        sp = stf.paragraphs[0]
        sp.text = subtitle_text
        sp.font.name = "Calibri"
        sp.font.size = Pt(14)
        sp.font.color.rgb = BLUE

    # Footer
    footer_box = slide.shapes.add_textbox(Inches(0.6), Inches(7.05), Inches(12.1), Inches(0.3))
    ftf = footer_box.text_frame
    fp = ftf.paragraphs[0]
    fp.text = "Cyberion Defense Labs (CDL-DET-V2)  |  Daniel Okonohua (Intern ID: Inter3752)"
    fp.font.name = "Calibri"
    fp.font.size = Pt(10)
    fp.font.color.rgb = RGBColor(100, 116, 139)


def add_bullets(slide, items, left=0.7, top=1.55, width=11.8, height=5.2, font_size=16):
    box = slide.shapes.add_textbox(Inches(left), Inches(top), Inches(width), Inches(height))
    tf = box.text_frame
    tf.word_wrap = True
    for idx, (head, body) in enumerate(items):
        p = tf.paragraphs[0] if idx == 0 else tf.add_paragraph()
        p.space_after = Pt(12)
        r1 = p.add_run()
        r1.text = f"▪  {head}: " if head else "▪  "
        r1.font.name = "Calibri"
        r1.font.size = Pt(font_size)
        r1.font.bold = True
        r1.font.color.rgb = NAVY

        r2 = p.add_run()
        r2.text = body
        r2.font.name = "Calibri"
        r2.font.size = Pt(font_size)
        r2.font.color.rgb = SLATE


def build_pptx():
    prs = Presentation()
    prs.slide_width = Inches(13.333)
    prs.slide_height = Inches(7.5)
    blank = prs.slide_layouts[6]

    # Slide 1: Cover
    s1 = prs.slides.add_slide(blank)
    bg = s1.shapes.add_shape(1, Inches(0), Inches(0), Inches(13.333), Inches(7.5))
    bg.fill.solid()
    bg.fill.fore_color.rgb = NAVY
    bg.line.fill.background()

    bar = s1.shapes.add_shape(1, Inches(0.8), Inches(1.4), Inches(1.2), Inches(0.08))
    bar.fill.solid()
    bar.fill.fore_color.rgb = BLUE
    bar.line.fill.background()

    tb = s1.shapes.add_textbox(Inches(0.8), Inches(1.7), Inches(11.5), Inches(2.4))
    tf = tb.text_frame
    tf.word_wrap = True
    p = tf.paragraphs[0]
    p.text = "CYBERION THREATSHIELD"
    p.font.name = "Calibri"
    p.font.size = Pt(42)
    p.font.bold = True
    p.font.color.rgb = WHITE

    p2 = tf.add_paragraph()
    p2.text = "Detection Engineering & Threat Hunting Practice (CDL-DET-V2)"
    p2.font.name = "Calibri"
    p2.font.size = Pt(24)
    p2.font.color.rgb = RGBColor(56, 189, 248)
    p2.space_before = Pt(12)

    meta = s1.shapes.add_textbox(Inches(0.8), Inches(4.5), Inches(11.5), Inches(2.0))
    mtf = meta.text_frame
    for line in [
        "Candidate Name: Daniel Okonohua  |  Intern ID: Inter3752",
        "Track: Security Engineering — Individual Contributor (4-Week Sprint)",
        "Deliverables: 17 Sigma Rules  |  22 ATT&CK Techniques  |  2 Threat Hunts  |  2 Incident Cases  |  3 IR Playbooks",
    ]:
        mp = mtf.add_paragraph()
        mp.text = line
        mp.font.name = "Calibri"
        mp.font.size = Pt(15)
        mp.font.color.rgb = RGBColor(203, 213, 225)
        mp.space_after = Pt(6)

    # Slide 2: Executive Challenge & Outcomes
    s2 = prs.slides.add_slide(blank)
    add_header(s2, "1. Engagement Mandate & Key Outcomes", "Transforming ad-hoc SOC tribal knowledge into an audit-defensible detection library")
    add_bullets(s2, [
        ("Problem Statement", "Legacy detections were informal, undocumented, unversioned, and unmapped to MITRE ATT&CK."),
        ("Empirical Standard", "100% of delivered rules validated against real telemetry datasets (Mordor APT29, EVTX-ATTACK-SAMPLES, Splunk BOTS)."),
        ("Rule Library", "17 production Sigma rules authored, including 3 multi-stage temporal correlation rules."),
        ("Coverage Matrix", "22 ATT&CK techniques assessed across 7 tactics (68.2% Covered, 18.2% Partially Covered, 13.6% Backlog)."),
        ("Operational Readiness", "2 hypothesis-driven hunts, 2 full forensic case reports, 3 IR playbooks, and >98% false-positive reduction."),
    ])

    # Slide 3: Telemetry & Data Dictionary
    s3 = prs.slides.add_slide(blank)
    add_header(s3, "2. Telemetry Architecture & Data Dictionary", "Three normalized observability pillars documented in docs/01_data_dictionary.md")
    add_bullets(s3, [
        ("Microsoft Sysmon (Host)", "EID 1 (Process Create), EID 3 (Network Connect), EID 8 (CreateRemoteThread), EID 10 (ProcessAccess to LSASS)."),
        ("Windows Security & System", "EID 4624 (Logon Types 2/3/9/10), EID 4672 (Special Privileges), EID 4769 (Kerberos RC4), EID 5145 (Shares), EID 7045 (Services)."),
        ("Zeek Network NSM", "conn.log (session flows & jitter), dns.log (TXT tunneling/DGA), http.log, and ssl.log (JA3 fingerprints & SNI)."),
        ("Cross-Source Normalization", "Unified schema linking ProcessGuid, TargetLogonId, and Zeek uid for multi-stage correlation."),
    ])

    # Slide 4: Detection Rule Library & Tactic Distribution (with chart)
    s4 = prs.slides.add_slide(blank)
    add_header(s4, "3. Sigma Detection Rule Library (17 Production Rules)", "Portable YAML rules validated via scripts/validate_rules.py against telemetry")
    s4.shapes.add_picture("report_assets/tactic_distribution_chart.png", Inches(0.6), Inches(1.6), width=Inches(6.2))
    add_bullets(s4, [
        ("Execution & Persistence", "PowerShell cradles (T1059.001), WMI (T1047), Mshta (T1218.005), Schtasks (T1053.005), Run keys (T1547.001)."),
        ("Credential & Defense Evasion", "LSASS ProcDump & ProcessAccess (T1003.001), Kerberoasting RC4 (T1558.003), Wevtutil (T1070.001), Thread Injection (T1055.001)."),
        ("Lateral & C2", "PsExec services (T1543.003), Admin shares (T1021.002), Certutil ingress (T1105), Zeek DNS TXT (T1071.004)."),
        ("3 Temporal Correlations", "Office->Script->Network (60s), Logon 3->Privs->Service (30s), Certutil->Schtasks (120s)."),
    ], left=7.0, top=1.6, width=5.7, font_size=14)

    # Slide 5: MITRE ATT&CK Coverage Matrix (with chart)
    s5 = prs.slides.add_slide(blank)
    add_header(s5, "4. MITRE ATT&CK Coverage Assessment", "22 techniques evaluated across 7 tactics with interactive Navigator layer")
    s5.shapes.add_picture("report_assets/attack_coverage_chart.png", Inches(0.6), Inches(1.6), width=Inches(5.8))
    add_bullets(s5, [
        ("Covered (68.2% / 15 Techniques)", "Backed by tested Sigma rules in production library and verified against true-positive telemetry."),
        ("Partially Covered (18.2% / 4 Techniques)", "Discovery (T1082, T1087.001), RDP (T1021.001), Masquerading (T1036.005) — active via hunt queries."),
        ("Identified Backlog (13.6% / 3 Techniques)", "API Keylogging (T1056.001), Alt-Protocol Exfil (T1048), Token Manipulation (T1134) — requires ETW-TI."),
        ("Audit Traceability", "Navigator JSON (coverage/attack_navigator_layer.json) links every technique to rule UUIDs."),
    ], left=6.7, top=1.6, width=6.0, font_size=14)

    # Slide 6: Threat Hunting Campaigns
    s6 = prs.slides.add_slide(blank)
    add_header(s6, "5. Hypothesis-Driven Threat Hunting", "Proactive hunts uncovering stealth tradecraft + documented negative checks")
    add_bullets(s6, [
        ("Hunt 001 — LotL Discovery", "Hypothesis: >=4 native discovery tools (whoami, nltest, net) executed within 300s of logon. Confirmed TP on WKSTN-FIN-042 (7 commands in 140s)."),
        ("Hunt 002 — Unruled Admin Share Staging", "Hypothesis: Randomized payload staging via ADMIN$ and \\pipe\\svcctl without PsExec names. Confirmed TP on DB-SRV-01 (73fba8.exe)."),
        ("Negative / Ruled-Out Findings", "Checked WKSTN-DEV-003 ipconfig, SCCM CcmExec PowerShell, and DMARC TXT queries (10.0.1.25) — honestly ruled out as benign."),
        ("Feedback Loop", "Hunt 002 directly produced new rule win_lateral_movement_smb_admin_share_access.yml."),
    ])

    # Slide 7: Incident Investigations & Kill Chain (with chart)
    s7 = prs.slides.add_slide(blank)
    add_header(s7, "6. Forensic Incident Case Reports (Cases 001 & 002)", "Full lifecycle from raw log reconstruction to True Positive closure")
    s7.shapes.add_picture("report_assets/killchain_diagram.png", Inches(0.8), Inches(1.55), width=Inches(11.7))
    add_bullets(s7, [
        ("Case CDL-INC-2026-001 (High)", "Phishing .docm macro -> encoded PowerShell -> LotL recon -> ProcDump LSASS dump (84.2 MB). Contained in 8 min; Office ASR set to Block."),
        ("Case CDL-INC-2026-002 (Critical)", "Kerberoasting RC4 -> Logon Type 3 -> ADMIN$ staging (73fba8.exe) -> svc_winupd -> Cobalt Strike C2. Isolated prior to DB exfiltration."),
    ], left=0.8, top=4.7, width=11.7, height=2.2, font_size=14)

    # Slide 8: False-Positive Tuning (with chart)
    s8 = prs.slides.add_slide(blank)
    add_header(s8, "7. Rule Quality & False-Positive Tuning (>98% Reduction)", "Balancing detection precision against enterprise alert fatigue")
    s8.shapes.add_picture("report_assets/noise_reduction_chart.png", Inches(0.6), Inches(1.65), width=Inches(6.3))
    add_bullets(s8, [
        ("Pass 1: PowerShell Cradles", "Excluded CcmExec.exe / CCM\\Cache deployment scripts. Reduced 142/day -> 2/week."),
        ("Pass 2: Kerberoasting (RC4)", "Excluded computer accounts ($) & krbtgt. Eliminated 1,200+ benign events/day."),
        ("Pass 3: LSASS ProcessAccess", "Constrained GrantedAccess (0x1010) & excluded MsMpEng.exe/csrss.exe. Eliminated 8,400+ events/day."),
        ("Zero TP Loss", "All 3 tuned rules verified 100% effective on attack telemetry with 0 benign noise hits."),
    ], left=7.1, top=1.65, width=5.6, font_size=14)

    # Slide 9: IR Playbooks & IOC Operationalization
    s9 = prs.slides.add_slide(blank)
    add_header(s9, "8. Incident Response Playbooks & IOC Watchlists", "Standardized SOPs executable under SOC time pressure")
    add_bullets(s9, [
        ("Playbook CDL-IRP-001", "Credential Compromise: EDR host isolation, AD account disable, Kerberos purge, LAPS & SPN rotation."),
        ("Playbook CDL-IRP-002", "Lateral Movement: Dual-host isolation (source + target), rogue service deletion, temporary SMB 445 block."),
        ("Playbook CDL-IRP-003", "C2 Beaconing: Zeek jitter analysis, DNS sinkholing, persistence sweep (Run/Schtasks/WMI), 30-day retro-hunt."),
        ("IOC Operationalization", "Cataloged C2 IPs, typosquatted domains, JA3 hashes, and SHA-256 droppers into 3-tier blocking & SIEM watchlists."),
    ])

    # Slide 10: Strategic Roadmap
    s10 = prs.slides.add_slide(blank)
    add_header(s10, "9. Strategic Roadmap & Recommendations", "Next-quarter engineering priorities for Cyberion Defense Labs")
    add_bullets(s10, [
        ("1. Network Micro-Segmentation", "Block direct workstation-to-server SMB (TCP 445) and RPC (TCP 135) traffic via internal firewall ACLs."),
        ("2. Enforce Office ASR Blocking", "Transition Microsoft Defender ASR child-process rule (D4F940AB-...) from AuditOnly to Block."),
        ("3. Ingest ETW-TI Telemetry", "Enable Microsoft-Windows-Threat-Intelligence to close remaining 13.6% kernel/token visibility gaps."),
        ("4. Automated Sigma CI/CD", "Deploy GitHub Actions with sigma-cli to lint and auto-compile rules to Sentinel KQL & Splunk SPL."),
    ])

    os.makedirs("presentation", exist_ok=True)
    out_path = "presentation/Cyberion_ThreatShield_Executive_Briefing.pptx"
    prs.save(out_path)
    print(f"Saved {out_path}")


if __name__ == "__main__":
    build_pptx()
