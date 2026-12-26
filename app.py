import html
import json

import plotly.express as px
import streamlit as st

from sentinel.reports import build_pdf
from sentinel.scanner import TargetError, assess
from sentinel.storage import get, history, save, seed_demo

st.set_page_config(
    page_title="SentinelScan | Security Console",
    page_icon="S",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown(
    """
<style>
@import url('https://fonts.googleapis.com/css2?family=DM+Mono:wght@400;500&family=Manrope:wght@400;500;600;700;800&display=swap');
:root { color-scheme: dark; }
html, body, [class*="css"] { font-family: 'Manrope', sans-serif; }
.stApp { background: radial-gradient(ellipse at 90% 0%, #16253a 0%, #080d16 44%); color: #e8eef8; }
[data-testid="stSidebar"] { background: #0b111d; border-right: 1px solid #1d2b3d; }
[data-testid="stSidebar"] [data-testid="stMarkdownContainer"] { overflow-wrap: anywhere; }
.block-container { padding: 2rem clamp(1rem, 3vw, 2.5rem) 3rem; max-width: 1440px; }
[data-testid="stMetric"] { background: linear-gradient(145deg,#111c2b,#0d1522); border: 1px solid #203047; padding: 18px; border-radius: 14px; min-width: 0; }
[data-testid="stMetricValue"] { overflow-wrap: anywhere; }
[data-testid="stMetricLabel"] { color: #91a2b9; }
.brand { display: flex; align-items: center; gap: 10px; white-space: nowrap; font-size: 19px; font-weight: 800; letter-spacing: -.6px; }
.brand-mark { display: grid; place-items: center; flex: 0 0 34px; width: 34px; height: 34px; border: 1px solid #275846; border-radius: 10px; background: #10271f; color: #42e8b4; font: 700 15px 'DM Mono', monospace; }
.brand-name { color: #eef4fc; }
.brand-name span { color: #42e8b4; }
.eyebrow { font: 500 11px 'DM Mono',monospace; letter-spacing: 1.7px; color: #42e8b4; text-transform: uppercase; }
.hero { padding: clamp(20px,3vw,30px); border: 1px solid #22344b; border-radius: 18px; background: linear-gradient(110deg,rgba(19,36,54,.96),rgba(13,22,35,.8)); margin-bottom: 22px; }
.hero h1 { font-size: clamp(26px,4vw,36px); line-height: 1.15; letter-spacing: -1.2px; margin: 10px 0 8px; color: #f4f7fc; }
.muted { color: #91a2b9; font-size: 13px; line-height: 1.65; }
.section-title { margin: 26px 0 12px; color: #e9eff8; font-size: 18px; font-weight: 700; letter-spacing: -.3px; }
.pill { display:inline-block; padding:5px 10px; border-radius:20px; background:#14372f; color:#59ebbd; font:11px 'DM Mono',monospace; }
.finding,.check-card { min-width: 0; padding: 17px 18px; border-radius: 12px; border: 1px solid #1e2d40; background: #0e1724; margin: 9px 0; overflow-wrap: anywhere; }
.check-card { height: 100%; }
.check-card h3 { margin: 9px 0 5px; font-size: 15px; color: #e8eef8; }
.sev { font: 500 11px 'DM Mono',monospace; text-transform: uppercase; letter-spacing: .7px; }
.disclaimer { border-left: 2px solid #e7b455; padding: 10px 14px; margin: 18px 0; border-radius: 0 8px 8px 0; background: rgba(231,180,85,.07); color: #b7c2d2; font-size: 12px; line-height: 1.65; }
.stButton > button, .stDownloadButton > button { border-radius: 9px; font-weight: 700; min-height: 42px; }
.stTabs [data-baseweb="tab-list"] { gap: 16px; flex-wrap: wrap; }
@media (max-width: 700px) {
  .block-container { padding-top: 1rem; }
  .hero { border-radius: 14px; }
  [data-testid="stMetric"] { padding: 13px; }
  [data-testid="stSidebar"] { min-width: 0; }
}
</style>
""",
    unsafe_allow_html=True,
)

seed_demo()
with st.sidebar:
    st.markdown(
        "<div class='brand'><span class='brand-mark'>S</span><span class='brand-name'><span>SENTINEL</span>SCAN</span></div>",
        unsafe_allow_html=True,
    )
    st.markdown(
        "<div class='muted' style='font-size:10px;margin:8px 0 26px;letter-spacing:.7px'>VULNERABILITY ASSESSMENT PLATFORM</div>",
        unsafe_allow_html=True,
    )
    page = st.radio("WORKSPACE", ["Overview", "New assessment", "Scan history"])
    st.divider()
    st.markdown("<span class='eyebrow'>ASSESSMENT MODE</span>", unsafe_allow_html=True)
    st.markdown(
        "<div class='muted' style='margin-top:8px'>Consent first · public targets only<br>Bounded, non-invasive checks</div>",
        unsafe_allow_html=True,
    )
    st.markdown(
        "<div style='color:#62738a;font-size:10px;margin-top:34px'>SENTINELSCAN 1.0 · LOCAL DATA</div>",
        unsafe_allow_html=True,
    )

rows = history()
live = [r for r in rows if r["source"] == "live"]
demos = [r for r in rows if r["source"] == "demo"]


def heading(kicker, title, subtitle):
    st.markdown(
        f"<div class='hero'><div class='eyebrow'>{html.escape(kicker)}</div><h1>{html.escape(title)}</h1><div class='muted'>{html.escape(subtitle)}</div></div>",
        unsafe_allow_html=True,
    )


def disclaimer():
    st.markdown(
        "<div class='disclaimer'><b>Assessment disclaimer</b> · Results are indicative and reflect only the bounded checks that completed at scan time. They do not replace a professional penetration test, a full security review, or ongoing monitoring.</div>",
        unsafe_allow_html=True,
    )


def checks_section():
    st.markdown("<div class='section-title'>What SentinelScan Checks</div>", unsafe_allow_html=True)
    cards = [
        ("01 / NETWORK EXPOSURE", "Common TCP ports", "Connect-only checks for a small set of common ports. No payloads are sent."),
        ("02 / WEB POSTURE", "HTTP security headers", "Checks for key browser protections, including CSP, HSTS and content type controls."),
        ("03 / CERTIFICATE HEALTH", "SSL/TLS certificates", "Validates trust and hostname, then reports certificate expiry and TLS version."),
        ("04 / TECHNOLOGY", "Public technology hints", "Notes server, powered-by and HTML generator details disclosed in the response."),
    ]
    columns = st.columns(2)
    for index, (label, title, description) in enumerate(cards):
        with columns[index % 2]:
            st.markdown(
                f"<div class='check-card'><div class='eyebrow'>{label}</div><h3>{title}</h3><div class='muted'>{description}</div></div>",
                unsafe_allow_html=True,
            )


def display_result(result, scan_id=None):
    a, b, c = st.columns(3)
    a.metric("SECURITY SCORE", f"{result['score']} / 100", f"Grade {result['grade']}")
    b.metric("FINDINGS", len(result["findings"]))
    c.metric("TARGET", result["target"])
    st.markdown("<div class='section-title'>Assessment findings</div>", unsafe_allow_html=True)
    if not result["findings"]:
        st.success("No findings were reported by checks that completed.")
    for finding in result["findings"]:
        severity = html.escape(str(finding["severity"]))
        color = {"critical": "#ff5978", "high": "#ff806d", "medium": "#f4ba59", "low": "#55c9e8", "info": "#91a2b9"}.get(finding["severity"], "#91a2b9")
        title = html.escape(str(finding["title"]))
        detail = html.escape(str(finding["detail"]))
        recommendation = html.escape(str(finding["recommendation"]))
        st.markdown(
            f"<div class='finding'><span class='sev' style='color:{color}'>{severity} · {title}</span><div style='margin:8px 0;color:#dce5f1'>{detail}</div><div class='muted'><b>Remediation</b> · {recommendation}</div></div>",
            unsafe_allow_html=True,
        )
    target_file = "".join(ch if ch.isalnum() or ch in ".-_" else "_" for ch in result["target"])
    st.download_button(
        "Download PDF report",
        build_pdf(result),
        file_name=f"sentinelscan-{target_file}.pdf",
        mime="application/pdf",
        key=f"pdf-{scan_id or target_file}",
    )
    with st.expander("Technical check details"):
        st.json(result["checks"])
    disclaimer()


if page == "Overview":
    heading("SECURITY OPERATIONS / OVERVIEW", "Know your exposure.", "A focused view of public web posture, certificate health and scan activity.")
    x, y, z = st.columns(3)
    x.metric("LIVE ASSESSMENTS", len(live), "Saved to local history")
    y.metric("DEMO RECORDS", len(demos), "Sample data · clearly labeled")
    z.metric("LATEST LIVE SCORE", f"{live[0]['score']} / 100" if live else "—", "Run an assessment to begin")
    left, right = st.columns([1.5, 1])
    with left:
        st.markdown("<div class='section-title'>Recent assessment activity</div>", unsafe_allow_html=True)
        if rows:
            chartrows = [{"Target": r["target"], "Score": r["score"], "Source": "Live assessment" if r["source"] == "live" else "Demo sample", "Date": r["scanned_at"][:10]} for r in rows[:12]][::-1]
            fig = px.line(chartrows, x="Date", y="Score", color="Source", markers=True, hover_name="Target", color_discrete_map={"Live assessment": "#42e8b4", "Demo sample": "#75839a"})
            fig.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", font_color="#a7b5c8", margin=dict(l=5, r=10, t=20, b=5), yaxis_range=[0, 100], legend_title_text="", height=300)
            fig.update_xaxes(showgrid=False)
            fig.update_yaxes(gridcolor="#223044")
            st.plotly_chart(fig, width="stretch")
    with right:
        st.markdown("<div class='section-title'>Assessment scope</div>", unsafe_allow_html=True)
        st.markdown("<div class='finding'><span class='eyebrow'>01 / WEB POSTURE</span><p>Security headers and basic HTTP reachability.</p></div><div class='finding'><span class='eyebrow'>02 / CERTIFICATE</span><p>Trusted TLS certificate, hostname match and expiry window.</p></div><div class='finding'><span class='eyebrow'>03 / EXPOSURE</span><p>Common TCP ports and public technology hints.</p></div>", unsafe_allow_html=True)
    checks_section()
    disclaimer()
    st.info("Demo records use reserved example domains and contain no scan results. Live assessments run only after you acknowledge authorization.")
elif page == "New assessment":
    heading("AUTHORIZED TESTING / NEW ASSESSMENT", "Assess a public asset.", "Run a bounded set of non-invasive checks against a hostname you are authorized to test.")
    with st.form("scanform"):
        target = st.text_input("Target hostname", placeholder="example.com or https://example.com", help="Enter a public DNS hostname such as example.com, optionally prefixed with https://. Do not include paths, query strings, credentials, localhost or private network addresses.")
        consent = st.checkbox("I own this target or have explicit written authorization to assess it.")
        submitted = st.form_submit_button("Run Assessment", type="primary", width="stretch")
    checks_section()
    disclaimer()
    if submitted:
        if not consent:
            st.error("Confirm authorization before starting an assessment.")
        else:
            try:
                with st.spinner("Validating public DNS and running bounded checks…"):
                    result = assess(target)
                    scan_id = save(result, "live")
                st.success("Live assessment complete and saved to local history.")
                display_result(result, scan_id)
            except TargetError as exc:
                st.error(str(exc))
            except Exception as exc:
                st.error(f"Assessment failed safely ({type(exc).__name__}). Check the hostname and try again.")
elif page == "Scan history":
    heading("ASSESSMENT RECORDS / HISTORY", "Track the signal.", "Review prior assessments and compare score movement across runs.")
    allrows = history()
    if not allrows:
        st.info("No history is available yet.")
    else:
        table = [{"ID": r["id"], "Target": r["target"], "Date": r["scanned_at"][:19].replace("T", " "), "Score": r["score"], "Type": "Live assessment" if r["source"] == "live" else "Demo sample"} for r in allrows]
        st.dataframe(table, width="stretch", hide_index=True)
        opts = {f"#{r['id']} · {r['target']} · {r['score']}/100 · {'LIVE' if r['source'] == 'live' else 'DEMO'}": r["id"] for r in allrows}
        chosen = st.selectbox("Open an assessment", list(opts))
        if chosen:
            row = get(opts[chosen])
            result = json.loads(row["payload"])
            st.markdown(f"<span class='pill'>{'LIVE ASSESSMENT' if row['source'] == 'live' else 'DEMO SAMPLE'}</span>", unsafe_allow_html=True)
            if row["source"] == "live":
                display_result(result, row["id"])
            else:
                st.caption("This seeded record is a visual example only; no assessment was run for this reserved example domain.")
        live_rows = [r for r in allrows if r["source"] == "live"]
        if len(live_rows) > 1:
            st.markdown("<div class='section-title'>Compare live assessments</div>", unsafe_allow_html=True)
            p, q = st.columns(2)
            options = {f"#{r['id']} · {r['target']} · {r['scanned_at'][:10]} · {r['score']}/100": r for r in live_rows}
            one = p.selectbox("Earlier / baseline", list(options), key="compare1")
            two = q.selectbox("Later / comparison", list(options), index=min(1, len(options) - 1), key="compare2")
            a, b = options[one], options[two]
            difference = b["score"] - a["score"]
            p.metric("Baseline score", a["score"])
            q.metric("Comparison score", b["score"], f"{difference:+d} points")
