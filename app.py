import json, html
from datetime import datetime
import plotly.express as px
import streamlit as st
from sentinel.scanner import assess, TargetError
from sentinel.storage import seed_demo, history, save, get
from sentinel.reports import build_pdf

st.set_page_config(page_title="SentinelScan | Security Console", page_icon="?", layout="wide", initial_sidebar_state="expanded")
st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=DM+Mono:wght@400;500&family=Manrope:wght@400;500;600;700;800&display=swap');
html,body,[class*="css"]{font-family:'Manrope',sans-serif} .stApp{background:radial-gradient(ellipse at 90% 0%,#16253a 0%,#080d16 42%);color:#e8eef8}
[data-testid="stSidebar"]{background:#0b111d;border-right:1px solid #1d2b3d}.block-container{padding-top:2.2rem;max-width:1440px}
[data-testid="stMetric"]{background:linear-gradient(145deg,#111c2b,#0d1522);border:1px solid #203047;padding:20px;border-radius:14px}
[data-testid="stMetricLabel"]{color:#91a2b9}.hero{padding:26px 28px;border:1px solid #22344b;border-radius:18px;background:linear-gradient(110deg,rgba(19,36,54,.96),rgba(13,22,35,.8));margin-bottom:20px}
.eyebrow{font:500 11px 'DM Mono',monospace;letter-spacing:2px;color:#42e8b4;text-transform:uppercase}.hero h1{font-size:34px;letter-spacing:-1.4px;margin:10px 0 5px;color:#f4f7fc}.muted{color:#91a2b9;font-size:14px}.pill{display:inline-block;padding:5px 10px;border-radius:20px;background:#14372f;color:#59ebbd;font:11px 'DM Mono',monospace}.finding{padding:17px 18px;border-radius:12px;border:1px solid #1e2d40;background:#0e1724;margin:9px 0}.sev{font:11px 'DM Mono',monospace;text-transform:uppercase;letter-spacing:.7px}.stButton>button{border-radius:9px;font-weight:700}.stTabs [data-baseweb="tab-list"]{gap:18px}
</style>""", unsafe_allow_html=True)
seed_demo()
with st.sidebar:
    st.markdown("<div style='font-size:21px;font-weight:800;letter-spacing:-.7px'>? <span style='color:#42e8b4'>SENTINEL</span>SCAN</div>",unsafe_allow_html=True)
    st.markdown("<div class='muted' style='font-size:11px;margin:8px 0 28px'>VULNERABILITY ASSESSMENT PLATFORM</div>",unsafe_allow_html=True)
    page=st.radio("WORKSPACE",["Overview","New assessment","Scan history"],label_visibility="visible")
    st.divider(); st.markdown("<span class='eyebrow'>ASSESSMENT MODE</span>",unsafe_allow_html=True)
    st.markdown("<div class='muted' style='margin-top:8px'>Consent-first · public targets only<br>Non-invasive checks</div>",unsafe_allow_html=True)
    st.markdown("<div style='position:fixed;bottom:18px;color:#62738a;font-size:11px'>SENTINELSCAN 1.0 · LOCAL DATA</div>",unsafe_allow_html=True)
rows=history(); live=[r for r in rows if r["source"]=="live"]; demos=[r for r in rows if r["source"]=="demo"]

def heading(kicker,title,subtitle):
    st.markdown(f"<div class='hero'><div class='eyebrow'>{kicker}</div><h1>{title}</h1><div class='muted'>{subtitle}</div></div>",unsafe_allow_html=True)
def display_result(result, scan_id=None):
    a,b,c=st.columns(3); a.metric("SECURITY SCORE",f"{result['score']} / 100",f"Grade {result['grade']}"); b.metric("FINDINGS",len(result['findings'])); c.metric("TARGET",result['target'])
    st.markdown("### Assessment findings")
    if not result["findings"]: st.success("No findings were reported by checks that completed.")
    for f in result["findings"]:
        color={"critical":"#ff5978","high":"#ff806d","medium":"#f4ba59","low":"#55c9e8","info":"#91a2b9"}.get(f["severity"],"#91a2b9")
        st.markdown(f"<div class='finding'><span class='sev' style='color:{color}'>{f['severity']} · {f['title']}</span><div style='margin:8px 0;color:#dce5f1'>{f['detail']}</div><div class='muted'><b>Remediation</b> · {f['recommendation']}</div></div>",unsafe_allow_html=True)
    st.download_button("?  Download PDF report",build_pdf(result),file_name=f"sentinelscan-{result['target']}.pdf",mime="application/pdf",key=f"pdf{scan_id or result['target']}")
    with st.expander("Technical check details"): st.json(result["checks"])

if page=="Overview":
    heading("SECURITY OPERATIONS / OVERVIEW","Know your exposure.","A focused view of public web posture, certificate health and scan activity.")
    x,y,z=st.columns(3); x.metric("LIVE ASSESSMENTS",len(live),"Saved to local history"); y.metric("DEMO RECORDS",len(demos),"Sample data · clearly labeled"); z.metric("LATEST LIVE SCORE",f"{live[0]['score']} / 100" if live else "—","Run an assessment to begin")
    left,right=st.columns([1.5,1])
    with left:
        st.markdown("### Recent assessment activity")
        if rows:
            chartrows=[{"Target":r["target"],"Score":r["score"],"Source":"Live assessment" if r["source"]=="live" else "Demo sample","Date":r["scanned_at"][:10]} for r in rows[:12]][::-1]
            fig=px.line(chartrows,x="Date",y="Score",color="Source",markers=True,hover_name="Target",color_discrete_map={"Live assessment":"#42e8b4","Demo sample":"#75839a"})
            fig.update_layout(paper_bgcolor="rgba(0,0,0,0)",plot_bgcolor="rgba(0,0,0,0)",font_color="#a7b5c8",margin=dict(l=5,r=10,t=20,b=5),yaxis_range=[0,100],legend_title_text="",height=300)
            fig.update_xaxes(showgrid=False);fig.update_yaxes(gridcolor="#223044")
            st.plotly_chart(fig,width="stretch")
    with right:
        st.markdown("### Assessment scope")
        st.markdown("<div class='finding'><span class='eyebrow'>01 / WEB POSTURE</span><p>Security headers and basic HTTP reachability.</p></div><div class='finding'><span class='eyebrow'>02 / CERTIFICATE</span><p>Trusted TLS certificate, hostname match and expiry window.</p></div><div class='finding'><span class='eyebrow'>03 / EXPOSURE</span><p>Common TCP ports and public technology hints.</p></div>",unsafe_allow_html=True)
    st.info("Demo records use reserved example domains and contain no scan results. Live assessments are labeled separately and run only after you acknowledge authorization.")
elif page=="New assessment":
    heading("AUTHORIZED TESTING / NEW ASSESSMENT","Assess a public asset.","Run a bounded set of non-invasive checks against a hostname you are authorized to test.")
    with st.form("scanform"):
        target=st.text_input("Target hostname",placeholder="https://example.com",help="Public hostname only. No paths, credentials, localhost or private network addresses.")
        consent=st.checkbox("I own this target or have explicit written authorization to assess it.")
        submitted=st.form_submit_button("Run assessment  ?",type="primary",width="stretch")
    if submitted:
        if not consent: st.error("Confirm authorization before starting an assessment.")
        else:
            try:
                with st.spinner("Validating public DNS and running bounded checks…"):
                    result=assess(target); scan_id=save(result,"live")
                st.success("Live assessment complete and saved to local history."); display_result(result,scan_id)
            except TargetError as exc: st.error(str(exc))
            except Exception as exc: st.error(f"Assessment failed safely ({type(exc).__name__}). Check the hostname and try again.")
elif page=="Scan history":
    heading("ASSESSMENT RECORDS / HISTORY","Track the signal.","Review prior assessments and compare score movement across runs.")
    allrows=history()
    if not allrows: st.info("No history is available yet.")
    else:
        table=[{"ID":r["id"],"Target":r["target"],"Date":r["scanned_at"][:19].replace("T"," "),"Score":r["score"],"Type":"Live assessment" if r["source"]=="live" else "Demo sample"} for r in allrows]
        st.dataframe(table,width="stretch",hide_index=True)
        opts={f"#{r['id']} · {r['target']} · {r['score']}/100 · {'LIVE' if r['source']=='live' else 'DEMO'}":r["id"] for r in allrows}
        chosen=st.selectbox("Open an assessment",list(opts))
        if chosen:
            row=get(opts[chosen]); result=json.loads(row["payload"])
            st.markdown(f"<span class='pill'>{'LIVE ASSESSMENT' if row['source']=='live' else 'DEMO SAMPLE'}</span>",unsafe_allow_html=True)
            if row["source"]=="live": display_result(result,row["id"])
            else: st.caption("This seeded record is a visual example only; no assessment was run for this reserved example domain.")
        live_rows=[r for r in allrows if r["source"]=="live"]
        if len(live_rows)>1:
            st.markdown("### Compare live assessments")
            p,q=st.columns(2); options={f"#{r['id']} · {r['target']} · {r['scanned_at'][:10]} · {r['score']}/100":r for r in live_rows}
            one=p.selectbox("Earlier / baseline",list(options),key="compare1"); two=q.selectbox("Later / comparison",list(options),index=min(1,len(options)-1),key="compare2")
            a,b=options[one],options[two]; d=b["score"]-a["score"]
            p.metric("Baseline score",a["score"]);q.metric("Comparison score",b["score"],f"{d:+d} points")
