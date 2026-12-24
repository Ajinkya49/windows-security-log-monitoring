"""Local Windows authentication monitoring console."""
from datetime import datetime, timezone
from html import escape
import altair as alt
import pandas as pd
import streamlit as st

from src import analytics, database
from src.detector import normalize_ip, identity

st.set_page_config(page_title="Watchpost | Windows Security", page_icon=":material/shield:", layout="wide")
database.initialize_database()
st.markdown("""<style>
.block-container{max-width:1450px;padding-top:3rem}
[data-testid="stHeader"]{background:transparent}
[data-testid="stVerticalBlockBorderWrapper"],[data-testid="stMetric"]{
 background:white;border-radius:14px}
[data-testid="stMetric"]{padding:14px 20px;border:1px solid #dce5ec}
[data-testid="stMetricValue"]{font-weight:650;letter-spacing:-1px}
.brand{font-weight:750;font-size:13px;letter-spacing:2px;color:#08776e}
h1{letter-spacing:-1.5px;font-size:2.1rem!important}
h3{font-size:1.1rem!important}
.health{padding:10px 15px;border-radius:9px;font-size:14px;margin-bottom:8px}
</style>""", unsafe_allow_html=True)

brand, period, auto = st.columns([5, 1.6, 1.3], vertical_alignment="center")
brand.markdown('<div class="brand">◈ &nbsp; WATCHPOST &nbsp; / &nbsp; WINDOWS SECURITY</div>', unsafe_allow_html=True)
ranges = {"All time": None, "Last hour": 1, "Last 24 hours": 24, "Last 7 days": 168, "Last 30 days": 720}
hours = ranges[period.selectbox("Time range", ranges, label_visibility="collapsed")]
live = auto.toggle("Refresh 10s", value=True)
page = st.segmented_control("Workspace", ["Overview", "Event log", "Incidents"],
                            default="Overview", label_visibility="collapsed") or "Overview"


def overview(events, alerts):
    failed = events[events.event_id == 4625]
    opened = alerts[alerts.status == "UNRESOLVED"]
    values = [("Login events", len(events)), ("Successful", (events.event_id == 4624).sum()),
              ("Failed", len(failed)), ("Open alerts", len(opened)),
              ("Open critical", (opened.severity == "CRITICAL").sum())]
    for col, (label, value) in zip(st.columns(5), values):
        col.metric(label, f"{value:,}")
    if events.empty:
        st.info("No login events in this period. Check the collector or widen the time range.")
        return
    left, right = st.columns([2, 1])
    with left.container(border=True):
        st.subheader("Login activity")
        span = events.timestamp.max() - events.timestamp.min()
        freq = "1min" if span <= pd.Timedelta(hours=2) else "1h" if span <= pd.Timedelta(days=4) else "1D"
        st.caption("UTC  ·  Counts per " + {"1min":"minute", "1h":"hour", "1D":"day"}[freq])
        data = events.assign(Time=events.timestamp.dt.floor(freq).dt.tz_localize(None),
                             Result=events.event_id.map({4624:"Successful", 4625:"Failed"}))
        data = data.groupby(["Time", "Result"]).size().reset_index(name="Events")
        chart = alt.Chart(data).mark_bar(cornerRadiusTopLeft=3, cornerRadiusTopRight=3, size=12).encode(
            x=alt.X("Time:T", title=None, scale=alt.Scale(type="utc"), axis=alt.Axis(labelAngle=0, tickCount=5)),
            y=alt.Y("Events:Q", title=None, stack="zero", axis=alt.Axis(tickMinStep=1)),
            color=alt.Color("Result:N", scale=alt.Scale(domain=["Successful","Failed"],
                            range=["#09877d","#e26743"]), legend=alt.Legend(orient="top", title=None)),
            tooltip=[alt.Tooltip("Time:T", format="%d %b %Y %H:%M"), "Result", "Events"]
        ).properties(height=240)
        st.altair_chart(chart, width="stretch")
    with right.container(border=True):
        st.subheader("Failure analysis")
        st.metric("Failure rate", f"{len(failed)/len(events):.1%}")
        sources = failed.ip_address.map(normalize_ip)
        st.caption(f"{sources.nunique()} usable sources · {sources.isna().sum()} failures without a usable IP")
        st.write("Most targeted accounts")
        accounts = failed.username.map(identity)
        ranking(accounts)
        unknown = (alerts.alert_type == "UNATTRIBUTED_FAILED_LOGIN").sum()
        if unknown:
            st.caption(f"{unknown} unattributed failures · no target account or source IP")
    with st.container(border=True):
        a, b = st.columns(2)
        with a:
            st.subheader("Failed logins by source")
            ranking(sources)
        with b:
            st.subheader("Alerts by severity")
            ranking(alerts.severity)
    st.subheader("Recent alerts")
    if alerts.empty:
        st.caption("No alerts recorded in this period.")
    else:
        grid(alerts.head(5))


def ranking(series):
    counts = series.value_counts().head(5)
    if counts.empty:
        st.caption("No matching records.")
    for label, value in counts.items():
        st.progress(int(value)/int(counts.max()), text=f"{escape(str(label))}  ·  {value}")


def grid(frame):
    st.dataframe(frame, hide_index=True, width="stretch",
                 column_config={"timestamp": st.column_config.DatetimeColumn("Time (UTC)", format="YYYY-MM-DD HH:mm:ss", timezone="UTC")})


def event_log(events):
    a,b = st.columns([1,3])
    result = a.selectbox("Result", ["All", "Successful", "Failed"])
    query = b.text_input("Search records", placeholder="Account, workstation, IP address or record ID").strip()
    if result != "All":
        events = events[events.event_id == (4624 if result == "Successful" else 4625)]
    if query:
        fields = ["username", "ip_address", "workstation", "record_id"]
        events = events[events[fields].apply(lambda s: s.str.contains(query, case=False, regex=False, na=False)).any(axis=1)]
    st.caption(f"{len(events):,} matching events · newest first")
    grid(events)
    st.download_button("Download events CSV", analytics.csv_bytes(events), "events.csv", "text/csv")


def incidents(alerts):
    a,b = st.columns(2)
    for column, field, options in [(a,"severity",["CRITICAL","HIGH","LOW"]), (b,"status",["UNRESOLVED","RESOLVED"])]:
        choice = column.selectbox(field.title(), ["All"] + options)
        if choice != "All":
            alerts = alerts[alerts[field] == choice]
    if alerts.empty:
        st.info("No incidents match these filters.")
        return
    grid(alerts)
    st.download_button("Download alerts CSV", analytics.csv_bytes(alerts), "alerts.csv", "text/csv")
    ids = alerts.alert_id.tolist()
    if st.session_state.get("review_id") not in ids:
        st.session_state.review_id = ids[0]
    selected = st.selectbox("Inspect incident", ids, key="review_id", format_func=lambda i: f"#{i}")
    alert = alerts[alerts.alert_id == selected].iloc[0]
    with st.container(border=True):
        st.subheader(f"#{selected} · {alert.severity} · {alert.status}")
        st.text(alert.description)
        rows = analytics.evidence(alert)
        st.caption(f"Matching failed logins · {len(rows)} record{'s' if len(rows) != 1 else ''} · UTC")
        grid(rows)
        a,b = st.columns(2)
        a.download_button("Download printable report", analytics.report(alert, rows),
                          f"incident-{selected}.html", "text/html")
        resolved = alert.status == "RESOLVED"
        if b.button("Reopen incident" if resolved else "Resolve incident", type="primary",
                    key=f"change_{selected}_{alert.status}"):
            analytics.set_status(selected, "UNRESOLVED" if resolved else "RESOLVED")
            st.rerun()


@st.fragment(run_every=10 if live else None)
def workspace():
    state, events, alerts = analytics.snapshot(hours)
    now = datetime.now(timezone.utc)
    last = state["last_success"]
    active = last and (now - datetime.fromisoformat(last)).total_seconds() < 35
    label, bg = ("Collector active", "#d9f4ea") if active else ("Saved data only", "#e8eef4")
    if state["error"]:
        label, bg = "Collection error", "#ffeadf"
    checked = last[:19].replace("T"," ") if last else "Never"
    st.title({"Overview":"Security overview", "Event log":"Login events", "Incidents":"Incident review"}[page])
    st.markdown(f'<div class="health" style="background:{bg}"><b>● &nbsp;{label}</b> &nbsp; · &nbsp; Last successful poll: {checked} &nbsp; · &nbsp; Dashboard updated {now:%H:%M:%S} UTC</div>', unsafe_allow_html=True)
    if state["error"]:
        st.error(state["error"])
    elif not active:
        st.caption(r"Start monitoring in a separate PowerShell session with Security log access:  ` .\venv\Scripts\python.exe monitor.py `")
    if page == "Overview":
        overview(events, alerts)
    elif page == "Event log":
        event_log(events)
    else:
        incidents(alerts)


workspace()
