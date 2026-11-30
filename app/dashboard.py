from __future__ import annotations

import json
import re
import sys
from contextlib import nullcontext
from datetime import datetime
from html import escape
from pathlib import Path
from tempfile import TemporaryDirectory

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = PROJECT_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from iot_ai_ids.config import get_settings
from iot_ai_ids.connectors import DEVICE_LOG_SUFFIXES
from iot_ai_ids.pipeline import run_pipeline
from iot_ai_ids.response import recommend_response, simulate_response
from iot_ai_ids.sample_data import ensure_sample_dataset
from iot_ai_ids.storage import Database

st.set_page_config(
    page_title="IoT Security Operations",
    layout="wide",
    initial_sidebar_state="expanded",
)

SEVERITY_COLORS = {
    "critical": "#ff5d68",
    "high": "#ff7a59",
    "medium": "#f2b84b",
    "low": "#4ba3f2",
}


@st.cache_resource
def services() -> tuple[object, Database]:
    settings = get_settings(PROJECT_ROOT)
    settings.ensure_directories()
    database = Database(settings.database_path)
    database.initialize()
    return settings, database


settings, database = services()


def query(sql: str, params: list[object] | None = None) -> pd.DataFrame:
    return database.query_df(sql, params)


def scalar(sql: str, params: list[object] | None = None) -> int | float:
    return database.scalar(sql, params) or 0


def safe_text(value: object, fallback: str = "Unknown") -> str:
    if value is None or (not isinstance(value, (list, dict)) and pd.isna(value)):
        return fallback
    return escape(str(value))


def inject_styles() -> None:
    st.markdown(
        """
        <style>
          :root {
            --soc-bg: #0b1219;
            --soc-panel: #101922;
            --soc-panel-raised: #14202b;
            --soc-line: #263442;
            --soc-line-soft: #1d2a36;
            --soc-text: #dbe5ef;
            --soc-muted: #8192a5;
            --soc-blue: #3b8ef3;
            --soc-red: #ff5d68;
            --soc-green: #65c786;
            --soc-amber: #f2b84b;
          }
          html, body, [class*="css"] { font-family: "Segoe UI Variable Text", "Segoe UI", Arial, sans-serif; }
          .stApp { background: var(--soc-bg); color: var(--soc-text); }
          header[data-testid="stHeader"] { background: transparent; height: 0; }
          [data-testid="stToolbar"], [data-testid="stDecoration"] { display: none; }
          [data-testid="stMainBlockContainer"] {
            max-width: none;
            padding: .65rem 1.05rem 2rem;
          }
          [data-testid="stSidebar"] {
            background: #0d151d;
            border-right: 1px solid var(--soc-line);
            min-width: 218px;
            max-width: 218px;
          }
          [data-testid="stSidebar"] [data-testid="stSidebarContent"] { padding-top: .35rem; }
          [data-testid="stSidebar"] hr { border-color: var(--soc-line-soft); margin: .9rem 0; }
          [data-testid="stSidebar"] div[role="radiogroup"] { gap: .2rem; }
          [data-testid="stSidebar"] div[role="radiogroup"] > label {
            min-height: 2.55rem;
            padding: .55rem .7rem;
            border-left: 2px solid transparent;
            color: #91a2b5;
          }
          [data-testid="stSidebar"] div[role="radiogroup"] > label:hover {
            background: #121f2b;
            color: #e7eef6;
          }
          [data-testid="stSidebar"] div[role="radiogroup"] > label:has(input:checked) {
            background: #14263a;
            border-left-color: var(--soc-blue);
            color: #77b4ff;
          }
          [data-testid="stSidebar"] div[role="radiogroup"] [data-testid="stMarkdownContainer"] p {
            font-size: .82rem;
            font-weight: 600;
          }
          [data-testid="stSidebar"] [data-testid="stExpander"] {
            border: 1px solid var(--soc-line);
            border-radius: 2px;
            background: #0f1821;
          }
          [data-testid="stMetric"] {
            background: var(--soc-panel);
            border: 1px solid var(--soc-line);
            border-radius: 2px;
            padding: .7rem .85rem;
            min-height: 5.05rem;
            box-shadow: none;
          }
          [data-testid="stMetricLabel"] { color: var(--soc-muted); }
          [data-testid="stMetricLabel"] p {
            font-size: .68rem;
            font-weight: 700;
            letter-spacing: .075em;
            text-transform: uppercase;
          }
          [data-testid="stMetricValue"] {
            color: var(--soc-text);
            font-family: "Cascadia Mono", Consolas, monospace;
            font-size: 1.45rem;
            letter-spacing: -.035em;
          }
          h1, h2, h3 { color: var(--soc-text); letter-spacing: -.015em; }
          h2 { font-size: 1.18rem !important; }
          h3 { font-size: .92rem !important; text-transform: none; }
          p, label, [data-testid="stCaptionContainer"] { color: #a5b3c2; }
          code, .mono { font-family: "Cascadia Mono", Consolas, monospace; }
          .system-strip {
            min-height: 3rem;
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 1rem;
            border-bottom: 1px solid var(--soc-line);
            margin: -.65rem -1.05rem .75rem;
            padding: 0 1.05rem;
            background: #0d151d;
          }
          .system-identity { display:flex; align-items:baseline; gap:.7rem; min-width:18rem; }
          .system-name { color:#edf4fa; font-weight:750; font-size:.92rem; letter-spacing:.035em; }
          .system-context { color:#718397; font-size:.72rem; }
          .system-facts { display:flex; align-items:center; gap:1.15rem; color:#9aaabb;
            font-family:"Cascadia Mono", Consolas, monospace; font-size:.7rem; white-space:nowrap; }
          .system-facts strong { color:#dce6ef; font-weight:550; }
          .live-state { color:var(--soc-green); font-family:"Segoe UI",sans-serif; font-weight:700; }
          .brand-block { padding:.55rem .15rem .5rem; }
          .brand-name { color:#e9f1f8; font-size:1rem; font-weight:760; letter-spacing:.025em; }
          .brand-role { color:#708296; font-size:.69rem; margin-top:.14rem; }
          .side-label { color:#607286; font-size:.61rem; font-weight:800; letter-spacing:.12em;
            text-transform:uppercase; margin:.1rem 0 .38rem; }
          .side-foot { border-top:1px solid var(--soc-line-soft); padding-top:.8rem; margin-top:.55rem;
            color:#718397; font-size:.66rem; line-height:1.55; }
          .side-foot strong { color:#9fb0c0; font-weight:650; }
          .eyebrow { color:#6f8194; font-size:.63rem; font-weight:750; letter-spacing:.11em;
            text-transform:uppercase; margin-bottom:.25rem; }
          .page-title { font-size:1.5rem; line-height:1.15; font-weight:700; color:#e7eef5; margin:0; }
          .page-subtitle { color:#8293a5; font-size:.78rem; margin:.3rem 0 .9rem; max-width:62rem; }
          .queue-summary { display:flex; gap:.45rem; flex-wrap:wrap; margin:.1rem 0 .7rem; }
          .queue-stat { background:#0f1821; border:1px solid var(--soc-line); padding:.48rem .7rem;
            color:#8fa0b2; font-size:.7rem; min-width:6.4rem; }
          .queue-stat strong { color:#e1e9f1; font-family:"Cascadia Mono",Consolas,monospace;
            font-size:.82rem; margin-left:.45rem; }
          .incident-banner { border-left:3px solid var(--soc-red); border-top:1px solid var(--soc-line);
            border-bottom:1px solid var(--soc-line); padding:.72rem .9rem; margin:.7rem 0 .55rem;
            background:#0e171f; display:flex; justify-content:space-between; align-items:center; gap:1rem; }
          .incident-title-row { display:flex; align-items:center; gap:.7rem; flex-wrap:wrap; }
          .incident-id { color:#dce7f1; font-family:"Cascadia Mono",Consolas,monospace;
            font-weight:650; font-size:.86rem; }
          .incident-name { color:#c6d1dc; font-size:.92rem; }
          .severity-tag { color:#ffd7d9; background:#8d2630; border:1px solid #bd3946;
            padding:.12rem .38rem; font-size:.62rem; font-weight:750; text-transform:uppercase; }
          .incident-risk { font-family:"Cascadia Mono",Consolas,monospace; color:#8fa0b2;
            font-size:.72rem; white-space:nowrap; }
          .incident-risk strong { color:var(--soc-red); font-size:1rem; }
          .detail-block { border-left:1px solid var(--soc-line); padding-left:.85rem; min-height:10rem; }
          .detail-label { color:#8293a5; font-size:.63rem; font-weight:750; letter-spacing:.08em;
            text-transform:uppercase; margin-bottom:.38rem; }
          .detail-copy { color:#c4cfda; font-size:.79rem; line-height:1.52; }
          .fact-grid { width:100%; border-collapse:collapse; margin-top:.55rem; }
          .fact-grid td { border-top:1px solid var(--soc-line-soft); padding:.28rem .15rem;
            color:#9aabba; font-size:.69rem; }
          .fact-grid td:last-child { color:#c5d0db; font-family:"Cascadia Mono",Consolas,monospace; }
          .status-card { background:#101922; border:1px solid var(--soc-line);
            border-radius:2px; padding:.72rem .85rem; margin:.55rem 0; font-size:.76rem; }
          .risk-critical { color:var(--soc-red); font-weight:800; }
          .risk-high { color:#ff7a59; font-weight:800; }
          .risk-medium { color:var(--soc-amber); font-weight:800; }
          .risk-low { color:var(--soc-blue); font-weight:800; }
          div[data-testid="stDataFrame"] { border:1px solid var(--soc-line); border-radius:2px; }
          div[data-testid="stDataFrame"] [role="columnheader"] { background:#15212c !important; }
          div[data-testid="stDataFrame"] [role="gridcell"] { font-family:"Cascadia Mono",Consolas,monospace; }
          .stButton > button, .stDownloadButton > button {
            border-radius:2px; font-weight:650; min-height:2.25rem; border-color:#405367;
          }
          .stButton > button[kind="primary"] { background:#236fd8; border-color:#2e83f2; }
          .stButton > button:focus-visible, input:focus-visible, textarea:focus-visible {
            outline:2px solid #5aa2f7 !important; outline-offset:1px;
          }
          [data-baseweb="select"] > div, [data-baseweb="input"] > div,
          [data-testid="stTextInput"] input, [data-testid="stTextArea"] textarea {
            border-radius:2px !important; background:#101922 !important; border-color:#344555 !important;
          }
          [data-testid="stTabs"] [data-baseweb="tab-list"] { border-bottom:1px solid var(--soc-line); gap:.25rem; }
          [data-testid="stTabs"] [role="tab"] { border-radius:0; padding:.45rem .75rem; font-size:.76rem; }
          [data-testid="stTabs"] [aria-selected="true"] { color:#67adff; border-bottom-color:#3b8ef3; }
          [data-testid="stPlotlyChart"] { border:1px solid var(--soc-line); background:#0f1821; }
          [data-testid="stAlert"] { border-radius:2px; }
          @media (max-width:1050px) {
            [data-testid="stSidebar"] { min-width:190px; max-width:190px; }
            .system-facts span:nth-child(1), .system-facts span:nth-child(2) { display:none; }
            .system-identity { min-width:auto; }
          }
        </style>
        """,
        unsafe_allow_html=True,
    )


def page_header(title: str, subtitle: str, eyebrow: str = "Security operations / Analyst workspace") -> None:
    st.markdown(
        f'<div class="eyebrow">{eyebrow}</div><div class="page-title">{title}</div>'
        f'<div class="page-subtitle">{subtitle}</div>',
        unsafe_allow_html=True,
    )


def system_header() -> None:
    now = datetime.now().astimezone()
    event_count = int(scalar("SELECT COUNT(*) FROM events"))
    alert_count = int(scalar("SELECT COUNT(*) FROM alerts"))
    incident_count = int(scalar("SELECT COUNT(*) FROM incidents"))
    asset_count = int(scalar("SELECT COUNT(*) FROM assets"))
    st.markdown(
        '<div class="system-strip">'
        '<div class="system-identity"><span class="system-name">IOT AI IDS</span>'
        '<span class="system-context">Security Operations</span></div>'
        '<div class="system-facts">'
        f'<span>{now:%d %b %Y}</span><span>{now:%H:%M:%S %Z}</span>'
        f'<span><strong>{event_count:,}</strong> events</span>'
        f'<span><strong>{alert_count:,}</strong> alerts</span>'
        f'<span><strong>{incident_count:,}</strong> incidents</span>'
        f'<span><strong>{asset_count:,}</strong> assets</span>'
        '<span class="live-state">LIVE</span></div></div>',
        unsafe_allow_html=True,
    )


def empty_state() -> None:
    st.info(
        "No events have been processed yet. Use **Build demo environment** in the sidebar "
        "to generate sample IoT traffic, train the baseline models, and create incidents."
    )


def run_demo() -> None:
    with st.spinner("Generating events, training detectors, and correlating incidents..."):
        sample = ensure_sample_dataset(settings.sample_path)
        result = run_pipeline(settings, sample, retrain=True)
    st.session_state["last_pipeline_result"] = result.to_dict()
    st.success(
        f"Demo ready: {result.normalized_events:,} events, {result.total_alerts:,} alerts, "
        f"and {result.incidents:,} incidents in {result.elapsed_seconds:.2f}s."
    )
    st.cache_data.clear()


def sidebar() -> str:
    with st.sidebar:
        st.markdown(
            '<div class="brand-block"><div class="brand-name">IOT AI IDS</div>'
            '<div class="brand-role">IoT security investigations</div></div>',
            unsafe_allow_html=True,
        )
        st.markdown('<div class="side-label">Operations</div>', unsafe_allow_html=True)
        page = st.radio(
            "Workspace",
            [
                "Incident Queue",
                "SOC Overview",
                "Alert Queue",
                "Event Explorer",
                "Asset Inventory",
                "Replay Lab",
                "Detection Health",
                "Response Log",
            ],
            label_visibility="collapsed",
        )
        st.divider()
        with st.expander("Data ingestion"):
            if st.button(
                "Build demo environment",
                type="primary",
                width="stretch",
                icon=":material/database:",
            ):
                run_demo()

            uploaded = st.file_uploader(
                "Import network flows or device logs", type=["csv", "tsv", "jsonl", "ndjson"]
            )
            is_device_log = (
                uploaded is not None and Path(uploaded.name).suffix.lower() in DEVICE_LOG_SUFFIXES
            )
            retrain = st.checkbox("Retrain network models", value=False, disabled=is_device_log)
            if uploaded and st.button(
                "Process imported file", width="stretch", icon=":material/upload_file:"
            ):
                safe_name = re.sub(r"[^A-Za-z0-9_.-]", "_", Path(uploaded.name).name)
                raw_dir = settings.project_root / "data/raw"
                try:
                    upload_dir = (
                        TemporaryDirectory(dir=raw_dir) if is_device_log else nullcontext(raw_dir)
                    )
                    with upload_dir as directory, st.spinner("Analyzing imported events..."):
                        destination = Path(directory) / safe_name
                        destination.write_bytes(uploaded.getvalue())
                        result = run_pipeline(
                            settings,
                            destination,
                            source_name=safe_name,
                            retrain=retrain and not is_device_log,
                        )
                    st.success(
                        f"Processed {result.normalized_events:,} events. "
                        f"{result.total_alerts:,} alerts and {result.incidents:,} incidents."
                    )
                except Exception as exc:  # noqa: BLE001 - UI boundary reports pipeline failures safely.
                    st.error(f"Import failed: {exc}")

        st.markdown(
            '<div class="side-foot"><strong>SIMULATION MODE</strong><br>'
            'No device, firewall, or external system is modified.<br><br>'
            'Local MVP &nbsp; v0.1.0</div>',
            unsafe_allow_html=True,
        )
    return page


def overview_page() -> None:
    page_header(
        "Security posture overview",
        "A concise view of telemetry volume, active incidents, and the highest-risk IoT assets.",
    )
    if scalar("SELECT COUNT(*) FROM events") == 0:
        empty_state()
        return

    metrics = st.columns(5)
    metrics[0].metric("Events", f"{int(scalar('SELECT COUNT(*) FROM events')):,}")
    metrics[1].metric("Alerts", f"{int(scalar('SELECT COUNT(*) FROM alerts')):,}")
    metrics[2].metric(
        "Open incidents",
        int(scalar("SELECT COUNT(*) FROM incidents WHERE status <> 'closed'")),
    )
    metrics[3].metric(
        "Critical",
        int(
            scalar(
                "SELECT COUNT(*) FROM incidents WHERE severity = 'critical' AND status <> 'closed'"
            )
        ),
    )
    metrics[4].metric("Monitored assets", int(scalar("SELECT COUNT(*) FROM assets")))

    left, right = st.columns([1.65, 1])
    timeline = query(
        """
        SELECT date_trunc('minute', timestamp) AS minute, COUNT(*) AS events
        FROM events GROUP BY minute ORDER BY minute
        """
    )
    with left:
        st.subheader("Event activity")
        figure = px.area(timeline, x="minute", y="events", template="plotly_dark")
        figure.update_traces(line_color="#4b9cf4", fillcolor="rgba(75,156,244,.14)")
        figure.update_layout(
            height=320,
            margin={"l": 12, "r": 12, "t": 15, "b": 12},
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
            font={"family": "Segoe UI, Arial", "color": "#9aabba", "size": 11},
            xaxis_title=None,
            yaxis_title="Events/min",
        )
        st.plotly_chart(figure, width="stretch")

    severity = query("SELECT severity, COUNT(*) AS alerts FROM alerts GROUP BY severity")
    with right:
        st.subheader("Alerts by severity")
        figure = px.bar(
            severity,
            x="alerts",
            y="severity",
            orientation="h",
            color="severity",
            color_discrete_map=SEVERITY_COLORS,
            template="plotly_dark",
        )
        figure.update_layout(
            height=320,
            showlegend=False,
            margin={"l": 12, "r": 12, "t": 15, "b": 12},
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
            font={"family": "Segoe UI, Arial", "color": "#9aabba", "size": 11},
            xaxis_title="Alerts",
            yaxis_title=None,
        )
        st.plotly_chart(figure, width="stretch")

    st.subheader("Priority incidents")
    incidents = query(
        """
        SELECT i.incident_id, i.severity, i.risk_score, a.asset_name, i.primary_src_ip,
               i.alert_count, i.status, i.updated_at, i.title
        FROM incidents i LEFT JOIN assets a USING (asset_id)
        ORDER BY i.risk_score DESC, i.updated_at DESC LIMIT 12
        """
    )
    st.dataframe(
        incidents,
        width="stretch",
        hide_index=True,
        column_config={
            "risk_score": st.column_config.ProgressColumn(
                "Risk", min_value=0, max_value=100, format="%.0f"
            ),
            "incident_id": st.column_config.TextColumn("Incident ID", width="medium"),
            "updated_at": st.column_config.DatetimeColumn("Last activity"),
        },
    )

    lower_left, lower_right = st.columns([1.2, 1])
    top_assets = query(
        """
        SELECT a.asset_name, a.asset_type, a.ip_address,
               COALESCE(MAX(i.risk_score), 0) AS max_risk,
               COUNT(DISTINCT i.incident_id) AS incidents
        FROM assets a LEFT JOIN incidents i USING (asset_id)
        GROUP BY a.asset_name, a.asset_type, a.ip_address
        ORDER BY max_risk DESC, incidents DESC
        """
    )
    with lower_left:
        st.subheader("Asset risk")
        st.dataframe(
            top_assets,
            width="stretch",
            hide_index=True,
            column_config={
                "max_risk": st.column_config.ProgressColumn("Max risk", min_value=0, max_value=100),
            },
        )
    with lower_right:
        attack_types = query(
            """
            SELECT ground_truth_attack_type AS attack_type, COUNT(*) AS events
            FROM events WHERE ground_truth_label = 'attack'
            GROUP BY attack_type ORDER BY events DESC
            """
        )
        st.subheader("Evaluation attack mix")
        if not attack_types.empty:
            chart = px.pie(
                attack_types,
                values="events",
                names="attack_type",
                hole=0.55,
                color_discrete_sequence=["#4b9cf4", "#ff7a59", "#70869d", "#f2b84b"],
            )
            chart.update_layout(
                height=280,
                margin={"l": 5, "r": 5, "t": 5, "b": 5},
                paper_bgcolor="rgba(0,0,0,0)",
                font={"family": "Segoe UI, Arial", "color": "#9aabba", "size": 11},
                legend={"orientation": "h", "y": -0.1},
            )
            st.plotly_chart(chart, width="stretch")


def incident_page() -> None:
    incidents = query(
        """
        SELECT i.*, a.asset_name, a.asset_type, a.ip_address
        FROM incidents i LEFT JOIN assets a USING (asset_id)
        ORDER BY CASE i.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3
                 WHEN 'medium' THEN 2 ELSE 1 END DESC, i.risk_score DESC
        """
    )
    if incidents.empty:
        page_header(
            "Incidents",
            "Correlated evidence for investigation, triage, and analyst-approved response.",
        )
        empty_state()
        return

    page_header(
        f"Incidents ({len(incidents)})",
        "Prioritized IoT investigations with correlated detector evidence and controlled response.",
    )

    status_counts = incidents["status"].value_counts().to_dict()
    st.markdown(
        '<div class="queue-summary">'
        f'<div class="queue-stat">ALL <strong>{len(incidents)}</strong></div>'
        f'<div class="queue-stat">NEW <strong>{status_counts.get("new", 0)}</strong></div>'
        f'<div class="queue-stat">INVESTIGATING <strong>{status_counts.get("investigating", 0)}</strong></div>'
        f'<div class="queue-stat">CONTAINED <strong>{status_counts.get("contained", 0)}</strong></div>'
        f'<div class="queue-stat">CLOSED <strong>{status_counts.get("closed", 0)}</strong></div>'
        '</div>',
        unsafe_allow_html=True,
    )

    state_col, severity_col, search_col = st.columns([1.2, 1, 2.2])
    queue_state = state_col.selectbox(
        "Queue state",
        ["Active", "All", "New", "Investigating", "Contained", "Closed"],
    )
    severities = severity_col.multiselect(
        "Severity",
        ["critical", "high", "medium", "low"],
        default=["critical", "high", "medium", "low"],
        format_func=str.title,
    )
    search = search_col.text_input(
        "Search investigations",
        placeholder="Incident, asset, or source IP",
        icon=":material/search:",
    )

    if queue_state == "Active":
        filtered = incidents[incidents["status"] != "closed"]
    elif queue_state == "All":
        filtered = incidents
    else:
        filtered = incidents[incidents["status"] == queue_state.lower()]
    if severities:
        filtered = filtered[filtered["severity"].isin(severities)]
    if search:
        mask = (
            filtered[["incident_id", "title", "asset_name", "primary_src_ip"]]
            .fillna("")
            .apply(lambda column: column.str.contains(search, case=False, regex=False))
            .any(axis=1)
        )
        filtered = filtered[mask]

    if filtered.empty:
        st.warning("No incidents match the current filters.")
        return

    queue = filtered[
        [
            "updated_at",
            "incident_id",
            "title",
            "asset_name",
            "severity",
            "risk_score",
            "status",
            "alert_count",
        ]
    ].copy()
    queue["incident_id"] = queue["incident_id"].str.replace("incident_", "INC-", regex=False)
    queue["status"] = queue["status"].str.title()
    queue["severity"] = queue["severity"].str.upper()
    selection = st.dataframe(
        queue,
        width="stretch",
        hide_index=True,
        height=318,
        on_select="rerun",
        selection_mode="single-row",
        key="incident_ledger",
        column_config={
            "updated_at": st.column_config.DatetimeColumn("Time (UTC)", format="YYYY-MM-DD HH:mm"),
            "incident_id": st.column_config.TextColumn("Incident ID", width="medium"),
            "title": st.column_config.TextColumn("Title", width="large"),
            "asset_name": st.column_config.TextColumn("Asset"),
            "severity": st.column_config.TextColumn("Severity"),
            "risk_score": st.column_config.ProgressColumn(
                "Risk", min_value=0, max_value=100, format="%.0f"
            ),
            "status": st.column_config.TextColumn("Status"),
            "alert_count": st.column_config.NumberColumn("Alerts"),
        },
    )

    selected_rows = selection.selection.rows
    if selected_rows:
        selected_id = filtered.iloc[selected_rows[0]]["incident_id"]
        st.session_state["active_incident_id"] = selected_id
    elif st.session_state.get("active_incident_id") in filtered["incident_id"].values:
        selected_id = st.session_state["active_incident_id"]
    else:
        selected_id = filtered.iloc[0]["incident_id"]
        st.session_state["active_incident_id"] = selected_id
    selected = incidents[incidents["incident_id"] == selected_id].iloc[0]

    selected_short_id = safe_text(selected["incident_id"]).replace("incident_", "INC-")
    st.markdown(
        '<div class="incident-banner"><div class="incident-title-row">'
        f'<span class="incident-id">{selected_short_id}</span>'
        f'<span class="incident-name">{safe_text(selected["title"])}</span>'
        f'<span class="severity-tag">{safe_text(selected["severity"])}</span>'
        '</div>'
        f'<div class="incident-risk">RISK &nbsp;<strong>{selected["risk_score"]:.0f}</strong> / 100</div>'
        '</div>',
        unsafe_allow_html=True,
    )

    alerts = query(
        """
        SELECT al.timestamp, al.severity, al.detector_type, al.detector_name,
               al.confidence, al.risk_score, al.explanation, al.evidence_json
        FROM alerts al JOIN incident_alerts ia USING (alert_id)
        WHERE ia.incident_id = ? ORDER BY al.timestamp
        """,
        [selected_id],
    )
    related_events = query(
        """
        SELECT timestamp, device_id, event_type,
               json_extract_string(try_cast(raw_json AS JSON), '$.message') AS message,
               src_ip, src_port, dst_ip, dst_port, protocol,
               service, packets, bytes_in, bytes_out, connection_state,
               ground_truth_label, ground_truth_attack_type
        FROM events
        WHERE device_id = ? AND timestamp BETWEEN ? - INTERVAL 10 MINUTE AND ? + INTERVAL 10 MINUTE
        ORDER BY timestamp
        """,
        [selected["asset_name"], selected["created_at"], selected["updated_at"]],
    )

    recommendation = recommend_response(float(selected["risk_score"]))
    control_status, control_assignee, control_time, control_action = st.columns([1, 1, 1.25, 1.3])
    with control_status:
        new_status = st.selectbox(
            "Status",
            ["new", "investigating", "contained", "closed"],
            index=["new", "investigating", "contained", "closed"].index(selected["status"]),
            format_func=str.title,
            key=f"status_{selected_id}",
        )
    with control_assignee:
        st.text_input(
            "Assigned to",
            value=safe_text(selected["assignee"], "Unassigned"),
            disabled=True,
            key=f"assignee_{selected_id}",
        )
    with control_time:
        st.markdown(
            '<div class="detail-label">Investigation window</div>'
            f'<div class="detail-copy mono">{selected["created_at"]:%d %b %Y %H:%M}<br>'
            f'{selected["updated_at"]:%d %b %Y %H:%M} UTC</div>',
            unsafe_allow_html=True,
        )
    with control_action:
        st.markdown('<div class="detail-label">Workflow</div>', unsafe_allow_html=True)
        if st.button(
            "Save incident status",
            type="primary",
            width="stretch",
            icon=":material/save:",
            key=f"save_{selected_id}",
        ):
            database.update_incident_status(selected_id, new_status)
            st.success("Incident status updated.")
            st.rerun()

    overview_tab, evidence_tab, events_tab, asset_tab = st.tabs(
        [
            "Overview",
            f"Evidence ({len(alerts)})",
            f"Related events ({len(related_events)})",
            "Asset context",
        ]
    )

    with overview_tab:
        summary_col, asset_col, indicator_col = st.columns([1.25, 1, 1.12])
        with summary_col:
            st.markdown(
                '<div class="detail-block"><div class="detail-label">Summary</div>'
                f'<div class="detail-copy">{safe_text(selected["summary"])}</div>'
                '<table class="fact-grid">'
                f'<tr><td>Severity</td><td>{safe_text(selected["severity"]).upper()}</td></tr>'
                f'<tr><td>Related alerts</td><td>{int(selected["alert_count"])}</td></tr>'
                f'<tr><td>Status</td><td>{safe_text(selected["status"]).upper()}</td></tr>'
                f'<tr><td>Assignee</td><td>{safe_text(selected["assignee"])}</td></tr>'
                '</table></div>',
                unsafe_allow_html=True,
            )
        with asset_col:
            st.markdown(
                '<div class="detail-block"><div class="detail-label">Asset</div>'
                f'<div class="detail-copy"><strong>{safe_text(selected["asset_name"])}</strong></div>'
                '<table class="fact-grid">'
                f'<tr><td>Type</td><td>{safe_text(selected["asset_type"])}</td></tr>'
                f'<tr><td>IP address</td><td>{safe_text(selected["ip_address"])}</td></tr>'
                f'<tr><td>Source IP</td><td>{safe_text(selected["primary_src_ip"])}</td></tr>'
                f'<tr><td>Incident ID</td><td>{selected_short_id}</td></tr>'
                '</table></div>',
                unsafe_allow_html=True,
            )
        with indicator_col:
            destination_ips = related_events["dst_ip"].nunique() if not related_events.empty else 0
            destination_ports = related_events["dst_port"].nunique() if not related_events.empty else 0
            outbound_bytes = int(related_events["bytes_out"].sum()) if not related_events.empty else 0
            attack_types = (
                ", ".join(
                    sorted(
                        related_events["ground_truth_attack_type"]
                        .dropna()
                        .astype(str)
                        .unique()
                        .tolist()
                    )
                )
                or "Not labeled"
            )
            st.markdown(
                '<div class="detail-block"><div class="detail-label">Key indicators</div>'
                '<table class="fact-grid">'
                f'<tr><td>Distinct destinations</td><td>{destination_ips}</td></tr>'
                f'<tr><td>Destination ports</td><td>{destination_ports}</td></tr>'
                f'<tr><td>Outbound bytes</td><td>{outbound_bytes:,}</td></tr>'
                f'<tr><td>Attack types</td><td>{safe_text(attack_types)}</td></tr>'
                '</table></div>',
                unsafe_allow_html=True,
            )

        st.markdown(
            f'<div class="status-card"><strong>{safe_text(recommendation.title)}</strong><br>'
            f'{safe_text(recommendation.reason)}</div>',
            unsafe_allow_html=True,
        )
        action_col, mode_col = st.columns([1, 2])
        with action_col:
            if st.button(
                f"Simulate {recommendation.action_type.replace('_', ' ').lower()}",
                type="primary",
                width="stretch",
                icon=":material/security:",
                key=f"response_{selected_id}",
            ):
                action = simulate_response(database, selected_id, recommendation.action_type)
                st.success(action["result"])
                st.rerun()
        mode_col.caption(
            "Analyst approval required. This records a simulated action only; no external system is changed."
        )

    with evidence_tab:
        st.dataframe(
            alerts.drop(columns=["evidence_json"]),
            width="stretch",
            hide_index=True,
            height=360,
            column_config={
                "timestamp": st.column_config.DatetimeColumn("Time (UTC)", format="YYYY-MM-DD HH:mm:ss"),
                "confidence": st.column_config.NumberColumn("Confidence", format="%.2f"),
                "risk_score": st.column_config.ProgressColumn("Risk", min_value=0, max_value=100),
                "explanation": st.column_config.TextColumn("Evidence", width="large"),
            },
        )

    with events_tab:
        if related_events.empty:
            st.info("No normalized events fall inside this incident window.")
        else:
            st.dataframe(
                related_events,
                width="stretch",
                hide_index=True,
                height=360,
                column_config={
                    "timestamp": st.column_config.DatetimeColumn(
                        "Time (UTC)", format="YYYY-MM-DD HH:mm:ss"
                    )
                },
            )

    with asset_tab:
        asset = query("SELECT * FROM assets WHERE asset_id = ?", [selected["asset_id"]])
        if asset.empty:
            st.info("No asset record is attached to this incident.")
        else:
            asset_record = asset.iloc[0]
            asset_metrics = st.columns(4)
            asset_metrics[0].metric("Criticality", str(asset_record["criticality"]).upper())
            asset_metrics[1].metric("Network zone", asset_record["network_zone"])
            asset_metrics[2].metric(
                "Payment capable", "YES" if bool(asset_record["payment_enabled"]) else "NO"
            )
            asset_metrics[3].metric("Last seen", f'{asset_record["last_seen"]:%H:%M UTC}')
            st.dataframe(asset, width="stretch", hide_index=True)


def alerts_page() -> None:
    page_header(
        "Alert queue", "Rule, classification, and anomaly evidence before incident correlation."
    )
    alerts = query(
        """
        SELECT al.timestamp, al.alert_id, al.severity, al.detector_type, al.detector_name,
               a.asset_name, al.src_ip, al.confidence, al.risk_score, al.explanation, al.status
        FROM alerts al LEFT JOIN assets a USING (asset_id)
        ORDER BY al.timestamp DESC
        """
    )
    if alerts.empty:
        empty_state()
        return
    col1, col2 = st.columns(2)
    severities = col1.multiselect(
        "Severity",
        ["critical", "high", "medium", "low"],
        default=["critical", "high", "medium", "low"],
    )
    detectors = col2.multiselect(
        "Detector type",
        sorted(alerts["detector_type"].unique()),
        default=sorted(alerts["detector_type"].unique()),
    )
    filtered = alerts[alerts["severity"].isin(severities) & alerts["detector_type"].isin(detectors)]
    st.dataframe(
        filtered,
        width="stretch",
        hide_index=True,
        column_config={
            "timestamp": st.column_config.DatetimeColumn("Time"),
            "confidence": st.column_config.NumberColumn("Confidence", format="%.2f"),
            "risk_score": st.column_config.ProgressColumn("Risk", min_value=0, max_value=100),
        },
    )


def events_page() -> None:
    page_header(
        "Event explorer", "Search the normalized security-event schema used by every detector."
    )
    if scalar("SELECT COUNT(*) FROM events") == 0:
        empty_state()
        return
    devices = query("SELECT DISTINCT device_id FROM events ORDER BY device_id")[
        "device_id"
    ].tolist()
    protocols = query("SELECT DISTINCT protocol FROM events ORDER BY protocol")["protocol"].tolist()
    c1, c2, c3, c4 = st.columns(4)
    selected_devices = c1.multiselect("Device", devices)
    source = c2.selectbox("Source", ["All events", "Device logs", "Network flows"])
    selected_protocols = c3.multiselect("Protocol", protocols)
    label = c4.selectbox("Ground truth", ["all", "benign", "attack", "unknown"])

    clauses: list[str] = []
    params: list[object] = []
    if selected_devices:
        clauses.append(f"device_id IN ({','.join(['?'] * len(selected_devices))})")
        params.extend(selected_devices)
    if source == "Device logs":
        clauses.append("collection_mode = 'device_log'")
    elif source == "Network flows":
        clauses.append("collection_mode IS DISTINCT FROM 'device_log'")
    if selected_protocols:
        clauses.append(f"protocol IN ({','.join(['?'] * len(selected_protocols))})")
        params.extend(selected_protocols)
    if label != "all":
        clauses.append("ground_truth_label = ?")
        params.append(label)
    where = " WHERE " + " AND ".join(clauses) if clauses else ""
    events = query(
        """
        SELECT timestamp, device_id, event_type,
               json_extract_string(try_cast(raw_json AS JSON), '$.message') AS message,
               event_id, src_ip, src_port, dst_ip, dst_port,
               protocol, service, duration, packets, bytes_in, bytes_out,
               connection_state, collection_mode, ground_truth_label,
               ground_truth_attack_type
        FROM events
        """
        + where
        + " ORDER BY timestamp DESC LIMIT 5000",
        params,
    )
    st.caption(f"Showing {len(events):,} records; the explorer is capped at 5,000 rows per view.")
    st.dataframe(events, width="stretch", hide_index=True, height=620)


def assets_page() -> None:
    page_header(
        "Asset inventory",
        "Stable device identity and context, ready for future passive and authenticated connectors.",
    )
    assets = query(
        """
        SELECT a.*, COALESCE(MAX(i.risk_score), 0) AS max_risk,
               COUNT(DISTINCT i.incident_id) AS incidents
        FROM assets a LEFT JOIN incidents i USING (asset_id)
        GROUP BY ALL ORDER BY max_risk DESC, a.asset_name
        """
    )
    if assets.empty:
        empty_state()
        return
    st.dataframe(
        assets,
        width="stretch",
        hide_index=True,
        column_config={
            "max_risk": st.column_config.ProgressColumn("Max risk", min_value=0, max_value=100),
            "payment_enabled": st.column_config.CheckboxColumn("Payment capable"),
            "last_seen": st.column_config.DatetimeColumn("Last seen"),
        },
    )
    st.info(
        "Future real-device support will add passive sensor, MQTT, syslog, SNMP, and vendor-API "
        "connectors. Active scanning remains disabled in this MVP."
    )


def replay_page() -> None:
    page_header(
        "Replay lab",
        "Step through stored telemetry chronologically before attaching a live network sensor.",
    )
    events = query(
        """
        SELECT timestamp, device_id, src_ip, dst_ip, dst_port, protocol, service,
               packets, bytes_out, ground_truth_label, ground_truth_attack_type
        FROM events ORDER BY timestamp
        """
    )
    if events.empty:
        empty_state()
        return
    position = st.slider("Replay position", 1, len(events), min(150, len(events)), step=1)
    window = st.select_slider("Visible event window", options=[25, 50, 100, 200], value=50)
    visible = events.iloc[max(0, position - window) : position]
    current = visible.iloc[-1]
    cols = st.columns(4)
    cols[0].metric("Replay event", f"{position:,}/{len(events):,}")
    cols[1].metric("Current device", current["device_id"])
    cols[2].metric("Destination", f"{current['dst_ip']}:{current['dst_port']}")
    cols[3].metric("Evaluation label", str(current["ground_truth_label"]).upper())
    timeline = visible.copy()
    timeline["risk_marker"] = (
        timeline["ground_truth_label"].map({"attack": 1, "benign": 0}).fillna(0)
    )
    chart = px.scatter(
        timeline,
        x="timestamp",
        y="bytes_out",
        color="ground_truth_label",
        size="packets",
        hover_data=["device_id", "dst_ip", "dst_port", "service", "ground_truth_attack_type"],
        color_discrete_map={"benign": "#65c786", "attack": "#ff5d68", "unknown": "#8192a5"},
        template="plotly_dark",
    )
    chart.update_layout(
        height=390,
        margin={"l": 10, "r": 10, "t": 15, "b": 10},
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font={"family": "Segoe UI, Arial", "color": "#9aabba", "size": 11},
        yaxis_title="Outbound bytes",
    )
    st.plotly_chart(chart, width="stretch")
    st.dataframe(
        visible.sort_values("timestamp", ascending=False), width="stretch", hide_index=True
    )


def detection_health_page() -> None:
    page_header(
        "Detection health",
        "Model quality, detector coverage, and the limitations that must remain visible during evaluation.",
    )
    if not Path(settings.metrics_path).exists():
        empty_state()
        return
    metrics = json.loads(Path(settings.metrics_path).read_text(encoding="utf-8"))
    cards = st.columns(5)
    cards[0].metric("Precision", f"{metrics['precision']:.1%}")
    cards[1].metric("Recall", f"{metrics['recall']:.1%}")
    cards[2].metric("F1 score", f"{metrics['f1']:.1%}")
    cards[3].metric("False positive rate", f"{metrics['false_positive_rate']:.1%}")
    cards[4].metric("Encoded features", metrics["feature_count"])

    left, right = st.columns([1, 1.25])
    confusion = metrics["confusion_matrix"]
    figure = go.Figure(
        data=go.Heatmap(
            z=confusion,
            x=["Predicted benign", "Predicted attack"],
            y=["Actual benign", "Actual attack"],
            text=confusion,
            texttemplate="%{text}",
            colorscale=[[0, "#121d27"], [1, "#3b8ef3"]],
            showscale=False,
        )
    )
    figure.update_layout(
        height=340,
        margin={"l": 20, "r": 20, "t": 25, "b": 20},
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font={"family": "Segoe UI, Arial", "color": "#9aabba", "size": 11},
    )
    with left:
        st.subheader("Binary confusion matrix")
        st.plotly_chart(figure, width="stretch")
    with right:
        st.subheader("Detector coverage")
        detector_counts = query(
            "SELECT detector_type, detector_name, COUNT(*) AS alerts FROM alerts GROUP BY ALL ORDER BY alerts DESC"
        )
        st.dataframe(detector_counts, width="stretch", hide_index=True)
        st.caption(
            f"Trained on {metrics['training_rows']:,} records and evaluated on "
            f"{metrics['test_rows']:,} held-out records."
        )

    st.warning(
        "These results are generated from a deterministic demonstration dataset. They verify the software "
        "pipeline, not real-world IDS effectiveness. Final claims must be regenerated using the selected "
        "TON_IoT train/test data without feature leakage."
    )
    type_metrics = metrics.get("attack_type", {})
    if type_metrics.get("available"):
        st.write(
            f"Secondary attack-type classifier: macro F1 **{type_metrics['macro_f1']:.3f}** across "
            f"{', '.join(type_metrics['classes'])}."
        )


def response_log_page() -> None:
    page_header(
        "Response audit log",
        "Immutable-style evidence of analyst-approved simulations. External enforcement is intentionally disabled.",
    )
    actions = query(
        """
        SELECT ac.requested_at, ac.action_id, ac.incident_id, i.title AS incident,
               ac.action_type, ac.mode, ac.actor, ac.reason, ac.result
        FROM actions ac LEFT JOIN incidents i USING (incident_id)
        ORDER BY ac.requested_at DESC
        """
    )
    if actions.empty:
        st.info("No response simulations have been approved yet. Open an incident to create one.")
        return
    st.dataframe(actions, width="stretch", hide_index=True)


inject_styles()
selected_page = sidebar()
system_header()

PAGES = {
    "SOC Overview": overview_page,
    "Incident Queue": incident_page,
    "Alert Queue": alerts_page,
    "Event Explorer": events_page,
    "Asset Inventory": assets_page,
    "Replay Lab": replay_page,
    "Detection Health": detection_health_page,
    "Response Log": response_log_page,
}
PAGES[selected_page]()
