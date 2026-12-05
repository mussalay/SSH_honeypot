"""SOC dashboard with a separate loopback SSH monitor; no training imports."""
import html
import json
import os
import uuid
from pathlib import Path

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from database import load_sessions
from mitre import RULES, score_annotations
from terminal import VirtualTerminal
from ssh_server import read_live_events

ROOT = Path(__file__).resolve().parent
DATA, RESULTS = ROOT / "data", ROOT / "results"
COLORS = ["#4589ff", "#a56eff", "#42beab", "#78a9ff", "#f1c21b", "#ff8389", "#009d9a"]
PAGES = {"Overview": "Overview", "Live SSH Monitor": "Live SSH Monitor", "Machine Learning": "Machine Learning", "MITRE ATT&CK": "MITRE ATT&CK",
         "A/B Experiment": "A/B Experiment", "Live Terminal": "Terminal"}
st.set_page_config(page_title="Smart SSH / Intelligence", page_icon="data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'><rect width='32' height='32' fill='%23161616'/><text x='4' y='23' fill='white' font-size='22'>S/</text></svg>", layout="wide", initial_sidebar_state="collapsed")
st.markdown("""<style>
 @font-face{font-family:'IBM Plex Sans';src:url('app/static/fonts/IBMPlexSans-Regular.woff2') format('woff2');font-weight:400;font-display:swap}
 @font-face{font-family:'IBM Plex Mono';src:url('app/static/fonts/IBMPlexMono-Regular.woff2') format('woff2');font-weight:400;font-display:swap}
 :root{--panel:#262626;--line:#484848;--muted:#8d8d8d;--blue:#4589ff;--mono:'IBM Plex Mono',Consolas,monospace}
 html,body,.stApp{background:#161616;color:#f4f4f4;font-family:'IBM Plex Sans',Arial,sans-serif}
 .stApp p,.stApp label,.stApp input,.stApp button,.stApp select{font-family:'IBM Plex Sans',Arial,sans-serif;font-size:13px}
 .block-container{max-width:1920px;padding:0 24px 24px}
 [data-testid="stHeader"],[data-testid="stToolbar"]{display:none}
 [data-testid="stVerticalBlock"]{gap:12px}
 [data-testid="stHorizontalBlock"]{gap:16px}
 [data-testid="stColumn"]{min-width:0}
 h1{font-size:24px!important;font-weight:400!important;line-height:1.3!important;letter-spacing:-.02em;padding:0!important}
 h2,h3{font-size:14px!important;font-weight:600!important;line-height:1.4!important;padding:0 0 4px!important;letter-spacing:0}
 [data-testid="stCaptionContainer"]{color:#a8a8a8;font-size:12px;line-height:1.5}
 [data-testid="stCaptionContainer"] p{font-size:12px}
 [data-testid="stMarkdownContainer"] p{margin-bottom:4px;line-height:1.5}
 [data-testid="stLayoutWrapper"]:has(>.st-key-shell){margin-bottom:0}
 .st-key-shell{border-bottom:1px solid var(--line);height:48px;background:#161616}
 .st-key-shell [data-testid="stHorizontalBlock"]{align-items:center;gap:8px}
 .identity{display:flex;align-items:center;height:47px;gap:16px;white-space:nowrap}
 .monogram{font:500 22px var(--mono);color:#f4f4f4;border-right:1px solid var(--line);padding-right:16px;line-height:28px}
 .wordmark{font-size:14px;font-weight:600}.wordmark span{color:#c6c6c6;font-weight:400}
 .online-dot{display:inline-block;width:6px;height:6px;background:#24a148;border-radius:50%;flex-shrink:0}
 .shell-status{display:flex;justify-content:flex-end;align-items:center;gap:12px;white-space:nowrap;font:10px var(--mono);color:#c6c6c6;height:47px}
 .synthetic-tag{border-left:1px solid var(--line);padding-left:12px;color:#8d8d8d}
 .st-key-shell button{border:0!important;background:transparent!important;min-height:36px!important;padding:4px!important}
 .st-key-shell button:hover{background:#333!important}
 .st-key-navigation{border-bottom:1px solid var(--line);margin-top:-12px}
 .st-key-navigation [role="radiogroup"]{gap:0;flex-wrap:nowrap;overflow-x:auto}
 .st-key-navigation [role="radiogroup"] label{margin:0!important;padding:0 20px!important;border:0;border-bottom:2px solid transparent;border-radius:0;min-height:40px;height:40px;color:#c6c6c6;white-space:nowrap;flex-shrink:0;transition:background .12s}
 .st-key-navigation [data-testid="stRadioOption"]>div>div:first-child{display:none}
 .st-key-navigation [role="radiogroup"] label:has(input:checked){background:#262626;border-bottom-color:var(--blue);color:#f4f4f4}
 .st-key-navigation [role="radiogroup"] label:hover{background:#333}
 .st-key-navigation [role="radiogroup"] label:has(input:focus-visible){outline:2px solid var(--blue);outline-offset:-2px}
 .page-heading{display:flex;align-items:center;justify-content:space-between;padding:8px 0 12px;gap:16px}
 .breadcrumb{color:#8d8d8d;font-size:11px;margin-bottom:5px}.breadcrumb span{color:#c6c6c6}
 .page-description{color:#a8a8a8;font-size:12px;margin-top:5px;line-height:1.5}
 .page-code{font:11px var(--mono);color:#8d8d8d;white-space:nowrap;text-align:right}
 .page-code b{display:block;color:#42beab;font-size:11px;font-weight:400;margin-bottom:6px}
 .st-key-analysis_workspace>[data-testid="stLayoutWrapper"]>[data-testid="stHorizontalBlock"]{gap:20px;align-items:stretch}
 .st-key-context{background:#262626;border-top:2px solid #4589ff;padding:16px;min-height:100%}
 .st-key-context [data-testid="stVerticalBlock"]{gap:12px}
 .st-key-context:has(.st-key-session_filters)>.stElementContainer:has(.metric-strip){order:1}
 .st-key-context:has(.st-key-session_filters)>.stElementContainer:has(.context-title){order:0}
 .st-key-context:has(.st-key-session_filters)>[data-testid="stLayoutWrapper"]:has(>.st-key-session_filters){order:2}
 .st-key-context:has(.st-key-session_filters)>.stElementContainer:has(.context-list){order:3}
 .context-title{font-size:13px;color:#f4f4f4;font-weight:600;padding-bottom:12px;border-bottom:1px solid var(--line)}
 .context-section{font-size:11px;color:#c6c6c6;letter-spacing:.06em;margin:8px 0 4px}
 .metric-strip{display:grid;grid-template-columns:1fr;margin:0}
 .stat{padding:12px 0;border-bottom:1px solid var(--line);min-width:0}
 .stat-label{font-size:10px;letter-spacing:.04em;color:#c6c6c6;margin-bottom:4px}
 .stat-value{font:400 30px/1.3 var(--mono);color:#f4f4f4;letter-spacing:-.045em;overflow-wrap:anywhere}
 .stat-note{font-size:11px;color:#a8a8a8;margin-top:3px;line-height:1.5}
 .context-list{margin:0;padding:0;list-style:none}.context-list li{display:flex;justify-content:space-between;gap:8px;padding:6px 0!important;margin:0!important;line-height:1.4;border-bottom:1px solid #393939;color:#c6c6c6;font-size:12px}.context-list code{font:11px var(--mono);color:#f4f4f4;background:none;padding:0;overflow-wrap:anywhere;text-align:right}
 [data-testid="stVerticalBlockBorderWrapper"],[data-testid="stVerticalBlock"]>[data-testid="stLayoutWrapper"]>[data-testid="stVerticalBlockBorderWrapper"]{border-radius:0!important;border-color:var(--line)!important;box-shadow:none!important}
 [data-testid="stVerticalBlockBorderWrapper"]{background:#262626}
 [class*="st-key-panel_"]{background:#262626;border-color:#484848!important;border-radius:0!important;padding:12px!important}
 [data-testid="stMultiSelect"] [data-tag]{background:#484848!important;color:#f4f4f4!important;border-radius:0!important;font-size:11px}
 [data-testid="stDataFrame"]{border:0;border-radius:0;overflow:hidden}
 [data-baseweb="tab-list"]{gap:0;border-bottom:1px solid var(--line);background:transparent}
 [data-baseweb="tab"]{font-size:12px;padding:0 16px;min-height:36px;height:36px;color:#c6c6c6;white-space:nowrap}
 [data-baseweb="tab"][aria-selected="true"]{color:#f4f4f4;background:#262626}
 [data-baseweb="tab-highlight"]{background:#4589ff;height:2px}
 [data-baseweb="tab-panel"]{padding-top:12px}
 .stButton button,.stDownloadButton button,.stFormSubmitButton button{border-radius:0;min-height:32px;box-shadow:none;border-color:#6f6f6f;padding:4px 12px;transition:background .12s}
 .stButton button:hover,.stDownloadButton button:hover{background:#393939;color:#f4f4f4;border-color:#c6c6c6}
 button[kind="primary"],button[kind="primaryFormSubmit"]{background:#0f62fe;border-color:#0f62fe;color:white}
 button:focus-visible,a:focus-visible{outline:2px solid #78a9ff!important;outline-offset:2px}
 [data-baseweb="select"]>div,[data-baseweb="input"],[data-baseweb="textarea"]{border-radius:0!important;background:#333!important;border-color:#525252!important;min-height:32px;font-size:12px}
 [data-baseweb="tag"]{border-radius:0!important;background:#484848!important;font-size:11px}
 [data-testid="stMultiSelect"] [data-baseweb="tag"]{max-width:100%}
 [data-testid="stWidgetLabel"] p{font-size:12px;color:#c6c6c6}
 [data-testid="stExpander"] details{border-radius:0;border-color:#484848;background:#262626}
 [data-testid="stAlert"]{border-radius:0;font-size:12px}
 [data-testid="stCode"]{border-radius:0;background:#161616}
 hr{border-color:#484848;margin:8px 0}
 code,pre{font-family:var(--mono)!important}
 .terminal{background:#0b0b0b;border:1px solid #393939;border-radius:0;min-height:460px;max-height:620px;padding:0 20px 20px;overflow:auto;font:12px/1.8 var(--mono);white-space:pre-wrap;overflow-wrap:anywhere;color:#c6c6c6}
 .terminal-head{display:flex;justify-content:space-between;color:#a8a8a8;border-bottom:1px solid #333;padding:12px 0;margin-bottom:16px;font-size:10px;letter-spacing:.04em}
 .prompt{color:#42beab}.console-note{color:#8d8d8d}
 .st-key-command [data-testid="stHorizontalBlock"]{align-items:flex-end;gap:8px}
 .st-key-command input{font-family:var(--mono);font-size:12px}
 @media(max-width:1100px){.block-container{padding:0 16px 20px}.st-key-context{padding:12px}.stat-value{font-size:28px}.shell-status{font-size:9px;gap:8px}.synthetic-tag{padding-left:8px}.st-key-navigation [role="radiogroup"] label{padding:0 16px!important}}
 @media(max-width:800px){.st-key-analysis_workspace>[data-testid="stLayoutWrapper"]>[data-testid="stHorizontalBlock"]{flex-direction:column}.st-key-analysis_workspace>[data-testid="stLayoutWrapper"]>[data-testid="stHorizontalBlock"]>[data-testid="stColumn"]{width:100%;flex:1 1 100%}.metric-strip{grid-template-columns:repeat(2,minmax(0,1fr));column-gap:20px}.st-key-context{min-height:0}.page-code{display:none}.shell-status .synthetic-tag{display:none}}
 @media(max-width:600px){.block-container{padding:0 12px 16px}.wordmark{font-size:12px}.identity{gap:10px}.monogram{font-size:19px;padding-right:10px}.identity>.online-dot,.shell-status{display:none}.st-key-shell [data-testid="stColumn"]:nth-child(2){display:none}.st-key-shell [data-testid="stHorizontalBlock"]{flex-wrap:nowrap}.st-key-shell [data-testid="stColumn"]:first-child{flex:1;width:auto;min-width:0}.st-key-shell [data-testid="stColumn"]:nth-child(n+3){flex:0 0 36px;width:36px;min-width:36px}.st-key-navigation [role="radiogroup"] label{padding:0 12px!important}.page-heading{padding:4px 0 8px}.page-description{font-size:12px}h1{font-size:23px!important}.stat-value{font-size:28px}.terminal{min-height:360px;padding:0 12px 12px;font-size:11px}.terminal-head{font-size:9px}.st-key-command [data-testid="stHorizontalBlock"]{flex-wrap:nowrap}.st-key-command [data-testid="stColumn"]:first-child{flex:1;min-width:0}.st-key-command [data-testid="stColumn"]:last-child{flex:0 0 68px;min-width:68px}.st-key-command button{min-height:40px}[data-baseweb="tab"]{min-height:44px}.stButton button,.stDownloadButton button{min-height:40px}}

 @media(max-width:800px){
 .st-key-analysis_workspace [data-testid="stHorizontalBlock"]{flex-direction:column}
 .st-key-analysis_workspace [data-testid="stColumn"]{width:100%!important;flex:1 1 100%!important}
 .st-key-analysis_workspace .st-key-command [data-testid="stHorizontalBlock"]{flex-direction:row}
 .st-key-analysis_workspace .st-key-command [data-testid="stColumn"]:first-child{flex:1 1 0!important;width:auto!important}
 .st-key-analysis_workspace .st-key-command [data-testid="stColumn"]:last-child{flex:0 0 68px!important;width:68px!important}
 }
 @media(prefers-reduced-motion:reduce){*{scroll-behavior:auto!important;transition:none!important}}
 </style>""", unsafe_allow_html=True)


def chart(fig, height=300, legend=True):
    fig.update_layout(template="plotly_dark", paper_bgcolor="#262626", plot_bgcolor="#262626",
                      font={"family": "IBM Plex Sans, Arial, sans-serif", "color": "#c6c6c6", "size": 11},
                      margin={"l": 12, "r": 12, "t": 32 if legend else 12, "b": 24}, height=height,
                      colorway=COLORS, showlegend=legend, legend_title_text="",
                      legend={"orientation": "h", "y": 1.16, "font": {"size": 10}, "itemsizing": "constant"},
                      hoverlabel={"bgcolor": "#393939", "bordercolor": "#525252", "font_color": "#f4f4f4", "font_size": 11},
                      coloraxis_colorbar={"thickness": 8, "outlinewidth": 0, "tickfont_size": 10, "title_font_size": 11})
    fig.update_xaxes(gridcolor="#333333", zeroline=False, tickfont_size=10, title_font_size=11, showline=False)
    fig.update_yaxes(gridcolor="#333333", zeroline=False, tickfont_size=10, title_font_size=11, showline=False)
    st.plotly_chart(fig, width="stretch", theme=None, config={"displaylogo": False, "scrollZoom": False})


def table(frame):
    # Styler is supported by Streamlit's canvas tables; text styling preserves sorting and export.
    technical = [c for c in frame.columns if c in ("session_id", "src_ip", "started_at", "agent_id", "id")]
    styled = frame.style.set_properties(subset=technical, **{"font-family": "IBM Plex Mono, monospace"})
    if "success" in frame.columns:
        styled = styled.map(lambda value: "color: #42beab" if value == 1 else "color: #ff8389", subset=["success"])
    st.dataframe(styled, width="stretch", hide_index=True, row_height=28)


def header(title, text):
    index = list(PAGES).index(page) + 1
    environment = "LOCAL DEMO / LOOPBACK" if page == "Live SSH Monitor" else "SIMULATED ENVIRONMENT"
    st.markdown(f'<div class="page-heading"><div><div class="breadcrumb">Security analytics / <span>{html.escape(PAGES[page])}</span></div>'
                f'<h1>{html.escape(title)}</h1><div class="page-description">{html.escape(text)}</div></div>'
                f'<div class="page-code"><b>{environment}</b>WORKSPACE / {index:02d}</div></div>', unsafe_allow_html=True)


def metrics(items):
    cells = "".join(f'<div class="stat"><div class="stat-label">{html.escape(str(label))}</div>'
                    f'<div class="stat-value">{html.escape(str(value))}</div>'
                    f'<div class="stat-note">{html.escape(str(note))}</div></div>' for label, value, note in items)
    st.markdown(f'<div class="metric-strip">{cells}</div>', unsafe_allow_html=True)


def context_title(title):
    st.markdown(f'<div class="context-title">{html.escape(title)}</div>', unsafe_allow_html=True)


def context_list(items):
    cells = "".join(f'<li><span>{html.escape(str(label))}</span><code>{html.escape(str(value))}</code></li>' for label, value in items)
    st.markdown(f'<ul class="context-list">{cells}</ul>', unsafe_allow_html=True)


@st.cache_data
def artifacts(stamp):
    frame = load_sessions(DATA / "honeypot.db")
    frame["date"] = pd.to_datetime(frame.started_at, utc=True).dt.strftime("%Y-%m-%d")
    return frame, json.loads((RESULTS / "mitre.json").read_text(encoding="utf-8"))


@st.fragment(run_every=10)
def live_ssh_monitor():
    events = read_live_events(DATA / "live_ssh.jsonl")
    connections = {}
    for event in events:
        sid = event["session"]
        row = connections.setdefault(sid, {"session_id": sid, "username": "", "source_ip": event["source_ip"],
                                         "started_at": None, "ended_at": None, "success": 0,
                                         "failed_logins": 0, "command_count": 0, "techniques": set(), "lifecycle_known": False})
        row["lifecycle_known"] |= event.get("lifecycle_known", False)
        if event["username"]:
            row["username"] = event["username"]
        event_id = event["eventid"]
        if event_id == "cowrie.session.connect":
            row["started_at"] = event["timestamp"]
        elif event_id == "cowrie.session.closed":
            row["ended_at"] = event["timestamp"]
        row["success"] = max(row["success"], int(event_id == "cowrie.login.success"))
        row["failed_logins"] += int(event_id == "cowrie.login.failed")
        row["command_count"] += int(event_id == "cowrie.command.input")
        row["techniques"].update(event["techniques"])
    for row in connections.values():
        start, end = (pd.to_datetime(row[key], utc=True, errors="coerce") for key in ("started_at", "ended_at"))
        row["duration_seconds"] = max(0., (end - start).total_seconds()) if pd.notna(start) and pd.notna(end) else None
        row["active"] = bool(row["started_at"] and not row["ended_at"]) if row["lifecycle_known"] or row["ended_at"] else None
        row["techniques"] = "; ".join(sorted(row["techniques"]))
    with st.container(key="analysis_workspace"):
        context, content = st.columns([1, 3.2], gap="medium")
        with context, st.container(key="context"):
            context_title("Local SSH telemetry")
            st.button("Refresh", key="refresh_live", icon=":material/refresh:", width="stretch")
            metrics([("LOCAL CONNECTIONS", sum(bool(r["started_at"]) for r in connections.values()), "127.0.0.1:2222 only"),
                     ("SUCCESSFUL LOGINS", sum(e["eventid"] == "cowrie.login.success" for e in events), "Demo authentication"),
                     ("FAILED LOGINS", sum(e["eventid"] == "cowrie.login.failed" for e in events), "Passwords are never logged"),
                     ("ACTIVE SESSIONS", sum(r["active"] is True for r in connections.values()), "Legacy unknown states excluded"),
                     ("COMMANDS", sum(r["command_count"] for r in connections.values()), "Executed in VirtualTerminal")])
            st.caption("LOCAL DEMO / refresh every 10 seconds. Active status is inferred from the journal, not a network probe. Historical synthetic data and ML results are separate.")
        with content:
            if not events:
                st.info("No local SSH events yet. Start python ssh_server.py, then connect with ssh -tt -p 2222 demo@127.0.0.1.")
                return
            if any(row["active"] is None or not row["started_at"] for row in connections.values()):
                st.caption("Legacy records contain unpaired connection IDs. Their active state is unknown; they are retained without guessing or merging.")
            sessions_tab, events_tab, commands_tab = st.tabs(["Connections", "Recent events", "Session commands"])
            with sessions_tab:
                table(pd.DataFrame(connections.values()).sort_values("started_at", ascending=False, na_position="last"))
            with events_tab:
                recent = pd.DataFrame(events[-100:][::-1])
                recent["techniques"] = recent.techniques.map("; ".join)
                table(recent[["timestamp", "session", "eventid", "username", "source_ip", "input", "techniques"]])
            with commands_tab:
                sid = st.selectbox("SSH connection", list(reversed(connections)), key="live_connection")
                history = [dict(event, techniques="; ".join(event["techniques"])) for event in events
                           if event["session"] == sid and event["eventid"] == "cowrie.command.input"]
                row = connections[sid]
                context_list([("Started UTC", row["started_at"] or "Unknown / legacy record"),
                              ("Ended UTC", row["ended_at"] or "No closed event"),
                              ("Duration / seconds", row["duration_seconds"] if row["duration_seconds"] is not None else "Not completed"),
                              ("MITRE ATT&CK", row["techniques"] or "No rule matches")])
                if history:
                    table(pd.DataFrame(history)[["timestamp", "input", "techniques"]])
                else:
                    st.caption("No commands recorded for this connection.")


with st.container(key="shell"):
    brand, state, notifications, settings = st.columns([6, 3, .45, .45], gap="small")
    with brand:
        st.markdown('<div class="identity"><div class="monogram">S/</div><div class="wordmark">Smart SSH <span>/ Intelligence</span></div><span class="online-dot"></span></div>', unsafe_allow_html=True)
    with state:
        source_label = "LOCAL DEMO" if st.session_state.get("workspace") == "Live SSH Monitor" else "SYNTHETIC DATA"
        st.markdown(f'<div class="shell-status"><span class="online-dot"></span>SYSTEM ONLINE<span class="synthetic-tag">{source_label}</span></div>', unsafe_allow_html=True)
    with notifications, st.popover("", icon=":material/notifications:", help="Notification information"):
        st.subheader("Notifications")
        st.caption("All events are synthetic. Automatic notifications are configured in the standalone Telegram bot.")
    with settings, st.popover("", icon=":material/settings:", help="Workspace information"):
        st.subheader("Workspace settings")
        context_list([("Source", "Local SQLite"), ("Artifacts", "data/ + results/"), ("Mode", "Read-only analytics")])
        st.caption("This workspace reads saved results. Model parameters are not changed here.")
with st.container(key="navigation"):
    page = st.radio("Workspace", list(PAGES), format_func=PAGES.get, horizontal=True, label_visibility="collapsed", key="workspace")

if page == "Live SSH Monitor":
    header("Live SSH Monitor", "LOCAL DEMO / real SSH protocol, virtual commands, separate local telemetry.")
    live_ssh_monitor()
    st.stop()

if page == "Live Terminal":
    header("Virtual SSH terminal", "An isolated Linux simulation with session history and an in-memory file system.")
    if "terminal" not in st.session_state:
        st.session_state.terminal = VirtualTerminal()
        st.session_state.terminal_id = uuid.uuid4().hex[:12]
    terminal = st.session_state.terminal
    with st.container(key="analysis_workspace"):
        controls, console = st.columns([1, 3.2], gap="medium")
        with controls, st.container(key="context"):
            context_title("Session configuration")
            mode = st.radio("Processing mode", ["Standard", "LLM Mode"])
            real = st.toggle("Use Real API", value=False, disabled=mode == "Standard")
            api_status = "Configured" if os.getenv("LLM_API_KEY") else "No key / Mock fallback"
            context_list([("Real API", api_status), ("Session ID", st.session_state.get("terminal_id", "local")),
                          ("Current directory", terminal.cwd), ("Commands in history", len(terminal.history))])
            metrics([("SESSION COMMANDS", len(terminal.history), "Commands retained in this session")])
            if st.button("Reset Session", width="stretch", icon=":material/restart_alt:"):
                st.session_state.terminal = VirtualTerminal()
                st.session_state.terminal_id = uuid.uuid4().hex[:12]
                st.rerun()
            st.caption("Built-in commands use the simulator. Mock is used when no API key is available.")
        with console:
            lines = ['<div class="terminal-head"><span>EDGE-NODE / BASH</span><span>VIRTUAL SESSION / SIMULATED</span></div>']
            for entry in terminal.history:
                lines.append('<span class="prompt">' + html.escape(entry["prompt"]) + "</span>\n" + html.escape(entry["text"]))
            if not terminal.history:
                lines.append('<span class="console-note">Linux edge-node 6.1.0-synthetic x86_64\nType help to view available commands.\n\n</span><span class="prompt">root@edge-node:/root#</span>')
            st.markdown('<div class="terminal">' + "\n".join(lines) + "</div>", unsafe_allow_html=True)
            with st.form("command", clear_on_submit=True, border=False):
                with st.container(key="command"):
                    input_col, send_col = st.columns([8, 1])
                    with input_col:
                        command = st.text_input(f"root@edge-node:{terminal.cwd}#", max_chars=2000, placeholder="uname -a")
                    with send_col:
                        submit = st.form_submit_button("Run", type="primary", width="stretch")
            if submit and command:
                terminal.execute(command, mode, real)
                st.rerun()
            if terminal.history:
                last = terminal.history[-1]
                st.caption(f"{last['source']} / {last['latency_ms']:.3f} ms / cache: {last['cached']}")
            with st.expander("Isolation & data handling"):
                st.write("All files are held in memory. Commands never run on the host. Real API receives only the submitted command and virtual cwd; its response remains text and cannot change the file system.")
    st.stop()

if not (RESULTS / "manifest.json").exists() or not (DATA / "honeypot.db").exists():
    header("Analysis workspace", "SSH sessions, behavioral models and command analysis.")
    st.info("Run python main.py to prepare data. The terminal is available without saved artifacts.")
    st.stop()

sessions, mappings = artifacts(((RESULTS / "manifest.json").stat().st_mtime_ns, (DATA / "honeypot.db").stat().st_mtime_ns))

if page == "Overview":
    header("Security overview", "SSH sessions, behavior profiles and activity from synthetic agents.")
    with st.container(key="analysis_workspace"):
        context, content = st.columns([1, 3.2], gap="medium")
        with context, st.container(key="context"):
            context_title("Activity summary")
            with st.container(key="session_filters"):
                st.markdown('<div class="context-section">SESSION FILTERS</div>', unsafe_allow_html=True)
                selected = st.multiselect("Behavior profiles", sorted(sessions.behavior.unique()), default=sorted(sessions.behavior.unique()))
                status = st.selectbox("Login result", ["All sessions", "Successful", "Failed"])
            frame = sessions[sessions.behavior.isin(selected)]
            if status != "All sessions":
                frame = frame[frame.success == int(status == "Successful")]
            selected_ids = set(frame.session_id)
            techniques = {t for m in mappings if m["session_id"] in selected_ids for t in m["techniques"]}
            # The manifest reports the source event total, independently of the active filters.
            events = json.loads((RESULTS / "manifest.json").read_text())["unique_events"]
            metrics([("TOTAL SESSIONS", f"{len(frame):,}", f"{frame.date.nunique()} observation days"),
                     ("SUCCESSFUL LOGINS", f"{int(frame.success.sum()):,}", f"{frame.success.mean():.1%} of selected sessions" if len(frame) else "No selected sessions"),
                     ("UNIQUE EVENTS", f"{events:,}", "Full source dataset / not filtered"),
                     ("DETECTED TECHNIQUES", len(techniques), "MITRE ATT&CK heuristic matches")])
            context_list([("TEST-NET sources", frame.src_ip.nunique()), ("Commands", f"{int(frame.command_count.sum()):,}"),
                          ("UTC period", f"{frame.date.min()} / {frame.date.max()}" if len(frame) else "None")])
        with content:
            if frame.empty:
                st.info("No sessions match the selected filters.")
            else:
                activity_tab, source_tab, log_tab = st.tabs(["Activity monitor", "Sources & credentials", "Session log"])
                with activity_tab:
                    left, right = st.columns([2.1, 1], gap="medium")
                    with left, st.container(border=True, key="panel_activity"):
                        st.subheader("Attack activity over time")
                        daily = frame.groupby(["date", "success"]).size().reset_index(name="sessions")
                        daily["login"] = daily.success.map({0: "Failed login", 1: "Successful login"})
                        fig = px.area(daily, x="date", y="sessions", color="login", color_discrete_map={"Failed login": COLORS[1], "Successful login": COLORS[2]},
                                      labels={"date": "", "sessions": "Sessions"})
                        fig.update_traces(line_width=1.4, hovertemplate="%{x}<br>%{y} sessions<extra>%{fullData.name}</extra>")
                        chart(fig, 380)
                    with right, st.container(border=True, key="panel_profiles"):
                        st.subheader("Behavior profiles")
                        distribution = frame.groupby("behavior").size().reset_index(name="sessions")
                        fig = px.pie(distribution, names="behavior", values="sessions", hole=.76, color_discrete_sequence=COLORS)
                        fig.update_traces(textinfo="none", marker_line_color="#262626", marker_line_width=2,
                                          hovertemplate="%{label}<br>%{value} sessions / %{percent}<extra></extra>")
                        fig.add_annotation(text=f"<b>{len(distribution)}</b><br>profiles", x=.5, y=.5, showarrow=False, font={"size": 17, "color": "#f4f4f4"})
                        chart(fig, 210, legend=False)
                        context_list(zip(distribution.behavior, distribution.sessions))
                    with st.container(border=True, key="panel_timeline"):
                        st.subheader("SSH sessions timeline")
                        fig = px.scatter(frame, x="started_at", y="behavior", color="behavior", color_discrete_sequence=COLORS,
                                         hover_data=["session_id", "success", "command_count", "duration"],
                                         labels={"started_at": "UTC", "behavior": ""}, opacity=.65)
                        fig.update_traces(marker_size=4)
                        chart(fig, 240, legend=False)
                with source_tab:
                    left, right = st.columns([1.55, 1], gap="medium")
                    with left, st.container(border=True, key="panel_map"):
                        st.subheader("Source locations")
                        locations = frame.groupby(["site", "lat", "lon"], dropna=True).size().reset_index(name="sessions")
                        fig = go.Figure()
                        map_path = DATA / "world_map.json"
                        if map_path.exists():
                            outlines = json.loads(map_path.read_text())
                            fig.add_trace(go.Scatter(x=outlines["lon"], y=outlines["lat"], mode="lines", line={"color": "#525252", "width": .6},
                                                     hoverinfo="skip", showlegend=False))
                        else:
                            st.caption("Map outlines are unavailable. Source markers remain interactive.")
                        fig.add_trace(go.Scatter(x=locations.lon, y=locations.lat, mode="markers", customdata=locations[["site", "sessions"]],
                                                 marker={"size": 7 + locations.sessions ** .5, "color": COLORS[0], "opacity": .9,
                                                         "line": {"color": "#a6c8ff", "width": 1}},
                                                 hovertemplate="%{customdata[0]}<br>Sessions: %{customdata[1]}<extra></extra>", showlegend=False))
                        fig.update_xaxes(visible=False, range=[-180, 180])
                        fig.update_yaxes(visible=False, range=[-60, 85])
                        chart(fig, 320, legend=False)
                        st.caption("Locations are assigned by the generator, not GeoIP. Pan and zoom are available.")
                    with right, st.container(border=True, key="panel_credentials"):
                        st.subheader("Credential distribution")
                        login_tab, password_tab = st.tabs(["Usernames", "Passwords"])
                        for tab, field in ((login_tab, "username"), (password_tab, "password")):
                            with tab:
                                counts = frame.groupby(field).size().reset_index(name="sessions").sort_values("sessions")
                                fig = px.bar(counts, x="sessions", y=field, orientation="h", color_discrete_sequence=[COLORS[0]], labels={field: "", "sessions": "Sessions"})
                                fig.update_traces(width=.45)
                                chart(fig, 280, legend=False)
                with log_tab:
                    st.subheader("Session log")
                    table(frame[["session_id", "started_at", "src_ip", "behavior", "success", "attempts", "command_count", "duration"]])
                    st.download_button("Export selection", frame.to_csv(index=False), "sessions.csv", "text/csv", icon=":material/download:")

elif page == "Machine Learning":
    header("Machine learning", "Saved behavioral models / text representations and clustering experiments.")
    comparison = pd.read_csv(RESULTS / "ml_metrics.csv")
    clusters = pd.read_csv(RESULTS / "clusters.csv")
    metadata = json.loads((RESULTS / "ml_metadata.json").read_text())
    with st.container(key="analysis_workspace"):
        context, content = st.columns([1, 3.2], gap="medium")
        with context, st.container(key="context"):
            context_title("Model evaluation")
            experiment = st.selectbox("Experiment", comparison.experiment)
            row = comparison[comparison.experiment == experiment].iloc[0]
            encoding, algorithm = experiment.split(" + ")
            metrics([("PROCESSED SESSIONS", f"{len(clusters):,}", "Saved clustering results")])
            context_list([("Representation", encoding), ("Algorithm", algorithm),
                          ("Numeric features", len(metadata["numeric_features"])),
                          ("Text dimensions", "384" if encoding == "MiniLM" else "SVD <= 48"),
                          ("Clusters / no noise", int(row.clusters))])
            values = []
            for key, label, note in (("ARI", "ADJUSTED RAND INDEX", "Agreement with ground truth"),
                                     ("NMI", "NORMALIZED MUTUAL INFO", "Shared information with ground truth"),
                                     ("silhouette", "SILHOUETTE SCORE", "Feature space / noise excluded"),
                                     ("noise_fraction", "NOISE RATIO", "Sessions without a cluster")):
                value = row[key]
                formatted = "N/A" if pd.isna(value) else f"{value:.1%}" if key == "noise_fraction" else f"{value:.3f}"
                values.append((label, formatted, note))
            metrics(values)
        with content:
            clusters["cluster"] = clusters[experiment].map(lambda x: "Noise" if x == -1 else f"Cluster {x}")
            space_tab, compare_tab, cluster_tab, topic_tab, feature_tab, method_tab = st.tabs(["UMAP", "Experiments", "Cluster table", "BERTopic", "Features", "Methodology"])
            with space_tab:
                with st.container(border=True, key="panel_embedding"):
                    st.subheader("Behavioral embedding / UMAP")
                    fig = px.scatter(clusters, x=f"{encoding}_x", y=f"{encoding}_y", color="cluster", hover_data=["session_id", "behavior", "command_count"],
                                     color_discrete_sequence=COLORS, opacity=.8, labels={f"{encoding}_x": "UMAP 1", f"{encoding}_y": "UMAP 2"})
                    fig.update_traces(marker_size=5, marker_line_width=0)
                    chart(fig, 400)
                with st.container(border=True, key="panel_distribution"):
                    st.subheader("Cluster distribution")
                    counts = clusters.groupby("cluster").size().reset_index(name="sessions")
                    fig = px.bar(counts, x="cluster", y="sessions", color="cluster", color_discrete_sequence=COLORS,
                                 labels={"cluster": "", "sessions": "Sessions"})
                    fig.update_traces(width=.55)
                    chart(fig, 230, legend=False)
            with compare_tab:
                with st.container(border=True, key="panel_ml_comparison"):
                    st.subheader("Four-experiment comparison")
                    chart(px.bar(comparison.melt(id_vars="experiment", value_vars=["ARI", "NMI", "silhouette"], var_name="metric", value_name="score"),
                                 x="experiment", y="score", color="metric", barmode="group", color_discrete_sequence=COLORS,
                                 labels={"experiment": "", "score": "Score"}), 300)
                table(comparison.round(4))
            with cluster_tab:
                st.subheader("Cluster assignments")
                table(clusters[["session_id", "behavior", "cluster", "command_count", "duration", "success", "topic"]])
            with topic_tab:
                st.subheader("BERTopic topics")
                table(pd.read_csv(RESULTS / "topics.csv"))
            with feature_tab:
                feature = st.selectbox("Numeric feature", ["duration", "command_count"])
                with st.container(border=True, key="panel_features"):
                    chart(px.box(clusters, x="cluster", y=feature, color="cluster", color_discrete_sequence=COLORS), 330, legend=False)
            with method_tab:
                st.write("Ground-truth labels are used only for evaluation. Silhouette and Davies-Bouldin use the feature space, excluding noise; N/A means fewer than two valid clusters. ARI/NMI include all sessions. UMAP is a projection, not the space used to calculate metrics.")
                st.json(metadata)

elif page == "MITRE ATT&CK":
    header("MITRE ATT&CK coverage", "Technique coverage, command evidence and independent annotation evaluation.")
    rules = pd.DataFrame(RULES)
    occurrences = pd.DataFrame([{"session_id": m["session_id"], "id": t} for m in mappings for t in m["techniques"]], columns=["session_id", "id"])
    counts = occurrences.groupby("id").size().rename("sessions").reset_index()
    coverage = rules.merge(counts, on="id", how="left").fillna({"sessions": 0})
    with st.container(key="analysis_workspace"):
        context, content = st.columns([1, 3.2], gap="medium")
        with context, st.container(key="context"):
            context_title("Coverage summary")
            metrics([("TECHNIQUE DICTIONARY", len(RULES), "MITRE ATT&CK rules"),
                     ("DETECTED TECHNIQUES", int((coverage.sessions > 0).sum()), "Techniques with supporting events"),
                     ("MATCHED SESSIONS", f"{occurrences.session_id.nunique():,}", "Unique sessions with technique matches")])
            context_list([("Tactics", coverage.tactic.nunique()), ("Evidence", "Rule-based"), ("LLM proposals", "Separate annotations")])
            st.caption("Heuristic matches do not establish intent. Independent evaluation is available under Annotations.")
        with content:
            matrix_tab, evidence_tab, annotation_tab = st.tabs(["Technique matrix", "Evidence", "Annotations"])
            with matrix_tab:
                with st.container(border=True, key="panel_matrix"):
                    st.subheader("Techniques / tactics")
                    heat = coverage.pivot(index="id", columns="tactic", values="sessions").fillna(0)
                    fig = px.imshow(heat, color_continuous_scale=[[0, "#262626"], [.25, "#39305b"], [.6, "#7350b2"], [1, "#a56eff"]], aspect="auto", labels={"color": "Sessions"})
                    fig.update_traces(hovertemplate="%{y}<br>%{x}<br>%{z} sessions<extra></extra>", xgap=2, ygap=2)
                    chart(fig, 470, legend=False)
                table(coverage[["id", "name", "tactic", "sessions"]])
            with evidence_tab:
                sid = st.selectbox("Session", sessions.session_id)
                st.json(next(m for m in mappings if m["session_id"] == sid))
                st.caption("LLM proposals are retained separately from rule matches.")
            with annotation_tab:
                st.subheader("Independent review by two students")
                st.caption("Enter technique IDs separated by ; and set reviewed to 1 after review, including empty sets. Templates contain no automated answers.")
                a_col, b_col = st.columns(2)
                uploads = []
                for column, student in ((a_col, "a"), (b_col, "b")):
                    with column, st.container(border=True, key=f"panel_annotation_{student}"):
                        st.subheader(f"Student {student.upper()}")
                        path = RESULTS / f"annotation_student_{student}.csv"
                        if path.exists():
                            st.download_button("Download 100 sessions", path.read_bytes(), path.name, "text/csv", key=f"template_{student}")
                        uploads.append(st.file_uploader("Upload annotations", type="csv", key=f"student_{student}"))
                a, b = uploads
                if a and b:
                    try:
                        scores = score_annotations(pd.read_csv(a), pd.read_csv(b), mappings)
                        st.json(scores)
                        st.download_button("Download annotation metrics", json.dumps(scores, indent=2), "annotation_metrics.json", "application/json")
                    except (ValueError, pd.errors.ParserError) as exc:
                        st.error(str(exc))
                else:
                    st.caption("Precision, Recall, F1 and Cohen's Kappa require two completed annotation files.")

elif page == "A/B Experiment":
    header("A/B experiment", "Standard simulator vs Mock LLM / session duration, commands and completion.")
    frame = pd.read_csv(RESULTS / "ab_sessions.csv")
    stats = json.loads((RESULTS / "ab_stats.json").read_text())
    a, b = (frame[frame.group == group] for group in ("A", "B"))
    with st.container(key="analysis_workspace"):
        context, content = st.columns([1, 3.2], gap="medium")
        with context, st.container(key="context"):
            context_title("Experiment summary")
            context_list([("A / Standard", f"{len(a)} agents"), ("B / Mock LLM", f"{len(b)} agents"), ("Virtual days", frame.day.nunique())])
            metrics([("PARTICIPANTS A / B", f"{len(a)} / {len(b)}", "Independent synthetic agents"),
                     ("DURATION A / B", f"{a.duration.median():.1f} / {b.duration.median():.1f}", "Median duration / seconds"),
                     ("COMMANDS A / B", f"{a.commands.median():.0f} / {b.commands.median():.0f}", "Median commands per session"),
                     ("ABORTED A / B", f"{a.aborted.mean():.0%} / {b.aborted.mean():.0%}", "Fraction of sessions aborted")])
            st.caption("A synthetic behavior policy. Results do not establish effectiveness against real attackers.")
        with content:
            compare_tab, stats_tab, agents_tab, method_tab = st.tabs(["Comparison", "Statistical tests", "Agent sessions", "Methodology"])
            with compare_tab:
                duration_col, commands_col, abort_col = st.columns(3, gap="medium")
                for column, feature, title, label in ((duration_col, "duration", "Session duration", "Seconds"), (commands_col, "commands", "Session depth", "Commands")):
                    with column, st.container(border=True, key=f"panel_ab_{feature}"):
                        st.subheader(title)
                        chart(px.box(frame, x="group", y=feature, color="group", color_discrete_sequence=COLORS[:2], labels={feature: label, "group": "Group"}), 280, legend=False)
                with abort_col, st.container(border=True, key="panel_ab_aborted"):
                    st.subheader("Aborted sessions")
                    aborted = frame.groupby("group", as_index=False).aborted.mean()
                    fig = px.bar(aborted, x="group", y="aborted", color="group", color_discrete_sequence=COLORS[:2], labels={"aborted": "Fraction", "group": "Group"})
                    fig.update_traces(width=.4)
                    fig.update_yaxes(range=[0, 1], tickformat=".0%")
                    chart(fig, 280, legend=False)
                with st.container(border=True, key="panel_ab_activity"):
                    st.subheader("Agent activity / seven virtual days")
                    activity = frame.groupby(["day", "group"], as_index=False).commands.mean()
                    fig = px.line(activity, x="day", y="commands", color="group", markers=True, color_discrete_sequence=COLORS[:2],
                                  labels={"day": "Virtual day", "commands": "Mean commands"})
                    fig.update_traces(line_width=1.4, marker_size=4)
                    chart(fig, 230)
            with stats_tab:
                st.caption("MANN-WHITNEY U / TWO-SIDED TEST")
                table(pd.DataFrame(stats["statistics"]).round(5))
            with agents_tab:
                table(frame)
                st.download_button("Export A/B CSV", frame.to_csv(index=False), "ab_sessions.csv", "text/csv", icon=":material/download:")
            with method_tab:
                st.write("A: standard simulator. B: simulator with Mock LLM. One agent per session; group assignment is random.")
                st.write("A synthetic experiment with a defined behavior policy. Results do not establish effectiveness against real attackers.")
                st.caption("Both groups share command, patience and pause distributions. Abort decisions depend on simulator responses. Duration is virtual; API latency is excluded. Three exploratory tests with unadjusted p-values. For binary aborted, compare fractions as well as medians.")
