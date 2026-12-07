import os

import streamlit as st
import requests
import pandas as pd
import plotly.express as px

# Backend URL. In deployment the Flask service runs next to Streamlit on
# 127.0.0.1:5000; override with IDS_API_URL if you host it elsewhere.
API_URL = os.getenv("IDS_API_URL", "http://127.0.0.1:5000").rstrip("/")

st.set_page_config(
    page_title="ML IDS & Malware Detection",
    page_icon="🛡️",
    layout="wide"
)


def render_metrics(metrics: dict, title: str = "Held-out model performance") -> None:
    """Render accuracy/precision/recall and the confusion matrix."""
    if not metrics:
        return
    with st.expander(title):
        col1, col2, col3, col4 = st.columns(4)
        col1.metric("Accuracy", f"{metrics.get('accuracy', 0) * 100:.2f}%")
        col2.metric("Precision", f"{metrics.get('precision', 0) * 100:.2f}%")
        col3.metric("Recall", f"{metrics.get('recall', 0) * 100:.2f}%")
        col4.metric("F1", f"{metrics.get('f1', 0) * 100:.2f}%")
        if metrics.get("roc_auc") is not None:
            st.caption(
                f"ROC-AUC: {metrics['roc_auc']:.4f} · test rows: {metrics.get('test_rows', 'n/a')}"
            )
        matrix = metrics.get("confusion_matrix")
        labels = metrics.get("confusion_labels", ["Benign", "Malicious"])
        if matrix:
            st.write("Confusion matrix")
            st.dataframe(
                pd.DataFrame(matrix, index=labels, columns=labels),
                use_container_width=True,
            )


def render_pe_result(result: dict) -> None:
    """Render one PE prediction (uploaded file or bundled demo row)."""
    st.divider()
    col1, col2 = st.columns(2)
    prediction = result["prediction"]
    color = "#FF3333" if prediction == "Malicious" else "#00FF7F"

    with col1:
        st.markdown(
            f"### Detection Result: <br><span style='color:{color}; font-size:32px; "
            f"font-weight:bold;'>{prediction}</span>",
            unsafe_allow_html=True,
        )
        prob_mal = result["probability_malicious"]
        prob_ben = result["probability_benign"]
        fig = px.pie(
            values=[prob_mal, prob_ben],
            names=["Malicious", "Benign"],
            title="Prediction Probability",
            color=["Malicious", "Benign"],
            color_discrete_map={"Malicious": "#FF3333", "Benign": "#00FF7F"},
            hole=0.4,
        )
        fig.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", font_color="white")
        st.plotly_chart(fig, use_container_width=True)

    with col2:
        st.subheader("Top Contributing Features")
        features = result.get("top_features", {})
        if features:
            feat_df = pd.DataFrame(list(features.items()), columns=["Feature", "Importance"])
            fig2 = px.bar(feat_df, x="Importance", y="Feature", orientation="h", title="Feature Importance")
            fig2.update_layout(
                yaxis={"categoryorder": "total ascending"},
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(0,0,0,0)",
                font_color="white",
            )
            fig2.update_traces(marker_color="#00FF7F")
            st.plotly_chart(fig2, use_container_width=True)
        else:
            st.info("No feature explanation available.")

    if result.get("actual"):
        st.caption(f"Held-out ground truth: **{result['actual']}**")

    render_metrics(result.get("metrics", {}))

    with st.expander("View Raw JSON Output"):
        st.json(result)

# Custom injection of CSS for premium aesthetics
st.markdown("""
<style>
    /* Styling buttons */
    .stButton>button {
        background-color: #00FF7F !important;
        color: #121212 !important;
        font-weight: bold;
        border-radius: 8px;
        border: none;
        transition: all 0.3s ease-in-out;
    }
    .stButton>button:hover {
        background-color: #00CC66 !important;
        box-shadow: 0px 4px 15px rgba(0, 255, 127, 0.4);
        transform: translateY(-2px);
    }
    /* Headers */
    h1, h2, h3 {
        color: #FFFFFF !important;
        font-family: 'Inter', sans-serif;
    }
    /* Metrics */
    [data-testid="stMetricValue"] {
        color: #00FF7F !important;
    }
</style>
""", unsafe_allow_html=True)

st.title("🛡️ ML-Powered Malware and Intrusion Detection System")
st.markdown("Upload files to analyze them in real-time using our robust machine learning models.")

tab1, tab2, tab3, tab4, tab5, tab6 = st.tabs([
    "🦠 Malware Analysis (PE Files)",
    "🧬 API-Call Behaviour",
    "🌐 Network Traffic Analysis (CSV)",
    "🔎 System Sweep (Live)",
    "📡 Live Network Sniffer",
    "🔒 Admin Panel",
])

# Initialize session state for results if not present
if "malware_result" not in st.session_state:
    st.session_state.malware_result = None
if "traffic_result" not in st.session_state:
    st.session_state.traffic_result = None
if "api_result" not in st.session_state:
    st.session_state.api_result = None
if "admin_authenticated" not in st.session_state:
    st.session_state.admin_authenticated = False

with tab1:
    st.header("Malware Analysis")
    st.write("Upload a PE file (.exe, .dll) to determine if it is malicious or benign.")
    
    malware_file = st.file_uploader("Choose a PE file", type=["exe", "dll"], help="Upload Windows Executable (PE) files for static analysis.")

    st.caption("No executable handy? Score one held-out sample from the bundled training data.")
    if st.button("Try bundled PE sample", key="pe_demo"):
        with st.spinner("Extracting PE features and scoring..."):
            try:
                response = requests.post(f"{API_URL}/predict_pe_sample", timeout=180)
                payload = response.json()
                if response.status_code == 200 and "error" not in payload:
                    st.session_state.malware_result = payload
                    st.toast("Sample analysed!", icon="✅")
                else:
                    st.error(payload.get("error", f"API error {response.status_code}"))
            except Exception as exc:
                st.error(f"Connection error: is the backend running? ({exc})")

    if malware_file is not None:
        st.toast(f"File ready: {malware_file.name}", icon="📁")
        
        if st.button("Analyze File"):
            with st.spinner("Analyzing PE structure and features..."):
                try:
                    files = {"file": (malware_file.name, malware_file, "application/octet-stream")}
                    response = requests.post(f"{API_URL}/predict_file", files=files)
                    
                    if response.status_code == 200:
                        result = response.json()
                        if "error" in result:
                            st.error(f"Error: {result['error']}")
                        else:
                            st.session_state.malware_result = result
                            st.toast("Analysis Complete!", icon="✅")
                    else:
                        st.error(f"API Error: {response.status_code}")
                except Exception as e:
                    st.error(f"Connection Error: Is the backend running? ({e})")

    if st.session_state.malware_result:
        render_pe_result(st.session_state.malware_result)

with tab2:
    st.header("API-Call Behaviour Analysis")
    st.write(
        "Upload a CSV where each row is a sample and each column is a Windows API "
        "function flag/count. The classifier learns malicious call patterns."
    )
    st.caption("Bundled demo: 1,999 samples × 251 API features (Type 0 = benign, 1 = malware).")

    api_file = st.file_uploader("Choose an API-call CSV", type=["csv"], key="api_uploader")
    col_a, col_b = st.columns(2)
    with col_a:
        analyze_api = st.button("Analyze API Calls", key="api_analyze")
    with col_b:
        sample_api = st.button("Run bundled sample", key="api_sample")

    if analyze_api or sample_api:
        with st.spinner("Scoring API-call behaviour..."):
            try:
                if sample_api or api_file is None:
                    response = requests.post(f"{API_URL}/predict_api", timeout=180)
                else:
                    files = {"file": (api_file.name, api_file, "text/csv")}
                    response = requests.post(f"{API_URL}/predict_api", files=files, timeout=180)
                payload = response.json()
                if response.status_code == 200 and "error" not in payload:
                    st.session_state.api_result = payload
                    st.toast("API-call analysis complete!", icon="✅")
                else:
                    st.error(payload.get("error", f"API error {response.status_code}"))
            except Exception as exc:
                st.error(f"Connection Error: Is the backend running? ({exc})")

    if st.session_state.api_result:
        result = st.session_state.api_result
        st.divider()
        col1, col2, col3, col4 = st.columns(4)
        col1.metric("Samples Analysed", result["total_rows"])
        col2.metric("Malicious", result["malicious_detected"])
        col3.metric("Benign", result["benign_rows"])
        if result.get("accuracy") is not None:
            col4.metric("Accuracy", f"{result['accuracy'] * 100:.2f}%")
        else:
            col4.metric("Accuracy", "n/a")

        threat = result["overall_threat_level"]
        threat_color = "#FF3333" if threat == "High" else ("#FFA500" if threat == "Medium" else "#00FF7F")
        st.markdown(
            f"**Threat level:** <span style='color:{threat_color}; font-size:24px; "
            f"font-weight:bold;'>{threat}</span>",
            unsafe_allow_html=True,
        )

        chart1, chart2 = st.columns(2)
        with chart1:
            pie_df = pd.DataFrame(
                {
                    "Classification": ["Malicious", "Benign"],
                    "Count": [result["malicious_detected"], result["benign_rows"]],
                }
            )
            fig = px.pie(
                pie_df,
                values="Count",
                names="Classification",
                title="API-call classification",
                color="Classification",
                color_discrete_map={"Malicious": "#FF3333", "Benign": "#00FF7F"},
                hole=0.4,
            )
            fig.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", font_color="white")
            st.plotly_chart(fig, use_container_width=True)

        with chart2:
            features = result.get("top_features", {})
            if features:
                feat_df = pd.DataFrame(list(features.items()), columns=["API feature", "Importance"])
                fig2 = px.bar(feat_df, x="Importance", y="API feature", orientation="h", title="Top API features")
                fig2.update_layout(
                    yaxis={"categoryorder": "total ascending"},
                    paper_bgcolor="rgba(0,0,0,0)",
                    plot_bgcolor="rgba(0,0,0,0)",
                    font_color="white",
                )
                fig2.update_traces(marker_color="#00FF7F")
                st.plotly_chart(fig2, use_container_width=True)

        scores = result.get("probability_series", [])
        if scores:
            score_df = pd.DataFrame({"Sample": range(1, len(scores) + 1), "Malicious probability": scores})
            fig3 = px.line(score_df, x="Sample", y="Malicious probability", title="Per-sample malicious probability")
            fig3.add_hline(y=0.5, line_dash="dash", line_color="#FF3333", annotation_text="Threshold")
            fig3.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", font_color="white")
            fig3.update_traces(line_color="#00FF7F")
            st.plotly_chart(fig3, use_container_width=True)

        rows = result.get("rows", [])
        if rows:
            st.subheader("Highest-risk samples")
            st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)

        render_metrics(result.get("metrics", {}))

        with st.expander("View Raw JSON Output"):
            st.json(result)

with tab3:
    st.header("Network Traffic Analysis")
    st.write("Upload a network flow file (CSV containing feature columns) to detect anomalies and intrusions.")
    
    traffic_file = st.file_uploader("Choose a Traffic file", type=["csv"], help="Upload CSV containing network flow attributes.")

    st.caption("Only have the demo files? Score a held-out slice of the bundled flow dataset.")
    if st.button("Run bundled network sample", key="network_demo"):
        with st.spinner("Scoring network flows..."):
            try:
                response = requests.post(f"{API_URL}/predict_traffic", timeout=180)
                payload = response.json()
                if response.status_code == 200 and "error" not in payload:
                    st.session_state.traffic_result = payload
                    st.toast("Traffic analysis complete!", icon="✅")
                else:
                    st.error(payload.get("error", f"API error {response.status_code}"))
            except Exception as exc:
                st.error(f"Connection Error: Is the backend running? ({exc})")

    if traffic_file is not None:
        st.toast(f"File ready: {traffic_file.name}", icon="📁")
        
        if st.button("Analyze Traffic"):
            with st.spinner("Running intrusion detection model over network flows..."):
                try:
                    files = {"file": (traffic_file.name, traffic_file, "text/csv")}
                    response = requests.post(f"{API_URL}/predict_traffic", files=files)
                    
                    if response.status_code == 200:
                        result = response.json()
                        if "error" in result:
                            st.error(f"Error: {result['error']}")
                        else:
                            st.session_state.traffic_result = result
                            st.toast("Traffic Analysis Complete!", icon="✅")
                    else:
                        st.error(f"API Error: {response.status_code}")
                except Exception as e:
                    st.error(f"Connection Error: Is the backend running? ({e})")
        
        # Display Result if exists
        if st.session_state.traffic_result:
            result = st.session_state.traffic_result
            st.divider()
            st.subheader("Traffic Analysis Summary")
            
            # Using custom container for summary
            container = st.container()
            with container:
                col1, col2, col3, col4 = st.columns(4)
                col1.metric("Total Flows", result["total_flows"])
                col2.metric("Intrusions Detected", result["intrusions_detected"])
                col3.metric("Normal Flows", result["normal_flows"])
                
                threat_level = result["overall_threat_level"]
                threat_color = "#FF3333" if threat_level == "High" else ("#FFA500" if threat_level == "Medium" else "#00FF7F")
                col4.markdown(f"**Threat Level:** <br><span style='color:{threat_color}; font-size: 24px; font-weight:bold;'>{threat_level}</span>", unsafe_allow_html=True)
            
            st.divider()
            
            col_chart1, col_chart2 = st.columns(2)
            with col_chart1:
                intrusions = result["intrusions_detected"]
                normals = result["normal_flows"]
                # Use a DataFrame to prevent Plotly ambiguity with primitive lists
                pie_df = pd.DataFrame({
                    "Classification": ["Anomalous/Intrusion", "Normal"],
                    "Count": [intrusions, normals]
                })

                fig3 = px.pie(
                    pie_df,
                    values="Count",
                    names="Classification",
                    title="Traffic Classification Distribution",
                    color="Classification",
                    color_discrete_map={"Anomalous/Intrusion": "#FF3333", "Normal": "#00FF7F"},
                    hole=0.4
                )
                fig3.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", font_color="white")
                st.plotly_chart(fig3, use_container_width=True)
                
            with col_chart2:
                scores = result.get("flow_scores", [])
                if scores:
                    score_df = pd.DataFrame({"Flow Index": range(len(scores)), "Anomaly Score": scores})
                    score_df = score_df.dropna()  # Drop NaNs to stop graph breaks

                    fig4 = px.line(
                        score_df, 
                        x="Flow Index", 
                        y="Anomaly Score", 
                        title="Anomaly Score over time",
                        markers=True  # Display markers if points are disconnected
                    )
                    fig4.add_hline(y=0.5, line_dash="dash", line_color="#FF3333", annotation_text="Threshold")
                    fig4.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", font_color="white")
                    fig4.update_traces(line_color="#00FF7F", marker_color="#00FF7F")
                    st.plotly_chart(fig4, use_container_width=True)

            if result.get("accuracy") is not None:
                st.caption(f"Held-out accuracy on labelled flows: **{result['accuracy'] * 100:.2f}%**")

            rows = result.get("rows", [])
            if rows:
                st.subheader("Highest-risk flows")
                st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)

            render_metrics(result.get("metrics", {}))

            with st.expander("View Raw JSON Output"):
                st.json(result)

# ----------------------------
# System Sweep Tab
# ----------------------------
with tab4:
    st.header("🔎 Live System Sweep")
    st.write("Target a local directory on the server to recursively scan for executable files (.exe, .dll) and perform live inference.")
    
    target_dir = st.text_input("Directory Path to Scan", value="C:\\Users", help="Absolute path to the directory on the server.")
    
    if st.button("Start Sweep"):
        if not target_dir.strip():
            st.warning("Please enter a valid directory path.")
        else:
            with st.spinner(f"Scanning {target_dir} for malware..."):
                try:
                    response = requests.post(f"{API_URL}/scan_directory", json={"directory": target_dir.strip()})
                    if response.status_code == 200:
                        data = response.json()
                        if "error" in data:
                            st.error(data["error"])
                        else:
                            st.toast(f"Scan complete. Found {data.get('total_scanned', 0)} files.", icon="✅")
                            
                            st.divider()
                            col1, col2 = st.columns(2)
                            
                            col1.metric("Malware Found", data.get("malware_found", 0))
                            col2.metric("Benign Found", data.get("benign_found", 0))
                            
                            results = data.get("results", [])
                            if results:
                                df_res = pd.DataFrame(results)
                                st.dataframe(df_res, use_container_width=True)
                            else:
                                st.info("No executables found in this directory.")
                    else:
                        st.error(f"API Error {response.status_code}")
                except Exception as e:
                    st.error(f"Connection Error: {e}")

# ----------------------------
# Live Network Sniffer Tab
# ----------------------------
with tab5:
    st.header("📡 Live Network Sniffer")
    st.write("Sniff packets on the server's network interface and run the captured PCAP flow features through the Anomaly Detection Model natively.")
    
    duration = st.slider("Sniff Duration (seconds)", min_value=5, max_value=60, value=10, help="Time to capture packets.")
    
    col_btn1, col_btn2 = st.columns([1, 4])
    with col_btn1:
        start_sniff = st.button("Start Sniffing")
    with col_btn2:
        poll_results = st.button("Get Results")
        
    if start_sniff:
        try:
            res = requests.post(f"{API_URL}/start_sniffing", json={"duration": duration})
            if res.status_code == 200:
                st.toast(res.json().get("message", "Started sniffing..."), icon="📡")
            else:
                st.error("Failed to start sniffing.")
        except Exception as e:
            st.error(f"Error: {e}")
            
    if poll_results:
        with st.spinner("Fetching and analyzing packet capture..."):
            try:
                res = requests.get(f"{API_URL}/get_sniff_results")
                if res.status_code == 200:
                    data = res.json()
                    
                    if data.get("status") == "running":
                        st.warning(data["message"])
                    elif "error" in data:
                        st.error(data["error"])
                    else:
                        if "results" in data:
                            st.toast("Analysis Complete!", icon="✅")
                            
                            st.divider()
                            r = data["results"]
                            col1, col2, col3, col4 = st.columns(4)
                            col1.metric("Total Flows", r["total_flows"])
                            col2.metric("Intrusions Detected", r["intrusions_detected"])
                            col3.metric("Normal Flows", r["normal_flows"])
                            
                            threat_level = r["overall_threat_level"]
                            threat_color = "#FF3333" if threat_level == "High" else ("#FFA500" if threat_level == "Medium" else "#00FF7F")
                            col4.markdown(f"**Threat Level:** <br><span style='color:{threat_color}; font-size: 24px; font-weight:bold;'>{threat_level}</span>", unsafe_allow_html=True)
                            
                            with st.expander("View Raw JSON Output"):
                                st.json(r)
                        else:
                            st.info(data.get("message", "No results found."))
                else:
                    st.error("API Error")
            except Exception as e:
                st.error(f"Error: {e}")

# ----------------------------
# Admin Panel Tab
# ----------------------------
with tab6:
    st.header("🔒 Admin Panel")
    st.write("Secure administrative area for system history and management.")
    
    if not st.session_state.admin_authenticated:
        st.subheader("Admin Login")
        with st.form("admin_login_form"):
            admin_pwd = st.text_input("Password", type="password")
            submitted = st.form_submit_button("Login")
            
            if submitted:
                with st.spinner("Authenticating..."):
                    try:
                        res = requests.post(f"{API_URL}/admin_login", json={"password": admin_pwd})
                        if res.status_code == 200:
                            st.session_state.admin_authenticated = True
                            st.rerun()
                        else:
                            st.error("Invalid password")
                    except Exception as e:
                        st.error(f"Connection Error: {e}")
    else:
        col1, col2 = st.columns([8, 1])
        with col1:
            st.success("Authenticated as Administrator")
        with col2:
            if st.button("Logout"):
                st.session_state.admin_authenticated = False
                st.rerun()
                
        st.divider()
        
        col_hdr, col_btn = st.columns([5, 1])
        with col_hdr:
            st.subheader("System Scan History Logs")
        with col_btn:
            if st.button("Refresh Logs"):
                st.rerun()
        
        try:
            res = requests.get(f"{API_URL}/admin_logs")
            if res.status_code == 200:
                logs = res.json().get("logs", [])
                if logs:
                    df_logs = pd.DataFrame(logs)
                    
                    # Optional display formatting
                    def color_threat(val):
                        color = 'white'
                        if val in ['High', 'Malicious']:
                            color = '#FF3333'
                        elif val == 'Medium':
                            color = '#FFA500'
                        elif val in ['Low', 'Benign']:
                            color = '#00FF7F'
                        return f'color: {color}; font-weight: bold;'
                    
                    st.dataframe(df_logs.style.applymap(color_threat, subset=['threat_level']), use_container_width=True, hide_index=True)
                else:
                    st.info("No system logs found in the database yet.")
            else:
                st.error("Failed to fetch logs from backend.")
        except Exception as e:
            st.error(f"Connection Error: {e}")

# Instructions Sidebar
st.sidebar.title("🛡️ ML IDS System")
st.sidebar.markdown("---")
st.sidebar.info("""
This system leverages **Machine Learning** models to provide real-time protection and insights:
1. **PE File Parsing**: Static malware analysis of Windows executables with a Random Forest.
2. **API-Call Behaviour**: Detects malicious Windows API call patterns.
3. **Network Traffic**: Supervised intrusion detection over labelled flow features.
4. **Live System Sweep**: Recursively scans and analyzes local files.
5. **Live Packet Sniffer**: Optional Scapy capture with a simulated fallback.

### Quick Guide:
- Upload a binary (.exe/.dll) in Tab 1
- Upload an API-call CSV in Tab 2
- Upload flow attributes in Tab 3
- Use Tabs 4 & 5 for local live analytics
""")

st.sidebar.markdown("---")
st.sidebar.subheader("Model status")
try:
    info_response = requests.get(f"{API_URL}/model_info", timeout=5)
    if info_response.status_code == 200:
        detectors = info_response.json().get("detectors", {})
        for key in ("pe", "api", "network"):
            detector = detectors.get(key, {})
            icon = "✅" if detector.get("trained") else "⏳"
            st.sidebar.caption(
                f"{icon} **{detector.get('name', key)}** — "
                f"{'trained' if detector.get('trained') else 'trains on first use'}"
            )
    else:
        st.sidebar.caption("Model status unavailable.")
except Exception:
    st.sidebar.caption("Backend offline.")
