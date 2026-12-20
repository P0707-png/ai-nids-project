import os
import time

import pandas as pd
import requests
import streamlit as st

API_URL = os.getenv("API_URL", "https://nids-api-v0mx.onrender.com")

st.set_page_config(page_title="AI-Driven NIDS Dashboard", layout="wide")


@st.cache_data
def load_data():
    return pd.read_csv(os.path.join(os.path.dirname(os.path.abspath(__file__)), "sample_traffic.csv"))


raw = load_data()
actual = raw["label"].apply(lambda x: "normal" if x == "normal" else "attack")
features = raw.drop(columns=["label"])

st.title("🛡️ AI-Driven Network Intrusion Detection Dashboard")
st.write(
    "Replays connections from the NSL-KDD test set. Each batch is sent to a "
    "Random Forest model running as an API on Render (cloud), which flags every "
    "connection as normal or attack."
)

st.sidebar.header("Controls")
n_rows = st.sidebar.slider("Connections to scan", 10, 100, 30)
delay = st.sidebar.slider("Delay per connection (seconds)", 0.0, 1.0, 0.3, 0.1)
start = st.sidebar.button("▶️ Start Live Scan")

if not start:
    st.info("Click 'Start Live Scan' in the sidebar to begin monitoring simulated traffic.")
    st.stop()

sample = features.sample(n=n_rows)

with st.spinner("Contacting the cloud API... the free server can take up to a minute to wake up."):
    try:
        r = requests.post(f"{API_URL}/predict", json=sample.to_dict("records"), timeout=180)
        r.raise_for_status()
        preds = r.json()["predictions"]
    except Exception as e:
        st.error(f"Could not reach the API: {e}")
        st.stop()

c1, c2, c3 = st.columns(3)
normal_box = c1.empty()
attack_box = c2.empty()
match_box = c3.empty()
verdict = st.empty()
progress = st.progress(0)
table = st.empty()

rows = []
n_normal = n_attack = n_match = 0

for step, (idx, p) in enumerate(zip(sample.index, preds), start=1):
    verdict_label = p["verdict"]
    conf = p["confidence"]
    true_label = actual.loc[idx]
    matched = verdict_label == true_label

    if verdict_label == "attack":
        n_attack += 1
        verdict.error(f"🔴 Connection {step}: ATTACK ({conf * 100:.1f}% confidence)")
    else:
        n_normal += 1
        verdict.success(f"🟢 Connection {step}: NORMAL ({conf * 100:.1f}% confidence)")
    n_match += int(matched)

    rows.append({
        "#": step,
        "protocol": raw.loc[idx, "protocol_type"],
        "service": raw.loc[idx, "service"],
        "flag": raw.loc[idx, "flag"],
        "src_bytes": raw.loc[idx, "src_bytes"],
        "dst_bytes": raw.loc[idx, "dst_bytes"],
        "verdict": verdict_label,
        "confidence": f"{conf * 100:.1f}%",
        "actual": true_label,
        "match": "✅" if matched else "❌",
    })

    normal_box.metric("Flagged normal", n_normal)
    attack_box.metric("Flagged attack", n_attack)
    match_box.metric("Agreement with true label", f"{n_match / step * 100:.0f}%")
    table.dataframe(pd.DataFrame(rows[::-1]), hide_index=True)
    progress.progress(step / n_rows)
    time.sleep(delay)

st.success(
    f"✅ Scan complete: {n_attack} attacks flagged, {n_normal} normal, "
    f"{n_match / n_rows * 100:.0f}% agreement with the dataset's true labels."
)
