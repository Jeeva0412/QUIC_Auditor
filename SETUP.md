# QUIC_Auditor: Complete Setup & Execution Guide

## Quick Start (TL;DR)

```powershell
# 1. Install dependencies
pip install -r requirements.txt

# 2. Train the ML model (one-time)
python ml_trainer.py quic_research_data.csv --output-dir ml_outputs

# 3. Run the auditor to monitor traffic
python auditor.py

# 4. (In another terminal) Simulate an attack
python attacker.py
# Enter a Connection ID from auditor output

# 5. (Optional) Check model predictions on CSV data
python ml_inference.py --model ml_outputs/isolation_forest.pkl
```

---

## Full Setup from Scratch

### Prerequisites
- **OS:** Windows/Linux/macOS  
- **Python:** 3.8+ (tested on 3.14)  
- **Network:** Admin/root privileges required for packet capture  
- **Optional:** Virtual environment (recommended)

### Step 1: Clone or Download the Project

```powershell
cd c:\Users\JJeev\Study\Projects\QUIC_Auditor
# Or your project directory
```

### Step 2: Create & Activate Virtual Environment (Recommended)

```powershell
# Windows
python -m venv venv
.\venv\Scripts\Activate.ps1

# Linux/macOS
python3 -m venv venv
source venv/bin/activate
```

### Step 3: Install Dependencies

```powershell
pip install --upgrade pip
pip install -r requirements.txt
```

**What gets installed:**
- `scapy` (network packet capture)
- `pandas` (data processing)
- `scikit-learn` (machine learning)
- `matplotlib` (plotting)
- `numpy` (numerical computing)
- `joblib` (optional; we use pickle instead)

### Step 4: Verify Network Adapter Name

The scripts use `"Wi-Fi"` as the default interface. Check yours:

**Windows:**
```powershell
ipconfig /all
# Find your network adapter name (e.g., "Ethernet", "Wi-Fi", "Adapter Name")
```

**Linux:**
```bash
ip link show
# Look for: eth0, wlan0, etc.
```

Update the interface name in:
- `auditor.py` (if needed; currently listens on all interfaces)
- `attacker.py` (line ~35: `iface="Wi-Fi"`)
- `dos_simulator.py` (line ~9: `INTERFACE = "Wi-Fi"`)

---

## Execution Modes

### **Mode 1: Collect Data (Heuristic Phase)**
Run the auditor alone to log network events into `quic_research_data.csv`:

```powershell
python auditor.py
```

Your terminal will show:
```
[*] Starting QUIC Auditor (Overlap + Radar Mode)...
[+] Tracking CID: a1b2c3d4e5f6g7h8
[>>>] HOT STREAM: a1b2c3d4e5f6g7h8
    [!] Fire attacker.py at this ID NOW!
```

Leave running. New entries append to `quic_research_data.csv` automatically.

### **Mode 2: Simulate an Attack**
While `auditor.py` is running, open a **new terminal** and execute:

```powershell
python attacker.py
```

Prompts:
```
Enter an active Connection ID from your auditor (e.g., c7e3f6ca): <paste CID>
```

Paste one of the hot-stream CIDs printed by auditor. The attacker forges packets with a spoofed IP. The auditor should detect the **CRITICAL_ATTACK** event.

### **Mode 3: Simulate a DoS Attack** (Optional)
Another terminal:

```powershell
python dos_simulator.py
```

Floods network with random CIDs to test auditor's state management.

### **Mode 4: Train ML Model**
Once you have collected enough data (e.g., 100+ rows in `quic_research_data.csv`), train the anomaly detector:

```powershell
python ml_trainer.py quic_research_data.csv --output-dir ml_outputs
```

Outputs:
- `ml_outputs/isolation_forest.pkl` — trained model  
- `ml_outputs/score_histogram.png` — score distribution  
- `ml_outputs/delta_vs_iat.png` — 2D scatter plot

**Output metrics:**
```
Saved model to: ml_outputs\isolation_forest.pkl
Evaluation metrics:
  precision: 0.7500
  recall: 0.6000
  f1: 0.6667
  roc_auc: 0.8500
```

### **Mode 5: Real-Time Inference**
Test the trained model on sample data:

```powershell
python ml_inference.py --model ml_outputs/isolation_forest.pkl
```

Output:
```
[+] Loaded model from ml_outputs/isolation_forest.pkl

[*] Example scoring:
  1. delta_t=10.5s, pkt_count=20, avg_iat=0.520s → [+] NORMAL (score=0.1234)
  2. delta_t=5.0s, pkt_count=5, avg_iat=0.100s → [!] ANOMALY (score=-0.5678)
  3. delta_t=15.2s, pkt_count=50, avg_iat=1.500s → [+] NORMAL (score=0.2345)
```

---

## Data Flow & Architecture

```
┌──────────────────────────────────────────────────┐
│                   QUIC Traffic                    │
│   (Real network or simulated via attacker.py)    │
└─────────────────────────┬──────────────────────────┘
                          │
                          ▼
         ┌────────────────────────────────┐
         │      auditor.py                │
         │  - Packet capture (Scapy)      │
         │  - CID extraction              │
         │  - IP overlap detection        │
         │  - Feature computation:        │
         │    * delta_t, packet_count     │
         │    * avg_iat (inter-arrival)   │
         │  - Log events to CSV           │
         └────────────────────────────────┘
                          │
                          ▼
         ┌────────────────────────────────┐
         │  quic_research_data.csv        │
         │  (timestamp, event_type, cid,  │
         │   src_ip, old_ip, delta_t,     │
         │   packet_count, avg_iat,       │
         │   label)                       │
         └────────────────────────────────┘
                          │
                          ▼
         ┌────────────────────────────────┐
         │    ml_trainer.py               │
         │  - Load and prep features      │
         │  - Train IsolationForest       │
         │  - Save model & plots          │
         └────────────────────────────────┘
                          │
                          ▼
         ┌────────────────────────────────┐
         │   ml_outputs/                  │
         │  - isolation_forest.pkl        │
         │  - score_histogram.png         │
         │  - delta_vs_iat.png            │
         └────────────────────────────────┘
                          │
                          ▼
         ┌────────────────────────────────┐
         │   ml_inference.py              │
         │  - Load model                  │
         │  - Score new observations      │
         │  - Flag anomalies              │
         └────────────────────────────────┘
```

---

## Files Explained

### Core Modules

| File | Purpose |
|------|---------|
| `auditor.py` | 🎯 **Main detector.** Captures QUIC packets, computes features, logs CSV. Run this first. |
| `attacker.py` | 🔴 **Threat simulator.** Forges spoofed QUIC packets to hijack a session. |
| `dos_simulator.py` | 💥 **Load tester.** Floods with random CIDs to test auditor resilience. |
| `test_sniff.py` | 📡 **Minimal test.** Basic Scapy example; verify your network capture works. |

### ML Pipeline

| File | Purpose |
|------|---------|
| `ml_trainer.py` | 🧠 **Trains the model.** Reads CSV, trains IsolationForest, saves `.pkl`. |
| `ml_inference.py` | 🔮 **Real-time scorer.** Loads model and scores new feature vectors. |
| `quic_research_data.csv` | 📊 **Dataset.** Logged events with labels and metrics. |
| `ml_outputs/` | 🎨 **Output artifacts.** Trained model, plots. |

### Config & Docs

| File | Purpose |
|------|---------|
| `requirements.txt` | 📦 **Dependencies.** Install via `pip install -r requirements.txt`. |
| `README.md` | 📖 This file. Full setup & execution guide. |

---

## Feature Extraction Details

Every event logged to `quic_research_data.csv` includes:

- **timestamp**: Event time (e.g., `2026-03-20 14:35:22`)  
- **event_type**: `MIGRATION`, `ROAMING`, or `HIJACK`  
- **cid**: Connection ID (hex string)  
- **src_ip**: Current IP sending the packet  
- **old_ip**: Previous IP (for roaming events)  
- **delta_t**: Time elapsed since session start (seconds)  
- **packet_count**: Total packets seen for this CID  
- **avg_iat**: Average inter-arrival time (seconds)  
- **label**: `LEGIT_MIGRATION` or `CRITICAL_ATTACK`

### Feature Meanings for ML

- **delta_t**: Session age. Longer sessions are typically normal.  
- **packet_count**: Activity level. Odd values may indicate anomalies.  
- **avg_iat**: Packet timing. Regular human traffic has consistent IAT; attacks often have irregular bursts.

The model learns: *What combination of features looks "normal"?* If new data is far from the learned distribution → **anomaly flag**.

---

## Troubleshooting

### "ModuleNotFoundError: No module named 'scapy'"
```powershell
pip install scapy
```

### "Permission denied" when capturing packets
- **Windows:** Run PowerShell **as Administrator**  
- **Linux/macOS:** Prefix with `sudo` (or use `setcap`)

### No packets captured in auditor
- Check network interface name matches your system  
- Ensure QUIC traffic is actually present (check with Wireshark if uncertain)  
- Some networks/VPNs may block UDP 443

### "quic_research_data.csv not found" when training
- Ensure `auditor.py` has run at least once (creates CSV)  
- Or provide full path: `python ml_trainer.py C:\path\to\quic_research_data.csv`

### Model metrics are all 0 / NaN
- CSV may have imbalanced labels (many LEGIT, few CRITICAL)  
- Try: `--contamination 0.05` if you expect ~5% attacks  
- Collect more attack samples for better training

---

## Next Steps & Advanced Topics

### 1. **Integrate ML into Auditor**  
Modify `auditor.py` to load `ml_inference.py` and score events in real-time:
```python
from ml_inference import QuicAnomalyDetector
detector = QuicAnomalyDetector("ml_outputs/isolation_forest.pkl")
result = detector.score_features(delta_t, packet_count, avg_iat)
if result["is_anomaly"]:
    print(f"[ML] Anomaly detected! Score: {result['score']}")
```

### 2. **Tune Hyperparameters**  
Experiment with:
```powershell
python ml_trainer.py quic_research_data.csv \
    --n-estimators 500 \
    --contamination 0.02 \
    --seed 123
```

### 3. **Cross-Validation**  
Add train/test split and confusion matrices to `ml_trainer.py`.

### 4. **Real-Time Pipeline**  
Deploy auditor + inference in a production sniffer for continuous monitoring.

### 5. **Visualization Notebook**  
Create a Jupyter notebook to visualize:
- Per-CID timelines  
- Anomaly score distributions  
- Confusion matrices  
- ROC/PR curves

---

## Citation & References

**Phase 1 - Infrastructure:**  
- Scapy documentation: https://scapy.readthedocs.io/  
- QUIC RFC 9000: https://datatracker.ietf.org/doc/html/rfc9000

**Phase 2 - Heuristics:**  
- Overlap detection via spatial-temporal IPs  
- 5-second window for legitimate roaming

**Phase 3 - ML (Current):**  
- Isolation Forest: Liu et al., "Isolation Forest" (IEEE ICDM 2008)  
- Real-time anomaly detection on packet streams

**Phase 4 - Visualization (Upcoming):**  
- Matplotlib for publication-quality plots  
- Research paper integration

---

## License

See `LICENSE` file.

---

**Last Updated:** March 20, 2026  
**Status:** Phase 3 (ML Brain) — Active
