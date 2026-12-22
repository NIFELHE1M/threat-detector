# 🛡️ Threat Detector

A real-time network threat detection system built on **Apache Kafka**, **Apache Spark Structured Streaming**, **Apache Hadoop (HDFS/YARN/HBase)**, **Apache Cassandra**, and a live **web dashboard**. It ingests firewall and network logs, detects attack patterns in near real-time, archives raw data, performs batch analytics, and visualizes everything through an interactive interface.

---

## TL;DR

A real-time network threat detection pipeline using a Lambda architecture (speed, batch
and serving layers). Kafka ingests logs, Spark Structured Streaming applies 6 detection
modules, Cassandra serves alerts to a live dashboard, and batch jobs on HDFS/HBase
produce historical analytics.

**Dataset:** Kaggle [Cybersecurity Threat Detection Logs](PASTE KAGGLE URL), replayed
through Kafka (not live traffic).
**Tested on:** a 2-node Docker Swarm cluster (2 physical machines),
with detection and alerts written to Cassandra in under 5 s (see [Performance test](#performance-test)).

## Architecture Overview

The system follows a Lambda architecture. Raw logs enter through Kafka and feed two paths:
a speed layer for real-time detection and a batch layer for archival and historical analytics.
A serving layer exposes both to the dashboard.

```
                         CSV Logs (Kaggle dataset, replayed)
                                       │
                                       ▼
                            [Kafka Producer]
                                       │
                                       ▼
                        [Kafka Topic: threat_scan]
                                       │
              ┌────────────────────────┴────────────────────────┐
              ▼                                                 ▼
╔═══════════ SPEED LAYER ═══════════╗      ╔═════════════ BATCH LAYER ═════════════╗
║ [Spark Structured Streaming]      ║      ║ [Spark: kafka_to_hdfs]                ║
║  detection_functions.py           ║      ║   raw log archival → HDFS             ║
║  ├─ Brute Force                   ║      ║              │                        ║
║  ├─ Volume Attack                 ║      ║              ▼                        ║
║  └─ Pattern Detection             ║      ║ [Spark batch analyses 1–4]            ║
║     (SQLi, XSS, Path Traversal,   ║      ║   top IPs, threat volume,             ║
║      Tool-Based)                  ║      ║   attack patterns, port scans         ║
║              │                    ║      ║              │                        ║
║              ▼                    ║      ║              ▼                        ║
║ [Cassandra]                       ║      ║ [HBase Loader] → [HBase tables]       ║
║  ├─ threats_now      (live alerts)║      ║                                       ║
║  ├─ threats_counters (per-IP score)     ║                                       ║
║  └─ threats_metadata (last seen)  ║      ║                                       ║
╚═══════════════╤═══════════════════╝      ╚═══════════════╤═══════════════════════╝
                │                                          │
                └────────────────────┬─────────────────────┘
                                     ▼
╔═══════════════════════════ SERVING LAYER ═══════════════════════════╗
║ [Dashboard: dashboard/main.py + dashboard.html]                      ║
║  live alert feed (Cassandra)                                         ║
╚══════════════════════════════════════════════════════════════════════╝
```

| Layer | Components | Role |
|---|---|---|
| Speed | Kafka, Spark Structured Streaming, Cassandra | Real-time detection and alert storage |
| Batch | Kafka-to-HDFS archival, Spark batch analyses, HBase | Raw log archive and historical analytics |
| Serving | FastAPI/SSE server and web dashboard | Live alerts results |

---

## Detection Modules

| Module | Logic | Severity |
|--------|-------|----------|
| **Brute Force** | ≥ 5 login attempts from same source IP within 1 minute | 🔴 High |
| **Volume Attack** | > 10 MB transferred in 10 seconds from a single IP | 🔴 High |
| **SQL Injection** | Regex match on request path | 🚨 Critical |
| **XSS** | Regex match on request path | 🔴 High |
| **Path Traversal** | Regex match on request path (`../`, encoded variants) | 🔴 High |
| **Tool-Based Attack** | Known signatures in user-agent (`sqlmap`, `nikto`, `gobuster`, etc.) | 🟡 Medium |

---

## Project Structure

```
threat-detector/
│
├── stream/                         # Speed layer
│   ├── producer_stream.py          # Reads CSV logs and publishes to Kafka
│   ├── consumer_stream.py          # Spark Streaming: detects threats in real time
│   ├── detection_functions.py      # Brute force, volume & pattern detection logic
│   ├── cassandra_write.py          # Writes detected alerts to Cassandra
│   ├── kafka_to_hdfs.py            # Archives raw Kafka logs to HDFS (feeds batch layer)
│   └── global_vars.py              # All configuration constants and thresholds
│
├── batch/                          # Batch layer
│   ├── analysis1_top_ips.py        # Top attacking IPs by alert count
│   ├── analysis2_threat_volume.py  # Threat volume over time
│   ├── analysis3_attack_patterns.py# Attack type breakdown and trends
│   ├── analysis4_port_scans.py     # Port scan detection and heatmap
│   ├── hbase_loader.py             # Loads batch results into HBase
│   ├── checkpoint_batch.json       # Runtime state: Spark batch job progress
│   └── checkpoint_ingest.json      # Runtime state: Kafka ingestion progress
│
├── dashboard/                      # Serving layer
│   ├── main.py                     # FastAPI server (REST + SSE); queries Cassandra & HBase
│   └── dashboard.html              # Single-page dashboard UI (charts, live feed)
│
├── docker-compose.yml              # Swarm stack: Hadoop, Kafka, Cassandra, HBase
├── LICENSE
├── README.md
└── requirements.txt                # Python dependencies
```

---

## Prerequisites

| Requirement | Details |
|-------------|---------|
| **Docker + Docker Swarm** | Two machines for the tested setup (1 manager, 1 worker) |
| **Apache Kafka** | reachable at `hadoop-master:9092` |
| **Apache Spark 3.5.x** | With YARN resource manager |
| **Apache Hadoop (HDFS + YARN)** | Deployed via Docker Swarm |
| **Apache HBase** | For batch analytics persistence; Thrift gateway required by `happybase` |
| **Apache Cassandra** | For real-time alert storage |
| **Python 3.x** | With pip |
| **Dataset** | Kaggle [Cybersecurity Threat Detection Logs](PASTE KAGGLE URL) (CSV). Set its path in `stream/global_vars.py` → `CYBER_PACKETS` |

---

## Installation

### 1. Clone the repository

```bash
git clone https://github.com/NIFELHE1M/threat-detector.git
cd threat-detector
```

### 2. Install Python dependencies

```bash
pip install -r requirement.txt
```

### 3. Deploy the cluster (2 nodes)

**On the manager machine:**
```bash
docker swarm init --advertise-addr <MANAGER_IP>
```

**On the worker machine** (use the token printed by the previous command):
```bash
docker swarm join --token <TOKEN> <MANAGER_IP>:2377
```

**Deploy the stack from the manager:**
```bash
docker stack deploy -c docker-compose.yml hadoop-cassandra
docker service ls
```

Wait for all services to be healthy before proceeding.


### 4. Configure global variables

Edit `stream/global_vars.py` and set your paths and connection details:

```python
CYBER_PACKETS   = "/path/to/your/logs.csv"
KAFKA_BROKER    = "hadoop-master:9092"
KAFKA_TOPIC     = "threat_scan"
CASSANDRA_HOST  = "localhost"
HDFS_OUTPUT     = "hdfs://hadoop-master:9000/threat-detector/raw"
HBASE_HOST      = "localhost"
```

---

## Running the System

Start the components and send all `spark-submit` and Python commands from the manager node.

### Stream Pipeline (speed layer)

**Step 1: Launch the Spark Streaming consumer:**
```bash
spark-submit \
  --master yarn \
  --deploy-mode client \
  --py-files threat_detector.zip \
  stream/consumer_stream.py
```

**Step 2: Archive raw logs to HDFS:**
```bash
spark-submit \
  --master yarn \
  --deploy-mode client \
  stream/kafka_to_hdfs.py
```

**Step 3: Start the Kafka producer** (this begins replaying the dataset):
```bash
python stream/producer_stream.py
```

Starting the consumers before the producer makes sure no early messages are missed.

---

### Batch Analytics Pipeline (batch layer)

Run after enough data has been archived to HDFS.

```bash
# Top attacking IPs
spark-submit --master yarn batch/analysis1_top_ips.py

# Threat volume over time
spark-submit --master yarn batch/analysis2_threat_volume.py

# Attack pattern breakdown
spark-submit --master yarn batch/analysis3_attack_patterns.py

# Port scan analysis
spark-submit --master yarn batch/analysis4_port_scans.py

# Load results into HBase
python batch/hbase_loader.py
```

Checkpoints are tracked in `checkpoint_batch.json` and `checkpoint_ingest.json` to allow safe restarts without data loss.

---

### Dashboard (serving layer)

```bash
python dashboard/main.py
```
then serve the web app with python
Then open your browser at `http://localhost:<PORT chosen from the serve>`

The dashboard (`dashboard/dashboard.html`) provides:
- **Live alert feed**: IP, attack type, severity and detection time, streamed from Cassandra via Server-Sent Events
- **Summary counters**: total, critical, high and unique source IPs

---

## Performance test

| Parameter | Value |
|---|---|
| Cluster | Docker Swarm, 2 physical machines (1 manager, 1 worker) |
| Input rate | the csv lines published to Kafka by `producer_stream.py` |
| Dataset | Kaggle Cybersecurity Threat Detection Logs, replayed from CSV |
| Measured latency | Under 5 s |


---

## Data Flow Details

### Real-Time Path (speed layer)

1. `producer_stream.py` reads log rows from the CSV and publishes them to the `threat_scan` Kafka topic.
2. `consumer_stream.py` consumes the topic via Spark Structured Streaming, applies detection logic from `detection_functions.py`, and writes alerts to three Cassandra tables via `cassandra_write.py`.

### Batch Path (batch layer)

1. `kafka_to_hdfs.py` archives raw messages from Kafka to HDFS under the configured output path.
2. The four analysis scripts read from HDFS, compute aggregations with Spark, and produce result datasets.
3. `hbase_loader.py` loads those results into HBase for fast dashboard queries.

### Serving Path

`dashboard/main.py` reads live alerts from Cassandra and batch results from HBase, and pushes updates to the browser via Server-Sent Events (SSE).

---

## Cassandra Schema

```
Keyspace: threat_detector
│
├── threats_now       — live alerts (timestamp, source_ip, attack_type, severity, details)
├── threats_counters  — per-IP alert count and cumulative severity score
└── threats_metadata  — per-IP last seen timestamp and list of observed attack types
```

---

## Batch Analytics Descriptions

| Script | Output |
|--------|--------|
| `analysis1_top_ips.py` | Ranked list of source IPs by number of alerts generated |
| `analysis2_threat_volume.py` | Alert counts aggregated by time window (hourly / daily) |
| `analysis3_attack_patterns.py` | Distribution of attack types with trend over time |
| `analysis4_port_scans.py` | Destination port frequency; flags sequential scan behaviour |

---

## Limitations and future work

**Limitations**
- Logs are replayed from a CSV file; the pipeline was not tested on live network traffic.
- Detection is rule, regex and threshold based. It will miss obfuscated payloads and attacks outside the six modules.
- Detection accuracy (precision and recall) has not been measured.
- Per-IP scoring does not decay over time.

**Future work**
- Evaluate precision and recall per module on labeled data.
- Test with more worker nodes.
- Forward alerts to a SIEM or SOAR workflow, with automated response under human approval.
- Add LLM-assisted alert triage and enrichment.

## Dependencies

```
kafka-python==2.3.1
cassandra-driver==3.30.0
happybase
fastapi       
uvicorn       
```

> `happybase` is the Python client for Apache HBase (communicates via the Thrift gateway).
> Spark and Hadoop libraries are managed by the cluster; no local pip install required for those.

---

## License

This project is licensed under the terms of the [LICENSE](LICENSE) file.
