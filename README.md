# operating_systems_finalproject_group5

##  [test](https://harrisonchen853-dotcom.github.io/-harrisonchen853-dotcom-.github.io-operating_systems_finalproject_group5/outputs/report(2).html)

# Operating Systems Final Project: System Log Analysis (Topic 1)

## Topic, Learning objectives, Members, Navigation

### Topic
**Topic 1: System Log Analysis (OpenStack Log Analytics)**  
This project analyzes 2,000 structured system log records from the Loghub OpenStack dataset. It focuses on identifying system activity patterns, subsystem component hotspots, dominant message event templates, abnormal state race conditions, and mapping empirical log data to core Operating System theoretical principles.

### Learning objectives
1. **Dataset Exploration & Preprocessing**: Parse raw and structured log lines into 11 clean attributes with zero missing data values.
2. **System Activity Profiling**: Quantify log severity distributions and identify dominant subsystem drivers (`nova.osapi_compute.wsgi.server`, `nova.virt.libvirt.imagecache`).
3. **Anomaly & Race Condition Investigation**: Establish heuristic severity/frequency filters to detect critical section state concurrency issues during `sync_power_state`.
4. **OS Theory Bridging**: Connect empirical observations to OS mechanisms, including REST API socket polling, hypervisor memory/image caching, and asynchronous task state locks.

### Members
- 1141610
- 1140324
- 1140347
- 1140350
- 1140353
- 1140354

### Navigation
- [1. Dataset Exploration & Preprocessing](#1-dataset-exploration--preprocessing)
- [2. System Activity Analysis & Hotspot Profiling](#2-system-activity-analysis--hotspot-profiling)
- [3. Abnormal Event Investigation & Race Conditions](#3-abnormal-event-investigation--race-conditions)
- [4. OS Theory Interpretation & Limitations](#4-os-theory-interpretation--limitations)
- ---

## 1. Dataset Exploration & Preprocessing

- **Dataset Source**: Loghub OpenStack Log Dataset (2,000 structured records).
- **Attribute Schema (11 Columns)**:
  - `Record_ID`, `Timestamp`, `Log_Level`, `Component_Name`, `Process_ID`, `Thread_ID`, `Event_ID`, `Content_Template`, `HTTP_Status`, `Execution_Time_Sec`, `Raw_Message`.
- **Data Quality Assessment**: 100% attribute completeness with zero missing or NaN values across all 2,000 rows.
---

## 2. System Activity Analysis & Hotspot Profiling

- **Log Severity Breakdown**:
  - `INFO`: 1,969 logs (98.45%)
  - `WARNING`: 31 logs (1.55%)
- **Top Active Subsystem Components**:
  1. `nova.osapi_compute.wsgi.server`: 809 logs (40.45%) — API server request handling.
  2. `nova.virt.libvirt.imagecache`: 336 logs (16.80%) — Image cache lifecycle.
  3. `nova.compute.manager`: 262 logs (13.10%) — VM instance management.
  4. `nova.metadata.wsgi.server`: 208 logs (10.40%) — Metadata service REST API.
  5. `nova.compute.claims`: 168 logs (8.40%) — CPU/Memory resource claims.
- **Dominant Event Template**:
  - Event ID `E25` (HTTP GET requests): 931 total occurrences (46.55% of all system activity), driven primarily by status polling.
---

## 3. Abnormal Event Investigation & Race Conditions

- **Heuristic Anomaly Criteria**:
  1. Severity Filtering (`Log_Level == WARNING`: 31 records).
  2. Low-Frequency Templates (Frequency < 1.5%: `E22`, `E36`, `E42`).
  3. Critical Section Concurrency State Skips.
- **Case Study Diagnosis**:
  - `nova.compute.manager`: *During sync_power_state the instance has a pending task (spawning). Skip.*
  - **Root Cause**: Concurrency race condition between background audit threads and asynchronous VM spawning tasks, handled safely via state machine locks.
- **Evaluation Architecture**:
  - $\text{Precision} = \frac{\text{TP}}{\text{TP} + \text{FP}}$, $\text{Recall} = \frac{\text{TP}}{\text{TP} + \text{FN}}$ for anomaly injection evaluation.
---

## 4. OS Theory Interpretation & Limitations

- **OS Theoretical Connections**:
  1. **Client-Server Microservices & API Polling**: High GET request volume (`E25`, 46.55%) reflects REST API socket polling, creating User/Kernel space context switching and socket I/O overhead.
  2. **Hypervisor Memory & Image Caching**: High imagecache activity (16.8%) illustrates hypervisor page caching and pre-allocated CPU/Memory quota management.
  3. **Asynchronous Task Schedulers & Mutual Exclusion**: Graceful `sync_power_state` skipping demonstrates OS mutex locks preventing race conditions and deadlocks.
- **Data Limitations & Uncertainties**:
  1. Lack of physical hardware metrics (CPU load %, RAM swap rate, Disk Latency).
  2. Inability to detect unrecorded silent kernel panics or driver deadlocks.
---

## 5. Code & Reproducibility

- **Executable Python Script**: `openstack_log_analysis.py`
- **Generated Visualizations**: `openstack_activity_analysis.png`
- **Jupyter Notebook**: `openstack_log_analysis.ipynb`
- **Dependencies**: Python 3.10+, pandas, matplotlib, seaborn.
---

## Resource library
- Loghub OpenStack Dataset
- OpenStack Infrastructure Documentation
- Python Data Analysis Code (`openstack_log_analysis.py`)
- System Activity Visualizations (`openstack_activity_analysis.png`)
- Technical Markdown Report (`openstack-log-analysis-report.md`)
- [4. OS Theory Interpretation & Limitations](#4-os-theory-interpretation--limitations)
- [5. Code & Reproducibility](#5-code--reproducibility)
