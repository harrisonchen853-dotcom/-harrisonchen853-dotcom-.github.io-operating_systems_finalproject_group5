# Operating Systems Final Project — Group 5 (Project Hub)

> **Topic 1: Experimental Analysis of OpenStack System Logs**  
> **Course:** EEB310 Operating Systems, Yuan Ze University  
> **Dataset:** Loghub OpenStack Full Archive (`207,820` records across 2 normal runs & 1 fault-injection run)

Welcome to the **Group 5 Project Hub**. Use the links below to jump directly to our full online technical report, generated visualizations, summary tables, analysis scripts, and reproduction guide.

---

## Quick Access Lobby (Report & Artifacts)

### 1. Technical Report & Entry Points
| File | Description |
| :--- | :--- |
| **[Final Technical Report (`outputs/report(2).html`)](https://harrisonchen853-dotcom.github.io/-harrisonchen853-dotcom-.github.io-operating_systems_finalproject_group5/outputs/report(2).html)** | Complete 7-section English technical report (Introduction, Dataset, Methodology, Results, Discussion, Conclusion, References & Reproducibility) |
| **[Run Metadata (`outputs/run_metadata.json`)](./outputs/run_metadata.json)** | Archive SHA-256 hash, pinned software versions, calibrated thresholds, and evaluation metrics |

### 2. Report Figures (`outputs/`)
| Figure | File Link | What It Shows |
| :---: | :--- | :--- |
| **Figure 1** | [`01_levels.png`](./outputs/01_levels.png) | Log severity composition across `normal1`, `normal2`, and `abnormal` |
| **Figure 2** | [`02_components.png`](./outputs/02_components.png) | Normalized service component percentage comparison |
| **Figure 3** | [`04_templates.png`](./outputs/04_templates.png) | Heuristic message-template rank-frequency curves (log scale) |
| **Figure 4** | [`03_activity.png`](./outputs/03_activity.png) | Event activity over relative time (5-minute clock bins) |
| **Figure 5** | [`05_bursts.png`](./outputs/05_bursts.png) | Suspected activity bursts vs. `normal1` baseline threshold (`712.5 events / 5 min`) |
| **Figure 6** | [`06_rare.png`](./outputs/06_rare.png) | Rare-message fraction over time across all three scenarios |
| **Figure 7** | [`07_vm_confusion.png`](./outputs/07_vm_confusion.png) | VM-level exploratory confusion matrix (`198` explicit VMs in `abnormal`) |

### 3. Exported Summary Data Tables (`outputs/`)
| File Link | Contents |
| :--- | :--- |
| [`dataset_profile.csv`](./outputs/dataset_profile.csv) | Record counts, start/end timestamps, durations, templates, and explicit VM counts per file |
| [`level_counts.csv`](./outputs/level_counts.csv) | Severity level counts (`CRITICAL`, `ERROR`, `INFO`, `WARNING`) per file |
| [`component_percent.csv`](./outputs/component_percent.csv) | Normalized percentage share of each OpenStack Nova service component |
| [`template_counts.csv`](./outputs/template_counts.csv) | Generalized message-template frequencies across scenarios |
| [`time_windows.csv`](./outputs/time_windows.csv) | 5-minute window event counts, burst flags, and rare-message fractions |
| [`vm_evaluation.csv`](./outputs/vm_evaluation.csv) | Per-VM event counts, rare-template fractions, predictions, and ground-truth labels |
| [`labelled_vm_examples.csv`](./outputs/labelled_vm_examples.csv) | Anonymized generalized event examples for the 4 labelled anomalous VMs |

### 4. Analysis Scripts & Environment
| File Link | Purpose |
| :--- | :--- |
| [`requirements.txt`](./requirements.txt) | Pinned Python package versions (`pandas==2.2.3`, `numpy==2.3.5`, `matplotlib==3.10.8`) |
| [`full_analysis.py`](./full_analysis.py) | Full OpenStack dataset profiling, template classification, and timeline plotting |
| [`figure_generate.py`](./figure_generate.py) | Standalone severity distribution plotting script for full OpenStack logs |
| [`2k_analysis.py`](./2k_analysis.py) | Early exploratory profiling script for the 2,000-line structured sample |

---

## Executive Summary of Findings

* **Total Parsed Records:** `207,820` (`normal1`: 52,312; `normal2`: 137,074; `abnormal`: 18,434) with `0` unparsed lines and `8` retained empty messages.
* **Severity vs. Failure:** All **194 `ERROR`** and **2 `CRITICAL`** logs appear in the normal datasets, whereas `openstack_abnormal.log` records **0 `ERROR`** entries—proving log severity cannot serve directly as a VM failure label.
* **Burst & Rare-Event Detection:** Calibrated strictly on `normal1` (`712.5 events / 5 min` burst threshold; `0.10` VM rare-template threshold), our exploratory evaluation over 198 explicit VMs in `abnormal` produced **TP = 0, FP = 0, FN = 4, TN = 194** (`Recall = 0.0`, `Precision = Undefined`). This shows that injected VM faults can consist entirely of common operational messages rather than rare error strings.

---

## How to Reproduce

Tested with **Python 3.12.14** (`pandas==2.2.3`, `numpy==2.3.5`, `matplotlib==3.10.8`).

1. **Clone the repository and install dependencies:**
   ```bash
   git clone [https://github.com/harrisonchen853-dotcom/operating_systems_finalproject_group5.git](https://github.com/harrisonchen853-dotcom/operating_systems_finalproject_group5.git)
   cd operating_systems_finalproject_group5
   pip install -r requirements.txt
   ```
2. **Download the official OpenStack dataset (raw logs are not redistributed in this repository):**
   * Download `OpenStack_v1.tar.gz` from [Zenodo (Record 8196385)](https://zenodo.org/records/8196385) or the [Loghub OpenStack page](https://github.com/logpai/loghub/tree/master/OpenStack).
   * Verify archive integrity (SHA-256):  
     `87c98c5ed03262e05cdb7a6f3717033df76d88fda0f7d2db23bd9fa4200f1879`
   * Place the downloaded archive (or extracted `openstack_normal1.log`, `openstack_normal2.log`, `openstack_abnormal.log`, and `anomaly_labels.txt`) inside `data/raw/`.
3. **Run the scripts:**
   ```bash
   python full_analysis.py --full data/raw
   python figure_generate.py --full data/raw
   ```
4. **View the report:** Open [`outputs/report.html`](./outputs/report.html) in any web browser.

---

## Team Members & Individual Contributions

> Please ensure every team member fills in their verified individual contributions before final submission.

| Student ID | Role & Specific Contributions |
| :--- | :--- |
| **1141610** | *(Fill in specific tasks: e.g., Dataset acquisition, log parsing pipeline, baseline profiling)* |
| **1140324** | *Built a root-level index.html redirect to seamlessly link the GitHub Pages homepage to outputs/report.html while preserving the original folder structure so all seven analytical figures and reports render properly. Resolved syntax rendering defects and reproducibility gaps, and coordinated final wrap-up responsibilities to ensure complete, consistent deliverables.* |
| **1140347** | *Finalized the 7-section English technical report webpage (`outputs/report.html`) with responsive layout and navigation; added the Section 4.5 event-sequence case study for the 4 labelled anomalous VMs (`labelled_vm_examples.csv`) to explain FN = 4; restructured `README.md` into the GitHub Project Hub and aligned all metrics with the 207,820-record full dataset; created `requirements.txt` with pinned dependency versions; configured live GitHub Pages/artifact links and handled Git merge integration.* |
| **1140350** | *Create a GitHub Pages site and add each member as a collaborator on GitHub. Perform a preliminary analysis of the data and convert it into Markdown format in the README.md file. Coordinate the work progress of each team member and provide suggestions. Ask the teacher about what format we need for the final project, and bring my laptop every week so teacher can check our weekly work. Present the 'Results' section in the final presentation.* |
| **1140353** | *Authored and added the "What We Should Learn" section; refined the content and formatting of report.html; updated and adjusted the content of index.html; and coordinated final wrap-up tasks to ensure smooth project completion.* |
| **1140354** | *(Fill in specific tasks: e.g., Final 7-section `report.html` integration, GitHub Hub `README.md`, `requirements.txt`, reproducibility verification)* |

---

## References

1. LogPAI, *Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics*, https://github.com/logpai/loghub
2. LogPAI, *OpenStack Dataset Documentation*, https://github.com/logpai/loghub/tree/master/OpenStack (Zenodo: https://zenodo.org/records/8196385)
3. J. Zhu et al., *"Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics,"* IEEE ISSRE, 2023.
4. M. Du et al., *"DeepLog: Anomaly Detection and Diagnosis from System Logs through Deep Learning,"* ACM CCS, 2017.
5. A. Silberschatz, P. B. Galvin, and G. Gagne, *Operating System Concepts*, 10th ed., Wiley, 2018.
