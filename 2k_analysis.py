import argparse
import re
from pathlib import Path

import matplotlib.pyplot as plt
import pandas as pd


SCRIPT_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = SCRIPT_DIR.parent if SCRIPT_DIR.name in {"src", "scripts"} else SCRIPT_DIR
RAW_DIR = PROJECT_ROOT / "data" / "raw"
RESULT_DIR = PROJECT_ROOT / "result"

SOURCE_URL = "https://github.com/logpai/loghub/tree/master/OpenStack"
SAMPLE_CSV = RAW_DIR / "OpenStack_2k.log_structured.csv"
FULL_FILES = {
    "openstack_normal1.log": "normal",
    "openstack_normal2.log": "normal",
    "openstack_abnormal.log": "fault_injection",
}

LOG_HEADER = re.compile(
    r"^(?:(?P<Logrecord>\S+)\s+)?(?P<Date>\d{4}-\d{2}-\d{2})\s+"
    r"(?P<Time>\d{2}:\d{2}:\d{2}(?:[.,]\d+)?)\s+"
    r"(?P<Pid>\d+|-)\s+(?P<Level>[A-Z]+)\s+(?P<Component>\S+)"
    r"(?:\s+\[(?P<ADDR>[^\]]*)\])?(?:\s+(?P<Content>.*))?$"
)
UUID = re.compile(r"\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b", re.IGNORECASE)


def scan_log(path, scenario, *, collect_records=False):
    records = []
    total_lines = 0
    matched_lines = 0
    failed_examples = []

    with path.open(encoding="utf-8-sig") as file:
        for total_lines, line in enumerate(file, start=1):
            line = line.rstrip("\r\n")
            match = LOG_HEADER.fullmatch(line)

            if match is None:
                if len(failed_examples) < 5:
                    failed_examples.append(total_lines)
                continue

            matched_lines += 1
            if matched_lines <= 2:
                print(f"{path.name}:{total_lines}  {line[:260]}")

            if collect_records:
                records.append({
                    "SourceFile": path.name,
                    "LineId": total_lines,
                    "Scenario": scenario,
                    **match.groupdict(),
                })

    summary = (
        f"{path.name} ({scenario}) | Raw lines: {total_lines:,} | "
        f"Matched: {matched_lines:,} | Unmatched: {total_lines - matched_lines:,}"
    )
    if failed_examples:
        summary += f" | First unmatched line numbers: {failed_examples}"

    return records, summary


def load_inputs(args):
    if args.full is not None:
        paths = [args.full / filename for filename in FULL_FILES]
        missing_paths = [str(path) for path in paths if not path.is_file()]
        if missing_paths:
            raise FileNotFoundError("Missing log files:\n" + "\n".join(missing_paths))

        records = []
        checks = []
        for path in paths:
            file_records, summary = scan_log(path, FULL_FILES[path.name], collect_records=True)
            records.extend(file_records)
            checks.append(summary)

        label_path = args.full / "anomaly_labels.txt"
        label_info = "anomaly_labels.txt: not found"
        if label_path.is_file():
            label_text = label_path.read_text(encoding="utf-8-sig")
            instance_ids = {value.lower() for value in UUID.findall(label_text)}
            label_info = f"anomaly_labels.txt: {len(instance_ids)} distinct VM UUIDs"
            label_info += "\nScenario is assigned by source file."

        return pd.DataFrame.from_records(records), "Full OpenStack logs", checks, label_info

    csv_path = args.csv or SAMPLE_CSV
    df = pd.read_csv(csv_path, encoding="utf-8-sig", dtype="string", keep_default_na=False)
    raw_path = args.raw

    if raw_path is None and csv_path.name.endswith(".log_structured.csv"):
        candidate = csv_path.with_name(csv_path.name.removesuffix("_structured.csv"))
        if candidate.is_file():
            raw_path = candidate

    checks = ["Raw log not found. Use --raw to specify its path."]
    if raw_path is not None:
        _, summary = scan_log(raw_path, "CSV sample")
        checks = [summary]

    label_names = {"label", "anomalylabel", "isanomaly", "groundtruth"}
    label_columns = [
        name for name in df.columns
        if re.sub(r"[^a-z]", "", name.lower()) in label_names
    ]
    label_info = "Candidate label columns: " + (", ".join(label_columns) or "none")
    return df, csv_path.name, checks, label_info


def build_profile(df, scope, raw_checks, label_info):
    if df.empty:
        raise ValueError("No log records to analyze.")
    if not {"Date", "Time"}.issubset(df.columns):
        raise ValueError("The input must contain Date and Time columns.")

    input_columns = list(df.columns)
    missing_values = {"", "-", "null", "nan", "none", "<na>"}
    for column in df.select_dtypes(include=["string", "object"]).columns:
        values = df[column].astype("string")
        df[column] = values.mask(values.str.strip().str.lower().isin(missing_values))

    timestamp_text = df["Date"].str.strip() + " " + df["Time"].str.strip()
    timestamp_text = timestamp_text.str.replace(",", ".", regex=False)
    df["Timestamp"] = pd.to_datetime(timestamp_text, format="mixed", errors="coerce")

    missing_time = int(timestamp_text.isna().sum())
    invalid_time = int(df["Timestamp"].isna().sum()) - missing_time
    missing = df[input_columns].isna().sum()
    missing_table = pd.DataFrame({
        "Missing": missing,
        "Missing %": (100 * missing / len(df)).round(2),
    })

    report = [
        "===== Dataset Profile =====",
        f"Source: {SOURCE_URL}",
        f"Scope: {scope}",
        f"Total Records: {len(df):,}",
        f"Total Columns (before Timestamp): {len(input_columns)}",
        "Columns: " + ", ".join(input_columns),
        "",
        "===== Raw Log Inspection =====",
        *raw_checks,
        "",
        "===== Sampling Period =====",
        f"Valid Timestamp: {df['Timestamp'].notna().sum():,}",
        f"Missing Date/Time: {missing_time:,}",
        f"Invalid Timestamp: {invalid_time:,}",
    ]

    if df["Timestamp"].notna().any():
        start = df["Timestamp"].min()
        end = df["Timestamp"].max()
        report.extend([
            f"Start: {start}",
            f"End: {end}",
            f"Duration: {end - start}",
            f"Number of Observed Dates: {df['Timestamp'].dt.normalize().nunique()}",
        ])

    report.extend([
        "",
        "===== Missing Values =====",
        missing_table.to_string(),
        "",
        "===== Process, Service and Events =====",
    ])
    for field in ("Pid", "Component", "EventId", "EventTemplate"):
        result = f"{df[field].nunique():,}" if field in df else "not provided"
        report.append(f"Unique {field}: {result}")

    if "Scenario" in df:
        report.append("Records by Scenario:\n" + df["Scenario"].value_counts().to_string())

    grouping = [field for field in ("SourceFile", "Component", "Level") if field in df]
    examples = df.drop_duplicates(subset=grouping) if grouping else df
    if "SourceFile" in df:
        examples = examples.groupby("SourceFile", sort=False).head(3)

    example_columns = [
        field for field in (
            "SourceFile", "LineId", "Timestamp", "Pid", "Level",
            "Component", "Scenario", "EventId", "EventTemplate",
        )
        if field in df
    ]
    report.extend([
        label_info,
        "",
        "===== Representative Records =====",
        examples.head(10)[example_columns].to_string(index=False, max_colwidth=90),
    ])

    event_counts = df.groupby("EventId").size().sort_values(ascending=False)
    print(event_counts.head(5))

    ax = event_counts.head(5).sort_values().plot.barh(figsize=(7, 4))
    ax.set_title("OpenStack 2k: Top 5 Event Types")
    ax.set_xlabel("Log count")
    ax.set_ylabel("EventId")

    RESULT_DIR.mkdir(parents=True, exist_ok=True)
    fig = ax.get_figure()
    fig.tight_layout()
    fig.savefig(RESULT_DIR / "task2_event_frequency.png", dpi=150)
    plt.close(fig)

    e25_logs = df.loc[df["EventId"] == "E25"]
    print(e25_logs["Component"].value_counts())

    logs_per_minute = df.groupby(
    pd.Grouper(key="Timestamp", freq="1min")
    ).size()

    print(logs_per_minute)
    ax = logs_per_minute.plot(marker="o", figsize=(9, 4))
    ax.set_title("OpenStack 2k: Logs per Minute")
    ax.set_xlabel("Time")
    ax.set_ylabel("Log count")

    # 排除樣本首尾的時間窗，用中間的分鐘計算門檻
    baseline = logs_per_minute.iloc[1:-1]
    q1 = baseline.quantile(0.25)
    q3 = baseline.quantile(0.75)
    threshold = q3 + 1.5 * (q3 - q1)

    flagged = baseline[baseline > threshold]
    print(f"Threshold: {threshold:.0f} logs/min")
    print(flagged)

    ax = logs_per_minute.plot(marker="o", figsize=(9, 4), label="Logs per minute")
    ax.axhline(threshold, color="gray", linestyle="--", label="IQR threshold")
    ax.scatter(flagged.index, flagged.values, color="red", zorder=3, label="Flagged minute")
    ax.set_title("OpenStack 2k: Suspected Activity Bursts")
    ax.set_xlabel("Time")
    ax.set_ylabel("Log count")
    ax.legend()

    RESULT_DIR.mkdir(parents=True, exist_ok=True)
    fig = ax.get_figure()
    fig.tight_layout()
    fig.savefig(RESULT_DIR / "task3_anomaly_timeline.png", dpi=150)
    plt.close(fig)

    RESULT_DIR.mkdir(parents=True, exist_ok=True)
    fig = ax.get_figure()
    fig.tight_layout()
    fig.savefig(RESULT_DIR / "task2_logs_per_minute.png", dpi=150)
    plt.close(fig)

    component_counts = df["Component"].value_counts()
    print(component_counts.head(3))

    e25 = df.loc[df["EventId"].eq("E25"), ["Timestamp", "Content"]].copy()
    e25["Minute"] = e25["Timestamp"].dt.floor("min")
    e25["HTTPStatus"] = (
    e25["Content"]
    .str.extract(r'"\s+status:\s*([1-5]\d{2})\b', expand=False)
    .fillna("Unknown")
    )

    minutes = pd.to_datetime(["2017-05-16 00:08", "2017-05-16 00:09"])
    selected = e25.loc[e25["Minute"].isin(minutes)]
    status_counts = selected.groupby(["HTTPStatus", "Minute"]).size().unstack(fill_value=0)
    print(status_counts)

    df["RequestID"] = df["ADDR"].str.extract(
    r"\b(req-[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12})\b",
    expand=False,
    )

    request_id = df.loc[df["LineId"].astype(str).eq("1336"), "RequestID"].iloc[0]
    request_logs = df.loc[df["RequestID"].eq(request_id)].sort_values("Timestamp")
    print(request_logs[["LineId", "Timestamp", "Component", "EventId", "Content"]])

    return "\n".join(report) + "\n"


def main():
    parser = argparse.ArgumentParser(description="OpenStack Task 1 dataset profile")
    inputs = parser.add_mutually_exclusive_group()
    inputs.add_argument("--csv", type=Path)
    inputs.add_argument("--full", type=Path)
    parser.add_argument("--raw", type=Path)
    args = parser.parse_args()

    if args.full is not None and args.raw is not None:
        parser.error("--raw can only be used in CSV mode.")

    try:
        df, scope, raw_checks, label_info = load_inputs(args)
        report = build_profile(df, scope, raw_checks, label_info)
        RESULT_DIR.mkdir(parents=True, exist_ok=True)

        mode = "full" if args.full is not None else "sample"
        report_path = RESULT_DIR / f"task1_{mode}_profile.txt"
        report_path.write_text(report, encoding="utf-8")
        print(f"\n{report}\nSaved: {report_path}")
    except (OSError, ValueError) as exc:
        parser.exit(1, f"Error: {exc}\n")


if __name__ == "__main__":
    main()