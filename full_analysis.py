import argparse
import re
from pathlib import Path

import matplotlib.pyplot as plt
import pandas as pd


SCRIPT_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = SCRIPT_DIR.parent if SCRIPT_DIR.name in {"src", "scripts"} else SCRIPT_DIR
RAW_DIR = PROJECT_ROOT / "data" / "raw"
RESULT_DIR = PROJECT_ROOT / "result" / "full"

SOURCE_URL = "https://github.com/logpai/loghub/tree/master/OpenStack"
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
UUID = re.compile(
    r"\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b",
    re.IGNORECASE,
)
HTTP = re.compile(
    r'^.*?"(?P<Method>[A-Z]+)\s+\S+\s+HTTP/[\d.]+"\s+'
    r"status:\s*(?P<Status>[1-5]\d{2})\s+len:\s*\d+\s+time:\s*[\d.]+\s*$"
)

PLACEHOLDERS = (
    (UUID, "<UUID>"),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), "<IP>"),
    (re.compile(r"""(?<!\S)/[^\s,)'"\]]+"""), "<PATH>"),
    (re.compile(r"\b(?:[0-9a-f]{32,64}|0x[0-9a-f]+)\b", re.I), "<ID>"),
    (re.compile(r"(?<![\w<>])-?\d+(?:\.\d+)?(?![\w<>])"), "<N>"),
)


def classify(message):
    access = HTTP.fullmatch(message)
    if access:
        return f"HTTP {access['Method']}", access["Status"]

    for pattern, value in PLACEHOLDERS:
        message = pattern.sub(value, message)

    return " ".join(message.split()) or pd.NA, None


def scan_log(path, scenario):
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


def load_inputs(folder):
    paths = [folder / filename for filename in FULL_FILES]
    missing_paths = [str(path) for path in paths if not path.is_file()]
    if missing_paths:
        raise FileNotFoundError("Missing log files:\n" + "\n".join(missing_paths))

    records = []
    checks = []
    for path in paths:
        file_records, summary = scan_log(path, FULL_FILES[path.name])
        records.extend(file_records)
        checks.append(summary)

    label_path = folder / "anomaly_labels.txt"
    label_info = "anomaly_labels.txt: not found"
    if label_path.is_file():
        label_text = label_path.read_text(encoding="utf-8-sig")
        instance_ids = {value.lower() for value in UUID.findall(label_text)}
        label_info = f"anomaly_labels.txt: {len(instance_ids)} distinct VM UUIDs"
        label_info += "\nScenario is assigned by source file."

    return pd.DataFrame.from_records(records), "Full OpenStack logs", checks, label_info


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

    classified = df["Content"].fillna("").map(classify)
    df[["EventTemplate", "HTTPStatus"]] = pd.DataFrame(
        classified.tolist(), index=df.index, columns=["EventTemplate", "HTTPStatus"]
    )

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

    event_counts = df["EventTemplate"].value_counts()
    print(event_counts.head(5))

    RESULT_DIR.mkdir(parents=True, exist_ok=True)
    if not event_counts.empty:
        chart_counts = event_counts.head(5).sort_values()
        chart_counts.index = [
            event if len(event) <= 58 else event[:55] + "..."
            for event in chart_counts.index
        ]
        ax = chart_counts.plot.barh(figsize=(10, 4))
        ax.set_title("OpenStack Full: Top 5 Event Types")
        ax.set_xlabel("Log count")
        ax.set_ylabel("EventTemplate")

        fig = ax.get_figure()
        fig.tight_layout()
        fig.savefig(RESULT_DIR / "task2_event_frequency.png", dpi=150)
        plt.close(fig)

    get_logs = df.loc[df["EventTemplate"].eq("HTTP GET")]
    print(get_logs["Component"].value_counts())

    minute_fig, minute_axes = plt.subplots(len(FULL_FILES), 1, figsize=(10, 10))
    burst_fig, burst_axes = plt.subplots(len(FULL_FILES), 1, figsize=(10, 10))

    for filename, minute_ax, burst_ax in zip(FULL_FILES, minute_axes, burst_axes):
        timestamps = df.loc[df["SourceFile"].eq(filename), "Timestamp"].dropna()
        logs_per_minute = timestamps.dt.floor("min").value_counts().sort_index()
        if not logs_per_minute.empty:
            logs_per_minute = logs_per_minute.asfreq("min", fill_value=0)

        print(f"\n{filename}")
        print(logs_per_minute)

        minute_ax.set(title=f"{filename}: Logs per Minute", xlabel="Time", ylabel="Log count")
        burst_ax.set(
            title=f"{filename}: Suspected Activity Bursts",
            xlabel="Time",
            ylabel="Log count",
        )

        baseline = logs_per_minute.iloc[1:-1]
        if not logs_per_minute.empty:
            minute_ax.plot(logs_per_minute.index, logs_per_minute.values, linewidth=1)
            burst_ax.plot(
                logs_per_minute.index, logs_per_minute.values,
                linewidth=1, label="Logs per minute",
            )

        if not baseline.empty:
            q1, q3 = baseline.quantile([0.25, 0.75])
            threshold = q3 + 1.5 * (q3 - q1)
            flagged = baseline[baseline > threshold]
            print(f"Threshold: {threshold:.3f} logs/min")
            print(flagged)

            burst_ax.axhline(
                threshold, color="gray", linestyle="--", label="IQR threshold"
            )
            if not flagged.empty:
                burst_ax.scatter(
                    flagged.index, flagged.values, color="red",
                    zorder=3, label="Flagged minute",
                )
            burst_ax.legend()

    minute_fig.tight_layout()
    minute_fig.savefig(RESULT_DIR / "task2_logs_per_minute.png", dpi=150)
    plt.close(minute_fig)

    burst_fig.tight_layout()
    burst_fig.savefig(RESULT_DIR / "task3_anomaly_timeline.png", dpi=150)
    plt.close(burst_fig)

    component_counts = df["Component"].value_counts()
    print(component_counts.head(3))

    get_normal1 = get_logs.loc[
        get_logs["SourceFile"].eq("openstack_normal1.log"), ["Timestamp", "HTTPStatus"]
    ].copy()
    get_normal1["Minute"] = get_normal1["Timestamp"].dt.floor("min")
    minutes = pd.to_datetime(["2017-05-16 00:08", "2017-05-16 00:09"]).rename("Minute")
    selected = get_normal1.loc[get_normal1["Minute"].isin(minutes)]
    status_counts = (
        selected.groupby(["HTTPStatus", "Minute"]).size().unstack(fill_value=0)
        .reindex(columns=minutes, fill_value=0)
    )
    print(status_counts)

    normal1 = df.loc[df["SourceFile"].eq("openstack_normal1.log")].copy()
    normal1["RequestID"] = normal1["ADDR"].str.extract(
        r"\b(req-" + UUID.pattern.removeprefix(r"\b") + r")",
        expand=False,
    )

    request_ids = normal1.loc[normal1["LineId"].eq(1336), "RequestID"].dropna()
    if not request_ids.empty:
        request_logs = normal1.loc[
            normal1["RequestID"].eq(request_ids.iloc[0])
        ].sort_values("Timestamp")
        print(request_logs[["LineId", "Timestamp", "Component", "EventTemplate", "Content"]])

    return "\n".join(report) + "\n"


def main():
    parser = argparse.ArgumentParser(description="OpenStack full dataset profile")
    parser.add_argument("--full", type=Path, default=RAW_DIR)
    args = parser.parse_args()

    try:
        df, scope, raw_checks, label_info = load_inputs(args.full)
        report = build_profile(df, scope, raw_checks, label_info)
        report_path = RESULT_DIR / "task1_full_profile.txt"
        report_path.write_text(report, encoding="utf-8")
        print(f"\n{report}\nSaved: {report_path}")
    except (OSError, ValueError) as exc:
        parser.exit(1, f"Error: {exc}\n")


if __name__ == "__main__":
    main()