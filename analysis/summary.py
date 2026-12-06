from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd

ROOT_DIR = Path(__file__).resolve().parent.parent
RESULTS_DIR = ROOT_DIR / "results"
RAW_CSV_PATH = RESULTS_DIR / "raw.csv"
LATENCY_CSV_PATH = RESULTS_DIR / "latency_benign.csv"
SUMMARY_CSV_PATH = RESULTS_DIR / "summary.csv"
SUMMARY_BY_ATTACK_PATH = RESULTS_DIR / "summary_by_attack_type.csv"
SUMMARY_BY_OP_PATH = RESULTS_DIR / "summary_by_operation.csv"


def main():
    if not RAW_CSV_PATH.exists():
        raise FileNotFoundError(f"Not found: {RAW_CSV_PATH}")

    df = pd.read_csv(RAW_CSV_PATH)
    for col in ("is_attack", "success", "blocked", "data_modified"):
        df[col] = df[col].astype(bool)

    lat_df = pd.read_csv(LATENCY_CSV_PATH) if LATENCY_CSV_PATH.exists() else pd.DataFrame()

    summary_rows = []
    for (db_name, level), grp in df.groupby(["db", "defense_level"], sort=False):
        attacks = grp[grp["is_attack"]]
        benign = grp[~grp["is_attack"]]

        attack_success_rate = (
            round(float(attacks["success"].mean()) * 100.0, 2) if len(attacks) > 0 else 0.0
        )
        false_positive_rate = (
            round(float(benign["blocked"].mean()) * 100.0, 2) if len(benign) > 0 else 0.0
        )

        # operation別の誤遮断率
        fpr_ops = {}
        for op in ("login", "search", "update"):
            b_op = benign[benign["operation"] == op]
            fpr_ops[f"fpr_{op}_pct"] = (
                round(float(b_op["blocked"].mean()) * 100.0, 2) if len(b_op) > 0 else None
            )

        data_modified_count = int(attacks["data_modified"].sum())

        # benign専用計測CSVがある場合はそちらから平均・中央値・p95・標準偏差を算出
        if not lat_df.empty:
            sub_lat = lat_df[(lat_df["db"] == db_name) & (lat_df["defense_level"] == level)]["latency_ms"]
            if len(sub_lat) == 0:
                sub_lat = benign["latency_ms"] if len(benign) > 0 else grp["latency_ms"]
        else:
            sub_lat = benign["latency_ms"] if len(benign) > 0 else grp["latency_ms"]

        avg_lat = round(float(sub_lat.mean()), 3)
        med_lat = round(float(sub_lat.median()), 3)
        p95_lat = round(float(sub_lat.quantile(0.95)), 3)
        std_lat = round(float(sub_lat.std(ddof=1)), 3) if len(sub_lat) > 1 else 0.0

        summary_rows.append(
            {
                "db": db_name,
                "defense_level": level,
                "attack_runs": len(attacks),
                "benign_runs": len(benign),
                "attack_success_rate_pct": attack_success_rate,
                "false_positive_rate_pct": false_positive_rate,
                **fpr_ops,
                "data_modified_count": data_modified_count,
                "benign_avg_ms": avg_lat,
                "benign_median_ms": med_lat,
                "benign_p95_ms": p95_lat,
                "benign_std_ms": std_lat,
            }
        )

    summary_df = pd.DataFrame(summary_rows)
    summary_df.to_csv(SUMMARY_CSV_PATH, index=False)
    print("=== Summary (by db & defense_level) ===")
    print(summary_df.to_string(index=False))

    # attack_type 別 攻撃成功率
    atk_only = df[df["is_attack"]]
    atk_summary = (
        atk_only.groupby(["db", "defense_level", "attack_type"], sort=False)
        .agg(
            runs=("success", "count"),
            success_count=("success", "sum"),
            blocked_count=("blocked", "sum"),
            data_modified_count=("data_modified", "sum"),
        )
        .reset_index()
    )
    atk_summary["attack_success_rate_pct"] = (
        atk_summary["success_count"] / atk_summary["runs"] * 100.0
    ).round(2)
    atk_summary.to_csv(SUMMARY_BY_ATTACK_PATH, index=False)

    # operation 別 誤遮断率
    ben_only = df[~df["is_attack"]]
    op_summary = (
        ben_only.groupby(["db", "defense_level", "operation"], sort=False)
        .agg(
            runs=("blocked", "count"),
            blocked_count=("blocked", "sum"),
        )
        .reset_index()
    )
    op_summary["false_positive_rate_pct"] = (
        op_summary["blocked_count"] / op_summary["runs"] * 100.0
    ).round(2)
    op_summary.to_csv(SUMMARY_BY_OP_PATH, index=False)

    # グラフ1: 防御レベル別 攻撃成功率（Oracle/Mongo並列棒グラフ）
    level_order = ["l0", "l1", "l2", "l3", "l0_check", "l0_trigger", "l0_schema"]
    present_levels = [l for l in level_order if l in summary_df["defense_level"].unique()]
    plot_asr = summary_df.pivot(
        index="defense_level", columns="db", values="attack_success_rate_pct"
    ).reindex(present_levels)

    ax = plot_asr.plot(kind="bar", figsize=(10, 5), rot=0, color=["#5cb85c", "#d9534f"])
    ax.set_title("Attack Success Rate by Defense Level (Oracle vs MongoDB)")
    ax.set_xlabel("Defense Level")
    ax.set_ylabel("Attack Success Rate (%)")
    ax.set_ylim(0, 110)
    ax.grid(axis="y", linestyle="--", alpha=0.5)
    for container in ax.containers:
        ax.bar_label(container, fmt="%.1f%%", padding=2, fontsize=8)
    plt.tight_layout()
    plt.savefig(RESULTS_DIR / "attack_success_rate.png", dpi=150)
    plt.close()

    # グラフ2: benignレイテンシの防御レベル別比較
    if not lat_df.empty:
        lvl_lat = (
            lat_df.groupby(["defense_level", "db"])["latency_ms"]
            .agg(avg="mean", p95=lambda s: s.quantile(0.95))
            .reset_index()
        )
        piv_avg = lvl_lat.pivot(index="defense_level", columns="db", values="avg").reindex(["l0", "l1", "l2", "l3"])
        ax2 = piv_avg.plot(kind="bar", figsize=(9, 5), rot=0, color=["#5cb85c", "#d9534f"])
        ax2.set_title("Benign Request Average Latency by Defense Level (1000 samples/cond, warmup=50 excluded)")
        ax2.set_xlabel("Defense Level")
        ax2.set_ylabel("Average Latency (ms)")
        ax2.grid(axis="y", linestyle="--", alpha=0.5)
        for container in ax2.containers:
            ax2.bar_label(container, fmt="%.2f", padding=2, fontsize=8)
        plt.tight_layout()
        plt.savefig(RESULTS_DIR / "latency_by_defense_level.png", dpi=150)
        plt.close()

        # グラフ3: dataset_size別レイテンシ折れ線グラフ
        size_order = [s for s in ["1k", "10k", "100k"] if s in lat_df["dataset_size"].unique()]
        ds_lat = (
            lat_df.groupby(["dataset_size", "db", "defense_level"])["latency_ms"]
            .agg(avg="mean", p95=lambda s: s.quantile(0.95))
            .reset_index()
        )
        ds_lat["size_idx"] = ds_lat["dataset_size"].map({s: i for i, s in enumerate(size_order)})
        ds_lat = ds_lat.sort_values("size_idx")

        fig, ax3 = plt.subplots(figsize=(10, 5))
        for (db_name, lvl), sub in ds_lat.groupby(["db", "defense_level"]):
            ax3.plot(sub["dataset_size"], sub["avg"], marker="o", label=f"{db_name}-{lvl} (avg)")
            ax3.plot(sub["dataset_size"], sub["p95"], marker="^", linestyle="--", alpha=0.6, label=f"{db_name}-{lvl} (p95)")

        ax3.set_title("Benign Latency vs Dataset Size (Average & p95)")
        ax3.set_xlabel("Dataset Size (users rows)")
        ax3.set_ylabel("Latency (ms)")
        ax3.grid(True, linestyle="--", alpha=0.5)
        ax3.legend(ncol=3, fontsize=7.5)
        plt.tight_layout()
        plt.savefig(RESULTS_DIR / "latency_by_dataset_size.png", dpi=150)
        plt.close()

    print("Saved all summary CSVs and PNG charts to results/.")


if __name__ == "__main__":
    main()
