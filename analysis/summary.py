import math
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd
from scipy import stats

ROOT_DIR = Path(__file__).resolve().parent.parent
RESULTS_DIR = ROOT_DIR / "results"
RAW_CSV_PATH = RESULTS_DIR / "raw.csv"
LATENCY_CSV_PATH = RESULTS_DIR / "latency_benign.csv"
SUMMARY_CSV_PATH = RESULTS_DIR / "summary.csv"
SUMMARY_BY_ATTACK_PATH = RESULTS_DIR / "summary_by_attack_type.csv"
SUMMARY_BY_OP_PATH = RESULTS_DIR / "summary_by_operation.csv"
INTEGRITY_OVERHEAD_PATH = RESULTS_DIR / "summary_integrity_overhead.csv"


def calc_ci95(series: pd.Series) -> tuple[float, float]:
    n = len(series)
    if n < 2:
        val = float(series.mean()) if n == 1 else 0.0
        return round(val, 3), round(val, 3)
    mean = float(series.mean())
    sem = float(stats.sem(series))
    if sem == 0.0 or math.isnan(sem):
        return round(mean, 3), round(mean, 3)
    low, high = stats.t.interval(0.95, df=n - 1, loc=mean, scale=sem)
    return round(float(low), 3), round(float(high), 3)


def main():
    if not RAW_CSV_PATH.exists():
        raise FileNotFoundError(f"Not found: {RAW_CSV_PATH}")

    df = pd.read_csv(RAW_CSV_PATH)
    for col in (
        "is_attack",
        "success",
        "blocked",
        "data_modified",
        "password_leaked",
        "role_tampered",
        "other_table_read",
    ):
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

        fpr_ops = {}
        for op in ("login", "search", "update"):
            b_op = benign[benign["operation"] == op]
            fpr_ops[f"fpr_{op}_pct"] = (
                round(float(b_op["blocked"].mean()) * 100.0, 2) if len(b_op) > 0 else None
            )

        sub_lat = (
            lat_df[(lat_df["db"] == db_name) & (lat_df["defense_level"] == level)]["latency_ms"]
            if not lat_df.empty
            else benign["latency_ms"]
        )
        l0_lat = (
            lat_df[(lat_df["db"] == db_name) & (lat_df["defense_level"] == "l0")]["latency_ms"]
            if not lat_df.empty
            else pd.Series(dtype=float)
        )

        avg_lat = round(float(sub_lat.mean()), 3)
        med_lat = round(float(sub_lat.median()), 3)
        p95_lat = round(float(sub_lat.quantile(0.95)), 3)
        std_lat = round(float(sub_lat.std(ddof=1)), 3) if len(sub_lat) > 1 else 0.0
        ci_low, ci_high = calc_ci95(sub_lat)

        if level == "l0" or len(l0_lat) == 0 or len(sub_lat) == 0:
            p_val_str = None
        else:
            _, p_val = stats.mannwhitneyu(l0_lat, sub_lat, alternative="two-sided")
            p_val_str = f"{p_val:.3e}"

        summary_rows.append(
            {
                "db": db_name,
                "defense_level": level,
                "attack_runs": len(attacks),
                "benign_runs": len(benign),
                "attack_success_rate_pct": attack_success_rate,
                "false_positive_rate_pct": false_positive_rate,
                **fpr_ops,
                "data_modified_count": int(attacks["data_modified"].sum()),
                "password_leaked_count": int(attacks["password_leaked"].sum()),
                "role_tampered_count": int(attacks["role_tampered"].sum()),
                "other_table_read_count": int(attacks["other_table_read"].sum()),
                "benign_avg_ms": avg_lat,
                "benign_median_ms": med_lat,
                "benign_p95_ms": p95_lat,
                "benign_std_ms": std_lat,
                "ci95_low_ms": ci_low,
                "ci95_high_ms": ci_high,
                "p_value_vs_l0": p_val_str,
            }
        )

    summary_df = pd.DataFrame(summary_rows)
    summary_df.to_csv(SUMMARY_CSV_PATH, index=False)
    print("=== Summary (by db & defense_level) ===")
    print(summary_df.to_string(index=False))

    # Integrity layer update overhead comparison (Oracle: l0 vs l0_check vs l0_trigger, Mongo: l0 vs l0_schema)
    if not lat_df.empty:
        upd_lat = lat_df[lat_df["operation"] == "update"]
        ov_rows = []
        for db_name, lvls in [
            ("oracle", ["l0", "l0_check", "l0_trigger"]),
            ("mongo", ["l0", "l0_schema"]),
        ]:
            base_s = upd_lat[(upd_lat["db"] == db_name) & (upd_lat["defense_level"] == "l0")]["latency_ms"]
            chk_s = upd_lat[(upd_lat["db"] == db_name) & (upd_lat["defense_level"] == "l0_check")]["latency_ms"]
            for lvl in lvls:
                s = upd_lat[(upd_lat["db"] == db_name) & (upd_lat["defense_level"] == lvl)]["latency_ms"]
                if len(s) == 0:
                    continue
                ci_l, ci_h = calc_ci95(s)
                p_vs_l0 = None if lvl == "l0" else f"{stats.mannwhitneyu(base_s, s, alternative='two-sided')[1]:.3e}"
                p_vs_chk = (
                    f"{stats.mannwhitneyu(chk_s, s, alternative='two-sided')[1]:.3e}"
                    if db_name == "oracle" and lvl == "l0_trigger" and len(chk_s) > 0
                    else None
                )
                ov_rows.append(
                    {
                        "db": db_name,
                        "defense_level": lvl,
                        "samples": len(s),
                        "update_avg_ms": round(float(s.mean()), 3),
                        "update_median_ms": round(float(s.median()), 3),
                        "update_p95_ms": round(float(s.quantile(0.95)), 3),
                        "update_std_ms": round(float(s.std(ddof=1)), 3),
                        "ci95_low_ms": ci_l,
                        "ci95_high_ms": ci_h,
                        "p_value_vs_l0_update": p_vs_l0,
                        "p_value_vs_l0_check": p_vs_chk,
                    }
                )
        ov_df = pd.DataFrame(ov_rows)
        ov_df.to_csv(INTEGRITY_OVERHEAD_PATH, index=False)
        print("\n=== Integrity Layer Update Overhead ===")
        print(ov_df.to_string(index=False))

    # Attack success rate by attack_type
    atk_only = df[df["is_attack"]]
    atk_summary = (
        atk_only.groupby(["db", "defense_level", "attack_type"], sort=False)
        .agg(
            runs=("success", "count"),
            success_count=("success", "sum"),
            blocked_count=("blocked", "sum"),
            password_leaked=("password_leaked", "sum"),
            role_tampered=("role_tampered", "sum"),
            other_table_read=("other_table_read", "sum"),
        )
        .reset_index()
    )
    atk_summary["attack_success_rate_pct"] = (
        atk_summary["success_count"] / atk_summary["runs"] * 100.0
    ).round(2)
    atk_summary.to_csv(SUMMARY_BY_ATTACK_PATH, index=False)

    # False positive rate by operation
    ben_only = df[~df["is_attack"]]
    op_summary = (
        ben_only.groupby(["db", "defense_level", "operation"], sort=False)
        .agg(runs=("blocked", "count"), blocked_count=("blocked", "sum"))
        .reset_index()
    )
    op_summary["false_positive_rate_pct"] = (
        op_summary["blocked_count"] / op_summary["runs"] * 100.0
    ).round(2)
    op_summary.to_csv(SUMMARY_BY_OP_PATH, index=False)

    # Chart 1: Attack success rate by defense level (Oracle vs MongoDB grouped bar chart)
    level_order = ["l0", "l0_leastpriv", "l1", "l2", "l3", "l0_check", "l0_trigger", "l0_schema"]
    present_levels = [l for l in level_order if l in summary_df["defense_level"].unique()]
    plot_asr = summary_df.pivot(
        index="defense_level", columns="db", values="attack_success_rate_pct"
    ).reindex(present_levels)

    ax = plot_asr.plot(kind="bar", figsize=(11, 5), rot=0, color=["#5cb85c", "#d9534f"])
    ax.set_title("Attack Success Rate by Defense Level (Oracle vs MongoDB)")
    ax.set_xlabel("Defense Level")
    ax.set_ylabel("Attack Success Rate (%)")
    ax.set_ylim(0, 112)
    ax.grid(axis="y", linestyle="--", alpha=0.5)
    for container in ax.containers:
        ax.bar_label(container, fmt="%.1f%%", padding=2, fontsize=7.5)
    plt.tight_layout()
    plt.savefig(RESULTS_DIR / "attack_success_rate.png", dpi=150)
    plt.close()

    # Chart 2: Benign request average latency by defense level
    if not lat_df.empty:
        lvl_lat = (
            lat_df.groupby(["defense_level", "db"])["latency_ms"]
            .agg(avg="mean")
            .reset_index()
        )
        piv_avg = lvl_lat.pivot(index="defense_level", columns="db", values="avg").reindex(present_levels)
        ax2 = piv_avg.plot(kind="bar", figsize=(11, 5), rot=0, color=["#5cb85c", "#d9534f"])
        ax2.set_title("Benign Request Average Latency by Defense Level (1000 samples/cond, warmup=50 excluded)")
        ax2.set_xlabel("Defense Level")
        ax2.set_ylabel("Average Latency (ms)")
        ax2.grid(axis="y", linestyle="--", alpha=0.5)
        for container in ax2.containers:
            ax2.bar_label(container, fmt="%.2f", padding=2, fontsize=7.5)
        plt.tight_layout()
        plt.savefig(RESULTS_DIR / "latency_by_defense_level.png", dpi=150)
        plt.close()

        # Chart 3: Benign latency vs dataset size line chart (L0-L3)
        size_order = [s for s in ["1k", "10k", "100k"] if s in lat_df["dataset_size"].unique()]
        ds_lat = (
            lat_df[lat_df["defense_level"].isin(["l0", "l1", "l2", "l3"])]
            .groupby(["dataset_size", "db", "defense_level"])["latency_ms"]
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
