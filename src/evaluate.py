"""Evaluation against dataset labels (a sanity check, not ground truth)."""
import pandas as pd


def evaluate(df: pd.DataFrame) -> dict:
    if "label_group" not in df:
        return {"has_labels": False}
    sub = df[df["label_group"].isin(["benign", "malicious"])]
    if sub.empty or not (sub["label_group"] == "malicious").any():
        return {"has_labels": False}
    truth = sub["label_group"] == "malicious"
    pred = sub["is_suspicious"]
    tp, fp = int((truth & pred).sum()), int((~truth & pred).sum())
    fn, tn = int((truth & ~pred).sum()), int((~truth & ~pred).sum())

    def div(a, b):
        return round(a / b, 4) if b else None

    precision, recall = div(tp, tp + fp), div(tp, tp + fn)
    f1 = round(2 * precision * recall / (precision + recall), 4) if precision and recall else None
    background = df[df["label_group"] == "background"]
    per_label = (df.groupby("label_clean")["is_suspicious"].agg(["size", "sum"])
                 .rename(columns={"size": "flows", "sum": "flagged"}))
    per_label["flagged_pct"] = (per_label["flagged"] / per_label["flows"] * 100).round(1)
    return {
        "has_labels": True, "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "precision": precision, "recall": recall, "f1": f1,
        "false_positive_rate": div(fp, fp + tn),
        "flows_evaluated": int(len(sub)),
        "background_flows_excluded": int(len(background)),
        "background_flagged_pct": round(float(background["is_suspicious"].mean() * 100), 2) if len(background) else None,
        "per_label": per_label.reset_index().to_dict("records"),
    }


def to_text(m: dict) -> str:
    if not m.get("has_labels"):
        return "No usable labels: review a sample of flagged flows manually.\n"
    lines = [f"Flows evaluated: {m['flows_evaluated']} (background excluded: {m['background_flows_excluded']})",
             f"TP={m['tp']}  FP={m['fp']}  FN={m['fn']}  TN={m['tn']}",
             f"precision={m['precision']}  recall={m['recall']}  f1={m['f1']}  "
             f"false_positive_rate={m['false_positive_rate']}", "", "Flagged share by label:"]
    lines += [f"  {r['label_clean']}: {r['flagged']}/{r['flows']} ({r['flagged_pct']}%)" for r in m["per_label"]]
    lines += ["", "Caution: public labels are imperfect; treat these numbers as a sanity check."]
    return "\n".join(lines) + "\n"
