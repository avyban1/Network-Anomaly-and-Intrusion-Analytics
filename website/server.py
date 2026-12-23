"""Serve the project walkthrough and run its existing analysis pipeline locally."""

from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import sys
import threading

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.pipeline import run

RUN_LOCK = threading.Lock()
RAW_SAMPLE = ROOT / "data" / "sample" / "sample_flows_raw.xlsx"


def preview_rows(path, count=30):
    import pandas as pd

    if path.suffix.lower() == ".xlsx":
        frame = pd.read_excel(path, engine="openpyxl").head(count)
    else:
        frame = pd.read_csv(path, nrows=count, low_memory=False)
    return frame.fillna("").to_dict(orient="records")


def current_results():
    summary_path = ROOT / "reports" / "run_summary.json"
    if not summary_path.exists():
        return None
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    dictionary_path = ROOT / "docs" / "data_dictionary.csv"
    import pandas as pd

    summary["dictionary"] = (
        pd.read_csv(dictionary_path).fillna("").to_dict(orient="records")
        if dictionary_path.exists()
        else []
    )
    alerts_path = ROOT / "reports" / "top_alerts.csv"
    summary["top_alerts"] = (
        pd.read_csv(alerts_path).head(100).fillna("").to_dict(orient="records")
        if alerts_path.exists()
        else []
    )
    summary["raw_preview"] = preview_rows(RAW_SAMPLE) if RAW_SAMPLE.exists() else []
    clean_path = ROOT / "data" / "processed" / "clean_flows.csv"
    summary["clean_preview"] = preview_rows(clean_path) if clean_path.exists() else []
    return summary


class DashboardHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(ROOT), **kwargs)

    def do_GET(self):
        if self.path == "/api/results":
            data = current_results()
            if data is None:
                self.send_error(404, "No saved run is available")
                return
            self.send_json(200, data)
            return
        super().do_GET()

    def do_POST(self):
        if self.path != "/api/run":
            self.send_error(404)
            return
        if not RUN_LOCK.acquire(blocking=False):
            self.send_json(409, {"error": "A pipeline run is already in progress."})
            return
        try:
            run(input_path=str(RAW_SAMPLE), nrows=None, quiet=True)
            data = current_results()
            if data is None:
                raise RuntimeError("The pipeline finished without writing a run summary.")
            self.send_json(200, data)
        except Exception as exc:  # send the pipeline error to the local dashboard
            self.send_json(500, {"error": str(exc)})
        finally:
            RUN_LOCK.release()

    def send_json(self, status, data):
        body = json.dumps(data, default=str).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8000
    server = ThreadingHTTPServer(("127.0.0.1", port), DashboardHandler)
    print(f"Open http://127.0.0.1:{port}/website/")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nDashboard stopped.")
    finally:
        server.server_close()
