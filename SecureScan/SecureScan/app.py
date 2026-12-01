
from flask import Flask, render_template, request, redirect, url_for, flash, send_file, abort
from database import init_db, create_scan, get_scan, get_history, delete_scan, dashboard_stats
from scanner import scan_website
from report_generator import generate_report
from demo_data import build_demo_result
import logging
import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "local-dev-change-me")
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024

logging.basicConfig(level=logging.INFO)
init_db()


@app.route("/")
def dashboard():
    return render_template(
        "dashboard.html",
        stats=dashboard_stats(),
        history=get_history(5)
    )


@app.route("/scan", methods=["GET", "POST"])
def scan():
    if request.method == "POST":
        target = request.form.get("target_url", "").strip()

        if request.form.get("authorized") != "yes":
            flash(
                "Confirm that you own this website or have permission to assess it.",
                "error"
            )
            return redirect(url_for("scan"))

        try:
            result = scan_website(target)
            scan_id = create_scan(result)
            return redirect(url_for("results", scan_id=scan_id))

        except ValueError as exc:
            flash(str(exc), "error")
            app.logger.warning("Scan rejected/failed: %s", exc)

        except Exception as exc:
            app.logger.exception("Unexpected scan error")
            flash(
                f"Scan failed due to an unexpected error: {type(exc).__name__}: {exc}",
                "error"
            )

        return redirect(url_for("scan"))

    return render_template("scan.html")


@app.route("/demo-scan", methods=["POST"])
def demo_scan():
    # Offline synthetic data. No external host is contacted.
    result = build_demo_result()
    scan_id = create_scan(result)

    flash(
        "Demo assessment created. These are simulated training findings, not a live website scan.",
        "success"
    )

    return redirect(url_for("results", scan_id=scan_id))


@app.route("/results/<int:scan_id>")
def results(scan_id):
    record = get_scan(scan_id)

    if not record:
        abort(404)

    return render_template("results.html", record=record)


@app.route("/history")
def history():
    return render_template("history.html", records=get_history())


@app.route("/delete/<int:scan_id>", methods=["POST"])
def remove_scan(scan_id):
    delete_scan(scan_id)
    flash("Scan record deleted.", "success")
    return redirect(url_for("history"))


@app.route("/report/<int:scan_id>")
def report(scan_id):
    record = get_scan(scan_id)

    if not record:
        abort(404)

    path = generate_report(record)

    return send_file(
        path,
        as_attachment=True,
        download_name=f"security_assessment_{scan_id}.pdf"
    )


@app.route("/about")
def about():
    return render_template("about.html")


if __name__ == "__main__":
    print("\nSecureScan is running at http://127.0.0.1:5000")
    print("Keep this terminal open while using the application. Press Ctrl+C to stop.\n")

    app.run(host="127.0.0.1", port=5000, debug=False)
