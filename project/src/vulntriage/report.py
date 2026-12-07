# file: src/vulntriage/report.py
"""Build the HTML report: papermill runs the template on scored.json, nbconvert hides the code.

Called by cli.py. Depends on: papermill, nbconvert, ipykernel (imported inside build_report so
other stages do not need them), the template notebook inside this package.
"""

from __future__ import annotations

import os
import re
from importlib.resources import files
from pathlib import Path

TEMPLATE = files("vulntriage") / "templates" / "report_template.ipynb"
# The report needs no scripts. This policy blocks any script that escaping missed, and opening the
# file fetches nothing from the internet, so a confidential report never announces it was opened.
CSP = ('<meta http-equiv="Content-Security-Policy" '
       "content=\"default-src 'none'; img-src data:; style-src 'unsafe-inline'\">")
# nbconvert's page also carries inline scripts (MathJax setup, a Mermaid loader that imports from a
# CDN). The report uses none of them, so every script element is removed.
SCRIPT_ELEMENT = re.compile(r"<script\b[^>]*>.*?</script>", re.DOTALL | re.IGNORECASE)


class ReportError(Exception):
    """The report notebook failed; the message names the failing cell (CLI exit code 1)."""


def build_report(scored_path: Path, out_dir: Path) -> Path:
    """Execute the template against scored_path and write a code-free, script-free report.html."""
    import papermill as pm
    from nbconvert import HTMLExporter
    from papermill.exceptions import PapermillExecutionError

    # Step 1: execute the template with the results file as its parameter
    out_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(out_dir, 0o700)
    executed = out_dir / "report.ipynb"
    try:
        pm.execute_notebook(
            str(TEMPLATE), str(executed),
            parameters={"scored_path": str(scored_path.resolve())},
            kernel_name="python3", progress_bar=False,
        )
    except PapermillExecutionError as exc:
        detail = f"cell {exc.exec_count}: {exc.ename}: {exc.evalue}"
        raise ReportError(f"report notebook failed in {detail}") from None

    # Step 2: export to HTML with all code and prompts hidden
    exporter = HTMLExporter()
    exporter.exclude_input = True
    exporter.exclude_input_prompt = True
    exporter.exclude_output_prompt = True
    body, _ = exporter.from_filename(str(executed))

    # Step 3: make the file self-contained: no scripts at all, and a policy that would block any
    body = SCRIPT_ELEMENT.sub("", body)
    body = body.replace("<head>", "<head>\n" + CSP, 1)
    html = out_dir / "report.html"
    html.write_text(body, encoding="utf-8")
    for path in (executed, html):
        os.chmod(path, 0o600)
    return html
