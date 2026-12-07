# file: tools/build_report_template.py
"""Write src/vulntriage/templates/report_template.ipynb from the cell sources below.

Why a builder: the notebook is generated, so its cells are reviewable as plain Python and
regenerating it is one command. Run from project/: python tools/build_report_template.py
"""

from pathlib import Path

import nbformat

OUT = Path(__file__).resolve().parents[1] / "src" / "vulntriage" / "templates" / "report_template.ipynb"

PARAMETERS = 'scored_path = ""  # papermill replaces this with the scored.json path'

SETUP = """from datetime import UTC, datetime
from pathlib import Path

import matplotlib.pyplot as plt
from IPython.display import HTML, display

from vulntriage import report_data as rd
from vulntriage.models import load_doc

meta, findings = load_doc(Path(scored_path))
meta["report_generated"] = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
display(HTML(rd.STYLE + rd.header_html(meta) + rd.bluf_html(findings, meta)))"""

EXEC = """display(HTML(rd.systems_html(findings)))
counts = rd.tier_counts(findings)
fig, ax = plt.subplots(figsize=(6, 2.5))
ax.bar(list(counts), list(counts.values()), color=["#b22222", "#e67e22", "#f1c40f", "#3498db", "#95a5a6"])
ax.set_ylabel("Findings")
ax.yaxis.get_major_locator().set_params(integer=True)  # counts are whole numbers
ax.set_title("Findings by priority tier")
plt.show()"""

RISK = """known = [f for f in findings if f.cvss is not None and f.epss is not None]
fig, ax = plt.subplots(figsize=(6, 4))
ax.scatter([f.cvss for f in known], [f.epss for f in known],
           c=["#b22222" if f.kev else "#3498db" for f in known])
ax.set_xlabel("CVSS base score (severity)")
ax.set_ylabel("EPSS probability (likelihood of exploitation)")
ax.set_xlim(0, 10)
ax.set_ylim(0, 1)
plt.show()
display(HTML("<h3>Top 10 prioritized fixes</h3>" + rd.findings_html(rd.top_fixes(findings))))"""


def build() -> Path:
    """Assemble the notebook and write it; return the output path."""
    md, code = nbformat.v4.new_markdown_cell, nbformat.v4.new_code_cell
    cells = [
        code(PARAMETERS, metadata={"tags": ["parameters"]}),
        code(SETUP),
        md("## Executive Summary\nSystems that need action, each with its most urgent tier."),
        code(EXEC),
        md("## Risk Overview\nSeverity against likelihood of exploitation. "
           "Red points are on the CISA KEV catalog."),
        code(RISK),
        md("## Technical Findings\nEvery finding, grouped by system. CVE IDs link to NVD."),
        code("display(HTML(rd.findings_by_host_html(findings)))"),
        md("## Audit Appendix"),
        code("display(HTML(rd.appendix_html(meta)))"),
    ]
    nb = nbformat.v4.new_notebook(cells=cells)
    nb.metadata["kernelspec"] = {"name": "python3", "display_name": "Python 3", "language": "python"}
    OUT.parent.mkdir(parents=True, exist_ok=True)
    nbformat.write(nb, OUT)
    return OUT


if __name__ == "__main__":
    print(f"wrote {build()}")
