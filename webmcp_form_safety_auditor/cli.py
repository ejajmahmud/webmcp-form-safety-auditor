"""CLI entrypoint for webmcp-form-safety-auditor."""
import argparse
import json
from pathlib import Path
from typing import List, Optional

from .core import audit_webmcp_surface


DEMO_HTML = """<form toolname="update_profile" tooldescription="Update profile display name" method="POST" action="/profile" toolconsequential="true">
  <input type="hidden" name="csrf_token" value="demo_token_abc" />
  <input name="display_name" type="text" />
</form>
"""

DEMO_JS = """navigator.modelContext.registerTool({
  name: "get_profile",
  description: "Fetch the current user profile summary",
  annotations: { readOnlyHint: true, consequentialHint: false },
  inputSchema: { type: "object", properties: {} }
});
"""


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="webmcp-form-safety-auditor",
        description="Audit WebMCP declarative forms and navigator.modelContext tools for safety issues.",
    )
    parser.add_argument("--html-file", default=None, help="Path to HTML file")
    parser.add_argument("--js-file", default=None, help="Path to JS file")
    parser.add_argument("--demo", action="store_true", help="Run built-in WebMCP safety audit demo")
    args = parser.parse_args(argv)

    html = DEMO_HTML if (args.demo or (args.html_file is None and args.js_file is None)) else ""
    js = DEMO_JS if (args.demo or (args.html_file is None and args.js_file is None)) else ""
    if args.html_file:
        html = Path(args.html_file).read_text(encoding="utf-8")
    if args.js_file:
        js = Path(args.js_file).read_text(encoding="utf-8")

    report = audit_webmcp_surface(html=html, script_text=js)
    print(json.dumps(report.to_dict(), indent=2))
    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
