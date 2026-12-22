"""Central Tool Registry for the extensible GHUNT cyber workbench.

To add a new tool later:
1. Create a handler file in `backend/tools/<your_tool>.py` (see `_template.py`).
2. Register a ToolSpec in `get_registered_tools()` below.
3. Add its endpoint in `backend/server.py` (or mount its router).
The sidebar, Home grid, category filters, and Ctrl+K palette update automatically.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List


@dataclass(frozen=True)
class ToolSpec:
    id: str
    name: str
    category: str          # e.g. "google", "recon", "network", "email", "custom"
    order: int
    endpoint: str
    method: str = "POST"
    input_type: str = "text"  # "text" | "email" | "domain" | "drive" | "bssid" | "custom"
    placeholder: str = ""
    requires_auth: bool = False
    ready: bool = True
    builtin_view: bool = True
    fields: List[Dict[str, Any]] = field(default_factory=list)


def get_registered_tools(ghunt_status: Dict[str, Any]) -> Dict[str, Any]:
    cli_ok = bool(ghunt_status.get("cli_ready"))
    auth_ok = bool(ghunt_status.get("creds_complete"))
    gh_ready = cli_ok and auth_ok

    tools: List[ToolSpec] = [
        ToolSpec(
            id="email",
            name="Email",
            category="google",
            order=10,
            endpoint="/api/ghunt/email",
            input_type="email",
            placeholder="target@gmail.com",
            requires_auth=True,
            ready=gh_ready,
            fields=[{"name": "target", "label": "Email", "placeholder": "target@gmail.com"}],
        ),
        ToolSpec(
            id="gaia",
            name="Gaia ID",
            category="google",
            order=20,
            endpoint="/api/ghunt/gaia",
            input_type="text",
            placeholder="Gaia ID",
            requires_auth=True,
            ready=gh_ready,
            fields=[{"name": "target", "label": "Gaia ID", "placeholder": "1049823489023489023"}],
        ),
        ToolSpec(
            id="drive",
            name="Drive",
            category="google",
            order=30,
            endpoint="/api/ghunt/drive",
            input_type="drive",
            placeholder="Drive URL or ID",
            requires_auth=True,
            ready=gh_ready,
            fields=[{"name": "target", "label": "URL / ID", "placeholder": "Drive URL or File/Folder ID"}],
        ),
        ToolSpec(
            id="geolocate",
            name="BSSID",
            category="google",
            order=40,
            endpoint="/api/ghunt/geolocate",
            input_type="bssid",
            placeholder="30:86:2d:c4:29:d0",
            requires_auth=True,
            ready=gh_ready,
            fields=[{"name": "bssid", "label": "MAC / BSSID", "placeholder": "30:86:2d:c4:29:d0"}],
        ),
        ToolSpec(
            id="spiderdal",
            name="SpiderDAL",
            category="google",
            order=50,
            endpoint="/api/ghunt/spiderdal",
            input_type="domain",
            placeholder="cash.app",
            requires_auth=False,
            ready=True,
            fields=[{"name": "url", "label": "Domain", "placeholder": "cash.app"}],
        ),
        ToolSpec(
            id="sherlock",
            name="Sherlock",
            category="recon",
            order=10,
            endpoint="/api/tools/sherlock/stream",
            method="GET",
            input_type="text",
            placeholder="username",
            requires_auth=False,
            ready=True,
            builtin_view=True,
            fields=[{"name": "username", "label": "Username", "placeholder": "octocat"}],
        ),
        ToolSpec(
            id="sylva",
            name="Sylva",
            category="recon",
            order=20,
            endpoint="/api/tools/sylva",
            method="POST",
            input_type="text",
            placeholder="username / email / phone / domain",
            requires_auth=False,
            ready=True,
            builtin_view=True,
            fields=[{"name": "query", "label": "Target", "placeholder": "username / email / phone"}],
        ),
        ToolSpec(
            id="wmn",
            name="WhatsMyName",
            category="recon",
            order=30,
            endpoint="/api/tools/wmn/stream",
            method="GET",
            input_type="text",
            placeholder="username",
            requires_auth=False,
            ready=True,
            builtin_view=True,
            fields=[{"name": "username", "label": "Username", "placeholder": "username"}],
        ),
        ToolSpec(
            id="email_verify",
            name="Email Check",
            category="recon",
            order=40,
            endpoint="/api/tools/email-verify",
            method="POST",
            input_type="email",
            placeholder="someone@gmail.com",
            requires_auth=False,
            ready=True,
            builtin_view=True,
            fields=[{"name": "email", "label": "Email", "placeholder": "someone@gmail.com"}],
        ),
        ToolSpec(
            id="theharvester",
            name="theHarvester",
            category="recon",
            order=50,
            endpoint="/api/tools/theharvester/scan",
            method="POST",
            input_type="domain",
            placeholder="example.com",
            requires_auth=False,
            ready=True,
            builtin_view=True,
            fields=[{"name": "domain", "label": "Domain", "placeholder": "example.com"}],
        ),
        ToolSpec(
            id="phoneinfoga",
            name="PhoneInfoga",
            category="recon",
            order=60,
            endpoint="/api/tools/phoneinfoga/scan",
            method="POST",
            input_type="text",
            placeholder="+919876543210",
            requires_auth=False,
            ready=True,
            builtin_view=True,
            fields=[{"name": "phone", "label": "Phone", "placeholder": "+919876543210"}],
        ),
        ToolSpec(
            id="metadata",
            name="EXIF / Metadata",
            category="recon",
            order=70,
            endpoint="/api/tools/metadata/extract",
            method="POST",
            input_type="text",
            placeholder="Photo / PDF",
            requires_auth=False,
            ready=True,
            builtin_view=True,
            fields=[],
        ),
        ToolSpec(
            id="aquatone",
            name="Aquatone",
            category="web",
            order=10,
            endpoint="/api/tools/aquatone/scan",
            method="POST",
            input_type="domain",
            placeholder="example.com",
            requires_auth=False,
            ready=True,
            builtin_view=True,
            fields=[{"name": "targets", "label": "Hosts", "placeholder": "example.com"}],
        ),
        ToolSpec(
            id="xray",
            name="XRay",
            category="web",
            order=20,
            endpoint="/api/tools/xray/scan",
            method="POST",
            input_type="domain",
            placeholder="example.com",
            requires_auth=False,
            ready=True,
            builtin_view=True,
            fields=[{"name": "domain", "label": "Domain", "placeholder": "example.com"}],
        ),
        ToolSpec(
            id="dnsrecon",
            name="DNSRecon",
            category="web",
            order=30,
            endpoint="/api/tools/dnsrecon/scan",
            method="POST",
            input_type="domain",
            placeholder="example.com",
            requires_auth=False,
            ready=True,
            builtin_view=True,
            fields=[{"name": "domain", "label": "Domain", "placeholder": "example.com"}],
        ),
        ToolSpec(
            id="fierce",
            name="Fierce",
            category="web",
            order=40,
            endpoint="/api/tools/fierce/scan",
            method="POST",
            input_type="domain",
            placeholder="example.com",
            requires_auth=False,
            ready=True,
            builtin_view=True,
            fields=[{"name": "domain", "label": "Domain", "placeholder": "example.com"}],
        ),
        ToolSpec(
            id="bluto",
            name="Bluto",
            category="web",
            order=50,
            endpoint="/api/tools/bluto/scan",
            method="POST",
            input_type="domain",
            placeholder="example.com",
            requires_auth=False,
            ready=True,
            builtin_view=True,
            fields=[{"name": "domain", "label": "Domain", "placeholder": "example.com"}],
        ),
        ToolSpec(
            id="gdns",
            name="gDNS (DoH)",
            category="web",
            order=60,
            endpoint="/api/tools/gdns/lookup",
            method="POST",
            input_type="domain",
            placeholder="example.com / IP",
            requires_auth=False,
            ready=True,
            builtin_view=True,
            fields=[{"name": "targets", "label": "Domain / IP", "placeholder": "example.com"}],
        ),
        ToolSpec(
            id="hygiene",
            name="Hygiene Grader",
            category="web",
            order=70,
            endpoint="/api/tools/hygiene/check",
            method="POST",
            input_type="domain",
            placeholder="example.com",
            requires_auth=False,
            ready=True,
            builtin_view=True,
            fields=[{"name": "target", "label": "Domain / Email", "placeholder": "example.com"}],
        ),
        ToolSpec(
            id="recon_ng",
            name="Recon-ng",
            category="framework",
            order=10,
            endpoint="/api/tools/recon-ng/meta",
            method="GET",
            input_type="text",
            placeholder="workspace",
            requires_auth=False,
            ready=True,
            builtin_view=True,
            fields=[{"name": "workspace", "label": "Workspace", "placeholder": "default"}],
        ),
        ToolSpec(
            id="maryam",
            name="Maryam",
            category="framework",
            order=20,
            endpoint="/api/tools/maryam/search",
            method="POST",
            input_type="text",
            placeholder="query / domain / topic",
            requires_auth=False,
            ready=True,
            builtin_view=True,
            fields=[{"name": "query", "label": "Query", "placeholder": "query / domain"}],
        ),
    ]

    tools.sort(key=lambda t: (t.category, t.order))
    categories: List[str] = []
    for t in tools:
        if t.category not in categories:
            categories.append(t.category)

    return {
        "categories": categories,
        "tools": [asdict(t) for t in tools],
    }
