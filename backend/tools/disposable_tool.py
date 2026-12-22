"""Shared Disposable Email Domains checker (`repos/disposable-email-domains`).

Used across:
  - Email Check (Reacher check-if-email-exists)
  - Sylva (flags leaked commit / PGP / Reddit emails)
  - GHunt Drive (flags disposable collaborator emails)
  - Unified Pipeline & Correlation Graph (auto-tags TEMP email nodes)
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Set

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
REPO_DIR = ROOT_DIR / "repos" / "disposable-email-domains"
BLOCKLIST_PATH = REPO_DIR / "disposable_email_blocklist.conf"


class DisposableIndex:
    def __init__(self) -> None:
        self.domains: Set[str] = set()
        self.sorted_domains: List[str] = []
        self.reload()

    def reload(self) -> int:
        if not BLOCKLIST_PATH.exists():
            self.domains = set()
            self.sorted_domains = []
            return 0
        items = {
            ln.strip().lower()
            for ln in BLOCKLIST_PATH.read_text(encoding="utf-8", errors="ignore").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        }
        self.domains = items
        self.sorted_domains = sorted(items)
        return len(items)

    def extract_domain(self, value: str) -> str:
        s = (value or "").strip().lower()
        if "@" in s:
            s = s.rsplit("@", 1)[1]
        s = s.removeprefix("https://").removeprefix("http://").split("/", 1)[0].split(":", 1)[0].strip(".")
        return s

    def match(self, value: str) -> Optional[str]:
        """Returns matched blocklist domain (exact or parent domain), else None."""
        dom = self.extract_domain(value)
        if not dom:
            return None
        parts = dom.split(".")
        for i in range(len(parts) - 1):
            candidate = ".".join(parts[i:])
            if candidate in self.domains:
                return candidate
        return None

    def is_disposable(self, value: str) -> bool:
        return self.match(value) is not None

    def check(self, value: str) -> Dict[str, Any]:
        dom = self.extract_domain(value)
        matched = self.match(dom)
        return {
            "input": value.strip(),
            "domain": dom,
            "is_disposable": matched is not None,
            "matched_domain": matched,
        }

    def search(self, query: str = "", limit: int = 100) -> Dict[str, Any]:
        q = (query or "").strip().lower()
        if not q:
            hits = self.sorted_domains[:limit]
            total = len(self.sorted_domains)
        else:
            all_hits = [d for d in self.sorted_domains if q in d]
            total = len(all_hits)
            hits = all_hits[:limit]
        return {"total": total, "items": hits}

    def stats(self) -> Dict[str, Any]:
        return {
            "repo_present": REPO_DIR.exists(),
            "blocklist_count": len(self.domains),
            "source": "repos/disposable-email-domains/disposable_email_blocklist.conf",
        }


index = DisposableIndex()
