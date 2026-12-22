"""Shared Disposable & Burner Email Domains index.

Merges two official upstream repositories:
  1. `repos/disposable-email-domains/disposable_email_blocklist.conf`
  2. `repos/burner-email-providers/emails.txt`

Used across:
  - Email Check (Reacher check-if-email-exists)
  - Sylva (flags leaked commit / PGP / Reddit emails)
  - GHunt Drive (flags disposable collaborator emails)
  - Unified Pipeline & Correlation Graph (auto-tags TEMP email nodes)
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
SOURCES = {
    "disposable-email-domains": ROOT_DIR / "repos" / "disposable-email-domains" / "disposable_email_blocklist.conf",
    "burner-email-providers": ROOT_DIR / "repos" / "burner-email-providers" / "emails.txt",
}


class DisposableIndex:
    def __init__(self) -> None:
        self.domains: Set[str] = set()
        self.sources_map: Dict[str, List[str]] = {}
        self.source_counts: Dict[str, int] = {}
        self.sorted_domains: List[str] = []
        self.reload()

    def reload(self) -> int:
        domains: Set[str] = set()
        sources_map: Dict[str, Set[str]] = {}
        counts: Dict[str, int] = {}

        for src_name, path in SOURCES.items():
            if not path.exists():
                counts[src_name] = 0
                continue
            entries = {
                ln.strip().lower()
                for ln in path.read_text(encoding="utf-8", errors="ignore").splitlines()
                if ln.strip() and not ln.strip().startswith("#") and "." in ln
            }
            counts[src_name] = len(entries)
            for dom in entries:
                domains.add(dom)
                sources_map.setdefault(dom, set()).add(src_name)

        self.domains = domains
        self.sources_map = {k: sorted(v) for k, v in sources_map.items()}
        self.source_counts = counts
        self.sorted_domains = sorted(domains)
        return len(domains)

    def extract_domain(self, value: str) -> str:
        s = (value or "").strip().lower()
        if "@" in s:
            s = s.rsplit("@", 1)[1]
        s = s.removeprefix("https://").removeprefix("http://").split("/", 1)[0].split(":", 1)[0].strip(".")
        return s

    def match_with_sources(self, value: str) -> Tuple[Optional[str], List[str]]:
        """Returns (matched_domain, list_of_sources) for exact or parent domain."""
        dom = self.extract_domain(value)
        if not dom:
            return None, []
        parts = dom.split(".")
        for i in range(len(parts) - 1):
            candidate = ".".join(parts[i:])
            if candidate in self.domains:
                return candidate, self.sources_map.get(candidate, [])
        return None, []

    def match(self, value: str) -> Optional[str]:
        matched, _ = self.match_with_sources(value)
        return matched

    def is_disposable(self, value: str) -> bool:
        return self.match(value) is not None

    def check(self, value: str) -> Dict[str, Any]:
        dom = self.extract_domain(value)
        matched, srcs = self.match_with_sources(dom)
        return {
            "input": value.strip(),
            "domain": dom,
            "is_disposable": matched is not None,
            "matched_domain": matched,
            "sources": srcs,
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
            "blocklist_count": len(self.domains),
            "source_counts": self.source_counts,
            "sources_present": {k: p.exists() for k, p in SOURCES.items()},
        }


index = DisposableIndex()
