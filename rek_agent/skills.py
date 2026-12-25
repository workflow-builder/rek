"""Trusted, versioned methodology skills loaded from local ``SKILL.md`` files.

Skill documents are operator-supplied instructions, unlike untrusted tool output.
They are bounded and loaded per task so a worker receives only its relevant
methodology rather than an ever-growing catalog in every prompt.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

SKILLS_DIR = Path(__file__).resolve().parent.parent / "skills"
MAX_SKILL_BYTES = 256 * 1024


@dataclass
class Skill:
    name: str
    description: str
    body: str
    path: Path
    metadata: Dict[str, str] = field(default_factory=dict)

    @property
    def phase(self) -> str:
        return self.metadata.get("phase", "general")


def _parse_frontmatter(text: str) -> tuple[dict, str]:
    if not text.startswith("---"):
        return {}, text
    end = text.find("\n---", 3)
    if end == -1:
        return {}, text
    header = text[3:end].strip("\n")
    body = text[end + 4:].lstrip("\n")
    meta: Dict[str, str] = {}
    for line in header.splitlines():
        if ":" in line and not line.strip().startswith("#"):
            key, _, value = line.partition(":")
            meta[key.strip()] = value.strip().strip("'\"")
    return meta, body


def load_skills(skills_dir: Optional[Path] = None) -> List[Skill]:
    base = Path(skills_dir) if skills_dir else SKILLS_DIR
    out: List[Skill] = []
    names = set()
    if not base.is_dir():
        return out
    for directory in sorted(base.iterdir()):
        md = directory / "SKILL.md"
        if not md.is_file() or md.is_symlink() or md.stat().st_size > MAX_SKILL_BYTES:
            continue
        meta, body = _parse_frontmatter(md.read_text(encoding="utf-8", errors="replace"))
        name = meta.get("name", directory.name)
        if name in names or not body.strip():
            continue
        names.add(name)
        out.append(Skill(name, meta.get("description", ""), body.strip(), md, meta))
    return out


def select_skills(names: List[str], skills_dir: Optional[Path] = None) -> List[Skill]:
    wanted = {name.strip() for name in names if name.strip()}
    return [skill for skill in load_skills(skills_dir) if skill.name in wanted]


def skills_prompt(skills: List[Skill]) -> str:
    if not skills:
        return ""
    chunks = ["# Operator-approved methodology for this task"]
    for skill in skills:
        chunks.append(f"\n## skill: {skill.name} (phase: {skill.phase})\n{skill.description}\n\n{skill.body}")
    return "\n".join(chunks)
