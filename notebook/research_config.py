"""Nonsecret REK assistant settings. Never persist credentials."""
import json
import os
import tempfile
from pathlib import Path

KEYS = {"provider", "model", "local_url", "remote_url"}
MAX_SETTINGS = 32 * 1024

def sanitize_settings(settings):
    if not isinstance(settings, dict):
        return {}
    result = {}
    for k,v in settings.items():
        if k in KEYS and isinstance(v,str) and len(v) <= 2048:
            # A URL with embedded credentials must not be written to disk.
            if k.endswith("_url") and ("@" in v or "?" in v or "#" in v):
                continue
            result[k]=v
    return result

def load_settings(path):
    p=Path(path)
    if p.is_symlink() or not p.is_file():
        return {}
    try:
        with p.open("rb") as f:
            data=f.read(MAX_SETTINGS+1)
        if len(data)>MAX_SETTINGS:
            return {}
        return sanitize_settings(json.loads(data))
    except (OSError,ValueError):
        return {}

def save_settings(path,settings):
    p=Path(path)
    if p.is_symlink():
        raise ValueError("Refuse a symlink settings file")
    clean=sanitize_settings(settings)
    fd,tmp=tempfile.mkstemp(prefix=".rek-settings-",dir=p.parent)
    try:
        with os.fdopen(fd,"w",encoding="utf-8") as f:
            json.dump(clean,f,indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp,p)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
