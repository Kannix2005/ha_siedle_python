"""Where doorbell recordings live and how they are handed out.

Everything below config/www is served at /local/ without a login, so
recordings must not be stored there.
"""
import os
import re
import shutil
from typing import Optional

LEGACY_RECORDING_PATH = "www/siedle_recordings"
RECORDING_URL = "/api/siedle/recordings/{entry_id}/{filename}"


def is_public_path(path: str) -> bool:
    """Return True if a path relative to the config folder is served at /local/."""
    return os.path.normpath(path).replace(os.sep, "/").split("/")[0] == "www"


def recording_url(entry_id: str, filename: str) -> str:
    """URL of a recording; Home Assistant asks for a login there."""
    return RECORDING_URL.format(entry_id=entry_id, filename=filename)


def recording_file(directory: str, filename: str) -> Optional[str]:
    """Return the path of a recording, or None if the name is not a recording in that directory."""
    if filename != os.path.basename(filename) or not filename.lower().endswith(".wav"):
        return None
    path = os.path.join(directory, filename)
    return path if os.path.isfile(path) else None


def move_recordings(old_dir: str, new_dir: str) -> int:
    """Move all files below old_dir to new_dir and return how many were moved.

    A file that already exists at the target stays where it is.
    """
    moved = 0
    for root, _dirs, files in os.walk(old_dir, topdown=False):
        target_root = os.path.join(new_dir, os.path.relpath(root, old_dir))
        for name in files:
            target = os.path.join(target_root, name)
            if os.path.exists(target):
                continue
            os.makedirs(target_root, exist_ok=True)
            shutil.move(os.path.join(root, name), target)
            moved += 1
        if not os.listdir(root):
            os.rmdir(root)
    return moved


def collect_recordings(base_dir: str) -> int:
    """Move recordings that lie next to the doorbell folder into it.

    Up to 3.2.5 new recordings were written there, where neither the media
    library nor the recording view looks. Returns how many were moved.
    """
    if not os.path.isdir(base_dir):
        return 0
    target_dir = os.path.join(base_dir, "doorbell")
    moved = 0
    for name in os.listdir(base_dir):
        target = os.path.join(target_dir, name)
        if re.fullmatch(r"doorbell_\d{8}_\d{6}\.wav", name) and not os.path.exists(target):
            os.makedirs(target_dir, exist_ok=True)
            shutil.move(os.path.join(base_dir, name), target)
            moved += 1
    return moved
