"""
workspace.py — User-specific Isolated Workspace and File Management.

This module owns file storage isolation for multi-user CDR operations.
All uploads, sanitized files, and generated graphs are stored inside user-specific
subdirectories under BASE_DIR/users/user_<user_id>/ with UUID-based filenames
to eliminate cross-user file leakage and filename collisions.
"""

from __future__ import annotations

import logging
import os
import shutil
import uuid
from pathlib import Path
from werkzeug.utils import secure_filename

logger = logging.getLogger(__name__)

# Default base directory anchored to the project root directory, not ephemeral cwd
REPO_ROOT = Path(__file__).resolve().parent
DEFAULT_BASE_DIR = Path(os.environ.get("CDR_BASE_DIR", REPO_ROOT / "data")).resolve()


def get_base_dir() -> Path:
    """Return the resolved absolute Path to the application base storage directory."""
    raw = os.environ.get("CDR_BASE_DIR")
    if raw:
        base_dir = Path(raw).resolve()
    else:
        base_dir = DEFAULT_BASE_DIR
    base_dir.mkdir(parents=True, exist_ok=True)
    return base_dir


def get_user_workspace_dir(user_id: int) -> Path:
    """Return the root workspace directory for a specific authenticated user."""
    workspace = get_base_dir() / "users" / f"user_{user_id}"
    workspace.mkdir(parents=True, exist_ok=True)
    return workspace


def get_user_upload_dir(user_id: int) -> Path:
    """Return the uploads directory for a specific user."""
    upload_dir = get_user_workspace_dir(user_id) / "uploads"
    upload_dir.mkdir(parents=True, exist_ok=True)
    return upload_dir


def get_user_sanitized_dir(user_id: int) -> Path:
    """Return the sanitized output directory for a specific user."""
    sanitized_dir = get_user_workspace_dir(user_id) / "sanitized"
    sanitized_dir.mkdir(parents=True, exist_ok=True)
    return sanitized_dir


def get_user_graph_dir(user_id: int) -> Path:
    """Return the decline graph output directory for a specific user."""
    graph_dir = get_user_workspace_dir(user_id) / "graphs"
    graph_dir.mkdir(parents=True, exist_ok=True)
    return graph_dir


def generate_unique_filename(original_filename: str, suffix: str = "") -> str:
    """
    Generate a collision-resistant UUID-based filename for disk storage
    while preserving extension for mime-type and parser safety.

    Example:
        'report.pdf' -> 'a8f3b2c1-1234-4567-89ab-cdef01234567_report.pdf'
    """
    safe_name = secure_filename(original_filename)
    if not safe_name:
        safe_name = "document"
    
    unique_id = str(uuid.uuid4())
    stem = Path(safe_name).stem
    ext = Path(safe_name).suffix
    
    if suffix:
        return f"{unique_id}_{stem}_{suffix}{ext}"
    return f"{unique_id}_{safe_name}"


def safe_delete_file(file_path: str | Path | None) -> bool:
    """
    Safely delete a file from disk if it exists.
    Returns True if file was deleted, False otherwise.
    """
    if not file_path:
        return False
    
    try:
        p = Path(file_path).resolve()
        if p.is_file():
            p.unlink()
            logger.info("Deleted file: %s", p)
            return True
        else:
            logger.debug("File does not exist, skipped deletion: %s", p)
            return False
    except Exception as exc:
        logger.warning("Failed to delete file %s: %s", file_path, exc)
        return False


def clear_user_workspace_files(user_id: int) -> None:
    """
    Remove all stored uploaded, sanitized, and graph files for a user.
    Maintains directory structure so future uploads work seamlessly.
    """
    upload_dir = get_user_upload_dir(user_id)
    sanitized_dir = get_user_sanitized_dir(user_id)
    graph_dir = get_user_graph_dir(user_id)

    for directory in (upload_dir, sanitized_dir, graph_dir):
        if directory.exists():
            for item in directory.iterdir():
                if item.is_file():
                    safe_delete_file(item)
