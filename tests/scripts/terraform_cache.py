import os
from pathlib import Path


def share_plugin_cache():
    """Let every terraform init the tests run reuse one provider download instead of fetching ~160 MB each time."""
    cache = Path(os.environ.setdefault("TF_PLUGIN_CACHE_DIR", str(Path.home() / ".terraform.d" / "plugin-cache")))
    cache.mkdir(parents=True, exist_ok=True)
    # The test roots are throwaway copies with no committed lock file; without this, terraform skips the cache.
    os.environ.setdefault("TF_PLUGIN_CACHE_MAY_BREAK_DEPENDENCY_LOCK_FILE", "true")
