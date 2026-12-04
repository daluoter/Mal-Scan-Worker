"""Local filename for one input in its isolated analysis directory."""

import re
from pathlib import Path


def analysis_input_name(original_filename: str) -> str:
    suffix = Path(original_filename).suffix
    if not re.fullmatch(r"\.[a-zA-Z0-9]{1,16}", suffix):
        suffix = ".bin"
    return f"input{suffix}"
