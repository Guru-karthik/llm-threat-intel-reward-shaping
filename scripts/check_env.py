"""Print the toolchain and hardware facts that every report quotes.

Exits non-zero if CUDA is missing, the torch build lacks the GPU's kernels,
or a small matmul on the GPU fails.
"""

import os
import platform
import sys
from importlib import metadata
from pathlib import Path

LIBS = [
    "torch", "vllm", "unsloth", "unsloth_zoo", "trl", "transformers", "peft",
    "bitsandbytes", "accelerate", "datasets", "huggingface_hub", "xformers",
]


def lib_version(name: str) -> str:
    try:
        return metadata.version(name)
    except metadata.PackageNotFoundError:
        return "not installed"


def meminfo_gib(key: str) -> float:
    for line in Path("/proc/meminfo").read_text().splitlines():
        if line.startswith(key + ":"):
            return int(line.split()[1]) / 1024**2
    raise KeyError(key)


def main() -> int:
    print(f"python            {sys.version.split()[0]} ({sys.executable})")
    print(f"kernel            {platform.release()}")
    for name in LIBS:
        print(f"{name:<18}{lib_version(name)}")
    for var in ("TORCH_CUDA_ARCH_LIST", "PYTORCH_CUDA_ALLOC_CONF", "HF_HOME", "HF_HUB_CACHE"):
        print(f"env {var:<24}{os.environ.get(var, '(unset)')}")
    print(f"RAM total/avail   {meminfo_gib('MemTotal'):.1f} / {meminfo_gib('MemAvailable'):.1f} GiB")
    print(f"swap total        {meminfo_gib('SwapTotal'):.1f} GiB")

    import torch

    print(f"torch CUDA build  {torch.version.cuda}")
    if not torch.cuda.is_available():
        print("FAIL: CUDA not available")
        return 1
    major, minor = torch.cuda.get_device_capability(0)
    arch = f"sm_{major}{minor}"
    print(f"GPU               {torch.cuda.get_device_name(0)} ({arch})")
    print(f"torch arch list   {torch.cuda.get_arch_list()}")
    free, total = torch.cuda.mem_get_info()
    print(f"VRAM free/total   {free / 1024**3:.2f} / {total / 1024**3:.2f} GiB")
    if arch not in torch.cuda.get_arch_list():
        print(f"FAIL: torch build has no {arch} kernels")
        return 1
    x = torch.randn(1024, 1024, device="cuda")
    if not torch.isfinite(x @ x).all():
        print("FAIL: matmul produced non-finite values")
        return 1
    print("matmul            ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
