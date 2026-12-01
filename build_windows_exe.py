"""Build a standalone downloadable Windows .exe and portable .zip release using PyInstaller."""

from __future__ import annotations

import shutil
import subprocess
import sys
import zipfile
from pathlib import Path


def build() -> None:
    root = Path(__file__).resolve().parent
    models_bundle = root / "models" / "nids_bundle.joblib"
    if not models_bundle.exists():
        raise FileNotFoundError(
            "Model bundle not found. Run `python -m nids.train_and_evaluate` first."
        )

    dist_dir = root / "dist"
    build_dir = root / "build"
    if build_dir.exists():
        shutil.rmtree(build_dir, ignore_errors=True)

    sep = ";"  # Windows PyInstaller --add-data separator
    version_file = root / "version_info.txt"
    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onefile",
        "--name",
        "NewtWOHRK-DIHTEKSHN",
        *(["--version-file", str(version_file)] if version_file.exists() else []),
        "--add-data",
        f"{root / 'static'}{sep}static",
        "--add-data",
        f"{root / 'models'}{sep}models",
        "--add-data",
        f"{root / 'data'}{sep}data",
        "--collect-submodules",
        "sklearn",
        "--collect-submodules",
        "uvicorn",
        "--hidden-import",
        "sklearn.impute",
        "--hidden-import",
        "sklearn.compose",
        "--hidden-import",
        "sklearn.pipeline",
        "--hidden-import",
        "sklearn.preprocessing",
        "--hidden-import",
        "sklearn.ensemble",
        "--hidden-import",
        "sklearn.ensemble._hist_gradient_boosting",
        "--hidden-import",
        "sklearn.neighbors._typedefs",
        "--hidden-import",
        "sklearn.utils._cython_blas",
        "--hidden-import",
        "uvicorn.logging",
        "--hidden-import",
        "uvicorn.loops.auto",
        "--hidden-import",
        "uvicorn.protocols.http.auto",
        "--hidden-import",
        "uvicorn.protocols.websockets.auto",
        "--hidden-import",
        "uvicorn.lifespan.on",
        str(root / "run_nids.py"),
    ]

    print("Running PyInstaller build...")
    subprocess.run(cmd, cwd=str(root), check=True)

    exe_path = dist_dir / "NewtWOHRK-DIHTEKSHN.exe"
    if not exe_path.exists():
        raise RuntimeError("PyInstaller did not produce dist/NewtWOHRK-DIHTEKSHN.exe")

    zip_path = dist_dir / "NewtWOHRK-DIHTEKSHN-Windows-Portable.zip"
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.write(exe_path, arcname="NewtWOHRK-DIHTEKSHN/NewtWOHRK-DIHTEKSHN.exe")
        if (root / "LICENSE").exists():
            zf.write(root / "LICENSE", arcname="NewtWOHRK-DIHTEKSHN/LICENSE")
        if (root / "README.md").exists():
            zf.write(root / "README.md", arcname="NewtWOHRK-DIHTEKSHN/README.md")
        sample_pcap = root / "data" / "sample_mixed_traffic.pcap"
        if sample_pcap.exists():
            zf.write(sample_pcap, arcname="NewtWOHRK-DIHTEKSHN/sample_mixed_traffic.pcap")

    print(f"Built standalone EXE : {exe_path} ({exe_path.stat().st_size / (1024*1024):.1f} MB)")
    print(f"Built portable ZIP   : {zip_path} ({zip_path.stat().st_size / (1024*1024):.1f} MB)")


if __name__ == "__main__":
    build()
