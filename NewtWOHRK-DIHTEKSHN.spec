# -*- mode: python ; coding: utf-8 -*-
from PyInstaller.utils.hooks import collect_submodules

hiddenimports = ['sklearn.impute', 'sklearn.compose', 'sklearn.pipeline', 'sklearn.preprocessing', 'sklearn.ensemble', 'sklearn.ensemble._hist_gradient_boosting', 'sklearn.neighbors._typedefs', 'sklearn.utils._cython_blas', 'uvicorn.logging', 'uvicorn.loops.auto', 'uvicorn.protocols.http.auto', 'uvicorn.protocols.websockets.auto', 'uvicorn.lifespan.on']
hiddenimports += collect_submodules('sklearn')
hiddenimports += collect_submodules('uvicorn')


a = Analysis(
    ['C:/Users/rocks/Desktop/e-com web/ai-nids/run_nids.py'],
    pathex=[],
    binaries=[],
    datas=[('C:/Users/rocks/Desktop/e-com web/ai-nids/static', 'static'), ('C:/Users/rocks/Desktop/e-com web/ai-nids/models', 'models'), ('C:/Users/rocks/Desktop/e-com web/ai-nids/data', 'data')],
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name='NewtWOHRK-DIHTEKSHN',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    version='C:/Users/rocks/Desktop/e-com web/ai-nids/version_info.txt',
)
