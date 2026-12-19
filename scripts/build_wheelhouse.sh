#!/usr/bin/env bash
# 为离线（内网）部署下载依赖 wheel 包。在能联网的机器上运行，把生成的 wheelhouse/ 随包带入内网。
#   ./scripts/build_wheelhouse.sh [平台] [Python版本]
#   平台示例：manylinux2014_x86_64（多数 x86 服务器）| manylinux2014_aarch64（鲲鹏/飞腾等 ARM）| macosx_11_0_arm64
#   Python 版本需与目标机一致，如 3.11 → 311
set -euo pipefail
cd "$(dirname "$0")/.."
PLAT="${1:-manylinux2014_x86_64}"; PYV="${2:-311}"
mkdir -p wheelhouse
python3 -m pip download -r requirements.txt -d wheelhouse --only-binary=:all: --platform "$PLAT" --python-version "$PYV" \
  --implementation cp
echo "完成：wheelhouse/（$PLAT, cp$PYV），共 $(ls wheelhouse | wc -l) 个文件"
