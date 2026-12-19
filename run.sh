#!/usr/bin/env bash
# 启动：./run.sh
#   环境变量：HOST（默认 127.0.0.1）、PORT（默认 8765）、PYTHON（默认 python3）
#   首次运行：检查 Python ≥3.10 → 创建 .venv → 安装依赖（有 wheelhouse/ 时离线安装）→ 生成配置与演示数据
set -euo pipefail
cd "$(dirname "$0")"
PY="${PYTHON:-python3}"
"$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' || { echo "需要 Python ≥ 3.10（当前 $("$PY" --version 2>&1)）"; exit 1; }

if [ ! -x .venv/bin/python ]; then
  "$PY" -m venv .venv
fi
if [ -d wheelhouse ] && ls wheelhouse/*.whl >/dev/null 2>&1; then
  echo "[安装] 使用本地 wheelhouse 离线安装依赖"
  .venv/bin/pip install -q --no-index --find-links wheelhouse -r requirements.txt
else
  .venv/bin/pip install -q -r requirements.txt
fi

# 配置：缺失时从模板生成（不覆盖已有配置）
[ -f config/llm.yaml ] || cp config/llm.example.yaml config/llm.yaml
[ -f config/catalog.yaml ] || cp config/catalog.base.yaml config/catalog.yaml
[ -f config/secrets.yaml ] && chmod 600 config/secrets.yaml || true

# 演示数据（合成）：缺失时生成
[ -f data/raw/sessions_netflow.csv ] || .venv/bin/python -m zjg.datagen data/raw

HOST="${HOST:-127.0.0.1}"
if [ "$HOST" != "127.0.0.1" ] && [ "$HOST" != "localhost" ]; then
  echo "[警告] 本系统没有登录认证，监听 $HOST 时请务必置于带认证的反向代理之后（见 docs/deploy.md）"
fi
exec .venv/bin/uvicorn zjg.server:app --host "$HOST" --port "${PORT:-8765}"
