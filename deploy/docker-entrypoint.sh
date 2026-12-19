#!/bin/sh
# 首次启动：把默认配置拷入挂载的 /app/config（不覆盖已有文件），生成演示数据
set -e
for f in /app/config.defaults/*.yaml; do
  n=$(basename "$f"); [ -f "/app/config/$n" ] || cp "$f" "/app/config/$n"
done
[ -f /app/config/llm.yaml ] || cp /app/config/llm.example.yaml /app/config/llm.yaml
[ -f /app/config/catalog.yaml ] || cp /app/config/catalog.base.yaml /app/config/catalog.yaml
[ -f /app/data/raw/sessions_netflow.csv ] || python -m zjg.datagen /app/data/raw
exec uvicorn zjg.server:app --host 0.0.0.0 --port 8765
