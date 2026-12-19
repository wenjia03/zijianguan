# 未知资产画像 Harness —— 容器镜像
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app
COPY requirements.txt ./
# 内网构建：先把 wheelhouse/ 放进构建上下文，自动走离线安装
COPY wheelhouse* ./wheelhouse/
RUN if ls wheelhouse/*.whl >/dev/null 2>&1; then pip install --no-index --find-links wheelhouse -r requirements.txt; \
    else pip install -r requirements.txt; fi && rm -rf wheelhouse
COPY zjg ./zjg
COPY web ./web
COPY recipes ./recipes
COPY docs ./docs
COPY config ./config.defaults
COPY deploy/docker-entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh && useradd -r -u 10001 app && mkdir -p /app/config /app/data && chown -R app /app
USER app
EXPOSE 8765
ENTRYPOINT ["/entrypoint.sh"]
